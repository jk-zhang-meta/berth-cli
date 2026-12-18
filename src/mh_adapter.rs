#![forbid(unsafe_code)]

//! Host-side MeshHarbor adapter for Berth's typed tool broker.
//!
//! Connects directly to the host's local `meshharbord` LocalAPI over Unix domain
//! sockets (line-delimited JSON), verifies target identity and pinned SSH host
//! key fingerprints fail-closed, dials targets over the overlay or loopback
//! SOCKS5 front, and runs pure-memory `russh 0.62` + `russh-sftp 2.1.1` sessions
//! with ephemeral per-operation Ed25519 keys.
//!
//! Security invariants:
//! - Never leak host socket paths, host local IPs, host SOCKS ports, host
//!   `overlay_ip`, host `node_id`, `config_path`, `srflx`, `lan_captures`,
//!   `relay_local`, unauthorized peers, or raw OS error strings containing host
//!   paths in any `BrokerErrorPayload` or projected JSON response.
//! - Never pass `SendEnv` (`channel.set_env`) on remote SSH channels.
//! - Reject all server-initiated reverse/agent/X11/session SSH channels.
//! - Always verify exact SHA-256 host key fingerprint against the registered
//!   pin and exact server public key data during `russh` KEX.
//! - Reject any target that resolves to the local host (by `node_id`, org
//!   `agent_id`, overlay IP, or loopback/unspecified grant address).

use std::collections::HashSet;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use russh::keys::PrivateKeyWithHashAlg;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{HashAlg, PrivateKey, PublicKey};
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, Packet, StatusCode};
use serde::Deserialize;
#[cfg(unix)]
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::io::BufReader;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

use crate::berth::BerthError;
use crate::tool_broker::{
    BrokerErrorPayload, CancelReason, RemoteExitOutcome, ToolClientFrame, ToolServerFrame,
    sanitize_term,
};
use crate::tool_policy::{
    MeshOp, RegisteredMeshPeer, SessionToolPolicy, default_fleet_dev_ops,
    normalize_host_key_fingerprint,
};

#[cfg_attr(not(unix), allow(dead_code))]
const LOCALAPI_MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
#[cfg_attr(not(unix), allow(dead_code))]
const LOCALAPI_IO_TIMEOUT: Duration = Duration::from_secs(15);
const SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const SSH_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CHANNEL_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const SFTP_INIT_TIMEOUT_SECS: u64 = 20;
const SFTP_CHUNK_SIZE: usize = 32 * 1024;
const POSIX_RENAME_EXT: &str = "posix-rename@openssh.com";
const FSYNC_EXT: &str = "fsync@openssh.com";
const LIMITS_EXT: &str = "limits@openssh.com";
const REGISTRATION_GRANT_SECS: u64 = 60;

// ---------------------------------------------------------------------------
// Sanitized broker error helpers
// ---------------------------------------------------------------------------

fn broker_err(
    code: impl Into<String>,
    message: impl Into<String>,
    target: Option<&str>,
    retryable: bool,
) -> BrokerErrorPayload {
    BrokerErrorPayload {
        code: code.into(),
        message: message.into(),
        target: target.map(str::to_string),
        retryable,
    }
}

fn policy_err(err: (&'static str, String), target: Option<&str>) -> BrokerErrorPayload {
    broker_err(err.0, err.1, target, false)
}

fn mesh_op_str(op: MeshOp) -> &'static str {
    match op {
        MeshOp::Status => "status",
        MeshOp::Peers => "peers",
        MeshOp::Describe => "describe",
        MeshOp::SshExec => "ssh_exec",
        MeshOp::SshPty => "ssh_pty",
        MeshOp::CpUpload => "cp_upload",
        MeshOp::CpDownload => "cp_download",
    }
}

fn effective_peer_ops(policy: &SessionToolPolicy, peer: &RegisteredMeshPeer) -> Vec<&'static str> {
    peer.operations
        .iter()
        .copied()
        .filter(|op| policy.check_op(peer, *op).is_ok())
        .map(mesh_op_str)
        .collect()
}

fn sanitize_daemon_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "service" => "service",
        "user" => "user",
        _ => "unknown",
    }
}

fn sanitize_connection_type(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "direct" => "direct",
        "relay" => "relay",
        "tunnel" => "tunnel",
        "blocked" => "blocked",
        "offline" => "offline",
        _ => "unknown",
    }
}

fn ssh_sig_name(sig: &russh::Sig) -> String {
    match sig {
        russh::Sig::ABRT => "ABRT".to_string(),
        russh::Sig::ALRM => "ALRM".to_string(),
        russh::Sig::FPE => "FPE".to_string(),
        russh::Sig::HUP => "HUP".to_string(),
        russh::Sig::ILL => "ILL".to_string(),
        russh::Sig::INT => "INT".to_string(),
        russh::Sig::KILL => "KILL".to_string(),
        russh::Sig::PIPE => "PIPE".to_string(),
        russh::Sig::QUIT => "QUIT".to_string(),
        russh::Sig::SEGV => "SEGV".to_string(),
        russh::Sig::TERM => "TERM".to_string(),
        russh::Sig::USR1 => "USR1".to_string(),
        russh::Sig::Custom(name) => {
            let clean: String = name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .take(32)
                .collect();
            if clean.is_empty() {
                "UNKNOWN".to_string()
            } else {
                clean
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Direct MeshHarbor LocalAPI client (UDS, line-delimited JSON)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[derive(Debug, Serialize)]
#[serde(tag = "t", content = "d", rename_all = "snake_case")]
enum LocalApiRequest<'a> {
    Status,
    Peers,
    SshSession {
        node: &'a str,
        public_key: &'a str,
        session_secs: u64,
    },
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
struct LocalApiEnvelope {
    t: String,
    #[serde(default)]
    d: serde_json::Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct LocalOrgStatus {
    label: String,
    tenant_id: Option<String>,
    agent_id: Option<String>,
    primary: bool,
    overlay_ip: Option<String>,
}

/// Minimal subset of MeshHarbor `NodeStatus` needed by the broker.
/// Sensitive host fields (`config_path`, `srflx`, `lan_captures`, `egress`,
/// `direct_socks`, `files_dir`, etc.) are deliberately not deserialized.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct LocalNodeStatus {
    node_id: String,
    name: String,
    mode: String,
    tenant_id: Option<String>,
    overlay_ip: Option<String>,
    overlay_ip6: Option<String>,
    overlay_socks5_port: Option<u16>,
    connected: bool,
    orgs: Vec<LocalOrgStatus>,
}

/// Minimal subset of MeshHarbor `PeerInfo` needed by the broker.
/// Sensitive diagnostic fields (`relay_local`, `relay_dst`, `debug`, `why`,
/// `probes`) are deliberately not deserialized.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct LocalPeerInfo {
    node_id: String,
    name: String,
    org: String,
    overlay_ip: Option<String>,
    overlay_ip6: Option<String>,
    online: bool,
    connection: String,
    rtt_ms: Option<u32>,
    agent_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct LocalSshSessionGrant {
    address: Option<String>,
    port: Option<u16>,
    host_pubkey: Option<String>,
    error: Option<String>,
    two_factor: Option<String>,
}

#[derive(Debug)]
enum LocalApiClientError {
    Unavailable,
    Timeout,
    Io,
    Protocol,
    DaemonError(String),
}

impl LocalApiClientError {
    fn into_broker_error(self, target: Option<&str>) -> BrokerErrorPayload {
        match self {
            Self::Unavailable => broker_err(
                "DAEMON_UNAVAILABLE",
                "MeshHarbor local daemon is not reachable",
                target,
                true,
            ),
            Self::Timeout => broker_err(
                "DAEMON_TIMEOUT",
                "MeshHarbor local daemon request timed out",
                target,
                true,
            ),
            Self::Io => broker_err(
                "DAEMON_IO_ERROR",
                "MeshHarbor local daemon communication failed",
                target,
                true,
            ),
            Self::Protocol => broker_err(
                "DAEMON_PROTOCOL_ERROR",
                "unexpected response from MeshHarbor local daemon",
                target,
                false,
            ),
            Self::DaemonError(raw) => classify_daemon_error(&raw, target),
        }
    }

    fn into_berth_error(self) -> BerthError {
        match self {
            Self::Unavailable => BerthError::Transport(
                "MeshHarbor local daemon is not running or not reachable".into(),
            ),
            Self::Timeout => {
                BerthError::Transport("MeshHarbor local daemon request timed out".into())
            }
            Self::Io => {
                BerthError::Transport("I/O error communicating with MeshHarbor local daemon".into())
            }
            Self::Protocol => {
                BerthError::Transport("unexpected protocol response from MeshHarbor daemon".into())
            }
            Self::DaemonError(msg) => {
                BerthError::Transport(format!("MeshHarbor daemon rejected request: {msg}"))
            }
        }
    }
}

fn classify_daemon_error(raw: &str, target: Option<&str>) -> BrokerErrorPayload {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("denied")
        || lower.contains("declined")
        || lower.contains("forbidden")
        || lower.contains("unauthorized")
        || lower.contains("not permitted")
        || lower.contains("not enabled")
        || lower.contains("disabled")
        || lower.contains("revoked")
    {
        return broker_err(
            "SSH_GRANT_DENIED",
            "MeshHarbor daemon denied the requested operation",
            target,
            false,
        );
    }
    if lower.contains("offline") || lower.contains("unreachable") || lower.contains("not connected")
    {
        return broker_err(
            "TARGET_OFFLINE",
            "authorized target is currently offline or unreachable",
            target,
            true,
        );
    }
    if lower.contains("not found") || lower.contains("no device named") {
        return broker_err(
            "TARGET_NOT_FOUND",
            "authorized target was not found in the mesh",
            target,
            true,
        );
    }
    if lower.contains("timeout") || lower.contains("timed out") {
        return broker_err(
            "DAEMON_TIMEOUT",
            "MeshHarbor daemon operation timed out",
            target,
            true,
        );
    }
    if lower.contains("host key") {
        return broker_err(
            "HOST_KEY_MISMATCH",
            "target has not published a verifiable SSH host key",
            target,
            false,
        );
    }
    broker_err(
        "DAEMON_ERROR",
        "MeshHarbor daemon rejected the request",
        target,
        true,
    )
}

#[cfg(unix)]
fn unix_socket_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(3);
    let primary = match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir).join("meshharbor.sock"),
        _ => std::env::temp_dir()
            .join("meshharbor")
            .join("meshharbor.sock"),
    };
    candidates.push(primary);
    for sys in [
        PathBuf::from("/var/run/meshharbor/meshharbor.sock"),
        PathBuf::from("/run/meshharbor/meshharbor.sock"),
    ] {
        if !candidates.contains(&sys) {
            candidates.push(sys);
        }
    }
    candidates
}

#[cfg_attr(not(unix), allow(dead_code))]
async fn read_line_bounded<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<String> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "localapi closed before response",
                ));
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "localapi line exceeded limit",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "localapi line exceeded limit",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "localapi response is not valid UTF-8",
        )
    })
}

#[cfg(unix)]
struct LocalApiClient {
    stream: BufReader<tokio::net::UnixStream>,
}

#[cfg(unix)]
impl LocalApiClient {
    fn from_unix(stream: tokio::net::UnixStream) -> Self {
        Self {
            stream: BufReader::new(stream),
        }
    }

    async fn connect(socket_override: Option<&Path>) -> Result<Self, LocalApiClientError> {
        if let Some(path) = socket_override {
            let stream =
                tokio::time::timeout(LOCALAPI_IO_TIMEOUT, tokio::net::UnixStream::connect(path))
                    .await
                    .map_err(|_| LocalApiClientError::Timeout)?
                    .map_err(|_| LocalApiClientError::Unavailable)?;
            return Ok(Self::from_unix(stream));
        }

        for candidate in unix_socket_candidates() {
            if let Ok(Ok(stream)) = tokio::time::timeout(
                LOCALAPI_IO_TIMEOUT,
                tokio::net::UnixStream::connect(&candidate),
            )
            .await
            {
                return Ok(Self::from_unix(stream));
            }
        }

        #[cfg(target_os = "macos")]
        {
            let euid = rustix::process::geteuid().as_raw();
            if euid != 0 {
                let person_sock = PathBuf::from(format!("/var/run/meshharbor-person/{euid}.sock"));
                if let Ok(Ok(stream)) = tokio::time::timeout(
                    LOCALAPI_IO_TIMEOUT,
                    tokio::net::UnixStream::connect(&person_sock),
                )
                .await
                {
                    if let Ok(cred) = stream.peer_cred() {
                        if cred.uid() == 0 {
                            return Ok(Self::from_unix(stream));
                        }
                    }
                }
            }
        }

        Err(LocalApiClientError::Unavailable)
    }

    async fn send_request(
        &mut self,
        req: &LocalApiRequest<'_>,
    ) -> Result<LocalApiEnvelope, LocalApiClientError> {
        let mut wire = serde_json::to_vec(req).map_err(|_| LocalApiClientError::Protocol)?;
        wire.push(b'\n');

        tokio::time::timeout(LOCALAPI_IO_TIMEOUT, async {
            self.stream.get_mut().write_all(&wire).await?;
            self.stream.get_mut().flush().await
        })
        .await
        .map_err(|_| LocalApiClientError::Timeout)?
        .map_err(|_| LocalApiClientError::Io)?;

        let line = tokio::time::timeout(
            LOCALAPI_IO_TIMEOUT,
            read_line_bounded(&mut self.stream, LOCALAPI_MAX_LINE_BYTES),
        )
        .await
        .map_err(|_| LocalApiClientError::Timeout)?
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                LocalApiClientError::Protocol
            } else {
                LocalApiClientError::Io
            }
        })?;

        let env: LocalApiEnvelope =
            serde_json::from_str(line.trim_end()).map_err(|_| LocalApiClientError::Protocol)?;
        if env.t == "error" {
            let msg = env
                .d
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("daemon error")
                .to_string();
            return Err(LocalApiClientError::DaemonError(msg));
        }
        Ok(env)
    }

    async fn status(&mut self) -> Result<LocalNodeStatus, LocalApiClientError> {
        let env = self.send_request(&LocalApiRequest::Status).await?;
        if env.t != "status" {
            return Err(LocalApiClientError::Protocol);
        }
        serde_json::from_value(env.d).map_err(|_| LocalApiClientError::Protocol)
    }

    async fn peers(&mut self) -> Result<Vec<LocalPeerInfo>, LocalApiClientError> {
        let env = self.send_request(&LocalApiRequest::Peers).await?;
        if env.t != "peers" {
            return Err(LocalApiClientError::Protocol);
        }
        serde_json::from_value(env.d).map_err(|_| LocalApiClientError::Protocol)
    }

    async fn ssh_session(
        &mut self,
        node: &str,
        public_key: &str,
        session_secs: u64,
    ) -> Result<LocalSshSessionGrant, LocalApiClientError> {
        let env = self
            .send_request(&LocalApiRequest::SshSession {
                node,
                public_key,
                session_secs,
            })
            .await?;
        if env.t != "ssh_session" {
            return Err(LocalApiClientError::Protocol);
        }
        serde_json::from_value(env.d).map_err(|_| LocalApiClientError::Protocol)
    }
}

#[cfg(not(unix))]
struct LocalApiClient;

#[cfg(not(unix))]
impl LocalApiClient {
    async fn connect(_socket_override: Option<&Path>) -> Result<Self, LocalApiClientError> {
        Err(LocalApiClientError::Unavailable)
    }

    async fn status(&mut self) -> Result<LocalNodeStatus, LocalApiClientError> {
        Err(LocalApiClientError::Unavailable)
    }

    async fn peers(&mut self) -> Result<Vec<LocalPeerInfo>, LocalApiClientError> {
        Err(LocalApiClientError::Unavailable)
    }

    async fn ssh_session(
        &mut self,
        _node: &str,
        _public_key: &str,
        _session_secs: u64,
    ) -> Result<LocalSshSessionGrant, LocalApiClientError> {
        Err(LocalApiClientError::Unavailable)
    }
}

// ---------------------------------------------------------------------------
// Target identity & anti-self-loopback verification
// ---------------------------------------------------------------------------

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

struct SelfIdentities {
    ids: HashSet<String>,
    ips: HashSet<IpAddr>,
    raw_ips: HashSet<String>,
}

impl SelfIdentities {
    fn from_status(status: &LocalNodeStatus) -> Self {
        let mut ids = HashSet::new();
        let mut ips = HashSet::new();
        let mut raw_ips = HashSet::new();

        let mut push_id = |raw: &str| {
            let t = raw.trim();
            if !t.is_empty() {
                ids.insert(t.to_ascii_lowercase());
            }
        };
        let mut push_ip = |raw: Option<&str>| {
            if let Some(s) = raw {
                let t = s.trim();
                if !t.is_empty() {
                    raw_ips.insert(t.to_ascii_lowercase());
                    if let Ok(ip) = t.parse::<IpAddr>() {
                        ips.insert(canonical_ip(ip));
                    }
                }
            }
        };

        push_id(&status.node_id);
        push_ip(status.overlay_ip.as_deref());
        push_ip(status.overlay_ip6.as_deref());

        for org in &status.orgs {
            if let Some(ref aid) = org.agent_id {
                push_id(aid);
            }
            push_ip(org.overlay_ip.as_deref());
        }

        Self { ids, ips, raw_ips }
    }

    fn contains_id(&self, raw: &str) -> bool {
        let t = raw.trim();
        !t.is_empty() && self.ids.contains(&t.to_ascii_lowercase())
    }

    fn contains_ip(&self, ip: IpAddr) -> bool {
        self.ips.contains(&canonical_ip(ip))
    }

    fn contains_raw_ip(&self, raw: &str) -> bool {
        let t = raw.trim();
        if t.is_empty() {
            return false;
        }
        if self.raw_ips.contains(&t.to_ascii_lowercase()) {
            return true;
        }
        t.parse::<IpAddr>()
            .ok()
            .is_some_and(|ip| self.contains_ip(ip))
    }

    fn matches_peer(&self, peer: &LocalPeerInfo) -> bool {
        self.contains_id(&peer.node_id)
            || peer
                .agent_id
                .as_deref()
                .is_some_and(|id| self.contains_id(id))
            || peer
                .overlay_ip
                .as_deref()
                .is_some_and(|ip| self.contains_raw_ip(ip))
            || peer
                .overlay_ip6
                .as_deref()
                .is_some_and(|ip| self.contains_raw_ip(ip))
    }
}

fn verify_peer_tenant(
    status: &LocalNodeStatus,
    peer_org: &str,
    registered: &RegisteredMeshPeer,
) -> Result<(), BrokerErrorPayload> {
    let reg_tenant = registered.tenant_id.trim();
    if reg_tenant.is_empty() {
        return Ok(());
    }

    let org_label = registered
        .org
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let trimmed = peer_org.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        });

    if let Some(label) = org_label {
        if let Some(org_entry) = status.orgs.iter().find(|o| o.label == label) {
            if let Some(org_tid) = org_entry
                .tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if org_tid != reg_tenant {
                    return Err(broker_err(
                        "TENANT_MISMATCH",
                        "authorized target tenant does not match active mesh enrollment",
                        Some(&registered.alias),
                        false,
                    ));
                }
                return Ok(());
            }
            if !org_entry.primary {
                return Ok(());
            }
        }
    }

    if let Some(status_tid) = status
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if status_tid != reg_tenant {
            return Err(broker_err(
                "TENANT_MISMATCH",
                "authorized target tenant does not match active mesh enrollment",
                Some(&registered.alias),
                false,
            ));
        }
    }

    Ok(())
}

/// Strictly resolves an already-registered peer against live `Status` + `Peers`.
/// Enforces exact `agent_id`/`node_id` match, optional `org` match, tenant check,
/// and anti-self-loopback check.
fn resolve_registered_live_peer<'a>(
    status: &LocalNodeStatus,
    self_ids: &SelfIdentities,
    peers: &'a [LocalPeerInfo],
    registered: &RegisteredMeshPeer,
) -> Result<&'a LocalPeerInfo, BrokerErrorPayload> {
    let reg_id = registered.agent_id.trim();
    if reg_id.is_empty() {
        return Err(broker_err(
            "TARGET_NOT_FOUND",
            "authorized target has no immutable agent identity",
            Some(&registered.alias),
            false,
        ));
    }

    // Reject self-target even if the local host does not appear in `peers`.
    if self_ids.contains_id(reg_id) {
        return Err(broker_err(
            "SELF_TARGET_FORBIDDEN",
            "target resolves to the local host and is forbidden",
            Some(&registered.alias),
            false,
        ));
    }

    let mut matched: Option<&'a LocalPeerInfo> = None;
    for peer in peers {
        let id_matches = peer
            .agent_id
            .as_deref()
            .is_some_and(|id| id.trim().eq_ignore_ascii_case(reg_id))
            || (!peer.node_id.trim().is_empty() && peer.node_id.trim().eq_ignore_ascii_case(reg_id));
        if !id_matches {
            continue;
        }
        if let Some(ref want_org) = registered.org {
            if peer.org != *want_org {
                continue;
            }
        }
        if matched.is_some() {
            return Err(broker_err(
                "TARGET_AMBIGUOUS",
                "authorized target matched multiple mesh entries; pin org in tools.toml",
                Some(&registered.alias),
                false,
            ));
        }
        matched = Some(peer);
    }

    let Some(peer) = matched else {
        return Err(broker_err(
            "TARGET_NOT_FOUND",
            "authorized target is not currently visible in the mesh",
            Some(&registered.alias),
            true,
        ));
    };

    if self_ids.matches_peer(peer) {
        return Err(broker_err(
            "SELF_TARGET_FORBIDDEN",
            "target resolves to the local host and is forbidden",
            Some(&registered.alias),
            false,
        ));
    }

    verify_peer_tenant(status, &peer.org, registered)?;

    Ok(peer)
}

fn mint_ephemeral_session_key() -> Result<(PrivateKey, String), BrokerErrorPayload> {
    let mut seed: [u8; 32] = rand::random();
    let keypair = Ed25519Keypair::from_seed(&seed);
    seed.fill(0);
    let mut key = PrivateKey::from(keypair);
    key.set_comment("berth-tool-broker");
    let pub_openssh = key.public_key().to_openssh().map_err(|_| {
        broker_err(
            "SSH_KEY_ERROR",
            "failed to encode ephemeral SSH session key",
            None,
            false,
        )
    })?;
    Ok((key, pub_openssh))
}

fn verify_grant_and_extract_endpoint(
    grant: LocalSshSessionGrant,
    self_ids: &SelfIdentities,
    registered: &RegisteredMeshPeer,
) -> Result<(IpAddr, u16, PublicKey), BrokerErrorPayload> {
    if grant.two_factor.is_some() {
        return Err(broker_err(
            "SSH_TWO_FACTOR_REQUIRED",
            "remote target requires interactive two-factor authentication, which is unsupported in tool broker mode",
            Some(&registered.alias),
            false,
        ));
    }

    if let Some(err_msg) = grant.error.as_deref() {
        return Err(classify_daemon_error(err_msg, Some(&registered.alias)));
    }

    let raw_pubkey = grant.host_pubkey.as_deref().map(str::trim).unwrap_or("");
    if raw_pubkey.is_empty() {
        return Err(broker_err(
            "HOST_KEY_MISMATCH",
            "remote target did not provide a verifiable SSH host public key",
            Some(&registered.alias),
            false,
        ));
    }

    let expected_key = PublicKey::from_openssh(raw_pubkey).map_err(|_| {
        broker_err(
            "HOST_KEY_MISMATCH",
            "remote target provided an invalid SSH host public key",
            Some(&registered.alias),
            false,
        )
    })?;

    let pinned_fp = registered.host_key_sha256.trim();
    if !pinned_fp.is_empty() {
        let actual_fp = expected_key.fingerprint(HashAlg::Sha256).to_string();
        if actual_fp != pinned_fp {
            return Err(broker_err(
                "HOST_KEY_MISMATCH",
                "remote SSH host key fingerprint did not match pinned key",
                Some(&registered.alias),
                false,
            ));
        }
    }

    let raw_addr = grant.address.as_deref().map(str::trim).unwrap_or("");
    let port = grant.port.unwrap_or(0);
    if raw_addr.is_empty() || port == 0 {
        return Err(broker_err(
            "SSH_GRANT_INVALID",
            "MeshHarbor grant did not provide a valid remote endpoint",
            Some(&registered.alias),
            true,
        ));
    }

    let parsed_ip = raw_addr.parse::<IpAddr>().map_err(|_| {
        broker_err(
            "SSH_GRANT_INVALID",
            "MeshHarbor grant returned a non-IP remote endpoint",
            Some(&registered.alias),
            false,
        )
    })?;
    let canon_ip = canonical_ip(parsed_ip);
    if canon_ip.is_loopback()
        || canon_ip.is_unspecified()
        || canon_ip.is_multicast()
        || self_ids.contains_ip(canon_ip)
        || self_ids.contains_raw_ip(raw_addr)
    {
        return Err(broker_err(
            "SELF_TARGET_FORBIDDEN",
            "grant endpoint resolves to loopback or the local host and is forbidden",
            Some(&registered.alias),
            false,
        ));
    }

    Ok((canon_ip, port, expected_key))
}

// ---------------------------------------------------------------------------
// Minimal RFC 1928 no-auth SOCKS5 TCP CONNECT + russh 0.62 connection
// ---------------------------------------------------------------------------

async fn socks5_connect(
    stream: &mut TcpStream,
    dst_host: &str,
    dst_port: u16,
) -> Result<(), &'static str> {
    const VER: u8 = 0x05;
    const METHOD_NO_AUTH: u8 = 0x00;
    const CMD_CONNECT: u8 = 0x01;
    const ATYP_IPV4: u8 = 0x01;
    const ATYP_DOMAIN: u8 = 0x03;
    const ATYP_IPV6: u8 = 0x04;
    const REP_SUCCESS: u8 = 0x00;

    stream
        .write_all(&[VER, 0x01, METHOD_NO_AUTH])
        .await
        .map_err(|_| "socks5 greeting write failed")?;
    stream
        .flush()
        .await
        .map_err(|_| "socks5 greeting flush failed")?;

    let mut sel = [0u8; 2];
    stream
        .read_exact(&mut sel)
        .await
        .map_err(|_| "socks5 method selection read failed")?;
    if sel != [VER, METHOD_NO_AUTH] {
        return Err("socks5 proxy rejected no-auth negotiation");
    }

    let mut req = Vec::with_capacity(4 + dst_host.len() + 3);
    req.extend_from_slice(&[VER, CMD_CONNECT, 0x00]);
    match dst_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(ATYP_IPV4);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(ATYP_IPV6);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let host_bytes = dst_host.as_bytes();
            if host_bytes.is_empty() || host_bytes.len() > 255 {
                return Err("socks5 destination host length invalid");
            }
            req.push(ATYP_DOMAIN);
            req.push(host_bytes.len() as u8);
            req.extend_from_slice(host_bytes);
        }
    }
    req.extend_from_slice(&dst_port.to_be_bytes());

    stream
        .write_all(&req)
        .await
        .map_err(|_| "socks5 connect write failed")?;
    stream
        .flush()
        .await
        .map_err(|_| "socks5 connect flush failed")?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|_| "socks5 reply header read failed")?;
    if head[0] != VER || head[1] != REP_SUCCESS {
        return Err("socks5 connect rejected by overlay proxy");
    }

    let addr_len = match head[3] {
        ATYP_IPV4 => 4usize,
        ATYP_IPV6 => 16usize,
        ATYP_DOMAIN => {
            let mut dlen = [0u8; 1];
            stream
                .read_exact(&mut dlen)
                .await
                .map_err(|_| "socks5 reply domain length read failed")?;
            dlen[0] as usize
        }
        _ => return Err("socks5 reply carried unsupported address type"),
    };

    let mut discard = vec![0u8; addr_len + 2];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|_| "socks5 reply bound address read failed")?;

    Ok(())
}

async fn dial_overlay_target(
    address: IpAddr,
    port: u16,
    socks_port: Option<u16>,
    alias: &str,
) -> Result<TcpStream, BrokerErrorPayload> {
    let dial_fut = async {
        match socks_port {
            Some(socks) => {
                let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, socks))
                    .await
                    .map_err(|_| {
                        broker_err(
                            "TARGET_CONNECT_FAILED",
                            "failed to connect to local overlay transport",
                            Some(alias),
                            true,
                        )
                    })?;
                let _ = stream.set_nodelay(true);
                let host_str = address.to_string();
                socks5_connect(&mut stream, &host_str, port)
                    .await
                    .map_err(|_| {
                        broker_err(
                            "TARGET_CONNECT_FAILED",
                            "failed to establish overlay transport to remote target",
                            Some(alias),
                            true,
                        )
                    })?;
                Ok(stream)
            }
            None => {
                let stream = TcpStream::connect((address, port)).await.map_err(|_| {
                    broker_err(
                        "TARGET_CONNECT_FAILED",
                        "failed to connect to remote SSH endpoint",
                        Some(alias),
                        true,
                    )
                })?;
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
        }
    };

    tokio::time::timeout(SSH_CONNECT_TIMEOUT, dial_fut)
        .await
        .map_err(|_| {
            broker_err(
                "TARGET_CONNECT_TIMEOUT",
                "timed out connecting to remote SSH endpoint",
                Some(alias),
                true,
            )
        })?
}

struct PinnedHostKeyHandler {
    expected: PublicKey,
    mismatch: Arc<AtomicBool>,
}

impl russh::client::Handler for PinnedHostKeyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let ok = server_public_key.key_data() == self.expected.key_data();
        if !ok {
            self.mismatch.store(true, Ordering::SeqCst);
        }
        Ok(ok)
    }

    #[allow(clippy::too_many_arguments)]
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        _channel: russh::Channel<russh::client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: russh::Channel<russh::client::Msg>,
        _socket_path: &str,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: russh::Channel<russh::client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_session(
        &mut self,
        _channel: russh::Channel<russh::client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: russh::Channel<russh::client::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: russh::Channel<russh::client::Msg>,
        _socket_path: &str,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: russh::Channel<russh::client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }
}

async fn establish_ssh_session_with_socket(
    policy: Option<&SessionToolPolicy>,
    peer: &RegisteredMeshPeer,
    ssh_user: &str,
    timeout_secs: u64,
    socket_override: Option<&Path>,
) -> Result<russh::client::Handle<PinnedHostKeyHandler>, BrokerErrorPayload> {
    let mut client = LocalApiClient::connect(socket_override)
        .await
        .map_err(|e| e.into_broker_error(Some(&peer.alias)))?;
    let status = client
        .status()
        .await
        .map_err(|e| e.into_broker_error(Some(&peer.alias)))?;
    let peers = client
        .peers()
        .await
        .map_err(|e| e.into_broker_error(Some(&peer.alias)))?;

    let self_ids = SelfIdentities::from_status(&status);
    let live_peer = resolve_registered_live_peer(&status, &self_ids, &peers, peer)?;
    if let Some(pol) = policy {
        let mut all_ids = live_peer_identifiers(live_peer);
        if !peer.host_key_sha256.trim().is_empty() {
            all_ids.push(peer.alias.trim());
        }
        all_ids.push(peer.agent_id.trim());
        if pol.is_peer_denied_any(&all_ids) {
            return Err(broker_err(
                "TARGET_NOT_ALLOWED",
                "target is denied by session tool policy",
                None,
                false,
            ));
        }
    }
    if !live_peer.online {
        return Err(broker_err(
            "TARGET_OFFLINE",
            "authorized target is currently offline",
            Some(&peer.alias),
            true,
        ));
    }

    let (ephemeral_key, pub_openssh) = mint_ephemeral_session_key()?;
    let max_grant_secs = peer.max_session_seconds.max(30);
    let session_secs = timeout_secs.clamp(30, max_grant_secs);

    let grant = client
        .ssh_session(peer.agent_id.trim(), &pub_openssh, session_secs)
        .await
        .map_err(|e| e.into_broker_error(Some(&peer.alias)))?;

    let (address, port, expected_key) = verify_grant_and_extract_endpoint(grant, &self_ids, peer)?;
    let stream = dial_overlay_target(address, port, status.overlay_socks5_port, &peer.alias).await?;

    let mismatch = Arc::new(AtomicBool::new(false));
    let handler = PinnedHostKeyHandler {
        expected: expected_key,
        mismatch: Arc::clone(&mismatch),
    };

    let idle_secs = peer.idle_timeout_seconds.max(1);
    let config = Arc::new(russh::client::Config {
        nodelay: true,
        inactivity_timeout: Some(Duration::from_secs(idle_secs)),
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        ..Default::default()
    });

    let mut handle = match tokio::time::timeout(
        SSH_CONNECT_TIMEOUT,
        russh::client::connect_stream(config, stream, handler),
    )
    .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(_)) if mismatch.load(Ordering::SeqCst) => {
            return Err(broker_err(
                "HOST_KEY_MISMATCH",
                "remote SSH host key did not match pinned key during handshake",
                Some(&peer.alias),
                false,
            ));
        }
        Ok(Err(_)) => {
            return Err(broker_err(
                "SSH_HANDSHAKE_FAILED",
                "SSH handshake with remote target failed",
                Some(&peer.alias),
                true,
            ));
        }
        Err(_) => {
            return Err(broker_err(
                "SSH_HANDSHAKE_TIMEOUT",
                "SSH handshake with remote target timed out",
                Some(&peer.alias),
                true,
            ));
        }
    };

    let auth = tokio::time::timeout(
        SSH_CONNECT_TIMEOUT,
        handle.authenticate_publickey(
            ssh_user,
            PrivateKeyWithHashAlg::new(Arc::new(ephemeral_key), None),
        ),
    )
    .await
    .map_err(|_| {
        broker_err(
            "SSH_AUTH_TIMEOUT",
            "SSH authentication timed out",
            Some(&peer.alias),
            true,
        )
    })?
    .map_err(|_| {
        broker_err(
            "SSH_AUTH_FAILED",
            "SSH authentication with remote target failed",
            Some(&peer.alias),
            true,
        )
    })?;

    if !auth.success() {
        return Err(broker_err(
            "SSH_AUTH_REJECTED",
            "SSH authentication rejected by remote target",
            Some(&peer.alias),
            false,
        ));
    }

    Ok(handle)
}

async fn disconnect_handle_bounded(handle: russh::client::Handle<PinnedHostKeyHandler>) {
    let _ = tokio::time::timeout(
        SSH_DISCONNECT_TIMEOUT,
        handle.disconnect(russh::Disconnect::ByApplication, "", ""),
    )
    .await;
}

// ---------------------------------------------------------------------------
// Watch / cancellation & channel helpers
// ---------------------------------------------------------------------------

async fn wait_cancelled(cancel_rx: &mut watch::Receiver<CancelReason>) -> CancelReason {
    let cur = *cancel_rx.borrow();
    if cur != CancelReason::None {
        return cur;
    }
    loop {
        match cancel_rx.changed().await {
            Ok(()) => {
                let next = *cancel_rx.borrow();
                if next != CancelReason::None {
                    return next;
                }
            }
            Err(_) => {
                // Broker dropped the watch sender -> treat as cancelled (fail closed).
                return CancelReason::Cancelled;
            }
        }
    }
}

fn cancel_to_exit_outcome(reason: CancelReason) -> RemoteExitOutcome {
    match reason {
        CancelReason::Revoked => RemoteExitOutcome::Revoked,
        CancelReason::Cancelled | CancelReason::None => RemoteExitOutcome::Cancelled,
    }
}

fn cancel_to_broker_err(reason: CancelReason, alias: &str) -> BrokerErrorPayload {
    match reason {
        CancelReason::Revoked => broker_err(
            "SESSION_REVOKED",
            "session has been revoked",
            Some(alias),
            false,
        ),
        CancelReason::Cancelled | CancelReason::None => broker_err(
            "CANCELLED",
            "operation cancelled by client",
            Some(alias),
            false,
        ),
    }
}

enum SendFrameOutcome {
    Sent,
    ClientGone,
    Cancelled(CancelReason),
    TimedOut,
}

async fn send_server_frame(
    server_tx: &mpsc::Sender<ToolServerFrame>,
    frame: ToolServerFrame,
    cancel_rx: &mut watch::Receiver<CancelReason>,
    hard_deadline: tokio::time::Instant,
) -> SendFrameOutcome {
    tokio::select! {
        biased;
        reason = wait_cancelled(cancel_rx) => SendFrameOutcome::Cancelled(reason),
        _ = tokio::time::sleep_until(hard_deadline) => SendFrameOutcome::TimedOut,
        res = server_tx.send(frame) => {
            if res.is_ok() {
                SendFrameOutcome::Sent
            } else {
                SendFrameOutcome::ClientGone
            }
        }
    }
}

async fn close_and_drain(
    channel: &mut russh::Channel<russh::client::Msg>,
    server_tx: &mpsc::Sender<ToolServerFrame>,
) {
    let _ = channel.close().await;
    let deadline = tokio::time::Instant::now() + CHANNEL_CLOSE_DRAIN_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, channel.wait()).await {
            Ok(Some(russh::ChannelMsg::Data { data })) if !data.is_empty() => {
                let send_rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if send_rem.is_zero() {
                    break;
                }
                let _ = tokio::time::timeout(
                    send_rem,
                    server_tx.send(ToolServerFrame::Stdout {
                        data_b64: BASE64_STANDARD.encode(&data),
                    }),
                )
                .await;
            }
            Ok(Some(russh::ChannelMsg::ExtendedData { data, .. })) if !data.is_empty() => {
                let send_rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if send_rem.is_zero() {
                    break;
                }
                let _ = tokio::time::timeout(
                    send_rem,
                    server_tx.send(ToolServerFrame::Stderr {
                        data_b64: BASE64_STANDARD.encode(&data),
                    }),
                )
                .await;
            }
            Ok(Some(russh::ChannelMsg::Close)) | Ok(None) | Err(_) => break,
            Ok(Some(_)) => {}
        }
    }
}

async fn emit_setup_error(
    server_tx: &mpsc::Sender<ToolServerFrame>,
    error: BrokerErrorPayload,
) -> RemoteExitOutcome {
    let reason = format!("{}: {}", error.code, error.message);
    let _ = server_tx.send(ToolServerFrame::Error { error }).await;
    RemoteExitOutcome::RemoteOutcomeUnknown { reason }
}

// ---------------------------------------------------------------------------
// Session transfer byte budget guard
// ---------------------------------------------------------------------------

fn try_reserve_session_bytes(counter: &AtomicU64, delta: u64, cap: u64) -> Result<(), u64> {
    let mut curr = counter.load(Ordering::SeqCst);
    loop {
        let Some(next) = curr.checked_add(delta) else {
            return Err(curr);
        };
        if next > cap {
            return Err(curr);
        }
        match counter.compare_exchange_weak(curr, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Ok(()),
            Err(observed) => curr = observed,
        }
    }
}

fn refund_session_bytes(counter: &AtomicU64, refund: u64) {
    if refund == 0 {
        return;
    }
    let mut curr = counter.load(Ordering::SeqCst);
    loop {
        let next = curr.saturating_sub(refund);
        match counter.compare_exchange_weak(curr, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(observed) => curr = observed,
        }
    }
}

struct SessionByteReservation {
    counter: Arc<AtomicU64>,
    reserved: u64,
    transferred: u64,
    cap: u64,
}

impl SessionByteReservation {
    fn reserve(counter: Arc<AtomicU64>, initial: u64, cap: u64) -> Result<Self, ()> {
        try_reserve_session_bytes(&counter, initial, cap).map_err(|_| ())?;
        Ok(Self {
            counter,
            reserved: initial,
            transferred: 0,
            cap,
        })
    }

    fn ensure_reserved(&mut self, total_needed: u64) -> Result<(), ()> {
        if total_needed <= self.reserved {
            return Ok(());
        }
        let extra = total_needed - self.reserved;
        try_reserve_session_bytes(&self.counter, extra, self.cap).map_err(|_| ())?;
        self.reserved = total_needed;
        Ok(())
    }

    fn record_transferred(&mut self, bytes: u64) {
        self.transferred = self.transferred.max(bytes).min(self.reserved);
    }

    fn finish(mut self, final_bytes: u64) {
        let accounted = final_bytes.min(self.reserved);
        let refund = self.reserved.saturating_sub(accounted);
        refund_session_bytes(&self.counter, refund);
        self.reserved = 0;
        self.transferred = 0;
    }
}

impl Drop for SessionByteReservation {
    fn drop(&mut self) {
        let refund = self.reserved.saturating_sub(self.transferred);
        refund_session_bytes(&self.counter, refund);
    }
}

fn map_sftp_error(err: &SftpError, alias: &str) -> BrokerErrorPayload {
    match err {
        SftpError::Timeout => broker_err(
            "SFTP_TIMEOUT",
            "remote SFTP operation timed out",
            Some(alias),
            true,
        ),
        SftpError::Status(status) => match status.status_code {
            StatusCode::NoSuchFile => broker_err(
                "REMOTE_NOT_FOUND",
                "remote path does not exist",
                Some(alias),
                false,
            ),
            StatusCode::PermissionDenied => broker_err(
                "REMOTE_PERMISSION_DENIED",
                "remote permission denied",
                Some(alias),
                false,
            ),
            StatusCode::OpUnsupported => broker_err(
                "SFTP_UNSUPPORTED",
                "remote SFTP operation is not supported",
                Some(alias),
                false,
            ),
            StatusCode::Failure => broker_err(
                "SFTP_FAILURE",
                "remote file operation failed",
                Some(alias),
                false,
            ),
            _ => broker_err("SFTP_ERROR", "remote SFTP error", Some(alias), false),
        },
        _ => broker_err(
            "SFTP_ERROR",
            "remote SFTP transport error",
            Some(alias),
            true,
        ),
    }
}

fn read_local_chunk(file: &mut std::fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match file.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

// ---------------------------------------------------------------------------
// Public Tool Broker Operations (CONTRACT.md Section 4)
// ---------------------------------------------------------------------------

fn live_peer_immutable_id(peer: &LocalPeerInfo) -> &str {
    peer.agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| peer.node_id.trim())
}

fn live_peer_identifiers<'a>(peer: &'a LocalPeerInfo) -> Vec<&'a str> {
    let mut ids = Vec::with_capacity(3);
    let name = peer.name.trim();
    if !name.is_empty() {
        ids.push(name);
    }
    if let Some(aid) = peer.agent_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        ids.push(aid);
    }
    let nid = peer.node_id.trim();
    if !nid.is_empty() && !ids.iter().any(|existing| existing.eq_ignore_ascii_case(nid)) {
        ids.push(nid);
    }
    ids
}

fn is_safe_projected_alias(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw != "."
        && raw != ".."
        && !raw.starts_with('-')
        && raw.parse::<IpAddr>().is_err()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn live_peer_display_alias(peer: &LocalPeerInfo) -> String {
    let trimmed = peer.name.trim();
    if is_safe_projected_alias(trimmed) {
        return trimmed.to_string();
    }
    let id_clean: String = live_peer_immutable_id(peer)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if !id_clean.is_empty() && !id_clean.starts_with('-') && id_clean != "." && id_clean != ".." {
        id_clean
    } else {
        "peer".to_string()
    }
}

fn resolve_status_tenant_for_org(status: &LocalNodeStatus, peer_org: &str) -> String {
    let org_trimmed = peer_org.trim();
    if !org_trimmed.is_empty()
        && let Some(org_entry) = status.orgs.iter().find(|o| o.label == org_trimmed)
        && let Some(tid) = org_entry
            .tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return tid.to_string();
    }
    status
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string()
}

fn static_pin_matches_live_peer(pinned: &RegisteredMeshPeer, live: &LocalPeerInfo) -> bool {
    let reg_id = pinned.agent_id.trim();
    if reg_id.is_empty() {
        return false;
    }
    let id_matches = live
        .agent_id
        .as_deref()
        .is_some_and(|id| id.trim().eq_ignore_ascii_case(reg_id))
        || (!live.node_id.trim().is_empty() && live.node_id.trim().eq_ignore_ascii_case(reg_id));
    if !id_matches {
        return false;
    }
    if let Some(ref want_org) = pinned.org {
        if live.org != *want_org {
            return false;
        }
    }
    true
}

fn find_static_pin_for_live_peer<'a>(
    policy: &'a SessionToolPolicy,
    live: &LocalPeerInfo,
) -> Option<&'a RegisteredMeshPeer> {
    policy
        .active_peers
        .values()
        .find(|p| static_pin_matches_live_peer(p, live))
}

fn resolve_auto_live_peer<'a>(
    policy: &SessionToolPolicy,
    status: &LocalNodeStatus,
    self_ids: &SelfIdentities,
    peers: &'a [LocalPeerInfo],
    target: &str,
) -> Result<(RegisteredMeshPeer, &'a LocalPeerInfo), BrokerErrorPayload> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(broker_err(
            "TARGET_NOT_ALLOWED",
            "target is empty or not allowed in this session",
            None,
            false,
        ));
    }

    if policy.is_peer_denied(trimmed, trimmed) {
        return Err(broker_err(
            "TARGET_NOT_ALLOWED",
            "target is denied by session tool policy",
            None,
            false,
        ));
    }

    if self_ids.contains_id(trimmed)
        || (!status.name.trim().is_empty() && trimmed.eq_ignore_ascii_case(status.name.trim()))
    {
        return Err(broker_err(
            "SELF_TARGET_FORBIDDEN",
            "target resolves to the local host and is forbidden",
            None,
            false,
        ));
    }

    let mut matched: Option<&'a LocalPeerInfo> = None;
    for peer in peers {
        let ids = live_peer_identifiers(peer);
        if !ids.iter().any(|id| id.eq_ignore_ascii_case(trimmed)) {
            continue;
        }
        if matched.is_some() {
            return Err(broker_err(
                "TARGET_AMBIGUOUS",
                "target matched multiple MeshHarbor peers; specify unique agent_id or pin org in tools.toml",
                None,
                false,
            ));
        }
        matched = Some(peer);
    }

    let Some(live) = matched else {
        return Err(broker_err(
            "TARGET_NOT_FOUND",
            "target is not currently visible in the mesh",
            None,
            true,
        ));
    };

    if self_ids.matches_peer(live) {
        return Err(broker_err(
            "SELF_TARGET_FORBIDDEN",
            "target resolves to the local host and is forbidden",
            None,
            false,
        ));
    }

    let live_id = live_peer_immutable_id(live);
    if live_id.is_empty() {
        return Err(broker_err(
            "TARGET_NOT_FOUND",
            "target has no immutable agent identity",
            None,
            false,
        ));
    }
    // Keep presentation label strictly separate from authoritative authorization identifiers.
    let display_alias = live_peer_display_alias(live);
    let auth_ids = live_peer_identifiers(live);

    // Enforce denylist across ALL authoritative live identifiers (display name, agent_id, node_id)
    // so `denied_peers` can never be bypassed by switching identifier forms.
    if policy.is_peer_denied_any(&auth_ids) {
        return Err(broker_err(
            "TARGET_NOT_ALLOWED",
            "target is denied by session tool policy",
            None,
            false,
        ));
    }

    // If a static pin owns this live peer (matched by agent_id OR node_id AND org), enforce
    // the static pin's host key pin, allowed_users, and restricted operations.
    if let Some(pinned) = find_static_pin_for_live_peer(policy, live) {
        let mut pin_ids = auth_ids.clone();
        pin_ids.push(pinned.alias.trim());
        pin_ids.push(pinned.agent_id.trim());
        if policy.is_peer_denied_any(&pin_ids) {
            return Err(broker_err(
                "TARGET_NOT_ALLOWED",
                "target is denied by session tool policy",
                None,
                false,
            ));
        }
        verify_peer_tenant(status, &live.org, pinned)?;
        return Ok((pinned.clone(), live));
    }

    let tenant_id = resolve_status_tenant_for_org(status, &live.org);
    let org = {
        let o = live.org.trim();
        (!o.is_empty()).then(|| o.to_string())
    };
    let Some(synth) =
        policy.synthesize_auto_peer_with_ids(&display_alias, &tenant_id, live_id, org, &auth_ids)
    else {
        return Err(broker_err(
            "TARGET_NOT_ALLOWED",
            "target is not allowed in this session",
            None,
            false,
        ));
    };
    Ok((synth, live))
}

async fn resolve_live_authorized_peer_with_socket(
    policy: &SessionToolPolicy,
    target: &str,
    op: MeshOp,
    socket_override: Option<&Path>,
) -> Result<RegisteredMeshPeer, BrokerErrorPayload> {
    if policy.mode == crate::tool_policy::ToolsMode::Off {
        return Err(broker_err(
            "TOOLS_DISABLED",
            "tool broker is disabled for this session",
            None,
            false,
        ));
    }
    if let Some(pinned) = policy.resolve_peer(target) {
        policy
            .check_op(pinned, op)
            .map_err(|e| policy_err(e, Some(&pinned.alias)))?;
        return Ok(pinned.clone());
    }
    if policy.meshharbor_auto.is_none() {
        return Err(broker_err(
            "TARGET_NOT_ALLOWED",
            "target is not registered or not allowed in this session",
            None,
            false,
        ));
    }

    // Fail fast on globally denied operations or denied peer selectors before touching LocalAPI.
    if policy.is_peer_denied(target, target) {
        return Err(broker_err(
            "TARGET_NOT_ALLOWED",
            "target is denied by session tool policy",
            None,
            false,
        ));
    }
    if !policy.is_global_op_allowed(op) {
        return Err(broker_err(
            if matches!(op, MeshOp::CpUpload | MeshOp::CpDownload) && !policy.cp_workspace_allowed {
                "CP_WORKSPACE_DISABLED"
            } else {
                "OPERATION_DENIED"
            },
            format!("operation `{}` is not permitted in this session", op.as_str()),
            None,
            false,
        ));
    }

    let mut client = LocalApiClient::connect(socket_override)
        .await
        .map_err(|e| e.into_broker_error(None))?;
    let status = client
        .status()
        .await
        .map_err(|e| e.into_broker_error(None))?;
    let peers = client
        .peers()
        .await
        .map_err(|e| e.into_broker_error(None))?;
    let self_ids = SelfIdentities::from_status(&status);

    let (peer, _) = resolve_auto_live_peer(policy, &status, &self_ids, &peers, target)?;
    policy
        .check_op(&peer, op)
        .map_err(|e| policy_err(e, Some(&peer.alias)))?;
    Ok(peer)
}

pub async fn resolve_live_authorized_peer(
    policy: &SessionToolPolicy,
    target: &str,
    op: MeshOp,
) -> Result<RegisteredMeshPeer, BrokerErrorPayload> {
    resolve_live_authorized_peer_with_socket(policy, target, op, None).await
}

fn selector_resolves_to_dynamic_peer(
    policy: &SessionToolPolicy,
    status: &LocalNodeStatus,
    self_ids: &SelfIdentities,
    peers: &[LocalPeerInfo],
    candidate: &str,
    expected_live_id: &str,
    expected_org: &str,
) -> bool {
    if !is_safe_projected_alias(candidate) {
        return false;
    }
    // Never project a selector that static resolution (`policy.resolve_peer`) would hijack
    // by matching a static pin alias OR a static pin's `agent_id`.
    if policy.resolve_peer(candidate).is_some() {
        return false;
    }
    match resolve_auto_live_peer(policy, status, self_ids, peers, candidate) {
        Ok((resolved, live)) => {
            resolved.host_key_sha256.trim().is_empty()
                && live_peer_immutable_id(live).eq_ignore_ascii_case(expected_live_id)
                && live.org == expected_org
        }
        Err(_) => false,
    }
}

fn collect_authorized_peer_views(
    policy: &SessionToolPolicy,
    status: &LocalNodeStatus,
    self_ids: &SelfIdentities,
    peers: &[LocalPeerInfo],
) -> Vec<(String, bool, &'static str, Option<u32>, Vec<&'static str>)> {
    let mut rows = Vec::new();
    let mut claimed_live_indices: HashSet<usize> = HashSet::new();

    for registered in policy.active_peers.values() {
        if policy.is_peer_denied(&registered.alias, &registered.agent_id) {
            continue;
        }
        let (online, connection, rtt_ms) =
            match resolve_registered_live_peer(status, self_ids, peers, registered) {
                Ok(live) => {
                    let mut all_ids = live_peer_identifiers(live);
                    all_ids.push(registered.alias.trim());
                    all_ids.push(registered.agent_id.trim());
                    if let Some(idx) = peers.iter().position(|p| std::ptr::eq(p, live)) {
                        claimed_live_indices.insert(idx);
                    }
                    if policy.is_peer_denied_any(&all_ids) {
                        continue;
                    }
                    (
                        live.online,
                        sanitize_connection_type(&live.connection),
                        live.rtt_ms,
                    )
                }
                Err(err)
                    if err.code == "SELF_TARGET_FORBIDDEN" || err.code == "TENANT_MISMATCH" =>
                {
                    // Never expose a self-target or cross-tenant static entry as an authorized peer.
                    continue;
                }
                Err(_) => (false, "offline", None),
            };
        rows.push((
            registered.alias.clone(),
            online,
            connection,
            rtt_ms,
            effective_peer_ops(policy, registered),
        ));
    }

    if policy.meshharbor_auto.is_some() {
        let mut seen_dynamic_keys: HashSet<(String, String)> = HashSet::new();
        for (idx, live) in peers.iter().enumerate() {
            if claimed_live_indices.contains(&idx) || self_ids.matches_peer(live) {
                continue;
            }
            let live_id = live_peer_immutable_id(live);
            if live_id.is_empty() {
                continue;
            }
            if find_static_pin_for_live_peer(policy, live).is_some() {
                continue;
            }
            let dedup_key = (
                live_id.to_ascii_lowercase(),
                live.org.trim().to_ascii_lowercase(),
            );
            if !seen_dynamic_keys.insert(dedup_key) {
                continue;
            }
            let auth_ids = live_peer_identifiers(live);
            if policy.is_peer_denied_any(&auth_ids) {
                continue;
            }
            // Choose a projected selector that is verified through the ACTUAL resolver to
            // resolve uniquely back to THIS exact `(live_id, live.org)` peer (preventing
            // wrong-target resolution from duplicate names, static aliases, or static agent_ids).
            // Suppress the entry fail-closed if no safe unambiguous selector exists.
            let display_candidate = live_peer_display_alias(live);
            let node_candidate = live.node_id.trim();
            let projected_alias = if selector_resolves_to_dynamic_peer(
                policy,
                status,
                self_ids,
                peers,
                &display_candidate,
                live_id,
                &live.org,
            ) {
                display_candidate
            } else if selector_resolves_to_dynamic_peer(
                policy,
                status,
                self_ids,
                peers,
                live_id,
                live_id,
                &live.org,
            ) {
                live_id.to_string()
            } else if selector_resolves_to_dynamic_peer(
                policy,
                status,
                self_ids,
                peers,
                node_candidate,
                live_id,
                &live.org,
            ) {
                node_candidate.to_string()
            } else {
                continue;
            };
            let tenant_id = resolve_status_tenant_for_org(status, &live.org);
            let org = {
                let o = live.org.trim();
                (!o.is_empty()).then(|| o.to_string())
            };
            let Some(synth) = policy.synthesize_auto_peer_with_ids(
                &projected_alias,
                &tenant_id,
                live_id,
                org,
                &auth_ids,
            ) else {
                continue;
            };
            rows.push((
                synth.alias.clone(),
                live.online,
                sanitize_connection_type(&live.connection),
                live.rtt_ms,
                effective_peer_ops(policy, &synth),
            ));
        }
    }

    rows
}

async fn handle_mesh_status_with_socket(
    policy: &SessionToolPolicy,
    socket_override: Option<&Path>,
) -> Result<serde_json::Value, BrokerErrorPayload> {
    let mut client = LocalApiClient::connect(socket_override)
        .await
        .map_err(|e| e.into_broker_error(None))?;
    let status = client
        .status()
        .await
        .map_err(|e| e.into_broker_error(None))?;
    let peers = client
        .peers()
        .await
        .map_err(|e| e.into_broker_error(None))?;

    let self_ids = SelfIdentities::from_status(&status);
    let org_count = if status.orgs.is_empty() {
        usize::from(status.connected || !status.node_id.trim().is_empty())
    } else {
        status.orgs.len()
    };

    let views = collect_authorized_peer_views(policy, &status, &self_ids, &peers);
    let authorized_peers_count = views.len();
    let authorized_peers_online = views.iter().filter(|(_, online, _, _, _)| *online).count();

    Ok(serde_json::json!({
        "connected": status.connected,
        "mode": sanitize_daemon_mode(&status.mode),
        "org_count": org_count,
        "authorized_peers_count": authorized_peers_count,
        "authorized_peers_online": authorized_peers_online,
    }))
}

pub async fn handle_mesh_status(
    policy: &SessionToolPolicy,
) -> Result<serde_json::Value, BrokerErrorPayload> {
    handle_mesh_status_with_socket(policy, None).await
}

async fn handle_mesh_peers_with_socket(
    policy: &SessionToolPolicy,
    socket_override: Option<&Path>,
) -> Result<serde_json::Value, BrokerErrorPayload> {
    let mut client = LocalApiClient::connect(socket_override)
        .await
        .map_err(|e| e.into_broker_error(None))?;
    let status = client
        .status()
        .await
        .map_err(|e| e.into_broker_error(None))?;
    let peers = client
        .peers()
        .await
        .map_err(|e| e.into_broker_error(None))?;

    let self_ids = SelfIdentities::from_status(&status);
    let views = collect_authorized_peer_views(policy, &status, &self_ids, &peers);
    let projected = views
        .into_iter()
        .map(|(alias, online, connection, rtt_ms, operations)| {
            serde_json::json!({
                "alias": alias,
                "online": online,
                "connection": connection,
                "rtt_ms": rtt_ms,
                "operations": operations,
            })
        })
        .collect();

    Ok(serde_json::Value::Array(projected))
}

pub async fn handle_mesh_peers(
    policy: &SessionToolPolicy,
) -> Result<serde_json::Value, BrokerErrorPayload> {
    handle_mesh_peers_with_socket(policy, None).await
}

async fn handle_mesh_describe_with_socket(
    policy: &SessionToolPolicy,
    target: &str,
    socket_override: Option<&Path>,
) -> Result<serde_json::Value, BrokerErrorPayload> {
    if !policy.is_global_op_allowed(MeshOp::Describe) {
        return Err(broker_err(
            "OPERATION_DENIED",
            "operation `describe` is not permitted in this session",
            None,
            false,
        ));
    }
    let mut client = LocalApiClient::connect(socket_override)
        .await
        .map_err(|e| e.into_broker_error(None))?;
    let status = client
        .status()
        .await
        .map_err(|e| e.into_broker_error(None))?;
    let peers = client
        .peers()
        .await
        .map_err(|e| e.into_broker_error(None))?;
    let self_ids = SelfIdentities::from_status(&status);

    let (peer, live_opt) = if let Some(pinned) = policy.resolve_peer(target) {
        policy
            .check_op(pinned, MeshOp::Describe)
            .map_err(|e| policy_err(e, Some(&pinned.alias)))?;
        let live_opt = match resolve_registered_live_peer(&status, &self_ids, &peers, pinned) {
            Ok(live) => {
                let mut all_ids = live_peer_identifiers(live);
                all_ids.push(pinned.alias.trim());
                all_ids.push(pinned.agent_id.trim());
                if policy.is_peer_denied_any(&all_ids) {
                    return Err(broker_err(
                        "TARGET_NOT_ALLOWED",
                        "target is denied by session tool policy",
                        None,
                        false,
                    ));
                }
                Some(live)
            }
            Err(err) if err.code == "SELF_TARGET_FORBIDDEN" || err.code == "TENANT_MISMATCH" => {
                return Err(err);
            }
            Err(_) => None,
        };
        (pinned.clone(), live_opt)
    } else if policy.meshharbor_auto.is_some() {
        let (dyn_peer, live) = resolve_auto_live_peer(policy, &status, &self_ids, &peers, target)?;
        policy
            .check_op(&dyn_peer, MeshOp::Describe)
            .map_err(|e| policy_err(e, Some(&dyn_peer.alias)))?;
        (dyn_peer, Some(live))
    } else {
        return Err(broker_err(
            "TARGET_NOT_AUTHORIZED",
            "target is not in the authorized peer allowlist",
            None,
            false,
        ));
    };

    let (online, connection, rtt_ms) = match live_opt {
        Some(live) => (
            live.online,
            sanitize_connection_type(&live.connection),
            live.rtt_ms,
        ),
        None => (false, "offline", None),
    };

    let operations = effective_peer_ops(policy, &peer);
    let allow_pty = policy.check_op(&peer, MeshOp::SshPty).is_ok();

    Ok(serde_json::json!({
        "alias": peer.alias,
        "online": online,
        "connection": connection,
        "rtt_ms": rtt_ms,
        "operations": operations,
        "allow_pty": allow_pty,
        "max_session_seconds": peer.max_session_seconds,
        "idle_timeout_seconds": peer.idle_timeout_seconds,
        "max_file_bytes": peer.max_file_bytes,
    }))
}

pub async fn handle_mesh_describe(
    policy: &SessionToolPolicy,
    target: &str,
) -> Result<serde_json::Value, BrokerErrorPayload> {
    handle_mesh_describe_with_socket(policy, target, None).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_mesh_ssh_exec_with_socket(
    policy: &SessionToolPolicy,
    peer: &RegisteredMeshPeer,
    ssh_user: &str,
    command: &str,
    timeout_secs: u64,
    mut client_rx: mpsc::Receiver<ToolClientFrame>,
    server_tx: mpsc::Sender<ToolServerFrame>,
    mut cancel_rx: watch::Receiver<CancelReason>,
    setup_ready: Arc<AtomicBool>,
    socket_override: Option<&Path>,
) -> RemoteExitOutcome {
    let initial_cancel = *cancel_rx.borrow();
    if initial_cancel != CancelReason::None {
        return cancel_to_exit_outcome(initial_cancel);
    }

    if let Err(err) = policy.check_op(peer, MeshOp::SshExec) {
        return emit_setup_error(&server_tx, policy_err(err, Some(&peer.alias))).await;
    }

    let hard_secs = timeout_secs.clamp(1, peer.max_session_seconds.max(1));
    let idle_secs = peer.idle_timeout_seconds.max(1);
    let hard_deadline = tokio::time::Instant::now() + Duration::from_secs(hard_secs);

    let handle = tokio::select! {
        biased;
        reason = wait_cancelled(&mut cancel_rx) => {
            return cancel_to_exit_outcome(reason);
        }
        _ = tokio::time::sleep_until(hard_deadline) => {
            return RemoteExitOutcome::TimedOut;
        }
        res = establish_ssh_session_with_socket(Some(policy), peer, ssh_user, hard_secs, socket_override) => {
            match res {
                Ok(h) => h,
                Err(err) => return emit_setup_error(&server_tx, err).await,
            }
        }
    };

    let mut channel = match tokio::select! {
        biased;
        reason = wait_cancelled(&mut cancel_rx) => {
            disconnect_handle_bounded(handle).await;
            return cancel_to_exit_outcome(reason);
        }
        _ = tokio::time::sleep_until(hard_deadline) => {
            disconnect_handle_bounded(handle).await;
            return RemoteExitOutcome::TimedOut;
        }
        res = handle.channel_open_session() => res,
    } {
        Ok(ch) => ch,
        Err(_) => {
            disconnect_handle_bounded(handle).await;
            return emit_setup_error(
                &server_tx,
                broker_err(
                    "SSH_CHANNEL_FAILED",
                    "failed to open SSH session channel",
                    Some(&peer.alias),
                    true,
                ),
            )
            .await;
        }
    };

    // Check cancellation immediately BEFORE submitting remote exec.
    let pre_exec_cancel = *cancel_rx.borrow();
    if pre_exec_cancel != CancelReason::None {
        let _ = channel.close().await;
        disconnect_handle_bounded(handle).await;
        return cancel_to_exit_outcome(pre_exec_cancel);
    }

    // NEVER call channel.set_env(...) — ZERO SendEnv!
    let exec_res = tokio::select! {
        biased;
        reason = wait_cancelled(&mut cancel_rx) => {
            let _ = channel.close().await;
            disconnect_handle_bounded(handle).await;
            return cancel_to_exit_outcome(reason);
        }
        _ = tokio::time::sleep_until(hard_deadline) => {
            let _ = channel.close().await;
            disconnect_handle_bounded(handle).await;
            return RemoteExitOutcome::TimedOut;
        }
        res = channel.exec(true, command.as_bytes().to_vec()) => res,
    };
    if exec_res.is_err() {
        let _ = channel.close().await;
        disconnect_handle_bounded(handle).await;
        return emit_setup_error(
            &server_tx,
            broker_err(
                "SSH_EXEC_FAILED",
                "failed to start remote command on SSH channel",
                Some(&peer.alias),
                true,
            ),
        )
        .await;
    }

    setup_ready.store(true, Ordering::Release);
    match send_server_frame(
        &server_tx,
        ToolServerFrame::Ready,
        &mut cancel_rx,
        hard_deadline,
    )
    .await
    {
        SendFrameOutcome::Sent => {}
        SendFrameOutcome::ClientGone => {
            let _ = channel.close().await;
            disconnect_handle_bounded(handle).await;
            return RemoteExitOutcome::Cancelled;
        }
        SendFrameOutcome::Cancelled(reason) => {
            close_and_drain(&mut channel, &server_tx).await;
            disconnect_handle_bounded(handle).await;
            return cancel_to_exit_outcome(reason);
        }
        SendFrameOutcome::TimedOut => {
            close_and_drain(&mut channel, &server_tx).await;
            disconnect_handle_bounded(handle).await;
            return RemoteExitOutcome::TimedOut;
        }
    }

    let hard_sleep = tokio::time::sleep_until(hard_deadline);
    tokio::pin!(hard_sleep);
    let idle_sleep = tokio::time::sleep(Duration::from_secs(idle_secs));
    tokio::pin!(idle_sleep);

    let mut exit_outcome: Option<RemoteExitOutcome> = None;
    let mut exec_rejected = false;
    let mut exec_accepted = false;
    let mut client_closed = false;

    loop {
        tokio::select! {
            biased;
            reason = wait_cancelled(&mut cancel_rx) => {
                close_and_drain(&mut channel, &server_tx).await;
                disconnect_handle_bounded(handle).await;
                return cancel_to_exit_outcome(reason);
            }
            _ = &mut hard_sleep => {
                close_and_drain(&mut channel, &server_tx).await;
                disconnect_handle_bounded(handle).await;
                return RemoteExitOutcome::TimedOut;
            }
            _ = &mut idle_sleep => {
                close_and_drain(&mut channel, &server_tx).await;
                disconnect_handle_bounded(handle).await;
                return RemoteExitOutcome::TimedOut;
            }
            frame = client_rx.recv(), if !client_closed => {
                match frame {
                    Some(ToolClientFrame::Stdin { data_b64 }) => {
                        match BASE64_STANDARD.decode(&data_b64) {
                            Ok(bytes) => {
                                if !bytes.is_empty() {
                                    idle_sleep
                                        .as_mut()
                                        .reset(tokio::time::Instant::now() + Duration::from_secs(idle_secs));
                                    let _ = channel.data(&bytes[..]).await;
                                }
                            }
                            Err(_) => {
                                close_and_drain(&mut channel, &server_tx).await;
                                disconnect_handle_bounded(handle).await;
                                return emit_setup_error(
                                    &server_tx,
                                    broker_err(
                                        "INVALID_STDIN_ENCODING",
                                        "client stdin frame contained invalid base64",
                                        Some(&peer.alias),
                                        false,
                                    ),
                                )
                                .await;
                            }
                        }
                    }
                    Some(ToolClientFrame::StdinEof) => {
                        let _ = channel.eof().await;
                    }
                    Some(ToolClientFrame::Resize { .. }) => {}
                    Some(ToolClientFrame::Cancel) => {
                        close_and_drain(&mut channel, &server_tx).await;
                        disconnect_handle_bounded(handle).await;
                        return RemoteExitOutcome::Cancelled;
                    }
                    None => {
                        client_closed = true;
                        let _ = channel.eof().await;
                        if server_tx.is_closed() {
                            close_and_drain(&mut channel, &server_tx).await;
                            disconnect_handle_bounded(handle).await;
                            return RemoteExitOutcome::Cancelled;
                        }
                    }
                }
            }
            msg = channel.wait() => {
                match msg {
                    Some(russh::ChannelMsg::Data { data }) => {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_secs(idle_secs));
                        if !data.is_empty() {
                            let frame = ToolServerFrame::Stdout {
                                data_b64: BASE64_STANDARD.encode(&data),
                            };
                            match send_server_frame(&server_tx, frame, &mut cancel_rx, hard_deadline).await {
                                SendFrameOutcome::Sent => {}
                                SendFrameOutcome::ClientGone => {
                                    let _ = channel.close().await;
                                    disconnect_handle_bounded(handle).await;
                                    return RemoteExitOutcome::Cancelled;
                                }
                                SendFrameOutcome::Cancelled(reason) => {
                                    close_and_drain(&mut channel, &server_tx).await;
                                    disconnect_handle_bounded(handle).await;
                                    return cancel_to_exit_outcome(reason);
                                }
                                SendFrameOutcome::TimedOut => {
                                    close_and_drain(&mut channel, &server_tx).await;
                                    disconnect_handle_bounded(handle).await;
                                    return RemoteExitOutcome::TimedOut;
                                }
                            }
                        }
                    }
                    Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_secs(idle_secs));
                        if !data.is_empty() {
                            let frame = ToolServerFrame::Stderr {
                                data_b64: BASE64_STANDARD.encode(&data),
                            };
                            match send_server_frame(&server_tx, frame, &mut cancel_rx, hard_deadline).await {
                                SendFrameOutcome::Sent => {}
                                SendFrameOutcome::ClientGone => {
                                    let _ = channel.close().await;
                                    disconnect_handle_bounded(handle).await;
                                    return RemoteExitOutcome::Cancelled;
                                }
                                SendFrameOutcome::Cancelled(reason) => {
                                    close_and_drain(&mut channel, &server_tx).await;
                                    disconnect_handle_bounded(handle).await;
                                    return cancel_to_exit_outcome(reason);
                                }
                                SendFrameOutcome::TimedOut => {
                                    close_and_drain(&mut channel, &server_tx).await;
                                    disconnect_handle_bounded(handle).await;
                                    return RemoteExitOutcome::TimedOut;
                                }
                            }
                        }
                    }
                    Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                        exit_outcome = Some(RemoteExitOutcome::RemoteExit { code: exit_status });
                    }
                    Some(russh::ChannelMsg::ExitSignal { signal_name, .. }) => {
                        exit_outcome = Some(RemoteExitOutcome::RemoteSignal {
                            signal: ssh_sig_name(&signal_name),
                        });
                    }
                    Some(russh::ChannelMsg::Success) => {
                        exec_accepted = true;
                    }
                    Some(russh::ChannelMsg::Failure) => {
                        if !exec_accepted {
                            exec_rejected = true;
                            break;
                        }
                    }
                    Some(russh::ChannelMsg::Close) | None => break,
                    Some(_) => {}
                }
            }
        }
    }

    disconnect_handle_bounded(handle).await;

    if let Some(outcome) = exit_outcome {
        outcome
    } else if exec_rejected {
        RemoteExitOutcome::RemoteOutcomeUnknown {
            reason: "remote target rejected exec request".into(),
        }
    } else {
        RemoteExitOutcome::RemoteOutcomeUnknown {
            reason: "remote channel closed without exit status".into(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_mesh_ssh_exec(
    policy: &SessionToolPolicy,
    peer: &RegisteredMeshPeer,
    ssh_user: &str,
    command: &str,
    timeout_secs: u64,
    client_rx: tokio::sync::mpsc::Receiver<ToolClientFrame>,
    server_tx: tokio::sync::mpsc::Sender<ToolServerFrame>,
    cancel_rx: tokio::sync::watch::Receiver<CancelReason>,
    setup_ready: Arc<AtomicBool>,
) -> RemoteExitOutcome {
    handle_mesh_ssh_exec_with_socket(
        policy,
        peer,
        ssh_user,
        command,
        timeout_secs,
        client_rx,
        server_tx,
        cancel_rx,
        setup_ready,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_mesh_ssh_pty_with_socket(
    policy: &SessionToolPolicy,
    peer: &RegisteredMeshPeer,
    ssh_user: &str,
    term: &str,
    cols: u32,
    rows: u32,
    timeout_secs: u64,
    mut client_rx: mpsc::Receiver<ToolClientFrame>,
    server_tx: mpsc::Sender<ToolServerFrame>,
    mut cancel_rx: watch::Receiver<CancelReason>,
    setup_ready: Arc<AtomicBool>,
    socket_override: Option<&Path>,
) -> RemoteExitOutcome {
    let initial_cancel = *cancel_rx.borrow();
    if initial_cancel != CancelReason::None {
        return cancel_to_exit_outcome(initial_cancel);
    }

    if let Err(err) = policy.check_op(peer, MeshOp::SshPty) {
        return emit_setup_error(&server_tx, policy_err(err, Some(&peer.alias))).await;
    }

    let safe_term = sanitize_term(term);
    let clamped_cols = cols.clamp(1, 1000);
    let clamped_rows = rows.clamp(1, 500);
    let hard_secs = timeout_secs.clamp(1, peer.max_session_seconds.max(1));
    let idle_secs = peer.idle_timeout_seconds.max(1);
    let hard_deadline = tokio::time::Instant::now() + Duration::from_secs(hard_secs);

    let handle = tokio::select! {
        biased;
        reason = wait_cancelled(&mut cancel_rx) => {
            return cancel_to_exit_outcome(reason);
        }
        _ = tokio::time::sleep_until(hard_deadline) => {
            return RemoteExitOutcome::TimedOut;
        }
        res = establish_ssh_session_with_socket(Some(policy), peer, ssh_user, hard_secs, socket_override) => {
            match res {
                Ok(h) => h,
                Err(err) => return emit_setup_error(&server_tx, err).await,
            }
        }
    };

    let mut channel = match tokio::select! {
        biased;
        reason = wait_cancelled(&mut cancel_rx) => {
            disconnect_handle_bounded(handle).await;
            return cancel_to_exit_outcome(reason);
        }
        _ = tokio::time::sleep_until(hard_deadline) => {
            disconnect_handle_bounded(handle).await;
            return RemoteExitOutcome::TimedOut;
        }
        res = handle.channel_open_session() => res,
    } {
        Ok(ch) => ch,
        Err(_) => {
            disconnect_handle_bounded(handle).await;
            return emit_setup_error(
                &server_tx,
                broker_err(
                    "SSH_CHANNEL_FAILED",
                    "failed to open SSH PTY session channel",
                    Some(&peer.alias),
                    true,
                ),
            )
            .await;
        }
    };

    // Check cancellation immediately BEFORE requesting remote PTY.
    let pre_pty_cancel = *cancel_rx.borrow();
    if pre_pty_cancel != CancelReason::None {
        let _ = channel.close().await;
        disconnect_handle_bounded(handle).await;
        return cancel_to_exit_outcome(pre_pty_cancel);
    }

    // NEVER call channel.set_env(...) — ZERO SendEnv!
    let pty_res = tokio::select! {
        biased;
        reason = wait_cancelled(&mut cancel_rx) => {
            let _ = channel.close().await;
            disconnect_handle_bounded(handle).await;
            return cancel_to_exit_outcome(reason);
        }
        _ = tokio::time::sleep_until(hard_deadline) => {
            let _ = channel.close().await;
            disconnect_handle_bounded(handle).await;
            return RemoteExitOutcome::TimedOut;
        }
        res = channel.request_pty(true, &safe_term, clamped_cols, clamped_rows, 0, 0, &[]) => res,
    };
    if pty_res.is_err() {
        let _ = channel.close().await;
        disconnect_handle_bounded(handle).await;
        return emit_setup_error(
            &server_tx,
            broker_err(
                "SSH_PTY_FAILED",
                "failed to allocate remote PTY",
                Some(&peer.alias),
                true,
            ),
        )
        .await;
    }

    // Check cancellation immediately BEFORE starting remote shell.
    let pre_shell_cancel = *cancel_rx.borrow();
    if pre_shell_cancel != CancelReason::None {
        let _ = channel.close().await;
        disconnect_handle_bounded(handle).await;
        return cancel_to_exit_outcome(pre_shell_cancel);
    }

    let shell_res = tokio::select! {
        biased;
        reason = wait_cancelled(&mut cancel_rx) => {
            let _ = channel.close().await;
            disconnect_handle_bounded(handle).await;
            return cancel_to_exit_outcome(reason);
        }
        _ = tokio::time::sleep_until(hard_deadline) => {
            let _ = channel.close().await;
            disconnect_handle_bounded(handle).await;
            return RemoteExitOutcome::TimedOut;
        }
        res = channel.request_shell(true) => res,
    };
    if shell_res.is_err() {
        let _ = channel.close().await;
        disconnect_handle_bounded(handle).await;
        return emit_setup_error(
            &server_tx,
            broker_err(
                "SSH_SHELL_FAILED",
                "failed to start remote shell",
                Some(&peer.alias),
                true,
            ),
        )
        .await;
    }

    setup_ready.store(true, Ordering::Release);
    match send_server_frame(
        &server_tx,
        ToolServerFrame::Ready,
        &mut cancel_rx,
        hard_deadline,
    )
    .await
    {
        SendFrameOutcome::Sent => {}
        SendFrameOutcome::ClientGone => {
            let _ = channel.close().await;
            disconnect_handle_bounded(handle).await;
            return RemoteExitOutcome::Cancelled;
        }
        SendFrameOutcome::Cancelled(reason) => {
            close_and_drain(&mut channel, &server_tx).await;
            disconnect_handle_bounded(handle).await;
            return cancel_to_exit_outcome(reason);
        }
        SendFrameOutcome::TimedOut => {
            close_and_drain(&mut channel, &server_tx).await;
            disconnect_handle_bounded(handle).await;
            return RemoteExitOutcome::TimedOut;
        }
    }

    let hard_sleep = tokio::time::sleep_until(hard_deadline);
    tokio::pin!(hard_sleep);
    let idle_sleep = tokio::time::sleep(Duration::from_secs(idle_secs));
    tokio::pin!(idle_sleep);

    let mut exit_outcome: Option<RemoteExitOutcome> = None;
    let mut pty_requests_confirmed: u8 = 0;
    let mut pty_rejected = false;
    let mut client_closed = false;

    loop {
        tokio::select! {
            biased;
            reason = wait_cancelled(&mut cancel_rx) => {
                close_and_drain(&mut channel, &server_tx).await;
                disconnect_handle_bounded(handle).await;
                return cancel_to_exit_outcome(reason);
            }
            _ = &mut hard_sleep => {
                close_and_drain(&mut channel, &server_tx).await;
                disconnect_handle_bounded(handle).await;
                return RemoteExitOutcome::TimedOut;
            }
            _ = &mut idle_sleep => {
                close_and_drain(&mut channel, &server_tx).await;
                disconnect_handle_bounded(handle).await;
                return RemoteExitOutcome::TimedOut;
            }
            frame = client_rx.recv(), if !client_closed => {
                match frame {
                    Some(ToolClientFrame::Stdin { data_b64 }) => {
                        match BASE64_STANDARD.decode(&data_b64) {
                            Ok(bytes) => {
                                if !bytes.is_empty() {
                                    idle_sleep
                                        .as_mut()
                                        .reset(tokio::time::Instant::now() + Duration::from_secs(idle_secs));
                                    let _ = channel.data(&bytes[..]).await;
                                }
                            }
                            Err(_) => {
                                close_and_drain(&mut channel, &server_tx).await;
                                disconnect_handle_bounded(handle).await;
                                return emit_setup_error(
                                    &server_tx,
                                    broker_err(
                                        "INVALID_STDIN_ENCODING",
                                        "client stdin frame contained invalid base64",
                                        Some(&peer.alias),
                                        false,
                                    ),
                                )
                                .await;
                            }
                        }
                    }
                    Some(ToolClientFrame::StdinEof) => {
                        let _ = channel.eof().await;
                    }
                    Some(ToolClientFrame::Resize { cols: c, rows: r }) => {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_secs(idle_secs));
                        let _ = channel
                            .window_change(c.clamp(1, 1000), r.clamp(1, 500), 0, 0)
                            .await;
                    }
                    Some(ToolClientFrame::Cancel) => {
                        close_and_drain(&mut channel, &server_tx).await;
                        disconnect_handle_bounded(handle).await;
                        return RemoteExitOutcome::Cancelled;
                    }
                    None => {
                        client_closed = true;
                        let _ = channel.eof().await;
                        if server_tx.is_closed() {
                            close_and_drain(&mut channel, &server_tx).await;
                            disconnect_handle_bounded(handle).await;
                            return RemoteExitOutcome::Cancelled;
                        }
                    }
                }
            }
            msg = channel.wait() => {
                match msg {
                    Some(russh::ChannelMsg::Data { data }) => {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_secs(idle_secs));
                        if !data.is_empty() {
                            let frame = ToolServerFrame::Stdout {
                                data_b64: BASE64_STANDARD.encode(&data),
                            };
                            match send_server_frame(&server_tx, frame, &mut cancel_rx, hard_deadline).await {
                                SendFrameOutcome::Sent => {}
                                SendFrameOutcome::ClientGone => {
                                    let _ = channel.close().await;
                                    disconnect_handle_bounded(handle).await;
                                    return RemoteExitOutcome::Cancelled;
                                }
                                SendFrameOutcome::Cancelled(reason) => {
                                    close_and_drain(&mut channel, &server_tx).await;
                                    disconnect_handle_bounded(handle).await;
                                    return cancel_to_exit_outcome(reason);
                                }
                                SendFrameOutcome::TimedOut => {
                                    close_and_drain(&mut channel, &server_tx).await;
                                    disconnect_handle_bounded(handle).await;
                                    return RemoteExitOutcome::TimedOut;
                                }
                            }
                        }
                    }
                    Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_secs(idle_secs));
                        if !data.is_empty() {
                            let frame = ToolServerFrame::Stderr {
                                data_b64: BASE64_STANDARD.encode(&data),
                            };
                            match send_server_frame(&server_tx, frame, &mut cancel_rx, hard_deadline).await {
                                SendFrameOutcome::Sent => {}
                                SendFrameOutcome::ClientGone => {
                                    let _ = channel.close().await;
                                    disconnect_handle_bounded(handle).await;
                                    return RemoteExitOutcome::Cancelled;
                                }
                                SendFrameOutcome::Cancelled(reason) => {
                                    close_and_drain(&mut channel, &server_tx).await;
                                    disconnect_handle_bounded(handle).await;
                                    return cancel_to_exit_outcome(reason);
                                }
                                SendFrameOutcome::TimedOut => {
                                    close_and_drain(&mut channel, &server_tx).await;
                                    disconnect_handle_bounded(handle).await;
                                    return RemoteExitOutcome::TimedOut;
                                }
                            }
                        }
                    }
                    Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                        exit_outcome = Some(RemoteExitOutcome::RemoteExit { code: exit_status });
                    }
                    Some(russh::ChannelMsg::ExitSignal { signal_name, .. }) => {
                        exit_outcome = Some(RemoteExitOutcome::RemoteSignal {
                            signal: ssh_sig_name(&signal_name),
                        });
                    }
                    Some(russh::ChannelMsg::Success) => {
                        pty_requests_confirmed = pty_requests_confirmed.saturating_add(1);
                    }
                    Some(russh::ChannelMsg::Failure) => {
                        if pty_requests_confirmed < 2 {
                            pty_rejected = true;
                            break;
                        }
                    }
                    Some(russh::ChannelMsg::Close) | None => break,
                    Some(_) => {}
                }
            }
        }
    }

    disconnect_handle_bounded(handle).await;

    if let Some(outcome) = exit_outcome {
        outcome
    } else if pty_rejected {
        RemoteExitOutcome::RemoteOutcomeUnknown {
            reason: "remote target rejected PTY or shell request".into(),
        }
    } else {
        RemoteExitOutcome::RemoteOutcomeUnknown {
            reason: "remote channel closed without exit status".into(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_mesh_ssh_pty(
    policy: &SessionToolPolicy,
    peer: &RegisteredMeshPeer,
    ssh_user: &str,
    term: &str,
    cols: u32,
    rows: u32,
    timeout_secs: u64,
    client_rx: tokio::sync::mpsc::Receiver<ToolClientFrame>,
    server_tx: tokio::sync::mpsc::Sender<ToolServerFrame>,
    cancel_rx: tokio::sync::watch::Receiver<CancelReason>,
    setup_ready: Arc<AtomicBool>,
) -> RemoteExitOutcome {
    handle_mesh_ssh_pty_with_socket(
        policy,
        peer,
        ssh_user,
        term,
        cols,
        rows,
        timeout_secs,
        client_rx,
        server_tx,
        cancel_rx,
        setup_ready,
        None,
    )
    .await
}

struct OpenedRawSftp {
    raw: RawSftpSession,
    has_posix_rename: bool,
    has_fsync: bool,
    max_read_len: usize,
    max_write_len: usize,
}

fn encode_posix_rename_payload(oldpath: &str, newpath: &str) -> Result<Vec<u8>, BrokerErrorPayload> {
    let old_bytes = oldpath.as_bytes();
    let new_bytes = newpath.as_bytes();
    let old_len = u32::try_from(old_bytes.len()).map_err(|_| {
        broker_err(
            "INVALID_REMOTE_PATH",
            "remote path exceeds SFTP wire length limit",
            None,
            false,
        )
    })?;
    let new_len = u32::try_from(new_bytes.len()).map_err(|_| {
        broker_err(
            "INVALID_REMOTE_PATH",
            "remote path exceeds SFTP wire length limit",
            None,
            false,
        )
    })?;
    let mut payload = Vec::with_capacity(8 + old_bytes.len() + new_bytes.len());
    payload.extend_from_slice(&old_len.to_be_bytes());
    payload.extend_from_slice(old_bytes);
    payload.extend_from_slice(&new_len.to_be_bytes());
    payload.extend_from_slice(new_bytes);
    Ok(payload)
}

fn derive_remote_staging_path(remote_path: &str) -> String {
    let rand_bytes: [u8; 8] = rand::random();
    let mut hex = String::with_capacity(16);
    for b in rand_bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    let name = format!(".berth-cp-{hex}.part");
    match remote_path.rsplit_once('/') {
        Some(("", _)) => format!("/{name}"),
        Some((parent, _)) => format!("{parent}/{name}"),
        None => name,
    }
}

async fn posix_rename(
    raw: &RawSftpSession,
    oldpath: &str,
    newpath: &str,
) -> Result<(), SftpError> {
    let payload = encode_posix_rename_payload(oldpath, newpath)
        .map_err(|_| SftpError::Limited("remote path too long".to_string()))?;
    match raw.extended(POSIX_RENAME_EXT, payload).await? {
        Packet::Status(status) if status.status_code == StatusCode::Ok => Ok(()),
        Packet::Status(status) => Err(SftpError::Status(status)),
        _ => Err(SftpError::UnexpectedPacket),
    }
}

async fn open_raw_sftp_session(
    handle: &russh::client::Handle<PinnedHostKeyHandler>,
    alias: &str,
    cancel_rx: &mut watch::Receiver<CancelReason>,
) -> Result<OpenedRawSftp, BrokerErrorPayload> {
    let channel = tokio::select! {
        biased;
        reason = wait_cancelled(cancel_rx) => {
            return Err(cancel_to_broker_err(reason, alias));
        }
        res = tokio::time::timeout(SSH_CONNECT_TIMEOUT, handle.channel_open_session()) => {
            res.map_err(|_| broker_err("SFTP_TIMEOUT", "timed out opening SFTP channel", Some(alias), true))?
                .map_err(|_| broker_err("SFTP_OPEN_FAILED", "failed to open SFTP channel", Some(alias), true))?
        }
    };

    tokio::select! {
        biased;
        reason = wait_cancelled(cancel_rx) => {
            let _ = channel.close().await;
            return Err(cancel_to_broker_err(reason, alias));
        }
        res = tokio::time::timeout(SSH_CONNECT_TIMEOUT, channel.request_subsystem(true, "sftp")) => {
            res.map_err(|_| broker_err("SFTP_TIMEOUT", "timed out requesting SFTP subsystem", Some(alias), true))?
                .map_err(|_| broker_err("SFTP_UNAVAILABLE", "remote SFTP subsystem request failed", Some(alias), false))?;
        }
    }

    let mut raw = RawSftpSession::new(channel.into_stream());
    raw.set_timeout(SFTP_INIT_TIMEOUT_SECS).await;

    let version = tokio::select! {
        biased;
        reason = wait_cancelled(cancel_rx) => {
            let _ = raw.close_session();
            return Err(cancel_to_broker_err(reason, alias));
        }
        res = tokio::time::timeout(
            Duration::from_secs(SFTP_INIT_TIMEOUT_SECS + 5),
            raw.init(),
        ) => {
            res.map_err(|_| broker_err("SFTP_TIMEOUT", "timed out initializing SFTP session", Some(alias), true))?
                .map_err(|e| map_sftp_error(&e, alias))?
        }
    };

    let has_posix_rename = version
        .extensions
        .get(POSIX_RENAME_EXT)
        .is_some_and(|v| v == "1");
    let has_fsync = version.extensions.get(FSYNC_EXT).is_some_and(|v| v == "1");
    let mut max_read_len = SFTP_CHUNK_SIZE;
    let mut max_write_len = SFTP_CHUNK_SIZE;

    if version.extensions.get(LIMITS_EXT).is_some_and(|v| v == "1") {
        if let Ok(Ok(limits_ext)) = tokio::time::timeout(Duration::from_secs(5), raw.limits()).await
        {
            let limits = russh_sftp::client::rawsession::Limits::from(limits_ext);
            if let Some(rl) = limits.read_len.filter(|&v| v > 0) {
                max_read_len = max_read_len.min(rl as usize).max(1);
            }
            if let Some(wl) = limits.write_len.filter(|&v| v > 0) {
                max_write_len = max_write_len.min(wl as usize).max(1);
            }
            raw.set_limits(Arc::new(limits));
        }
    }

    Ok(OpenedRawSftp {
        raw,
        has_posix_rename,
        has_fsync,
        max_read_len,
        max_write_len,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_mesh_cp_upload(
    policy: &SessionToolPolicy,
    peer: &RegisteredMeshPeer,
    ssh_user: &str,
    local_path: &str,
    remote_path: &str,
    overwrite: bool,
    session_bytes_used: Arc<AtomicU64>,
    mut cancel_rx: tokio::sync::watch::Receiver<CancelReason>,
) -> Result<serde_json::Value, BrokerErrorPayload> {
    let initial_cancel = *cancel_rx.borrow();
    if initial_cancel != CancelReason::None {
        return Err(cancel_to_broker_err(initial_cancel, &peer.alias));
    }

    policy
        .check_op(peer, MeshOp::CpUpload)
        .map_err(|e| policy_err(e, Some(&peer.alias)))?;

    let validated_remote = policy
        .validate_remote_path(peer, remote_path)
        .map_err(|e| policy_err(e, Some(&peer.alias)))?;

    let (mut local_file, file_size) = policy
        .open_local_upload_file(local_path, peer.max_file_bytes)
        .map_err(|e| policy_err(e, Some(&peer.alias)))?;

    let mut reservation =
        SessionByteReservation::reserve(session_bytes_used, file_size, peer.max_session_transfer_bytes)
            .map_err(|()| {
                broker_err(
                    "SESSION_TRANSFER_LIMIT_EXCEEDED",
                    "session transfer byte limit exceeded",
                    Some(&peer.alias),
                    false,
                )
            })?;

    let handle = tokio::select! {
        biased;
        reason = wait_cancelled(&mut cancel_rx) => {
            return Err(cancel_to_broker_err(reason, &peer.alias));
        }
        res = establish_ssh_session_with_socket(Some(policy), peer, ssh_user, peer.max_session_seconds, None) => res?,
    };

    let sftp = match open_raw_sftp_session(&handle, &peer.alias, &mut cancel_rx).await {
        Ok(s) => s,
        Err(err) => {
            disconnect_handle_bounded(handle).await;
            return Err(err);
        }
    };

    let upload_result: Result<u64, BrokerErrorPayload> = async {
        // Inspect existing remote destination before staging.
        match tokio::select! {
            biased;
            reason = wait_cancelled(&mut cancel_rx) => {
                return Err(cancel_to_broker_err(reason, &peer.alias));
            }
            res = sftp.raw.lstat(validated_remote.as_str()) => res,
        } {
            Ok(existing) => {
                if !overwrite {
                    return Err(broker_err(
                        "REMOTE_FILE_EXISTS",
                        "remote destination already exists and overwrite is false",
                        Some(&peer.alias),
                        false,
                    ));
                }
                if existing.attrs.is_dir() {
                    return Err(broker_err(
                        "REMOTE_IS_DIRECTORY",
                        "remote destination is a directory",
                        Some(&peer.alias),
                        false,
                    ));
                }
                if !sftp.has_posix_rename {
                    // Wait until rename check below to confirm if server supports atomic replace;
                    // never delete existing destination before rename.
                }
            }
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {}
            Err(err) => return Err(map_sftp_error(&err, &peer.alias)),
        }

        // Always stage uploads into an exclusively-created sibling temp file so a failed or
        // interrupted upload (including with `-f`) can NEVER truncate or corrupt an existing file.
        let staging_path = derive_remote_staging_path(&validated_remote);
        let staging_attrs = FileAttributes {
            permissions: Some(0o600),
            ..Default::default()
        };
        let remote_handle = tokio::select! {
            biased;
            reason = wait_cancelled(&mut cancel_rx) => {
                return Err(cancel_to_broker_err(reason, &peer.alias));
            }
            res = sftp.raw.open(
                staging_path.as_str(),
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
                staging_attrs,
            ) => {
                res.map_err(|err| map_sftp_error(&err, &peer.alias))?.handle
            }
        };

        let chunk_timeout = Duration::from_secs(peer.idle_timeout_seconds.clamp(15, 120));
        let mut buf = vec![0u8; sftp.max_write_len];
        let mut total_written: u64 = 0;

        let write_loop_res: Result<(), BrokerErrorPayload> = async {
            loop {
                let cur_cancel = *cancel_rx.borrow();
                if cur_cancel != CancelReason::None {
                    return Err(cancel_to_broker_err(cur_cancel, &peer.alias));
                }

                let n = read_local_chunk(&mut local_file, &mut buf).map_err(|_| {
                    broker_err(
                        "LOCAL_READ_FAILED",
                        "failed reading local upload file",
                        Some(&peer.alias),
                        false,
                    )
                })?;
                if n == 0 {
                    break;
                }

                let next_total = total_written.checked_add(n as u64).ok_or_else(|| {
                    broker_err(
                        "FILE_TOO_LARGE",
                        "upload size overflowed file limit",
                        Some(&peer.alias),
                        false,
                    )
                })?;
                if next_total > peer.max_file_bytes {
                    return Err(broker_err(
                        "FILE_TOO_LARGE",
                        "local file grew past maximum allowed file size during upload",
                        Some(&peer.alias),
                        false,
                    ));
                }
                reservation.ensure_reserved(next_total).map_err(|()| {
                    broker_err(
                        "SESSION_TRANSFER_LIMIT_EXCEEDED",
                        "session transfer byte limit exceeded",
                        Some(&peer.alias),
                        false,
                    )
                })?;

                tokio::select! {
                    biased;
                    reason = wait_cancelled(&mut cancel_rx) => {
                        return Err(cancel_to_broker_err(reason, &peer.alias));
                    }
                    res = tokio::time::timeout(
                        chunk_timeout,
                        sftp.raw.write(remote_handle.as_str(), total_written, buf[..n].to_vec()),
                    ) => {
                        res.map_err(|_| broker_err("SFTP_TIMEOUT", "timed out writing remote file", Some(&peer.alias), true))?
                            .map_err(|err| map_sftp_error(&err, &peer.alias))?;
                    }
                }

                total_written = next_total;
                reservation.record_transferred(total_written);
            }

            if sftp.has_fsync {
                tokio::select! {
                    biased;
                    reason = wait_cancelled(&mut cancel_rx) => {
                        return Err(cancel_to_broker_err(reason, &peer.alias));
                    }
                    res = tokio::time::timeout(
                        chunk_timeout,
                        sftp.raw.fsync(remote_handle.as_str()),
                    ) => {
                        match res {
                            Ok(Ok(_)) => {}
                            Ok(Err(SftpError::Status(s)))
                                if s.status_code == StatusCode::OpUnsupported => {}
                            Ok(Err(err)) => return Err(map_sftp_error(&err, &peer.alias)),
                            Err(_) => {
                                return Err(broker_err(
                                    "SFTP_TIMEOUT",
                                    "timed out synchronizing staged remote upload",
                                    Some(&peer.alias),
                                    true,
                                ));
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        .await;

        let close_res = tokio::time::timeout(chunk_timeout, sftp.raw.close(remote_handle.as_str())).await;
        if let Err(err) = write_loop_res {
            let _ = tokio::time::timeout(SSH_DISCONNECT_TIMEOUT, sftp.raw.remove(staging_path.as_str())).await;
            return Err(err);
        }
        match close_res {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                let _ = tokio::time::timeout(SSH_DISCONNECT_TIMEOUT, sftp.raw.remove(staging_path.as_str())).await;
                return Err(map_sftp_error(&err, &peer.alias));
            }
            Err(_) => {
                let _ = tokio::time::timeout(SSH_DISCONNECT_TIMEOUT, sftp.raw.remove(staging_path.as_str())).await;
                return Err(broker_err(
                    "SFTP_TIMEOUT",
                    "timed out finalizing remote upload",
                    Some(&peer.alias),
                    true,
                ));
            }
        }

        // Check cancellation immediately before atomically promoting the staged file.
        let pre_commit_cancel = *cancel_rx.borrow();
        if pre_commit_cancel != CancelReason::None {
            let _ = tokio::time::timeout(SSH_DISCONNECT_TIMEOUT, sftp.raw.remove(staging_path.as_str())).await;
            return Err(cancel_to_broker_err(pre_commit_cancel, &peer.alias));
        }

        if !overwrite {
            // Standard SFTP v3 RENAME fails if destination appeared concurrently.
            let rename_res = tokio::time::timeout(
                chunk_timeout,
                sftp.raw.rename(staging_path.as_str(), validated_remote.as_str()),
            )
            .await;
            match rename_res {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    let _ = tokio::time::timeout(
                        SSH_DISCONNECT_TIMEOUT,
                        sftp.raw.remove(staging_path.as_str()),
                    )
                    .await;
                    if sftp.raw.lstat(validated_remote.as_str()).await.is_ok() {
                        return Err(broker_err(
                            "REMOTE_FILE_EXISTS",
                            "remote destination already exists and overwrite is false",
                            Some(&peer.alias),
                            false,
                        ));
                    }
                    return Err(map_sftp_error(&err, &peer.alias));
                }
                Err(_) => {
                    let _ = tokio::time::timeout(
                        SSH_DISCONNECT_TIMEOUT,
                        sftp.raw.remove(staging_path.as_str()),
                    )
                    .await;
                    return Err(broker_err(
                        "SFTP_TIMEOUT",
                        "timed out committing remote upload",
                        Some(&peer.alias),
                        true,
                    ));
                }
            }
        } else {
            // Explicit overwrite: require atomic replacement (`posix-rename@openssh.com` or
            // atomic `RENAME`). Never unlink the existing destination beforehand.
            let mut committed = false;
            let mut last_err: Option<SftpError> = None;

            if sftp.has_posix_rename {
                match tokio::time::timeout(
                    chunk_timeout,
                    posix_rename(&sftp.raw, staging_path.as_str(), validated_remote.as_str()),
                )
                .await
                {
                    Ok(Ok(())) => committed = true,
                    Ok(Err(SftpError::Status(s))) if s.status_code == StatusCode::OpUnsupported => {}
                    Ok(Err(err)) => last_err = Some(err),
                    Err(_) => {
                        let _ = tokio::time::timeout(
                            SSH_DISCONNECT_TIMEOUT,
                            sftp.raw.remove(staging_path.as_str()),
                        )
                        .await;
                        return Err(broker_err(
                            "SFTP_TIMEOUT",
                            "timed out atomically replacing remote file",
                            Some(&peer.alias),
                            true,
                        ));
                    }
                }
            }

            if !committed {
                // Re-check cancellation immediately before attempting the fallback rename.
                let fallback_cancel = *cancel_rx.borrow();
                if fallback_cancel != CancelReason::None {
                    let _ = tokio::time::timeout(
                        SSH_DISCONNECT_TIMEOUT,
                        sftp.raw.remove(staging_path.as_str()),
                    )
                    .await;
                    return Err(cancel_to_broker_err(fallback_cancel, &peer.alias));
                }

                match tokio::time::timeout(
                    chunk_timeout,
                    sftp.raw.rename(staging_path.as_str(), validated_remote.as_str()),
                )
                .await
                {
                    Ok(Ok(_)) => committed = true,
                    Ok(Err(err)) => last_err = Some(err),
                    Err(_) => {
                        let _ = tokio::time::timeout(
                            SSH_DISCONNECT_TIMEOUT,
                            sftp.raw.remove(staging_path.as_str()),
                        )
                        .await;
                        return Err(broker_err(
                            "SFTP_TIMEOUT",
                            "timed out committing remote upload",
                            Some(&peer.alias),
                            true,
                        ));
                    }
                }
            }

            if !committed {
                let _ = tokio::time::timeout(
                    SSH_DISCONNECT_TIMEOUT,
                    sftp.raw.remove(staging_path.as_str()),
                )
                .await;
                if let Ok(existing) = sftp.raw.lstat(validated_remote.as_str()).await {
                    if existing.attrs.is_dir() {
                        return Err(broker_err(
                            "REMOTE_IS_DIRECTORY",
                            "remote destination is a directory",
                            Some(&peer.alias),
                            false,
                        ));
                    }
                    return Err(broker_err(
                        "ATOMIC_OVERWRITE_UNSUPPORTED",
                        "remote SFTP server does not support atomic replacement; existing remote file preserved",
                        Some(&peer.alias),
                        false,
                    ));
                }
                return Err(last_err
                    .as_ref()
                    .map(|e| map_sftp_error(e, &peer.alias))
                    .unwrap_or_else(|| {
                        broker_err(
                            "SFTP_FAILURE",
                            "failed committing remote upload",
                            Some(&peer.alias),
                            false,
                        )
                    }));
            }
        }

        Ok(total_written)
    }
    .await;

    let _ = sftp.raw.close_session();
    disconnect_handle_bounded(handle).await;

    let bytes = upload_result?;
    reservation.finish(bytes);

    Ok(serde_json::json!({
        "ok": true,
        "direction": "upload",
        "target": peer.alias,
        "remote_path": validated_remote,
        "bytes": bytes,
    }))
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_mesh_cp_download(
    policy: &SessionToolPolicy,
    peer: &RegisteredMeshPeer,
    ssh_user: &str,
    remote_path: &str,
    local_path: &str,
    overwrite: bool,
    session_bytes_used: Arc<AtomicU64>,
    mut cancel_rx: tokio::sync::watch::Receiver<CancelReason>,
) -> Result<serde_json::Value, BrokerErrorPayload> {
    let initial_cancel = *cancel_rx.borrow();
    if initial_cancel != CancelReason::None {
        return Err(cancel_to_broker_err(initial_cancel, &peer.alias));
    }

    policy
        .check_op(peer, MeshOp::CpDownload)
        .map_err(|e| policy_err(e, Some(&peer.alias)))?;

    let validated_remote = policy
        .validate_remote_path(peer, remote_path)
        .map_err(|e| policy_err(e, Some(&peer.alias)))?;

    let handle = tokio::select! {
        biased;
        reason = wait_cancelled(&mut cancel_rx) => {
            return Err(cancel_to_broker_err(reason, &peer.alias));
        }
        res = establish_ssh_session_with_socket(Some(policy), peer, ssh_user, peer.max_session_seconds, None) => res?,
    };

    let sftp = match open_raw_sftp_session(&handle, &peer.alias, &mut cancel_rx).await {
        Ok(s) => s,
        Err(err) => {
            disconnect_handle_bounded(handle).await;
            return Err(err);
        }
    };

    let download_result: Result<u64, BrokerErrorPayload> = async {
        let meta = tokio::select! {
            biased;
            reason = wait_cancelled(&mut cancel_rx) => {
                return Err(cancel_to_broker_err(reason, &peer.alias));
            }
            res = sftp.raw.stat(validated_remote.as_str()) => {
                res.map_err(|err| map_sftp_error(&err, &peer.alias))?.attrs
            }
        };

        // Use `file_type().is_file()` rather than `is_regular()` because
        // `FileMode::LNK` (0xA000) and `SOCK` (0xC000) share bit 0x8000.
        if !meta.file_type().is_file() {
            return Err(broker_err(
                "REMOTE_NOT_REGULAR_FILE",
                "remote path is not a regular file",
                Some(&peer.alias),
                false,
            ));
        }

        let declared_size = meta.size.ok_or_else(|| {
            broker_err(
                "REMOTE_STAT_INVALID",
                "remote file size is unavailable",
                Some(&peer.alias),
                false,
            )
        })?;

        if declared_size > peer.max_file_bytes {
            return Err(broker_err(
                "FILE_TOO_LARGE",
                "remote file exceeds maximum allowed file size",
                Some(&peer.alias),
                false,
            ));
        }

        let remote_handle = tokio::select! {
            biased;
            reason = wait_cancelled(&mut cancel_rx) => {
                return Err(cancel_to_broker_err(reason, &peer.alias));
            }
            res = sftp.raw.open(
                validated_remote.as_str(),
                OpenFlags::READ,
                FileAttributes::default(),
            ) => {
                res.map_err(|err| map_sftp_error(&err, &peer.alias))?.handle
            }
        };

        let chunk_timeout = Duration::from_secs(peer.idle_timeout_seconds.clamp(15, 120));

        let body_res: Result<u64, BrokerErrorPayload> = async {
            // Re-verify open handle via fstat to guard against remote path swap TOCTOU
            // and capture the authoritative expected size for premature-EOF detection.
            let handle_meta = tokio::select! {
                biased;
                reason = wait_cancelled(&mut cancel_rx) => {
                    return Err(cancel_to_broker_err(reason, &peer.alias));
                }
                res = sftp.raw.fstat(remote_handle.as_str()) => {
                    res.map_err(|err| map_sftp_error(&err, &peer.alias))?.attrs
                }
            };
            if !handle_meta.file_type().is_file() {
                return Err(broker_err(
                    "REMOTE_NOT_REGULAR_FILE",
                    "remote handle is not a regular file",
                    Some(&peer.alias),
                    false,
                ));
            }
            let expected_size = handle_meta.size.ok_or_else(|| {
                broker_err(
                    "REMOTE_STAT_INVALID",
                    "remote file handle size is unavailable",
                    Some(&peer.alias),
                    false,
                )
            })?;
            if expected_size > peer.max_file_bytes {
                return Err(broker_err(
                    "FILE_TOO_LARGE",
                    "remote file exceeds maximum allowed file size",
                    Some(&peer.alias),
                    false,
                ));
            }

            let mut reservation = SessionByteReservation::reserve(
                session_bytes_used,
                expected_size,
                peer.max_session_transfer_bytes,
            )
            .map_err(|()| {
                broker_err(
                    "SESSION_TRANSFER_LIMIT_EXCEEDED",
                    "session transfer byte limit exceeded",
                    Some(&peer.alias),
                    false,
                )
            })?;

            let mut staging = policy
                .prepare_local_download_staging(local_path, overwrite)
                .map_err(|e| policy_err(e, Some(&peer.alias)))?;

            let read_len = sftp.max_read_len.min(u32::MAX as usize) as u32;
            let mut total_written: u64 = 0;

            loop {
                let cur_cancel = *cancel_rx.borrow();
                if cur_cancel != CancelReason::None {
                    return Err(cancel_to_broker_err(cur_cancel, &peer.alias));
                }

                let chunk = tokio::select! {
                    biased;
                    reason = wait_cancelled(&mut cancel_rx) => {
                        return Err(cancel_to_broker_err(reason, &peer.alias));
                    }
                    res = tokio::time::timeout(
                        chunk_timeout,
                        sftp.raw.read(remote_handle.as_str(), total_written, read_len),
                    ) => {
                        match res {
                            Err(_) => {
                                return Err(broker_err(
                                    "SFTP_TIMEOUT",
                                    "timed out reading remote file",
                                    Some(&peer.alias),
                                    true,
                                ));
                            }
                            Ok(Err(SftpError::Status(status)))
                                if status.status_code == StatusCode::Eof =>
                            {
                                break;
                            }
                            Ok(Err(err)) => return Err(map_sftp_error(&err, &peer.alias)),
                            Ok(Ok(data)) => data.data,
                        }
                    }
                };

                if chunk.is_empty() {
                    break;
                }

                let next_total = total_written.checked_add(chunk.len() as u64).ok_or_else(|| {
                    broker_err(
                        "FILE_TOO_LARGE",
                        "download size overflowed file limit",
                        Some(&peer.alias),
                        false,
                    )
                })?;
                if next_total > peer.max_file_bytes {
                    return Err(broker_err(
                        "FILE_TOO_LARGE",
                        "remote file exceeded maximum allowed file size during download",
                        Some(&peer.alias),
                        false,
                    ));
                }
                reservation.ensure_reserved(next_total).map_err(|()| {
                    broker_err(
                        "SESSION_TRANSFER_LIMIT_EXCEEDED",
                        "session transfer byte limit exceeded",
                        Some(&peer.alias),
                        false,
                    )
                })?;

                staging.file.write_all(&chunk).map_err(|_| {
                    broker_err(
                        "LOCAL_WRITE_FAILED",
                        "failed writing downloaded data to local staging file",
                        Some(&peer.alias),
                        false,
                    )
                })?;

                total_written = next_total;
                reservation.record_transferred(total_written);
            }

            // Guard against remote truncation / premature EOF before publishing.
            if total_written < expected_size {
                return Err(broker_err(
                    "TRANSFER_TRUNCATED",
                    "remote file ended before expected byte count; partial download discarded",
                    Some(&peer.alias),
                    true,
                ));
            }

            staging.file.flush().map_err(|_| {
                broker_err(
                    "LOCAL_WRITE_FAILED",
                    "failed flushing local staging file",
                    Some(&peer.alias),
                    false,
                )
            })?;

            // Complete blocking disk synchronization BEFORE the final pre-rename cancellation check.
            staging
                .sync()
                .map_err(|e| policy_err(e, Some(&peer.alias)))?;

            // Re-check cancellation immediately before atomic local rename publication.
            let pre_commit_cancel = *cancel_rx.borrow();
            if pre_commit_cancel != CancelReason::None {
                return Err(cancel_to_broker_err(pre_commit_cancel, &peer.alias));
            }

            staging
                .commit()
                .map_err(|e| policy_err(e, Some(&peer.alias)))?;

            reservation.finish(total_written);
            Ok(total_written)
        }
        .await;

        let _ = tokio::time::timeout(SSH_DISCONNECT_TIMEOUT, sftp.raw.close(remote_handle.as_str())).await;
        body_res
    }
    .await;

    let _ = sftp.raw.close_session();
    disconnect_handle_bounded(handle).await;

    let bytes = download_result?;

    Ok(serde_json::json!({
        "ok": true,
        "direction": "download",
        "target": peer.alias,
        "remote_path": validated_remote,
        "bytes": bytes,
    }))
}

// ---------------------------------------------------------------------------
// Host-only peer discovery for `bh tools register-mh <peer>`
// ---------------------------------------------------------------------------

fn derive_registration_alias(
    matched_name: &str,
    agent_id: &str,
    alias_override: Option<&str>,
) -> Result<String, BerthError> {
    if let Some(raw) = alias_override {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '/' || c == '\\')
        {
            return Err(BerthError::InvalidArgument(
                "peer alias must be non-empty without whitespace, slashes, or control characters"
                    .into(),
            ));
        }
        return Ok(trimmed.to_ascii_lowercase());
    }

    let base = if !matched_name.trim().is_empty() {
        matched_name.trim()
    } else {
        agent_id.trim()
    };
    let normalized: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = normalized.trim_matches('-').to_string();
    if trimmed.is_empty() {
        Ok(agent_id.trim().to_ascii_lowercase())
    } else {
        Ok(trimmed)
    }
}

async fn discover_peer_for_registration_async(
    target: &str,
    alias_override: Option<&str>,
    socket_override: Option<&Path>,
) -> Result<RegisteredMeshPeer, BerthError> {
    let selector = target.trim();
    if selector.is_empty() {
        return Err(BerthError::InvalidArgument(
            "MeshHarbor peer selector cannot be empty".into(),
        ));
    }

    let mut client = LocalApiClient::connect(socket_override)
        .await
        .map_err(LocalApiClientError::into_berth_error)?;
    let status = client
        .status()
        .await
        .map_err(LocalApiClientError::into_berth_error)?;
    let peers = client
        .peers()
        .await
        .map_err(LocalApiClientError::into_berth_error)?;

    let self_ids = SelfIdentities::from_status(&status);
    if self_ids.contains_id(selector) {
        return Err(BerthError::InvalidArgument(
            "cannot register the local host itself as a MeshHarbor tool peer".into(),
        ));
    }

    let matches: Vec<&LocalPeerInfo> = peers
        .iter()
        .filter(|p| {
            p.agent_id
                .as_deref()
                .is_some_and(|id| id.trim().eq_ignore_ascii_case(selector))
                || (!p.node_id.trim().is_empty() && p.node_id.trim().eq_ignore_ascii_case(selector))
                || (!p.name.trim().is_empty() && p.name.trim().eq_ignore_ascii_case(selector))
        })
        .collect();

    if matches.is_empty() {
        if !status.name.trim().is_empty() && status.name.trim().eq_ignore_ascii_case(selector) {
            return Err(BerthError::InvalidArgument(
                "cannot register the local host itself as a MeshHarbor tool peer".into(),
            ));
        }
        return Err(BerthError::InvalidArgument(format!(
            "no MeshHarbor peer matched '{selector}'"
        )));
    }

    if matches.len() > 1 {
        return Err(BerthError::InvalidArgument(format!(
            "selector '{selector}' ambiguously matched {} MeshHarbor peers; specify an exact agent_id",
            matches.len()
        )));
    }

    let matched = matches[0];
    if self_ids.matches_peer(matched) {
        return Err(BerthError::InvalidArgument(
            "cannot register the local host itself as a MeshHarbor tool peer".into(),
        ));
    }

    let agent_id = matched
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| matched.node_id.trim())
        .to_string();
    if agent_id.is_empty() {
        return Err(BerthError::InvalidConfig(
            "matched MeshHarbor peer did not report an immutable agent_id".into(),
        ));
    }

    let org = {
        let trimmed = matched.org.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    };

    let tenant_id = org
        .as_deref()
        .and_then(|label| {
            status
                .orgs
                .iter()
                .find(|o| o.label == label)
                .and_then(|o| o.tenant_id.as_deref())
        })
        .or(status.tenant_id.as_deref())
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let alias = derive_registration_alias(&matched.name, &agent_id, alias_override)?;

    let (_ephemeral_key, pub_openssh) = mint_ephemeral_session_key()
        .map_err(|e| BerthError::Transport(format!("failed to mint ephemeral SSH key: {}", e.message)))?;

    let grant = client
        .ssh_session(&agent_id, &pub_openssh, REGISTRATION_GRANT_SECS)
        .await
        .map_err(LocalApiClientError::into_berth_error)?;

    if let Some(err) = grant.error.as_deref() {
        return Err(BerthError::Transport(format!(
            "MeshHarbor refused SSH session grant during peer registration: {err}"
        )));
    }

    if let Some(raw_addr) = grant.address.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(ip) = raw_addr.parse::<IpAddr>() {
            let canon = canonical_ip(ip);
            if canon.is_loopback() || canon.is_unspecified() || self_ids.contains_ip(canon) {
                return Err(BerthError::InvalidArgument(
                    "grant endpoint resolved to loopback or the local host; refusing registration"
                        .into(),
                ));
            }
        }
    }

    let raw_pubkey = grant
        .host_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            BerthError::Transport(
                "MeshHarbor peer has not published an SSH host public key; cannot pin fingerprint"
                    .into(),
            )
        })?;

    let parsed_pubkey = PublicKey::from_openssh(raw_pubkey).map_err(|e| {
        BerthError::Transport(format!(
            "failed to parse SSH host public key returned by MeshHarbor: {e}"
        ))
    })?;
    let host_key_sha256 =
        normalize_host_key_fingerprint(&parsed_pubkey.fingerprint(HashAlg::Sha256).to_string())?;

    // Deserialize minimal fields into `RegisteredMeshPeer` so canonical defaults
    // from `tool_policy.rs` (`max_session_seconds`, `idle_timeout_seconds`,
    // `max_file_bytes`, `max_session_transfer_bytes`, etc.) are preserved verbatim.
    let mut registered: RegisteredMeshPeer = serde_json::from_value(serde_json::json!({
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "org": org,
        "host_key_sha256": host_key_sha256,
    }))?;
    registered.alias = alias;
    registered.operations = default_fleet_dev_ops();
    registered.default_enabled = true;

    Ok(registered)
}

/// Host-only helper used by `bh tools register-mh <peer>` (runs outside sandbox!).
pub fn discover_peer_for_registration_blocking(
    target: &str,
    alias_override: Option<&str>,
) -> Result<RegisteredMeshPeer, BerthError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| BerthError::Io(format!("failed to create Tokio runtime: {e}")))?;
    rt.block_on(discover_peer_for_registration_async(
        target,
        alias_override,
        None,
    ))
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::collections::BTreeMap;
    #[cfg(not(unix))]
    use tokio::io::BufReader;
    #[cfg(unix)]
    use crate::tool_policy::ToolsMode;

    #[cfg(unix)]
    fn make_ed25519_pubkey(seed: [u8; 32]) -> (PublicKey, String, String) {
        let priv_key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
        let pub_key = priv_key.public_key().clone();
        let openssh = pub_key.to_openssh().unwrap();
        let fp = pub_key.fingerprint(HashAlg::Sha256).to_string();
        (pub_key, openssh, fp)
    }

    #[cfg(unix)]
    fn make_registered_peer(
        alias: &str,
        tenant_id: &str,
        agent_id: &str,
        org: Option<&str>,
        host_key_sha256: &str,
    ) -> RegisteredMeshPeer {
        let mut peer: RegisteredMeshPeer = serde_json::from_value(serde_json::json!({
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "org": org,
            "host_key_sha256": host_key_sha256,
        }))
        .unwrap();
        peer.alias = alias.to_string();
        peer.operations = default_fleet_dev_ops();
        peer.default_enabled = true;
        peer
    }

    #[cfg(unix)]
    fn make_policy(mode: ToolsMode, peers: Vec<RegisteredMeshPeer>) -> SessionToolPolicy {
        let mut active_peers = BTreeMap::new();
        for p in peers {
            active_peers.insert(p.alias.to_ascii_lowercase(), p);
        }
        SessionToolPolicy {
            session_id: "sess-test-1".to_string(),
            account_key: "acct-test".to_string(),
            mode,
            workspace_root: PathBuf::from("/tmp/berth-test-workspace"),
            cp_workspace_allowed: true,
            active_peers,
            meshharbor_auto: None,
            effective_tool_ops: if mode == ToolsMode::StrictReadOnly {
                crate::tool_policy::strict_read_only_ops()
            } else {
                default_fleet_dev_ops()
            },
            global_denied_ops: std::collections::BTreeSet::new(),
            global_denied_peers: Vec::new(),
            denied_local_paths: Vec::new(),
            max_concurrent_ops: 4,
        }
    }

    #[cfg(unix)]
    async fn spawn_mock_localapi(
        status_json: serde_json::Value,
        peers_json: serde_json::Value,
        ssh_grant_json: serde_json::Value,
    ) -> (tempfile::TempDir, PathBuf, tokio::task::JoinHandle<()>) {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mock-meshharbor.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let status_j = status_json.clone();
                let peers_j = peers_json.clone();
                let grant_j = ssh_grant_json.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let req: serde_json::Value = match serde_json::from_str(line.trim()) {
                            Ok(v) => v,
                            Err(_) => break,
                        };
                        let resp = match req.get("t").and_then(|v| v.as_str()) {
                            Some("status") => serde_json::json!({ "t": "status", "d": status_j }),
                            Some("peers") => serde_json::json!({ "t": "peers", "d": peers_j }),
                            Some("ssh_session") => {
                                serde_json::json!({ "t": "ssh_session", "d": grant_j })
                            }
                            _ => serde_json::json!({
                                "t": "error",
                                "d": { "message": "unsupported mock verb" }
                            }),
                        };
                        let mut out = serde_json::to_vec(&resp).unwrap();
                        out.push(b'\n');
                        if reader.get_mut().write_all(&out).await.is_err() {
                            break;
                        }
                        let _ = reader.get_mut().flush().await;
                    }
                });
            }
        });

        (dir, sock_path, task)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mesh_status_strips_all_sensitive_host_fields() {
        let (_pk, _openssh, fp) = make_ed25519_pubkey([7u8; 32]);
        let status_json = serde_json::json!({
            "node_id": "aaaa1111bbbb2222cccc3333",
            "name": "secret-laptop",
            "version": "0.6.5",
            "mode": "service",
            "tenant_id": "tenant-alpha",
            "overlay_ip": "100.64.0.10",
            "overlay_ip6": "fd72:6f6f:6d6c::6440:a",
            "overlay_socks5_port": 41999,
            "connected": true,
            "config_path": "/etc/meshharbor/secret-config.toml",
            "srflx": { "candidates": ["203.0.113.55:41234"], "nat": "cone" },
            "lan_captures": [{ "prefix": "192.168.1.0/24", "via": "utun4" }],
            "orgs": [
                {
                    "label": "primary",
                    "server_url": "https://mesh.example.invalid",
                    "tenant_id": "tenant-alpha",
                    "agent_id": "aaaa1111bbbb2222cccc3333",
                    "primary": true,
                    "enabled": true,
                    "connected": true,
                    "overlay_ip": "100.64.0.10"
                }
            ]
        });
        let peers_json = serde_json::json!([
            {
                "node_id": "111122223333444455556666",
                "agent_id": "111122223333444455556666",
                "name": "gpu-box",
                "org": "primary",
                "overlay_ip": "100.64.0.21",
                "online": true,
                "connection": "direct",
                "rtt_ms": 9,
                "relay_local": "198.51.100.2:3478"
            },
            {
                "node_id": "999988887777666655554444",
                "agent_id": "999988887777666655554444",
                "name": "unauthorized-payroll-db",
                "org": "primary",
                "overlay_ip": "100.64.0.99",
                "online": true,
                "connection": "relay",
                "rtt_ms": 42,
                "relay_local": "198.51.100.3:3478"
            }
        ]);

        let (_dir, sock, task) =
            spawn_mock_localapi(status_json, peers_json, serde_json::json!({})).await;

        let peer_online = make_registered_peer(
            "gpu-box",
            "tenant-alpha",
            "111122223333444455556666",
            Some("primary"),
            &fp,
        );
        let peer_missing = make_registered_peer(
            "build-arm",
            "tenant-alpha",
            "deadbeefdeadbeefdeadbeef",
            Some("primary"),
            &fp,
        );
        let policy = make_policy(ToolsMode::FleetDev, vec![peer_online, peer_missing]);

        let val = handle_mesh_status_with_socket(&policy, Some(&sock))
            .await
            .unwrap();
        let serialized = serde_json::to_string(&val).unwrap();

        assert_eq!(val["connected"], serde_json::json!(true));
        assert_eq!(val["mode"], serde_json::json!("service"));
        assert_eq!(val["org_count"], serde_json::json!(1));
        assert_eq!(val["authorized_peers_count"], serde_json::json!(2));
        assert_eq!(val["authorized_peers_online"], serde_json::json!(1));

        // Verify ZERO host metadata leakage.
        for forbidden in [
            "100.64.0.10",
            "fd72:6f6f:6d6c",
            "aaaa1111bbbb2222cccc3333",
            "secret-config.toml",
            "203.0.113.55",
            "srflx",
            "config_path",
            "lan_captures",
            "41999",
            "unauthorized-payroll-db",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "mesh status leaked forbidden token: {forbidden} in {serialized}"
            );
        }

        task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mesh_peers_projects_only_authorized_peers_and_hides_relay_local() {
        let (_pk, _openssh, fp) = make_ed25519_pubkey([8u8; 32]);
        let status_json = serde_json::json!({
            "node_id": "selfnode0000111122223333",
            "name": "host-box",
            "mode": "service",
            "tenant_id": "tenant-alpha",
            "overlay_ip": "100.64.0.1",
            "connected": true
        });
        let peers_json = serde_json::json!([
            {
                "node_id": "peerauth1111222233334444",
                "agent_id": "peerauth1111222233334444",
                "name": "gpu-box",
                "org": "",
                "overlay_ip": "100.64.0.22",
                "online": true,
                "connection": "relay",
                "rtt_ms": 27,
                "relay_local": "198.51.100.44:50000",
                "relay_dst": "198.51.100.55:50001"
            },
            {
                "node_id": "unauth999988887777666655",
                "agent_id": "unauth999988887777666655",
                "name": "secret-finance-host",
                "org": "",
                "overlay_ip": "100.64.0.88",
                "online": true,
                "connection": "direct",
                "rtt_ms": 3,
                "relay_local": "198.51.100.77:50002"
            }
        ]);

        let (_dir, sock, task) =
            spawn_mock_localapi(status_json, peers_json, serde_json::json!({})).await;

        let peer = make_registered_peer(
            "gpu-box",
            "tenant-alpha",
            "peerauth1111222233334444",
            None,
            &fp,
        );
        let policy = make_policy(ToolsMode::FleetDev, vec![peer]);

        let val = handle_mesh_peers_with_socket(&policy, Some(&sock))
            .await
            .unwrap();
        let arr = val.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["alias"], serde_json::json!("gpu-box"));
        assert_eq!(arr[0]["online"], serde_json::json!(true));
        assert_eq!(arr[0]["connection"], serde_json::json!("relay"));
        assert_eq!(arr[0]["rtt_ms"], serde_json::json!(27));

        let serialized = serde_json::to_string(&val).unwrap();
        for forbidden in [
            "secret-finance-host",
            "unauth999988887777666655",
            "relay_local",
            "relay_dst",
            "198.51.100.44",
            "100.64.0.22",
            "100.64.0.88",
            "peerauth1111222233334444",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "mesh peers leaked forbidden token: {forbidden} in {serialized}"
            );
        }

        // Also check handle_mesh_describe rejects unauthorized peer cleanly.
        let desc_err = handle_mesh_describe_with_socket(&policy, "secret-finance-host", Some(&sock))
            .await
            .unwrap_err();
        assert_eq!(desc_err.code, "TARGET_NOT_AUTHORIZED");
        assert!(!desc_err.message.contains("secret-finance-host"));

        let desc_ok = handle_mesh_describe_with_socket(&policy, "gpu-box", Some(&sock))
            .await
            .unwrap();
        assert_eq!(desc_ok["alias"], serde_json::json!("gpu-box"));
        assert_eq!(desc_ok["allow_pty"], serde_json::json!(true));
        assert!(desc_ok.get("max_file_bytes").is_some());

        task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn self_target_is_rejected_with_self_target_forbidden() {
        let (_pk, openssh, fp) = make_ed25519_pubkey([9u8; 32]);
        let status_json = serde_json::json!({
            "node_id": "selfid111122223333444455",
            "name": "local-dev-mac",
            "mode": "service",
            "tenant_id": "tenant-alpha",
            "overlay_ip": "100.64.1.1",
            "overlay_ip6": "fd72:6f6f:6d6c::6440:101",
            "connected": true,
            "orgs": [
                {
                    "label": "secondary",
                    "tenant_id": "tenant-beta",
                    "agent_id": "selforg2222333344445555",
                    "primary": false,
                    "overlay_ip": "100.64.2.1"
                }
            ]
        });

        // Case 1: peer has a different agent_id, but its overlay_ip matches local host's overlay_ip.
        let peers_json = serde_json::json!([
            {
                "node_id": "sneakypeer00001111222233",
                "agent_id": "sneakypeer00001111222233",
                "name": "sneaky-self",
                "org": "",
                "overlay_ip": "100.64.1.1",
                "online": true,
                "connection": "direct",
                "rtt_ms": 0
            },
            {
                "node_id": "loopbackpeer111122223333",
                "agent_id": "loopbackpeer111122223333",
                "name": "loopback-grant-peer",
                "org": "",
                "overlay_ip": "100.64.1.50",
                "online": true,
                "connection": "direct",
                "rtt_ms": 1
            }
        ]);

        // Grant returns 127.0.0.1 for case 3.
        let grant_json = serde_json::json!({
            "request_id": "req-1",
            "node": "loopbackpeer111122223333",
            "address": "127.0.0.1",
            "port": 2222,
            "host_pubkey": openssh
        });

        let (_dir, sock, task) = spawn_mock_localapi(status_json, peers_json, grant_json).await;

        // Vector A: registered agent_id equals status.node_id.
        let self_node_peer = make_registered_peer(
            "self-node",
            "tenant-alpha",
            "selfid111122223333444455",
            None,
            &fp,
        );
        let err_a = establish_ssh_session_with_socket(None, &self_node_peer, "meshharbor", 60, Some(&sock))
            .await
            .err()
            .expect("self node_id must be rejected");
        assert_eq!(err_a.code, "SELF_TARGET_FORBIDDEN");
        assert!(!err_a.message.contains("mock-meshharbor.sock"));
        assert!(!err_a.message.contains("100.64.1.1"));

        // Vector B: registered agent_id equals secondary org's agent_id.
        let self_org_peer = make_registered_peer(
            "self-org",
            "tenant-beta",
            "selforg2222333344445555",
            Some("secondary"),
            &fp,
        );
        let err_b = establish_ssh_session_with_socket(None, &self_org_peer, "meshharbor", 60, Some(&sock))
            .await
            .err()
            .expect("self org agent_id must be rejected");
        assert_eq!(err_b.code, "SELF_TARGET_FORBIDDEN");

        // Vector C: peer's overlay_ip equals status.overlay_ip.
        let self_ip_peer = make_registered_peer(
            "sneaky-self",
            "tenant-alpha",
            "sneakypeer00001111222233",
            None,
            &fp,
        );
        let err_c = establish_ssh_session_with_socket(None, &self_ip_peer, "meshharbor", 60, Some(&sock))
            .await
            .err()
            .expect("self overlay_ip must be rejected");
        assert_eq!(err_c.code, "SELF_TARGET_FORBIDDEN");

        // Vector D: grant address is 127.0.0.1 loopback.
        let loopback_peer = make_registered_peer(
            "loopback-grant-peer",
            "tenant-alpha",
            "loopbackpeer111122223333",
            None,
            &fp,
        );
        let err_d = establish_ssh_session_with_socket(None, &loopback_peer, "meshharbor", 60, Some(&sock))
            .await
            .err()
            .expect("loopback grant address must be rejected");
        assert_eq!(err_d.code, "SELF_TARGET_FORBIDDEN");
        assert!(!err_d.message.contains("127.0.0.1"));

        // Vector E: registration also rejects self-target.
        let reg_err = discover_peer_for_registration_async("selfid111122223333444455", None, Some(&sock))
            .await
            .unwrap_err();
        assert!(matches!(reg_err, BerthError::InvalidArgument(_)));

        task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn host_key_fingerprint_mismatch_is_rejected() {
        let (_pk_a, _openssh_a, fp_a) = make_ed25519_pubkey([11u8; 32]);
        let (_pk_b, openssh_b, _fp_b) = make_ed25519_pubkey([22u8; 32]);

        let status_json = serde_json::json!({
            "node_id": "selfnode0000",
            "name": "local-box",
            "mode": "service",
            "tenant_id": "tenant-alpha",
            "overlay_ip": "100.64.0.1",
            "connected": true
        });
        let peers_json = serde_json::json!([
            {
                "node_id": "remotepeer9999",
                "agent_id": "remotepeer9999",
                "name": "gpu-box",
                "org": "",
                "overlay_ip": "100.64.0.55",
                "online": true,
                "connection": "direct",
                "rtt_ms": 5
            }
        ]);
        // Server returns key B, while peer registration pinned key A's fingerprint.
        let grant_json = serde_json::json!({
            "request_id": "req-mismatch",
            "node": "remotepeer9999",
            "address": "100.64.0.55",
            "port": 2222,
            "host_pubkey": openssh_b
        });

        let (_dir, sock, task) = spawn_mock_localapi(status_json, peers_json, grant_json).await;

        let peer = make_registered_peer("gpu-box", "tenant-alpha", "remotepeer9999", None, &fp_a);
        let policy = make_policy(ToolsMode::FleetDev, vec![peer.clone()]);

        let (_client_tx, client_rx) = mpsc::channel(4);
        let (server_tx, mut server_rx) = mpsc::channel(8);
        let (_cancel_tx, cancel_rx) = watch::channel(CancelReason::None);
        let setup_ready = Arc::new(AtomicBool::new(false));

        let outcome = handle_mesh_ssh_exec_with_socket(
            &policy,
            &peer,
            "meshharbor",
            "uname -a",
            60,
            client_rx,
            server_tx,
            cancel_rx,
            setup_ready,
            Some(&sock),
        )
        .await;

        assert!(matches!(
            outcome,
            RemoteExitOutcome::RemoteOutcomeUnknown { .. }
        ));
        let frame = server_rx.recv().await.expect("expected error frame");
        match frame {
            ToolServerFrame::Error { error } => {
                assert_eq!(error.code, "HOST_KEY_MISMATCH");
                assert!(!error.message.contains("100.64.0.55"));
                assert!(!error.message.contains("mock-meshharbor.sock"));
            }
            other => panic!("expected ToolServerFrame::Error, got {other:?}"),
        }

        task.abort();

        // Also verify absent host_pubkey fails closed with HOST_KEY_MISMATCH.
        let missing_grant = serde_json::json!({
            "request_id": "req-missing-key",
            "node": "remotepeer9999",
            "address": "100.64.0.55",
            "port": 2222
        });
        let status_json2 = serde_json::json!({
            "node_id": "selfnode0000",
            "name": "local-box",
            "mode": "service",
            "tenant_id": "tenant-alpha",
            "overlay_ip": "100.64.0.1",
            "connected": true
        });
        let peers_json2 = serde_json::json!([
            {
                "node_id": "remotepeer9999",
                "agent_id": "remotepeer9999",
                "name": "gpu-box",
                "org": "",
                "overlay_ip": "100.64.0.55",
                "online": true,
                "connection": "direct",
                "rtt_ms": 5
            }
        ]);
        let (_dir2, sock2, task2) =
            spawn_mock_localapi(status_json2, peers_json2, missing_grant).await;
        let err_missing = establish_ssh_session_with_socket(None, &peer, "meshharbor", 60, Some(&sock2))
            .await
            .err()
            .expect("missing host_pubkey must be rejected");
        assert_eq!(err_missing.code, "HOST_KEY_MISMATCH");
        task2.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn discover_peer_for_registration_pins_sha256_fingerprint() {
        let (_pk, openssh, expected_fp) = make_ed25519_pubkey([33u8; 32]);

        let status_json = serde_json::json!({
            "node_id": "localnode0001",
            "name": "workstation",
            "mode": "service",
            "tenant_id": "tenant-prod",
            "overlay_ip": "100.64.0.1",
            "connected": true,
            "orgs": [
                {
                    "label": "primary",
                    "tenant_id": "tenant-prod",
                    "agent_id": "localnode0001",
                    "primary": true,
                    "overlay_ip": "100.64.0.1"
                }
            ]
        });
        let peers_json = serde_json::json!([
            {
                "node_id": "gpuagent123456",
                "agent_id": "gpuagent123456",
                "name": "GPU-Node-01",
                "org": "primary",
                "overlay_ip": "100.64.0.42",
                "online": true,
                "connection": "direct",
                "rtt_ms": 4
            }
        ]);
        let grant_json = serde_json::json!({
            "request_id": "req-reg",
            "node": "gpuagent123456",
            "address": "100.64.0.42",
            "port": 2222,
            "host_pubkey": openssh
        });

        let (_dir, sock, task) = spawn_mock_localapi(status_json, peers_json, grant_json).await;

        let peer = discover_peer_for_registration_async("gpu-node-01", None, Some(&sock))
            .await
            .unwrap();
        assert_eq!(peer.alias, "gpu-node-01");
        assert_eq!(peer.agent_id, "gpuagent123456");
        assert_eq!(peer.tenant_id, "tenant-prod");
        assert_eq!(peer.org.as_deref(), Some("primary"));
        assert_eq!(peer.host_key_sha256, expected_fp);
        assert!(peer.default_enabled);
        assert_eq!(peer.operations, default_fleet_dev_ops());

        task.abort();
    }

    #[tokio::test]
    async fn socks5_connect_handshake_ipv4_ipv6_domain_and_reject() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1) IPv4 success + echo payload
            {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await.unwrap();
                assert_eq!(g, [0x05, 0x01, 0x00]);
                s.write_all(&[0x05, 0x00]).await.unwrap();

                let mut req = [0u8; 10];
                s.read_exact(&mut req).await.unwrap();
                assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x01]);
                assert_eq!(&req[4..8], &[100, 64, 0, 9]);
                assert_eq!(u16::from_be_bytes([req[8], req[9]]), 2222);

                // Reply with IPv4 bound addr + immediate payload bytes.
                s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                s.write_all(b"SSH-2.0-mock\r\n").await.unwrap();
            }

            // 2) IPv6 success
            {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await.unwrap();
                s.write_all(&[0x05, 0x00]).await.unwrap();

                let mut req = [0u8; 22];
                s.read_exact(&mut req).await.unwrap();
                assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x04]);
                assert_eq!(u16::from_be_bytes([req[20], req[21]]), 22);

                // Reply with IPv6 bound addr (16 bytes + 2 port bytes).
                let mut rep = vec![0x05, 0x00, 0x00, 0x04];
                rep.extend_from_slice(&[0u8; 18]);
                s.write_all(&rep).await.unwrap();
            }

            // 3) Domain success + domain reply
            {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await.unwrap();
                s.write_all(&[0x05, 0x00]).await.unwrap();

                let mut head = [0u8; 5];
                s.read_exact(&mut head).await.unwrap();
                assert_eq!(&head[..4], &[0x05, 0x01, 0x00, 0x03]);
                let dlen = head[4] as usize;
                let mut rest = vec![0u8; dlen + 2];
                s.read_exact(&mut rest).await.unwrap();
                assert_eq!(&rest[..dlen], b"peer.mesh.internal");

                let mut rep = vec![0x05, 0x00, 0x00, 0x03, 4];
                rep.extend_from_slice(b"bind");
                rep.extend_from_slice(&[0, 0]);
                s.write_all(&rep).await.unwrap();
            }

            // 4) Rejection (REP=0x05 connection refused)
            {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await.unwrap();
                s.write_all(&[0x05, 0x00]).await.unwrap();

                let mut req = [0u8; 10];
                s.read_exact(&mut req).await.unwrap();
                s.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            }
        });

        // Client 1: IPv4 + verify stream positioned at banner
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        socks5_connect(&mut c1, "100.64.0.9", 2222).await.unwrap();
        let mut banner = [0u8; 14];
        c1.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-mock\r\n");

        // Client 2: IPv6
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        socks5_connect(&mut c2, "fd72:6f6f:6d6c::6440:9", 22)
            .await
            .unwrap();

        // Client 3: Domain
        let mut c3 = TcpStream::connect(addr).await.unwrap();
        socks5_connect(&mut c3, "peer.mesh.internal", 2222)
            .await
            .unwrap();

        // Client 4: Rejected
        let mut c4 = TcpStream::connect(addr).await.unwrap();
        assert!(socks5_connect(&mut c4, "100.64.0.9", 2222).await.is_err());

        server.await.unwrap();
    }

    #[tokio::test]
    async fn read_line_bounded_enforces_max_bytes() {
        let data = b"{\"t\":\"status\"}\n";
        let mut reader = BufReader::new(&data[..]);
        let line = read_line_bounded(&mut reader, 64).await.unwrap();
        assert_eq!(line, "{\"t\":\"status\"}\n");

        let oversized = [b'a'; 128];
        let mut reader2 = BufReader::new(&oversized[..]);
        let err = read_line_bounded(&mut reader2, 32).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn remote_staging_path_is_sibling_and_posix_rename_wire_encodes_correctly() {
        let staged = derive_remote_staging_path("/tmp/dir/report.bin");
        assert!(staged.starts_with("/tmp/dir/.berth-cp-"));
        assert!(staged.ends_with(".part"));

        let root_staged = derive_remote_staging_path("/report.bin");
        assert!(root_staged.starts_with("/.berth-cp-"));

        let rel_staged = derive_remote_staging_path("report.bin");
        assert!(rel_staged.starts_with(".berth-cp-"));

        let wire = encode_posix_rename_payload("/a/tmp", "/a/dst").unwrap();
        assert_eq!(&wire[..4], &6u32.to_be_bytes());
        assert_eq!(&wire[4..10], b"/a/tmp");
        assert_eq!(&wire[10..14], &6u32.to_be_bytes());
        assert_eq!(&wire[14..20], b"/a/dst");
    }

    #[test]
    fn session_byte_reservation_enforces_cap_and_refunds_untransferred() {
        let counter = Arc::new(AtomicU64::new(0));
        {
            let mut guard = SessionByteReservation::reserve(Arc::clone(&counter), 100, 150).unwrap();
            assert_eq!(counter.load(Ordering::SeqCst), 100);
            // Second reservation exceeding cap fails.
            assert!(SessionByteReservation::reserve(Arc::clone(&counter), 60, 150).is_err());
            // Record 40 transferred, then drop without finish -> 60 refunded.
            guard.record_transferred(40);
        }
        assert_eq!(counter.load(Ordering::SeqCst), 40);

        // Next reservation up to 110 succeeds and commits only 90 -> 20 refunded.
        let guard2 = SessionByteReservation::reserve(Arc::clone(&counter), 110, 150).unwrap();
        assert_eq!(counter.load(Ordering::SeqCst), 150);
        guard2.finish(90);
        assert_eq!(counter.load(Ordering::SeqCst), 130);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn auto_discover_discovers_peers_enforces_denylist_static_pin_and_anti_self() {
        let (_pk, _openssh, pinned_fp) = make_ed25519_pubkey([19u8; 32]);
        let status_json = serde_json::json!({
            "node_id": "self111122223333",
            "name": "local-devbox",
            "mode": "service",
            "tenant_id": "tenant-alpha",
            "overlay_ip": "100.64.0.10",
            "connected": true,
            "orgs": [
                {
                    "label": "primary",
                    "tenant_id": "tenant-alpha",
                    "agent_id": "self111122223333",
                    "primary": true,
                    "overlay_ip": "100.64.0.10"
                }
            ]
        });
        let peers_json = serde_json::json!([
            {
                "node_id": "self111122223333",
                "name": "local-devbox",
                "org": "primary",
                "overlay_ip": "100.64.0.10",
                "online": true,
                "connection": "direct",
                "rtt_ms": 0,
                "agent_id": "self111122223333"
            },
            {
                "node_id": "peer-siat63",
                "name": "siat63",
                "org": "primary",
                "overlay_ip": "100.64.0.21",
                "online": true,
                "connection": "direct",
                "rtt_ms": 12,
                "agent_id": "aaaa2222bbbb3333"
            },
            {
                "node_id": "peer-router",
                "name": "home-router",
                "org": "primary",
                "overlay_ip": "100.64.0.22",
                "online": true,
                "connection": "relay",
                "rtt_ms": 40,
                "agent_id": "cccc4444dddd5555"
            },
            {
                "node_id": "peer-pinned",
                "name": "gpu-live-name",
                "org": "primary",
                "overlay_ip": "100.64.0.23",
                "online": true,
                "connection": "direct",
                "rtt_ms": 5,
                "agent_id": "eeee6666ffff7777"
            }
        ]);
        let (_dir, sock_path, task) =
            spawn_mock_localapi(status_json, peers_json, serde_json::json!({})).await;

        let mut pinned = make_registered_peer(
            "gpu-pin",
            "tenant-alpha",
            "eeee6666ffff7777",
            Some("primary"),
            &pinned_fp,
        );
        pinned.operations = std::collections::BTreeSet::from([
            MeshOp::Status,
            MeshOp::Peers,
            MeshOp::Describe,
            MeshOp::SshExec,
        ]);
        pinned.allowed_users = vec!["ops".to_string()];

        let mut policy = make_policy(ToolsMode::FleetDev, vec![pinned]);
        let mut auto_ops = default_fleet_dev_ops();
        auto_ops.remove(&MeshOp::CpUpload);
        policy.global_denied_ops.insert(MeshOp::CpUpload);
        policy.global_denied_peers = vec!["home-router".to_string()];
        policy.meshharbor_auto = Some(crate::tool_policy::AutoDiscoverMeshPolicy {
            operations: auto_ops,
            allowed_peers: Vec::new(),
            cli_allow_peers: Vec::new(),
            denied_peers: vec!["home-router".to_string()],
            allowed_users: Vec::new(),
            max_session_seconds: 600,
            idle_timeout_seconds: 120,
            max_file_bytes: 1024 * 1024,
            max_session_transfer_bytes: 4 * 1024 * 1024,
            remote_path_prefixes: Vec::new(),
        });

        // 1) `mh status` & `mh peers` show static pin + auto-discovered siat63,
        //    while hiding self (`local-devbox`) and denied `home-router`, and deduplicating `gpu-pin`.
        let status_out = handle_mesh_status_with_socket(&policy, Some(&sock_path))
            .await
            .unwrap();
        assert_eq!(status_out["authorized_peers_count"], 2);
        assert_eq!(status_out["authorized_peers_online"], 2);

        let peers_out = handle_mesh_peers_with_socket(&policy, Some(&sock_path))
            .await
            .unwrap();
        let arr = peers_out.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        let aliases: Vec<&str> = arr.iter().map(|v| v["alias"].as_str().unwrap()).collect();
        assert!(aliases.contains(&"gpu-pin"));
        assert!(aliases.contains(&"siat63"));
        assert!(!aliases.contains(&"home-router"));
        assert!(!aliases.contains(&"local-devbox"));
        assert!(!aliases.contains(&"gpu-live-name"));

        // 2) Auto-discovered peer resolves for allowed ops, rejects globally denied `cp_upload`.
        let dyn_peer = resolve_live_authorized_peer_with_socket(
            &policy,
            "siat63",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap();
        assert_eq!(dyn_peer.alias, "siat63");
        assert_eq!(dyn_peer.agent_id, "aaaa2222bbbb3333");
        assert!(dyn_peer.host_key_sha256.is_empty());

        let denied_op = resolve_live_authorized_peer_with_socket(
            &policy,
            "siat63",
            MeshOp::CpUpload,
            Some(&sock_path),
        )
        .await
        .unwrap_err();
        assert_eq!(denied_op.code, "OPERATION_DENIED");

        // 3) Denied peer is blocked BOTH by alias AND by its immutable hex agent_id!
        let denied_by_name = resolve_live_authorized_peer_with_socket(
            &policy,
            "home-router",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap_err();
        assert_eq!(denied_by_name.code, "TARGET_NOT_ALLOWED");

        let denied_by_id = resolve_live_authorized_peer_with_socket(
            &policy,
            "cccc4444dddd5555",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap_err();
        assert_eq!(denied_by_id.code, "TARGET_NOT_ALLOWED");

        // 4) Addressing a statically pinned peer by its live display name MUST still enforce its static pin!
        let via_live_name = resolve_live_authorized_peer_with_socket(
            &policy,
            "gpu-live-name",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap();
        assert_eq!(via_live_name.alias, "gpu-pin");
        assert_eq!(via_live_name.host_key_sha256, pinned_fp);
        assert_eq!(via_live_name.allowed_users, vec!["ops".to_string()]);

        let pin_op_denied = resolve_live_authorized_peer_with_socket(
            &policy,
            "gpu-live-name",
            MeshOp::SshPty,
            Some(&sock_path),
        )
        .await
        .unwrap_err();
        assert_eq!(pin_op_denied.code, "OPERATION_DENIED");

        // 5) Anti-self-loopback rejects local host by display name and by agent_id.
        let self_by_name = resolve_live_authorized_peer_with_socket(
            &policy,
            "local-devbox",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap_err();
        assert_eq!(self_by_name.code, "SELF_TARGET_FORBIDDEN");

        let self_by_id = resolve_live_authorized_peer_with_socket(
            &policy,
            "self111122223333",
            MeshOp::Describe,
            Some(&sock_path),
        )
        .await
        .unwrap_err();
        assert_eq!(self_by_id.code, "SELF_TARGET_FORBIDDEN");

        // 6) `mh describe` on auto-discovered peer succeeds and strips sensitive host fields.
        let desc = handle_mesh_describe_with_socket(&policy, "siat63", Some(&sock_path))
            .await
            .unwrap();
        assert_eq!(desc["alias"], "siat63");
        assert_eq!(desc["online"], true);
        let ops_vec: Vec<&str> = desc["operations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(!ops_vec.contains(&"cp_upload"));
        assert!(ops_vec.contains(&"ssh_exec"));

        task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn node_id_static_pin_deduplicates_skips_static_self_sanitizes_aliases_and_denies_by_live_name()
    {
        let (_pk, _openssh, pin_fp) = make_ed25519_pubkey([29u8; 32]);
        let status_json = serde_json::json!({
            "node_id": "self-node-99",
            "name": "local-box",
            "mode": "service",
            "tenant_id": "tenant-alpha",
            "overlay_ip": "100.64.0.10",
            "connected": true,
            "orgs": [
                {
                    "label": "primary",
                    "tenant_id": "tenant-alpha",
                    "agent_id": "self-agent-99",
                    "primary": true,
                    "overlay_ip": "100.64.0.10"
                }
            ]
        });
        let peers_json = serde_json::json!([
            {
                "node_id": "node-pin-1",
                "name": "live-gpu-name",
                "org": "primary",
                "overlay_ip": "100.64.0.31",
                "online": true,
                "connection": "direct",
                "rtt_ms": 8,
                "agent_id": "agent-pin-1"
            },
            {
                "node_id": "node-weird-2",
                "name": "/etc/passwd\n10.0.0.1",
                "org": "primary",
                "overlay_ip": "100.64.0.32",
                "online": true,
                "connection": "relay",
                "rtt_ms": 15,
                "agent_id": "agent-weird-2"
            },
            {
                "node_id": "node-denied-pin",
                "name": "forbidden-live",
                "org": "primary",
                "overlay_ip": "100.64.0.33",
                "online": true,
                "connection": "direct",
                "rtt_ms": 9,
                "agent_id": "agent-denied-pin"
            }
        ]);
        let (_dir, sock_path, task) =
            spawn_mock_localapi(status_json, peers_json, serde_json::json!({})).await;

        // Pin registered by `node_id` (`node-pin-1`) even though live peer ALSO has `agent-pin-1`!
        let mut pin_by_node = make_registered_peer(
            "gpu-node-pin",
            "tenant-alpha",
            "node-pin-1",
            Some("primary"),
            &pin_fp,
        );
        pin_by_node.operations = std::collections::BTreeSet::from([
            MeshOp::Status,
            MeshOp::Peers,
            MeshOp::Describe,
            MeshOp::SshExec,
        ]);
        // Static pin pointing to local host (P2-4: must be omitted from status/peers, not shown offline!).
        let pin_self = make_registered_peer(
            "my-self-pin",
            "tenant-alpha",
            "self-agent-99",
            Some("primary"),
            &pin_fp,
        );
        // Static pin whose alias is `safe-alias`, while its live name `forbidden-live` is in denied_peers!
        let pin_denied_live = make_registered_peer(
            "safe-alias",
            "tenant-alpha",
            "agent-denied-pin",
            Some("primary"),
            &pin_fp,
        );

        let mut policy = make_policy(
            ToolsMode::FleetDev,
            vec![pin_by_node, pin_self, pin_denied_live],
        );
        policy.global_denied_peers = vec!["forbidden-live".to_string()];
        policy.meshharbor_auto = Some(crate::tool_policy::AutoDiscoverMeshPolicy {
            operations: default_fleet_dev_ops(),
            allowed_peers: Vec::new(),
            cli_allow_peers: Vec::new(),
            denied_peers: vec!["forbidden-live".to_string()],
            allowed_users: Vec::new(),
            max_session_seconds: 600,
            idle_timeout_seconds: 120,
            max_file_bytes: 1024 * 1024,
            max_session_transfer_bytes: 4 * 1024 * 1024,
            remote_path_prefixes: Vec::new(),
        });

        // 1) `mh status` & `mh peers`:
        //    - `gpu-node-pin` appears ONCE (not duplicated as `live-gpu-name`)
        //    - `my-self-pin` is EXCLUDED (not shown as offline!)
        //    - `safe-alias` (`forbidden-live`) is EXCLUDED by live name denylist!
        //    - `node-weird-2` gets sanitized alias `agent-weird-2` (no path/newline/IP!)
        let st = handle_mesh_status_with_socket(&policy, Some(&sock_path))
            .await
            .unwrap();
        assert_eq!(st["authorized_peers_count"], 2);
        assert_eq!(st["authorized_peers_online"], 2);

        let ps = handle_mesh_peers_with_socket(&policy, Some(&sock_path))
            .await
            .unwrap();
        let arr = ps.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        let aliases: Vec<&str> = arr.iter().map(|v| v["alias"].as_str().unwrap()).collect();
        assert!(aliases.contains(&"gpu-node-pin"));
        assert!(aliases.contains(&"agent-weird-2"));
        assert!(!aliases.contains(&"live-gpu-name"));
        assert!(!aliases.contains(&"my-self-pin"));
        assert!(!aliases.contains(&"safe-alias"));

        // 2) Addressing `gpu-node-pin` by its distinct `agent-pin-1` STILL resolves to the static pin!
        let resolved_by_agent = resolve_live_authorized_peer_with_socket(
            &policy,
            "agent-pin-1",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap();
        assert_eq!(resolved_by_agent.alias, "gpu-node-pin");
        assert_eq!(resolved_by_agent.host_key_sha256, pin_fp);

        // And restricted op `ssh_pty` on `gpu-node-pin` is rejected even when addressed by `agent-pin-1`!
        let err_pty = resolve_live_authorized_peer_with_socket(
            &policy,
            "agent-pin-1",
            MeshOp::SshPty,
            Some(&sock_path),
        )
        .await
        .unwrap_err();
        assert_eq!(err_pty.code, "OPERATION_DENIED");

        // 3) Describing `safe-alias` (static pin whose live name is in denied_peers) is rejected!
        let err_denied_live =
            handle_mesh_describe_with_socket(&policy, "safe-alias", Some(&sock_path))
                .await
                .unwrap_err();
        assert_eq!(err_denied_live.code, "TARGET_NOT_ALLOWED");

        // 4) Synthetic auto-discovered peer (`host_key_sha256 == ""`) STILL verifies grant.host_pubkey!
        let (_synth_pk, synth_openssh, _) = make_ed25519_pubkey([42u8; 32]);
        let synth_peer = policy
            .synthesize_auto_peer("siat63", "tenant-alpha", "agent-weird-2", Some("primary".into()))
            .unwrap();
        assert!(synth_peer.host_key_sha256.is_empty());
        let self_ids = SelfIdentities {
            ids: HashSet::new(),
            ips: HashSet::new(),
            raw_ips: HashSet::new(),
        };
        // Valid host_pubkey succeeds:
        let ok_grant = LocalSshSessionGrant {
            address: Some("100.64.0.32".into()),
            port: Some(22),
            host_pubkey: Some(synth_openssh),
            error: None,
            two_factor: None,
        };
        assert!(verify_grant_and_extract_endpoint(ok_grant, &self_ids, &synth_peer).is_ok());
        // Missing host_pubkey fails closed with HOST_KEY_MISMATCH:
        let bad_grant = LocalSshSessionGrant {
            address: Some("100.64.0.32".into()),
            port: Some(22),
            host_pubkey: None,
            error: None,
            two_factor: None,
        };
        assert_eq!(
            verify_grant_and_extract_endpoint(bad_grant, &self_ids, &synth_peer)
                .unwrap_err()
                .code,
            "HOST_KEY_MISMATCH"
        );

        task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fallback_display_alias_never_grants_auth_and_colliding_names_project_unique_selectors()
    {
        let (_pk, _openssh, pin_fp) = make_ed25519_pubkey([51u8; 32]);
        let status_json = serde_json::json!({
            "node_id": "self-node-51",
            "name": "local-box",
            "mode": "service",
            "tenant_id": "tenant-alpha",
            "overlay_ip": "100.64.0.10",
            "connected": true,
            "orgs": [
                {
                    "label": "primary",
                    "tenant_id": "tenant-alpha",
                    "agent_id": "self-agent-51",
                    "primary": true,
                    "overlay_ip": "100.64.0.10"
                }
            ]
        });
        let peers_json = serde_json::json!([
            {
                "node_id": "###bad-id###",
                "name": "/etc/shadow",
                "org": "primary",
                "overlay_ip": "100.64.0.41",
                "online": true,
                "connection": "direct",
                "rtt_ms": 5,
                "agent_id": "###bad-id###"
            },
            {
                "node_id": "###",
                "name": "/etc/passwd",
                "org": "primary",
                "overlay_ip": "100.64.0.46",
                "online": true,
                "connection": "direct",
                "rtt_ms": 5,
                "agent_id": "###"
            },
            {
                "node_id": "node-worker-a",
                "name": "worker",
                "org": "primary",
                "overlay_ip": "100.64.0.42",
                "online": true,
                "connection": "direct",
                "rtt_ms": 6,
                "agent_id": "agent-worker-a"
            },
            {
                "node_id": "node-worker-b",
                "name": "worker",
                "org": "secondary",
                "overlay_ip": "100.64.0.43",
                "online": true,
                "connection": "relay",
                "rtt_ms": 20,
                "agent_id": "agent-worker-b"
            },
            {
                "node_id": "node-clash-dyn",
                "name": "gpu-pin",
                "org": "primary",
                "overlay_ip": "100.64.0.44",
                "online": true,
                "connection": "direct",
                "rtt_ms": 7,
                "agent_id": "agent-clash-dyn"
            },
            {
                "node_id": "node-clash-static-aid",
                "name": "agent-pin-real",
                "org": "primary",
                "overlay_ip": "100.64.0.47",
                "online": true,
                "connection": "direct",
                "rtt_ms": 7,
                "agent_id": "agent-clash-static-aid"
            },
            {
                "node_id": "node-pin-real",
                "name": "real-gpu",
                "org": "primary",
                "overlay_ip": "100.64.0.45",
                "online": true,
                "connection": "direct",
                "rtt_ms": 4,
                "agent_id": "agent-pin-real"
            }
        ]);
        let (_dir, sock_path, task) =
            spawn_mock_localapi(status_json, peers_json, serde_json::json!({})).await;

        // 1) P1-2: Neither sanitized `"bad-id"` nor literal fallback `"peer"` may satisfy allowlists!
        let mut fallback_policy = make_policy(ToolsMode::FleetDev, vec![]);
        fallback_policy.meshharbor_auto = Some(crate::tool_policy::AutoDiscoverMeshPolicy {
            operations: default_fleet_dev_ops(),
            allowed_peers: vec!["peer".to_string(), "bad-id".to_string()],
            cli_allow_peers: Vec::new(),
            denied_peers: Vec::new(),
            allowed_users: Vec::new(),
            max_session_seconds: 600,
            idle_timeout_seconds: 120,
            max_file_bytes: 1024 * 1024,
            max_session_transfer_bytes: 4 * 1024 * 1024,
            remote_path_prefixes: Vec::new(),
        });
        let fb_peers = handle_mesh_peers_with_socket(&fallback_policy, Some(&sock_path))
            .await
            .unwrap();
        assert_eq!(fb_peers.as_array().unwrap().len(), 0);
        for raw_id in ["###bad-id###", "###"] {
            let fb_err = resolve_live_authorized_peer_with_socket(
                &fallback_policy,
                raw_id,
                MeshOp::SshExec,
                Some(&sock_path),
            )
            .await
            .unwrap_err();
            assert_eq!(fb_err.code, "TARGET_NOT_ALLOWED");
        }

        // 1b) Denying the presentation fallback `"peer"` or `"bad-id"` MUST NOT falsely reject
        //     an otherwise permitted peer whose authoritative IDs (`###`, `###bad-id###`) are NOT denied!
        let mut deny_label_policy = make_policy(ToolsMode::FleetDev, vec![]);
        deny_label_policy.global_denied_peers = vec!["peer".to_string(), "bad-id".to_string()];
        deny_label_policy.meshharbor_auto = Some(crate::tool_policy::AutoDiscoverMeshPolicy {
            operations: default_fleet_dev_ops(),
            allowed_peers: vec!["###".to_string(), "###bad-id###".to_string()],
            cli_allow_peers: Vec::new(),
            denied_peers: vec!["peer".to_string(), "bad-id".to_string()],
            allowed_users: Vec::new(),
            max_session_seconds: 600,
            idle_timeout_seconds: 120,
            max_file_bytes: 1024 * 1024,
            max_session_transfer_bytes: 4 * 1024 * 1024,
            remote_path_prefixes: Vec::new(),
        });
        let p_fallback = resolve_live_authorized_peer_with_socket(
            &deny_label_policy,
            "###",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap();
        assert_eq!(p_fallback.alias, "peer");
        assert!(deny_label_policy.check_op(&p_fallback, MeshOp::SshExec).is_ok());

        let p_sanitized = resolve_live_authorized_peer_with_socket(
            &deny_label_policy,
            "###bad-id###",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap();
        assert_eq!(p_sanitized.alias, "bad-id");
        assert!(deny_label_policy.check_op(&p_sanitized, MeshOp::SshExec).is_ok());

        // 2) Round 3 P1: Colliding dynamic names (`worker`), static-alias collision (`gpu-pin`),
        //    AND cross-identifier collision (dynamic display name == static pin `agent_id` `"agent-pin-real"`)
        //    all project unique selectors verified through the actual resolver; unresolvable
        //    non-safe peers (`###`, `###bad-id###`) are suppressed fail-closed!
        let static_pin = make_registered_peer(
            "gpu-pin",
            "tenant-alpha",
            "agent-pin-real",
            Some("primary"),
            &pin_fp,
        );
        let mut collide_policy = make_policy(ToolsMode::FleetDev, vec![static_pin]);
        collide_policy.meshharbor_auto = Some(crate::tool_policy::AutoDiscoverMeshPolicy {
            operations: default_fleet_dev_ops(),
            allowed_peers: Vec::new(),
            cli_allow_peers: Vec::new(),
            denied_peers: Vec::new(),
            allowed_users: Vec::new(),
            max_session_seconds: 600,
            idle_timeout_seconds: 120,
            max_file_bytes: 1024 * 1024,
            max_session_transfer_bytes: 4 * 1024 * 1024,
            remote_path_prefixes: Vec::new(),
        });
        let listed = handle_mesh_peers_with_socket(&collide_policy, Some(&sock_path))
            .await
            .unwrap();
        let aliases: Vec<&str> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["alias"].as_str().unwrap())
            .collect();
        assert!(aliases.contains(&"gpu-pin"));
        assert!(aliases.contains(&"agent-clash-dyn"));
        assert!(aliases.contains(&"agent-clash-static-aid"));
        assert!(aliases.contains(&"agent-worker-a"));
        assert!(aliases.contains(&"agent-worker-b"));
        assert!(!aliases.contains(&"worker"));
        assert!(!aliases.contains(&"agent-pin-real"));
        assert!(!aliases.contains(&"peer"));
        assert!(!aliases.contains(&"bad-id"));

        // Every projected selector resolves unambiguously to its distinct peer!
        let p_static = resolve_live_authorized_peer_with_socket(
            &collide_policy,
            "gpu-pin",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap();
        assert_eq!(p_static.agent_id, "agent-pin-real");
        let p_clash = resolve_live_authorized_peer_with_socket(
            &collide_policy,
            "agent-clash-dyn",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap();
        assert_eq!(p_clash.agent_id, "agent-clash-dyn");
        let p_clash_aid = resolve_live_authorized_peer_with_socket(
            &collide_policy,
            "agent-clash-static-aid",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap();
        assert_eq!(p_clash_aid.agent_id, "agent-clash-static-aid");
        let p_wa = resolve_live_authorized_peer_with_socket(
            &collide_policy,
            "agent-worker-a",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap();
        assert_eq!(p_wa.agent_id, "agent-worker-a");
        let p_wb = resolve_live_authorized_peer_with_socket(
            &collide_policy,
            "agent-worker-b",
            MeshOp::SshExec,
            Some(&sock_path),
        )
        .await
        .unwrap();
        assert_eq!(p_wb.agent_id, "agent-worker-b");

        task.abort();
    }
}
