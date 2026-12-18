#![forbid(unsafe_code)]

//! Host-side immutable session tool policy, verified `tools.toml` configuration
//! loader/writer, and kernel-FD-pinned safe workspace file operations for the
//! Berth typed tool broker.
//!
//! Security invariants:
//! 1. **Fail-closed configuration verification**: `tools.toml` and its enclosing
//!    config directory must never be symlinks; on Unix `tools.toml` must be a
//!    regular file owned by the current effective UID (or root) and never
//!    group- or world-writable (`mode & 0o022 == 0`).
//! 2. **Immutable session snapshot**: `SessionToolPolicy` is resolved once at
//!    session launch from verified `tools.toml` plus explicit CLI overrides;
//!    guest-side processes have zero ability to widen peers, operations, users,
//!    or path boundaries.
//! 3. **Zero-`unsafe` kernel-pinned workspace I/O**: Every local upload/download
//!    path is validated lexically against `workspace_root` and
//!    `denied_local_paths`, then traversed component-by-component via
//!    `rustix::fs::openat` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and
//!    `st_dev` mount-boundary verification, rejecting symlinks, cross-mount
//!    escapes, non-regular files, and multi-hardlink aliases (`st_nlink != 1`).
//!    Downloads stage into an `O_CREAT | O_EXCL | O_NOFOLLOW` `0600` temp file
//!    in the pinned parent directory and publish atomically via `renameat` or
//!    auto-unlink on `Drop`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::berth::BerthError;

/// Configuration file name stored under Berth's config directory (`~/.config/berth/tools.toml`).
pub const TOOLS_CONFIG_FILENAME: &str = "tools.toml";

/// Default SSH login username for MeshHarbor peers when none is explicitly configured or requested.
pub const DEFAULT_MH_SSH_USER: &str = "meshharbor";

/// Maximum permitted size of `tools.toml` (1 MiB) to prevent unbounded reads.
const MAX_TOOLS_CONFIG_BYTES: u64 = 1024 * 1024;

/// Maximum permitted length of a remote path argument.
const MAX_REMOTE_PATH_BYTES: usize = 4096;

/// Session-wide tool broker operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolsMode {
    Off,
    StrictReadOnly,
    FleetDev,
}

impl Default for ToolsMode {
    fn default() -> Self {
        Self::FleetDev
    }
}

impl ToolsMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::StrictReadOnly => "strict-read-only",
            Self::FleetDev => "fleet-dev",
        }
    }
}

impl fmt::Display for ToolsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed MeshHarbor operations authorized per peer in `tools.toml` and `SessionToolPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshOp {
    Status,
    Peers,
    Describe,
    SshExec,
    SshPty,
    CpUpload,
    CpDownload,
}

impl MeshOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Peers => "peers",
            Self::Describe => "describe",
            Self::SshExec => "ssh_exec",
            Self::SshPty => "ssh_pty",
            Self::CpUpload => "cp_upload",
            Self::CpDownload => "cp_download",
        }
    }
}

impl fmt::Display for MeshOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// All 7 `MeshOp` variants enabled by default in `fleet-dev` mode.
pub fn default_fleet_dev_ops() -> BTreeSet<MeshOp> {
    BTreeSet::from([
        MeshOp::Status,
        MeshOp::Peers,
        MeshOp::Describe,
        MeshOp::SshExec,
        MeshOp::SshPty,
        MeshOp::CpUpload,
        MeshOp::CpDownload,
    ])
}

/// Strictly read-only `MeshOp` subset (`status`, `peers`, `describe`).
pub fn strict_read_only_ops() -> BTreeSet<MeshOp> {
    BTreeSet::from([MeshOp::Status, MeshOp::Peers, MeshOp::Describe])
}

fn default_true() -> bool {
    true
}

fn default_max_concurrent_ops() -> usize {
    8
}

fn default_max_session_secs() -> u64 {
    3600
}

fn default_idle_timeout_secs() -> u64 {
    900
}

fn default_max_file_bytes() -> u64 {
    512 * 1024 * 1024
}

fn default_max_session_transfer_bytes() -> u64 {
    2 * 1024 * 1024 * 1024
}

/// Top-level `[tools]` section in `tools.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsSection {
    #[serde(default)]
    pub mode: ToolsMode,
    #[serde(default = "default_max_concurrent_ops")]
    pub max_concurrent_ops: usize,
}

impl Default for ToolsSection {
    fn default() -> Self {
        Self {
            mode: ToolsMode::default(),
            max_concurrent_ops: default_max_concurrent_ops(),
        }
    }
}

/// `[meshharbor]` section in `tools.toml`.
///
/// Supports tool-level command allowlist/denylist (`allowed_ops`, `denied_ops`),
/// zero-registration peer auto-discovery (`auto_discover = true`), optional
/// peer allowlist/denylist (`allowed_peers`, `denied_peers`), and optional
/// per-peer static pins under `[meshharbor.peers.<alias>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshHarborToolsSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub auto_discover: bool,
    #[serde(default = "default_fleet_dev_ops")]
    pub allowed_ops: BTreeSet<MeshOp>,
    #[serde(default)]
    pub denied_ops: BTreeSet<MeshOp>,
    #[serde(default)]
    pub allowed_peers: Vec<String>,
    #[serde(default)]
    pub denied_peers: Vec<String>,
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default = "default_max_session_secs")]
    pub max_session_seconds: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_seconds: u64,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default = "default_max_session_transfer_bytes")]
    pub max_session_transfer_bytes: u64,
    #[serde(default)]
    pub remote_path_prefixes: Vec<String>,
    #[serde(default)]
    pub peers: BTreeMap<String, RegisteredMeshPeer>,
}

impl Default for MeshHarborToolsSection {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_discover: false,
            allowed_ops: default_fleet_dev_ops(),
            denied_ops: BTreeSet::new(),
            allowed_peers: Vec::new(),
            denied_peers: Vec::new(),
            allowed_users: Vec::new(),
            max_session_seconds: default_max_session_secs(),
            idle_timeout_seconds: default_idle_timeout_secs(),
            max_file_bytes: default_max_file_bytes(),
            max_session_transfer_bytes: default_max_session_transfer_bytes(),
            remote_path_prefixes: Vec::new(),
            peers: BTreeMap::new(),
        }
    }
}

/// Parses a CLI operation name or shorthand (`ssh` -> `[ssh_exec, ssh_pty]`,
/// `cp` -> `[cp_upload, cp_download]`, `all` -> all 7 operations) into concrete `MeshOp`s.
pub fn parse_mesh_ops_spec(raw: &str) -> Result<Vec<MeshOp>, BerthError> {
    let mut out = Vec::new();
    for token in raw.split(',') {
        let norm = token.trim().to_ascii_lowercase().replace('-', "_");
        if norm.is_empty() {
            continue;
        }
        match norm.as_str() {
            "status" => out.push(MeshOp::Status),
            "peers" => out.push(MeshOp::Peers),
            "describe" => out.push(MeshOp::Describe),
            "ssh_exec" => out.push(MeshOp::SshExec),
            "ssh_pty" | "pty" => out.push(MeshOp::SshPty),
            "ssh" => {
                out.push(MeshOp::SshExec);
                out.push(MeshOp::SshPty);
            }
            "cp_upload" | "upload" => out.push(MeshOp::CpUpload),
            "cp_download" | "download" => out.push(MeshOp::CpDownload),
            "cp" => {
                out.push(MeshOp::CpUpload);
                out.push(MeshOp::CpDownload);
            }
            "all" => out.extend(default_fleet_dev_ops()),
            "read_only" | "readonly" => out.extend(strict_read_only_ops()),
            other => {
                return Err(BerthError::InvalidArgument(format!(
                    "unknown MeshHarbor operation `{other}` (expected status, peers, describe, ssh, ssh_exec, ssh_pty, cp, cp_upload, cp_download, read-only, or all)"
                )));
            }
        }
    }
    if out.is_empty() {
        return Err(BerthError::InvalidArgument(
            "expected at least one MeshHarbor operation name".into(),
        ));
    }
    Ok(out)
}

/// Root schema of `~/.config/berth/tools.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsConfigFile {
    #[serde(default)]
    pub tools: ToolsSection,
    #[serde(default)]
    pub meshharbor: MeshHarborToolsSection,
}

/// A single registered MeshHarbor peer entry under `[meshharbor.peers.<alias>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredMeshPeer {
    #[serde(skip)]
    pub alias: String,
    pub tenant_id: String,
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    pub host_key_sha256: String,
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default = "default_fleet_dev_ops")]
    pub operations: BTreeSet<MeshOp>,
    #[serde(default = "default_true")]
    pub default_enabled: bool,
    #[serde(default = "default_max_session_secs")]
    pub max_session_seconds: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_seconds: u64,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default = "default_max_session_transfer_bytes")]
    pub max_session_transfer_bytes: u64,
    #[serde(default)]
    pub remote_path_prefixes: Vec<String>,
}

/// Parses a CLI or config `ToolsMode` string (`off`, `strict-read-only`, `fleet-dev`).
pub fn parse_tools_mode(raw: &str) -> Result<ToolsMode, BerthError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => Ok(ToolsMode::Off),
        "strict-read-only" | "strict_read_only" => Ok(ToolsMode::StrictReadOnly),
        "fleet-dev" | "fleet_dev" => Ok(ToolsMode::FleetDev),
        other => Err(BerthError::InvalidArgument(format!(
            "tools mode must be `off`, `strict-read-only`, or `fleet-dev`; got `{other}`"
        ))),
    }
}

/// Validates and normalizes an SSH SHA-256 host key fingerprint (`"SHA256:..."`).
///
/// Requires the `"SHA256:"` prefix (case-insensitive on input, normalized to uppercase
/// `"SHA256:"`) followed by a non-empty, ASCII-printable, whitespace-free digest.
pub fn normalize_host_key_fingerprint(raw: &str) -> Result<String, BerthError> {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(BerthError::InvalidConfig(
            "host_key_sha256 must not contain control characters".into(),
        ));
    }
    let trimmed = raw.trim();
    let Some(prefix) = trimmed.get(..7) else {
        return Err(BerthError::InvalidConfig(
            "host_key_sha256 must start with `SHA256:` followed by a non-empty digest".into(),
        ));
    };
    if !prefix.eq_ignore_ascii_case("SHA256:") {
        return Err(BerthError::InvalidConfig(
            "host_key_sha256 must start with `SHA256:`".into(),
        ));
    }
    let digest = &trimmed[7..];
    if digest.is_empty()
        || digest.len() > 256
        || !digest.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(BerthError::InvalidConfig(
            "host_key_sha256 digest must be non-empty ASCII printable with no whitespace".into(),
        ));
    }
    Ok(format!("SHA256:{digest}"))
}

/// Returns `<config_dir>/tools.toml`.
pub fn tools_config_path(config_dir: &Path) -> PathBuf {
    config_dir.join(TOOLS_CONFIG_FILENAME)
}

fn is_safe_peer_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 128
        && alias != "."
        && alias != ".."
        && !alias.starts_with('-')
        && alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_agent_id(agent_id: &str) -> bool {
    !agent_id.is_empty()
        && agent_id.len() <= 128
        && agent_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_safe_ssh_username(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && user != "."
        && user != ".."
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_and_normalize_tools_config(cfg: &mut ToolsConfigFile) -> Result<(), BerthError> {
    if cfg.tools.max_concurrent_ops == 0 {
        return Err(BerthError::InvalidConfig(
            "tools.max_concurrent_ops must be greater than zero".into(),
        ));
    }

    // Validate tool-level [meshharbor] defaults and allow/deny lists.
    for entry in &cfg.meshharbor.allowed_peers {
        if !is_safe_peer_alias(entry) {
            return Err(BerthError::InvalidConfig(format!(
                "meshharbor.allowed_peers contains invalid peer selector `{entry}`"
            )));
        }
    }
    for entry in &cfg.meshharbor.denied_peers {
        if !is_safe_peer_alias(entry) {
            return Err(BerthError::InvalidConfig(format!(
                "meshharbor.denied_peers contains invalid peer selector `{entry}`"
            )));
        }
    }
    for user in &cfg.meshharbor.allowed_users {
        if !is_safe_ssh_username(user) {
            return Err(BerthError::InvalidConfig(format!(
                "meshharbor.allowed_users contains invalid SSH username `{user}`"
            )));
        }
    }
    if cfg.meshharbor.max_session_seconds == 0 {
        return Err(BerthError::InvalidConfig(
            "meshharbor.max_session_seconds must be greater than zero".into(),
        ));
    }
    if cfg.meshharbor.idle_timeout_seconds == 0 {
        return Err(BerthError::InvalidConfig(
            "meshharbor.idle_timeout_seconds must be greater than zero".into(),
        ));
    }
    if cfg.meshharbor.max_file_bytes == 0 {
        return Err(BerthError::InvalidConfig(
            "meshharbor.max_file_bytes must be greater than zero".into(),
        ));
    }
    if cfg.meshharbor.max_session_transfer_bytes == 0 {
        return Err(BerthError::InvalidConfig(
            "meshharbor.max_session_transfer_bytes must be greater than zero".into(),
        ));
    }
    for prefix in &cfg.meshharbor.remote_path_prefixes {
        if prefix.is_empty()
            || prefix.len() > MAX_REMOTE_PATH_BYTES
            || prefix.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(BerthError::InvalidConfig(
                "meshharbor.remote_path_prefixes contains an invalid prefix".into(),
            ));
        }
    }

    let mut seen_aliases_lower: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_agent_ids: BTreeMap<String, String> = BTreeMap::new();

    for (key, peer) in &mut cfg.meshharbor.peers {
        if !is_safe_peer_alias(key) {
            return Err(BerthError::InvalidConfig(format!(
                "invalid MeshHarbor peer alias `{key}` (expected non-empty [A-Za-z0-9._-], not starting with `-`)"
            )));
        }
        let lower_alias = key.to_ascii_lowercase();
        if let Some(prev) = seen_aliases_lower.insert(lower_alias, key.clone()) {
            return Err(BerthError::InvalidConfig(format!(
                "ambiguous case-colliding MeshHarbor peer aliases `{prev}` and `{key}`"
            )));
        }

        peer.alias = key.clone();

        if peer.tenant_id.is_empty()
            || peer.tenant_id.len() > 256
            || !peer.tenant_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(BerthError::InvalidConfig(format!(
                "peer `{key}` must have a non-empty whitespace-free tenant_id"
            )));
        }

        if !is_safe_agent_id(&peer.agent_id) {
            return Err(BerthError::InvalidConfig(format!(
                "peer `{key}` has invalid agent_id `{}` (expected non-empty ASCII alphanumeric, `-`, or `_`)",
                peer.agent_id
            )));
        }

        let agent_key = peer.agent_id.to_ascii_lowercase();
        if let Some(prev_alias) = seen_agent_ids.insert(agent_key, key.clone()) {
            return Err(BerthError::InvalidConfig(format!(
                "duplicate agent_id `{}` registered under multiple peer aliases (`{prev_alias}` and `{key}`)",
                peer.agent_id
            )));
        }

        if let Some(org) = &peer.org {
            if org.trim().is_empty()
                || org.len() > 256
                || org.bytes().any(|b| b.is_ascii_control())
            {
                return Err(BerthError::InvalidConfig(format!(
                    "peer `{key}` has invalid org value"
                )));
            }
        }

        peer.host_key_sha256 = normalize_host_key_fingerprint(&peer.host_key_sha256).map_err(
            |e| BerthError::InvalidConfig(format!("peer `{key}`: {e}")),
        )?;

        for user in &peer.allowed_users {
            if !is_safe_ssh_username(user) {
                return Err(BerthError::InvalidConfig(format!(
                    "peer `{key}` contains invalid allowed_users entry `{user}`"
                )));
            }
        }

        if peer.max_session_seconds == 0 {
            return Err(BerthError::InvalidConfig(format!(
                "peer `{key}` max_session_seconds must be greater than zero"
            )));
        }
        if peer.idle_timeout_seconds == 0 {
            return Err(BerthError::InvalidConfig(format!(
                "peer `{key}` idle_timeout_seconds must be greater than zero"
            )));
        }
        if peer.max_file_bytes == 0 {
            return Err(BerthError::InvalidConfig(format!(
                "peer `{key}` max_file_bytes must be greater than zero"
            )));
        }
        if peer.max_session_transfer_bytes == 0 {
            return Err(BerthError::InvalidConfig(format!(
                "peer `{key}` max_session_transfer_bytes must be greater than zero"
            )));
        }

        for prefix in &peer.remote_path_prefixes {
            if prefix.is_empty()
                || prefix.len() > MAX_REMOTE_PATH_BYTES
                || prefix.bytes().any(|b| b == 0 || b.is_ascii_control())
            {
                return Err(BerthError::InvalidConfig(format!(
                    "peer `{key}` contains invalid remote_path_prefixes entry"
                )));
            }
        }
    }

    Ok(())
}

/// Loads and verifies `<config_dir>/tools.toml`.
///
/// Returns `Ok(None)` when `config_dir` or `tools.toml` does not exist.
/// Fails closed if either `config_dir` or `tools.toml` is a symlink, if on Unix
/// `tools.toml` is not a regular file, is owned by a different non-root UID, or
/// has group/world write bits set (`mode & 0o022 != 0`), or if any peer field
/// fails validation.
pub fn load_tools_config_verified(config_dir: &Path) -> Result<Option<ToolsConfigFile>, BerthError> {
    match fs::symlink_metadata(config_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BerthError::InvalidConfig(format!(
                    "refusing symlinked config directory for {TOOLS_CONFIG_FILENAME}"
                )));
            }
            if !meta.is_dir() {
                return Err(BerthError::InvalidConfig(format!(
                    "berth config path for {TOOLS_CONFIG_FILENAME} is not a directory"
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(BerthError::Io(err.to_string())),
    }

    let raw = read_verified_tools_toml_string(config_dir)?;
    let Some(raw) = raw else {
        return Ok(None);
    };

    let mut cfg: ToolsConfigFile = toml::from_str(&raw).map_err(|e| {
        BerthError::InvalidConfig(format!("failed to parse {TOOLS_CONFIG_FILENAME}: {e}"))
    })?;
    validate_and_normalize_tools_config(&mut cfg)?;
    Ok(Some(cfg))
}

#[cfg(unix)]
fn read_verified_tools_toml_string(config_dir: &Path) -> Result<Option<String>, BerthError> {
    use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fstat, openat, statat};
    use rustix::io::Errno;
    use rustix::process::geteuid;

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir_fd = match openat(CWD, config_dir, dir_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return Err(BerthError::InvalidConfig(format!(
                "refusing symlinked or non-directory config path for {TOOLS_CONFIG_FILENAME}"
            )));
        }
        Err(err) => {
            return Err(BerthError::Io(format!(
                "failed to open config directory for {TOOLS_CONFIG_FILENAME}: {err}"
            )));
        }
    };

    // Inspect target without following symlinks BEFORE opening so a symlink or
    // FIFO is rejected without ever blocking or dereferencing.
    match statat(&dir_fd, TOOLS_CONFIG_FILENAME, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            let ft = FileType::from_raw_mode(st.st_mode);
            if ft == FileType::Symlink {
                return Err(BerthError::InvalidConfig(format!(
                    "refusing symlinked {TOOLS_CONFIG_FILENAME}"
                )));
            }
            if ft != FileType::RegularFile {
                return Err(BerthError::InvalidConfig(format!(
                    "refusing non-regular {TOOLS_CONFIG_FILENAME}"
                )));
            }
        }
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => {
            return Err(BerthError::Io(format!(
                "failed to stat {TOOLS_CONFIG_FILENAME}: {err}"
            )));
        }
    }

    let file_fd = match openat(
        &dir_fd,
        TOOLS_CONFIG_FILENAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(BerthError::InvalidConfig(format!(
                "refusing symlinked {TOOLS_CONFIG_FILENAME}"
            )));
        }
        Err(err) => {
            return Err(BerthError::Io(format!(
                "failed to open {TOOLS_CONFIG_FILENAME}: {err}"
            )));
        }
    };

    // Re-verify metadata on the pinned file descriptor (eliminates TOCTOU).
    let st = fstat(&file_fd).map_err(|err| {
        BerthError::Io(format!("failed to fstat {TOOLS_CONFIG_FILENAME}: {err}"))
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(BerthError::InvalidConfig(format!(
            "refusing non-regular {TOOLS_CONFIG_FILENAME}"
        )));
    }

    let euid = geteuid().as_raw();
    if st.st_uid != euid && st.st_uid != 0 {
        return Err(BerthError::InvalidConfig(format!(
            "refusing {TOOLS_CONFIG_FILENAME} owned by uid {} (expected current euid {euid} or root)",
            st.st_uid
        )));
    }

    let mode_bits = st.st_mode as u32 & 0o7777;
    if (mode_bits & 0o022) != 0 {
        return Err(BerthError::InvalidConfig(format!(
            "refusing group- or world-writable {TOOLS_CONFIG_FILENAME} (mode {mode_bits:04o}; run `chmod 600`)"
        )));
    }

    let file_size = u64::try_from(st.st_size).map_err(|_| {
        BerthError::InvalidConfig(format!("{TOOLS_CONFIG_FILENAME} has invalid size"))
    })?;
    if file_size > MAX_TOOLS_CONFIG_BYTES {
        return Err(BerthError::InvalidConfig(format!(
            "{TOOLS_CONFIG_FILENAME} exceeds maximum allowed size ({MAX_TOOLS_CONFIG_BYTES} bytes)"
        )));
    }

    let file = fs::File::from(file_fd);
    let mut buf = Vec::new();
    file.take(MAX_TOOLS_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_TOOLS_CONFIG_BYTES {
        return Err(BerthError::InvalidConfig(format!(
            "{TOOLS_CONFIG_FILENAME} exceeds maximum allowed size ({MAX_TOOLS_CONFIG_BYTES} bytes)"
        )));
    }
    let raw = String::from_utf8(buf).map_err(|_| {
        BerthError::InvalidConfig(format!("{TOOLS_CONFIG_FILENAME} must be valid UTF-8"))
    })?;
    Ok(Some(raw))
}

#[cfg(not(unix))]
fn read_verified_tools_toml_string(config_dir: &Path) -> Result<Option<String>, BerthError> {
    let path = tools_config_path(config_dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(BerthError::Io(err.to_string())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(BerthError::InvalidConfig(format!(
            "refusing symlinked or non-regular {TOOLS_CONFIG_FILENAME}"
        )));
    }
    if meta.len() > MAX_TOOLS_CONFIG_BYTES {
        return Err(BerthError::InvalidConfig(format!(
            "{TOOLS_CONFIG_FILENAME} exceeds maximum allowed size ({MAX_TOOLS_CONFIG_BYTES} bytes)"
        )));
    }
    let file = fs::File::open(&path)?;
    let mut buf = Vec::new();
    file.take(MAX_TOOLS_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_TOOLS_CONFIG_BYTES {
        return Err(BerthError::InvalidConfig(format!(
            "{TOOLS_CONFIG_FILENAME} exceeds maximum allowed size ({MAX_TOOLS_CONFIG_BYTES} bytes)"
        )));
    }
    let raw = String::from_utf8(buf).map_err(|_| {
        BerthError::InvalidConfig(format!("{TOOLS_CONFIG_FILENAME} must be valid UTF-8"))
    })?;
    Ok(Some(raw))
}

/// Validates and atomically writes `<config_dir>/tools.toml` with `0600` permissions
/// on Unix (`0700` on `config_dir` if created).
///
/// Refuses symlinked `config_dir` or symlinked/non-regular destination `tools.toml`.
pub fn save_tools_config_atomic(
    config_dir: &Path,
    cfg: &ToolsConfigFile,
) -> Result<PathBuf, BerthError> {
    let mut normalized = cfg.clone();
    validate_and_normalize_tools_config(&mut normalized)?;

    let mut encoded = toml::to_string_pretty(&normalized).map_err(|e| {
        BerthError::InvalidConfig(format!("failed to serialize {TOOLS_CONFIG_FILENAME}: {e}"))
    })?;
    if !encoded.ends_with('\n') {
        encoded.push('\n');
    }

    match fs::symlink_metadata(config_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BerthError::InvalidConfig(format!(
                    "refusing symlinked config directory for {TOOLS_CONFIG_FILENAME}"
                )));
            }
            if !meta.is_dir() {
                return Err(BerthError::InvalidConfig(format!(
                    "berth config path for {TOOLS_CONFIG_FILENAME} is not a directory"
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder.create(config_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(config_dir, fs::Permissions::from_mode(0o700))?;
            }
        }
        Err(err) => return Err(BerthError::Io(err.to_string())),
    }

    let final_path = tools_config_path(config_dir);

    #[cfg(unix)]
    {
        use rustix::fs::{
            AtFlags, CWD, FileType, Mode, OFlags, fchmod, fsync, openat, renameat, statat, unlinkat,
        };
        use rustix::io::Errno;

        let dir_fd = openat(
            CWD,
            config_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| match e {
            Errno::LOOP | Errno::NOTDIR => BerthError::InvalidConfig(format!(
                "refusing symlinked or non-directory config path for {TOOLS_CONFIG_FILENAME}"
            )),
            other => BerthError::Io(format!(
                "failed to open config directory for {TOOLS_CONFIG_FILENAME}: {other}"
            )),
        })?;

        match statat(&dir_fd, TOOLS_CONFIG_FILENAME, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                    return Err(BerthError::InvalidConfig(format!(
                        "refusing to overwrite symlinked or non-regular {TOOLS_CONFIG_FILENAME}"
                    )));
                }
            }
            Err(Errno::NOENT) => {}
            Err(err) => {
                return Err(BerthError::Io(format!(
                    "failed to stat existing {TOOLS_CONFIG_FILENAME}: {err}"
                )));
            }
        }

        let tmp_name = format!(
            ".{TOOLS_CONFIG_FILENAME}.tmp.{}.{}",
            std::process::id(),
            Uuid::new_v4().simple()
        );
        let tmp_fd = openat(
            &dir_fd,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|err| {
            BerthError::Io(format!(
                "failed to create staged {TOOLS_CONFIG_FILENAME}: {err}"
            ))
        })?;

        if let Err(err) = fchmod(&tmp_fd, Mode::RUSR | Mode::WUSR) {
            drop(tmp_fd);
            let _ = unlinkat(&dir_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(BerthError::Io(format!(
                "failed to set 0600 permissions on staged {TOOLS_CONFIG_FILENAME}: {err}"
            )));
        }

        let mut file = fs::File::from(tmp_fd);
        if let Err(err) = file
            .write_all(encoded.as_bytes())
            .and_then(|()| file.sync_all())
        {
            drop(file);
            let _ = unlinkat(&dir_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(BerthError::Io(err.to_string()));
        }
        drop(file);

        if let Err(err) = renameat(&dir_fd, tmp_name.as_str(), &dir_fd, TOOLS_CONFIG_FILENAME) {
            let _ = unlinkat(&dir_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(BerthError::Io(format!(
                "failed to atomically replace {TOOLS_CONFIG_FILENAME}: {err}"
            )));
        }
        let _ = fsync(&dir_fd);
        Ok(final_path)
    }

    #[cfg(not(unix))]
    {
        if let Ok(meta) = fs::symlink_metadata(&final_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(BerthError::InvalidConfig(format!(
                    "refusing to overwrite symlinked or non-regular {TOOLS_CONFIG_FILENAME}"
                )));
            }
        }
        let tmp_path = config_dir.join(format!(
            ".{TOOLS_CONFIG_FILENAME}.tmp.{}.{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let write_res = (|| -> io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(BerthError::Io(err.to_string()));
        }
        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(BerthError::Io(err.to_string()));
        }
        Ok(final_path)
    }
}

/// Lexically normalizes a path (resolving `.` and `..`) without touching disk.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    if !path.is_absolute() {
                        out.push("..");
                    }
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    if out.as_os_str().is_empty() && path.is_absolute() {
        out.push(Path::new("/"));
    }
    out
}

/// Canonicalizes `path` if it exists, or canonicalizes its deepest existing ancestor
/// and appends lexically normalized trailing segments.
fn normalize_path_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        lexical_normalize(path)
    } else if let Ok(cwd) = std::env::current_dir() {
        lexical_normalize(&cwd.join(path))
    } else {
        lexical_normalize(path)
    };

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            return abs;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return abs;
        };
        cur = parent;
    }
    let mut base = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    base
}

fn strip_macos_data_volume(path: &Path) -> Option<PathBuf> {
    let rest = path.strip_prefix("/System/Volumes/Data").ok()?;
    Some(Path::new("/").join(rest))
}

fn path_variants(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(4);
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !out.contains(&p) {
            out.push(p);
        }
    };
    let lex = lexical_normalize(path);
    if let Some(stripped) = strip_macos_data_volume(&lex) {
        push_unique(stripped);
    }
    push_unique(lex);

    let canon = normalize_path_best_effort(path);
    if let Some(stripped) = strip_macos_data_volume(&canon) {
        push_unique(stripped);
    }
    push_unique(canon);
    out
}

fn build_denied_local_paths(
    real_home: &Path,
    config_dir: &Path,
    state_dir: &Path,
) -> Vec<PathBuf> {
    let mut denied: Vec<PathBuf> = Vec::new();
    let mut add = |p: &Path| {
        for variant in path_variants(p) {
            if !denied.contains(&variant) {
                denied.push(variant);
            }
        }
    };

    add(config_dir);
    add(state_dir);

    for home_variant in path_variants(real_home) {
        for rel in [
            ".config/berth",
            ".config/ags",
            ".local/state/berth",
            ".local/state/ags",
            ".claude",
            ".claude.json",
            ".codex",
            ".gemini",
            ".grok",
        ] {
            add(&home_variant.join(rel));
        }
    }

    add(Path::new("/Users/Shared/.berth"));
    denied
}

#[cfg(target_os = "macos")]
fn is_macos_user_temp_subdir(p: &Path) -> bool {
    // On macOS, per-user tempdirs (including `tempfile::tempdir()`) live under
    // `/private/var/folders/<b1>/<b2>/T/<subdir...>`. Reject `/var/folders`
    // and the `T` root itself, while allowing concrete project subdirs beneath `T`.
    let rest = p
        .strip_prefix("/private/var/folders")
        .or_else(|_| p.strip_prefix("/var/folders"));
    let Ok(rest) = rest else {
        return false;
    };
    let comps: Vec<_> = rest.components().collect();
    comps.len() >= 4 && comps.get(2).is_some_and(|c| c.as_os_str() == "T")
}

/// Returns `true` iff `workspace_root` is a safe project directory for local
/// `mh cp` uploads and downloads.
///
/// Rejects `/` and `real_home` (exact), exact `/tmp` (project subdirs under
/// `/tmp/<proj>` are allowed), `config_dir`, `state_dir`, protected home/Berth
/// paths, and OS system trees (`/etc`, `/var`, `/run`, `/proc`, `/sys`, `/dev`,
/// `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`).
pub fn is_safe_cp_workspace(
    workspace_root: &Path,
    real_home: &Path,
    config_dir: &Path,
    state_dir: &Path,
) -> bool {
    if workspace_root.as_os_str().is_empty() {
        return false;
    }

    let ws_variants = path_variants(workspace_root);
    if ws_variants.is_empty() || ws_variants.iter().any(|p| !p.is_absolute()) {
        return false;
    }

    let home_variants = path_variants(real_home);
    let denied_subtrees = build_denied_local_paths(real_home, config_dir, state_dir);

    const EXACT_FORBIDDEN: &[&str] = &["/", "/tmp", "/private/tmp", "/Users", "/home"];
    const SUBTREE_FORBIDDEN: &[&str] = &[
        "/etc",
        "/private/etc",
        "/var",
        "/private/var",
        "/run",
        "/proc",
        "/sys",
        "/dev",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
    ];

    for ws in &ws_variants {
        for exact in EXACT_FORBIDDEN {
            if ws == Path::new(exact) {
                return false;
            }
        }
        if home_variants.iter().any(|h| ws == h) {
            return false;
        }
        if denied_subtrees.iter().any(|d| ws == d || ws.starts_with(d)) {
            return false;
        }
        for sys in SUBTREE_FORBIDDEN {
            let sys_path = Path::new(sys);
            if ws == sys_path || ws.starts_with(sys_path) {
                #[cfg(target_os = "macos")]
                if (*sys == "/var" || *sys == "/private/var") && is_macos_user_temp_subdir(ws) {
                    continue;
                }
                return false;
            }
        }
    }

    true
}

/// Inputs required to resolve an immutable per-session `SessionToolPolicy`.
#[derive(Debug, Clone)]
pub struct PolicyResolveInput<'a> {
    pub session_id: String,
    pub account_key: String,
    pub config_dir: &'a Path,
    pub state_dir: &'a Path,
    pub real_home: &'a Path,
    pub workspace_root: &'a Path,
    pub cli_no_tools: bool,
    pub cli_mode_override: Option<ToolsMode>,
    pub cli_allow_mh: &'a [String],
}

/// Immutable auto-discovery policy for MeshHarbor peers when `[meshharbor].auto_discover = true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoDiscoverMeshPolicy {
    /// Effective allowed operations (`allowed_ops \ denied_ops`, intersected with
    /// `strict_read_only_ops()` when `mode == StrictReadOnly`).
    pub operations: BTreeSet<MeshOp>,
    /// Optional configured peer allowlist from `tools.toml` (lowercase alias, `agent_id`, or `node_id`).
    /// Empty means any non-self peer not listed in `denied_peers` (subject to `cli_allow_peers`).
    pub allowed_peers: Vec<String>,
    /// Optional per-session `--allow-mh` narrowing list. When non-empty, a live peer must match
    /// BOTH `allowed_peers` (if non-empty) AND `cli_allow_peers` across its identifiers.
    pub cli_allow_peers: Vec<String>,
    /// Peer denylist (lowercase alias, `agent_id`, or `node_id`). Always overrides allowlists.
    pub denied_peers: Vec<String>,
    pub allowed_users: Vec<String>,
    pub max_session_seconds: u64,
    pub idle_timeout_seconds: u64,
    pub max_file_bytes: u64,
    pub max_session_transfer_bytes: u64,
    pub remote_path_prefixes: Vec<String>,
}

/// Immutable per-session policy snapshot enforced by the host tool broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionToolPolicy {
    pub session_id: String,
    pub account_key: String,
    pub mode: ToolsMode,
    pub workspace_root: PathBuf,
    pub cp_workspace_allowed: bool,
    pub active_peers: BTreeMap<String, RegisteredMeshPeer>,
    pub meshharbor_auto: Option<AutoDiscoverMeshPolicy>,
    /// Tool-level effective operations (`allowed_ops \ denied_ops`, capped by `StrictReadOnly`).
    /// Enforced uniformly across both static pins and auto-discovered peers.
    pub effective_tool_ops: BTreeSet<MeshOp>,
    pub global_denied_ops: BTreeSet<MeshOp>,
    pub global_denied_peers: Vec<String>,
    pub denied_local_paths: Vec<PathBuf>,
    pub max_concurrent_ops: usize,
}

/// Returns `true` if any entry in `list` matches any non-empty identifier in `ids`
/// (ASCII case-insensitive).
pub fn peer_selector_matches_any(list: &[String], ids: &[&str]) -> bool {
    list.iter().any(|entry| {
        let e = entry.trim();
        !e.is_empty()
            && ids.iter().any(|id| {
                let id_trimmed = id.trim();
                !id_trimmed.is_empty() && e.eq_ignore_ascii_case(id_trimmed)
            })
    })
}

fn peer_selector_matches(list: &[String], alias: &str, agent_id: &str) -> bool {
    peer_selector_matches_any(list, &[alias, agent_id])
}

/// Resolves an immutable `SessionToolPolicy` snapshot for a launch session.
pub fn resolve_session_tool_policy(
    input: &PolicyResolveInput<'_>,
) -> Result<SessionToolPolicy, BerthError> {
    let resolved_workspace = normalize_path_best_effort(input.workspace_root);
    let denied_local_paths =
        build_denied_local_paths(input.real_home, input.config_dir, input.state_dir);
    let cp_workspace_allowed = is_safe_cp_workspace(
        input.workspace_root,
        input.real_home,
        input.config_dir,
        input.state_dir,
    );

    let make_inactive = |max_concurrent_ops: usize| SessionToolPolicy {
        session_id: input.session_id.clone(),
        account_key: input.account_key.clone(),
        mode: ToolsMode::Off,
        workspace_root: resolved_workspace.clone(),
        cp_workspace_allowed,
        active_peers: BTreeMap::new(),
        meshharbor_auto: None,
        effective_tool_ops: BTreeSet::new(),
        global_denied_ops: BTreeSet::new(),
        global_denied_peers: Vec::new(),
        denied_local_paths: denied_local_paths.clone(),
        max_concurrent_ops,
    };

    if input.cli_no_tools {
        return Ok(make_inactive(default_max_concurrent_ops()));
    }

    let has_cli_allow_mh = !input.cli_allow_mh.is_empty();
    let mut requested_peers: Vec<String> = Vec::new();
    for entry in input.cli_allow_mh {
        for part in entry.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                requested_peers.push(trimmed.to_string());
            }
        }
    }
    if has_cli_allow_mh && requested_peers.is_empty() {
        return Err(BerthError::InvalidArgument(
            "--allow-mh requires at least one non-empty peer alias or agent_id".into(),
        ));
    }

    let Some(cfg) = load_tools_config_verified(input.config_dir)? else {
        if has_cli_allow_mh {
            return Err(BerthError::InvalidArgument(format!(
                "MeshHarbor peer(s) [{}] not registered in {TOOLS_CONFIG_FILENAME} (no {TOOLS_CONFIG_FILENAME} found)",
                requested_peers.join(", ")
            )));
        }
        return Ok(make_inactive(default_max_concurrent_ops()));
    };

    let mode = input.cli_mode_override.unwrap_or(cfg.tools.mode);
    if mode == ToolsMode::Off || !cfg.meshharbor.enabled {
        if has_cli_allow_mh {
            return Err(BerthError::InvalidArgument(
                "cannot use --allow-mh when tools mode is `off` or MeshHarbor tool is disabled (run `bh tools enable mh` or pass --tools-mode strict-read-only|fleet-dev)"
                    .into(),
            ));
        }
        return Ok(make_inactive(cfg.tools.max_concurrent_ops));
    }

    let global_denied_ops = cfg.meshharbor.denied_ops.clone();
    let global_denied_peers = cfg.meshharbor.denied_peers.clone();

    let mut effective_tool_ops: BTreeSet<MeshOp> = cfg
        .meshharbor
        .allowed_ops
        .difference(&global_denied_ops)
        .copied()
        .collect();
    if mode == ToolsMode::StrictReadOnly {
        let ro_ops = strict_read_only_ops();
        effective_tool_ops.retain(|op| ro_ops.contains(op));
    }

    let mut active_peers: BTreeMap<String, RegisteredMeshPeer> = BTreeMap::new();
    let mut seen_active_agent_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut dynamic_cli_allow: Vec<String> = Vec::new();

    if has_cli_allow_mh {
        for req in &requested_peers {
            if !is_safe_peer_alias(req) {
                return Err(BerthError::InvalidArgument(format!(
                    "invalid MeshHarbor peer selector `{req}`"
                )));
            }
            if peer_selector_matches(&global_denied_peers, req, req) {
                return Err(BerthError::InvalidArgument(format!(
                    "MeshHarbor peer `{req}` is denied by meshharbor.denied_peers in {TOOLS_CONFIG_FILENAME}"
                )));
            }
            let found = cfg
                .meshharbor
                .peers
                .iter()
                .find(|(alias, peer)| {
                    alias.eq_ignore_ascii_case(req) || peer.agent_id.eq_ignore_ascii_case(req)
                });
            if let Some((_, peer)) = found {
                if peer_selector_matches(&global_denied_peers, &peer.alias, &peer.agent_id) {
                    return Err(BerthError::InvalidArgument(format!(
                        "MeshHarbor peer `{}` is denied by meshharbor.denied_peers in {TOOLS_CONFIG_FILENAME}",
                        peer.alias
                    )));
                }
                if !cfg.meshharbor.allowed_peers.is_empty()
                    && !peer_selector_matches(&cfg.meshharbor.allowed_peers, &peer.alias, &peer.agent_id)
                {
                    return Err(BerthError::InvalidArgument(format!(
                        "MeshHarbor peer `{}` is not listed in meshharbor.allowed_peers in {TOOLS_CONFIG_FILENAME}",
                        peer.alias
                    )));
                }
                let key = peer.alias.to_ascii_lowercase();
                let agent_key = peer.agent_id.to_ascii_lowercase();
                if let Some(prev_key) = seen_active_agent_ids.get(&agent_key) {
                    if prev_key != &key {
                        return Err(BerthError::InvalidConfig(format!(
                            "ambiguous duplicate agent_id `{}` across peers `{prev_key}` and `{key}`",
                            peer.agent_id
                        )));
                    }
                } else {
                    seen_active_agent_ids.insert(agent_key, key.clone());
                }
                active_peers.insert(key, peer.clone());
            } else if cfg.meshharbor.auto_discover {
                // Keep BOTH configured `allowed_peers` and CLI `--allow-mh` selectors until
                // live identity resolution so equivalent alias vs agent_id/node_id selectors
                // match accurately while strictly intersecting both allowlists.
                dynamic_cli_allow.push(req.clone());
            } else {
                return Err(BerthError::InvalidArgument(format!(
                    "MeshHarbor peer `{req}` is not registered in {TOOLS_CONFIG_FILENAME}"
                )));
            }
        }
    }

    let mut effective_denied_peers = global_denied_peers.clone();
    if !has_cli_allow_mh {
        for peer in cfg.meshharbor.peers.values() {
            if !peer.default_enabled {
                continue;
            }
            if peer_selector_matches(&global_denied_peers, &peer.alias, &peer.agent_id) {
                continue;
            }
            if !cfg.meshharbor.allowed_peers.is_empty()
                && !peer_selector_matches(&cfg.meshharbor.allowed_peers, &peer.alias, &peer.agent_id)
            {
                continue;
            }
            let key = peer.alias.to_ascii_lowercase();
            let agent_key = peer.agent_id.to_ascii_lowercase();
            if let Some(prev_key) = seen_active_agent_ids.insert(agent_key, key.clone()) {
                return Err(BerthError::InvalidConfig(format!(
                    "ambiguous duplicate agent_id `{}` across peers `{prev_key}` and `{key}`",
                    peer.agent_id
                )));
            }
            active_peers.insert(key, peer.clone());
        }
    }

    // Any statically pinned peer that is NOT active in this session (whether
    // `default_enabled = false`, excluded by `allowed_peers`, or omitted from
    // `--allow-mh`) MUST NEVER be silently enabled or have its static pin bypassed
    // via `auto_discover = true` (even if addressed by its live MeshHarbor name).
    for peer in cfg.meshharbor.peers.values() {
        let key = peer.alias.to_ascii_lowercase();
        if !active_peers.contains_key(&key) {
            effective_denied_peers.push(peer.alias.clone());
            effective_denied_peers.push(peer.agent_id.clone());
        }
    }

    // Apply tool-level effective operation set (`allowed_ops \ denied_ops`, capped by
    // StrictReadOnly) uniformly to ALL statically pinned peers too.
    for peer in active_peers.values_mut() {
        peer.operations.retain(|op| effective_tool_ops.contains(op));
    }

    let meshharbor_auto = if cfg.meshharbor.auto_discover && !effective_tool_ops.is_empty() {
        if has_cli_allow_mh {
            if dynamic_cli_allow.is_empty() {
                // Explicit `--allow-mh` matched only statically pinned peers: keep strict narrowing.
                None
            } else {
                Some(AutoDiscoverMeshPolicy {
                    operations: effective_tool_ops.clone(),
                    allowed_peers: cfg.meshharbor.allowed_peers.clone(),
                    cli_allow_peers: dynamic_cli_allow,
                    denied_peers: effective_denied_peers.clone(),
                    allowed_users: cfg.meshharbor.allowed_users.clone(),
                    max_session_seconds: cfg.meshharbor.max_session_seconds,
                    idle_timeout_seconds: cfg.meshharbor.idle_timeout_seconds,
                    max_file_bytes: cfg.meshharbor.max_file_bytes,
                    max_session_transfer_bytes: cfg.meshharbor.max_session_transfer_bytes,
                    remote_path_prefixes: cfg.meshharbor.remote_path_prefixes.clone(),
                })
            }
        } else {
            Some(AutoDiscoverMeshPolicy {
                operations: effective_tool_ops.clone(),
                allowed_peers: cfg.meshharbor.allowed_peers.clone(),
                cli_allow_peers: Vec::new(),
                denied_peers: effective_denied_peers.clone(),
                allowed_users: cfg.meshharbor.allowed_users.clone(),
                max_session_seconds: cfg.meshharbor.max_session_seconds,
                idle_timeout_seconds: cfg.meshharbor.idle_timeout_seconds,
                max_file_bytes: cfg.meshharbor.max_file_bytes,
                max_session_transfer_bytes: cfg.meshharbor.max_session_transfer_bytes,
                remote_path_prefixes: cfg.meshharbor.remote_path_prefixes.clone(),
            })
        }
    } else {
        None
    };

    Ok(SessionToolPolicy {
        session_id: input.session_id.clone(),
        account_key: input.account_key.clone(),
        mode,
        workspace_root: resolved_workspace,
        cp_workspace_allowed,
        active_peers,
        meshharbor_auto,
        effective_tool_ops,
        global_denied_ops,
        global_denied_peers: effective_denied_peers,
        denied_local_paths,
        max_concurrent_ops: cfg.tools.max_concurrent_ops,
    })
}

/// Kernel-FD-pinned staged download file inside the authorized workspace.
///
/// Write downloaded bytes into [`Self::file`], then call [`Self::commit`] to
/// `sync_all`, atomically `renameat` into the destination filename, and `fsync`
/// the pinned parent directory. Dropping without committing automatically
/// unlinks the temporary file from the pinned parent directory.
#[derive(Debug)]
pub struct LocalDownloadStaging {
    #[cfg(unix)]
    parent_fd: rustix::fd::OwnedFd,
    #[cfg(unix)]
    tmp_name: String,
    #[cfg(unix)]
    final_name: String,
    #[cfg(unix)]
    overwrite: bool,
    #[cfg(unix)]
    synced: bool,
    #[cfg(unix)]
    committed: bool,
    pub file: fs::File,
}

impl LocalDownloadStaging {
    /// Flushes and syncs staged file contents to disk before final atomic rename.
    pub fn sync(&mut self) -> Result<(), (&'static str, String)> {
        self.file.sync_all().map_err(|_| {
            (
                "LOCAL_COMMIT_FAILED",
                "failed to sync staged local file".to_string(),
            )
        })?;
        #[cfg(unix)]
        {
            self.synced = true;
        }
        Ok(())
    }

    /// Flushes (if not already synced) the staged file to disk, atomically renames
    /// it to its final name inside the pinned parent directory, and fsyncs the
    /// parent directory.
    pub fn commit(mut self) -> Result<(), (&'static str, String)> {
        #[cfg(unix)]
        {
            use rustix::fs::{AtFlags, FileType, fsync, renameat, statat};
            use rustix::io::Errno;

            if !self.synced {
                self.file.sync_all().map_err(|_| {
                    (
                        "LOCAL_COMMIT_FAILED",
                        "failed to sync staged local file".to_string(),
                    )
                })?;
                self.synced = true;
            }

            if self.overwrite {
                match statat(&self.parent_fd, self.final_name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => {
                        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                            return Err((
                                "LOCAL_TARGET_INVALID",
                                "refusing to overwrite symlink or non-regular local path"
                                    .to_string(),
                            ));
                        }
                    }
                    Err(Errno::NOENT) => {}
                    Err(_) => {
                        return Err((
                            "LOCAL_STAT_FAILED",
                            "failed to verify local destination".to_string(),
                        ));
                    }
                }
                renameat(
                    &self.parent_fd,
                    self.tmp_name.as_str(),
                    &self.parent_fd,
                    self.final_name.as_str(),
                )
                .map_err(|_| {
                    (
                        "LOCAL_COMMIT_FAILED",
                        "failed to atomically move staged file into place".to_string(),
                    )
                })?;
            } else {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let renamed = {
                    use rustix::fs::{RenameFlags, renameat_with};
                    match renameat_with(
                        &self.parent_fd,
                        self.tmp_name.as_str(),
                        &self.parent_fd,
                        self.final_name.as_str(),
                        RenameFlags::NOREPLACE,
                    ) {
                        Ok(()) => true,
                        Err(Errno::EXIST) => {
                            return Err((
                                "LOCAL_FILE_EXISTS",
                                "local destination file already exists".to_string(),
                            ));
                        }
                        Err(Errno::NOSYS | Errno::OPNOTSUPP | Errno::INVAL) => {
                            // Filesystem does not support atomic NOREPLACE; fall through to statat + renameat.
                            false
                        }
                        Err(_) => {
                            return Err((
                                "LOCAL_COMMIT_FAILED",
                                "failed to atomically commit downloaded file".to_string(),
                            ));
                        }
                    }
                };
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let renamed = false;

                if !renamed {
                    match statat(
                        &self.parent_fd,
                        self.final_name.as_str(),
                        AtFlags::SYMLINK_NOFOLLOW,
                    ) {
                        Ok(_) => {
                            return Err((
                                "LOCAL_FILE_EXISTS",
                                "local destination file already exists".to_string(),
                            ));
                        }
                        Err(Errno::NOENT) => {}
                        Err(_) => {
                            return Err((
                                "LOCAL_STAT_FAILED",
                                "failed to verify local destination".to_string(),
                            ));
                        }
                    }
                    renameat(
                        &self.parent_fd,
                        self.tmp_name.as_str(),
                        &self.parent_fd,
                        self.final_name.as_str(),
                    )
                    .map_err(|_| {
                        (
                            "LOCAL_COMMIT_FAILED",
                            "failed to atomically move staged file into place".to_string(),
                        )
                    })?;
                }
            }

            self.committed = true;
            let _ = fsync(&self.parent_fd);
            Ok(())
        }

        #[cfg(not(unix))]
        {
            let _ = &mut self;
            Err((
                "UNSUPPORTED_PLATFORM",
                "safe workspace file staging requires Unix".to_string(),
            ))
        }
    }
}

impl Drop for LocalDownloadStaging {
    fn drop(&mut self) {
        #[cfg(unix)]
        if !self.committed {
            let _ = rustix::fs::unlinkat(
                &self.parent_fd,
                self.tmp_name.as_str(),
                rustix::fs::AtFlags::empty(),
            );
        }
    }
}

impl SessionToolPolicy {
    /// Returns `true` when the tool broker is enabled, has at least one permitted tool-level
    /// operation, and either active static peers or auto-discovery are enabled.
    pub fn is_active(&self) -> bool {
        self.mode != ToolsMode::Off
            && !self.effective_tool_ops.is_empty()
            && (self.active_peers.values().any(|p| !p.operations.is_empty())
                || self
                    .meshharbor_auto
                    .as_ref()
                    .is_some_and(|auto| !auto.operations.is_empty()))
    }

    /// Returns `true` when `fleet-dev` mode is active with either static peers or
    /// auto-discovery enabled.
    pub fn is_fleet_dev_active(&self) -> bool {
        self.mode == ToolsMode::FleetDev && self.is_active()
    }

    /// Returns `true` when a global operation (`status`, `peers`, etc.) is permitted
    /// under this session policy.
    pub fn is_global_op_allowed(&self, op: MeshOp) -> bool {
        if !self.is_active()
            || !self.effective_tool_ops.contains(&op)
            || self.global_denied_ops.contains(&op)
        {
            return false;
        }
        if self.mode == ToolsMode::StrictReadOnly && !strict_read_only_ops().contains(&op) {
            return false;
        }
        if matches!(op, MeshOp::CpUpload | MeshOp::CpDownload) && !self.cp_workspace_allowed {
            return false;
        }
        self.active_peers
            .values()
            .any(|p| self.check_op(p, op).is_ok())
            || self
                .meshharbor_auto
                .as_ref()
                .is_some_and(|auto| auto.operations.contains(&op))
    }

    /// Returns `true` when any identifier in `ids` is blocked by `global_denied_peers`
    /// (case-insensitive across alias, display name, `agent_id`, and `node_id`).
    pub fn is_peer_denied_any(&self, ids: &[&str]) -> bool {
        peer_selector_matches_any(&self.global_denied_peers, ids)
    }

    /// Returns `true` when a peer is blocked by `global_denied_peers` (matching either
    /// alias or `agent_id`, case-insensitively).
    pub fn is_peer_denied(&self, alias: &str, agent_id: &str) -> bool {
        self.is_peer_denied_any(&[alias, agent_id])
    }

    /// Returns `true` when an auto-discovered live peer (described by all its known identifiers:
    /// display name, `agent_id`, `node_id`) is permitted by `meshharbor_auto` allowlist/denylist
    /// and optional `--allow-mh` narrowing rules.
    pub fn is_auto_peer_allowed_any(&self, ids: &[&str]) -> bool {
        let Some(auto) = &self.meshharbor_auto else {
            return false;
        };
        if self.is_peer_denied_any(ids) || peer_selector_matches_any(&auto.denied_peers, ids) {
            return false;
        }
        if !auto.allowed_peers.is_empty() && !peer_selector_matches_any(&auto.allowed_peers, ids) {
            return false;
        }
        if !auto.cli_allow_peers.is_empty()
            && !peer_selector_matches_any(&auto.cli_allow_peers, ids)
        {
            return false;
        }
        true
    }

    /// Convenience wrapper over [`Self::is_auto_peer_allowed_any`] for `(alias, agent_id)`.
    pub fn is_auto_peer_allowed(&self, alias: &str, agent_id: &str) -> bool {
        self.is_auto_peer_allowed_any(&[alias, agent_id])
    }

    /// Synthesizes an ephemeral `RegisteredMeshPeer` from `meshharbor_auto` defaults for
    /// a live non-self MeshHarbor peer, verifying allowlist/denylist strictly against
    /// authoritative identifiers `auth_ids` (live display name, `agent_id`, `node_id`) —
    /// NEVER against transformed or fallback presentation labels (`alias`).
    pub fn synthesize_auto_peer_with_ids(
        &self,
        alias: &str,
        tenant_id: &str,
        agent_id: &str,
        org: Option<String>,
        auth_ids: &[&str],
    ) -> Option<RegisteredMeshPeer> {
        let auto = self.meshharbor_auto.as_ref()?;
        if auth_ids.is_empty() || !self.is_auto_peer_allowed_any(auth_ids) {
            return None;
        }
        let mut ops = auto.operations.clone();
        ops.retain(|op| self.effective_tool_ops.contains(op) && !self.global_denied_ops.contains(op));
        if self.mode == ToolsMode::StrictReadOnly {
            let ro_ops = strict_read_only_ops();
            ops.retain(|op| ro_ops.contains(op));
        }
        Some(RegisteredMeshPeer {
            alias: alias.to_string(),
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            org,
            host_key_sha256: String::new(),
            allowed_users: auto.allowed_users.clone(),
            operations: ops,
            default_enabled: true,
            max_session_seconds: auto.max_session_seconds,
            idle_timeout_seconds: auto.idle_timeout_seconds,
            max_file_bytes: auto.max_file_bytes,
            max_session_transfer_bytes: auto.max_session_transfer_bytes,
            remote_path_prefixes: auto.remote_path_prefixes.clone(),
        })
    }

    /// Synthesizes an ephemeral `RegisteredMeshPeer` from `meshharbor_auto` defaults for
    /// a live non-self MeshHarbor peer (with empty static `host_key_sha256` so the adapter
    /// enforces live LocalAPI `host_pubkey` verification without a manual pin).
    pub fn synthesize_auto_peer(
        &self,
        alias: &str,
        tenant_id: &str,
        agent_id: &str,
        org: Option<String>,
    ) -> Option<RegisteredMeshPeer> {
        self.synthesize_auto_peer_with_ids(alias, tenant_id, agent_id, org, &[alias, agent_id])
    }

    /// Resolves a statically pinned active peer by case-insensitive alias or exact `agent_id`.
    pub fn resolve_peer(&self, target: &str) -> Option<&RegisteredMeshPeer> {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        let found = self.active_peers.get(&lower).or_else(|| {
            self.active_peers
                .values()
                .find(|peer| peer.agent_id.eq_ignore_ascii_case(trimmed))
        })?;
        if self.is_peer_denied(&found.alias, &found.agent_id) {
            return None;
        }
        Some(found)
    }

    /// Checks whether `op` is permitted for `peer` under this session policy.
    pub fn check_op(
        &self,
        peer: &RegisteredMeshPeer,
        op: MeshOp,
    ) -> Result<(), (&'static str, String)> {
        if self.mode == ToolsMode::Off {
            return Err((
                "TOOLS_DISABLED",
                "tools broker is disabled for this session".to_string(),
            ));
        }
        let peer_denied = if peer.host_key_sha256.trim().is_empty() {
            // Dynamic auto-discovered peer: `peer.alias` is a presentation label only;
            // authoritative live identifiers (`name`, `agent_id`, `node_id`) are enforced
            // by the adapter, so only check the immutable `agent_id` here.
            self.is_peer_denied_any(&[&peer.agent_id])
        } else {
            self.is_peer_denied(&peer.alias, &peer.agent_id)
        };
        if peer_denied {
            return Err((
                "TARGET_NOT_ALLOWED",
                "target is denied by session tool policy".to_string(),
            ));
        }
        if self.global_denied_ops.contains(&op) || !self.effective_tool_ops.contains(&op) {
            return Err((
                "OPERATION_DENIED",
                format!("operation `{}` is denied by session tool policy", op.as_str()),
            ));
        }
        if self.mode == ToolsMode::StrictReadOnly && !strict_read_only_ops().contains(&op) {
            return Err((
                "OPERATION_DENIED",
                format!(
                    "operation `{}` is not permitted in strict-read-only mode",
                    op.as_str()
                ),
            ));
        }
        if matches!(op, MeshOp::CpUpload | MeshOp::CpDownload) && !self.cp_workspace_allowed {
            return Err((
                "CP_WORKSPACE_DISABLED",
                "file copy is disabled for this workspace".to_string(),
            ));
        }
        if !peer.operations.contains(&op) {
            return Err((
                "OPERATION_DENIED",
                format!(
                    "operation `{}` is not allowed for peer `{}`",
                    op.as_str(),
                    peer.alias
                ),
            ));
        }
        Ok(())
    }

    /// Resolves and validates the SSH login user for `peer`.
    ///
    /// - Validates usernames strictly against `[A-Za-z0-9._-]` (non-empty, `<= 64`
    ///   bytes, not `.`/`..`, not starting with `-`).
    /// - When `peer.allowed_users` is non-empty, requires the resolved user to be
    ///   present in `peer.allowed_users` (defaulting when `requested` is `None` to
    ///   `DEFAULT_MH_SSH_USER` if listed, otherwise `peer.allowed_users[0]`).
    /// - When `peer.allowed_users` is empty, ONLY `DEFAULT_MH_SSH_USER` is permitted
    ///   (fail-closed against privilege escalation to arbitrary remote accounts like `root`).
    pub fn resolve_ssh_user(
        &self,
        peer: &RegisteredMeshPeer,
        requested: Option<&str>,
    ) -> Result<String, (&'static str, String)> {
        let candidate = match requested {
            Some(user) => {
                if !is_safe_ssh_username(user) {
                    return Err((
                        "INVALID_SSH_USER",
                        "SSH username must match [A-Za-z0-9._-] and not start with `-`".to_string(),
                    ));
                }
                user
            }
            None => {
                if peer.allowed_users.is_empty()
                    || peer.allowed_users.iter().any(|u| u == DEFAULT_MH_SSH_USER)
                {
                    DEFAULT_MH_SSH_USER
                } else {
                    peer.allowed_users
                        .first()
                        .map(String::as_str)
                        .unwrap_or(DEFAULT_MH_SSH_USER)
                }
            }
        };

        if !is_safe_ssh_username(candidate) {
            return Err((
                "INVALID_SSH_USER",
                "SSH username must match [A-Za-z0-9._-] and not start with `-`".to_string(),
            ));
        }

        if peer.allowed_users.is_empty() {
            if candidate != DEFAULT_MH_SSH_USER {
                return Err((
                    "SSH_USER_DENIED",
                    format!(
                        "SSH user `{candidate}` is not in allowed_users for peer `{}` (only `{DEFAULT_MH_SSH_USER}` is permitted by default)",
                        peer.alias
                    ),
                ));
            }
        } else if !peer.allowed_users.iter().any(|u| u == candidate) {
            return Err((
                "SSH_USER_DENIED",
                format!(
                    "SSH user `{candidate}` is not in allowed_users for peer `{}`",
                    peer.alias
                ),
            ));
        }

        Ok(candidate.to_string())
    }

    /// Validates a remote path against control-character and optional
    /// `peer.remote_path_prefixes` boundary rules.
    pub fn validate_remote_path(
        &self,
        peer: &RegisteredMeshPeer,
        remote_path: &str,
    ) -> Result<String, (&'static str, String)> {
        if remote_path.is_empty() || remote_path.trim().is_empty() {
            return Err((
                "INVALID_REMOTE_PATH",
                "remote path must not be empty".to_string(),
            ));
        }
        if remote_path.len() > MAX_REMOTE_PATH_BYTES {
            return Err((
                "INVALID_REMOTE_PATH",
                "remote path exceeds maximum allowed length".to_string(),
            ));
        }
        if remote_path.bytes().any(|b| b == 0 || b.is_ascii_control()) {
            return Err((
                "INVALID_REMOTE_PATH",
                "remote path must not contain NUL or control characters".to_string(),
            ));
        }

        if !peer.remote_path_prefixes.is_empty() {
            if remote_path.split(['/', '\\']).any(|seg| seg == "..") {
                return Err((
                    "REMOTE_PATH_DENIED",
                    "remote path must not contain `..` when remote_path_prefixes is configured"
                        .to_string(),
                ));
            }
            let normalized_remote = normalize_remote_posix_path(remote_path);
            let allowed = peer.remote_path_prefixes.iter().any(|prefix| {
                if prefix.starts_with('/') && remote_path.contains('\\') {
                    return false;
                }
                remote_path_matches_prefix(&normalized_remote, prefix)
            });
            if !allowed {
                return Err((
                    "REMOTE_PATH_DENIED",
                    format!(
                        "remote path is outside allowed remote_path_prefixes for peer `{}`",
                        peer.alias
                    ),
                ));
            }
        }

        Ok(remote_path.to_string())
    }

    /// Safely opens a local file inside `workspace_root` for `mh cp` upload.
    ///
    /// Enforces `cp_workspace_allowed`, `denied_local_paths`, zero-symlink
    /// component traversal (`openat(..., O_NOFOLLOW)`), single-mount `st_dev`
    /// pinning, regular-file check, single-hardlink check (`st_nlink == 1`),
    /// and `size <= max_bytes`. Error messages never contain host absolute paths.
    pub fn open_local_upload_file(
        &self,
        raw_path: &str,
        max_bytes: u64,
    ) -> Result<(fs::File, u64), (&'static str, String)> {
        if !self.cp_workspace_allowed {
            return Err((
                "CP_WORKSPACE_DISABLED",
                "file copy is disabled for this workspace".to_string(),
            ));
        }

        let components = self.resolve_workspace_rel_components(raw_path)?;
        let Some((file_name, dir_components)) = components.split_last() else {
            return Err((
                "INVALID_LOCAL_PATH",
                "local path must specify a file inside the workspace".to_string(),
            ));
        };

        #[cfg(unix)]
        {
            use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, openat, statat};
            use rustix::io::Errno;

            let (parent_fd, root_dev) = self.open_pinned_workspace_parent(dir_components)?;

            // Check with SYMLINK_NOFOLLOW before openat so symlinks and FIFOs
            // are rejected immediately without dereferencing or blocking.
            match statat(&parent_fd, file_name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => match FileType::from_raw_mode(st.st_mode) {
                    FileType::RegularFile => {}
                    FileType::Symlink => {
                        return Err((
                            "LOCAL_SYMLINK_REJECTED",
                            "refusing symlink as local upload file".to_string(),
                        ));
                    }
                    _ => {
                        return Err((
                            "LOCAL_TARGET_INVALID",
                            "local upload target is not a regular file".to_string(),
                        ));
                    }
                },
                Err(Errno::NOENT) => {
                    return Err((
                        "LOCAL_NOT_FOUND",
                        "local file does not exist".to_string(),
                    ));
                }
                Err(Errno::ACCESS | Errno::PERM) => {
                    return Err((
                        "LOCAL_PERMISSION_DENIED",
                        "permission denied accessing local file".to_string(),
                    ));
                }
                Err(_) => {
                    return Err((
                        "LOCAL_STAT_FAILED",
                        "failed to inspect local file".to_string(),
                    ));
                }
            }

            let file_fd = openat(
                &parent_fd,
                file_name.as_str(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| match e {
                Errno::LOOP => (
                    "LOCAL_SYMLINK_REJECTED",
                    "refusing symlink as local upload file".to_string(),
                ),
                Errno::NOENT => (
                    "LOCAL_NOT_FOUND",
                    "local file does not exist".to_string(),
                ),
                Errno::ACCESS | Errno::PERM => (
                    "LOCAL_PERMISSION_DENIED",
                    "permission denied opening local file".to_string(),
                ),
                Errno::ISDIR => (
                    "LOCAL_TARGET_INVALID",
                    "local upload target is a directory".to_string(),
                ),
                _ => (
                    "LOCAL_OPEN_FAILED",
                    "failed to open local file".to_string(),
                ),
            })?;

            let st = fstat(&file_fd).map_err(|_| {
                (
                    "LOCAL_STAT_FAILED",
                    "failed to inspect opened local file".to_string(),
                )
            })?;

            if st.st_dev != root_dev {
                return Err((
                    "LOCAL_CROSS_MOUNT_REJECTED",
                    "refusing local file across filesystem mount boundary".to_string(),
                ));
            }
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err((
                    "LOCAL_TARGET_INVALID",
                    "local upload target is not a regular file".to_string(),
                ));
            }
            if st.st_nlink != 1 {
                return Err((
                    "LOCAL_HARDLINK_REJECTED",
                    "refusing multi-hardlinked local file".to_string(),
                ));
            }
            let size = u64::try_from(st.st_size).map_err(|_| {
                (
                    "LOCAL_STAT_FAILED",
                    "invalid local file size".to_string(),
                )
            })?;
            if size > max_bytes {
                return Err((
                    "LOCAL_FILE_TOO_LARGE",
                    format!("local file exceeds maximum allowed size ({max_bytes} bytes)"),
                ));
            }

            Ok((fs::File::from(file_fd), size))
        }

        #[cfg(not(unix))]
        {
            let _ = (file_name, dir_components, max_bytes);
            Err((
                "UNSUPPORTED_PLATFORM",
                "safe workspace file upload requires Unix".to_string(),
            ))
        }
    }

    /// Prepares an atomic, kernel-FD-pinned staging file inside `workspace_root`
    /// for `mh cp` download.
    ///
    /// Enforces `cp_workspace_allowed`, `denied_local_paths`, zero-symlink
    /// traversal, single-mount `st_dev` pinning, `overwrite` semantics (rejecting
    /// existing targets when `!overwrite`, and refusing to overwrite symlinks or
    /// directories even when `overwrite == true`), and creates a unique `0600`
    /// `.berth-cp-tmp-<uuid>` file via `O_CREAT | O_EXCL | O_NOFOLLOW`.
    pub fn prepare_local_download_staging(
        &self,
        raw_path: &str,
        overwrite: bool,
    ) -> Result<LocalDownloadStaging, (&'static str, String)> {
        if !self.cp_workspace_allowed {
            return Err((
                "CP_WORKSPACE_DISABLED",
                "file copy is disabled for this workspace".to_string(),
            ));
        }

        let components = self.resolve_workspace_rel_components(raw_path)?;
        let Some((file_name, dir_components)) = components.split_last() else {
            return Err((
                "INVALID_LOCAL_PATH",
                "local path must specify a file inside the workspace".to_string(),
            ));
        };

        #[cfg(unix)]
        {
            use rustix::fs::{AtFlags, FileType, Mode, OFlags, fchmod, fstat, openat, statat};
            use rustix::io::Errno;

            let (parent_fd, root_dev) = self.open_pinned_workspace_parent(dir_components)?;

            match statat(&parent_fd, file_name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    if !overwrite {
                        return Err((
                            "LOCAL_FILE_EXISTS",
                            "local destination file already exists".to_string(),
                        ));
                    }
                    if st.st_dev != root_dev {
                        return Err((
                            "LOCAL_CROSS_MOUNT_REJECTED",
                            "refusing local destination across filesystem mount boundary"
                                .to_string(),
                        ));
                    }
                    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                        return Err((
                            "LOCAL_TARGET_INVALID",
                            "refusing to overwrite symlink or non-regular local path".to_string(),
                        ));
                    }
                }
                Err(Errno::NOENT) => {}
                Err(Errno::ACCESS | Errno::PERM) => {
                    return Err((
                        "LOCAL_PERMISSION_DENIED",
                        "permission denied inspecting local destination".to_string(),
                    ));
                }
                Err(_) => {
                    return Err((
                        "LOCAL_STAT_FAILED",
                        "failed to inspect local destination".to_string(),
                    ));
                }
            }

            let tmp_name = format!(".berth-cp-tmp-{}", Uuid::new_v4().simple());
            let tmp_fd = openat(
                &parent_fd,
                tmp_name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|e| match e {
                Errno::ACCESS | Errno::PERM => (
                    "LOCAL_PERMISSION_DENIED",
                    "permission denied creating local staging file".to_string(),
                ),
                _ => (
                    "LOCAL_STAGE_FAILED",
                    "failed to create local staging file".to_string(),
                ),
            })?;

            if fchmod(&tmp_fd, Mode::RUSR | Mode::WUSR).is_err() {
                drop(tmp_fd);
                let _ = rustix::fs::unlinkat(&parent_fd, tmp_name.as_str(), AtFlags::empty());
                return Err((
                    "LOCAL_STAGE_FAILED",
                    "failed to set permissions on local staging file".to_string(),
                ));
            }

            let st = match fstat(&tmp_fd) {
                Ok(st) => st,
                Err(_) => {
                    drop(tmp_fd);
                    let _ = rustix::fs::unlinkat(&parent_fd, tmp_name.as_str(), AtFlags::empty());
                    return Err((
                        "LOCAL_STAT_FAILED",
                        "failed to inspect local staging file".to_string(),
                    ));
                }
            };
            if st.st_dev != root_dev {
                drop(tmp_fd);
                let _ = rustix::fs::unlinkat(&parent_fd, tmp_name.as_str(), AtFlags::empty());
                return Err((
                    "LOCAL_CROSS_MOUNT_REJECTED",
                    "local staging file crossed filesystem mount boundary".to_string(),
                ));
            }

            Ok(LocalDownloadStaging {
                parent_fd,
                tmp_name,
                final_name: file_name.clone(),
                overwrite,
                synced: false,
                committed: false,
                file: fs::File::from(tmp_fd),
            })
        }

        #[cfg(not(unix))]
        {
            let _ = (file_name, dir_components, overwrite);
            Err((
                "UNSUPPORTED_PLATFORM",
                "safe workspace file download requires Unix".to_string(),
            ))
        }
    }

    fn resolve_workspace_rel_components(
        &self,
        raw_path: &str,
    ) -> Result<Vec<String>, (&'static str, String)> {
        if raw_path.is_empty() || raw_path.trim().is_empty() {
            return Err((
                "INVALID_LOCAL_PATH",
                "local path must not be empty".to_string(),
            ));
        }
        if raw_path.bytes().any(|b| b == 0 || b.is_ascii_control()) {
            return Err((
                "INVALID_LOCAL_PATH",
                "local path must not contain NUL or control characters".to_string(),
            ));
        }
        if raw_path.contains('\\') {
            return Err((
                "INVALID_LOCAL_PATH",
                "local path must not contain backslashes".to_string(),
            ));
        }
        if raw_path.ends_with('/') || raw_path == "." || raw_path.ends_with("/.") {
            return Err((
                "INVALID_LOCAL_PATH",
                "local path must refer to a file, not a directory".to_string(),
            ));
        }
        if raw_path.split('/').any(|seg| seg == "..") {
            return Err((
                "INVALID_LOCAL_PATH",
                "local path must not contain `..` segments".to_string(),
            ));
        }

        let path = Path::new(raw_path);
        let rel_path: PathBuf = if path.is_absolute() {
            if let Ok(stripped) = path.strip_prefix(&self.workspace_root) {
                stripped.to_path_buf()
            } else {
                #[cfg(target_os = "macos")]
                let macos_stripped: Option<PathBuf> = self
                    .workspace_root
                    .strip_prefix("/private")
                    .ok()
                    .and_then(|unprefixed| {
                        path.strip_prefix(Path::new("/").join(unprefixed))
                            .ok()
                            .map(Path::to_path_buf)
                    })
                    .or_else(|| {
                        path.strip_prefix("/private").ok().and_then(|unprefixed| {
                            Path::new("/")
                                .join(unprefixed)
                                .strip_prefix(&self.workspace_root)
                                .ok()
                                .map(Path::to_path_buf)
                        })
                    });
                #[cfg(not(target_os = "macos"))]
                let macos_stripped: Option<PathBuf> = None;

                let Some(stripped) = macos_stripped else {
                    return Err((
                        "LOCAL_PATH_OUTSIDE_WORKSPACE",
                        "local path must reside inside the workspace root".to_string(),
                    ));
                };
                stripped
            }
        } else {
            path.to_path_buf()
        };

        let mut components: Vec<String> = Vec::new();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(part) => {
                    let Some(seg) = part.to_str() else {
                        return Err((
                            "INVALID_LOCAL_PATH",
                            "local path must be valid UTF-8".to_string(),
                        ));
                    };
                    if seg.is_empty()
                        || seg == "."
                        || seg == ".."
                        || seg.contains('/')
                        || seg.contains('\\')
                        || seg.bytes().any(|b| b == 0 || b.is_ascii_control())
                    {
                        return Err((
                            "INVALID_LOCAL_PATH",
                            "local path contains an invalid segment".to_string(),
                        ));
                    }
                    components.push(seg.to_string());
                }
                Component::CurDir => {
                    // Leading `./` (e.g. `./file.txt`) is permitted; standalone `.` and
                    // trailing `/.` were already rejected above.
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err((
                        "INVALID_LOCAL_PATH",
                        "local path contains forbidden traversal or root component".to_string(),
                    ));
                }
            }
        }

        if components.is_empty() {
            return Err((
                "INVALID_LOCAL_PATH",
                "local path must specify a file inside the workspace".to_string(),
            ));
        }

        let mut logical = self.workspace_root.clone();
        for seg in &components {
            logical.push(seg);
        }
        if is_path_denied(&logical, &self.denied_local_paths) {
            return Err((
                "LOCAL_PATH_DENIED",
                "local path targets a protected directory".to_string(),
            ));
        }

        Ok(components)
    }

    #[cfg(unix)]
    fn open_pinned_workspace_parent(
        &self,
        dir_components: &[String],
    ) -> Result<(rustix::fd::OwnedFd, rustix::fs::Dev), (&'static str, String)> {
        use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
        use rustix::io::Errno;

        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let root_fd = openat(CWD, &self.workspace_root, dir_flags, Mode::empty()).map_err(|e| {
            match e {
                Errno::LOOP | Errno::NOTDIR => (
                    "LOCAL_SYMLINK_REJECTED",
                    "workspace root is a symlink or not a directory".to_string(),
                ),
                Errno::NOENT => (
                    "LOCAL_NOT_FOUND",
                    "workspace root does not exist".to_string(),
                ),
                Errno::ACCESS | Errno::PERM => (
                    "LOCAL_PERMISSION_DENIED",
                    "permission denied opening workspace root".to_string(),
                ),
                _ => (
                    "LOCAL_OPEN_FAILED",
                    "failed to open workspace root".to_string(),
                ),
            }
        })?;

        let root_stat = fstat(&root_fd).map_err(|_| {
            (
                "LOCAL_STAT_FAILED",
                "failed to inspect workspace root".to_string(),
            )
        })?;
        if FileType::from_raw_mode(root_stat.st_mode) != FileType::Directory {
            return Err((
                "LOCAL_OPEN_FAILED",
                "workspace root is not a directory".to_string(),
            ));
        }
        let root_dev = root_stat.st_dev;

        let mut cur_fd = root_fd;
        for comp in dir_components {
            let next_fd = openat(&cur_fd, comp.as_str(), dir_flags, Mode::empty()).map_err(|e| {
                match e {
                    Errno::LOOP | Errno::NOTDIR => (
                        "LOCAL_SYMLINK_REJECTED",
                        "refusing symlink or non-directory component in local path".to_string(),
                    ),
                    Errno::NOENT => (
                        "LOCAL_NOT_FOUND",
                        "local parent directory does not exist".to_string(),
                    ),
                    Errno::ACCESS | Errno::PERM => (
                        "LOCAL_PERMISSION_DENIED",
                        "permission denied traversing local directory".to_string(),
                    ),
                    _ => (
                        "LOCAL_OPEN_FAILED",
                        "failed to traverse local directory".to_string(),
                    ),
                }
            })?;
            let st = fstat(&next_fd).map_err(|_| {
                (
                    "LOCAL_STAT_FAILED",
                    "failed to inspect local directory".to_string(),
                )
            })?;
            if st.st_dev != root_dev {
                return Err((
                    "LOCAL_CROSS_MOUNT_REJECTED",
                    "refusing local directory across filesystem mount boundary".to_string(),
                ));
            }
            cur_fd = next_fd;
        }

        Ok((cur_fd, root_dev))
    }
}

fn is_path_denied(candidate: &Path, denied_local_paths: &[PathBuf]) -> bool {
    for denied in denied_local_paths {
        if candidate == denied || candidate.starts_with(denied) {
            return true;
        }
        let norm_denied = normalize_path_best_effort(denied);
        if candidate == norm_denied || candidate.starts_with(&norm_denied) {
            return true;
        }
    }
    false
}

fn normalize_remote_posix_path(raw: &str) -> String {
    let leading_slash = raw.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if leading_slash {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

fn remote_path_matches_prefix(normalized_remote: &str, raw_prefix: &str) -> bool {
    let norm_prefix = normalize_remote_posix_path(raw_prefix);
    if norm_prefix.is_empty() {
        return false;
    }
    if norm_prefix == "/" {
        return normalized_remote.starts_with('/');
    }
    normalized_remote == norm_prefix
        || (normalized_remote.starts_with(norm_prefix.as_str())
            && normalized_remote.as_bytes().get(norm_prefix.len()) == Some(&b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_peer(alias: &str, agent_id: &str) -> RegisteredMeshPeer {
        RegisteredMeshPeer {
            alias: alias.to_string(),
            tenant_id: "tenant-alpha".to_string(),
            agent_id: agent_id.to_string(),
            org: Some("ops".to_string()),
            host_key_sha256: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".to_string(),
            allowed_users: Vec::new(),
            operations: default_fleet_dev_ops(),
            default_enabled: true,
            max_session_seconds: default_max_session_secs(),
            idle_timeout_seconds: default_idle_timeout_secs(),
            max_file_bytes: default_max_file_bytes(),
            max_session_transfer_bytes: default_max_session_transfer_bytes(),
            remote_path_prefixes: Vec::new(),
        }
    }

    fn sample_config() -> ToolsConfigFile {
        let mut peers = BTreeMap::new();
        peers.insert("prod-hk".to_string(), sample_peer("prod-hk", "agent-001"));
        let mut staging = sample_peer("staging-jp", "agent-002");
        staging.default_enabled = false;
        peers.insert("staging-jp".to_string(), staging);
        ToolsConfigFile {
            tools: ToolsSection::default(),
            meshharbor: MeshHarborToolsSection {
                peers,
                ..Default::default()
            },
        }
    }

    #[test]
    fn parse_tools_mode_and_fingerprint_validation() {
        assert_eq!(parse_tools_mode("off").unwrap(), ToolsMode::Off);
        assert_eq!(
            parse_tools_mode("strict-read-only").unwrap(),
            ToolsMode::StrictReadOnly
        );
        assert_eq!(
            parse_tools_mode("STRICT_READ_ONLY").unwrap(),
            ToolsMode::StrictReadOnly
        );
        assert_eq!(parse_tools_mode("fleet-dev").unwrap(), ToolsMode::FleetDev);
        assert_eq!(parse_tools_mode("fleet_dev").unwrap(), ToolsMode::FleetDev);
        assert!(parse_tools_mode("unrestricted").is_err());

        assert_eq!(
            normalize_host_key_fingerprint("  sha256:abc+123/456=  ").unwrap(),
            "SHA256:abc+123/456="
        );
        assert!(normalize_host_key_fingerprint("SHA256:").is_err());
        assert!(normalize_host_key_fingerprint("MD5:aa:bb").is_err());
        assert!(normalize_host_key_fingerprint("SHA256:abc def").is_err());
        assert!(normalize_host_key_fingerprint("SHA256:abc\ndef").is_err());
    }

    #[test]
    fn save_and_load_tools_config_roundtrip_and_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("berth-config");

        // Absent config returns Ok(None).
        assert!(load_tools_config_verified(&cfg_dir).unwrap().is_none());

        let cfg = sample_config();
        let saved_path = save_tools_config_atomic(&cfg_dir, &cfg).unwrap();
        assert_eq!(saved_path, tools_config_path(&cfg_dir));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir_mode = fs::metadata(&cfg_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&saved_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let loaded = load_tools_config_verified(&cfg_dir).unwrap().unwrap();
        assert_eq!(loaded, cfg);
        assert_eq!(loaded.meshharbor.peers["prod-hk"].alias, "prod-hk");

        // Verify minimal TOML fills in all defaults properly.
        let minimal = r#"
[meshharbor.peers.node1]
tenant_id = "t1"
agent_id = "node_1"
host_key_sha256 = "sha256:TestDigest123"
"#;
        let min_dir = tmp.path().join("minimal-cfg");
        fs::create_dir_all(&min_dir).unwrap();
        let min_path = tools_config_path(&min_dir);
        fs::write(&min_path, minimal).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&min_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let min_cfg = load_tools_config_verified(&min_dir).unwrap().unwrap();
        assert_eq!(min_cfg.tools.mode, ToolsMode::FleetDev);
        assert_eq!(min_cfg.tools.max_concurrent_ops, 8);
        let p = &min_cfg.meshharbor.peers["node1"];
        assert_eq!(p.alias, "node1");
        assert_eq!(p.host_key_sha256, "SHA256:TestDigest123");
        assert!(p.default_enabled);
        assert_eq!(p.operations, default_fleet_dev_ops());
        assert_eq!(p.max_session_seconds, 3600);
        assert_eq!(p.idle_timeout_seconds, 900);
        assert_eq!(p.max_file_bytes, 512 * 1024 * 1024);
        assert_eq!(p.max_session_transfer_bytes, 2 * 1024 * 1024 * 1024);
    }

    #[cfg(unix)]
    #[test]
    fn load_tools_config_rejects_group_or_world_writable_0666() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");
        let saved = save_tools_config_atomic(&cfg_dir, &sample_config()).unwrap();

        fs::set_permissions(&saved, fs::Permissions::from_mode(0o666)).unwrap();
        let err = load_tools_config_verified(&cfg_dir).unwrap_err();
        assert!(matches!(err, BerthError::InvalidConfig(_)));

        fs::set_permissions(&saved, fs::Permissions::from_mode(0o620)).unwrap();
        let err = load_tools_config_verified(&cfg_dir).unwrap_err();
        assert!(matches!(err, BerthError::InvalidConfig(_)));

        fs::set_permissions(&saved, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_tools_config_verified(&cfg_dir).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn load_and_save_tools_config_reject_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real-cfg");
        let saved = save_tools_config_atomic(&real_dir, &sample_config()).unwrap();

        // Symlinked config_dir must be rejected.
        let link_dir = tmp.path().join("link-cfg");
        symlink(&real_dir, &link_dir).unwrap();
        assert!(matches!(
            load_tools_config_verified(&link_dir),
            Err(BerthError::InvalidConfig(_))
        ));
        assert!(matches!(
            save_tools_config_atomic(&link_dir, &sample_config()),
            Err(BerthError::InvalidConfig(_))
        ));

        // Symlinked tools.toml must be rejected.
        let dir2 = tmp.path().join("dir2");
        fs::create_dir_all(&dir2).unwrap();
        symlink(&saved, tools_config_path(&dir2)).unwrap();
        assert!(matches!(
            load_tools_config_verified(&dir2),
            Err(BerthError::InvalidConfig(_))
        ));
        assert!(matches!(
            save_tools_config_atomic(&dir2, &sample_config()),
            Err(BerthError::InvalidConfig(_))
        ));
    }

    #[test]
    fn config_validation_rejects_duplicate_agent_ids_and_zero_caps() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");

        let mut dup = sample_config();
        dup.meshharbor
            .peers
            .insert("alias2".to_string(), sample_peer("alias2", "agent-001"));
        assert!(matches!(
            save_tools_config_atomic(&cfg_dir, &dup),
            Err(BerthError::InvalidConfig(_))
        ));

        let mut case_dup = sample_config();
        case_dup
            .meshharbor
            .peers
            .insert("PROD-HK".to_string(), sample_peer("PROD-HK", "agent-999"));
        assert!(matches!(
            save_tools_config_atomic(&cfg_dir, &case_dup),
            Err(BerthError::InvalidConfig(_))
        ));

        let mut zero_cap = sample_config();
        zero_cap.meshharbor.peers.get_mut("prod-hk").unwrap().max_file_bytes = 0;
        assert!(matches!(
            save_tools_config_atomic(&cfg_dir, &zero_cap),
            Err(BerthError::InvalidConfig(_))
        ));

        let mut zero_conc = sample_config();
        zero_conc.tools.max_concurrent_ops = 0;
        assert!(matches!(
            save_tools_config_atomic(&cfg_dir, &zero_conc),
            Err(BerthError::InvalidConfig(_))
        ));
    }

    #[test]
    fn is_safe_cp_workspace_enforces_root_home_config_and_system_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_home = tmp.path().join("home");
        let cfg_dir = fake_home.join(".config").join("berth");
        let state_dir = fake_home.join(".local").join("state").join("berth");
        let proj = fake_home.join("projects").join("demo");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&proj).unwrap();

        assert!(is_safe_cp_workspace(&proj, &fake_home, &cfg_dir, &state_dir));
        assert!(is_safe_cp_workspace(
            Path::new("/tmp/berth-proj-safe"),
            &fake_home,
            &cfg_dir,
            &state_dir
        ));

        let cfg_sub = cfg_dir.join("sub");
        let state_sub = state_dir.join("sessions");
        let claude_dir = fake_home.join(".claude");
        for unsafe_ws in [
            Path::new("/"),
            fake_home.as_path(),
            cfg_dir.as_path(),
            cfg_sub.as_path(),
            state_dir.as_path(),
            state_sub.as_path(),
            claude_dir.as_path(),
            Path::new("/tmp"),
            Path::new("/etc"),
            Path::new("/etc/ssh"),
            Path::new("/var"),
            Path::new("/var/log"),
            Path::new("/run"),
            Path::new("/proc"),
            Path::new("/sys"),
            Path::new("/dev"),
            Path::new("/usr"),
            Path::new("/usr/local"),
            Path::new("/bin"),
            Path::new("/sbin"),
            Path::new("/lib"),
            Path::new("/lib64"),
        ] {
            assert!(
                !is_safe_cp_workspace(unsafe_ws, &fake_home, &cfg_dir, &state_dir),
                "expected workspace `{}` to be unsafe for cp",
                unsafe_ws.display()
            );
        }
    }

    #[test]
    fn resolve_session_policy_allow_mh_strict_ro_and_home_launch() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_home = tmp.path().join("home");
        let cfg_dir = fake_home.join(".config").join("berth");
        let state_dir = fake_home.join(".local").join("state").join("berth");
        let proj = fake_home.join("proj");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        // Missing config with --allow-mh fails closed.
        let allow_unknown = vec!["prod-hk".to_string()];
        let err = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s1".into(),
            account_key: "acct".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &fake_home,
            workspace_root: &proj,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &allow_unknown,
        })
        .unwrap_err();
        assert!(matches!(err, BerthError::InvalidArgument(_)));

        // Save valid config.
        save_tools_config_atomic(&cfg_dir, &sample_config()).unwrap();

        // --no-tools disables broker even with valid config.
        let off_policy = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s1".into(),
            account_key: "acct".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &fake_home,
            workspace_root: &proj,
            cli_no_tools: true,
            cli_mode_override: None,
            cli_allow_mh: &[],
        })
        .unwrap();
        assert_eq!(off_policy.mode, ToolsMode::Off);
        assert!(!off_policy.is_active());

        // --allow-mh when effective mode is Off fails closed.
        let one_allow = vec!["prod-hk".to_string()];
        assert!(matches!(
            resolve_session_tool_policy(&PolicyResolveInput {
                session_id: "s1".into(),
                account_key: "acct".into(),
                config_dir: &cfg_dir,
                state_dir: &state_dir,
                real_home: &fake_home,
                workspace_root: &proj,
                cli_no_tools: false,
                cli_mode_override: Some(ToolsMode::Off),
                cli_allow_mh: &one_allow,
            }),
            Err(BerthError::InvalidArgument(_))
        ));

        // --allow-mh unregistered peer fails closed.
        let bad_allow = vec!["prod-hk,ghost-box".to_string()];
        assert!(matches!(
            resolve_session_tool_policy(&PolicyResolveInput {
                session_id: "s1".into(),
                account_key: "acct".into(),
                config_dir: &cfg_dir,
                state_dir: &state_dir,
                real_home: &fake_home,
                workspace_root: &proj,
                cli_no_tools: false,
                cli_mode_override: None,
                cli_allow_mh: &bad_allow,
            }),
            Err(BerthError::InvalidArgument(_))
        ));

        // --allow-mh with registered non-default peer (case-insensitive alias + exact agent_id) works.
        let good_allow = vec!["STAGING-JP,agent-001".to_string()];
        let selected = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s1".into(),
            account_key: "acct".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &fake_home,
            workspace_root: &proj,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &good_allow,
        })
        .unwrap();
        assert!(selected.is_fleet_dev_active());
        assert_eq!(selected.active_peers.len(), 2);
        assert!(selected.resolve_peer("staging-jp").is_some());
        assert!(selected.resolve_peer("agent-001").is_some());

        // StrictReadOnly strips exec/pty/cp operations.
        let ro_policy = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s2".into(),
            account_key: "acct".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &fake_home,
            workspace_root: &proj,
            cli_no_tools: false,
            cli_mode_override: Some(ToolsMode::StrictReadOnly),
            cli_allow_mh: &[],
        })
        .unwrap();
        assert!(ro_policy.is_active());
        assert!(!ro_policy.is_fleet_dev_active());
        let peer = ro_policy.resolve_peer("PROD-HK").unwrap();
        assert_eq!(peer.operations, strict_read_only_ops());
        assert!(ro_policy.check_op(peer, MeshOp::Status).is_ok());
        assert!(ro_policy.check_op(peer, MeshOp::Peers).is_ok());
        assert!(ro_policy.check_op(peer, MeshOp::Describe).is_ok());
        for denied_op in [
            MeshOp::SshExec,
            MeshOp::SshPty,
            MeshOp::CpUpload,
            MeshOp::CpDownload,
        ] {
            let (code, _) = ro_policy.check_op(peer, denied_op).unwrap_err();
            assert_eq!(code, "OPERATION_DENIED");
        }

        // Launching from $HOME disables cp while keeping SSH ops active.
        let home_policy = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s3".into(),
            account_key: "acct".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &fake_home,
            workspace_root: &fake_home,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &[],
        })
        .unwrap();
        assert!(!home_policy.cp_workspace_allowed);
        let peer = home_policy.resolve_peer("prod-hk").unwrap();
        assert!(home_policy.check_op(peer, MeshOp::SshExec).is_ok());
        assert_eq!(
            home_policy.check_op(peer, MeshOp::CpUpload).unwrap_err().0,
            "CP_WORKSPACE_DISABLED"
        );
        assert_eq!(
            home_policy
                .open_local_upload_file("foo.txt", 1024)
                .unwrap_err()
                .0,
            "CP_WORKSPACE_DISABLED"
        );
        assert_eq!(
            home_policy
                .prepare_local_download_staging("foo.txt", false)
                .unwrap_err()
                .0,
            "CP_WORKSPACE_DISABLED"
        );
    }

    #[test]
    fn resolve_ssh_user_and_validate_remote_path_invariants() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = SessionToolPolicy {
            session_id: "s1".into(),
            account_key: "acct".into(),
            mode: ToolsMode::FleetDev,
            workspace_root: tmp.path().to_path_buf(),
            cp_workspace_allowed: true,
            active_peers: BTreeMap::new(),
            meshharbor_auto: None,
            effective_tool_ops: default_fleet_dev_ops(),
            global_denied_ops: BTreeSet::new(),
            global_denied_peers: Vec::new(),
            denied_local_paths: Vec::new(),
            max_concurrent_ops: 8,
        };

        let mut peer = sample_peer("box", "agent-1");
        assert_eq!(
            policy.resolve_ssh_user(&peer, None).unwrap(),
            DEFAULT_MH_SSH_USER
        );
        assert_eq!(
            policy
                .resolve_ssh_user(&peer, Some(DEFAULT_MH_SSH_USER))
                .unwrap(),
            DEFAULT_MH_SSH_USER
        );
        assert_eq!(
            policy
                .resolve_ssh_user(&peer, Some("ubuntu_1.2-a"))
                .unwrap_err()
                .0,
            "SSH_USER_DENIED"
        );
        for bad_user in ["", "-evil", "..", ".", "root;id", "user name", "a\nb", "a/b"] {
            assert_eq!(
                policy.resolve_ssh_user(&peer, Some(bad_user)).unwrap_err().0,
                "INVALID_SSH_USER"
            );
        }

        peer.allowed_users = vec!["deploy".to_string(), "ops".to_string()];
        assert_eq!(policy.resolve_ssh_user(&peer, None).unwrap(), "deploy");
        assert_eq!(
            policy.resolve_ssh_user(&peer, Some("ops")).unwrap(),
            "ops"
        );
        assert_eq!(
            policy.resolve_ssh_user(&peer, Some("root")).unwrap_err().0,
            "SSH_USER_DENIED"
        );

        // Remote path validation without prefixes.
        assert_eq!(
            policy.validate_remote_path(&peer, "/tmp/out.bin").unwrap(),
            "/tmp/out.bin"
        );
        for bad_remote in ["", "   ", "/tmp/a\0b", "/tmp/a\nb", "/tmp/a\rb"] {
            assert_eq!(
                policy.validate_remote_path(&peer, bad_remote).unwrap_err().0,
                "INVALID_REMOTE_PATH"
            );
        }

        // Remote path prefix boundary enforcement (no sibling or `..` bypass).
        peer.remote_path_prefixes = vec!["/srv/app".to_string()];
        assert!(policy.validate_remote_path(&peer, "/srv/app").is_ok());
        assert!(
            policy
                .validate_remote_path(&peer, "/srv/app/releases/v1.tar.gz")
                .is_ok()
        );
        assert_eq!(
            policy
                .validate_remote_path(&peer, "/srv/app2/secret")
                .unwrap_err()
                .0,
            "REMOTE_PATH_DENIED"
        );
        assert_eq!(
            policy
                .validate_remote_path(&peer, "/srv/app/../../etc/passwd")
                .unwrap_err()
                .0,
            "REMOTE_PATH_DENIED"
        );
        assert_eq!(
            policy
                .validate_remote_path(&peer, "/etc/passwd")
                .unwrap_err()
                .0,
            "REMOTE_PATH_DENIED"
        );
    }

    #[cfg(unix)]
    #[test]
    fn upload_file_rejects_symlinks_traversal_hardlinks_and_oversized() {
        use std::io::Read as _;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        let outside = tmp.path().join("outside");
        let sub = ws.join("sub");
        let denied_dir = ws.join("protected");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&denied_dir).unwrap();

        let good_file = sub.join("hello.txt");
        fs::write(&good_file, b"hello world").unwrap();
        let outside_file = outside.join("secret.txt");
        fs::write(&outside_file, b"top secret").unwrap();
        fs::write(denied_dir.join("key.pem"), b"private").unwrap();

        // Symlinked file & symlinked directory inside workspace.
        symlink(&outside_file, ws.join("escape-file.txt")).unwrap();
        symlink(&outside, ws.join("escape-dir")).unwrap();

        // Multi-hardlinked file inside workspace.
        let hard_a = ws.join("hard-a.txt");
        let hard_b = ws.join("hard-b.txt");
        fs::write(&hard_a, b"linked").unwrap();
        fs::hard_link(&hard_a, &hard_b).unwrap();

        let canon_ws = fs::canonicalize(&ws).unwrap();
        let policy = SessionToolPolicy {
            session_id: "s1".into(),
            account_key: "acct".into(),
            mode: ToolsMode::FleetDev,
            workspace_root: canon_ws.clone(),
            cp_workspace_allowed: true,
            active_peers: BTreeMap::new(),
            meshharbor_auto: None,
            effective_tool_ops: default_fleet_dev_ops(),
            global_denied_ops: BTreeSet::new(),
            global_denied_peers: Vec::new(),
            denied_local_paths: vec![fs::canonicalize(&denied_dir).unwrap()],
            max_concurrent_ops: 8,
        };

        // Valid relative, `./`-prefixed, and absolute paths inside workspace succeed.
        for p in [
            "sub/hello.txt".to_string(),
            "./sub/hello.txt".to_string(),
            canon_ws.join("sub/hello.txt").to_string_lossy().to_string(),
        ] {
            let (mut f, sz) = policy.open_local_upload_file(&p, 1024).unwrap();
            assert_eq!(sz, 11);
            let mut data = String::new();
            f.read_to_string(&mut data).unwrap();
            assert_eq!(data, "hello world");
        }

        // Size limit enforced.
        let (code, msg) = policy
            .open_local_upload_file("sub/hello.txt", 4)
            .unwrap_err();
        assert_eq!(code, "LOCAL_FILE_TOO_LARGE");
        assert!(!msg.contains(canon_ws.to_string_lossy().as_ref()));

        // Symlinked file rejected.
        let (code, msg) = policy
            .open_local_upload_file("escape-file.txt", 1024)
            .unwrap_err();
        assert_eq!(code, "LOCAL_SYMLINK_REJECTED");
        assert!(!msg.contains(canon_ws.to_string_lossy().as_ref()));

        // Symlinked intermediate directory rejected.
        let (code, _) = policy
            .open_local_upload_file("escape-dir/secret.txt", 1024)
            .unwrap_err();
        assert_eq!(code, "LOCAL_SYMLINK_REJECTED");

        // Multi-hardlink rejected.
        let (code, _) = policy
            .open_local_upload_file("hard-a.txt", 1024)
            .unwrap_err();
        assert_eq!(code, "LOCAL_HARDLINK_REJECTED");

        // Traversal, `.`, empty, NUL, control chars, outside absolute, and denied paths rejected.
        for bad in [
            "",
            ".",
            "sub/.",
            "..",
            "../outside/secret.txt",
            "sub/../../outside/secret.txt",
            "sub/hello.txt\0",
            "sub/hello\n.txt",
            "sub\\hello.txt",
        ] {
            let (code, msg) = policy.open_local_upload_file(bad, 1024).unwrap_err();
            assert_eq!(code, "INVALID_LOCAL_PATH", "path `{bad}` failed with `{code}`");
            assert!(!msg.contains(canon_ws.to_string_lossy().as_ref()));
        }

        let (code, msg) = policy
            .open_local_upload_file(&outside_file.to_string_lossy(), 1024)
            .unwrap_err();
        assert_eq!(code, "LOCAL_PATH_OUTSIDE_WORKSPACE");
        assert!(!msg.contains(outside_file.to_string_lossy().as_ref()));

        let (code, _) = policy
            .open_local_upload_file("protected/key.pem", 1024)
            .unwrap_err();
        assert_eq!(code, "LOCAL_PATH_DENIED");
    }

    #[cfg(unix)]
    #[test]
    fn download_staging_atomic_commit_overwrite_and_rollback_on_drop() {
        use std::io::Write as _;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        let sub = ws.join("out");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let canon_ws = fs::canonicalize(&ws).unwrap();
        let policy = SessionToolPolicy {
            session_id: "s1".into(),
            account_key: "acct".into(),
            mode: ToolsMode::FleetDev,
            workspace_root: canon_ws,
            cp_workspace_allowed: true,
            active_peers: BTreeMap::new(),
            meshharbor_auto: None,
            effective_tool_ops: default_fleet_dev_ops(),
            global_denied_ops: BTreeSet::new(),
            global_denied_peers: Vec::new(),
            denied_local_paths: Vec::new(),
            max_concurrent_ops: 8,
        };

        // Drop without commit cleans up temporary file and leaves target absent.
        {
            let mut staging = policy
                .prepare_local_download_staging("out/aborted.bin", false)
                .unwrap();
            staging.file.write_all(b"partial data").unwrap();
        }
        assert!(!sub.join("aborted.bin").exists());
        let leftovers: Vec<_> = fs::read_dir(&sub)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected zero leftover temp files, found: {leftovers:?}"
        );

        // Commit publishes file atomically.
        {
            let mut staging = policy
                .prepare_local_download_staging("out/artifact.txt", false)
                .unwrap();
            staging.file.write_all(b"version-1").unwrap();
            staging.commit().unwrap();
        }
        assert_eq!(fs::read(sub.join("artifact.txt")).unwrap(), b"version-1");

        // overwrite=false rejects existing file and leaves contents untouched.
        assert_eq!(
            policy
                .prepare_local_download_staging("out/artifact.txt", false)
                .unwrap_err()
                .0,
            "LOCAL_FILE_EXISTS"
        );
        assert_eq!(fs::read(sub.join("artifact.txt")).unwrap(), b"version-1");

        // overwrite=true atomically replaces regular file.
        {
            let mut staging = policy
                .prepare_local_download_staging("out/artifact.txt", true)
                .unwrap();
            staging.file.write_all(b"version-2-atomic").unwrap();
            staging.commit().unwrap();
        }
        assert_eq!(
            fs::read(sub.join("artifact.txt")).unwrap(),
            b"version-2-atomic"
        );

        // overwrite=true still refuses to overwrite symlinks or directories.
        let outside_target = outside.join("target.txt");
        fs::write(&outside_target, b"untouched").unwrap();
        symlink(&outside_target, sub.join("sym.txt")).unwrap();
        assert_eq!(
            policy
                .prepare_local_download_staging("out/sym.txt", true)
                .unwrap_err()
                .0,
            "LOCAL_TARGET_INVALID"
        );
        assert_eq!(fs::read(&outside_target).unwrap(), b"untouched");

        fs::create_dir_all(sub.join("nested-dir")).unwrap();
        assert_eq!(
            policy
                .prepare_local_download_staging("out/nested-dir", true)
                .unwrap_err()
                .0,
            "LOCAL_TARGET_INVALID"
        );

        // Symlinked parent directory rejected for downloads too.
        symlink(&outside, ws.join("out-link")).unwrap();
        assert_eq!(
            policy
                .prepare_local_download_staging("out-link/pwn.txt", true)
                .unwrap_err()
                .0,
            "LOCAL_SYMLINK_REJECTED"
        );
    }

    #[test]
    fn auto_discover_enforces_command_allow_deny_peer_blacklist_and_non_default_pins() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = home.join("proj");
        let cfg_dir = home.join(".config/berth");
        let state_dir = home.join(".local/state/berth");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let mut cfg = ToolsConfigFile::default();
        cfg.tools.mode = ToolsMode::FleetDev;
        cfg.meshharbor.enabled = true;
        cfg.meshharbor.auto_discover = true;
        cfg.meshharbor.denied_ops.insert(MeshOp::CpUpload);
        cfg.meshharbor.denied_peers.push("home-router".into());

        // A pinned peer with default_enabled=false must stay excluded unless explicitly requested.
        let mut opt_in = sample_peer("prod-db", "agent-prod-db");
        opt_in.default_enabled = false;
        cfg.meshharbor.peers.insert("prod-db".into(), opt_in);
        save_tools_config_atomic(&cfg_dir, &cfg).unwrap();

        let policy = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s-auto".into(),
            account_key: "acct-auto".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &home,
            workspace_root: &ws,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &[],
        })
        .unwrap();

        assert!(policy.is_active());
        assert!(policy.is_fleet_dev_active());
        assert!(policy.is_global_op_allowed(MeshOp::Status));
        assert!(policy.is_global_op_allowed(MeshOp::SshExec));
        assert!(policy.is_global_op_allowed(MeshOp::CpDownload));
        assert!(!policy.is_global_op_allowed(MeshOp::CpUpload));

        // Arbitrary non-denied peer synthesizes cleanly with denied_ops stripped.
        assert!(policy.is_auto_peer_allowed("siat63", "agent-siat63"));
        let dyn_peer = policy
            .synthesize_auto_peer("siat63", "t1", "agent-siat63", None)
            .unwrap();
        assert!(policy.check_op(&dyn_peer, MeshOp::SshExec).is_ok());
        assert!(policy.check_op(&dyn_peer, MeshOp::CpDownload).is_ok());
        assert_eq!(
            policy.check_op(&dyn_peer, MeshOp::CpUpload).unwrap_err().0,
            "OPERATION_DENIED"
        );

        // Blacklisted peer and non-default pinned peer are blocked by BOTH alias and agent_id.
        assert!(!policy.is_auto_peer_allowed("home-router", "agent-router"));
        assert!(!policy.is_auto_peer_allowed("prod-db", "agent-prod-db"));
        assert!(!policy.is_auto_peer_allowed("renamed-prod", "agent-prod-db"));

        // Explicit --allow-mh siat63 narrows auto-discover strictly to siat63.
        let narrowed = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s-narrow".into(),
            account_key: "acct-auto".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &home,
            workspace_root: &ws,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &["siat63".into()],
        })
        .unwrap();
        assert!(narrowed.is_auto_peer_allowed("siat63", "agent-siat63"));
        assert!(!narrowed.is_auto_peer_allowed("macbook", "agent-macbook"));

        // Explicit --allow-mh on a denied peer fails closed at launch.
        let denied_cli = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s-deny".into(),
            account_key: "acct-auto".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &home,
            workspace_root: &ws,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &["home-router".into()],
        });
        assert!(denied_cli.is_err());

        // Disabling [meshharbor].enabled deactivates the broker even with auto_discover=true.
        cfg.meshharbor.enabled = false;
        save_tools_config_atomic(&cfg_dir, &cfg).unwrap();
        let disabled = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s-off".into(),
            account_key: "acct-auto".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &home,
            workspace_root: &ws,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &[],
        })
        .unwrap();
        assert!(!disabled.is_active());
    }

    #[test]
    fn static_pins_intersect_allowed_ops_and_allow_mh_respects_allowed_peers_and_rejects_unknown_fields()
    {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = home.join("proj");
        let cfg_dir = home.join(".config/berth");
        let state_dir = home.join(".local/state/berth");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        // 1) Unknown TOML field fails closed (`#[serde(deny_unknown_fields)]`).
        fs::create_dir_all(&cfg_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let bad_toml = r#"
[tools]
mode = "fleet-dev"

[meshharbor]
enabled = true
denied_peer = ["home-router"]
"#;
        let toml_path = tools_config_path(&cfg_dir);
        fs::write(&toml_path, bad_toml).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&toml_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(load_tools_config_verified(&cfg_dir).is_err());

        // 2) Tool-level `allowed_ops` restricts statically pinned peers as well (P1-1).
        let mut cfg = ToolsConfigFile::default();
        cfg.tools.mode = ToolsMode::FleetDev;
        cfg.meshharbor.enabled = true;
        cfg.meshharbor.auto_discover = true;
        cfg.meshharbor.allowed_ops = strict_read_only_ops();
        cfg.meshharbor.allowed_peers = vec!["siat63".into(), "opt-in".into()];
        let mut pin_allowed = sample_peer("siat63", "agent-siat63");
        pin_allowed.operations = default_fleet_dev_ops();
        let mut pin_opt_in = sample_peer("opt-in", "agent-opt-in");
        pin_opt_in.default_enabled = false;
        let mut pin_unlisted = sample_peer("other-box", "agent-other");
        pin_unlisted.default_enabled = false;
        cfg.meshharbor.peers.insert("siat63".into(), pin_allowed);
        cfg.meshharbor.peers.insert("opt-in".into(), pin_opt_in);
        cfg.meshharbor.peers.insert("other-box".into(), pin_unlisted);
        save_tools_config_atomic(&cfg_dir, &cfg).unwrap();

        let p = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s-ops".into(),
            account_key: "acct".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &home,
            workspace_root: &ws,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &[],
        })
        .unwrap();
        let siat = p.resolve_peer("siat63").unwrap();
        assert!(p.check_op(siat, MeshOp::Status).is_ok());
        assert!(p.check_op(siat, MeshOp::Peers).is_ok());
        assert!(p.check_op(siat, MeshOp::Describe).is_ok());
        assert_eq!(p.check_op(siat, MeshOp::SshExec).unwrap_err().0, "OPERATION_DENIED");
        assert_eq!(p.check_op(siat, MeshOp::SshPty).unwrap_err().0, "OPERATION_DENIED");
        assert_eq!(p.check_op(siat, MeshOp::CpUpload).unwrap_err().0, "OPERATION_DENIED");
        assert_eq!(p.check_op(siat, MeshOp::CpDownload).unwrap_err().0, "OPERATION_DENIED");
        assert!(!p.is_global_op_allowed(MeshOp::SshExec));
        assert!(p.is_global_op_allowed(MeshOp::Status));

        // 3) `--allow-mh` on static pin NOT in `allowed_peers` fails closed (P1-2).
        let err_unlisted = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s-unlisted".into(),
            account_key: "acct".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &home,
            workspace_root: &ws,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &["other-box".into()],
        });
        assert!(err_unlisted.is_err());

        // 4) `--allow-mh` on default_enabled=false static pin that IS in `allowed_peers` succeeds.
        let ok_opt_in = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s-optin".into(),
            account_key: "acct".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &home,
            workspace_root: &ws,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &["opt-in".into()],
        })
        .unwrap();
        assert!(ok_opt_in.resolve_peer("opt-in").is_some());
        assert!(ok_opt_in.resolve_peer("siat63").is_none());

        // 5) Dynamic `--allow-mh <agent_id>` intersects with `allowed_peers = ["dyn-box"]` at live resolution (P1-2).
        cfg.meshharbor.peers.clear();
        cfg.meshharbor.allowed_peers = vec!["dyn-box".into()];
        save_tools_config_atomic(&cfg_dir, &cfg).unwrap();
        let dyn_narrow = resolve_session_tool_policy(&PolicyResolveInput {
            session_id: "s-dyn".into(),
            account_key: "acct".into(),
            config_dir: &cfg_dir,
            state_dir: &state_dir,
            real_home: &home,
            workspace_root: &ws,
            cli_no_tools: false,
            cli_mode_override: None,
            cli_allow_mh: &["deadbeef99".into()],
        })
        .unwrap();
        // Peer whose live name is `dyn-box` AND agent_id is `deadbeef99` satisfies BOTH!
        assert!(dyn_narrow.is_auto_peer_allowed_any(&["dyn-box", "deadbeef99", "node-1"]));
        // Another peer with `deadbeef99`? No, another peer with name `other` fails `allowed_peers`:
        assert!(!dyn_narrow.is_auto_peer_allowed_any(&["other", "deadbeef99", "node-2"]));
        // `dyn-box` with a different agent_id fails `cli_allow_peers`:
        assert!(!dyn_narrow.is_auto_peer_allowed_any(&["dyn-box", "cafebabe00", "node-3"]));
    }
}
