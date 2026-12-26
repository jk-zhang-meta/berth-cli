//! Embedded pure-Rust SSH server (`WorkstationSshServer`) built on `russh 0.62`
//! (`russh::server::run_stream`) — ZERO host TCP listener, ZERO host `sshd_config`
//! or `authorized_keys` modifications.
//!
//! Serves hidden `workstation` (`10.200.0.10:22`) over any `AsyncRead + AsyncWrite`
//! stream (e.g. `tokio::io::duplex`, `berth-protocol::MuxStream`, or virtual TCP):
//! - Per-session ephemeral Ed25519 host keypair + pinned client public key auth.
//! - [`WorkstationMode::Standard`] (exec + SFTP), [`WorkstationMode::ReadOnly`]
//!   (RO SFTP only, exec denied), [`WorkstationMode::Off`] (rejects connections).
//! - SSH `exec` channel enforces two-phase cache coherence:
//!   1. `sftp_hub.pre_ssh_drain()`
//!   2. Host command (`sh -c` / `powershell.exe -NoProfile -Command`) with
//!      scrubbed environment (stripping ALL `BERTH_*` / `AGS_BERTH_*`) and
//!      host-side-only `_BERTH_HOST_CALL_DEPTH` incremented (`<= 2` enforced)
//!   3. `sftp_hub.post_ssh_invalidate(...)` BEFORE returning SSH exit status!
//! - SSH `"sftp"` subsystem hands the channel directly to [`ExtendedSftpServer`].

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as SshServerConfig, Handle, Msg, RunningSession, Session,
};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use crate::workstation::sftp_server::{ExtendedSftpServer, SftpCoherenceHub};

/// Host-side-only recursion guard environment variable incremented on every
/// `ssh workstation` exec invocation (NEVER forwarded into guests).
pub const HOST_CALL_DEPTH_ENV: &str = "_BERTH_HOST_CALL_DEPTH";

/// Maximum permitted nested host-call recursion depth (`<= 2` enforced).
pub const DEFAULT_MAX_HOST_CALL_DEPTH: u32 = 2;

/// Default timeout for `pre_ssh_drain` and `post_ssh_invalidate` coherence barriers.
pub const DEFAULT_BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

/// Non-zero SSH exit status returned when `post_ssh_invalidate` fails or times out
/// (meaning guest FUSE cache coherence was not acknowledged).
pub const POST_SSH_BARRIER_FAILURE_EXIT_CODE: u32 = 125;

/// Maximum SSH channel data payload per chunk (16 KiB, safely below 32 KiB max packet).
const SSH_OUTPUT_CHUNK_BYTES: usize = 16 * 1024;

/// Workstation operating mode controlling exec and SFTP access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkstationMode {
    /// Full workstation bridge: host `exec` + read/write SFTP per grant policy.
    Standard,
    /// Read-only SFTP only; all SFTP writes and SSH `exec` requests are denied.
    ReadOnly,
    /// Disabled; all incoming connections are rejected immediately.
    Off,
}

impl WorkstationMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::ReadOnly => "read_only",
            Self::Off => "off",
        }
    }
}

/// Errors returned by [`WorkstationSshServer`].
#[derive(Debug, thiserror::Error)]
pub enum WorkstationSshError {
    #[error("workstation mode is Off; connection rejected")]
    Disabled,
    #[error("host call recursion depth {next} exceeds limit {max} ({HOST_CALL_DEPTH_ENV})")]
    RecursionDepthExceeded { next: u32, max: u32 },
    #[error("invalid {HOST_CALL_DEPTH_ENV} value `{0}`")]
    InvalidRecursionDepth(String),
    #[error("SSH key error: {0}")]
    Key(String),
    #[error("SSH protocol error: {0}")]
    Ssh(#[from] russh::Error),
}

/// Lifecycle checkpoints emitted during SSH `exec` handling (for telemetry & testing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecLifecycleEvent {
    PreSshDrainStart,
    PreSshDrainDone,
    ExecStart(String),
    ExecDone(u32),
    PostSshInvalidateStart,
    PostSshInvalidateDone(u64),
    PostSshInvalidateFailed(String),
    ExitStatusSent(u32),
}

/// Optional observer notified of exact `exec` barrier and execution ordering.
pub trait ExecLifecycleObserver: Send + Sync {
    fn on_event(&self, event: ExecLifecycleEvent);
}

/// Generates a fresh per-session ephemeral Ed25519 SSH keypair in memory,
/// zeroing the raw 32-byte seed immediately after key derivation.
pub fn generate_ephemeral_ed25519_keypair(
    comment: &str,
) -> Result<PrivateKey, WorkstationSshError> {
    let mut seed: [u8; 32] = rand::random();
    let keypair = Ed25519Keypair::from_seed(&seed);
    seed.fill(0);
    let mut key = PrivateKey::from(keypair);
    key.set_comment(comment);
    Ok(key)
}

/// Validates and increments `_BERTH_HOST_CALL_DEPTH`, enforcing `next <= max_depth`.
pub fn check_and_increment_host_call_depth(
    current: Option<&str>,
    max_depth: u32,
) -> Result<u32, WorkstationSshError> {
    let depth = match current {
        None => 0u32,
        Some(raw) if raw.trim().is_empty() => 0u32,
        Some(raw) => raw
            .trim()
            .parse::<u32>()
            .map_err(|_| WorkstationSshError::InvalidRecursionDepth(raw.to_string()))?,
    };
    let next = depth.saturating_add(1);
    if next > max_depth {
        return Err(WorkstationSshError::RecursionDepthExceeded {
            next,
            max: max_depth,
        });
    }
    Ok(next)
}

/// Regional timezone and locale conventions applied to native host commands
/// executed over `ssh workstation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkstationRegionalEnv {
    pub timezone: String,
    pub locale: String,
}

/// Detects the native workstation's `(host_os, host_arch, shell)` metadata
/// for unified `/run/sys-state/workstation.json` reporting.
#[must_use]
pub fn detect_workstation_host_metadata() -> (String, String, String) {
    let host_os = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        std::env::consts::OS
    };
    let host_arch = std::env::consts::ARCH;
    let shell = if cfg!(windows) {
        "powershell.exe"
    } else {
        "/bin/sh"
    };
    (
        host_os.to_string(),
        host_arch.to_string(),
        shell.to_string(),
    )
}

fn is_safe_locale_token(locale: &str) -> bool {
    !locale.is_empty()
        && locale.len() <= 128
        && locale != "."
        && locale != ".."
        && !locale.contains('\0')
        && !locale.contains('/')
        && !locale.contains('\\')
        && !locale.contains('=')
        && !locale.chars().any(char::is_whitespace)
        && locale
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@'))
}

#[cfg(unix)]
fn host_locale_in_glibc_archive(archive_path: &Path, locale: &str, normalized: &str) -> bool {
    use std::io::{Read as _, Seek as _, SeekFrom};

    let Ok(mut file) = std::fs::File::open(archive_path) else {
        return false;
    };
    let mut hdr = [0u8; 56];
    if file.read_exact(&mut hdr).is_err() {
        return false;
    }
    let read_u32 = |off: usize| -> u32 {
        u32::from_ne_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]])
    };
    const LOCALE_ARCHIVE_MAGIC: u32 = 0xde02_0109;
    if read_u32(0) != LOCALE_ARCHIVE_MAGIC {
        return false;
    }
    let namehash_offset = u64::from(read_u32(8));
    let namehash_size = read_u32(16) as usize;
    let string_offset = u64::from(read_u32(20));
    let string_used = read_u32(24) as usize;

    const MAX_NAMEHASH_ENTRIES: usize = 1_000_000;
    const MAX_STRING_TABLE_BYTES: usize = 16 * 1024 * 1024;
    if namehash_size == 0
        || namehash_size > MAX_NAMEHASH_ENTRIES
        || string_used == 0
        || string_used > MAX_STRING_TABLE_BYTES
    {
        return false;
    }
    let Some(namehash_bytes_len) = namehash_size.checked_mul(12) else {
        return false;
    };
    let mut namehash_buf = vec![0u8; namehash_bytes_len];
    if file.seek(SeekFrom::Start(namehash_offset)).is_err()
        || file.read_exact(&mut namehash_buf).is_err()
    {
        return false;
    }
    let mut string_buf = vec![0u8; string_used];
    if file.seek(SeekFrom::Start(string_offset)).is_err()
        || file.read_exact(&mut string_buf).is_err()
    {
        return false;
    }

    let target_exact = locale.as_bytes();
    let target_norm = normalized.as_bytes();
    for slot in namehash_buf.as_chunks::<12>().0 {
        let name_offset = u64::from(u32::from_ne_bytes([slot[4], slot[5], slot[6], slot[7]]));
        let locrec_offset = u32::from_ne_bytes([slot[8], slot[9], slot[10], slot[11]]);
        if locrec_offset == 0 || name_offset < string_offset {
            continue;
        }
        let rel = (name_offset - string_offset) as usize;
        if rel >= string_buf.len() {
            continue;
        }
        let tail = &string_buf[rel..];
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        let entry = &tail[..end];
        if entry == target_exact || entry == target_norm {
            return true;
        }
    }
    false
}

/// Curated regional UTF-8 locales accepted on Windows hosts (normalizing `.UTF-8`
/// and `.utf8` codeset spellings) so arbitrary bogus strings fall back to `en_US.UTF-8`.
#[cfg(any(not(unix), test))]
const CURATED_WINDOWS_UTF8_LOCALES: &[&str] = &[
    "en_US.utf8",
    "en_SG.utf8",
    "ja_JP.utf8",
    "en_AU.utf8",
    "en_GB.utf8",
    "en_HK.utf8",
    "de_DE.utf8",
    "fr_FR.utf8",
    "ko_KR.utf8",
    "zh_TW.utf8",
    "C.utf8",
];

fn normalize_strict_utf8_locale(locale: &str) -> Option<String> {
    let (without_mod, modifier) = match locale.split_once('@') {
        Some((prefix, m)) if !m.is_empty() => (prefix, Some(m)),
        Some(_) => return None,
        None => (locale, None),
    };
    let (lang, codeset) = without_mod.split_once('.')?;
    if lang.is_empty() {
        return None;
    }
    if !(codeset.eq_ignore_ascii_case("UTF-8") || codeset.eq_ignore_ascii_case("utf8")) {
        return None;
    }
    let mut normalized = format!("{lang}.utf8");
    if let Some(m) = modifier {
        normalized.push('@');
        normalized.push_str(m);
    }
    Some(normalized)
}

fn canonical_utf8_locale_name(locale: &str) -> Option<String> {
    let (without_mod, modifier) = match locale.split_once('@') {
        Some((prefix, m)) if !m.is_empty() => (prefix, Some(m)),
        Some(_) => return None,
        None => (locale, None),
    };
    let (lang, codeset) = without_mod.split_once('.')?;
    if lang.is_empty()
        || !(codeset.eq_ignore_ascii_case("UTF-8") || codeset.eq_ignore_ascii_case("utf8"))
    {
        return None;
    }
    let mut canonical = format!("{lang}.UTF-8");
    if let Some(m) = modifier {
        canonical.push('@');
        canonical.push_str(m);
    }
    Some(canonical)
}

#[cfg(any(not(unix), test))]
pub(crate) fn is_curated_windows_utf8_locale(locale: &str) -> bool {
    if !is_safe_locale_token(locale) {
        return false;
    }
    let Some(normalized) = normalize_strict_utf8_locale(locale) else {
        return false;
    };
    CURATED_WINDOWS_UTF8_LOCALES.contains(&normalized.as_str())
}

fn is_host_locale_installed(locale: &str) -> bool {
    if !is_safe_locale_token(locale) {
        return false;
    }
    let Some(normalized) = normalize_strict_utf8_locale(locale) else {
        return false;
    };

    #[cfg(unix)]
    {
        let canonical = canonical_utf8_locale_name(locale).unwrap_or_else(|| locale.to_string());
        for base in [Path::new("/usr/lib/locale"), Path::new("/usr/share/locale")] {
            if base.join(&canonical).join("LC_CTYPE").is_file()
                || base.join(&normalized).join("LC_CTYPE").is_file()
            {
                return true;
            }
        }
        if host_locale_in_glibc_archive(
            Path::new("/usr/lib/locale/locale-archive"),
            &canonical,
            &normalized,
        ) {
            return true;
        }
        // Linux glibc always provides C.UTF-8 even when unpacked outside locale-archive.
        #[cfg(target_os = "linux")]
        if matches!(canonical.as_str(), "C.UTF-8") {
            return true;
        }
        false
    }

    #[cfg(not(unix))]
    {
        let _ = normalized;
        is_curated_windows_utf8_locale(locale)
    }
}

/// Resolves `requested` to a UTF-8 locale supported on the native host without
/// spawning any subprocesses, falling back to `en_US.UTF-8` or `C.UTF-8` so
/// `git`, `perl`, and `python3` never emit locale warnings.
#[must_use]
pub fn resolve_host_supported_locale(requested: &str) -> String {
    resolve_host_supported_locale_with(requested, is_host_locale_installed)
}

pub(crate) fn resolve_host_supported_locale_with(
    requested: &str,
    is_installed: impl Fn(&str) -> bool,
) -> String {
    let trimmed = requested.trim();
    if is_safe_locale_token(trimmed)
        && let Some(canonical) = canonical_utf8_locale_name(trimmed)
        && is_installed(&canonical)
    {
        return canonical;
    }
    if is_installed("en_US.UTF-8") {
        return "en_US.UTF-8".to_string();
    }
    if is_installed("C.UTF-8") {
        return "C.UTF-8".to_string();
    }
    "C.UTF-8".to_string()
}

fn is_always_stripped_host_env_key(upper: &str) -> bool {
    upper.starts_with("BERTH_")
        || upper.starts_with("AGS_BERTH_")
        || matches!(
            upper,
            HOST_CALL_DEPTH_ENV
                | "_"
                | "OLDPWD"
                | "SHLVL"
                | "PWD"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "ALL_PROXY"
                | "NO_PROXY"
                | "FTP_PROXY"
                | "SSH_CLIENT"
                | "SSH_CONNECTION"
                | "SSH_TTY"
                | "__CF_USER_TEXT_ENCODING"
                | "WSLENV"
                | "LANGUAGE"
                | "TZDIR"
        )
}

/// Scrubs Berth, ambient proxy, SSH context, and host-leak variables from a
/// host environment snapshot, optionally applies regional `TZ`/`LANG`/`LC_ALL`/
/// `LC_TIME` conventions, and injects the incremented host-side-only
/// `_BERTH_HOST_CALL_DEPTH`.
pub fn build_scrubbed_host_env_with_region<I, K, V>(
    base_env: I,
    next_depth: u32,
    regional_env: Option<&WorkstationRegionalEnv>,
) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    build_scrubbed_host_env_with_region_and_probe(
        base_env,
        next_depth,
        regional_env,
        is_host_locale_installed,
    )
}

pub(crate) fn build_scrubbed_host_env_with_region_and_probe<I, K, V>(
    base_env: I,
    next_depth: u32,
    regional_env: Option<&WorkstationRegionalEnv>,
    is_installed: impl Fn(&str) -> bool,
) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    let apply_region = regional_env.is_some();
    let mut out: Vec<(OsString, OsString)> = base_env
        .into_iter()
        .filter_map(|(k, v)| {
            let k_os: OsString = k.into();
            let v_os: OsString = v.into();
            let upper = k_os.to_string_lossy().to_ascii_uppercase();
            if is_always_stripped_host_env_key(&upper) {
                return None;
            }
            if apply_region && (upper == "TZ" || upper == "LANG" || upper.starts_with("LC_")) {
                return None;
            }
            Some((k_os, v_os))
        })
        .collect();

    if let Some(region) = regional_env {
        let tz = region.timezone.trim();
        if !tz.is_empty() && !tz.contains('\0') {
            out.push((OsString::from("TZ"), OsString::from(tz)));
        }
        let eff_locale = resolve_host_supported_locale_with(&region.locale, is_installed);
        out.push((OsString::from("LANG"), OsString::from(&eff_locale)));
        out.push((OsString::from("LC_ALL"), OsString::from(&eff_locale)));
        out.push((OsString::from("LC_TIME"), OsString::from(&eff_locale)));
    }

    out.push((
        OsString::from(HOST_CALL_DEPTH_ENV),
        OsString::from(next_depth.to_string()),
    ));
    out
}

/// Scrubs ALL `BERTH_*`, `AGS_BERTH_*`, ambient proxy, and SSH context variables
/// from a host environment snapshot and injects the incremented host-side-only
/// `_BERTH_HOST_CALL_DEPTH`.
pub fn build_scrubbed_host_env<I, K, V>(base_env: I, next_depth: u32) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    build_scrubbed_host_env_with_region(base_env, next_depth, None)
}

/// Configuration for [`WorkstationSshServer`].
pub struct WorkstationSshConfig {
    pub host_key: PrivateKey,
    pub allowed_client_pubkey: PublicKey,
    pub allowed_user: Option<String>,
    pub mode: WorkstationMode,
    pub sftp_hub: Arc<SftpCoherenceHub>,
    pub default_cwd: PathBuf,
    pub invalidation_subtree: String,
    pub barrier_timeout: Duration,
    pub max_recursion_depth: u32,
    /// Optional explicit base environment (used by tests to avoid mutating
    /// process-wide env vars under `#![forbid(unsafe_code)]`).
    pub base_env_override: Option<Vec<(OsString, OsString)>>,
    /// Live regional timezone/locale applied to native host SSH exec commands.
    pub regional_env: Arc<RwLock<Option<WorkstationRegionalEnv>>>,
    pub observer: Option<Arc<dyn ExecLifecycleObserver>>,
}

impl WorkstationSshConfig {
    /// Creates a new configuration with a freshly minted ephemeral Ed25519 host keypair.
    pub fn new(
        allowed_client_pubkey: PublicKey,
        mode: WorkstationMode,
        sftp_hub: Arc<SftpCoherenceHub>,
        default_cwd: PathBuf,
    ) -> Result<Self, WorkstationSshError> {
        let host_key = generate_ephemeral_ed25519_keypair("berth-workstation-host")?;
        Ok(Self {
            host_key,
            allowed_client_pubkey,
            allowed_user: None,
            mode,
            sftp_hub,
            default_cwd,
            invalidation_subtree: "/workspace".to_string(),
            barrier_timeout: DEFAULT_BARRIER_TIMEOUT,
            max_recursion_depth: DEFAULT_MAX_HOST_CALL_DEPTH,
            base_env_override: None,
            regional_env: Arc::new(RwLock::new(None)),
            observer: None,
        })
    }

    pub fn host_public_key(&self) -> PublicKey {
        self.host_key.public_key().clone()
    }

    pub fn host_public_key_openssh(&self) -> Result<String, WorkstationSshError> {
        self.host_key
            .public_key()
            .to_openssh()
            .map_err(|e| WorkstationSshError::Key(e.to_string()))
    }
}

/// Embedded pure-Rust SSH server serving a single session stream via `russh::server::run_stream`.
#[derive(Clone)]
pub struct WorkstationSshServer {
    config: Arc<WorkstationSshConfig>,
    russh_config: Arc<SshServerConfig>,
}

impl WorkstationSshServer {
    pub fn new(config: WorkstationSshConfig) -> Self {
        let mut methods = MethodSet::empty();
        methods.push(MethodKind::PublicKey);
        let russh_config = Arc::new(SshServerConfig {
            methods,
            auth_rejection_time: Duration::from_millis(25),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![config.host_key.clone()],
            max_auth_attempts: 4,
            inactivity_timeout: Some(Duration::from_secs(600)),
            ..Default::default()
        });
        Self {
            config: Arc::new(config),
            russh_config,
        }
    }

    pub fn host_public_key(&self) -> PublicKey {
        self.config.host_public_key()
    }

    pub fn mode(&self) -> WorkstationMode {
        self.config.mode
    }

    /// Updates the regional timezone/locale applied to subsequent `ssh workstation`
    /// exec invocations on this binding.
    pub fn set_regional_env(&self, env: Option<WorkstationRegionalEnv>) {
        let mut guard = self
            .config
            .regional_env
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = env;
    }

    /// Returns a snapshot of the currently configured regional environment, if any.
    pub fn regional_env(&self) -> Option<WorkstationRegionalEnv> {
        self.config
            .regional_env
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Serves an in-memory or virtual-network byte stream directly using
    /// `russh::server::run_stream` (no TCP listener, no OS sshd interaction).
    pub async fn serve_stream<S>(
        &self,
        stream: S,
    ) -> Result<RunningSession<WorkstationSshHandler>, WorkstationSshError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if self.config.mode == WorkstationMode::Off {
            return Err(WorkstationSshError::Disabled);
        }
        let handler = WorkstationSshHandler {
            config: Arc::clone(&self.config),
            channels: HashMap::new(),
        };
        russh::server::run_stream(Arc::clone(&self.russh_config), stream, handler).await
    }
}

/// Per-connection `russh::server::Handler` for [`WorkstationSshServer`].
pub struct WorkstationSshHandler {
    config: Arc<WorkstationSshConfig>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl WorkstationSshHandler {
    fn is_client_authorized(&self, user: &str, public_key: &PublicKey) -> bool {
        if self.config.mode == WorkstationMode::Off {
            return false;
        }
        if let Some(expected_user) = &self.config.allowed_user
            && user != expected_user
        {
            return false;
        }
        public_key.key_data() == self.config.allowed_client_pubkey.key_data()
    }
}

impl russh::server::Handler for WorkstationSshHandler {
    type Error = WorkstationSshError;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if self.is_client_authorized(user, public_key) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if self.is_client_authorized(user, public_key) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host: &str,
        _port: u32,
        _orig_addr: &str,
        _orig_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _orig_addr: &str,
        _orig_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Never allow untrusted guest SSH clients to inject host environment variables.
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let Some(channel) = self.channels.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        let force_ro = self.config.mode == WorkstationMode::ReadOnly;
        let sftp = ExtendedSftpServer::new(Arc::clone(&self.config.sftp_hub), force_ro);
        session.channel_success(channel_id)?;
        // Spawn the SFTP task so the SSH event loop remains responsive for
        // multiplexed exec channels and barrier-ack exchanges on the same connection.
        tokio::spawn(async move {
            let _ = sftp.serve_stream(channel.into_stream()).await;
        });
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.config.mode != WorkstationMode::Standard {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        // Release the channel handle so this exec session runs asynchronously via `Handle`.
        let _channel = self.channels.remove(&channel_id);
        let cmd_str = match std::str::from_utf8(data) {
            Ok(s) => s.to_string(),
            Err(_) => {
                session.channel_failure(channel_id)?;
                return Ok(());
            }
        };

        session.channel_success(channel_id)?;
        let handle = session.handle();
        let config = Arc::clone(&self.config);
        tokio::spawn(async move {
            run_host_exec_channel(config, handle, channel_id, cmd_str).await;
        });
        Ok(())
    }
}

async fn run_host_exec_channel(
    config: Arc<WorkstationSshConfig>,
    handle: Handle,
    channel_id: ChannelId,
    cmd_str: String,
) {
    let notify_obs = |ev: ExecLifecycleEvent| {
        if let Some(obs) = &config.observer {
            obs.on_event(ev);
        }
    };

    // Resolve base environment & enforce host-only `_BERTH_HOST_CALL_DEPTH <= max_recursion_depth`.
    let base_env: Vec<(OsString, OsString)> = config
        .base_env_override
        .clone()
        .unwrap_or_else(|| std::env::vars_os().collect());

    let current_depth_str = base_env
        .iter()
        .find(|(k, _)| {
            k.to_string_lossy()
                .eq_ignore_ascii_case(HOST_CALL_DEPTH_ENV)
        })
        .map(|(_, v)| v.to_string_lossy().into_owned());

    let next_depth = match check_and_increment_host_call_depth(
        current_depth_str.as_deref(),
        config.max_recursion_depth,
    ) {
        Ok(d) => d,
        Err(err) => {
            let msg = format!("{err}\n");
            let _ = send_channel_chunks(&handle, channel_id, Some(1), msg.as_bytes()).await;
            let _ = handle.eof(channel_id).await;
            let _ = handle.exit_status_request(channel_id, 126).await;
            let _ = handle.close(channel_id).await;
            return;
        }
    };

    let regional_snapshot = config
        .regional_env
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let scrubbed_env =
        build_scrubbed_host_env_with_region(base_env, next_depth, regional_snapshot.as_ref());

    // Step 1: Drain in-flight guest SFTP/FUSE writes before executing host command.
    notify_obs(ExecLifecycleEvent::PreSshDrainStart);
    if let Err(err) = config.sftp_hub.pre_ssh_drain(config.barrier_timeout).await {
        let msg = format!("pre-SSH write drain failed: {err}\n");
        let _ = send_channel_chunks(&handle, channel_id, Some(1), msg.as_bytes()).await;
        let _ = handle.eof(channel_id).await;
        let _ = handle.exit_status_request(channel_id, 75).await;
        let _ = handle.close(channel_id).await;
        return;
    }
    notify_obs(ExecLifecycleEvent::PreSshDrainDone);

    // Step 2: Run host command via native host shell with scrubbed env + incremented depth,
    // streaming stdout/stderr chunks to the SSH channel in real time so long commands never
    // appear frozen and never deadlock on full OS pipe buffers.
    notify_obs(ExecLifecycleEvent::ExecStart(cmd_str.clone()));
    let exit_code = stream_host_shell_command(
        &cmd_str,
        &config.default_cwd,
        &scrubbed_env,
        &handle,
        channel_id,
    )
    .await;
    notify_obs(ExecLifecycleEvent::ExecDone(exit_code));

    // Step 3: Push invalidations & await client `barrier-ack@openssh.ext`
    // BEFORE returning SSH exit status! Never return clean `0` if coherence failed.
    notify_obs(ExecLifecycleEvent::PostSshInvalidateStart);
    let final_exit_code = match config
        .sftp_hub
        .post_ssh_invalidate(
            &[],
            Some(config.invalidation_subtree.as_str()),
            config.barrier_timeout,
        )
        .await
    {
        Ok(seq) => {
            notify_obs(ExecLifecycleEvent::PostSshInvalidateDone(seq));
            exit_code
        }
        Err(err) => {
            let msg = format!(
                "post-SSH cache invalidation barrier failed (host command exited {exit_code}): {err}\n"
            );
            let _ = send_channel_chunks(&handle, channel_id, Some(1), msg.as_bytes()).await;
            notify_obs(ExecLifecycleEvent::PostSshInvalidateFailed(err.to_string()));
            POST_SSH_BARRIER_FAILURE_EXIT_CODE
        }
    };

    let _ = handle.eof(channel_id).await;
    let _ = handle
        .exit_status_request(channel_id, final_exit_code)
        .await;
    notify_obs(ExecLifecycleEvent::ExitStatusSent(final_exit_code));
    let _ = handle.close(channel_id).await;
}

async fn pump_pipe_to_ssh_channel<R: AsyncRead + Unpin>(
    mut reader: R,
    handle: Handle,
    channel_id: ChannelId,
    ext: Option<u32>,
) {
    let mut buf = vec![0u8; SSH_OUTPUT_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let chunk = bytes::Bytes::copy_from_slice(&buf[..n]);
                let send_res = match ext {
                    Some(code) => handle.extended_data(channel_id, code, chunk).await,
                    None => handle.data(channel_id, chunk).await,
                };
                if send_res.is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

async fn stream_host_shell_command(
    cmd: &str,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    handle: &Handle,
    channel_id: ChannelId,
) -> u32 {
    #[cfg(windows)]
    let mut proc = {
        let mut c = tokio::process::Command::new("powershell.exe");
        c.args(["-NoProfile", "-Command", cmd]);
        c
    };
    #[cfg(not(windows))]
    let mut proc = {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", cmd]);
        c
    };

    proc.current_dir(cwd)
        .env_clear()
        .envs(env_vars.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = match proc.spawn() {
        Ok(c) => c,
        Err(io_err) => {
            let msg = format!("failed to execute host command: {io_err}\n");
            let _ = send_channel_chunks(handle, channel_id, Some(1), msg.as_bytes()).await;
            return 127;
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = handle.clone();
    let stderr_handle = handle.clone();

    let stdout_fut = async move {
        if let Some(out) = stdout_pipe {
            pump_pipe_to_ssh_channel(out, stdout_handle, channel_id, None).await;
        }
    };
    let stderr_fut = async move {
        if let Some(err) = stderr_pipe {
            pump_pipe_to_ssh_channel(err, stderr_handle, channel_id, Some(1)).await;
        }
    };

    let (wait_res, (), ()) = tokio::join!(child.wait(), stdout_fut, stderr_fut);
    match wait_res {
        Ok(status) => status.code().unwrap_or(1) as u32,
        Err(io_err) => {
            let msg = format!("failed to await host command: {io_err}\n");
            let _ = send_channel_chunks(handle, channel_id, Some(1), msg.as_bytes()).await;
            127
        }
    }
}

async fn send_channel_chunks(
    handle: &Handle,
    channel_id: ChannelId,
    ext: Option<u32>,
    data: &[u8],
) -> Result<(), ()> {
    for chunk in data.chunks(SSH_OUTPUT_CHUNK_BYTES) {
        let bytes = bytes::Bytes::copy_from_slice(chunk);
        match ext {
            Some(code) => handle
                .extended_data(channel_id, code, bytes)
                .await
                .map_err(|_| ())?,
            None => handle.data(channel_id, bytes).await.map_err(|_| ())?,
        }
    }
    Ok(())
}
