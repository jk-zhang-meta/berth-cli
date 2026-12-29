//! Signed Micro-VM generation downloader with fail-closed Ed25519 verification,
//! rollback protection, bounded streaming SHA-256 verification, and local
//! artifact reuse across generations.
//!
//! Uses `rustls` + `std::net::TcpStream` (zero `unsafe`, zero extra HTTP crates)
//! and respects `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`/`NO_PROXY` for non-loopback
//! release hosts.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use chrono::DateTime;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::berth::build_tls_client_config;
use crate::vm::backend::{VmError, encode_hex};
use crate::vm::image_store::{
    ActiveGenerationState, DEFAULT_VM_IMAGE_RELEASE_URL, DeclaredArtifact, Ed25519PublicKey,
    GenerationManifest, ImageStore,
};

/// Maximum permitted size for a downloaded `manifest.json` (1 MiB).
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

const MAX_REDIRECTS: usize = 6;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
const STREAM_BUF_SIZE: usize = 64 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

/// Tuning options for [`download_and_publish_generation_with_options`].
#[derive(Debug, Clone)]
pub struct DownloadOptions {
    /// Emit clean progress messages to stderr during fetch/reuse.
    pub progress_to_stderr: bool,
    /// TCP connection timeout per attempt.
    pub connect_timeout: Duration,
    /// Socket read/write timeout per I/O operation.
    pub read_timeout: Duration,
    /// Honor `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY` for non-loopback hosts.
    pub use_env_proxy: bool,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            progress_to_stderr: false,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            use_env_proxy: true,
        }
    }
}

/// Summary returned by [`download_and_publish_generation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadPublishResult {
    pub active_state: ActiveGenerationState,
    pub manifest: GenerationManifest,
    pub already_up_to_date: bool,
    pub reused_artifacts: Vec<String>,
    pub downloaded_artifacts: Vec<String>,
}

/// Returns the Micro-VM image architecture string for the current host (`x86_64` or `aarch64`).
pub fn current_host_vm_arch() -> Result<&'static str, VmError> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64"),
        "aarch64" => Ok("aarch64"),
        other => Err(VmError::InvalidConfig(format!(
            "unsupported host architecture '{other}' for Micro-VM images (expected 'x86_64' or 'aarch64')"
        ))),
    }
}

/// Normalizes an optional `--release-url` / `BERTH_VM_IMAGE_URL` override,
/// falling back to [`DEFAULT_VM_IMAGE_RELEASE_URL`] when absent or blank.
pub fn resolve_release_base_url(override_url: Option<&str>) -> String {
    override_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_VM_IMAGE_RELEASE_URL)
        .trim_end_matches('/')
        .to_string()
}

/// Downloads, cryptographically verifies, stages, and atomically publishes a signed
/// Micro-VM generation into `store`.
///
/// Security guarantees (fail-closed):
/// 1. Fetches `<release_base_url>/<expected_arch>/manifest.json` bounded to [`MAX_MANIFEST_BYTES`].
/// 2. Parses `GenerationManifest` and IMMEDIATELY verifies the Ed25519 signature against
///    `pubkey` BEFORE trusting any filename, size, or URL.
/// 3. Verifies `manifest.arch == expected_arch`.
/// 4. Enforces rollback protection (`active.created_at > new.created_at` rejected unless
///    `allow_downgrade == true`). Short-circuits cleanly if the exact same generation is
///    already active and passes full local verification.
/// 5. Stages inside a private directory in `store.root()` (removed on drop).
/// 6. Reuses verified identical artifacts from existing local generations when possible;
///    otherwise streams from `<release_base_url>/<expected_arch>/<filename>` enforcing
///    bounded size (`<= size_bytes`) and on-the-fly SHA-256 verification.
/// 7. Atomically publishes via [`ImageStore::publish`] with `Some(pubkey)`.
pub fn download_and_publish_generation(
    store: &ImageStore,
    release_base_url: &str,
    pubkey: &Ed25519PublicKey,
    expected_arch: &str,
    allow_downgrade: bool,
) -> Result<DownloadPublishResult, VmError> {
    download_and_publish_generation_with_options(
        store,
        release_base_url,
        pubkey,
        expected_arch,
        allow_downgrade,
        &DownloadOptions::default(),
    )
}

/// Variant of [`download_and_publish_generation`] accepting explicit [`DownloadOptions`].
pub fn download_and_publish_generation_with_options(
    store: &ImageStore,
    release_base_url: &str,
    pubkey: &Ed25519PublicKey,
    expected_arch: &str,
    allow_downgrade: bool,
    options: &DownloadOptions,
) -> Result<DownloadPublishResult, VmError> {
    if !matches!(expected_arch, "x86_64" | "aarch64") {
        return Err(VmError::InvalidConfig(format!(
            "unsupported expected_arch '{expected_arch}' (expected 'x86_64' or 'aarch64')"
        )));
    }
    let base_url = release_base_url.trim().trim_end_matches('/');
    if base_url.is_empty() {
        return Err(VmError::InvalidConfig(
            "release_base_url must not be empty".into(),
        ));
    }
    let _ = parse_http_url(base_url)?;

    // Step 1: Fetch manifest.json bounded to 1 MiB.
    let manifest_url = format!("{base_url}/{expected_arch}/manifest.json");
    if options.progress_to_stderr {
        eprintln!("Fetching Micro-VM manifest from {manifest_url} ...");
    }
    let mut manifest_bytes = Vec::new();
    http_get_stream(
        &manifest_url,
        MAX_MANIFEST_BYTES as u64,
        options,
        "manifest.json",
        |_content_len, chunk| {
            manifest_bytes.extend_from_slice(chunk);
            Ok(())
        },
    )?;

    let manifest_raw = String::from_utf8(manifest_bytes).map_err(|e| {
        VmError::VerificationFailed(format!("manifest.json is not valid UTF-8: {e}"))
    })?;

    // Step 2: Parse & IMMEDIATELY verify Ed25519 signature BEFORE trusting any field.
    let manifest = GenerationManifest::from_json_str(&manifest_raw)?;
    manifest.verify_signature(pubkey)?;

    // Step 3: Verify manifest.arch == expected_arch.
    if manifest.arch != expected_arch {
        return Err(VmError::VerificationFailed(format!(
            "manifest arch '{}' does not match expected host arch '{expected_arch}'",
            manifest.arch
        )));
    }

    // Step 4: Rollback protection + already-up-to-date fast path.
    if let Some(active) = store.read_active()? {
        if active.active == manifest.generation_id
            && let Ok(existing_verified) = store.verify_generation(&active.active, Some(pubkey))
            && existing_verified.canonical_payload_bytes()? == manifest.canonical_payload_bytes()?
        {
            if options.progress_to_stderr {
                eprintln!(
                    "Micro-VM generation '{}' is already active and verified.",
                    manifest.generation_id
                );
            }
            return Ok(DownloadPublishResult {
                active_state: active,
                manifest: existing_verified,
                already_up_to_date: true,
                reused_artifacts: Vec::new(),
                downloaded_artifacts: Vec::new(),
            });
        }

        let active_manifest_path = store.manifest_path(&active.active)?;
        if active_manifest_path.is_file() {
            let active_manifest = GenerationManifest::load_file(&active_manifest_path)?;
            if is_created_at_older(&manifest.created_at, &active_manifest.created_at)
                && !allow_downgrade
            {
                return Err(VmError::VerificationFailed(format!(
                    "rollback protection: refusing to downgrade from active generation '{}' (created_at={}) to older generation '{}' (created_at={}); pass --allow-downgrade to override",
                    active_manifest.generation_id,
                    active_manifest.created_at,
                    manifest.generation_id,
                    manifest.created_at
                )));
            }
        }
    }

    // Step 5: Create private staging directory inside store.root() with Drop cleanup.
    fs::create_dir_all(store.root())?;
    let ts_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stage_dir = store.root().join(format!(
        ".download-stage-{}-{}-{}",
        std::process::id(),
        ts_unix,
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&stage_dir)?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700));
    }
    let _stage_guard = StageDirGuard(Some(stage_dir.clone()));

    // Step 6: Reuse matching local artifacts or stream-download & hash on the fly.
    let existing_gens = store.list_generations()?;
    let mut reused_artifacts = Vec::new();
    let mut downloaded_artifacts = Vec::new();

    for art in manifest.declared_artifacts() {
        let staged_path = stage_dir.join(&art.filename);
        if try_reuse_local_artifact(store, &existing_gens, &art, &staged_path)? {
            if options.progress_to_stderr {
                eprintln!(
                    "  [reuse] {} ({})",
                    art.filename,
                    format_human_bytes(art.size_bytes)
                );
            }
            reused_artifacts.push(art.filename);
            continue;
        }

        let art_url = format!("{base_url}/{expected_arch}/{}", art.filename);
        stream_download_verified_artifact(&art_url, &art, &staged_path, options)?;
        downloaded_artifacts.push(art.filename);
    }

    // Step 7: Atomically verify & publish into ImageStore (revalidating
    // downgrade policy inside the publication lock to prevent concurrent races).
    let active_state =
        store.publish_with_policy(&manifest, Some(&stage_dir), Some(pubkey), allow_downgrade)?;
    Ok(DownloadPublishResult {
        active_state,
        manifest,
        already_up_to_date: false,
        reused_artifacts,
        downloaded_artifacts,
    })
}

struct StageDirGuard(Option<PathBuf>);

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// Returns true iff `candidate` timestamp is strictly older than `active`.
fn is_created_at_older(candidate: &str, active: &str) -> bool {
    match (
        DateTime::parse_from_rfc3339(candidate.trim()),
        DateTime::parse_from_rfc3339(active.trim()),
    ) {
        (Ok(cand_dt), Ok(active_dt)) => cand_dt < active_dt,
        _ => candidate.trim() < active.trim(),
    }
}

/// Searches existing local generations for a regular non-symlink file matching
/// `(filename, size_bytes, sha256)`, copying & cryptographically verifying it
/// into `dst_path` in one streaming pass.
fn try_reuse_local_artifact(
    store: &ImageStore,
    existing_gens: &[String],
    art: &DeclaredArtifact,
    dst_path: &Path,
) -> Result<bool, VmError> {
    for gen_id in existing_gens {
        let Ok(gen_dir) = store.generation_dir(gen_id) else {
            continue;
        };

        // Fast metadata filter via existing manifest.json when readable.
        let manifest_path = gen_dir.join("manifest.json");
        if manifest_path.is_file()
            && let Ok(existing_manifest) = GenerationManifest::load_file(&manifest_path)
        {
            let matches_declared = existing_manifest.declared_artifacts().iter().any(|cand| {
                cand.filename == art.filename
                    && cand.size_bytes == art.size_bytes
                    && cand.sha256 == art.sha256
            });
            if !matches_declared {
                continue;
            }
        }

        let src_path = gen_dir.join(&art.filename);
        let Ok(meta) = fs::symlink_metadata(&src_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != art.size_bytes {
            continue;
        }

        if copy_and_verify_candidate(&src_path, dst_path, art)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn copy_and_verify_candidate(
    src_path: &Path,
    dst_path: &Path,
    art: &DeclaredArtifact,
) -> Result<bool, VmError> {
    let Ok(mut src) = File::open(src_path) else {
        return Ok(false);
    };
    let tmp_path = dst_path.with_file_name(format!(
        ".reuse-{}-{}.tmp",
        art.filename,
        uuid::Uuid::new_v4()
    ));

    let res = (|| -> Result<bool, VmError> {
        let mut dst = File::create(&tmp_path)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; STREAM_BUF_SIZE];
        let mut total = 0u64;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > art.size_bytes {
                return Ok(false);
            }
            dst.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
        }
        dst.sync_all()?;
        drop(dst);

        if total != art.size_bytes {
            return Ok(false);
        }
        let actual_sha = encode_hex(&hasher.finalize());
        if actual_sha != art.sha256 {
            return Ok(false);
        }
        fs::rename(&tmp_path, dst_path)?;
        Ok(true)
    })();

    match res {
        Ok(true) => Ok(true),
        Ok(false) => {
            let _ = fs::remove_file(&tmp_path);
            Ok(false)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

fn stream_download_verified_artifact(
    url: &str,
    art: &DeclaredArtifact,
    dst_path: &Path,
    options: &DownloadOptions,
) -> Result<(), VmError> {
    let tmp_path =
        dst_path.with_file_name(format!(".dl-{}-{}.tmp", art.filename, uuid::Uuid::new_v4()));

    let download_res = (|| -> Result<(), VmError> {
        let mut file = File::create(&tmp_path)?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut last_progress = Instant::now();
        let mut printed_progress = false;

        if options.progress_to_stderr {
            eprint!(
                "\r  [fetch] {}   0% (0 B / {})",
                art.filename,
                format_human_bytes(art.size_bytes)
            );
            let _ = std::io::stderr().flush();
            printed_progress = true;
        }

        http_get_stream(
            url,
            art.size_bytes,
            options,
            &art.filename,
            |content_len, chunk| {
                if let Some(cl) = content_len
                    && cl != art.size_bytes
                {
                    return Err(VmError::VerificationFailed(format!(
                        "{} size mismatch for {}: Content-Length {} != manifest expected {}",
                        art.label, art.filename, cl, art.size_bytes
                    )));
                }
                total = total.saturating_add(chunk.len() as u64);
                if total > art.size_bytes {
                    return Err(VmError::VerificationFailed(format!(
                        "{} artifact '{}' exceeded declared size {} bytes while downloading",
                        art.label, art.filename, art.size_bytes
                    )));
                }
                file.write_all(chunk)?;
                hasher.update(chunk);

                if options.progress_to_stderr && last_progress.elapsed() >= PROGRESS_INTERVAL {
                    let pct = ((total.saturating_mul(100)) / art.size_bytes.max(1)).min(100);
                    eprint!(
                        "\r  [fetch] {} {:>3}% ({} / {})",
                        art.filename,
                        pct,
                        format_human_bytes(total),
                        format_human_bytes(art.size_bytes)
                    );
                    let _ = std::io::stderr().flush();
                    last_progress = Instant::now();
                }
                Ok(())
            },
        )?;

        file.sync_all()?;
        drop(file);

        if printed_progress {
            eprintln!(
                "\r  [fetch] {} 100% ({} / {})",
                art.filename,
                format_human_bytes(total),
                format_human_bytes(art.size_bytes)
            );
        }

        if total != art.size_bytes {
            return Err(VmError::VerificationFailed(format!(
                "{} size mismatch for {}: expected {} bytes, downloaded {} bytes",
                art.label, art.filename, art.size_bytes, total
            )));
        }

        let actual_sha = encode_hex(&hasher.finalize());
        if actual_sha != art.sha256 {
            return Err(VmError::VerificationFailed(format!(
                "{} sha256 mismatch for {}: expected {}, got {}",
                art.label, art.filename, art.sha256, actual_sha
            )));
        }

        fs::rename(&tmp_path, dst_path)?;
        Ok(())
    })();

    if let Err(err) = download_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn format_human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

// ---------------------------------------------------------------------------
// Bounded Streaming HTTP/1.1 + rustls Client (with Proxy & Safe Redirects)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProxyKind {
    Http,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProxyConfig {
    kind: ProxyKind,
    host: String,
    port: u16,
    userinfo: Option<(String, String)>,
}

fn parse_host_port(
    authority: &str,
    default_port: u16,
    raw: &str,
) -> Result<(String, u16), VmError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| {
            VmError::InvalidConfig(format!("unterminated IPv6 host in URL: {raw}"))
        })?;
        let host = &rest[..end];
        let tail = &rest[end + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| VmError::InvalidConfig(format!("invalid port in URL: {raw}")))?
        } else {
            return Err(VmError::InvalidConfig(format!(
                "invalid authority in URL: {raw}"
            )));
        };
        if host.is_empty() {
            return Err(VmError::InvalidConfig(format!("empty host in URL: {raw}")));
        }
        return Ok((host.to_string(), port));
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| VmError::InvalidConfig(format!("invalid port in URL: {raw}")))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(VmError::InvalidConfig(format!("empty host in URL: {raw}")));
    }
    Ok((host, port))
}

fn parse_http_url(raw: &str) -> Result<ParsedUrl, VmError> {
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(VmError::InvalidConfig(format!(
            "unsupported release URL scheme (expected https:// or http://): {raw}"
        )));
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = parse_host_port(authority, if https { 443 } else { 80 }, raw)?;
    Ok(ParsedUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

fn format_host_header(host: &str, port: u16, https: bool) -> String {
    let default_port = if https { 443 } else { 80 };
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn parse_proxy_url(raw: &str) -> Result<ProxyConfig, VmError> {
    let trimmed = raw.trim();
    let (kind, default_port, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (ProxyKind::Http, 8080, r)
    } else if let Some(r) = trimmed.strip_prefix("socks5h://") {
        (ProxyKind::Socks5, 1080, r)
    } else if let Some(r) = trimmed.strip_prefix("socks5://") {
        (ProxyKind::Socks5, 1080, r)
    } else if !trimmed.contains("://") {
        (ProxyKind::Http, 8080, trimmed)
    } else {
        return Err(VmError::ImageStore(
            "unsupported proxy scheme (supported: http://, socks5://, socks5h://)".into(),
        ));
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((ui, hp)) => {
            let (u, p) = ui.split_once(':').unwrap_or((ui, ""));
            let user = urlencoding::decode(u)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| u.to_string());
            let pass = urlencoding::decode(p)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| p.to_string());
            (Some((user, pass)), hp)
        }
        None => (None, authority),
    };
    let (host, port) = parse_host_port(hostport, default_port, "<proxy>")?;
    Ok(ProxyConfig {
        kind,
        host,
        port,
        userinfo,
    })
}

fn host_matches_no_proxy(host: &str, no_proxy: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    for entry in no_proxy.split(',') {
        let rule = entry.trim().to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }
        let rule_host = if let Some(rest) = rule.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else if rule.matches(':').count() == 1 {
            rule.split(':').next().unwrap_or(&rule)
        } else {
            rule.as_str()
        };
        let suffix = rule_host.trim_start_matches('.');
        if h == suffix || h.ends_with(&format!(".{suffix}")) {
            return true;
        }
    }
    false
}

fn resolve_env_proxy(url: &ParsedUrl, use_env_proxy: bool) -> Result<Option<ProxyConfig>, VmError> {
    if !use_env_proxy || is_loopback_host(&url.host) {
        return Ok(None);
    }
    if let Some(no_proxy) = std::env::var("NO_PROXY")
        .ok()
        .or_else(|| std::env::var("no_proxy").ok())
        && host_matches_no_proxy(&url.host, &no_proxy)
    {
        return Ok(None);
    }
    let keys: &[&str] = if url.https {
        &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    };
    for key in keys {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            return parse_proxy_url(&val).map(Some);
        }
    }
    Ok(None)
}

fn connect_tcp_any(
    host: &str,
    port: u16,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<TcpStream, VmError> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| VmError::ImageStore(format!("resolve {host}:{port}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(VmError::ImageStore(format!(
            "no address resolved for {host}:{port}"
        )));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, connect_timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(read_timeout));
                let _ = stream.set_write_timeout(Some(read_timeout));
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(VmError::ImageStore(format!(
        "connect {host}:{port}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "connection failed".into())
    )))
}

fn proxy_basic_auth_header(userinfo: Option<&(String, String)>) -> Option<String> {
    let (user, pass) = userinfo?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    Some(format!("Proxy-Authorization: Basic {encoded}\r\n"))
}

fn open_http_connect_tunnel(
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
    options: &DownloadOptions,
) -> Result<TcpStream, VmError> {
    let mut stream = connect_tcp_any(
        &proxy.host,
        proxy.port,
        options.connect_timeout,
        options.read_timeout,
    )?;
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = proxy_basic_auth_header(proxy.userinfo.as_ref()) {
        req.push_str(&auth);
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| {
            VmError::ImageStore(format!(
                "proxy CONNECT write ({}:{}): {e}",
                proxy.host, proxy.port
            ))
        })?;

    let mut header_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !header_buf.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).map_err(|e| {
            VmError::ImageStore(format!(
                "proxy CONNECT response ({}:{}): {e}",
                proxy.host, proxy.port
            ))
        })?;
        header_buf.push(byte[0]);
        if header_buf.len() > 16 * 1024 {
            return Err(VmError::ImageStore(format!(
                "proxy CONNECT response headers too large ({}:{})",
                proxy.host, proxy.port
            )));
        }
    }
    let header_str = String::from_utf8_lossy(&header_buf);
    let status_line = header_str.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            VmError::ImageStore(format!("malformed proxy CONNECT status: {status_line:?}"))
        })?;
    if status != 200 {
        return Err(VmError::ImageStore(format!(
            "proxy {}:{} rejected CONNECT to {authority} with HTTP {status}",
            proxy.host, proxy.port
        )));
    }
    Ok(stream)
}

fn open_socks5_tunnel(
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
    options: &DownloadOptions,
) -> Result<TcpStream, VmError> {
    let mut stream = connect_tcp_any(
        &proxy.host,
        proxy.port,
        options.connect_timeout,
        options.read_timeout,
    )?;
    if let Some((user, pass)) = proxy.userinfo.as_ref() {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .map_err(|e| VmError::ImageStore(format!("socks5 greeting write: {e}")))?;
        let mut method_resp = [0u8; 2];
        stream
            .read_exact(&mut method_resp)
            .map_err(|e| VmError::ImageStore(format!("socks5 greeting read: {e}")))?;
        if method_resp[0] != 0x05 {
            return Err(VmError::ImageStore(
                "socks5 proxy returned invalid version".into(),
            ));
        }
        match method_resp[1] {
            0x00 => {}
            0x02 => {
                if user.len() > 255 || pass.len() > 255 {
                    return Err(VmError::ImageStore(
                        "socks5 credentials exceed 255 bytes".into(),
                    ));
                }
                let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
                auth.push(0x01);
                auth.push(user.len() as u8);
                auth.extend_from_slice(user.as_bytes());
                auth.push(pass.len() as u8);
                auth.extend_from_slice(pass.as_bytes());
                stream
                    .write_all(&auth)
                    .map_err(|e| VmError::ImageStore(format!("socks5 auth write: {e}")))?;
                let mut auth_resp = [0u8; 2];
                stream
                    .read_exact(&mut auth_resp)
                    .map_err(|e| VmError::ImageStore(format!("socks5 auth read: {e}")))?;
                if auth_resp[1] != 0x00 {
                    return Err(VmError::ImageStore(
                        "socks5 username/password authentication rejected".into(),
                    ));
                }
            }
            other => {
                return Err(VmError::ImageStore(format!(
                    "socks5 proxy selected unsupported auth method {other:#x}"
                )));
            }
        }
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| VmError::ImageStore(format!("socks5 greeting write: {e}")))?;
        let mut method_resp = [0u8; 2];
        stream
            .read_exact(&mut method_resp)
            .map_err(|e| VmError::ImageStore(format!("socks5 greeting read: {e}")))?;
        if method_resp != [0x05, 0x00] {
            return Err(VmError::ImageStore(format!(
                "socks5 proxy rejected no-auth greeting ({method_resp:?})"
            )));
        }
    }

    let host_bytes = target_host.as_bytes();
    if host_bytes.len() > 255 {
        return Err(VmError::ImageStore(format!(
            "socks5 target host too long: {target_host}"
        )));
    }
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .and_then(|_| stream.flush())
        .map_err(|e| VmError::ImageStore(format!("socks5 connect write: {e}")))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| VmError::ImageStore(format!("socks5 connect reply read: {e}")))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(VmError::ImageStore(format!(
            "socks5 CONNECT failed with reply code {:#x}",
            hdr[1]
        )));
    }
    let skip_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| VmError::ImageStore(format!("socks5 bind domain len read: {e}")))?;
            usize::from(len[0]) + 2
        }
        atyp => {
            return Err(VmError::ImageStore(format!(
                "socks5 unknown bind ATYP {atyp:#x}"
            )));
        }
    };
    let mut discard = vec![0u8; skip_len];
    stream
        .read_exact(&mut discard)
        .map_err(|e| VmError::ImageStore(format!("socks5 bind addr read: {e}")))?;
    Ok(stream)
}

fn resolve_redirect_url(
    parsed: &ParsedUrl,
    current_url: &str,
    loc: &str,
) -> Result<String, VmError> {
    let next_url = if loc.starts_with("http://") || loc.starts_with("https://") {
        loc.to_string()
    } else if loc.starts_with('/') {
        let scheme = if parsed.https { "https" } else { "http" };
        let host_hdr = format_host_header(&parsed.host, parsed.port, parsed.https);
        format!("{scheme}://{host_hdr}{loc}")
    } else {
        return Err(VmError::ImageStore(format!(
            "unsupported redirect Location: {loc:?}"
        )));
    };
    let next_parsed = parse_http_url(&next_url)?;
    if parsed.https && !next_parsed.https {
        return Err(VmError::VerificationFailed(format!(
            "refusing HTTPS -> HTTP downgrade redirect ({current_url} -> {next_url})"
        )));
    }
    Ok(next_url)
}

enum StreamOutcome {
    Redirect(String),
    Complete,
}

fn http_get_stream<F>(
    initial_url: &str,
    max_bytes: u64,
    options: &DownloadOptions,
    label: &str,
    mut on_chunk: F,
) -> Result<(), VmError>
where
    F: FnMut(Option<u64>, &[u8]) -> Result<(), VmError>,
{
    let mut current_url = initial_url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_http_url(&current_url)?;
        match http_get_once_stream(
            &parsed,
            &current_url,
            max_bytes,
            options,
            label,
            &mut on_chunk,
        )? {
            StreamOutcome::Redirect(loc) => {
                current_url = resolve_redirect_url(&parsed, &current_url, &loc)?;
            }
            StreamOutcome::Complete => return Ok(()),
        }
    }
    Err(VmError::ImageStore(format!(
        "too many redirects fetching {initial_url}"
    )))
}

fn http_get_once_stream<F>(
    url: &ParsedUrl,
    full_url: &str,
    max_bytes: u64,
    options: &DownloadOptions,
    label: &str,
    on_chunk: &mut F,
) -> Result<StreamOutcome, VmError>
where
    F: FnMut(Option<u64>, &[u8]) -> Result<(), VmError>,
{
    let proxy = resolve_env_proxy(url, options.use_env_proxy)?;
    let host_header = format_host_header(&url.host, url.port, url.https);
    let user_agent = format!("berth-cli/{}", env!("CARGO_PKG_VERSION"));

    // Plain HTTP through HTTP proxy uses absolute-URI form.
    if !url.https
        && let Some(ref p) = proxy
        && p.kind == ProxyKind::Http
    {
        let mut tcp = connect_tcp_any(
            &p.host,
            p.port,
            options.connect_timeout,
            options.read_timeout,
        )?;
        let abs_uri = format!("http://{host_header}{}", url.path_and_query);
        let mut req = format!(
            "GET {abs_uri} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\nAccept-Encoding: identity\r\n"
        );
        if let Some(auth) = proxy_basic_auth_header(p.userinfo.as_ref()) {
            req.push_str(&auth);
        }
        req.push_str("\r\n");
        tcp.write_all(req.as_bytes())
            .and_then(|_| tcp.flush())
            .map_err(|e| VmError::ImageStore(format!("HTTP proxy write for {full_url}: {e}")))?;
        return stream_http_response(&mut tcp, full_url, max_bytes, label, on_chunk);
    }

    let stream = match proxy {
        None => connect_tcp_any(
            &url.host,
            url.port,
            options.connect_timeout,
            options.read_timeout,
        )?,
        Some(ref p) if p.kind == ProxyKind::Http => {
            open_http_connect_tunnel(p, &url.host, url.port, options)?
        }
        Some(ref p) => open_socks5_tunnel(p, &url.host, url.port, options)?,
    };

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n",
        url.path_and_query
    );

    if url.https {
        let tls_cfg = build_tls_client_config()
            .map_err(|e| VmError::ImageStore(format!("TLS config error: {e}")))?;
        let server_name = ServerName::try_from(url.host.clone()).map_err(|_| {
            VmError::InvalidConfig(format!("invalid TLS server name: {}", url.host))
        })?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| VmError::ImageStore(format!("TLS init for {full_url}: {e}")))?;
        let mut tls = StreamOwned::new(conn, stream);
        tls.write_all(req.as_bytes())
            .and_then(|_| tls.flush())
            .map_err(|e| VmError::ImageStore(format!("TLS write for {full_url}: {e}")))?;
        stream_http_response(&mut tls, full_url, max_bytes, label, on_chunk)
    } else {
        let mut tcp = stream;
        tcp.write_all(req.as_bytes())
            .and_then(|_| tcp.flush())
            .map_err(|e| VmError::ImageStore(format!("HTTP write for {full_url}: {e}")))?;
        stream_http_response(&mut tcp, full_url, max_bytes, label, on_chunk)
    }
}

fn stream_http_response<R, F>(
    reader: &mut R,
    full_url: &str,
    max_bytes: u64,
    label: &str,
    on_chunk: &mut F,
) -> Result<StreamOutcome, VmError>
where
    R: Read,
    F: FnMut(Option<u64>, &[u8]) -> Result<(), VmError>,
{
    let mut br = BufReader::with_capacity(STREAM_BUF_SIZE, reader);
    let mut status_line = String::new();
    let n = br
        .read_line(&mut status_line)
        .map_err(|e| VmError::ImageStore(format!("read HTTP status for {full_url}: {e}")))?;
    if n == 0 {
        return Err(VmError::ImageStore(format!(
            "server closed connection before HTTP status line for {full_url}"
        )));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            VmError::ImageStore(format!(
                "malformed HTTP status line for {full_url}: {status_line:?}"
            ))
        })?;

    let mut header_bytes = status_line.len();
    let mut location: Option<String> = None;
    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;

    loop {
        let mut line = String::new();
        let read_n = br
            .read_line(&mut line)
            .map_err(|e| VmError::ImageStore(format!("read HTTP header for {full_url}: {e}")))?;
        if read_n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        header_bytes += read_n;
        if header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(VmError::ImageStore(format!(
                "HTTP response headers exceeded {MAX_HTTP_HEADER_BYTES} bytes for {full_url}"
            )));
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("location") {
                location = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<u64>().ok();
            }
        }
    }

    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let loc = location.ok_or_else(|| {
            VmError::ImageStore(format!(
                "HTTP {status} without Location header for {full_url}"
            ))
        })?;
        return Ok(StreamOutcome::Redirect(loc));
    }

    if status != 200 {
        return Err(VmError::ImageStore(format!(
            "GET {full_url} returned HTTP {status}"
        )));
    }

    let mut total: u64 = 0;
    let mut buf = vec![0u8; STREAM_BUF_SIZE];

    if is_chunked {
        loop {
            let mut size_line = String::new();
            let n = br.read_line(&mut size_line).map_err(|e| {
                VmError::ImageStore(format!("read HTTP chunk size for {full_url}: {e}"))
            })?;
            if n == 0 {
                return Err(VmError::ImageStore(format!(
                    "unexpected EOF reading chunked body for {full_url}"
                )));
            }
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = u64::from_str_radix(hex_part, 16).map_err(|e| {
                VmError::ImageStore(format!(
                    "invalid HTTP chunk size {hex_part:?} for {full_url}: {e}"
                ))
            })?;
            if chunk_len == 0 {
                break;
            }
            if total.checked_add(chunk_len).is_none_or(|n| n > max_bytes) {
                return Err(VmError::VerificationFailed(format!(
                    "download '{label}' exceeded maximum allowed size {max_bytes} bytes"
                )));
            }

            let mut remaining = chunk_len;
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                let read_n = br.read(&mut buf[..to_read]).map_err(|e| {
                    VmError::ImageStore(format!("read HTTP chunk data for {full_url}: {e}"))
                })?;
                if read_n == 0 {
                    return Err(VmError::ImageStore(format!(
                        "unexpected EOF inside HTTP chunk for {full_url}"
                    )));
                }
                total += read_n as u64;
                remaining -= read_n as u64;
                on_chunk(None, &buf[..read_n])?;
            }

            // Consume trailing CRLF after chunk payload.
            let mut trailer = String::new();
            br.read_line(&mut trailer)
                .map_err(|e| VmError::ImageStore(format!("read chunk CRLF for {full_url}: {e}")))?;
        }
    } else if let Some(len) = content_length {
        if len > max_bytes {
            return Err(VmError::VerificationFailed(format!(
                "download '{label}' Content-Length {len} exceeds maximum allowed size {max_bytes} bytes"
            )));
        }
        // Pass Content-Length hint on zero-length or first chunk check.
        if len == 0 {
            on_chunk(Some(0), &[])?;
        }
        let mut remaining = len;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let read_n = br
                .read(&mut buf[..to_read])
                .map_err(|e| VmError::ImageStore(format!("read HTTP body for {full_url}: {e}")))?;
            if read_n == 0 {
                return Err(VmError::ImageStore(format!(
                    "truncated HTTP body for {full_url}: expected {len} bytes, got {total}"
                )));
            }
            total += read_n as u64;
            remaining -= read_n as u64;
            on_chunk(Some(len), &buf[..read_n])?;
        }
    } else {
        loop {
            let read_n = br
                .read(&mut buf)
                .map_err(|e| VmError::ImageStore(format!("read HTTP body for {full_url}: {e}")))?;
            if read_n == 0 {
                break;
            }
            if total
                .checked_add(read_n as u64)
                .is_none_or(|n| n > max_bytes)
            {
                return Err(VmError::VerificationFailed(format!(
                    "download '{label}' exceeded maximum allowed size {max_bytes} bytes"
                )));
            }
            total += read_n as u64;
            on_chunk(None, &buf[..read_n])?;
        }
    }

    Ok(StreamOutcome::Complete)
}
