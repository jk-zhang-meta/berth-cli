//! Out-of-band attachment broker (`InboxBroker`), pure-Rust PNG metadata/EXIF
//! stripper (`strip_png_metadata`), drag-drop / terminal paste rewriter, and
//! neutral `/run/sys-state/workstation.json` generator.
//!
//! All file snapshots open with `O_NOFOLLOW`, enforce the 32 MiB size cap, compute
//! SHA-256 over the exact read bytes, and deliver under `/tmp/inbox/<rand>.<ext>`
//! without leaking raw host paths into the guest.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use berth_protocol::ControlMessage;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::host_mounts::{SensitivePathGuard, shell_quote_if_needed, split_finder_paste_tokens};

/// Maximum allowed attachment size for `/tmp/inbox/` delivery (32 MiB).
pub const MAX_INBOX_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Guest directory receiving out-of-band inbox attachments.
pub const GUEST_INBOX_DIR: &str = "/tmp/inbox";

/// ANSI XTerm bracketed paste opening sequence.
pub const BRACKETED_PASTE_START: &str = "\x1b[200~";

/// ANSI XTerm bracketed paste closing sequence.
pub const BRACKETED_PASTE_END: &str = "\x1b[201~";

/// Current schema version for `/run/sys-state/workstation.json`.
pub const WORKSTATION_STATE_SCHEMA_VERSION: u32 = 1;

/// Standard 8-byte PNG signature (`\x89PNG\r\n\x1a\n`).
pub const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Strict PNG chunk allowlist retained by [`strip_png_metadata`].
///
/// Retains ONLY critical chunks (`IHDR`, `PLTE`, `IDAT`, `IEND`) plus safe
/// color/transparency ancillary chunks (`tRNS`, `sRGB`, `gAMA`). All metadata
/// chunks (`eXIf`, `tEXt`, `zTXt`, `iTXt`, `tIME`, etc.) are stripped.
const ALLOWED_PNG_CHUNKS: &[[u8; 4]] = &[
    *b"IHDR", *b"PLTE", *b"IDAT", *b"IEND", *b"tRNS", *b"sRGB", *b"gAMA",
];

/// Errors produced by [`InboxBroker`] and [`strip_png_metadata`].
#[derive(Debug, Clone, thiserror::Error)]
pub enum InboxError {
    #[error("symlink rejected by O_NOFOLLOW policy: {0}")]
    SymlinkRejected(String),
    #[error("file size {actual} bytes exceeds inbox limit of {max} bytes")]
    FileTooLarge { actual: u64, max: u64 },
    #[error("not a regular file: {0}")]
    NotRegularFile(String),
    #[error("path blocked by sensitive path policy: {0}")]
    PolicyDenied(String),
    #[error("invalid PNG payload: {0}")]
    InvalidPng(String),
    #[error("invalid paste input: {0}")]
    InvalidPaste(String),
    #[error("inbox I/O error: {0}")]
    Io(String),
}

impl From<io::Error> for InboxError {
    fn from(err: io::Error) -> Self {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Self::SymlinkRejected(err.to_string());
        }
        Self::Io(err.to_string())
    }
}

/// Prepared attachment ready for out-of-band delivery to `/tmp/inbox/<rand>.<ext>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxAttachment {
    pub file_id: String,
    pub filename: String,
    pub guest_path: String,
    pub original_name: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub mime: String,
    pub data: Vec<u8>,
}

impl InboxAttachment {
    /// Converts this prepared attachment into a [`berth_protocol::ControlMessage::InboxDeliver`]
    /// frame payload ready to transmit to `berth-guestd`.
    pub fn to_control_message(&self, session_id: impl Into<String>) -> ControlMessage {
        ControlMessage::InboxDeliver {
            session_id: session_id.into(),
            file_id: self.file_id.clone(),
            filename: self.filename.clone(),
            sha256_hex: self.sha256_hex.clone(),
            size_bytes: self.size_bytes,
            mime: self.mime.clone(),
            data_b64: base64::engine::general_purpose::STANDARD.encode(&self.data),
        }
    }
}

/// Result of inspecting a terminal paste / drag-and-drop payload in [`InboxBroker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboxPasteOutcome {
    /// Input contained no host filesystem paths; pass through unchanged.
    Unchanged,
    /// Host file paths were ingested and rewritten to `/tmp/inbox/<rand>.<ext>`
    /// wrapped in XTerm bracketed paste (`ESC[200~ ... ESC[201~`).
    Rewritten {
        bracketed_paste: String,
        plain_text: String,
        attachments: Vec<InboxAttachment>,
    },
    /// At least one referenced host path violated policy (sensitive path,
    /// symlink, oversize, or malformed quoting); do NOT forward raw host path.
    Blocked { reason: String },
}

/// Host shell dialect announced in `/run/sys-state/workstation.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostShellType {
    Posix,
    Powershell,
}

impl HostShellType {
    pub const fn current_host() -> Self {
        #[cfg(windows)]
        {
            Self::Powershell
        }
        #[cfg(not(windows))]
        {
            Self::Posix
        }
    }
}

/// Neutral extra-mount entry inside `/run/sys-state/workstation.json` (contains
/// zero host filesystem paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkstationExtraMount {
    pub mount_point: String,
    pub export_name: String,
    pub read_only: bool,
}

/// Neutral guest-visible metadata payload written to `/run/sys-state/workstation.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkstationStateJson {
    pub schema_version: u32,
    pub enabled: bool,
    pub mode: String,
    pub shell_type: HostShellType,
    pub os: String,
    pub workspace_mount: String,
    pub extra_mounts: Vec<WorkstationExtraMount>,
}

impl WorkstationStateJson {
    /// Constructs a neutral `/run/sys-state/workstation.json` payload.
    pub fn new(
        mode: &str,
        shell_type: HostShellType,
        os: impl Into<String>,
        workspace_mount: impl Into<String>,
        extra_mounts: Vec<WorkstationExtraMount>,
    ) -> Self {
        Self {
            schema_version: WORKSTATION_STATE_SCHEMA_VERSION,
            enabled: mode != "off",
            mode: mode.to_string(),
            shell_type,
            os: os.into(),
            workspace_mount: workspace_mount.into(),
            extra_mounts,
        }
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Pure-Rust out-of-band inbox attachment broker.
#[derive(Debug, Clone)]
pub struct InboxBroker {
    sensitive_guard: SensitivePathGuard,
    max_file_bytes: u64,
    strip_png_on_ingest: bool,
}

impl InboxBroker {
    pub fn new(sensitive_guard: SensitivePathGuard) -> Self {
        Self {
            sensitive_guard,
            max_file_bytes: MAX_INBOX_FILE_BYTES,
            strip_png_on_ingest: false,
        }
    }

    pub fn with_max_file_bytes(mut self, max_bytes: u64) -> Self {
        self.max_file_bytes = max_bytes;
        self
    }

    pub fn with_strip_png_on_ingest(mut self, strip: bool) -> Self {
        self.strip_png_on_ingest = strip;
        self
    }

    /// Snapshots a single host file for delivery to `/tmp/inbox/<rand>.<ext>`:
    /// - rejects symlinks via `O_NOFOLLOW`,
    /// - enforces [`SensitivePathGuard`] (including sensitive basenames),
    /// - enforces the 32 MiB cap (both `fstat` and bounded streaming read),
    /// - computes SHA-256 and sanitizes the destination filename.
    pub fn ingest_file(&self, path: &Path) -> Result<InboxAttachment, InboxError> {
        // Explicit symlink pre-check (cross-platform defense before open + O_NOFOLLOW).
        let sym_meta = fs::symlink_metadata(path)
            .map_err(|e| InboxError::Io(format!("cannot stat `{}`: {e}", path.display())))?;
        if sym_meta.file_type().is_symlink() {
            return Err(InboxError::SymlinkRejected(format!(
                "`{}` is a symbolic link",
                path.display()
            )));
        }

        // Enforce sensitive path & credential basename guard.
        let (canon, _id, _meta) = self
            .sensitive_guard
            .validate_existing_path(path, Some(false), true)
            .map_err(|e| InboxError::PolicyDenied(e.to_string()))?;

        // Open with O_NOFOLLOW | O_NONBLOCK to eliminate TOCTOU symlink/FIFO swap.
        let file = open_regular_nofollow(&canon)?;
        let fmeta = file.metadata()?;
        if !fmeta.is_file() {
            return Err(InboxError::NotRegularFile(canon.display().to_string()));
        }
        if fmeta.len() > self.max_file_bytes {
            return Err(InboxError::FileTooLarge {
                actual: fmeta.len(),
                max: self.max_file_bytes,
            });
        }

        // Bounded streaming read (`max + 1` bytes) so growing files cannot exceed the cap.
        let mut buf = Vec::with_capacity(fmeta.len().min(1024 * 1024) as usize);
        let limit = self.max_file_bytes.saturating_add(1);
        file.take(limit).read_to_end(&mut buf)?;
        if buf.len() as u64 > self.max_file_bytes {
            return Err(InboxError::FileTooLarge {
                actual: buf.len() as u64,
                max: self.max_file_bytes,
            });
        }

        let original_name = canon
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_display_name)
            .unwrap_or_else(|| "attachment".to_string());
        let ext = extract_safe_extension(&canon);

        let final_bytes = if self.strip_png_on_ingest && buf.starts_with(&PNG_SIGNATURE) {
            strip_png_metadata(&buf)?
        } else {
            buf
        };

        Ok(build_attachment(final_bytes, original_name, ext.as_deref()))
    }

    /// Prepares a clipboard screenshot PNG (`Ctrl+] v`), ALWAYS stripping all
    /// metadata/EXIF/text chunks via [`strip_png_metadata`] and enforcing the
    /// 32 MiB cap.
    pub fn ingest_clipboard_png(&self, raw_png: &[u8]) -> Result<InboxAttachment, InboxError> {
        if raw_png.len() as u64 > self.max_file_bytes {
            return Err(InboxError::FileTooLarge {
                actual: raw_png.len() as u64,
                max: self.max_file_bytes,
            });
        }
        let cleaned = strip_png_metadata(raw_png)?;
        Ok(build_attachment(
            cleaned,
            "clipboard.png".to_string(),
            Some("png"),
        ))
    }

    /// Detects host file paths in a terminal paste / Finder drag-drop string,
    /// ingests them into `/tmp/inbox/<rand>.<ext>`, and returns a bracketed paste
    /// string (`ESC[200~ ... ESC[201~`).
    ///
    /// Fails closed (`Blocked`) if any path-like token references a sensitive
    /// host path, symlink, or oversized file so raw host paths are never leaked.
    pub fn rewrite_paste_to_bracketed(&self, pasted: &str) -> InboxPasteOutcome {
        let stripped = strip_bracketed_paste_envelope(pasted);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            return InboxPasteOutcome::Unchanged;
        }

        let tokens = match split_finder_paste_tokens(trimmed) {
            Ok(t) => t,
            Err(e) => {
                // Only block if it looks like a path paste; ordinary prose with an
                // apostrophe (e.g. "don't") must pass through unchanged.
                if looks_like_host_path_paste(trimmed) {
                    return InboxPasteOutcome::Blocked {
                        reason: e.to_string(),
                    };
                }
                return InboxPasteOutcome::Unchanged;
            }
        };

        if tokens.is_empty() {
            return InboxPasteOutcome::Unchanged;
        }

        let mut attachments = Vec::new();
        let mut rewritten_tokens = Vec::with_capacity(tokens.len());
        let mut any_host_path = false;

        for tok in &tokens {
            if !looks_like_host_path_token(tok) {
                rewritten_tokens.push(tok.clone());
                continue;
            }

            let expanded = match self.expand_paste_path(tok) {
                Ok(p) => p,
                Err(reason) => return InboxPasteOutcome::Blocked { reason },
            };

            // If the path does not exist on the host, only treat non-sensitive
            // slash tokens (e.g. `/api/v1/users`) as plain text unless they hit
            // a sensitive prefix.
            if fs::symlink_metadata(&expanded).is_err() {
                if looks_sensitive_path_hint(&expanded) {
                    return InboxPasteOutcome::Blocked {
                        reason: format!(
                            "blocked sensitive host path reference `{}`",
                            expanded.display()
                        ),
                    };
                }
                rewritten_tokens.push(tok.clone());
                continue;
            }

            match self.ingest_file(&expanded) {
                Ok(att) => {
                    any_host_path = true;
                    rewritten_tokens.push(shell_quote_if_needed(&att.guest_path));
                    attachments.push(att);
                }
                Err(err) => {
                    return InboxPasteOutcome::Blocked {
                        reason: err.to_string(),
                    };
                }
            }
        }

        if !any_host_path {
            return InboxPasteOutcome::Unchanged;
        }

        let plain_text = rewritten_tokens.join(" ");
        let bracketed_paste = format!("{BRACKETED_PASTE_START}{plain_text}{BRACKETED_PASTE_END}");
        InboxPasteOutcome::Rewritten {
            bracketed_paste,
            plain_text,
            attachments,
        }
    }

    fn expand_paste_path(&self, raw: &str) -> Result<PathBuf, String> {
        let cleaned = raw.strip_prefix("file://").unwrap_or(raw);
        self.sensitive_guard
            .parse_and_expand_host_input(cleaned)
            .map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust PNG metadata / EXIF stripper
// ---------------------------------------------------------------------------

/// Strips all metadata and ancillary non-rendering chunks from a PNG image in pure Rust.
///
/// Retains ONLY critical chunks (`IHDR`, `PLTE`, `IDAT`, `IEND`) and safe
/// color/transparency chunks (`tRNS`, `sRGB`, `gAMA`), removing `eXIf`, `tEXt`,
/// `zTXt`, `iTXt`, `tIME`, `iCCP`, private chunks, and any trailing bytes after `IEND`.
/// Validates the 8-byte signature, chunk bounds, and IEEE CRC-32 of every chunk.
pub fn strip_png_metadata(input: &[u8]) -> Result<Vec<u8>, InboxError> {
    if input.len() < PNG_SIGNATURE.len() || input[..8] != PNG_SIGNATURE {
        return Err(InboxError::InvalidPng(
            "missing or invalid 8-byte PNG signature".to_string(),
        ));
    }

    let mut out = Vec::with_capacity(input.len());
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut pos = 8usize;
    let mut seen_ihdr = false;
    let mut seen_idat = false;
    let mut seen_iend = false;

    while pos < input.len() {
        // Every chunk needs at least 4 (length) + 4 (type) + 4 (crc) = 12 bytes.
        if input.len() - pos < 12 {
            return Err(InboxError::InvalidPng(format!(
                "truncated PNG chunk header at offset {pos}"
            )));
        }
        let len = u32::from_be_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]);
        // PNG spec forbids lengths >= 2^31.
        if len > 0x7FFF_FFFF {
            return Err(InboxError::InvalidPng(format!(
                "PNG chunk length {len} exceeds 2^31-1"
            )));
        }
        let chunk_type: [u8; 4] = [
            input[pos + 4],
            input[pos + 5],
            input[pos + 6],
            input[pos + 7],
        ];
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len as usize)
            .ok_or_else(|| InboxError::InvalidPng("PNG chunk length overflow".to_string()))?;
        let crc_end = data_end
            .checked_add(4)
            .ok_or_else(|| InboxError::InvalidPng("PNG chunk CRC overflow".to_string()))?;
        if crc_end > input.len() {
            return Err(InboxError::InvalidPng(format!(
                "truncated PNG chunk `{}` (need {crc_end} bytes, have {})",
                String::from_utf8_lossy(&chunk_type),
                input.len()
            )));
        }

        let data = &input[data_start..data_end];
        let stored_crc = u32::from_be_bytes([
            input[data_end],
            input[data_end + 1],
            input[data_end + 2],
            input[data_end + 3],
        ]);
        let computed_crc = png_crc32(&chunk_type, data);
        if stored_crc != computed_crc {
            return Err(InboxError::InvalidPng(format!(
                "CRC mismatch in PNG chunk `{}` (expected {computed_crc:#010x}, got {stored_crc:#010x})",
                String::from_utf8_lossy(&chunk_type)
            )));
        }

        if !seen_ihdr {
            if &chunk_type != b"IHDR" || len != 13 {
                return Err(InboxError::InvalidPng(
                    "first PNG chunk must be a 13-byte IHDR".to_string(),
                ));
            }
            seen_ihdr = true;
        }
        if &chunk_type == b"IDAT" {
            seen_idat = true;
        }
        if &chunk_type == b"IEND" {
            if len != 0 {
                return Err(InboxError::InvalidPng(
                    "IEND chunk must have zero length".to_string(),
                ));
            }
            out.extend_from_slice(&input[pos..crc_end]);
            seen_iend = true;
            // Stop immediately after IEND so trailing polyglot/junk bytes are stripped.
            break;
        }

        if ALLOWED_PNG_CHUNKS.contains(&chunk_type) {
            out.extend_from_slice(&input[pos..crc_end]);
        }

        pos = crc_end;
    }

    if !seen_ihdr {
        return Err(InboxError::InvalidPng("missing IHDR chunk".to_string()));
    }
    if !seen_idat {
        return Err(InboxError::InvalidPng(
            "missing IDAT pixel chunk".to_string(),
        ));
    }
    if !seen_iend {
        return Err(InboxError::InvalidPng(
            "missing IEND terminator chunk".to_string(),
        ));
    }

    Ok(out)
}

/// Computes the standard PNG IEEE 802.3 CRC-32 over `chunk_type || data`.
pub fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn open_regular_nofollow(path: &Path) -> Result<File, InboxError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts.open(path).map_err(InboxError::from)
}

fn build_attachment(data: Vec<u8>, original_name: String, ext: Option<&str>) -> InboxAttachment {
    let rand_bytes: [u8; 16] = rand::random();
    let file_id = hex_encode(&rand_bytes);
    let filename = match ext {
        Some(e) if !e.is_empty() => format!("{file_id}.{e}"),
        _ => file_id.clone(),
    };
    let guest_path = format!("{GUEST_INBOX_DIR}/{filename}");
    let sha256_hex = hex_encode(&Sha256::digest(&data));
    let mime = detect_mime(&data, ext);
    let size_bytes = data.len() as u64;

    InboxAttachment {
        file_id,
        filename,
        guest_path,
        original_name,
        sha256_hex,
        size_bytes,
        mime,
        data,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn extract_safe_extension(path: &Path) -> Option<String> {
    let raw = path.extension()?.to_str()?;
    let lower = raw.to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 12 || !lower.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(lower)
}

fn sanitize_display_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\'))
        .take(128)
        .collect();
    if cleaned.is_empty() {
        "attachment".to_string()
    } else {
        cleaned
    }
}

fn detect_mime(data: &[u8], ext: Option<&str>) -> String {
    if data.starts_with(&PNG_SIGNATURE) {
        return "image/png".to_string();
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "image/jpeg".to_string();
    }
    if data.starts_with(b"%PDF-") {
        return "application/pdf".to_string();
    }
    match ext {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("pdf") => "application/pdf",
        Some(
            "txt" | "md" | "rs" | "py" | "ts" | "js" | "json" | "toml" | "yaml" | "yml" | "csv"
            | "log",
        ) => "text/plain",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn strip_bracketed_paste_envelope(input: &str) -> &str {
    let s = input.strip_prefix(BRACKETED_PASTE_START).unwrap_or(input);
    s.strip_suffix(BRACKETED_PASTE_END).unwrap_or(s)
}

fn looks_like_host_path_paste(input: &str) -> bool {
    input.starts_with('/')
        || input.starts_with("~/")
        || input.starts_with("file://")
        || input.starts_with("\"/")
        || input.starts_with("'/")
        || (input.len() >= 3
            && input.as_bytes()[0].is_ascii_alphabetic()
            && input.as_bytes()[1] == b':'
            && matches!(input.as_bytes()[2], b'\\' | b'/'))
}

fn looks_like_host_path_token(tok: &str) -> bool {
    if tok.starts_with("file://") || tok.starts_with("~/") {
        return true;
    }
    if tok.starts_with('/') && tok.len() > 1 {
        return true;
    }
    if tok.len() >= 3
        && tok.as_bytes()[0].is_ascii_alphabetic()
        && tok.as_bytes()[1] == b':'
        && matches!(tok.as_bytes()[2], b'\\' | b'/')
    {
        return true;
    }
    false
}

fn looks_sensitive_path_hint(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    s.contains("/.ssh/")
        || s.ends_with("/.ssh")
        || s.contains("/.gnupg/")
        || s.contains("/.aws/")
        || s.contains("id_ed25519")
        || s.contains("id_rsa")
        || s.contains("/etc/shadow")
        || s.contains("/etc/passwd")
}
