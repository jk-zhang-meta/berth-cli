//! Windows local Named Pipe client (`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`),
//! CRT `_O_BINARY` stdio guard, and mutual HMAC-SHA256 server-identity verification.

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum 4-byte big-endian length-prefixed JSON control frame size (1 MiB),
/// matching `berth-vmhost::MAX_CONTROL_FRAME_BYTES`.
pub const MAX_CONTROL_FRAME_BYTES: usize = 1024 * 1024;

/// JSON ping request sent in `berth-bridge --ping` mode, matching
/// `berth_vmhost::ControlRequest::Ping`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PingRequest {
    pub op: String,
    pub nonce: String,
}

/// JSON pong response returned by both `berth-vmhost --selftest-pipe` and `--serve`,
/// matching `berth_vmhost::ControlResponse::Pong`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PongResponse {
    pub status: String,
    pub nonce: String,
    pub owner_sid: String,
    pub caller_sid: String,
    pub pipe: String,
    #[serde(default)]
    pub auth_verified: bool,
}

/// JSON ping summary emitted by `berth-bridge --ping`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgePingReport {
    pub bridge_ok: bool,
    pub pipe: String,
    pub auth_verified: bool,
    pub sqos: String,
    pub stdio_mode: String,
    pub server_response: serde_json::Value,
}

/// Fixed 8-byte preamble matching `berth-vmhost`.
pub const AUTH_MAGIC: [u8; 8] = *b"BRTHAUTH";
const SERVER_DOMAIN_SEP: &[u8] = b"berth-vmhost-server-v1";
const CLIENT_DOMAIN_SEP: &[u8] = b"berth-vmhost-client-v1";

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("invalid local Named Pipe path '{path}': {reason}")]
    InvalidPipePath { path: String, reason: String },

    #[error("invalid auth key file: {0}")]
    InvalidAuthKey(String),

    #[error("server identity challenge-response failed: {0}")]
    AuthFailed(String),

    #[error("control frame protocol error: {0}")]
    Protocol(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[cfg(windows)]
    #[error("Win32 API '{api}' failed with error {code}")]
    Win32 { api: &'static str, code: u32 },
}

/// Strictly require local Windows Named Pipe paths (`\\.\pipe\...`).
///
/// Rejects remote SMB pipe paths (`\\server\pipe\...`) so a hostile argument
/// can never coerce `berth-bridge.exe` into sending NTLM credentials off-host.
pub fn validate_local_pipe_path(path: &str) -> Result<(), BridgeError> {
    let Some(suffix) = path.strip_prefix(r"\\.\pipe\") else {
        return Err(BridgeError::InvalidPipePath {
            path: path.to_string(),
            reason: r"must start with local prefix \\.\pipe\ (remote SMB pipes are forbidden)"
                .into(),
        });
    };
    if suffix.is_empty() || suffix.len() > 200 {
        return Err(BridgeError::InvalidPipePath {
            path: path.to_string(),
            reason: "pipe name length invalid".into(),
        });
    }
    if suffix.contains("..") || suffix.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(BridgeError::InvalidPipePath {
            path: path.to_string(),
            reason: "pipe name contains forbidden characters".into(),
        });
    }
    Ok(())
}

/// RFC 2104 HMAC-SHA256 over `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

/// Constant-time slice equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_random_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex_32(input: &str) -> Result<[u8; 32], BridgeError> {
    let s = input.trim();
    if s.len() != 64 {
        return Err(BridgeError::InvalidAuthKey(format!(
            "expected 64 hex characters, got {}",
            s.len()
        )));
    }
    let mut out = [0u8; 32];
    let (chunks, _) = s.as_bytes().as_chunks::<2>();
    for (i, chunk) in chunks.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, BridgeError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(BridgeError::InvalidAuthKey(format!(
            "invalid hex byte 0x{b:02x}"
        ))),
    }
}

/// Read a 64-hex-char (32-byte) auth key from disk.
pub fn load_auth_key_file(path: &Path) -> Result<[u8; 32], BridgeError> {
    let contents = fs::read_to_string(path)
        .map_err(|e| BridgeError::InvalidAuthKey(format!("{}: {e}", path.display())))?;
    decode_hex_32(&contents)
}

fn compute_handshake_mac(
    auth_key: &[u8; 32],
    domain: &[u8],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(domain.len() + 64);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(server_nonce);
    hmac_sha256(auth_key, &msg)
}

/// Client side of the mutual HMAC-SHA256 challenge-response handshake.
/// Verifies the server owns the owner-only `auth_key` before sending any payload.
pub fn client_handshake_io<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    auth_key: &[u8; 32],
) -> Result<(), BridgeError> {
    let client_nonce = generate_random_32();
    let mut hello = [0u8; 40];
    hello[..8].copy_from_slice(&AUTH_MAGIC);
    hello[8..40].copy_from_slice(&client_nonce);
    writer.write_all(&hello)?;
    writer.flush()?;

    let mut reply = [0u8; 64];
    reader.read_exact(&mut reply)?;
    let mut server_nonce = [0u8; 32];
    let mut server_mac = [0u8; 32];
    server_nonce.copy_from_slice(&reply[..32]);
    server_mac.copy_from_slice(&reply[32..64]);

    let expected_server_mac =
        compute_handshake_mac(auth_key, SERVER_DOMAIN_SEP, &client_nonce, &server_nonce);
    if !ct_eq(&server_mac, &expected_server_mac) {
        return Err(BridgeError::AuthFailed(
            "server HMAC mismatch (possible pipe squatting)".into(),
        ));
    }

    let client_mac =
        compute_handshake_mac(auth_key, CLIENT_DOMAIN_SEP, &client_nonce, &server_nonce);
    writer.write_all(&client_mac)?;
    writer.flush()?;
    Ok(())
}

/// Write a 4-byte big-endian length-prefixed JSON control frame matching `berth-vmhost`.
pub fn write_control_frame<W: Write, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), BridgeError> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| BridgeError::Protocol(format!("serialize control message: {e}")))?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(BridgeError::Protocol(format!(
            "control frame exceeds maximum {MAX_CONTROL_FRAME_BYTES} bytes (got {})",
            payload.len()
        )));
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Read a 4-byte big-endian length-prefixed JSON control frame matching `berth-vmhost`.
/// Returns `Ok(None)` on clean EOF before the 4-byte length prefix.
pub fn read_control_frame<R: Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<Option<T>, BridgeError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CONTROL_FRAME_BYTES {
        return Err(BridgeError::Protocol(format!(
            "invalid control frame length {len} (max {MAX_CONTROL_FRAME_BYTES})"
        )));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let decoded = serde_json::from_slice(&payload)
        .map_err(|e| BridgeError::Protocol(format!("decode control JSON frame: {e}")))?;
    Ok(Some(decoded))
}

#[cfg(windows)]
mod win_imp {
    use super::{
        BridgeError, client_handshake_io, read_control_frame, validate_local_pipe_path,
        write_control_frame,
    };
    use serde::{Deserialize, Serialize};
    use std::ffi::{c_int, c_void};
    use std::io::{self, Read, Write};
    use std::mem::zeroed;
    use std::ptr::{null, null_mut};
    use std::time::{Duration, Instant};

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;

    // Overlapped full-duplex I/O + Security Quality of Service (Identification only!).
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;

    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_PIPE_BUSY: u32 = 231;
    const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
    const ERROR_OPERATION_ABORTED: u32 = 995;
    const ERROR_IO_PENDING: u32 = 997;

    /// Windows CRT `_O_BINARY` (`fcntl.h`).
    const O_BINARY: c_int = 0x8000;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    unsafe extern "C" {
        fn _setmode(fd: c_int, mode: c_int) -> c_int;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *const c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: Handle,
        ) -> Handle;
        fn WaitNamedPipeW(name: *const u16, timeout_ms: u32) -> i32;
        fn ReadFile(
            file: Handle,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            file: Handle,
            buffer: *const u8,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn CreateEventW(
            security_attributes: *const c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> Handle;
        fn GetOverlappedResult(
            file: Handle,
            overlapped: *mut Overlapped,
            number_of_bytes_transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(file: Handle, overlapped: *const Overlapped) -> i32;
        fn GetStdHandle(std_handle: u32) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct OwnedHandle(Handle);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: Owned Win32 handle closed once.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// Force Windows CRT stdin (fd 0) and stdout (fd 1) into `_O_BINARY` mode so
    /// CRLF (`0x0D`/`0x0A`) and Ctrl-Z (`0x1A`) never corrupt binary frames.
    pub fn set_stdio_binary_mode() -> io::Result<()> {
        // SAFETY: Standard Windows CRT `_setmode` on stdin (0) and stdout (1).
        unsafe {
            if _setmode(0, O_BINARY) == -1 {
                return Err(io::Error::last_os_error());
            }
            if _setmode(1, O_BINARY) == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Read raw binary bytes directly from Windows `STD_INPUT_HANDLE`.
    /// Maps `ERROR_BROKEN_PIPE` cleanly to EOF (`Ok(0)`).
    pub fn read_stdin_chunk(buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: Valid Win32 standard input handle read.
        let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut read: u32 = 0;
        let len = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe { ReadFile(h, buf.as_mut_ptr(), len, &mut read, null_mut()) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE {
                return Ok(0);
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(read as usize)
    }

    /// Write raw binary bytes directly to Windows `STD_OUTPUT_HANDLE`.
    pub fn write_stdout_all(mut data: &[u8]) -> io::Result<()> {
        // SAFETY: Valid Win32 standard output handle write.
        let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        while !data.is_empty() {
            let mut written: u32 = 0;
            let len = data.len().min(u32::MAX as usize) as u32;
            let ok = unsafe { WriteFile(h, data.as_ptr(), len, &mut written, null_mut()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "stdout WriteFile wrote 0 bytes",
                ));
            }
            data = &data[written as usize..];
        }
        Ok(())
    }

    /// Full-duplex overlapped client handle to a local Windows Named Pipe.
    pub struct BridgePipeClient {
        handle: Handle,
    }

    // SAFETY: Overlapped Win32 pipe handle supports concurrent full-duplex I/O across threads.
    unsafe impl Send for BridgePipeClient {}
    unsafe impl Sync for BridgePipeClient {}

    impl Drop for BridgePipeClient {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                // SAFETY: Owned exclusively and closed once.
                unsafe {
                    CloseHandle(self.handle);
                }
            }
        }
    }

    impl BridgePipeClient {
        /// Connect to a local Windows Named Pipe with
        /// `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and `FILE_FLAG_OVERLAPPED`.
        pub fn connect(pipe_path: &str, timeout_ms: u32) -> Result<Self, BridgeError> {
            validate_local_pipe_path(pipe_path)?;
            let wide = to_wide_nul(pipe_path);
            let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
            let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

            loop {
                // SAFETY: Valid local pipe path and flags; handle owned by returned struct.
                let handle = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        null(),
                        OPEN_EXISTING,
                        flags,
                        null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    return Ok(Self { handle });
                }

                let err = unsafe { GetLastError() };
                if err != ERROR_PIPE_BUSY {
                    return Err(BridgeError::Win32 {
                        api: "CreateFileW",
                        code: err,
                    });
                }

                let now = Instant::now();
                if now >= deadline {
                    return Err(BridgeError::Win32 {
                        api: "WaitNamedPipeW(timeout)",
                        code: ERROR_PIPE_BUSY,
                    });
                }
                let remaining = (deadline - now).as_millis().min(u32::MAX as u128) as u32;
                let waited = unsafe { WaitNamedPipeW(wide.as_ptr(), remaining.max(1)) };
                if waited == 0 {
                    let wait_err = unsafe { GetLastError() };
                    return Err(BridgeError::Win32 {
                        api: "WaitNamedPipeW",
                        code: wait_err,
                    });
                }
            }
        }

        /// Perform mutual HMAC-SHA256 server-identity verification.
        pub fn client_handshake(&self, auth_key: &[u8; 32]) -> Result<(), BridgeError> {
            let mut r = ClientIoAdapter(self);
            let mut w = ClientIoAdapter(self);
            client_handshake_io(&mut r, &mut w, auth_key)
        }

        /// Write a 4-byte big-endian length-prefixed JSON control message to the pipe.
        pub fn write_control_frame<T: Serialize>(&self, msg: &T) -> Result<(), BridgeError> {
            let mut w = ClientIoAdapter(self);
            write_control_frame(&mut w, msg)
        }

        /// Read a 4-byte big-endian length-prefixed JSON control message from the pipe.
        pub fn read_control_frame<T: for<'de> Deserialize<'de>>(
            &self,
        ) -> Result<Option<T>, BridgeError> {
            let mut r = ClientIoAdapter(self);
            read_control_frame(&mut r)
        }

        pub fn read_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
            if ev.0.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut ov: Overlapped = unsafe { zeroed() };
            ov.h_event = ev.0;

            let len = buf.len().min(u32::MAX as usize) as u32;
            let mut read: u32 = 0;
            // SAFETY: `buf` and `ov` stay valid until GetOverlappedResult finishes.
            let ok = unsafe { ReadFile(self.handle, buf.as_mut_ptr(), len, &mut read, &mut ov) };
            if ok != 0 {
                return Ok(read as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED {
                return Ok(0);
            }
            if err == ERROR_OPERATION_ABORTED {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "pipe read aborted",
                ));
            }
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            let res = unsafe { GetOverlappedResult(self.handle, &mut ov, &mut read, 1) };
            if res == 0 {
                let ov_err = unsafe { GetLastError() };
                if ov_err == ERROR_BROKEN_PIPE || ov_err == ERROR_PIPE_NOT_CONNECTED {
                    return Ok(0);
                }
                if ov_err == ERROR_OPERATION_ABORTED {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "pipe read aborted",
                    ));
                }
                return Err(io::Error::from_raw_os_error(ov_err as i32));
            }
            Ok(read as usize)
        }

        pub fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
            while !data.is_empty() {
                let ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                if ev.0.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let mut ov: Overlapped = unsafe { zeroed() };
                ov.h_event = ev.0;

                let len = data.len().min(u32::MAX as usize) as u32;
                let mut written: u32 = 0;
                // SAFETY: `data` and `ov` stay valid until GetOverlappedResult finishes.
                let ok =
                    unsafe { WriteFile(self.handle, data.as_ptr(), len, &mut written, &mut ov) };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_OPERATION_ABORTED {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "pipe write aborted",
                        ));
                    }
                    if err != ERROR_IO_PENDING {
                        return Err(io::Error::from_raw_os_error(err as i32));
                    }
                    let res = unsafe { GetOverlappedResult(self.handle, &mut ov, &mut written, 1) };
                    if res == 0 {
                        let ov_err = unsafe { GetLastError() };
                        if ov_err == ERROR_OPERATION_ABORTED {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "pipe write aborted",
                            ));
                        }
                        return Err(io::Error::from_raw_os_error(ov_err as i32));
                    }
                }
                if written == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Named Pipe WriteFile wrote 0 bytes",
                    ));
                }
                data = &data[written as usize..];
            }
            Ok(())
        }

        pub fn cancel_io(&self) {
            unsafe {
                let _ = CancelIoEx(self.handle, null());
            }
        }
    }

    struct ClientIoAdapter<'a>(&'a BridgePipeClient);

    impl Read for ClientIoAdapter<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read_chunk(buf)
        }
    }

    impl Write for ClientIoAdapter<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write_all(buf)?;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            // Unbuffered overlapped WriteFile already submits directly to the kernel pipe buffer.
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use win_imp::{BridgePipeClient, read_stdin_chunk, set_stdio_binary_mode, write_stdout_all};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_remote_smb_pipe_paths() {
        assert!(validate_local_pipe_path(r"\\.\pipe\Berth\S-1-5-21-1-2-3-1001").is_ok());
        assert!(validate_local_pipe_path(r"\\.\pipe\Berth-Selftest-1234").is_ok());

        assert!(validate_local_pipe_path(r"\\evil-host\pipe\Berth\test").is_err());
        assert!(validate_local_pipe_path(r"\\127.0.0.1\pipe\Berth\test").is_err());
        assert!(validate_local_pipe_path(r"\\.\pipe\").is_err());
        assert!(validate_local_pipe_path(r"\\.\pipe\Berth\..\foo").is_err());
    }

    #[test]
    fn hmac_and_hex_key_codec_match_rfc4231() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            encode_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let key = generate_random_32();
        let hex = encode_hex(&key);
        assert_eq!(decode_hex_32(&format!("  {hex}\r\n")).unwrap(), key);
        assert!(decode_hex_32("deadbeef").is_err());
        assert!(ct_eq(&key, &key));
    }

    #[test]
    fn client_handshake_verifies_server_and_fails_on_tampered_mac() {
        let key = generate_random_32();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hello = [0u8; 40];
            s.read_exact(&mut hello).unwrap();
            assert_eq!(&hello[..8], &AUTH_MAGIC);
            let mut client_nonce = [0u8; 32];
            client_nonce.copy_from_slice(&hello[8..40]);

            let server_nonce = generate_random_32();
            let server_mac =
                compute_handshake_mac(&key, SERVER_DOMAIN_SEP, &client_nonce, &server_nonce);
            let mut reply = [0u8; 64];
            reply[..32].copy_from_slice(&server_nonce);
            reply[32..64].copy_from_slice(&server_mac);
            s.write_all(&reply).unwrap();

            let mut client_mac = [0u8; 32];
            s.read_exact(&mut client_mac).unwrap();
            let expected =
                compute_handshake_mac(&key, CLIENT_DOMAIN_SEP, &client_nonce, &server_nonce);
            assert!(ct_eq(&client_mac, &expected));
        });

        let mut c = std::net::TcpStream::connect(addr).unwrap();
        let mut c_clone = c.try_clone().unwrap();
        client_handshake_io(&mut c, &mut c_clone, &key).unwrap();
        srv.join().unwrap();

        // Tampered server MAC must be rejected immediately.
        let bad_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let bad_srv = std::thread::spawn(move || {
            let (mut s, _) = bad_listener.accept().unwrap();
            let mut hello = [0u8; 40];
            s.read_exact(&mut hello).unwrap();
            s.write_all(&[0xAAu8; 64]).unwrap();
        });
        let mut c2 = std::net::TcpStream::connect(bad_addr).unwrap();
        let mut c2_clone = c2.try_clone().unwrap();
        assert!(client_handshake_io(&mut c2, &mut c2_clone, &key).is_err());
        bad_srv.join().unwrap();
    }

    #[test]
    fn control_frame_codec_matches_vmhost_be32_json_framing() {
        let req = PingRequest {
            op: "ping".into(),
            nonce: "0123456789abcdef".into(),
        };
        let mut wire = Vec::new();
        write_control_frame(&mut wire, &req).unwrap();
        let len = u32::from_be_bytes(wire[0..4].try_into().unwrap()) as usize;
        assert_eq!(len, wire.len() - 4);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&wire[4..]).unwrap(),
            serde_json::json!({"op": "ping", "nonce": "0123456789abcdef"})
        );

        let mut cursor = io::Cursor::new(wire);
        let decoded: PingRequest = read_control_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, req);
        assert_eq!(
            read_control_frame::<_, PingRequest>(&mut cursor).unwrap(),
            None
        );

        let pong = PongResponse {
            status: "pong".into(),
            nonce: "0123456789abcdef".into(),
            owner_sid: "S-1-5-21-1-2-3-1001".into(),
            caller_sid: "S-1-5-21-1-2-3-1001".into(),
            pipe: r"\\.\pipe\Berth\S-1-5-21-1-2-3-1001".into(),
            auth_verified: true,
        };
        let mut resp_wire = Vec::new();
        write_control_frame(&mut resp_wire, &pong).unwrap();
        let mut resp_cursor = io::Cursor::new(resp_wire);
        let decoded_pong: PongResponse = read_control_frame(&mut resp_cursor).unwrap().unwrap();
        assert_eq!(decoded_pong, pong);

        // Zero-length and oversized frames must be rejected.
        let mut zero = io::Cursor::new(0u32.to_be_bytes().to_vec());
        assert!(read_control_frame::<_, PongResponse>(&mut zero).is_err());
        let mut huge = io::Cursor::new(
            ((MAX_CONTROL_FRAME_BYTES as u32) + 1)
                .to_be_bytes()
                .to_vec(),
        );
        assert!(read_control_frame::<_, PongResponse>(&mut huge).is_err());
    }
}
