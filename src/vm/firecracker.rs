//! Linux KVM Firecracker Micro-VM backend (`FirecrackerBackend`).
//!
//! Enforces:
//! - Fail-closed `/dev/kvm` availability + R/W permission check and `firecracker`
//!   binary detection with actionable remediation.
//! - 3-layer block layout: Layer 1 RO EROFS (`base`), Layer 2 RO EROFS (`agents`),
//!   optional separate dm-verity sidecars (RO), and Layer 3 RW sparse `home.img`.
//! - `virtio-vsock` host<->guest byte transport + `virtio-balloon` with
//!   `free_page_reporting: true`.
//! - **ZERO `virtio-net` NICs** (hardware-enforced network absence; all guest
//!   traffic traverses `tun0` -> `ChannelKind::NetFrame` -> host `smoltcp`).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, Read};
#[cfg(unix)]
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::vm::backend::{
    AccountVmSpec, HostVmCapabilities, MemoryPolicy, ShutdownOutcome, VmBackend, VmError, VmHandle,
    build_verity_kernel_cmdline,
};
use crate::vm::transport::GuestTransport;

const BACKEND_NAME: &str = "firecracker";
const DEFAULT_KVM_PATH: &str = "/dev/kvm";
const DEFAULT_VSOCK_CID: u32 = 3;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
#[cfg(unix)]
const MAX_VSOCK_GREETING_BYTES: usize = 256;

/// Configuration for [`FirecrackerBackend`] (overrideable for isolated tests).
#[derive(Debug, Clone)]
pub struct FirecrackerConfig {
    pub kvm_device_path: PathBuf,
    pub firecracker_bin: Option<PathBuf>,
    pub jailer_bin: Option<PathBuf>,
    pub require_jailer: bool,
    pub api_ready_timeout: Duration,
}

impl Default for FirecrackerConfig {
    fn default() -> Self {
        Self {
            kvm_device_path: PathBuf::from(DEFAULT_KVM_PATH),
            firecracker_bin: None,
            jailer_bin: None,
            require_jailer: false,
            api_ready_timeout: Duration::from_secs(5),
        }
    }
}

/// Firecracker `PUT /boot-source` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerBootSource {
    pub kernel_image_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<String>,
    pub boot_args: String,
}

/// Firecracker `PUT /drives/{drive_id}` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerDrive {
    pub drive_id: String,
    pub path_on_host: String,
    pub is_root_device: bool,
    pub is_read_only: bool,
}

/// Firecracker `PUT /machine-config` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerMachineConfig {
    pub vcpu_count: u32,
    pub mem_size_mib: u64,
    pub smt: bool,
    pub track_dirty_pages: bool,
}

/// Firecracker `PUT /vsock` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerVsock {
    pub guest_cid: u32,
    pub uds_path: String,
}

/// Firecracker `PUT /balloon` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerBalloon {
    pub amount_mib: u64,
    pub deflate_on_oom: bool,
    pub stats_polling_interval_s: u32,
    pub free_page_reporting: bool,
}

/// Firecracker `PATCH /balloon` runtime memory adjustment payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerBalloonPatch {
    pub amount_mib: u64,
}

/// Firecracker `PUT /actions` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerAction {
    pub action_type: String,
}

/// Complete, ordered Firecracker REST API boot configuration plan.
///
/// Intentionally omits any `network-interfaces` configuration (ZERO `virtio-net`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerVmPlan {
    pub api_socket_path: PathBuf,
    pub vsock_uds_path: PathBuf,
    pub boot_source: FirecrackerBootSource,
    pub drives: Vec<FirecrackerDrive>,
    pub machine_config: FirecrackerMachineConfig,
    pub vsock: FirecrackerVsock,
    pub balloon: Option<FirecrackerBalloon>,
}

impl FirecrackerVmPlan {
    /// Produces the exact ordered sequence of `(method, path, json_body)` REST calls
    /// needed to configure and boot the Firecracker Micro-VM.
    pub fn api_calls(&self) -> Result<Vec<(&'static str, String, serde_json::Value)>, VmError> {
        let mut calls = Vec::new();
        calls.push((
            "PUT",
            "/boot-source".to_string(),
            serde_json::to_value(&self.boot_source)
                .map_err(|e| VmError::InvalidConfig(e.to_string()))?,
        ));
        for drive in &self.drives {
            calls.push((
                "PUT",
                format!("/drives/{}", drive.drive_id),
                serde_json::to_value(drive).map_err(|e| VmError::InvalidConfig(e.to_string()))?,
            ));
        }
        calls.push((
            "PUT",
            "/machine-config".to_string(),
            serde_json::to_value(&self.machine_config)
                .map_err(|e| VmError::InvalidConfig(e.to_string()))?,
        ));
        calls.push((
            "PUT",
            "/vsock".to_string(),
            serde_json::to_value(&self.vsock).map_err(|e| VmError::InvalidConfig(e.to_string()))?,
        ));
        if let Some(ref balloon) = self.balloon {
            calls.push((
                "PUT",
                "/balloon".to_string(),
                serde_json::to_value(balloon).map_err(|e| VmError::InvalidConfig(e.to_string()))?,
            ));
        }
        calls.push((
            "PUT",
            "/actions".to_string(),
            serde_json::to_value(FirecrackerAction {
                action_type: "InstanceStart".to_string(),
            })
            .map_err(|e| VmError::InvalidConfig(e.to_string()))?,
        ));
        Ok(calls)
    }
}

/// Builds a validated [`FirecrackerVmPlan`] from an [`AccountVmSpec`].
pub fn build_firecracker_plan(spec: &AccountVmSpec) -> Result<FirecrackerVmPlan, VmError> {
    spec.validate()?;

    let api_socket_path = spec.runtime_dir.join(format!("{}-api.sock", spec.vm_id));
    let vsock_uds_path = spec.runtime_dir.join(format!("{}-vsock.sock", spec.vm_id));

    let default_cmdline = match (
        spec.layers.effective_base_fs_format(),
        spec.layers.base_writable,
    ) {
        ("ext4", true) => {
            "console=ttyS0 quiet reboot=k panic=1 pci=off root=/dev/vda rootfstype=ext4 rw"
        }
        ("ext4", false) => {
            "console=ttyS0 quiet reboot=k panic=1 pci=off root=/dev/vda rootfstype=ext4 ro"
        }
        _ => {
            "console=ttyS0 quiet reboot=k panic=1 pci=off root=/dev/vda rootfstype=erofs ro init=/sbin/init"
        }
    };
    let boot_args = build_verity_kernel_cmdline(&spec.layers, default_cmdline);

    let boot_source = FirecrackerBootSource {
        kernel_image_path: spec.layers.kernel_path.to_string_lossy().into_owned(),
        initrd_path: spec
            .layers
            .initrd_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        boot_args,
    };

    let mut drives = vec![FirecrackerDrive {
        drive_id: "layer1_base".to_string(),
        path_on_host: spec.layers.base_layer_path.to_string_lossy().into_owned(),
        is_root_device: true,
        is_read_only: !spec.layers.base_writable,
    }];
    if let Some(ref verity_path) = spec.layers.base_verity_path {
        drives.push(FirecrackerDrive {
            drive_id: "layer1_base_verity".to_string(),
            path_on_host: verity_path.to_string_lossy().into_owned(),
            is_root_device: false,
            is_read_only: true,
        });
    }
    drives.push(FirecrackerDrive {
        drive_id: "layer2_agents".to_string(),
        path_on_host: spec.layers.agents_layer_path.to_string_lossy().into_owned(),
        is_root_device: false,
        is_read_only: true,
    });
    if let Some(ref verity_path) = spec.layers.agents_verity_path {
        drives.push(FirecrackerDrive {
            drive_id: "layer2_agents_verity".to_string(),
            path_on_host: verity_path.to_string_lossy().into_owned(),
            is_root_device: false,
            is_read_only: true,
        });
    }
    drives.push(FirecrackerDrive {
        drive_id: "layer3_home".to_string(),
        path_on_host: spec.layers.home_disk_path.to_string_lossy().into_owned(),
        is_root_device: false,
        is_read_only: false,
    });

    let machine_config = FirecrackerMachineConfig {
        vcpu_count: spec.memory.vcpu_count,
        mem_size_mib: spec.memory.initial_mib,
        smt: false,
        track_dirty_pages: false,
    };

    let vsock = FirecrackerVsock {
        guest_cid: spec.vsock_cid.unwrap_or(DEFAULT_VSOCK_CID),
        uds_path: vsock_uds_path.to_string_lossy().into_owned(),
    };

    let balloon = if spec.memory.balloon_enabled {
        Some(FirecrackerBalloon {
            amount_mib: spec.memory.reclaim_target_mib.unwrap_or(0),
            deflate_on_oom: spec.memory.deflate_on_oom,
            stats_polling_interval_s: 5,
            free_page_reporting: spec.memory.free_page_reporting,
        })
    } else {
        None
    };

    Ok(FirecrackerVmPlan {
        api_socket_path,
        vsock_uds_path,
        boot_source,
        drives,
        machine_config,
        vsock,
        balloon,
    })
}

/// Formats an HTTP/1.1 request targeting Firecracker's local UNIX API socket.
pub fn format_firecracker_http_request(
    method: &str,
    path: &str,
    body: &serde_json::Value,
) -> Result<Vec<u8>, VmError> {
    let body_bytes = serde_json::to_vec(body).map_err(|e| VmError::InvalidConfig(e.to_string()))?;
    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(&body_bytes);
    Ok(out)
}

/// Parses an HTTP/1.1 response status code and body from an in-memory buffer.
pub fn parse_firecracker_http_response(raw: &[u8]) -> Result<(u16, String), VmError> {
    let text = String::from_utf8_lossy(raw);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: format!("malformed Firecracker HTTP response: {text}"),
        });
    };
    let status_line = head.lines().next().unwrap_or_default();
    let code = parse_http_status_code(status_line)?;
    Ok((code, body.to_string()))
}

fn parse_http_status_code(status_line: &str) -> Result<u16, VmError> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: format!("unsupported HTTP status line '{status_line}'"),
        });
    }
    parts
        .next()
        .and_then(|tok| tok.parse::<u16>().ok())
        .ok_or_else(|| VmError::Backend {
            backend: BACKEND_NAME,
            message: format!("unable to parse HTTP status line '{status_line}'"),
        })
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_len: usize) -> Result<Vec<u8>, VmError> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(line);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line.len() + take > max_len {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!("HTTP line exceeded maximum length of {max_len} bytes"),
                });
            }
            line.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(line);
        }
        let take = available.len();
        if line.len() + take > max_len {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("HTTP line exceeded maximum length of {max_len} bytes"),
            });
        }
        line.extend_from_slice(available);
        reader.consume(take);
    }
}

/// Reads and frames a single HTTP/1.1 response from Firecracker's local API socket
/// without waiting for socket EOF on keep-alive or bodyless responses.
pub fn read_firecracker_http_response<R: BufRead>(
    reader: &mut R,
    method: &str,
) -> Result<(u16, String), VmError> {
    let mut total_header_bytes = 0usize;
    let status_raw = read_bounded_line(reader, MAX_HTTP_HEADER_BYTES)?;
    if status_raw.is_empty() {
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: "Firecracker API socket closed before sending HTTP status line".into(),
        });
    }
    if !status_raw.ends_with(b"\r\n") {
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: "malformed Firecracker HTTP status line (missing CRLF)".into(),
        });
    }
    total_header_bytes += status_raw.len();
    let status_line = String::from_utf8_lossy(&status_raw[..status_raw.len() - 2]);
    let status = parse_http_status_code(&status_line)?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut connection_close = false;

    loop {
        let remaining = MAX_HTTP_HEADER_BYTES.saturating_sub(total_header_bytes);
        if remaining == 0 {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("Firecracker HTTP headers exceeded {MAX_HTTP_HEADER_BYTES} bytes"),
            });
        }
        let line_raw = read_bounded_line(reader, remaining)?;
        if line_raw.is_empty() {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: "unexpected EOF while reading Firecracker HTTP headers".into(),
            });
        }
        if !line_raw.ends_with(b"\r\n") {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: "malformed Firecracker HTTP header line (missing CRLF)".into(),
            });
        }
        total_header_bytes += line_raw.len();
        if line_raw == b"\r\n" {
            break;
        }

        let header_str = String::from_utf8_lossy(&line_raw[..line_raw.len() - 2]);
        let Some((name, value)) = header_str.split_once(':') else {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("malformed Firecracker HTTP header: '{header_str}'"),
            });
        };
        let name = name.trim();
        let value = value.trim();

        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value.parse::<usize>().map_err(|e| VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("invalid Content-Length header '{value}': {e}"),
            })?;
            if parsed > MAX_HTTP_BODY_BYTES {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!(
                        "Firecracker HTTP Content-Length {parsed} exceeds max {MAX_HTTP_BODY_BYTES}"
                    ),
                });
            }
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!("conflicting Content-Length headers ({prev} vs {parsed})"),
                });
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
        } else if name.eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        {
            connection_close = true;
        }
    }

    // Bodyless HTTP/1.1 statuses return immediately without reading a body or waiting for EOF.
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Ok((status, String::new()));
    }

    let body = if is_chunked {
        read_chunked_http_body(reader)?
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        buf
    } else if connection_close {
        let mut buf = Vec::new();
        reader
            .take((MAX_HTTP_BODY_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_HTTP_BODY_BYTES {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("Firecracker HTTP body exceeded {MAX_HTTP_BODY_BYTES} bytes"),
            });
        }
        buf
    } else {
        return Err(VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "Firecracker HTTP {status} response missing Content-Length, chunked Transfer-Encoding, or Connection: close framing"
            ),
        });
    };

    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

fn read_chunked_http_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, VmError> {
    let mut body = Vec::new();
    loop {
        let size_line_raw = read_bounded_line(reader, 1024)?;
        if !size_line_raw.ends_with(b"\r\n") {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: "malformed chunked size line (missing CRLF)".into(),
            });
        }
        let size_str = String::from_utf8_lossy(&size_line_raw[..size_line_raw.len() - 2]);
        let hex_part = size_str.split(';').next().unwrap_or_default().trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|e| VmError::Backend {
            backend: BACKEND_NAME,
            message: format!("invalid HTTP chunk size '{hex_part}': {e}"),
        })?;

        if chunk_len == 0 {
            // Drain optional trailer headers until terminating CRLF.
            let mut trailer_bytes = 0usize;
            loop {
                let remaining = MAX_HTTP_HEADER_BYTES.saturating_sub(trailer_bytes);
                if remaining == 0 {
                    return Err(VmError::Backend {
                        backend: BACKEND_NAME,
                        message: "chunked HTTP trailers exceeded header limit".into(),
                    });
                }
                let trailer = read_bounded_line(reader, remaining)?;
                if !trailer.ends_with(b"\r\n") {
                    return Err(VmError::Backend {
                        backend: BACKEND_NAME,
                        message: "malformed chunked HTTP trailer (missing CRLF)".into(),
                    });
                }
                trailer_bytes += trailer.len();
                if trailer == b"\r\n" {
                    break;
                }
            }
            return Ok(body);
        }

        if body.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!(
                    "chunked Firecracker HTTP body exceeded {MAX_HTTP_BODY_BYTES} bytes"
                ),
            });
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        reader.read_exact(&mut body[start..])?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: "malformed HTTP chunk terminator (expected CRLF)".into(),
            });
        }
    }
}

#[cfg(unix)]
struct PrependStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

#[cfg(unix)]
impl<S> PrependStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

#[cfg(unix)]
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrependStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            if self.offset == self.prefix.len() {
                self.prefix.clear();
                self.prefix.shrink_to_fit();
                self.offset = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

#[cfg(unix)]
impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrependStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ManagedFirecrackerVm {
    handle: VmHandle,
    api_socket_path: PathBuf,
    vsock_uds_path: PathBuf,
    child: Option<Child>,
}

/// Linux KVM Firecracker Micro-VM backend.
pub struct FirecrackerBackend {
    config: FirecrackerConfig,
    vms: Mutex<HashMap<String, ManagedFirecrackerVm>>,
}

impl FirecrackerBackend {
    pub fn new(config: FirecrackerConfig) -> Self {
        Self {
            config,
            vms: Mutex::new(HashMap::new()),
        }
    }

    fn resolve_binary(
        &self,
        override_path: &Option<PathBuf>,
        default_name: &str,
    ) -> Option<PathBuf> {
        if let Some(path) = override_path {
            return path.is_file().then(|| path.clone());
        }
        which::which(default_name).ok()
    }

    fn check_kvm_access(&self) -> (bool, String) {
        let kvm = &self.config.kvm_device_path;
        if !kvm.exists() {
            return (
                false,
                format!(
                    "{} does not exist (enable nested virtualization / KVM kernel module)",
                    kvm.display()
                ),
            );
        }
        match OpenOptions::new().read(true).write(true).open(kvm) {
            Ok(_) => (true, format!("{} readable and writable", kvm.display())),
            Err(err) => (
                false,
                format!(
                    "{} is not accessible for read+write ({err}); add current user to the 'kvm' group",
                    kvm.display()
                ),
            ),
        }
    }

    #[cfg(unix)]
    pub fn send_api_request(
        socket_path: &Path,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<(u16, String), VmError> {
        use std::os::unix::net::UnixStream;

        let req_bytes = format_firecracker_http_request(method, path, body)?;
        let mut stream = UnixStream::connect(socket_path).map_err(|e| VmError::Backend {
            backend: BACKEND_NAME,
            message: format!(
                "connect Firecracker API socket {}: {e}",
                socket_path.display()
            ),
        })?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
        stream.write_all(&req_bytes)?;
        stream.flush()?;

        let mut reader = BufReader::new(&mut stream);
        let (status, resp_body) = read_firecracker_http_response(&mut reader, method)?;
        if !(200..300).contains(&status) {
            return Err(VmError::Backend {
                backend: BACKEND_NAME,
                message: format!(
                    "Firecracker API {method} {path} returned HTTP {status}: {resp_body}"
                ),
            });
        }
        Ok((status, resp_body))
    }

    #[cfg(not(unix))]
    pub fn send_api_request(
        _socket_path: &Path,
        _method: &str,
        _path: &str,
        _body: &serde_json::Value,
    ) -> Result<(u16, String), VmError> {
        Err(VmError::HostUnsupported {
            backend: BACKEND_NAME,
            reason: "Firecracker UNIX API socket is only supported on Linux".into(),
        })
    }
    /// Opens a Firecracker host-initiated vsock UDS `GuestTransport` directly from `handle`.
    pub fn open_transport_uds(handle: &VmHandle) -> Result<GuestTransport, VmError> {
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream as StdUnixStream;

            if tokio::runtime::Handle::try_current().is_err() {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: "tokio runtime is required to open GuestTransport".into(),
                });
            }

            let uds_path = PathBuf::from(&handle.control_endpoint);
            let mut std_stream =
                StdUnixStream::connect(&uds_path).map_err(|e| VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!("connect Firecracker vsock UDS {}: {e}", uds_path.display()),
                })?;
            std_stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .ok();
            std_stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .ok();

            // Firecracker host-initiated vsock UDS protocol:
            // Host sends "CONNECT <guest_port>\n", Firecracker replies "OK <host_port>\n".
            writeln!(std_stream, "CONNECT {}", handle.vsock_port)?;
            std_stream.flush()?;

            let mut reader = BufReader::new(std_stream);
            let line_raw = read_bounded_line(&mut reader, MAX_VSOCK_GREETING_BYTES)?;
            if !line_raw.ends_with(b"\n") {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!(
                        "Firecracker vsock CONNECT {} closed before greeting newline",
                        handle.vsock_port
                    ),
                });
            }
            let line = String::from_utf8_lossy(&line_raw);
            if !line.starts_with("OK ") {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!(
                        "Firecracker vsock CONNECT {} rejected: '{}'",
                        handle.vsock_port,
                        line.trim()
                    ),
                });
            }

            // Preserve any prefetched bytes already buffered past "OK <port>\n" so the
            // first berth-protocol StreamMux frame is never truncated or corrupted.
            let prefetched = reader.buffer().to_vec();
            let std_stream = reader.into_inner();
            std_stream.set_read_timeout(None).ok();
            std_stream.set_write_timeout(None).ok();
            std_stream.set_nonblocking(true)?;
            let tokio_stream = tokio::net::UnixStream::from_std(std_stream)?;
            let framed_stream = PrependStream::new(prefetched, tokio_stream);
            Ok(GuestTransport::new(berth_protocol::StreamMux::new_client(
                framed_stream,
            )))
        }
        #[cfg(not(unix))]
        {
            let _ = handle;
            Err(VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: "Firecracker vsock UDS transport is only supported on Linux".into(),
            })
        }
    }
}

impl VmBackend for FirecrackerBackend {
    fn name(&self) -> &'static str {
        BACKEND_NAME
    }

    fn is_vm_alive(&self, handle: &VmHandle) -> Option<bool> {
        let mut guard = self.vms.lock().expect("firecracker vms lock poisoned");
        let Some(entry) = guard.get_mut(&handle.vm_id) else {
            return Some(false);
        };
        if let Some(ref mut child) = entry.child {
            match child.try_wait() {
                Ok(None) => Some(true),
                Ok(Some(_)) => {
                    guard.remove(&handle.vm_id);
                    Some(false)
                }
                // Fail closed: indeterminate `try_wait` error must NOT be treated as exit.
                Err(_) => Some(true),
            }
        } else {
            Some(entry.api_socket_path.exists())
        }
    }

    fn probe_host(&self) -> HostVmCapabilities {
        let mut details = Vec::new();
        let mut remediation_steps = Vec::new();

        if !cfg!(target_os = "linux") {
            return HostVmCapabilities {
                backend_name: BACKEND_NAME,
                available: false,
                platform: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                kvm_available: false,
                hcs_available: false,
                apple_vz_available: false,
                is_wsl2: false,
                details: vec!["Firecracker requires a Linux KVM host".into()],
                remediation: Some(
                    "Use HcsBackend on Windows/WSL2 or AppleVzBackend on Apple Silicon macOS."
                        .into(),
                ),
            };
        }

        let (kvm_ok, kvm_msg) = self.check_kvm_access();
        details.push(kvm_msg.clone());
        if !kvm_ok {
            remediation_steps.push(kvm_msg);
        }

        let fc_bin = self.resolve_binary(&self.config.firecracker_bin, "firecracker");
        let fc_ok = fc_bin.is_some();
        if let Some(ref p) = fc_bin {
            details.push(format!("firecracker binary found: {}", p.display()));
        } else {
            let msg =
                "firecracker binary not found in PATH (install Firecracker >= 1.7)".to_string();
            details.push(msg.clone());
            remediation_steps.push(msg);
        }

        let jailer_bin = self.resolve_binary(&self.config.jailer_bin, "jailer");
        let jailer_ok = jailer_bin.is_some();
        if let Some(ref p) = jailer_bin {
            details.push(format!("jailer binary found: {}", p.display()));
        } else if self.config.require_jailer {
            let msg = "jailer binary required by configuration but not found in PATH".to_string();
            details.push(msg.clone());
            remediation_steps.push(msg);
        } else {
            details.push("jailer binary not found (optional when require_jailer=false)".into());
        }

        let available = kvm_ok && fc_ok && (!self.config.require_jailer || jailer_ok);
        HostVmCapabilities {
            backend_name: BACKEND_NAME,
            available,
            platform: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            kvm_available: kvm_ok,
            hcs_available: false,
            apple_vz_available: false,
            is_wsl2: crate::vm::backend::detect_wsl2(),
            details,
            remediation: if remediation_steps.is_empty() {
                None
            } else {
                Some(remediation_steps.join("; "))
            },
        }
    }

    fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
        let caps = self.probe_host();
        if !caps.available {
            return Err(VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: caps
                    .remediation
                    .unwrap_or_else(|| "KVM or firecracker binary unavailable".into()),
            });
        }

        let plan = build_firecracker_plan(spec)?;
        {
            let mut guard = self.vms.lock().expect("firecracker vms lock poisoned");
            if let Some(existing) = guard.get_mut(&spec.vm_id) {
                let still_alive = existing
                    .child
                    .as_mut()
                    .is_none_or(|c| matches!(c.try_wait(), Ok(None)));
                if still_alive && existing.api_socket_path.exists() {
                    return Ok(existing.handle.clone());
                }
                guard.remove(&spec.vm_id);
            }
        }

        fs::create_dir_all(&spec.runtime_dir)?;
        // Never unlink an API socket actively served by a surviving/untracked Firecracker child!
        #[cfg(unix)]
        if plan.api_socket_path.exists()
            && std::os::unix::net::UnixStream::connect(&plan.api_socket_path).is_ok()
        {
            return Err(VmError::LockConflict(format!(
                "Firecracker API socket '{}' is already served by a live process; refusing to unlink or boot duplicate VM '{}'",
                plan.api_socket_path.display(),
                spec.vm_id
            )));
        }
        let _ = fs::remove_file(&plan.api_socket_path);
        let _ = fs::remove_file(&plan.vsock_uds_path);

        let fc_bin = self
            .resolve_binary(&self.config.firecracker_bin, "firecracker")
            .ok_or_else(|| VmError::HostUnsupported {
                backend: BACKEND_NAME,
                reason: "firecracker binary not found".into(),
            })?;

        let mut child = Command::new(&fc_bin)
            .arg("--api-sock")
            .arg(&plan.api_socket_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| VmError::Backend {
                backend: BACKEND_NAME,
                message: format!("spawn {}: {e}", fc_bin.display()),
            })?;

        let deadline = Instant::now() + self.config.api_ready_timeout;
        while !plan.api_socket_path.exists() {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(VmError::Backend {
                    backend: BACKEND_NAME,
                    message: format!("firecracker exited before opening API socket: {status}"),
                });
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VmError::Timeout(format!(
                    "timed out waiting for Firecracker API socket {}",
                    plan.api_socket_path.display()
                )));
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        for (method, path, body) in plan.api_calls()? {
            if let Err(err) = Self::send_api_request(&plan.api_socket_path, method, &path, &body) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&plan.api_socket_path);
                let _ = fs::remove_file(&plan.vsock_uds_path);
                return Err(err);
            }
        }

        let pid = child.id();
        let runtime_id = format!("fc-pid-{pid}-{}", uuid::Uuid::new_v4().simple());
        let handle = VmHandle {
            vm_id: spec.vm_id.clone(),
            account_key: spec.account_key.clone(),
            backend_name: BACKEND_NAME.to_string(),
            generation_id: spec.generation_id.clone(),
            runtime_id,
            control_endpoint: plan.vsock_uds_path.to_string_lossy().into_owned(),
            vsock_cid: Some(plan.vsock.guest_cid),
            vsock_port: spec.vsock_port,
            pid: Some(pid),
            created_at_unix: Utc::now().timestamp(),
        };

        self.vms
            .lock()
            .expect("firecracker vms lock poisoned")
            .insert(
                spec.vm_id.clone(),
                ManagedFirecrackerVm {
                    handle: handle.clone(),
                    api_socket_path: plan.api_socket_path,
                    vsock_uds_path: plan.vsock_uds_path,
                    child: Some(child),
                },
            );
        Ok(handle)
    }

    fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
        Self::open_transport_uds(handle)
    }

    fn configure_memory(&self, handle: &VmHandle, policy: &MemoryPolicy) -> Result<(), VmError> {
        policy.validate()?;
        let api_sock = {
            let guard = self.vms.lock().expect("firecracker vms lock poisoned");
            guard
                .get(&handle.vm_id)
                .map(|m| m.api_socket_path.clone())
                .ok_or_else(|| VmError::VmNotFound {
                    vm_id: handle.vm_id.clone(),
                })?
        };
        let patch = FirecrackerBalloonPatch {
            amount_mib: policy.reclaim_target_mib.unwrap_or(0),
        };
        let body =
            serde_json::to_value(&patch).map_err(|e| VmError::InvalidConfig(e.to_string()))?;
        Self::send_api_request(&api_sock, "PATCH", "/balloon", &body)?;
        Ok(())
    }

    fn shutdown_graceful(
        &self,
        handle: &VmHandle,
        fstrim: bool,
        grace: Duration,
    ) -> Result<(), VmError> {
        self.shutdown_graceful_outcome_for_owner(handle, fstrim, grace, None)
            .map(|_| ())
    }

    fn shutdown_graceful_outcome_for_owner(
        &self,
        handle: &VmHandle,
        _fstrim: bool,
        grace: Duration,
        _session_owner_token: Option<&str>,
    ) -> Result<ShutdownOutcome, VmError> {
        // Keep the entry in `self.vms` until `child.wait()` confirms exit so
        // concurrent `is_vm_alive` probes never mistake an exiting hypervisor
        // for dead and release `<home>.lock` prematurely.
        let extracted = {
            let mut guard = self.vms.lock().expect("firecracker vms lock poisoned");
            if let Some(m) = guard.get(&handle.vm_id)
                && !handle.runtime_id.trim().is_empty()
                && m.handle.runtime_id != handle.runtime_id
            {
                return Err(VmError::LockConflict(format!(
                    "VM '{}' runtime_id mismatch (expected '{}', live '{}'); refusing to stop replacement VM",
                    handle.vm_id, handle.runtime_id, m.handle.runtime_id
                )));
            }
            guard.get_mut(&handle.vm_id).map(|m| {
                (
                    m.child.take(),
                    m.api_socket_path.clone(),
                    m.vsock_uds_path.clone(),
                )
            })
        };

        // Fail-closed default: ONLY report `Graceful` when we actually owned
        // the hypervisor child process and observed a clean zero exit status
        // (`status.success()`) within the grace window.
        let mut outcome = ShutdownOutcome::Forced;
        if let Some((mut child_opt, api_socket_path, vsock_uds_path)) = extracted {
            if api_socket_path.exists() {
                let body = serde_json::to_value(FirecrackerAction {
                    action_type: "SendCtrlAltDel".to_string(),
                })
                .map_err(|e| VmError::InvalidConfig(e.to_string()))?;
                let _ = Self::send_api_request(&api_socket_path, "PUT", "/actions", &body);
            }

            if let Some(mut child) = child_opt.take() {
                let mut exited = false;
                let deadline = Instant::now() + grace;
                while Instant::now() < deadline {
                    if let Ok(Some(status)) = child.try_wait() {
                        exited = true;
                        if status.success() {
                            outcome = ShutdownOutcome::Graceful;
                        }
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                if !exited {
                    outcome = ShutdownOutcome::Forced;
                    if let Err(err) = child.kill()
                        && err.kind() != std::io::ErrorKind::InvalidInput
                    {
                        if let Some(m) = self
                            .vms
                            .lock()
                            .expect("firecracker vms lock poisoned")
                            .get_mut(&handle.vm_id)
                        {
                            m.child = Some(child);
                        }
                        return Err(VmError::Backend {
                            backend: BACKEND_NAME,
                            message: format!("failed killing Firecracker child: {err}"),
                        });
                    }
                    if let Err(err) = child.wait() {
                        if let Some(m) = self
                            .vms
                            .lock()
                            .expect("firecracker vms lock poisoned")
                            .get_mut(&handle.vm_id)
                        {
                            m.child = Some(child);
                        }
                        return Err(VmError::Backend {
                            backend: BACKEND_NAME,
                            message: format!("failed confirming Firecracker child exit: {err}"),
                        });
                    }
                }
            }
            let _ = fs::remove_file(&api_socket_path);
            let _ = fs::remove_file(&vsock_uds_path);
            self.vms
                .lock()
                .expect("firecracker vms lock poisoned")
                .remove(&handle.vm_id);
        }
        Ok(outcome)
    }

    fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
        let extracted = {
            let mut guard = self.vms.lock().expect("firecracker vms lock poisoned");
            if let Some(m) = guard.get(&handle.vm_id)
                && !handle.runtime_id.trim().is_empty()
                && m.handle.runtime_id != handle.runtime_id
            {
                return Err(VmError::LockConflict(format!(
                    "VM '{}' runtime_id mismatch (expected '{}', live '{}'); refusing to force-kill replacement VM",
                    handle.vm_id, handle.runtime_id, m.handle.runtime_id
                )));
            }
            guard.get_mut(&handle.vm_id).map(|m| {
                (
                    m.child.take(),
                    m.api_socket_path.clone(),
                    m.vsock_uds_path.clone(),
                )
            })
        };
        if let Some((mut child_opt, api_socket_path, vsock_uds_path)) = extracted {
            if let Some(mut child) = child_opt.take() {
                if !matches!(child.try_wait(), Ok(Some(_))) {
                    if let Err(err) = child.kill()
                        && err.kind() != std::io::ErrorKind::InvalidInput
                    {
                        if let Some(m) = self
                            .vms
                            .lock()
                            .expect("firecracker vms lock poisoned")
                            .get_mut(&handle.vm_id)
                        {
                            m.child = Some(child);
                        }
                        return Err(VmError::Backend {
                            backend: BACKEND_NAME,
                            message: format!("failed force-killing Firecracker child: {err}"),
                        });
                    }
                    if let Err(err) = child.wait() {
                        if let Some(m) = self
                            .vms
                            .lock()
                            .expect("firecracker vms lock poisoned")
                            .get_mut(&handle.vm_id)
                        {
                            m.child = Some(child);
                        }
                        return Err(VmError::Backend {
                            backend: BACKEND_NAME,
                            message: format!("failed confirming Firecracker child exit: {err}"),
                        });
                    }
                }
            }
            let _ = fs::remove_file(&api_socket_path);
            let _ = fs::remove_file(&vsock_uds_path);
            self.vms
                .lock()
                .expect("firecracker vms lock poisoned")
                .remove(&handle.vm_id);
        }
        Ok(())
    }
}
