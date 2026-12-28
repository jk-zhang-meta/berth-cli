//! Wire framing and packet codec for SFTP v3 and OpenSSH/vendor extensions.
//!
//! All wire integers are big-endian per `draft-ietf-secsh-filexfer-02`.
//! Handles are represented as opaque byte strings (`SftpHandle`) so both
//! authentic OpenSSH `sftp-server` (binary handles) and custom Rust servers
//! interoperate cleanly.

use std::collections::HashMap;
use std::io;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// SFTP protocol version negotiated with the remote server.
pub const SFTP_VERSION_3: u32 = 3;

/// Maximum per-request I/O chunk size for pipelined reads and writes (1 MiB).
pub const MAX_IO_CHUNK_BYTES: usize = 1024 * 1024;

/// Hard upper bound on a single SFTP packet frame (4 MiB) matching the workstation SFTP server.
pub const MAX_SFTP_PACKET_BYTES: usize = 4 * 1024 * 1024;

// Standard SFTP v3 packet type numbers.
pub const SSH_FXP_INIT: u8 = 1;
pub const SSH_FXP_VERSION: u8 = 2;
pub const SSH_FXP_OPEN: u8 = 3;
pub const SSH_FXP_CLOSE: u8 = 4;
pub const SSH_FXP_READ: u8 = 5;
pub const SSH_FXP_WRITE: u8 = 6;
pub const SSH_FXP_LSTAT: u8 = 7;
pub const SSH_FXP_FSTAT: u8 = 8;
pub const SSH_FXP_SETSTAT: u8 = 9;
pub const SSH_FXP_FSETSTAT: u8 = 10;
pub const SSH_FXP_OPENDIR: u8 = 11;
pub const SSH_FXP_READDIR: u8 = 12;
pub const SSH_FXP_REMOVE: u8 = 13;
pub const SSH_FXP_MKDIR: u8 = 14;
pub const SSH_FXP_RMDIR: u8 = 15;
pub const SSH_FXP_REALPATH: u8 = 16;
pub const SSH_FXP_STAT: u8 = 17;
pub const SSH_FXP_RENAME: u8 = 18;
pub const SSH_FXP_READLINK: u8 = 19;
pub const SSH_FXP_SYMLINK: u8 = 20;
pub const SSH_FXP_STATUS: u8 = 101;
pub const SSH_FXP_HANDLE: u8 = 102;
pub const SSH_FXP_DATA: u8 = 103;
pub const SSH_FXP_NAME: u8 = 104;
pub const SSH_FXP_ATTRS: u8 = 105;
pub const SSH_FXP_EXTENDED: u8 = 200;
pub const SSH_FXP_EXTENDED_REPLY: u8 = 201;

// SFTP v3 attribute presence flags.
pub const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
pub const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
pub const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
pub const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;
pub const SSH_FILEXFER_ATTR_EXTENDED: u32 = 0x8000_0000;

// SFTP v3 open pflags.
pub const SSH_FXF_READ: u32 = 0x0000_0001;
pub const SSH_FXF_WRITE: u32 = 0x0000_0002;
pub const SSH_FXF_APPEND: u32 = 0x0000_0004;
pub const SSH_FXF_CREAT: u32 = 0x0000_0008;
pub const SSH_FXF_TRUNC: u32 = 0x0000_0010;
pub const SSH_FXF_EXCL: u32 = 0x0000_0020;

// Vendor SFTP extension names (strictly standard OpenSSH / neutral wire names).
pub const EXT_POSIX_RENAME: &str = "posix-rename@openssh.com";
pub const EXT_HARDLINK: &str = "hardlink@openssh.com";
pub const EXT_FSYNC: &str = "fsync@openssh.com";
pub const EXT_STATVFS: &str = "statvfs@openssh.com";
pub const EXT_LIMITS: &str = "limits@openssh.com";
pub const EXT_READDIRPLUS: &str = "readdirplus@openssh.ext";
pub const EXT_NOTIFY_INVAL: &str = "notify-inval@openssh.ext";
pub const EXT_BARRIER_ACK: &str = "barrier-ack@openssh.ext";

/// Errors produced by SFTP wire codec, multiplexed transport, or remote server status.
#[derive(Debug, Error)]
pub enum SftpError {
    #[error("remote SFTP status {code:?}: {message}")]
    Status {
        code: SftpStatusCode,
        message: String,
    },
    #[error("SFTP protocol error: {0}")]
    Protocol(String),
    #[error("SFTP packet length {len} exceeds maximum {max}")]
    PacketTooLarge { len: usize, max: usize },
    #[error("SFTP transport closed")]
    TransportClosed,
    #[error("SFTP request timed out")]
    Timeout,
    #[error("SSH error: {0}")]
    Ssh(String),
    #[error("host key verification failed: {0}")]
    HostKeyMismatch(String),
    #[error("SSH authentication failed")]
    AuthFailed,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl SftpError {
    /// Maps an [`SftpError`] to a positive Linux `errno` value suitable for FUSE replies.
    #[must_use]
    pub fn to_errno(&self) -> i32 {
        match self {
            Self::Status { code, message } => code.to_errno_with_message(message),
            Self::Timeout => libc::ETIMEDOUT,
            Self::TransportClosed | Self::Ssh(_) | Self::HostKeyMismatch(_) | Self::AuthFailed => {
                libc::EIO
            }
            Self::Protocol(_) | Self::PacketTooLarge { .. } => libc::EPROTO,
            Self::Io(err) => err.raw_os_error().unwrap_or(libc::EIO),
        }
    }
}

/// SFTP v3 status codes (`SSH_FX_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum SftpStatusCode {
    Ok = 0,
    Eof = 1,
    NoSuchFile = 2,
    PermissionDenied = 3,
    Failure = 4,
    BadMessage = 5,
    NoConnection = 6,
    ConnectionLost = 7,
    OpUnsupported = 8,
    Unknown(u32),
}

impl SftpStatusCode {
    #[must_use]
    pub fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::Eof,
            2 => Self::NoSuchFile,
            3 => Self::PermissionDenied,
            4 => Self::Failure,
            5 => Self::BadMessage,
            6 => Self::NoConnection,
            7 => Self::ConnectionLost,
            8 => Self::OpUnsupported,
            other => Self::Unknown(other),
        }
    }

    #[must_use]
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Ok => 0,
            Self::Eof => 1,
            Self::NoSuchFile => 2,
            Self::PermissionDenied => 3,
            Self::Failure => 4,
            Self::BadMessage => 5,
            Self::NoConnection => 6,
            Self::ConnectionLost => 7,
            Self::OpUnsupported => 8,
            Self::Unknown(v) => v,
        }
    }

    /// Translates an SFTP v3 status code (plus optional POSIX hint in message) into Linux `errno`.
    #[must_use]
    pub fn to_errno_with_message(self, message: &str) -> i32 {
        let lower = message.to_ascii_lowercase();
        match self {
            Self::Ok | Self::Eof => 0,
            Self::NoSuchFile => libc::ENOENT,
            Self::PermissionDenied => {
                if lower.contains("read-only")
                    || lower.contains("read only")
                    || lower.contains("readonly")
                {
                    libc::EROFS
                } else {
                    libc::EACCES
                }
            }
            Self::BadMessage => libc::EINVAL,
            Self::NoConnection | Self::ConnectionLost => libc::EIO,
            Self::OpUnsupported => libc::EOPNOTSUPP,
            Self::Failure | Self::Unknown(_) => {
                if lower.contains("exist") || lower.contains("namecollision") {
                    libc::EEXIST
                } else if lower.contains("not empty") || lower.contains("notempty") {
                    libc::ENOTEMPTY
                } else if lower.contains("is a directory") || lower.contains("isadirectory") {
                    libc::EISDIR
                } else if lower.contains("not a directory") || lower.contains("notadirectory") {
                    libc::ENOTDIR
                } else if lower.contains("read-only")
                    || lower.contains("read only")
                    || lower.contains("readonly")
                {
                    libc::EROFS
                } else if lower.contains("cross-device")
                    || lower.contains("crossdevice")
                    || lower.contains("exdev")
                {
                    libc::EXDEV
                } else if lower.contains("loop:") {
                    libc::ELOOP
                } else if lower.contains("busy:") {
                    libc::EBUSY
                } else if lower.contains("invalid") {
                    libc::EINVAL
                } else {
                    libc::EIO
                }
            }
        }
    }
}

/// Opaque SFTP v3 file or directory handle.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SftpHandle(pub Vec<u8>);

impl SftpHandle {
    #[must_use]
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// SFTP v3 `ATTRS` structure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SftpAttrs {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
    pub extended: Vec<(String, Vec<u8>)>,
}

impl SftpAttrs {
    #[must_use]
    pub fn flags(&self) -> u32 {
        let mut flags = 0u32;
        if self.size.is_some() {
            flags |= SSH_FILEXFER_ATTR_SIZE;
        }
        if self.uid.is_some() || self.gid.is_some() {
            flags |= SSH_FILEXFER_ATTR_UIDGID;
        }
        if self.permissions.is_some() {
            flags |= SSH_FILEXFER_ATTR_PERMISSIONS;
        }
        if self.atime.is_some() || self.mtime.is_some() {
            flags |= SSH_FILEXFER_ATTR_ACMODTIME;
        }
        if !self.extended.is_empty() {
            flags |= SSH_FILEXFER_ATTR_EXTENDED;
        }
        flags
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        let flags = self.flags();
        buf.put_u32(flags);
        if let Some(size) = self.size {
            buf.put_u64(size);
        }
        if (flags & SSH_FILEXFER_ATTR_UIDGID) != 0 {
            buf.put_u32(self.uid.unwrap_or(0));
            buf.put_u32(self.gid.unwrap_or(0));
        }
        if let Some(perm) = self.permissions {
            buf.put_u32(perm);
        }
        if (flags & SSH_FILEXFER_ATTR_ACMODTIME) != 0 {
            buf.put_u32(self.atime.unwrap_or(0));
            buf.put_u32(self.mtime.unwrap_or(0));
        }
        if (flags & SSH_FILEXFER_ATTR_EXTENDED) != 0 {
            buf.put_u32(self.extended.len() as u32);
            for (k, v) in &self.extended {
                put_ssh_str(buf, k);
                put_ssh_bytes(buf, v);
            }
        }
    }

    pub fn decode(cur: &mut &[u8]) -> Result<Self, SftpError> {
        let flags = get_u32(cur)?;
        let size = if (flags & SSH_FILEXFER_ATTR_SIZE) != 0 {
            Some(get_u64(cur)?)
        } else {
            None
        };
        let (uid, gid) = if (flags & SSH_FILEXFER_ATTR_UIDGID) != 0 {
            (Some(get_u32(cur)?), Some(get_u32(cur)?))
        } else {
            (None, None)
        };
        let permissions = if (flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
            Some(get_u32(cur)?)
        } else {
            None
        };
        let (atime, mtime) = if (flags & SSH_FILEXFER_ATTR_ACMODTIME) != 0 {
            (Some(get_u32(cur)?), Some(get_u32(cur)?))
        } else {
            (None, None)
        };
        let mut extended = Vec::new();
        if (flags & SSH_FILEXFER_ATTR_EXTENDED) != 0 {
            let count = get_u32(cur)? as usize;
            if count > 256 {
                return Err(SftpError::Protocol(format!(
                    "excessive ATTRS extended count: {count}"
                )));
            }
            extended.reserve(count);
            for _ in 0..count {
                let k = get_ssh_string(cur)?;
                let v = get_ssh_bytes(cur)?;
                extended.push((k, v));
            }
        }
        Ok(Self {
            size,
            uid,
            gid,
            permissions,
            atime,
            mtime,
            extended,
        })
    }

    #[must_use]
    pub fn is_dir(&self) -> bool {
        const POSIX_S_IFMT: u32 = 0o170_000;
        const POSIX_S_IFDIR: u32 = 0o040_000;
        self.permissions
            .is_some_and(|m| (m & POSIX_S_IFMT) == POSIX_S_IFDIR)
    }

    #[must_use]
    pub fn is_symlink(&self) -> bool {
        const POSIX_S_IFMT: u32 = 0o170_000;
        const POSIX_S_IFLNK: u32 = 0o120_000;
        self.permissions
            .is_some_and(|m| (m & POSIX_S_IFMT) == POSIX_S_IFLNK)
    }

    /// Looks up an optional extended `nlink` attribute if the server provided one.
    #[must_use]
    pub fn extended_nlink(&self) -> Option<u32> {
        self.extended.iter().find_map(|(k, v)| {
            if k == "nlink" && v.len() == 4 {
                Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
            } else if k == "nlink" {
                std::str::from_utf8(v).ok().and_then(|s| s.parse().ok())
            } else {
                None
            }
        })
    }

    /// Looks up an optional extended `mtime_ns` attribute (nanosecond component) if provided.
    #[must_use]
    pub fn extended_mtime_ns(&self) -> Option<u32> {
        self.extended.iter().find_map(|(k, v)| {
            if k == "mtime_ns" {
                std::str::from_utf8(v)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&ns| ns < 1_000_000_000)
            } else {
                None
            }
        })
    }
}

/// Entry inside an `SSH_FXP_NAME` packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpNameEntry {
    pub filename: String,
    pub longname: String,
    pub attrs: SftpAttrs,
}

/// Entry returned by `readdirplus@openssh.ext` (or adapted from standard `READDIR`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaddirPlusEntry {
    pub filename: String,
    pub attrs: SftpAttrs,
}

/// Filesystem statistics returned by `statvfs@openssh.com`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatvfsInfo {
    pub bsize: u64,
    pub frsize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub favail: u64,
    pub fsid: u64,
    pub flag: u64,
    pub namemax: u64,
}

/// Server limits returned by `limits@openssh.com`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitsInfo {
    pub max_packet_len: u64,
    pub max_read_len: u64,
    pub max_write_len: u64,
    pub max_open_handles: u64,
}

/// Kind of server-pushed cache invalidation (`notify-inval@openssh.ext`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalKind {
    Inode,
    Entry,
    SubtreeOverflow,
}

/// Server-push unsolicited invalidation payload carried by `notify-inval@openssh.ext`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalNotification {
    pub seq: u64,
    pub kind: InvalKind,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Complete typed SFTP v3 + extended packet enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SftpPacket {
    Init {
        version: u32,
        extensions: Vec<(String, String)>,
    },
    Version {
        version: u32,
        extensions: HashMap<String, String>,
    },
    Open {
        id: u32,
        filename: String,
        pflags: u32,
        attrs: SftpAttrs,
    },
    Close {
        id: u32,
        handle: SftpHandle,
    },
    Read {
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    },
    Write {
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Bytes,
    },
    Lstat {
        id: u32,
        path: String,
    },
    Fstat {
        id: u32,
        handle: SftpHandle,
    },
    Setstat {
        id: u32,
        path: String,
        attrs: SftpAttrs,
    },
    Fsetstat {
        id: u32,
        handle: SftpHandle,
        attrs: SftpAttrs,
    },
    Opendir {
        id: u32,
        path: String,
    },
    Readdir {
        id: u32,
        handle: SftpHandle,
    },
    Remove {
        id: u32,
        filename: String,
    },
    Mkdir {
        id: u32,
        path: String,
        attrs: SftpAttrs,
    },
    Rmdir {
        id: u32,
        path: String,
    },
    Realpath {
        id: u32,
        path: String,
    },
    Stat {
        id: u32,
        path: String,
    },
    Rename {
        id: u32,
        oldpath: String,
        newpath: String,
    },
    Readlink {
        id: u32,
        path: String,
    },
    Symlink {
        id: u32,
        linkpath: String,
        targetpath: String,
    },
    Status {
        id: u32,
        code: SftpStatusCode,
        message: String,
        language: String,
    },
    Handle {
        id: u32,
        handle: SftpHandle,
    },
    Data {
        id: u32,
        data: Bytes,
    },
    Name {
        id: u32,
        entries: Vec<SftpNameEntry>,
    },
    Attrs {
        id: u32,
        attrs: SftpAttrs,
    },
    Extended {
        id: u32,
        request: String,
        data: Bytes,
    },
    ExtendedReply {
        id: u32,
        data: Bytes,
    },
}

impl SftpPacket {
    /// Returns the request ID if the packet carries one (`Init`/`Version` have none).
    #[must_use]
    pub fn request_id(&self) -> Option<u32> {
        match self {
            Self::Init { .. } | Self::Version { .. } => None,
            Self::Open { id, .. }
            | Self::Close { id, .. }
            | Self::Read { id, .. }
            | Self::Write { id, .. }
            | Self::Lstat { id, .. }
            | Self::Fstat { id, .. }
            | Self::Setstat { id, .. }
            | Self::Fsetstat { id, .. }
            | Self::Opendir { id, .. }
            | Self::Readdir { id, .. }
            | Self::Remove { id, .. }
            | Self::Mkdir { id, .. }
            | Self::Rmdir { id, .. }
            | Self::Realpath { id, .. }
            | Self::Stat { id, .. }
            | Self::Rename { id, .. }
            | Self::Readlink { id, .. }
            | Self::Symlink { id, .. }
            | Self::Status { id, .. }
            | Self::Handle { id, .. }
            | Self::Data { id, .. }
            | Self::Name { id, .. }
            | Self::Attrs { id, .. }
            | Self::Extended { id, .. }
            | Self::ExtendedReply { id, .. } => Some(*id),
        }
    }

    /// Serializes this packet with its 4-byte big-endian length prefix.
    pub fn encode_framed(&self) -> Result<Bytes, SftpError> {
        let mut buf = BytesMut::with_capacity(128);
        buf.put_u32(0); // length placeholder
        match self {
            Self::Init {
                version,
                extensions,
            } => {
                buf.put_u8(SSH_FXP_INIT);
                buf.put_u32(*version);
                for (k, v) in extensions {
                    put_ssh_str(&mut buf, k);
                    put_ssh_str(&mut buf, v);
                }
            }
            Self::Version {
                version,
                extensions,
            } => {
                buf.put_u8(SSH_FXP_VERSION);
                buf.put_u32(*version);
                for (k, v) in extensions {
                    put_ssh_str(&mut buf, k);
                    put_ssh_str(&mut buf, v);
                }
            }
            Self::Open {
                id,
                filename,
                pflags,
                attrs,
            } => {
                buf.put_u8(SSH_FXP_OPEN);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, filename);
                buf.put_u32(*pflags);
                attrs.encode(&mut buf);
            }
            Self::Close { id, handle } => {
                buf.put_u8(SSH_FXP_CLOSE);
                buf.put_u32(*id);
                put_ssh_bytes(&mut buf, handle.as_bytes());
            }
            Self::Read {
                id,
                handle,
                offset,
                len,
            } => {
                buf.put_u8(SSH_FXP_READ);
                buf.put_u32(*id);
                put_ssh_bytes(&mut buf, handle.as_bytes());
                buf.put_u64(*offset);
                buf.put_u32(*len);
            }
            Self::Write {
                id,
                handle,
                offset,
                data,
            } => {
                buf.reserve(1 + 4 + 4 + handle.0.len() + 8 + 4 + data.len());
                buf.put_u8(SSH_FXP_WRITE);
                buf.put_u32(*id);
                put_ssh_bytes(&mut buf, handle.as_bytes());
                buf.put_u64(*offset);
                put_ssh_bytes(&mut buf, data);
            }
            Self::Lstat { id, path } => {
                buf.put_u8(SSH_FXP_LSTAT);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, path);
            }
            Self::Fstat { id, handle } => {
                buf.put_u8(SSH_FXP_FSTAT);
                buf.put_u32(*id);
                put_ssh_bytes(&mut buf, handle.as_bytes());
            }
            Self::Setstat { id, path, attrs } => {
                buf.put_u8(SSH_FXP_SETSTAT);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, path);
                attrs.encode(&mut buf);
            }
            Self::Fsetstat { id, handle, attrs } => {
                buf.put_u8(SSH_FXP_FSETSTAT);
                buf.put_u32(*id);
                put_ssh_bytes(&mut buf, handle.as_bytes());
                attrs.encode(&mut buf);
            }
            Self::Opendir { id, path } => {
                buf.put_u8(SSH_FXP_OPENDIR);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, path);
            }
            Self::Readdir { id, handle } => {
                buf.put_u8(SSH_FXP_READDIR);
                buf.put_u32(*id);
                put_ssh_bytes(&mut buf, handle.as_bytes());
            }
            Self::Remove { id, filename } => {
                buf.put_u8(SSH_FXP_REMOVE);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, filename);
            }
            Self::Mkdir { id, path, attrs } => {
                buf.put_u8(SSH_FXP_MKDIR);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, path);
                attrs.encode(&mut buf);
            }
            Self::Rmdir { id, path } => {
                buf.put_u8(SSH_FXP_RMDIR);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, path);
            }
            Self::Realpath { id, path } => {
                buf.put_u8(SSH_FXP_REALPATH);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, path);
            }
            Self::Stat { id, path } => {
                buf.put_u8(SSH_FXP_STAT);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, path);
            }
            Self::Rename {
                id,
                oldpath,
                newpath,
            } => {
                buf.put_u8(SSH_FXP_RENAME);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, oldpath);
                put_ssh_str(&mut buf, newpath);
            }
            Self::Readlink { id, path } => {
                buf.put_u8(SSH_FXP_READLINK);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, path);
            }
            Self::Symlink {
                id,
                linkpath,
                targetpath,
            } => {
                buf.put_u8(SSH_FXP_SYMLINK);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, linkpath);
                put_ssh_str(&mut buf, targetpath);
            }
            Self::Status {
                id,
                code,
                message,
                language,
            } => {
                buf.put_u8(SSH_FXP_STATUS);
                buf.put_u32(*id);
                buf.put_u32(code.as_u32());
                put_ssh_str(&mut buf, message);
                put_ssh_str(&mut buf, language);
            }
            Self::Handle { id, handle } => {
                buf.put_u8(SSH_FXP_HANDLE);
                buf.put_u32(*id);
                put_ssh_bytes(&mut buf, handle.as_bytes());
            }
            Self::Data { id, data } => {
                buf.reserve(1 + 4 + 4 + data.len());
                buf.put_u8(SSH_FXP_DATA);
                buf.put_u32(*id);
                put_ssh_bytes(&mut buf, data);
            }
            Self::Name { id, entries } => {
                buf.put_u8(SSH_FXP_NAME);
                buf.put_u32(*id);
                buf.put_u32(entries.len() as u32);
                for entry in entries {
                    put_ssh_str(&mut buf, &entry.filename);
                    put_ssh_str(&mut buf, &entry.longname);
                    entry.attrs.encode(&mut buf);
                }
            }
            Self::Attrs { id, attrs } => {
                buf.put_u8(SSH_FXP_ATTRS);
                buf.put_u32(*id);
                attrs.encode(&mut buf);
            }
            Self::Extended { id, request, data } => {
                buf.reserve(1 + 4 + 4 + request.len() + data.len());
                buf.put_u8(SSH_FXP_EXTENDED);
                buf.put_u32(*id);
                put_ssh_str(&mut buf, request);
                buf.put_slice(data);
            }
            Self::ExtendedReply { id, data } => {
                buf.reserve(1 + 4 + data.len());
                buf.put_u8(SSH_FXP_EXTENDED_REPLY);
                buf.put_u32(*id);
                buf.put_slice(data);
            }
        }

        let payload_len = buf.len() - 4;
        if payload_len > MAX_SFTP_PACKET_BYTES {
            return Err(SftpError::PacketTooLarge {
                len: payload_len,
                max: MAX_SFTP_PACKET_BYTES,
            });
        }
        let len_bytes = (payload_len as u32).to_be_bytes();
        buf[0..4].copy_from_slice(&len_bytes);
        Ok(buf.freeze())
    }

    /// Decodes a packet body (excluding the 4-byte frame length prefix).
    pub fn decode_body(body: &[u8]) -> Result<Self, SftpError> {
        if body.is_empty() {
            return Err(SftpError::Protocol("empty SFTP packet body".into()));
        }
        let mut cur = body;
        let pkt_type = get_u8(&mut cur)?;
        match pkt_type {
            SSH_FXP_INIT => {
                let version = get_u32(&mut cur)?;
                let mut extensions = Vec::new();
                while !cur.is_empty() {
                    let k = get_ssh_string(&mut cur)?;
                    let v = get_ssh_string(&mut cur)?;
                    extensions.push((k, v));
                }
                Ok(Self::Init {
                    version,
                    extensions,
                })
            }
            SSH_FXP_VERSION => {
                let version = get_u32(&mut cur)?;
                let mut extensions = HashMap::new();
                while !cur.is_empty() {
                    let k = get_ssh_string(&mut cur)?;
                    let v = get_ssh_string(&mut cur)?;
                    extensions.insert(k, v);
                }
                Ok(Self::Version {
                    version,
                    extensions,
                })
            }
            SSH_FXP_OPEN => {
                let id = get_u32(&mut cur)?;
                let filename = get_ssh_string(&mut cur)?;
                let pflags = get_u32(&mut cur)?;
                let attrs = SftpAttrs::decode(&mut cur)?;
                Ok(Self::Open {
                    id,
                    filename,
                    pflags,
                    attrs,
                })
            }
            SSH_FXP_CLOSE => {
                let id = get_u32(&mut cur)?;
                let handle = SftpHandle(get_ssh_bytes(&mut cur)?);
                Ok(Self::Close { id, handle })
            }
            SSH_FXP_READ => {
                let id = get_u32(&mut cur)?;
                let handle = SftpHandle(get_ssh_bytes(&mut cur)?);
                let offset = get_u64(&mut cur)?;
                let len = get_u32(&mut cur)?;
                Ok(Self::Read {
                    id,
                    handle,
                    offset,
                    len,
                })
            }
            SSH_FXP_WRITE => {
                let id = get_u32(&mut cur)?;
                let handle = SftpHandle(get_ssh_bytes(&mut cur)?);
                let offset = get_u64(&mut cur)?;
                let data = Bytes::from(get_ssh_bytes(&mut cur)?);
                Ok(Self::Write {
                    id,
                    handle,
                    offset,
                    data,
                })
            }
            SSH_FXP_LSTAT => Ok(Self::Lstat {
                id: get_u32(&mut cur)?,
                path: get_ssh_string(&mut cur)?,
            }),
            SSH_FXP_FSTAT => Ok(Self::Fstat {
                id: get_u32(&mut cur)?,
                handle: SftpHandle(get_ssh_bytes(&mut cur)?),
            }),
            SSH_FXP_SETSTAT => Ok(Self::Setstat {
                id: get_u32(&mut cur)?,
                path: get_ssh_string(&mut cur)?,
                attrs: SftpAttrs::decode(&mut cur)?,
            }),
            SSH_FXP_FSETSTAT => Ok(Self::Fsetstat {
                id: get_u32(&mut cur)?,
                handle: SftpHandle(get_ssh_bytes(&mut cur)?),
                attrs: SftpAttrs::decode(&mut cur)?,
            }),
            SSH_FXP_OPENDIR => Ok(Self::Opendir {
                id: get_u32(&mut cur)?,
                path: get_ssh_string(&mut cur)?,
            }),
            SSH_FXP_READDIR => Ok(Self::Readdir {
                id: get_u32(&mut cur)?,
                handle: SftpHandle(get_ssh_bytes(&mut cur)?),
            }),
            SSH_FXP_REMOVE => Ok(Self::Remove {
                id: get_u32(&mut cur)?,
                filename: get_ssh_string(&mut cur)?,
            }),
            SSH_FXP_MKDIR => Ok(Self::Mkdir {
                id: get_u32(&mut cur)?,
                path: get_ssh_string(&mut cur)?,
                attrs: SftpAttrs::decode(&mut cur)?,
            }),
            SSH_FXP_RMDIR => Ok(Self::Rmdir {
                id: get_u32(&mut cur)?,
                path: get_ssh_string(&mut cur)?,
            }),
            SSH_FXP_REALPATH => Ok(Self::Realpath {
                id: get_u32(&mut cur)?,
                path: get_ssh_string(&mut cur)?,
            }),
            SSH_FXP_STAT => Ok(Self::Stat {
                id: get_u32(&mut cur)?,
                path: get_ssh_string(&mut cur)?,
            }),
            SSH_FXP_RENAME => Ok(Self::Rename {
                id: get_u32(&mut cur)?,
                oldpath: get_ssh_string(&mut cur)?,
                newpath: get_ssh_string(&mut cur)?,
            }),
            SSH_FXP_READLINK => Ok(Self::Readlink {
                id: get_u32(&mut cur)?,
                path: get_ssh_string(&mut cur)?,
            }),
            SSH_FXP_SYMLINK => Ok(Self::Symlink {
                id: get_u32(&mut cur)?,
                linkpath: get_ssh_string(&mut cur)?,
                targetpath: get_ssh_string(&mut cur)?,
            }),
            SSH_FXP_STATUS => {
                let id = get_u32(&mut cur)?;
                let code = SftpStatusCode::from_u32(get_u32(&mut cur)?);
                // Some minimal SFTP v3 servers omit message/language on older dialects.
                let message = if !cur.is_empty() {
                    get_ssh_string(&mut cur)?
                } else {
                    String::new()
                };
                let language = if !cur.is_empty() {
                    get_ssh_string(&mut cur)?
                } else {
                    String::new()
                };
                Ok(Self::Status {
                    id,
                    code,
                    message,
                    language,
                })
            }
            SSH_FXP_HANDLE => Ok(Self::Handle {
                id: get_u32(&mut cur)?,
                handle: SftpHandle(get_ssh_bytes(&mut cur)?),
            }),
            SSH_FXP_DATA => Ok(Self::Data {
                id: get_u32(&mut cur)?,
                data: Bytes::from(get_ssh_bytes(&mut cur)?),
            }),
            SSH_FXP_NAME => {
                let id = get_u32(&mut cur)?;
                let count = get_u32(&mut cur)? as usize;
                let mut entries = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    let filename = get_ssh_string(&mut cur)?;
                    let longname = get_ssh_string(&mut cur)?;
                    let attrs = SftpAttrs::decode(&mut cur)?;
                    entries.push(SftpNameEntry {
                        filename,
                        longname,
                        attrs,
                    });
                }
                Ok(Self::Name { id, entries })
            }
            SSH_FXP_ATTRS => Ok(Self::Attrs {
                id: get_u32(&mut cur)?,
                attrs: SftpAttrs::decode(&mut cur)?,
            }),
            SSH_FXP_EXTENDED => {
                let id = get_u32(&mut cur)?;
                let request = get_ssh_string(&mut cur)?;
                let data = Bytes::copy_from_slice(cur);
                Ok(Self::Extended { id, request, data })
            }
            SSH_FXP_EXTENDED_REPLY => {
                let id = get_u32(&mut cur)?;
                let data = Bytes::copy_from_slice(cur);
                Ok(Self::ExtendedReply { id, data })
            }
            other => Err(SftpError::Protocol(format!(
                "unknown SFTP packet type {other}"
            ))),
        }
    }
}

/// Encodes `(oldpath, newpath)` extension payload for `posix-rename@openssh.com` and `hardlink@openssh.com`.
#[must_use]
pub fn encode_two_paths_payload(oldpath: &str, newpath: &str) -> Bytes {
    let mut buf = BytesMut::with_capacity(8 + oldpath.len() + newpath.len());
    put_ssh_str(&mut buf, oldpath);
    put_ssh_str(&mut buf, newpath);
    buf.freeze()
}

/// Decodes `(oldpath, newpath)` extension payload.
pub fn decode_two_paths_payload(mut cur: &[u8]) -> Result<(String, String), SftpError> {
    let oldpath = get_ssh_string(&mut cur)?;
    let newpath = get_ssh_string(&mut cur)?;
    Ok((oldpath, newpath))
}

/// Encodes a single SSH string payload (used by `statvfs@openssh.com` and `readdirplus@openssh.ext`).
#[must_use]
pub fn encode_single_string_payload(value: &str) -> Bytes {
    let mut buf = BytesMut::with_capacity(4 + value.len());
    put_ssh_str(&mut buf, value);
    buf.freeze()
}

/// Decodes a single SSH string payload.
pub fn decode_single_string_payload(mut cur: &[u8]) -> Result<String, SftpError> {
    get_ssh_string(&mut cur)
}

/// Encodes a handle payload for `fsync@openssh.com`.
#[must_use]
pub fn encode_handle_payload(handle: &SftpHandle) -> Bytes {
    let mut buf = BytesMut::with_capacity(4 + handle.0.len());
    put_ssh_bytes(&mut buf, handle.as_bytes());
    buf.freeze()
}

/// Decodes a handle payload for `fsync@openssh.com`.
pub fn decode_handle_payload(mut cur: &[u8]) -> Result<SftpHandle, SftpError> {
    Ok(SftpHandle(get_ssh_bytes(&mut cur)?))
}

/// Encodes a `statvfs@openssh.com` reply payload (11 big-endian `u64` fields).
#[must_use]
pub fn encode_statvfs_reply(info: &StatvfsInfo) -> Bytes {
    let mut buf = BytesMut::with_capacity(88);
    buf.put_u64(info.bsize);
    buf.put_u64(info.frsize);
    buf.put_u64(info.blocks);
    buf.put_u64(info.bfree);
    buf.put_u64(info.bavail);
    buf.put_u64(info.files);
    buf.put_u64(info.ffree);
    buf.put_u64(info.favail);
    buf.put_u64(info.fsid);
    buf.put_u64(info.flag);
    buf.put_u64(info.namemax);
    buf.freeze()
}

/// Decodes a `statvfs@openssh.com` reply payload.
pub fn decode_statvfs_reply(mut cur: &[u8]) -> Result<StatvfsInfo, SftpError> {
    Ok(StatvfsInfo {
        bsize: get_u64(&mut cur)?,
        frsize: get_u64(&mut cur)?,
        blocks: get_u64(&mut cur)?,
        bfree: get_u64(&mut cur)?,
        bavail: get_u64(&mut cur)?,
        files: get_u64(&mut cur)?,
        ffree: get_u64(&mut cur)?,
        favail: get_u64(&mut cur)?,
        fsid: get_u64(&mut cur)?,
        flag: get_u64(&mut cur)?,
        namemax: get_u64(&mut cur)?,
    })
}

/// Decodes a `limits@openssh.com` reply payload (4 big-endian `u64` fields).
pub fn decode_limits_reply(mut cur: &[u8]) -> Result<LimitsInfo, SftpError> {
    Ok(LimitsInfo {
        max_packet_len: get_u64(&mut cur)?,
        max_read_len: get_u64(&mut cur)?,
        max_write_len: get_u64(&mut cur)?,
        max_open_handles: get_u64(&mut cur)?,
    })
}

/// Encodes a `readdirplus@openssh.ext` reply payload (`u32 count` + `(string filename, ATTRS)`).
#[must_use]
pub fn encode_readdirplus_reply(entries: &[ReaddirPlusEntry]) -> Bytes {
    let mut buf = BytesMut::with_capacity(4 + entries.len() * 48);
    buf.put_u32(entries.len() as u32);
    for entry in entries {
        put_ssh_str(&mut buf, &entry.filename);
        entry.attrs.encode(&mut buf);
    }
    buf.freeze()
}

/// Decodes a `readdirplus@openssh.ext` reply payload (`u32 count` + `(string filename, ATTRS)`).
pub fn decode_readdirplus_reply(mut cur: &[u8]) -> Result<Vec<ReaddirPlusEntry>, SftpError> {
    let count = get_u32(&mut cur)? as usize;
    if count > 1_000_000 {
        return Err(SftpError::Protocol(format!(
            "excessive readdirplus count: {count}"
        )));
    }
    let mut out = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let filename = get_ssh_string(&mut cur)?;
        let attrs = SftpAttrs::decode(&mut cur)?;
        out.push(ReaddirPlusEntry { filename, attrs });
    }
    Ok(out)
}

/// Encodes a `barrier-ack@openssh.ext` payload (`u64 seq` big-endian).
#[must_use]
pub fn encode_barrier_ack_payload(seq: u64) -> Bytes {
    Bytes::copy_from_slice(&seq.to_be_bytes())
}

/// Decodes a `barrier-ack@openssh.ext` payload (`u64 seq` big-endian, or JSON `{"seq":...}`).
pub fn decode_barrier_ack_payload(data: &[u8]) -> Result<u64, SftpError> {
    if data.len() == 8 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(data);
        return Ok(u64::from_be_bytes(arr));
    }
    #[derive(Deserialize)]
    struct AckJson {
        seq: u64,
    }
    serde_json::from_slice::<AckJson>(data)
        .map(|v| v.seq)
        .map_err(|e| SftpError::Protocol(format!("invalid barrier-ack payload: {e}")))
}

/// Encodes an unsolicited server-push `notify-inval@openssh.ext` packet
/// (`SSH_FXP_EXTENDED_REPLY` with `request_id = 0` and UTF-8 JSON payload).
pub fn encode_notify_inval_packet(notif: &InvalNotification) -> Result<SftpPacket, SftpError> {
    let json = serde_json::to_vec(notif)
        .map_err(|e| SftpError::Protocol(format!("failed to encode notify-inval JSON: {e}")))?;
    Ok(SftpPacket::ExtendedReply {
        id: 0,
        data: Bytes::from(json),
    })
}

/// Decodes an unsolicited `notify-inval@openssh.ext` payload from either:
/// - raw JSON bytes (`{...}`),
/// - SSH-string-prefixed JSON bytes (`u32 len + json`), or
/// - SSH-string `"notify-inval@openssh.ext"` followed by raw or SSH-string JSON bytes.
pub fn decode_notify_inval_payload(data: &[u8]) -> Result<InvalNotification, SftpError> {
    let trimmed = trim_ascii_start(data);
    if trimmed.starts_with(b"{") {
        return serde_json::from_slice(trimmed)
            .map_err(|e| SftpError::Protocol(format!("invalid notify-inval JSON: {e}")));
    }

    let mut cur = data;
    let first = get_ssh_bytes(&mut cur)?;
    if first.as_slice() == EXT_NOTIFY_INVAL.as_bytes() {
        let rest_trimmed = trim_ascii_start(cur);
        if rest_trimmed.starts_with(b"{") {
            return serde_json::from_slice(rest_trimmed)
                .map_err(|e| SftpError::Protocol(format!("invalid notify-inval JSON: {e}")));
        }
        let json_bytes = get_ssh_bytes(&mut cur)?;
        return serde_json::from_slice(&json_bytes)
            .map_err(|e| SftpError::Protocol(format!("invalid notify-inval JSON: {e}")));
    }

    let first_trimmed = trim_ascii_start(&first);
    if first_trimmed.starts_with(b"{") {
        return serde_json::from_slice(first_trimmed)
            .map_err(|e| SftpError::Protocol(format!("invalid notify-inval JSON: {e}")));
    }

    Err(SftpError::Protocol(
        "unrecognized notify-inval payload framing".into(),
    ))
}

fn trim_ascii_start(mut b: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = b.split_first() {
        if first.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    b
}

pub(crate) fn put_ssh_str(buf: &mut BytesMut, s: &str) {
    put_ssh_bytes(buf, s.as_bytes());
}

pub(crate) fn put_ssh_bytes(buf: &mut BytesMut, b: &[u8]) {
    buf.put_u32(b.len() as u32);
    buf.put_slice(b);
}

fn get_u8(cur: &mut &[u8]) -> Result<u8, SftpError> {
    if cur.is_empty() {
        return Err(SftpError::Protocol("unexpected EOF reading u8".into()));
    }
    Ok(cur.get_u8())
}

fn get_u32(cur: &mut &[u8]) -> Result<u32, SftpError> {
    if cur.len() < 4 {
        return Err(SftpError::Protocol("unexpected EOF reading u32".into()));
    }
    Ok(cur.get_u32())
}

fn get_u64(cur: &mut &[u8]) -> Result<u64, SftpError> {
    if cur.len() < 8 {
        return Err(SftpError::Protocol("unexpected EOF reading u64".into()));
    }
    Ok(cur.get_u64())
}

fn get_ssh_bytes(cur: &mut &[u8]) -> Result<Vec<u8>, SftpError> {
    let len = get_u32(cur)? as usize;
    if len > cur.len() {
        return Err(SftpError::Protocol(format!(
            "truncated SSH byte string: need {len}, have {}",
            cur.len()
        )));
    }
    let out = cur[..len].to_vec();
    cur.advance(len);
    Ok(out)
}

fn get_ssh_string(cur: &mut &[u8]) -> Result<String, SftpError> {
    let bytes = get_ssh_bytes(cur)?;
    String::from_utf8(bytes)
        .map_err(|e| SftpError::Protocol(format!("invalid UTF-8 in SFTP string: {e}")))
}
