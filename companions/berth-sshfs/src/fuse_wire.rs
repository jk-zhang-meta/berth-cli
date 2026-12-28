//! Pure-Rust Linux `/dev/fuse` ABI v7.31+ wire framing and serialization.
//!
//! Zero C `libfuse3` dependency and zero `unsafe` code: all structures are
//! encoded and decoded explicitly in little-endian byte order matching
//! `/usr/include/linux/fuse.h` bit-for-bit.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

use crate::sftp_wire::{SftpAttrs, StatvfsInfo};

/// FUSE kernel ABI major version.
pub const FUSE_KERNEL_VERSION: u32 = 7;

/// FUSE kernel ABI minor version targeted by this daemon (v7.31+).
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 31;

/// Fixed root inode ID in the Linux FUSE protocol.
pub const FUSE_ROOT_ID: u64 = 1;

/// Minimum read buffer required by `/dev/fuse`.
pub const FUSE_MIN_READ_BUFFER: usize = 8192;

/// Header sizes (bytes) per `/usr/include/linux/fuse.h`.
pub const FUSE_IN_HEADER_SIZE: usize = 40;
pub const FUSE_OUT_HEADER_SIZE: usize = 16;
pub const FUSE_ATTR_SIZE: usize = 88;
pub const FUSE_ENTRY_OUT_SIZE: usize = 128;
pub const FUSE_ATTR_OUT_SIZE: usize = 104;
pub const FUSE_OPEN_OUT_SIZE: usize = 16;
pub const FUSE_WRITE_OUT_SIZE: usize = 8;
pub const FUSE_STATFS_OUT_SIZE: usize = 80;
pub const FUSE_INIT_OUT_SIZE: usize = 64;
pub const FUSE_COMPAT_22_INIT_OUT_SIZE: usize = 24;
pub const FUSE_DIRENT_HEADER_SIZE: usize = 24;
pub const FUSE_DIRENTPLUS_HEADER_SIZE: usize = FUSE_ENTRY_OUT_SIZE + FUSE_DIRENT_HEADER_SIZE;
pub const FUSE_NOTIFY_INVAL_INODE_OUT_SIZE: usize = 24;
pub const FUSE_NOTIFY_INVAL_ENTRY_OUT_SIZE: usize = 16;
pub const FUSE_NOTIFY_DELETE_OUT_SIZE: usize = 24;

// FUSE opcodes.
pub const FUSE_LOOKUP: u32 = 1;
pub const FUSE_FORGET: u32 = 2;
pub const FUSE_GETATTR: u32 = 3;
pub const FUSE_SETATTR: u32 = 4;
pub const FUSE_READLINK: u32 = 5;
pub const FUSE_SYMLINK: u32 = 6;
pub const FUSE_MKNOD: u32 = 8;
pub const FUSE_MKDIR: u32 = 9;
pub const FUSE_UNLINK: u32 = 10;
pub const FUSE_RMDIR: u32 = 11;
pub const FUSE_RENAME: u32 = 12;
pub const FUSE_LINK: u32 = 13;
pub const FUSE_OPEN: u32 = 14;
pub const FUSE_READ: u32 = 15;
pub const FUSE_WRITE: u32 = 16;
pub const FUSE_STATFS: u32 = 17;
pub const FUSE_RELEASE: u32 = 18;
pub const FUSE_FSYNC: u32 = 20;
pub const FUSE_SETXATTR: u32 = 21;
pub const FUSE_GETXATTR: u32 = 22;
pub const FUSE_LISTXATTR: u32 = 23;
pub const FUSE_REMOVEXATTR: u32 = 24;
pub const FUSE_FLUSH: u32 = 25;
pub const FUSE_INIT: u32 = 26;
pub const FUSE_OPENDIR: u32 = 27;
pub const FUSE_READDIR: u32 = 28;
pub const FUSE_RELEASEDIR: u32 = 29;
pub const FUSE_FSYNCDIR: u32 = 30;
pub const FUSE_ACCESS: u32 = 34;
pub const FUSE_CREATE: u32 = 35;
pub const FUSE_INTERRUPT: u32 = 36;
pub const FUSE_DESTROY: u32 = 38;
pub const FUSE_BATCH_FORGET: u32 = 42;
pub const FUSE_FALLOCATE: u32 = 43;
pub const FUSE_READDIRPLUS: u32 = 44;
pub const FUSE_RENAME2: u32 = 45;
pub const FUSE_LSEEK: u32 = 46;
pub const FUSE_SYNCFS: u32 = 50;

// Unsolicited kernel notification codes (sent with unique = 0, positive error = code).
pub const FUSE_NOTIFY_INVAL_INODE: i32 = 2;
pub const FUSE_NOTIFY_INVAL_ENTRY: i32 = 3;
pub const FUSE_NOTIFY_DELETE: i32 = 6;

// FUSE_INIT capability flags.
pub const FUSE_ASYNC_READ: u32 = 1 << 0;
pub const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
pub const FUSE_BIG_WRITES: u32 = 1 << 5;
pub const FUSE_AUTO_INVAL_DATA: u32 = 1 << 12;
pub const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
pub const FUSE_READDIRPLUS_AUTO: u32 = 1 << 14;
pub const FUSE_ASYNC_DIO: u32 = 1 << 15;
pub const FUSE_WRITEBACK_CACHE: u32 = 1 << 16;
pub const FUSE_PARALLEL_DIROPS: u32 = 1 << 18;
pub const FUSE_ABORT_ERROR: u32 = 1 << 21;
pub const FUSE_MAX_PAGES: u32 = 1 << 22;

// FUSE setattr valid bitmask.
pub const FATTR_MODE: u32 = 1 << 0;
pub const FATTR_UID: u32 = 1 << 1;
pub const FATTR_GID: u32 = 1 << 2;
pub const FATTR_SIZE: u32 = 1 << 3;
pub const FATTR_ATIME: u32 = 1 << 4;
pub const FATTR_MTIME: u32 = 1 << 5;
pub const FATTR_FH: u32 = 1 << 6;
pub const FATTR_ATIME_NOW: u32 = 1 << 7;
pub const FATTR_MTIME_NOW: u32 = 1 << 8;

// FUSE open output flags.
pub const FOPEN_DIRECT_IO: u32 = 1 << 0;
pub const FOPEN_KEEP_CACHE: u32 = 1 << 1;

// FUSE getattr flags.
pub const FUSE_GETATTR_FH: u32 = 1 << 0;

// Linux rename2 flags.
pub const RENAME_NOREPLACE: u32 = 1 << 0;
pub const RENAME_EXCHANGE: u32 = 1 << 1;
pub const RENAME_WHITEOUT: u32 = 1 << 2;

/// Errors returned while parsing incoming `/dev/fuse` frames.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FuseWireError {
    #[error("truncated FUSE frame: need {need} bytes, have {have}")]
    Truncated { need: usize, have: usize },
    #[error("invalid NUL-terminated UTF-8 string in FUSE request")]
    InvalidName,
    #[error("inconsistent FUSE header length: header={header_len}, actual={actual_len}")]
    LengthMismatch {
        header_len: usize,
        actual_len: usize,
    },
}

/// Aligns a FUSE directory entry length up to an 8-byte boundary (`FUSE_REC_ALIGN`).
#[must_use]
pub const fn fuse_rec_align(len: usize) -> usize {
    (len + 7) & !7
}

/// Incoming FUSE request header (`struct fuse_in_header`, 40 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseInHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub total_extlen: u16,
    pub padding: u16,
}

impl FuseInHeader {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, FUSE_IN_HEADER_SIZE)?;
        Ok(Self {
            len: buf.get_u32_le(),
            opcode: buf.get_u32_le(),
            unique: buf.get_u64_le(),
            nodeid: buf.get_u64_le(),
            uid: buf.get_u32_le(),
            gid: buf.get_u32_le(),
            pid: buf.get_u32_le(),
            total_extlen: buf.get_u16_le(),
            padding: buf.get_u16_le(),
        })
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u32_le(self.len);
        out.put_u32_le(self.opcode);
        out.put_u64_le(self.unique);
        out.put_u64_le(self.nodeid);
        out.put_u32_le(self.uid);
        out.put_u32_le(self.gid);
        out.put_u32_le(self.pid);
        out.put_u16_le(self.total_extlen);
        out.put_u16_le(self.padding);
    }
}

/// Outgoing FUSE reply/notification header (`struct fuse_out_header`, 16 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseOutHeader {
    pub len: u32,
    pub error: i32,
    pub unique: u64,
}

impl FuseOutHeader {
    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u32_le(self.len);
        out.put_i32_le(self.error);
        out.put_u64_le(self.unique);
    }

    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, FUSE_OUT_HEADER_SIZE)?;
        Ok(Self {
            len: buf.get_u32_le(),
            error: buf.get_i32_le(),
            unique: buf.get_u64_le(),
        })
    }
}

/// FUSE inode attributes (`struct fuse_attr`, 88 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseAttr {
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub blksize: u32,
    pub flags: u32,
}

impl FuseAttr {
    /// Converts SFTP v3 [`SftpAttrs`] to a Linux [`FuseAttr`].
    ///
    /// When `force_uid` or `force_gid` is `Some(id)` (including `Some(0)`), it
    /// overrides the remote ownership verbatim (standard `sshfs -o uid=N,gid=N`
    /// squashing). Remote permission bits are preserved verbatim.
    #[must_use]
    pub fn from_sftp(
        ino: u64,
        attrs: &SftpAttrs,
        default_uid: u32,
        default_gid: u32,
        force_uid: Option<u32>,
        force_gid: Option<u32>,
        nlink_fallback: u32,
    ) -> Self {
        const POSIX_S_IFMT: u32 = 0o170_000;
        const POSIX_S_IFDIR: u32 = 0o040_000;
        const POSIX_S_IFREG: u32 = 0o100_000;
        let size = attrs.size.unwrap_or(0);
        let raw_mode = attrs.permissions.unwrap_or(POSIX_S_IFREG | 0o644);
        let mode = if (raw_mode & POSIX_S_IFMT) == 0 {
            POSIX_S_IFREG | (raw_mode & 0o7777)
        } else {
            raw_mode
        };
        let is_dir = (mode & POSIX_S_IFMT) == POSIX_S_IFDIR;
        let default_nlink = if is_dir { 2 } else { nlink_fallback.max(1) };
        let nlink = attrs.extended_nlink().unwrap_or(default_nlink).max(1);
        let mtime = u64::from(attrs.mtime.unwrap_or(0));
        let mtimensec = attrs.extended_mtime_ns().unwrap_or(0);
        let atime = u64::from(attrs.atime.unwrap_or(attrs.mtime.unwrap_or(0)));
        Self {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime,
            mtime,
            ctime: mtime,
            atimensec: 0,
            mtimensec,
            ctimensec: mtimensec,
            mode,
            nlink,
            uid: force_uid.unwrap_or_else(|| attrs.uid.unwrap_or(default_uid)),
            gid: force_gid.unwrap_or_else(|| attrs.gid.unwrap_or(default_gid)),
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    /// Returns the POSIX `d_type` value (`DT_REG`, `DT_DIR`, `DT_LNK`, etc.).
    #[must_use]
    pub fn dirent_type(&self) -> u32 {
        (self.mode >> 12) & 0xf
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u64_le(self.ino);
        out.put_u64_le(self.size);
        out.put_u64_le(self.blocks);
        out.put_u64_le(self.atime);
        out.put_u64_le(self.mtime);
        out.put_u64_le(self.ctime);
        out.put_u32_le(self.atimensec);
        out.put_u32_le(self.mtimensec);
        out.put_u32_le(self.ctimensec);
        out.put_u32_le(self.mode);
        out.put_u32_le(self.nlink);
        out.put_u32_le(self.uid);
        out.put_u32_le(self.gid);
        out.put_u32_le(self.rdev);
        out.put_u32_le(self.blksize);
        out.put_u32_le(self.flags);
    }

    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, FUSE_ATTR_SIZE)?;
        Ok(Self {
            ino: buf.get_u64_le(),
            size: buf.get_u64_le(),
            blocks: buf.get_u64_le(),
            atime: buf.get_u64_le(),
            mtime: buf.get_u64_le(),
            ctime: buf.get_u64_le(),
            atimensec: buf.get_u32_le(),
            mtimensec: buf.get_u32_le(),
            ctimensec: buf.get_u32_le(),
            mode: buf.get_u32_le(),
            nlink: buf.get_u32_le(),
            uid: buf.get_u32_le(),
            gid: buf.get_u32_le(),
            rdev: buf.get_u32_le(),
            blksize: buf.get_u32_le(),
            flags: buf.get_u32_le(),
        })
    }
}

/// FUSE lookup/create/mkdir/symlink/link entry response (`struct fuse_entry_out`, 128 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseEntryOut {
    pub nodeid: u64,
    pub generation: u64,
    pub entry_valid: u64,
    pub attr_valid: u64,
    pub entry_valid_nsec: u32,
    pub attr_valid_nsec: u32,
    pub attr: FuseAttr,
}

impl FuseEntryOut {
    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u64_le(self.nodeid);
        out.put_u64_le(self.generation);
        out.put_u64_le(self.entry_valid);
        out.put_u64_le(self.attr_valid);
        out.put_u32_le(self.entry_valid_nsec);
        out.put_u32_le(self.attr_valid_nsec);
        self.attr.encode(out);
    }

    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, FUSE_ENTRY_OUT_SIZE)?;
        Ok(Self {
            nodeid: buf.get_u64_le(),
            generation: buf.get_u64_le(),
            entry_valid: buf.get_u64_le(),
            attr_valid: buf.get_u64_le(),
            entry_valid_nsec: buf.get_u32_le(),
            attr_valid_nsec: buf.get_u32_le(),
            attr: FuseAttr::decode(buf)?,
        })
    }
}

/// FUSE getattr/setattr response (`struct fuse_attr_out`, 104 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseAttrOut {
    pub attr_valid: u64,
    pub attr_valid_nsec: u32,
    pub dummy: u32,
    pub attr: FuseAttr,
}

impl FuseAttrOut {
    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u64_le(self.attr_valid);
        out.put_u32_le(self.attr_valid_nsec);
        out.put_u32_le(self.dummy);
        self.attr.encode(out);
    }

    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, FUSE_ATTR_OUT_SIZE)?;
        Ok(Self {
            attr_valid: buf.get_u64_le(),
            attr_valid_nsec: buf.get_u32_le(),
            dummy: buf.get_u32_le(),
            attr: FuseAttr::decode(buf)?,
        })
    }
}

/// FUSE `FUSE_INIT` request payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseInitIn {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub flags2: u32,
}

impl FuseInitIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 16)?;
        let major = buf.get_u32_le();
        let minor = buf.get_u32_le();
        let max_readahead = buf.get_u32_le();
        let flags = buf.get_u32_le();
        let flags2 = if buf.len() >= 4 { buf.get_u32_le() } else { 0 };
        Ok(Self {
            major,
            minor,
            max_readahead,
            flags,
            flags2,
        })
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u32_le(self.major);
        out.put_u32_le(self.minor);
        out.put_u32_le(self.max_readahead);
        out.put_u32_le(self.flags);
        out.put_u32_le(self.flags2);
        for _ in 0..11 {
            out.put_u32_le(0);
        }
    }
}

/// FUSE `FUSE_INIT` reply payload (`struct fuse_init_out`, 64 bytes for minor >= 23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseInitOut {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub max_background: u16,
    pub congestion_threshold: u16,
    pub max_write: u32,
    pub time_gran: u32,
    pub max_pages: u16,
    pub map_alignment: u16,
    pub flags2: u32,
    pub max_stack_depth: u32,
    pub request_timeout: u16,
}

impl FuseInitOut {
    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u32_le(self.major);
        out.put_u32_le(self.minor);
        out.put_u32_le(self.max_readahead);
        out.put_u32_le(self.flags);
        out.put_u16_le(self.max_background);
        out.put_u16_le(self.congestion_threshold);
        out.put_u32_le(self.max_write);
        if self.minor >= 23 {
            out.put_u32_le(self.time_gran);
            out.put_u16_le(self.max_pages);
            out.put_u16_le(self.map_alignment);
            out.put_u32_le(self.flags2);
            out.put_u32_le(self.max_stack_depth);
            out.put_u16_le(self.request_timeout);
            for _ in 0..11 {
                out.put_u16_le(0);
            }
        }
    }

    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, FUSE_COMPAT_22_INIT_OUT_SIZE)?;
        let major = buf.get_u32_le();
        let minor = buf.get_u32_le();
        let max_readahead = buf.get_u32_le();
        let flags = buf.get_u32_le();
        let max_background = buf.get_u16_le();
        let congestion_threshold = buf.get_u16_le();
        let max_write = buf.get_u32_le();
        if buf.len() >= 40 {
            let time_gran = buf.get_u32_le();
            let max_pages = buf.get_u16_le();
            let map_alignment = buf.get_u16_le();
            let flags2 = buf.get_u32_le();
            let max_stack_depth = buf.get_u32_le();
            let request_timeout = buf.get_u16_le();
            buf.advance(22);
            Ok(Self {
                major,
                minor,
                max_readahead,
                flags,
                max_background,
                congestion_threshold,
                max_write,
                time_gran,
                max_pages,
                map_alignment,
                flags2,
                max_stack_depth,
                request_timeout,
            })
        } else {
            Ok(Self {
                major,
                minor,
                max_readahead,
                flags,
                max_background,
                congestion_threshold,
                max_write,
                time_gran: 1,
                max_pages: 0,
                map_alignment: 0,
                flags2: 0,
                max_stack_depth: 0,
                request_timeout: 0,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseOpenIn {
    pub flags: u32,
    pub open_flags: u32,
}

impl FuseOpenIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 8)?;
        Ok(Self {
            flags: buf.get_u32_le(),
            open_flags: buf.get_u32_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseCreateIn {
    pub flags: u32,
    pub mode: u32,
    pub umask: u32,
    pub open_flags: u32,
}

impl FuseCreateIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 16)?;
        Ok(Self {
            flags: buf.get_u32_le(),
            mode: buf.get_u32_le(),
            umask: buf.get_u32_le(),
            open_flags: buf.get_u32_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseOpenOut {
    pub fh: u64,
    pub open_flags: u32,
    pub backing_id: i32,
}

impl FuseOpenOut {
    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u64_le(self.fh);
        out.put_u32_le(self.open_flags);
        out.put_i32_le(self.backing_id);
    }

    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, FUSE_OPEN_OUT_SIZE)?;
        Ok(Self {
            fh: buf.get_u64_le(),
            open_flags: buf.get_u32_le(),
            backing_id: buf.get_i32_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseReadIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub read_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

impl FuseReadIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 40)?;
        Ok(Self {
            fh: buf.get_u64_le(),
            offset: buf.get_u64_le(),
            size: buf.get_u32_le(),
            read_flags: buf.get_u32_le(),
            lock_owner: buf.get_u64_le(),
            flags: buf.get_u32_le(),
            padding: buf.get_u32_le(),
        })
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u64_le(self.fh);
        out.put_u64_le(self.offset);
        out.put_u32_le(self.size);
        out.put_u32_le(self.read_flags);
        out.put_u64_le(self.lock_owner);
        out.put_u32_le(self.flags);
        out.put_u32_le(self.padding);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseWriteIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub write_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

impl FuseWriteIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 40)?;
        Ok(Self {
            fh: buf.get_u64_le(),
            offset: buf.get_u64_le(),
            size: buf.get_u32_le(),
            write_flags: buf.get_u32_le(),
            lock_owner: buf.get_u64_le(),
            flags: buf.get_u32_le(),
            padding: buf.get_u32_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseWriteOut {
    pub size: u32,
    pub padding: u32,
}

impl FuseWriteOut {
    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u32_le(self.size);
        out.put_u32_le(self.padding);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseReleaseIn {
    pub fh: u64,
    pub flags: u32,
    pub release_flags: u32,
    pub lock_owner: u64,
}

impl FuseReleaseIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 24)?;
        Ok(Self {
            fh: buf.get_u64_le(),
            flags: buf.get_u32_le(),
            release_flags: buf.get_u32_le(),
            lock_owner: buf.get_u64_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseFlushIn {
    pub fh: u64,
    pub unused: u32,
    pub padding: u32,
    pub lock_owner: u64,
}

impl FuseFlushIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 24)?;
        Ok(Self {
            fh: buf.get_u64_le(),
            unused: buf.get_u32_le(),
            padding: buf.get_u32_le(),
            lock_owner: buf.get_u64_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseFsyncIn {
    pub fh: u64,
    pub fsync_flags: u32,
    pub padding: u32,
}

impl FuseFsyncIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 16)?;
        Ok(Self {
            fh: buf.get_u64_le(),
            fsync_flags: buf.get_u32_le(),
            padding: buf.get_u32_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseGetattrIn {
    pub getattr_flags: u32,
    pub dummy: u32,
    pub fh: u64,
}

impl FuseGetattrIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 16)?;
        Ok(Self {
            getattr_flags: buf.get_u32_le(),
            dummy: buf.get_u32_le(),
            fh: buf.get_u64_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseSetattrIn {
    pub valid: u32,
    pub padding: u32,
    pub fh: u64,
    pub size: u64,
    pub lock_owner: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub unused4: u32,
    pub uid: u32,
    pub gid: u32,
    pub unused5: u32,
}

impl FuseSetattrIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 88)?;
        Ok(Self {
            valid: buf.get_u32_le(),
            padding: buf.get_u32_le(),
            fh: buf.get_u64_le(),
            size: buf.get_u64_le(),
            lock_owner: buf.get_u64_le(),
            atime: buf.get_u64_le(),
            mtime: buf.get_u64_le(),
            ctime: buf.get_u64_le(),
            atimensec: buf.get_u32_le(),
            mtimensec: buf.get_u32_le(),
            ctimensec: buf.get_u32_le(),
            mode: buf.get_u32_le(),
            unused4: buf.get_u32_le(),
            uid: buf.get_u32_le(),
            gid: buf.get_u32_le(),
            unused5: buf.get_u32_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseMkdirIn {
    pub mode: u32,
    pub umask: u32,
}

impl FuseMkdirIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 8)?;
        Ok(Self {
            mode: buf.get_u32_le(),
            umask: buf.get_u32_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseMknodIn {
    pub mode: u32,
    pub rdev: u32,
    pub umask: u32,
    pub padding: u32,
}

impl FuseMknodIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 16)?;
        Ok(Self {
            mode: buf.get_u32_le(),
            rdev: buf.get_u32_le(),
            umask: buf.get_u32_le(),
            padding: buf.get_u32_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseRenameIn {
    pub newdir: u64,
}

impl FuseRenameIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 8)?;
        Ok(Self {
            newdir: buf.get_u64_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseRename2In {
    pub newdir: u64,
    pub flags: u32,
    pub padding: u32,
}

impl FuseRename2In {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 16)?;
        Ok(Self {
            newdir: buf.get_u64_le(),
            flags: buf.get_u32_le(),
            padding: buf.get_u32_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseLinkIn {
    pub oldnodeid: u64,
}

impl FuseLinkIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 8)?;
        Ok(Self {
            oldnodeid: buf.get_u64_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseForgetIn {
    pub nlookup: u64,
}

impl FuseForgetIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 8)?;
        Ok(Self {
            nlookup: buf.get_u64_le(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseForgetOne {
    pub nodeid: u64,
    pub nlookup: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuseBatchForgetIn {
    pub items: Vec<FuseForgetOne>,
}

impl FuseBatchForgetIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 8)?;
        let count = buf.get_u32_le() as usize;
        let _dummy = buf.get_u32_le();
        let need = count.saturating_mul(16);
        ensure_len(buf, need)?;
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(FuseForgetOne {
                nodeid: buf.get_u64_le(),
                nlookup: buf.get_u64_le(),
            });
        }
        Ok(Self { items })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseAccessIn {
    pub mask: u32,
    pub padding: u32,
}

impl FuseAccessIn {
    pub fn decode(buf: &mut &[u8]) -> Result<Self, FuseWireError> {
        ensure_len(buf, 8)?;
        Ok(Self {
            mask: buf.get_u32_le(),
            padding: buf.get_u32_le(),
        })
    }
}

/// FUSE `struct fuse_kstatfs` (80 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseKstatfs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
    pub padding: u32,
}

impl FuseKstatfs {
    #[must_use]
    pub fn from_statvfs(st: &StatvfsInfo) -> Self {
        Self {
            blocks: st.blocks,
            bfree: st.bfree,
            bavail: st.bavail,
            files: st.files,
            ffree: st.ffree,
            bsize: st.bsize.clamp(512, u32::MAX as u64) as u32,
            namelen: st.namemax.clamp(255, u32::MAX as u64) as u32,
            frsize: st.frsize.clamp(512, u32::MAX as u64) as u32,
            padding: 0,
        }
    }

    #[must_use]
    pub fn synthetic_default() -> Self {
        Self {
            blocks: 1 << 24,
            bfree: 1 << 23,
            bavail: 1 << 23,
            files: 1 << 20,
            ffree: 1 << 19,
            bsize: 4096,
            namelen: 255,
            frsize: 4096,
            padding: 0,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u64_le(self.blocks);
        out.put_u64_le(self.bfree);
        out.put_u64_le(self.bavail);
        out.put_u64_le(self.files);
        out.put_u64_le(self.ffree);
        out.put_u32_le(self.bsize);
        out.put_u32_le(self.namelen);
        out.put_u32_le(self.frsize);
        out.put_u32_le(self.padding);
        for _ in 0..6 {
            out.put_u32_le(0);
        }
    }
}

/// Appends a single `struct fuse_dirent` entry padded to an 8-byte boundary.
/// Returns `false` if appending would exceed `max_size` (leaving `out` unchanged).
pub fn append_dirent(
    out: &mut BytesMut,
    max_size: usize,
    ino: u64,
    off: u64,
    dtype: u32,
    name: &str,
) -> bool {
    let name_bytes = name.as_bytes();
    let rec_len = fuse_rec_align(FUSE_DIRENT_HEADER_SIZE + name_bytes.len());
    if out.len() + rec_len > max_size {
        return false;
    }
    let start = out.len();
    out.put_u64_le(ino);
    out.put_u64_le(off);
    out.put_u32_le(name_bytes.len() as u32);
    out.put_u32_le(dtype);
    out.put_slice(name_bytes);
    let pad = rec_len - (out.len() - start);
    if pad > 0 {
        out.put_bytes(0, pad);
    }
    true
}

/// Appends a single `struct fuse_direntplus` entry padded to an 8-byte boundary.
/// Returns `false` if appending would exceed `max_size` (leaving `out` unchanged).
pub fn append_direntplus(
    out: &mut BytesMut,
    max_size: usize,
    entry_out: &FuseEntryOut,
    ino: u64,
    off: u64,
    dtype: u32,
    name: &str,
) -> bool {
    let name_bytes = name.as_bytes();
    let rec_len = fuse_rec_align(FUSE_DIRENTPLUS_HEADER_SIZE + name_bytes.len());
    if out.len() + rec_len > max_size {
        return false;
    }
    let start = out.len();
    entry_out.encode(out);
    out.put_u64_le(ino);
    out.put_u64_le(off);
    out.put_u32_le(name_bytes.len() as u32);
    out.put_u32_le(dtype);
    out.put_slice(name_bytes);
    let pad = rec_len - (out.len() - start);
    if pad > 0 {
        out.put_bytes(0, pad);
    }
    true
}

/// Decoded `struct fuse_direntplus` record for wire verification and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedDirentPlus {
    pub entry_out: FuseEntryOut,
    pub ino: u64,
    pub off: u64,
    pub dtype: u32,
    pub name: String,
}

/// Decodes all `fuse_direntplus` records from a `FUSE_READDIRPLUS` response payload.
pub fn decode_direntplus_stream(mut buf: &[u8]) -> Result<Vec<DecodedDirentPlus>, FuseWireError> {
    let mut entries = Vec::new();
    while !buf.is_empty() {
        let entry_out = FuseEntryOut::decode(&mut buf)?;
        ensure_len(buf, FUSE_DIRENT_HEADER_SIZE)?;
        let ino = buf.get_u64_le();
        let off = buf.get_u64_le();
        let namelen = buf.get_u32_le() as usize;
        let dtype = buf.get_u32_le();
        ensure_len(buf, namelen)?;
        let name = std::str::from_utf8(&buf[..namelen])
            .map_err(|_| FuseWireError::InvalidName)?
            .to_owned();
        let rec_len = fuse_rec_align(FUSE_DIRENTPLUS_HEADER_SIZE + namelen);
        let pad = rec_len - (FUSE_DIRENTPLUS_HEADER_SIZE + namelen);
        ensure_len(buf, namelen + pad)?;
        buf.advance(namelen + pad);
        entries.push(DecodedDirentPlus {
            entry_out,
            ino,
            off,
            dtype,
            name,
        });
    }
    Ok(entries)
}

/// Encodes a normal FUSE reply with `error = 0` and the given payload bytes.
#[must_use]
pub fn encode_reply_ok(unique: u64, payload: &[u8]) -> Bytes {
    let total_len = FUSE_OUT_HEADER_SIZE + payload.len();
    let mut out = BytesMut::with_capacity(total_len);
    FuseOutHeader {
        len: total_len as u32,
        error: 0,
        unique,
    }
    .encode(&mut out);
    out.put_slice(payload);
    out.freeze()
}

/// Encodes a FUSE error reply (`error = -positive_errno`).
#[must_use]
pub fn encode_reply_error(unique: u64, positive_errno: i32) -> Bytes {
    let err = if positive_errno > 0 {
        -positive_errno
    } else if positive_errno < 0 {
        positive_errno
    } else {
        -libc::EIO
    };
    let mut out = BytesMut::with_capacity(FUSE_OUT_HEADER_SIZE);
    FuseOutHeader {
        len: FUSE_OUT_HEADER_SIZE as u32,
        error: err,
        unique,
    }
    .encode(&mut out);
    out.freeze()
}

/// Encodes an unsolicited `FUSE_NOTIFY_INVAL_INODE` frame (`unique = 0, error = 2`, 40 bytes).
///
/// Per Linux `fs/fuse/dev.c`, notification codes in `fuse_out_header.error` MUST be positive.
#[must_use]
pub fn encode_notify_inval_inode(ino: u64, off: i64, len: i64) -> Bytes {
    let total_len = FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_INVAL_INODE_OUT_SIZE;
    let mut out = BytesMut::with_capacity(total_len);
    FuseOutHeader {
        len: total_len as u32,
        error: FUSE_NOTIFY_INVAL_INODE,
        unique: 0,
    }
    .encode(&mut out);
    out.put_u64_le(ino);
    out.put_i64_le(off);
    out.put_i64_le(len);
    out.freeze()
}

/// Encodes an unsolicited `FUSE_NOTIFY_INVAL_ENTRY` frame (`unique = 0, error = 3`).
///
/// Per Linux `fs/fuse/dev.c`, notification codes in `fuse_out_header.error` MUST be positive,
/// `namelen` excludes the trailing NUL byte, and the trailing NUL byte MUST be present in
/// the wire frame (`len = 32 + namelen + 1`).
#[must_use]
pub fn encode_notify_inval_entry(parent: u64, name: &str) -> Bytes {
    let name_bytes = name.as_bytes();
    let total_len = FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_INVAL_ENTRY_OUT_SIZE + name_bytes.len() + 1;
    let mut out = BytesMut::with_capacity(total_len);
    FuseOutHeader {
        len: total_len as u32,
        error: FUSE_NOTIFY_INVAL_ENTRY,
        unique: 0,
    }
    .encode(&mut out);
    out.put_u64_le(parent);
    out.put_u32_le(name_bytes.len() as u32);
    out.put_u32_le(0); // flags = 0 (full invalidation)
    out.put_slice(name_bytes);
    out.put_u8(0);
    out.freeze()
}

/// Encodes an unsolicited `FUSE_NOTIFY_DELETE` frame (`unique = 0, error = 6`).
///
/// Per Linux `fs/fuse/dev.c`, notification codes in `fuse_out_header.error` MUST be positive.
#[must_use]
pub fn encode_notify_delete(parent: u64, child: u64, name: &str) -> Bytes {
    let name_bytes = name.as_bytes();
    let total_len = FUSE_OUT_HEADER_SIZE + FUSE_NOTIFY_DELETE_OUT_SIZE + name_bytes.len() + 1;
    let mut out = BytesMut::with_capacity(total_len);
    FuseOutHeader {
        len: total_len as u32,
        error: FUSE_NOTIFY_DELETE,
        unique: 0,
    }
    .encode(&mut out);
    out.put_u64_le(parent);
    out.put_u64_le(child);
    out.put_u32_le(name_bytes.len() as u32);
    out.put_u32_le(0); // padding
    out.put_slice(name_bytes);
    out.put_u8(0);
    out.freeze()
}

/// Decodes a NUL-terminated UTF-8 string from the head of `buf`, advancing past the NUL byte.
pub fn decode_cstr(buf: &mut &[u8]) -> Result<String, FuseWireError> {
    let Some(nul_pos) = buf.iter().position(|&b| b == 0) else {
        return Err(FuseWireError::InvalidName);
    };
    let s = std::str::from_utf8(&buf[..nul_pos])
        .map_err(|_| FuseWireError::InvalidName)?
        .to_owned();
    buf.advance(nul_pos + 1);
    Ok(s)
}

fn ensure_len(buf: &[u8], need: usize) -> Result<(), FuseWireError> {
    if buf.len() < need {
        return Err(FuseWireError::Truncated {
            need,
            have: buf.len(),
        });
    }
    Ok(())
}
