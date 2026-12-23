//! Binary wire framing for the Berth Micro-VM multiplex protocol.
//!
//! Every frame consists of a fixed 24-byte big-endian header followed by a
//! payload of `payload_len` bytes (capped at [`MAX_FRAME_PAYLOAD_BYTES`]):
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                        magic ("BMUX")                         |  0..4
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |          version (u16)        |  channel (u8) |   flags (u8)  |  4..8
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                        stream_id (u32)                        |  8..12
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                                                               | 12..16
//! +                           seq (u64)                           +
//! |                                                               | 16..20
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                       payload_len (u32)                       | 20..24
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                     payload (payload_len) ...                 |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// 4-byte wire magic prefix (`BMUX`).
pub const MAGIC: [u8; 4] = *b"BMUX";

/// Fixed wire header size in bytes (8-byte aligned).
pub const HEADER_LEN: usize = 24;

/// Hard fail-closed payload cap per wire frame (1 MiB).
pub const MAX_FRAME_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Initial incremental allocation cap when reading a frame payload so an
/// adversarial header claiming 1 MiB followed by EOF never triggers a full
/// 1 MiB allocation.
const INITIAL_READ_BUFFER_CAP: usize = 64 * 1024;

/// Logical channel carried by a multiplexed stream.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Control = 1,
    Pty = 2,
    Exec = 3,
    NetFrame = 4,
    Gateway = 5,
    WorkstationStream = 6,
    StatusPush = 7,
    InboxPush = 8,
    SessionSync = 9,
    HostAuth = 10,
}

/// Scheduling priority tier assigned to each [`ChannelKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChannelPriority {
    /// Latency-sensitive control, terminal I/O, status, and host auth.
    High = 0,
    /// Interactive command execution, network/gateway, and inbox delivery.
    Normal = 1,
    /// High-throughput bulk transfers (SFTP workstation mounts, session sync).
    Bulk = 2,
}

impl ChannelKind {
    /// Returns the wire discriminant byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the scheduling priority tier used by the multiplexer.
    #[must_use]
    pub const fn priority(self) -> ChannelPriority {
        match self {
            Self::Control | Self::Pty | Self::StatusPush | Self::HostAuth => ChannelPriority::High,
            Self::Exec | Self::NetFrame | Self::Gateway | Self::InboxPush => {
                ChannelPriority::Normal
            }
            Self::WorkstationStream | Self::SessionSync => ChannelPriority::Bulk,
        }
    }
}

impl TryFrom<u8> for ChannelKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Control),
            2 => Ok(Self::Pty),
            3 => Ok(Self::Exec),
            4 => Ok(Self::NetFrame),
            5 => Ok(Self::Gateway),
            6 => Ok(Self::WorkstationStream),
            7 => Ok(Self::StatusPush),
            8 => Ok(Self::InboxPush),
            9 => Ok(Self::SessionSync),
            10 => Ok(Self::HostAuth),
            other => Err(ProtocolError::UnknownChannel(other)),
        }
    }
}

/// Bitmask of frame control flags (`u8`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FrameFlags(u8);

impl FrameFlags {
    pub const NONE: Self = Self(0x00);
    pub const OPEN: Self = Self(0x01);
    pub const DATA: Self = Self(0x02);
    pub const FIN: Self = Self(0x04);
    pub const RST: Self = Self(0x08);
    pub const WINDOW_UPDATE: Self = Self(0x10);
    pub const CANCEL: Self = Self(0x20);
    pub const HEARTBEAT: Self = Self(0x40);
    pub const ACK: Self = Self(0x80);

    /// Wraps a raw wire flag byte. All 8 bits are assigned.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw wire flag byte.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` if no flags are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all flags in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if any flag in `other` is set in `self`.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Combines two flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Inserts all bits in `other`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Removes all bits in `other`.
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for FrameFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for FrameFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for FrameFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for FrameFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl fmt::Debug for FrameFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: &[(FrameFlags, &str)] = &[
            (FrameFlags::OPEN, "OPEN"),
            (FrameFlags::DATA, "DATA"),
            (FrameFlags::FIN, "FIN"),
            (FrameFlags::RST, "RST"),
            (FrameFlags::WINDOW_UPDATE, "WINDOW_UPDATE"),
            (FrameFlags::CANCEL, "CANCEL"),
            (FrameFlags::HEARTBEAT, "HEARTBEAT"),
            (FrameFlags::ACK, "ACK"),
        ];
        f.write_str("FrameFlags(")?;
        if self.is_empty() {
            f.write_str("NONE")?;
        } else {
            let mut first = true;
            for (flag, name) in NAMES {
                if self.contains(*flag) {
                    if !first {
                        f.write_str("|")?;
                    }
                    f.write_str(name)?;
                    first = false;
                }
            }
        }
        f.write_str(")")
    }
}

/// Typed protocol errors across framing, control JSON, and multiplexing.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("clean EOF on frame boundary")]
    Eof,

    #[error("unexpected EOF while reading {context}")]
    UnexpectedEof { context: &'static str },

    #[error("invalid frame magic: {0:02x?}")]
    InvalidMagic([u8; 4]),

    #[error("unsupported protocol version: {0} (expected {PROTOCOL_VERSION})")]
    UnsupportedVersion(u16),

    #[error("unknown channel kind: {0}")]
    UnknownChannel(u8),

    #[error("frame payload length {len} exceeds maximum {max} bytes")]
    PayloadTooLarge { len: usize, max: usize },

    #[error("frame header payload_len ({declared}) does not match actual payload bytes ({actual})")]
    PayloadLengthMismatch { declared: usize, actual: usize },

    #[error("control message JSON length {len} exceeds maximum {max} bytes")]
    ControlMessageTooLarge { len: usize, max: usize },

    #[error("control message JSON error: {0}")]
    ControlJson(#[from] serde_json::Error),

    #[error("invalid frame payload: {0}")]
    InvalidPayload(String),

    #[error("multiplexer open stream limit reached (max {max})")]
    TooManyStreams { max: usize },

    #[error("duplicate stream id: {0}")]
    DuplicateStream(u32),

    #[error("unknown stream id: {0}")]
    UnknownStream(u32),

    #[error("stream {0} is closed or reset")]
    StreamClosed(u32),

    #[error("stream {0} was cancelled")]
    StreamCancelled(u32),

    #[error("flow control violation on stream {stream_id}: {reason}")]
    FlowControlViolation {
        stream_id: u32,
        reason: &'static str,
    },

    #[error("multiplexer is closed")]
    MuxClosed,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Fixed 24-byte wire frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u16,
    pub channel: ChannelKind,
    pub flags: FrameFlags,
    pub stream_id: u32,
    pub seq: u64,
    pub payload_len: u32,
}

impl FrameHeader {
    /// Encodes the header into its 24-byte big-endian wire representation.
    pub fn encode(&self) -> Result<[u8; HEADER_LEN], ProtocolError> {
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.version));
        }
        if (self.payload_len as usize) > MAX_FRAME_PAYLOAD_BYTES {
            return Err(ProtocolError::PayloadTooLarge {
                len: self.payload_len as usize,
                max: MAX_FRAME_PAYLOAD_BYTES,
            });
        }
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_be_bytes());
        buf[6] = self.channel.as_u8();
        buf[7] = self.flags.bits();
        buf[8..12].copy_from_slice(&self.stream_id.to_be_bytes());
        buf[12..20].copy_from_slice(&self.seq.to_be_bytes());
        buf[20..24].copy_from_slice(&self.payload_len.to_be_bytes());
        Ok(buf)
    }

    /// Decodes and validates a 24-byte big-endian wire header (fail-closed).
    pub fn decode(buf: &[u8; HEADER_LEN]) -> Result<Self, ProtocolError> {
        let magic = [buf[0], buf[1], buf[2], buf[3]];
        if magic != MAGIC {
            return Err(ProtocolError::InvalidMagic(magic));
        }
        let version = u16::from_be_bytes([buf[4], buf[5]]);
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let channel = ChannelKind::try_from(buf[6])?;
        let flags = FrameFlags::from_bits(buf[7]);
        let stream_id = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let seq = u64::from_be_bytes([
            buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
        ]);
        let payload_len = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
        if (payload_len as usize) > MAX_FRAME_PAYLOAD_BYTES {
            return Err(ProtocolError::PayloadTooLarge {
                len: payload_len as usize,
                max: MAX_FRAME_PAYLOAD_BYTES,
            });
        }
        Ok(Self {
            version,
            channel,
            flags,
            stream_id,
            seq,
            payload_len,
        })
    }
}

/// A validated wire frame containing its 24-byte header and payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub header: FrameHeader,
    pub payload: Bytes,
}

impl Frame {
    /// Constructs a validated frame using [`PROTOCOL_VERSION`].
    pub fn new(
        channel: ChannelKind,
        flags: FrameFlags,
        stream_id: u32,
        seq: u64,
        payload: impl Into<Bytes>,
    ) -> Result<Self, ProtocolError> {
        let payload = payload.into();
        if payload.len() > MAX_FRAME_PAYLOAD_BYTES {
            return Err(ProtocolError::PayloadTooLarge {
                len: payload.len(),
                max: MAX_FRAME_PAYLOAD_BYTES,
            });
        }
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| ProtocolError::PayloadTooLarge {
                len: payload.len(),
                max: MAX_FRAME_PAYLOAD_BYTES,
            })?;
        Ok(Self {
            header: FrameHeader {
                version: PROTOCOL_VERSION,
                channel,
                flags,
                stream_id,
                seq,
                payload_len,
            },
            payload,
        })
    }

    /// Constructs a zero-payload frame.
    #[must_use]
    pub fn empty(channel: ChannelKind, flags: FrameFlags, stream_id: u32, seq: u64) -> Self {
        Self {
            header: FrameHeader {
                version: PROTOCOL_VERSION,
                channel,
                flags,
                stream_id,
                seq,
                payload_len: 0,
            },
            payload: Bytes::new(),
        }
    }
}

/// Reads and validates a single frame from an async reader.
///
/// - Returns `Err(ProtocolError::Eof)` if EOF occurs cleanly before any header
///   bytes are read.
/// - Returns `Err(ProtocolError::UnexpectedEof { .. })` if EOF occurs mid-header
///   or mid-payload.
/// - Validates magic, protocol version, channel kind, and payload size BEFORE
///   allocating any payload memory.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame, ProtocolError> {
    let mut header_buf = [0u8; HEADER_LEN];
    let mut read_so_far = 0usize;
    while read_so_far < HEADER_LEN {
        let n = reader.read(&mut header_buf[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Err(ProtocolError::Eof);
            }
            return Err(ProtocolError::UnexpectedEof {
                context: "truncated frame header",
            });
        }
        read_so_far += n;
    }

    let header = FrameHeader::decode(&header_buf)?;
    let payload_len = header.payload_len as usize;

    let payload = if payload_len == 0 {
        Bytes::new()
    } else {
        let mut buf = BytesMut::with_capacity(payload_len.min(INITIAL_READ_BUFFER_CAP));
        let mut remaining = payload_len;
        while remaining > 0 {
            let chunk_cap = remaining.min(INITIAL_READ_BUFFER_CAP);
            let spare = buf.capacity().saturating_sub(buf.len());
            if spare < chunk_cap {
                buf.reserve(chunk_cap);
            }
            let mut limited = (&mut *reader).take(remaining as u64);
            let n = limited.read_buf(&mut buf).await?;
            if n == 0 {
                return Err(ProtocolError::UnexpectedEof {
                    context: "truncated frame payload",
                });
            }
            remaining -= n;
        }
        buf.freeze()
    };

    Ok(Frame { header, payload })
}

/// Reads a single frame, mapping clean frame-boundary EOF to `Ok(None)`.
pub async fn read_frame_opt<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Frame>, ProtocolError> {
    match read_frame(reader).await {
        Ok(frame) => Ok(Some(frame)),
        Err(ProtocolError::Eof) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Validates and writes a single frame to an async writer, then flushes.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), ProtocolError> {
    write_frame_unflushed(writer, frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Validates and writes a single frame without flushing (useful when batching
/// writes before an explicit flush).
pub(crate) async fn write_frame_unflushed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), ProtocolError> {
    if frame.payload.len() > MAX_FRAME_PAYLOAD_BYTES {
        return Err(ProtocolError::PayloadTooLarge {
            len: frame.payload.len(),
            max: MAX_FRAME_PAYLOAD_BYTES,
        });
    }
    if frame.header.payload_len as usize != frame.payload.len() {
        return Err(ProtocolError::PayloadLengthMismatch {
            declared: frame.header.payload_len as usize,
            actual: frame.payload.len(),
        });
    }
    let header_bytes = frame.header.encode()?;
    writer.write_all(&header_bytes).await?;
    if !frame.payload.is_empty() {
        writer.write_all(&frame.payload).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn header_exact_24_byte_big_endian_layout() {
        let header = FrameHeader {
            version: PROTOCOL_VERSION,
            channel: ChannelKind::WorkstationStream,
            flags: FrameFlags::OPEN | FrameFlags::DATA | FrameFlags::FIN,
            stream_id: 0x0102_0304,
            seq: 0x1122_3344_5566_7788,
            payload_len: 0x0001_2345,
        };
        let encoded = header.encode().expect("encode valid header");
        assert_eq!(encoded.len(), 24);
        assert_eq!(&encoded[0..4], b"BMUX");
        assert_eq!(&encoded[4..6], &[0x00, 0x01]);
        assert_eq!(encoded[6], 6);
        assert_eq!(encoded[7], 0x01 | 0x02 | 0x04);
        assert_eq!(&encoded[8..12], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(
            &encoded[12..20],
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
        );
        assert_eq!(&encoded[20..24], &[0x00, 0x01, 0x23, 0x45]);

        let decoded = FrameHeader::decode(&encoded).expect("decode valid header");
        assert_eq!(decoded, header);
    }

    #[test]
    fn all_channel_kinds_and_flags_roundtrip() {
        let channels = [
            (1, ChannelKind::Control, ChannelPriority::High),
            (2, ChannelKind::Pty, ChannelPriority::High),
            (3, ChannelKind::Exec, ChannelPriority::Normal),
            (4, ChannelKind::NetFrame, ChannelPriority::Normal),
            (5, ChannelKind::Gateway, ChannelPriority::Normal),
            (6, ChannelKind::WorkstationStream, ChannelPriority::Bulk),
            (7, ChannelKind::StatusPush, ChannelPriority::High),
            (8, ChannelKind::InboxPush, ChannelPriority::Normal),
            (9, ChannelKind::SessionSync, ChannelPriority::Bulk),
            (10, ChannelKind::HostAuth, ChannelPriority::High),
        ];
        for (byte, kind, prio) in channels {
            assert_eq!(kind.as_u8(), byte);
            assert_eq!(ChannelKind::try_from(byte).unwrap(), kind);
            assert_eq!(kind.priority(), prio);
        }

        let all_flags = FrameFlags::OPEN
            | FrameFlags::DATA
            | FrameFlags::FIN
            | FrameFlags::RST
            | FrameFlags::WINDOW_UPDATE
            | FrameFlags::CANCEL
            | FrameFlags::HEARTBEAT
            | FrameFlags::ACK;
        assert_eq!(all_flags.bits(), 0xFF);
        assert!(
            format!("{all_flags:?}")
                .contains("OPEN|DATA|FIN|RST|WINDOW_UPDATE|CANCEL|HEARTBEAT|ACK")
        );
        assert_eq!(format!("{:?}", FrameFlags::NONE), "FrameFlags(NONE)");
    }

    #[tokio::test]
    async fn frame_roundtrip_empty_small_and_max_payload() {
        let mut wire = Vec::new();
        let f_empty = Frame::empty(ChannelKind::Control, FrameFlags::HEARTBEAT, 0, 1);
        let f_small = Frame::new(
            ChannelKind::Pty,
            FrameFlags::DATA,
            7,
            42,
            Bytes::from_static(b"hello terminal\r\n"),
        )
        .unwrap();
        let max_bytes = Bytes::from(vec![0xAB; MAX_FRAME_PAYLOAD_BYTES]);
        let f_max = Frame::new(
            ChannelKind::WorkstationStream,
            FrameFlags::DATA | FrameFlags::FIN,
            9,
            100,
            max_bytes,
        )
        .unwrap();

        write_frame(&mut wire, &f_empty).await.unwrap();
        write_frame(&mut wire, &f_small).await.unwrap();
        write_frame(&mut wire, &f_max).await.unwrap();

        let mut cursor = Cursor::new(wire);
        assert_eq!(read_frame(&mut cursor).await.unwrap(), f_empty);
        assert_eq!(read_frame(&mut cursor).await.unwrap(), f_small);
        assert_eq!(read_frame(&mut cursor).await.unwrap(), f_max);
        assert!(matches!(
            read_frame(&mut cursor).await,
            Err(ProtocolError::Eof)
        ));
        assert_eq!(read_frame_opt(&mut cursor).await.unwrap(), None);
    }

    #[tokio::test]
    async fn rejects_truncated_header_and_payload_eof() {
        for partial_len in [1usize, 4, 12, 23] {
            let mut cursor = Cursor::new(vec![b'B'; partial_len]);
            let err = read_frame(&mut cursor).await.unwrap_err();
            assert!(
                matches!(err, ProtocolError::UnexpectedEof { .. }),
                "expected UnexpectedEof for header len {partial_len}, got {err:?}"
            );
        }

        // Valid header claiming 128 bytes, only 40 present.
        let header = FrameHeader {
            version: PROTOCOL_VERSION,
            channel: ChannelKind::Control,
            flags: FrameFlags::DATA,
            stream_id: 1,
            seq: 1,
            payload_len: 128,
        };
        let mut wire = header.encode().unwrap().to_vec();
        wire.extend_from_slice(&[0x55; 40]);
        let mut cursor = Cursor::new(wire);
        let err = read_frame(&mut cursor).await.unwrap_err();
        assert!(matches!(err, ProtocolError::UnexpectedEof { .. }));

        // Valid header claiming max 1 MiB, 0 bytes present.
        let big_header = FrameHeader {
            version: PROTOCOL_VERSION,
            channel: ChannelKind::WorkstationStream,
            flags: FrameFlags::DATA,
            stream_id: 3,
            seq: 2,
            payload_len: MAX_FRAME_PAYLOAD_BYTES as u32,
        };
        let mut cursor = Cursor::new(big_header.encode().unwrap().to_vec());
        let err = read_frame(&mut cursor).await.unwrap_err();
        assert!(matches!(err, ProtocolError::UnexpectedEof { .. }));
    }

    #[tokio::test]
    async fn rejects_bad_magic_version_channel_and_oversized_payload() {
        let valid = FrameHeader {
            version: PROTOCOL_VERSION,
            channel: ChannelKind::Control,
            flags: FrameFlags::OPEN,
            stream_id: 1,
            seq: 0,
            payload_len: 0,
        }
        .encode()
        .unwrap();

        // Bad magic
        let mut bad_magic = valid;
        bad_magic[0..4].copy_from_slice(b"NOPE");
        let err = read_frame(&mut Cursor::new(bad_magic)).await.unwrap_err();
        assert!(matches!(
            err,
            ProtocolError::InvalidMagic([b'N', b'O', b'P', b'E'])
        ));

        // Unsupported version (0 and 2)
        for bad_ver in [0u16, 2u16, u16::MAX] {
            let mut buf = valid;
            buf[4..6].copy_from_slice(&bad_ver.to_be_bytes());
            let err = read_frame(&mut Cursor::new(buf)).await.unwrap_err();
            assert!(matches!(err, ProtocolError::UnsupportedVersion(v) if v == bad_ver));
        }

        // Unknown channel (0, 11, 255)
        for bad_ch in [0u8, 11u8, 255u8] {
            let mut buf = valid;
            buf[6] = bad_ch;
            let err = read_frame(&mut Cursor::new(buf)).await.unwrap_err();
            assert!(matches!(err, ProtocolError::UnknownChannel(c) if c == bad_ch));
        }

        // Oversized payload (> 1 MiB) on decode
        let mut oversized = valid;
        let bad_len = (MAX_FRAME_PAYLOAD_BYTES as u32) + 1;
        oversized[20..24].copy_from_slice(&bad_len.to_be_bytes());
        let err = read_frame(&mut Cursor::new(oversized)).await.unwrap_err();
        assert!(matches!(
            err,
            ProtocolError::PayloadTooLarge { len, max }
            if len == MAX_FRAME_PAYLOAD_BYTES + 1 && max == MAX_FRAME_PAYLOAD_BYTES
        ));

        // Oversized payload on Frame::new
        let err = Frame::new(
            ChannelKind::WorkstationStream,
            FrameFlags::DATA,
            1,
            1,
            vec![0u8; MAX_FRAME_PAYLOAD_BYTES + 1],
        )
        .unwrap_err();
        assert!(matches!(err, ProtocolError::PayloadTooLarge { .. }));

        // Mismatched header vs payload on write_frame
        let bad_frame = Frame {
            header: FrameHeader {
                version: PROTOCOL_VERSION,
                channel: ChannelKind::Control,
                flags: FrameFlags::DATA,
                stream_id: 1,
                seq: 1,
                payload_len: 10,
            },
            payload: Bytes::from_static(b"123"),
        };
        let mut sink = Vec::new();
        let err = write_frame(&mut sink, &bad_frame).await.unwrap_err();
        assert!(matches!(
            err,
            ProtocolError::PayloadLengthMismatch {
                declared: 10,
                actual: 3
            }
        ));
    }
}
