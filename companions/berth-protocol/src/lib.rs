#![forbid(unsafe_code)]
//! Versioned framed multiplex protocol shared by Berth CLI and its Micro-VM companions.
//!
//! This crate exposes three layers:
//! - [`frame`]: fixed 24-byte big-endian wire framing with strict 1 MiB payload caps.
//! - [`messages`]: compact size-capped JSON [`ControlEnvelope`] / [`ControlMessage`]
//!   lifecycle messages with automatic [`std::fmt::Debug`] secret redaction.
//! - [`mux`]: bounded full-duplex [`StreamMux`] with credit-based per-stream flow
//!   control and anti-starvation priority scheduling.

pub mod frame;
pub mod hub;
pub mod messages;
pub mod mux;

pub use frame::{
    ChannelKind, ChannelPriority, Frame, FrameFlags, FrameHeader, HEADER_LEN, MAGIC,
    MAX_FRAME_PAYLOAD_BYTES, PROTOCOL_VERSION, ProtocolError, read_frame, read_frame_opt,
    write_frame,
};
pub use hub::{HubAdmissionGuard, MAX_HUB_CLIENTS, VmMuxHub};
pub use messages::{
    BarrierPhase, ControlEnvelope, ControlMessage, MAX_CONTROL_JSON_BYTES, SyncArtifactKind,
    SyncedAssetFile,
};
pub use mux::{
    DEFAULT_BULK_CHUNK_BYTES, DEFAULT_STREAM_WINDOW_BYTES, MAX_OPEN_STREAMS, MuxConfig, MuxMetrics,
    MuxRole, MuxStream, MuxStreamReader, MuxStreamWriter, StreamMux,
};
