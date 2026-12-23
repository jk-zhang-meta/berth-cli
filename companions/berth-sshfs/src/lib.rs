//! High-performance Rust low-level FUSE SSHFS client (`fuse.sshfs`).
//!
//! Architecture:
//! - [`sftp_wire`] & [`sftp_client`]: Authentic SSH (`russh`, preferring `aes128-gcm@openssh.com`,
//!   Ed25519 client auth + strict pinned Ed25519 host key verification) and pipelined 1 MiB
//!   multiplexed SFTP v3 + vendor extensions (`posix-rename@openssh.com`, `hardlink@openssh.com`,
//!   `fsync@openssh.com`, `statvfs@openssh.com`, `readdirplus@openssh.ext`,
//!   `notify-inval@openssh.ext`, `barrier-ack@openssh.ext`).
//! - [`cache`]: Stable inode mapping (`ino <-> canonical path`, ref-counted `nlookup`, hardlinks),
//!   write-through metadata cache, and [`cache::InFlightWriteBarrier`].
//! - [`notify_worker`]: Dedicated anti-deadlock notification worker performing kernel
//!   `FUSE_NOTIFY_INVAL_INODE` / `FUSE_NOTIFY_INVAL_ENTRY` without holding inode locks and
//!   acknowledging `barrier-ack@openssh.ext` strictly after invalidation completes.
//! - [`fuse_wire`] & [`fuse_fs`]: Pure-Rust Linux `/dev/fuse` ABI v7.31+ engine with zero
//!   `libfuse3` C dependency and clean abort (`ENODEV`/`ENOTCONN`) shutdown.
//! - [`cli`]: Standard `sshfs`-compatible CLI parser with zero product branding.

pub mod cache;
pub mod cli;
pub mod fuse_fs;
pub mod fuse_wire;
pub mod notify_worker;
pub mod sftp_client;
pub mod sftp_wire;
