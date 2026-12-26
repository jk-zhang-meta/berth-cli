//! Hidden workstation SSH (`10.200.0.10:22`), Extended SFTP, `HostFsBackend`,
//! and `InboxBroker`.

pub mod fs_backend;
pub mod inbox;
pub mod sftp_server;
pub mod ssh_server;

#[cfg(test)]
mod tests;

pub use fs_backend::{
    FsDirEntry, FsError, FsErrorKind, FsFileType, FsHandleId, FsMeta, FsOpenFlags, FsResult,
    FsSetAttr, FsStatVfs, GrantEntry, HostFsBackend, MountPolicyGuard, NtfsCompatValidator,
    PosixHostFs, WindowsNtfsHostFs, default_host_fs_backend,
};
pub use inbox::{
    BRACKETED_PASTE_END, BRACKETED_PASTE_START, GUEST_INBOX_DIR, HostShellType, InboxAttachment,
    InboxBroker, InboxError, InboxPasteOutcome, MAX_INBOX_FILE_BYTES, PNG_SIGNATURE,
    WORKSTATION_STATE_SCHEMA_VERSION, WorkstationExtraMount, WorkstationStateJson, png_crc32,
    strip_png_metadata,
};
pub use sftp_server::{
    EXT_BARRIER_ACK, EXT_FSYNC, EXT_HARDLINK, EXT_NOTIFY_INVAL, EXT_POSIX_RENAME, EXT_READDIRPLUS,
    EXT_STATVFS, ExtendedSftpServer, InFlightWriteGuard, InFlightWriteTracker, InvalKind,
    MAX_READDIRPLUS_REPLY_BYTES, MAX_SFTP_IO_CHUNK_BYTES, MAX_SFTP_PACKET_BYTES,
    NotifyInvalPayload, SftpCoherenceHub, SftpServerError, WireDirEntry, WireFileAttrs,
};
pub use ssh_server::{
    DEFAULT_BARRIER_TIMEOUT, DEFAULT_MAX_HOST_CALL_DEPTH, ExecLifecycleEvent,
    ExecLifecycleObserver, HOST_CALL_DEPTH_ENV, POST_SSH_BARRIER_FAILURE_EXIT_CODE,
    WorkstationMode, WorkstationRegionalEnv, WorkstationSshConfig, WorkstationSshError,
    WorkstationSshHandler, WorkstationSshServer, build_scrubbed_host_env,
    build_scrubbed_host_env_with_region, check_and_increment_host_call_depth,
    detect_workstation_host_metadata, generate_ephemeral_ed25519_keypair,
    resolve_host_supported_locale,
};
