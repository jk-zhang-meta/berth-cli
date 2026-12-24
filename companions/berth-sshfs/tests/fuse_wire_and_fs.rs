//! Tests for pure-Rust Linux `/dev/fuse` wire serialization, full low-level
//! `FuseFilesystem` dispatch, clean `ENODEV`/`ENOTCONN` abort exits, and CLI hygiene.

mod common;

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::sync::{Notify, watch};

use berth_sshfs::cache::{CacheConfig, InFlightWriteBarrier, InodeTable};
use berth_sshfs::cli::{CliAction, HELP_TEXT, VERSION_TEXT, parse_args};
use berth_sshfs::fuse_fs::{
    FUSE_MOUNT_SUBTYPE, FuseExitReason, FuseFilesystem, FuseFsConfig, FuseTransport,
    FuseTransportError, LinuxMountOptions, TransportFuseNotifier,
};
use berth_sshfs::fuse_wire::*;
use berth_sshfs::notify_worker::FuseNotifier;
use berth_sshfs::sftp_client::{SSH_CLIENT_BANNER, SftpClient, SftpClientConfig};
use berth_sshfs::sftp_wire::*;

use common::{MockServerOptions, MockServerState, spawn_mock_sftp_server};

fn build_fuse_request(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Bytes {
    let total = FUSE_IN_HEADER_SIZE + body.len();
    let mut out = BytesMut::with_capacity(total);
    FuseInHeader {
        len: total as u32,
        opcode,
        unique,
        nodeid,
        uid: 1000,
        gid: 1000,
        pid: 4242,
        total_extlen: 0,
        padding: 0,
    }
    .encode(&mut out);
    out.put_slice(body);
    out.freeze()
}

struct MockFuseTransport {
    incoming: Mutex<VecDeque<Result<Bytes, FuseTransportError>>>,
    incoming_wake: Notify,
    outgoing: Mutex<Vec<Bytes>>,
    outgoing_wake: Notify,
}

impl MockFuseTransport {
    fn new(reqs: Vec<Result<Bytes, FuseTransportError>>) -> Arc<Self> {
        Arc::new(Self {
            incoming: Mutex::new(reqs.into()),
            incoming_wake: Notify::new(),
            outgoing: Mutex::new(Vec::new()),
            outgoing_wake: Notify::new(),
        })
    }

    fn take_outgoing(&self) -> Vec<Bytes> {
        self.outgoing.lock().unwrap().drain(..).collect()
    }
}

impl FuseTransport for MockFuseTransport {
    fn read_request(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, FuseTransportError>> + Send + '_>> {
        Box::pin(async move {
            loop {
                if let Some(item) = self.incoming.lock().unwrap().pop_front() {
                    return item;
                }
                self.incoming_wake.notified().await;
            }
        })
    }

    fn write_frame(
        &self,
        frame: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), FuseTransportError>> + Send + '_>> {
        Box::pin(async move {
            self.outgoing.lock().unwrap().push(frame);
            self.outgoing_wake.notify_waiters();
            Ok(())
        })
    }
}

#[test]
fn fuse_notify_wire_frames_match_linux_kernel_abi() {
    // 1. FUSE_NOTIFY_INVAL_INODE: unique=0, positive error=2, len=40 (16 header + 24 payload).
    let f_inode = encode_notify_inval_inode(77, 0, 0);
    assert_eq!(f_inode.len(), 40);
    let mut cur = &f_inode[..];
    let hdr = FuseOutHeader::decode(&mut cur).unwrap();
    assert_eq!(hdr.len, 40);
    assert_eq!(hdr.error, 2);
    assert_eq!(hdr.error, FUSE_NOTIFY_INVAL_INODE);
    assert_eq!(hdr.unique, 0);
    assert_eq!(u64::from_le_bytes(cur[0..8].try_into().unwrap()), 77);
    assert_eq!(i64::from_le_bytes(cur[8..16].try_into().unwrap()), 0);
    assert_eq!(i64::from_le_bytes(cur[16..24].try_into().unwrap()), 0);

    // 2. FUSE_NOTIFY_INVAL_ENTRY: unique=0, positive error=3, len=32 + namelen + 1 (trailing NUL).
    let f_entry = encode_notify_inval_entry(1, "hello.rs");
    assert_eq!(f_entry.len(), 16 + 16 + 8 + 1);
    let mut cur = &f_entry[..];
    let hdr = FuseOutHeader::decode(&mut cur).unwrap();
    assert_eq!(hdr.len as usize, f_entry.len());
    assert_eq!(hdr.error, 3);
    assert_eq!(hdr.error, FUSE_NOTIFY_INVAL_ENTRY);
    assert_eq!(hdr.unique, 0);
    assert_eq!(u64::from_le_bytes(cur[0..8].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(cur[8..12].try_into().unwrap()), 8);
    assert_eq!(u32::from_le_bytes(cur[12..16].try_into().unwrap()), 0);
    assert_eq!(&cur[16..24], b"hello.rs");
    assert_eq!(cur[24], 0);

    // 3. FUSE_NOTIFY_DELETE: unique=0, positive error=6, len=40 + namelen + 1 (trailing NUL).
    let f_del = encode_notify_delete(1, 77, "gone.txt");
    assert_eq!(f_del.len(), 16 + 24 + 8 + 1);
    let mut cur = &f_del[..];
    let hdr = FuseOutHeader::decode(&mut cur).unwrap();
    assert_eq!(hdr.error, 6);
    assert_eq!(hdr.error, FUSE_NOTIFY_DELETE);
    assert_eq!(hdr.unique, 0);
    assert_eq!(u64::from_le_bytes(cur[0..8].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(cur[8..16].try_into().unwrap()), 77);
    assert_eq!(u32::from_le_bytes(cur[16..20].try_into().unwrap()), 8);
    assert_eq!(&cur[24..32], b"gone.txt");
    assert_eq!(cur[32], 0);
}

#[tokio::test]
async fn fuse_init_lookup_readdirplus_write_through_and_statfs() {
    let (client_io, server_io) = tokio::io::duplex(512 * 1024);
    let mut init_state = MockServerState::with_root();
    init_state.put_file("/readme.md", b"hello fuse");
    init_state.put_dir("/subdir");

    let server = spawn_mock_sftp_server(server_io, init_state, MockServerOptions::default());
    let (sftp, _notify_rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
        .await
        .unwrap();

    let cache = Arc::new(InodeTable::new("/", CacheConfig::default()));
    let barrier = InFlightWriteBarrier::new();
    let fs = FuseFilesystem::new(
        sftp,
        Arc::clone(&cache),
        Arc::clone(&barrier),
        FuseFsConfig::default(),
    );

    // 1. FUSE_INIT negotiation.
    let mut init_body = BytesMut::new();
    FuseInitIn {
        major: 7,
        minor: 38,
        max_readahead: 2 * 1024 * 1024,
        flags: FUSE_ASYNC_READ
            | FUSE_ATOMIC_O_TRUNC
            | FUSE_BIG_WRITES
            | FUSE_AUTO_INVAL_DATA
            | FUSE_DO_READDIRPLUS
            | FUSE_READDIRPLUS_AUTO
            | FUSE_WRITEBACK_CACHE
            | FUSE_MAX_PAGES
            | FUSE_ABORT_ERROR,
        flags2: 0,
    }
    .encode(&mut init_body);
    let init_reply = fs
        .handle_raw_request(&build_fuse_request(FUSE_INIT, 1, 0, &init_body))
        .await
        .unwrap();
    let mut cur = &init_reply[..];
    let hdr = FuseOutHeader::decode(&mut cur).unwrap();
    assert_eq!(hdr.error, 0);
    assert_eq!(hdr.unique, 1);
    assert_eq!(cur.len(), FUSE_INIT_OUT_SIZE);
    let init_out = FuseInitOut::decode(&mut cur).unwrap();
    assert_eq!(init_out.major, 7);
    assert_eq!(init_out.minor, 31);
    assert_eq!(init_out.max_write, MAX_IO_CHUNK_BYTES as u32);
    assert_ne!(init_out.flags & FUSE_DO_READDIRPLUS, 0);
    assert_ne!(init_out.flags & FUSE_AUTO_INVAL_DATA, 0);
    assert_ne!(init_out.flags & FUSE_ASYNC_READ, 0);
    assert_ne!(init_out.flags & FUSE_BIG_WRITES, 0);
    assert_ne!(init_out.flags & FUSE_ATOMIC_O_TRUNC, 0);
    // Strict write-through: FUSE_WRITEBACK_CACHE MUST be disabled.
    assert_eq!(init_out.flags & FUSE_WRITEBACK_CACHE, 0);

    // 2. FUSE_LOOKUP for "readme.md".
    let lookup_reply = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_LOOKUP,
            2,
            FUSE_ROOT_ID,
            b"readme.md\0",
        ))
        .await
        .unwrap();
    let mut cur = &lookup_reply[..];
    let hdr = FuseOutHeader::decode(&mut cur).unwrap();
    assert_eq!(hdr.error, 0);
    assert_eq!(cur.len(), FUSE_ENTRY_OUT_SIZE);
    let entry_out = FuseEntryOut::decode(&mut cur).unwrap();
    assert!(entry_out.nodeid > FUSE_ROOT_ID);
    assert_eq!(entry_out.attr.size, 10);
    assert_eq!(cache.nlookup_of(entry_out.nodeid), 1);

    // 3. FUSE_OPENDIR + FUSE_READDIRPLUS on root.
    let opendir_reply = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_OPENDIR,
            3,
            FUSE_ROOT_ID,
            &[0u8; 8],
        ))
        .await
        .unwrap();
    let mut cur = &opendir_reply[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let dir_fh = FuseOpenOut::decode(&mut cur).unwrap().fh;

    let mut rd_body = BytesMut::new();
    FuseReadIn {
        fh: dir_fh,
        offset: 0,
        size: 8192,
        read_flags: 0,
        lock_owner: 0,
        flags: 0,
        padding: 0,
    }
    .encode(&mut rd_body);
    let rdp_reply = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_READDIRPLUS,
            4,
            FUSE_ROOT_ID,
            &rd_body,
        ))
        .await
        .unwrap();
    let mut cur = &rdp_reply[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let dirents = decode_direntplus_stream(cur).unwrap();
    let names: Vec<&str> = dirents.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, vec![".", "..", "readme.md", "subdir"]);
    // "." and ".." must carry entry_out.nodeid == 0 per Linux FUSE READDIRPLUS rules.
    assert_eq!(dirents[0].entry_out.nodeid, 0);
    assert_eq!(dirents[1].entry_out.nodeid, 0);
    assert_eq!(dirents[2].entry_out.nodeid, entry_out.nodeid);
    // READDIRPLUS incremented nlookup on readme.md from 1 -> 2.
    assert_eq!(cache.nlookup_of(entry_out.nodeid), 2);

    // 4. FUSE_CREATE + FUSE_WRITE (write-through!) + FUSE_READ + FUSE_RELEASE.
    let mut create_body = BytesMut::new();
    create_body.put_u32_le((libc::O_RDWR | libc::O_CREAT) as u32);
    create_body.put_u32_le(0o644);
    create_body.put_u32_le(0o022);
    create_body.put_u32_le(0);
    create_body.put_slice(b"new.txt\0");
    let create_reply = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_CREATE,
            5,
            FUSE_ROOT_ID,
            &create_body,
        ))
        .await
        .unwrap();
    let mut cur = &create_reply[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let created_entry = FuseEntryOut::decode(&mut cur).unwrap();
    let created_open = FuseOpenOut::decode(&mut cur).unwrap();

    let payload = b"write-through-verified";
    let mut wr_body = BytesMut::new();
    wr_body.put_u64_le(created_open.fh);
    wr_body.put_u64_le(0);
    wr_body.put_u32_le(payload.len() as u32);
    wr_body.put_u32_le(0);
    wr_body.put_u64_le(0);
    wr_body.put_u32_le(0);
    wr_body.put_u32_le(0);
    wr_body.put_slice(payload);
    let wr_reply = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_WRITE,
            6,
            created_entry.nodeid,
            &wr_body,
        ))
        .await
        .unwrap();
    let mut cur = &wr_reply[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    assert_eq!(
        u32::from_le_bytes(cur[0..4].try_into().unwrap()) as usize,
        payload.len()
    );
    // Remote server already has the committed bytes immediately upon FUSE_WRITE return!
    assert_eq!(
        server.state.lock().unwrap().read_file("/new.txt"),
        Some(payload.to_vec())
    );
    assert_eq!(barrier.in_flight_count(), 0);
    assert!(barrier.total_committed() >= 2);

    // 5. FUSE_STATFS.
    let statfs_reply = fs
        .handle_raw_request(&build_fuse_request(FUSE_STATFS, 7, FUSE_ROOT_ID, &[]))
        .await
        .unwrap();
    let mut cur = &statfs_reply[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    assert_eq!(cur.len(), FUSE_STATFS_OUT_SIZE);
    assert_eq!(u64::from_le_bytes(cur[0..8].try_into().unwrap()), 1_000_000);

    // 6. FUSE_FORGET produces NO wire reply.
    let mut forget_body = BytesMut::new();
    forget_body.put_u64_le(2);
    let forget_reply = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_FORGET,
            8,
            entry_out.nodeid,
            &forget_body,
        ))
        .await;
    assert!(forget_reply.is_none());
    assert_eq!(cache.nlookup_of(entry_out.nodeid), 0);
}

#[tokio::test]
async fn fuse_read_only_rejects_mutations_with_erofs() {
    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let mut init_state = MockServerState::with_root();
    init_state.put_file("/ro.txt", b"immutable");
    let _server = spawn_mock_sftp_server(server_io, init_state, MockServerOptions::default());
    let (sftp, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
        .await
        .unwrap();

    let fs = FuseFilesystem::new(
        sftp,
        Arc::new(InodeTable::new("/", CacheConfig::default())),
        InFlightWriteBarrier::new(),
        FuseFsConfig {
            read_only: true,
            ..FuseFsConfig::default()
        },
    );

    let reply = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_UNLINK,
            1,
            FUSE_ROOT_ID,
            b"ro.txt\0",
        ))
        .await
        .unwrap();
    let mut cur = &reply[..];
    let hdr = FuseOutHeader::decode(&mut cur).unwrap();
    assert_eq!(hdr.error, -libc::EROFS);
}

#[tokio::test]
async fn fuse_serve_exits_cleanly_on_enodev_and_enotconn_abort() {
    for abort_errno in [libc::ENODEV, libc::ENOTCONN] {
        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let _server = spawn_mock_sftp_server(
            server_io,
            MockServerState::with_root(),
            MockServerOptions::default(),
        );
        let (sftp, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
            .await
            .unwrap();
        let fs = Arc::new(FuseFilesystem::new(
            sftp,
            Arc::new(InodeTable::new("/", CacheConfig::default())),
            InFlightWriteBarrier::new(),
            FuseFsConfig::default(),
        ));

        let mut init_body = BytesMut::new();
        FuseInitIn {
            major: 7,
            minor: 31,
            max_readahead: 128 * 1024,
            flags: FUSE_DO_READDIRPLUS | FUSE_ABORT_ERROR,
            flags2: 0,
        }
        .encode(&mut init_body);

        let transport = MockFuseTransport::new(vec![
            // Transient EINTR/ENOENT must be retried cleanly before abort.
            Err(FuseTransportError::Retryable(libc::EINTR)),
            Ok(build_fuse_request(FUSE_INIT, 1, 0, &init_body)),
            Err(FuseTransportError::Aborted(abort_errno)),
        ]);

        // Also test TransportFuseNotifier writes exact notify frame.
        let notifier = TransportFuseNotifier::new(Arc::clone(&transport));
        notifier.inval_inode(42, 0, 0).await.unwrap();

        let (_tx, shutdown_rx) = watch::channel(false);
        let exit = tokio::time::timeout(
            Duration::from_secs(5),
            fs.serve(Arc::clone(&transport), shutdown_rx),
        )
        .await
        .expect("FUSE serve loop hung on abort")
        .unwrap();

        assert_eq!(exit, FuseExitReason::Aborted { errno: abort_errno });
        let out = transport.take_outgoing();
        assert_eq!(out.len(), 2); // 1 notify + 1 FUSE_INIT reply
        let mut cur = &out[0][..];
        let notify_hdr = FuseOutHeader::decode(&mut cur).unwrap();
        assert_eq!(notify_hdr.unique, 0);
        assert_eq!(notify_hdr.error, FUSE_NOTIFY_INVAL_INODE);
    }
}

#[test]
fn cli_parsing_and_zero_product_branding_in_wire_and_ui() {
    let parsed = parse_args([
        "agent@10.200.0.10:/workspace",
        "/mnt/work",
        "-p",
        "2222",
        "--identity",
        "/run/id_ed25519",
        "--host-pubkey",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey",
        "--read-only",
        "--notify-ready-fd",
        "5",
        "-o",
        "allow_other,default_permissions,attr_timeout=2,entry_timeout=3",
    ])
    .unwrap();

    let CliAction::Mount(args) = parsed else {
        panic!("expected Mount action");
    };
    assert_eq!(args.user, "agent");
    assert_eq!(args.host, "10.200.0.10");
    assert_eq!(args.port, 2222);
    assert_eq!(args.remote_dir, "/workspace");
    assert_eq!(args.mountpoint.to_str(), Some("/mnt/work"));
    assert!(args.read_only);
    assert_eq!(args.notify_ready_fd, Some(5));
    assert!(args.allow_other);
    assert!(args.default_permissions);
    assert_eq!(args.attr_timeout, Duration::from_secs(2));
    assert_eq!(args.entry_timeout, Duration::from_secs(3));
    assert_eq!(args.fsname(), "agent@10.200.0.10:/workspace");

    let mount_opts = LinuxMountOptions {
        fsname: args.fsname(),
        read_only: args.read_only,
        allow_other: args.allow_other,
        default_permissions: args.default_permissions,
        uid: 1000,
        gid: 1000,
        max_read_buf: 1024 * 1024,
    };
    let mount_data = mount_opts.format_mount_data(7);

    // Strictly zero "berth" branding across CLI text, mount metadata, SSH banner, and SFTP wire names.
    for surface in [
        HELP_TEXT,
        VERSION_TEXT,
        SSH_CLIENT_BANNER,
        FUSE_MOUNT_SUBTYPE,
        &args.fsname(),
        &mount_data,
        EXT_POSIX_RENAME,
        EXT_HARDLINK,
        EXT_FSYNC,
        EXT_STATVFS,
        EXT_LIMITS,
        EXT_READDIRPLUS,
        EXT_NOTIFY_INVAL,
        EXT_BARRIER_ACK,
    ] {
        assert!(
            !surface.to_ascii_lowercase().contains("berth"),
            "unexpected product branding found in '{surface}'"
        );
    }
}

#[tokio::test]
async fn fuse_link_rename2_symlink_setattr_fsync_readdirplus_pagination_and_batch_forget() {
    let (client_io, server_io) = tokio::io::duplex(512 * 1024);
    let mut init_state = MockServerState::with_root();
    init_state.put_file("/a.txt", b"hello-world");
    init_state.put_file("/b.txt", b"existing-b");
    init_state.put_file("/c.txt", b"third");

    let server = spawn_mock_sftp_server(server_io, init_state, MockServerOptions::default());
    let (sftp, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
        .await
        .unwrap();
    let cache = Arc::new(InodeTable::new("/", CacheConfig::default()));
    let fs = FuseFilesystem::new(
        sftp,
        Arc::clone(&cache),
        InFlightWriteBarrier::new(),
        FuseFsConfig::default(),
    );

    // Lookup a.txt.
    let rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_LOOKUP,
            1,
            FUSE_ROOT_ID,
            b"a.txt\0",
        ))
        .await
        .unwrap();
    let mut cur = &rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let a_entry = FuseEntryOut::decode(&mut cur).unwrap();

    // FUSE_LINK -> hardlink@openssh.com.
    let mut link_body = BytesMut::new();
    link_body.put_u64_le(a_entry.nodeid);
    link_body.put_slice(b"a-hard.txt\0");
    let link_rep = fs
        .handle_raw_request(&build_fuse_request(FUSE_LINK, 2, FUSE_ROOT_ID, &link_body))
        .await
        .unwrap();
    let mut cur = &link_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let hard_entry = FuseEntryOut::decode(&mut cur).unwrap();
    assert_eq!(hard_entry.nodeid, a_entry.nodeid);
    assert_eq!(server.state.lock().unwrap().hardlink_count, 1);

    // FUSE_RENAME2 with RENAME_NOREPLACE onto existing b.txt must return -EEXIST!
    let mut rn2_body = BytesMut::new();
    rn2_body.put_u64_le(FUSE_ROOT_ID);
    rn2_body.put_u32_le(RENAME_NOREPLACE);
    rn2_body.put_u32_le(0);
    rn2_body.put_slice(b"a-hard.txt\0b.txt\0");
    let rn2_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_RENAME2,
            3,
            FUSE_ROOT_ID,
            &rn2_body,
        ))
        .await
        .unwrap();
    let mut cur = &rn2_rep[..];
    assert_eq!(
        FuseOutHeader::decode(&mut cur).unwrap().error,
        -libc::EEXIST
    );

    // FUSE_RENAME (atomic posix-rename@openssh.com) overwrites b.txt.
    let mut rn_body = BytesMut::new();
    rn_body.put_u64_le(FUSE_ROOT_ID);
    rn_body.put_slice(b"a-hard.txt\0b.txt\0");
    let rn_rep = fs
        .handle_raw_request(&build_fuse_request(FUSE_RENAME, 4, FUSE_ROOT_ID, &rn_body))
        .await
        .unwrap();
    let mut cur = &rn_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    assert_eq!(server.state.lock().unwrap().posix_rename_count, 1);

    // FUSE_SYMLINK + FUSE_READLINK.
    let sym_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_SYMLINK,
            5,
            FUSE_ROOT_ID,
            b"link.sym\0a.txt\0",
        ))
        .await
        .unwrap();
    let mut cur = &sym_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let sym_entry = FuseEntryOut::decode(&mut cur).unwrap();

    let rl_rep = fs
        .handle_raw_request(&build_fuse_request(FUSE_READLINK, 6, sym_entry.nodeid, &[]))
        .await
        .unwrap();
    let mut cur = &rl_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    assert_eq!(cur, b"a.txt");

    // FUSE_SETATTR truncate a.txt to 5 bytes.
    let mut sa_body = BytesMut::new();
    sa_body.put_u32_le(FATTR_SIZE); // valid
    sa_body.put_u32_le(0); // padding
    sa_body.put_u64_le(0); // fh
    sa_body.put_u64_le(5); // size
    sa_body.put_bytes(0, 88 - 24);
    let sa_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_SETATTR,
            7,
            a_entry.nodeid,
            &sa_body,
        ))
        .await
        .unwrap();
    let mut cur = &sa_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let attr_out = FuseAttrOut::decode(&mut cur).unwrap();
    assert_eq!(attr_out.attr.size, 5);

    // FUSE_OPEN + FUSE_FSYNC (fsync@openssh.com) + FUSE_RELEASE.
    let mut open_body = BytesMut::new();
    open_body.put_u32_le(libc::O_RDWR as u32);
    open_body.put_u32_le(0);
    let open_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_OPEN,
            8,
            a_entry.nodeid,
            &open_body,
        ))
        .await
        .unwrap();
    let mut cur = &open_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let fh = FuseOpenOut::decode(&mut cur).unwrap().fh;

    let mut fsync_body = BytesMut::new();
    fsync_body.put_u64_le(fh);
    fsync_body.put_u32_le(0);
    fsync_body.put_u32_le(0);
    let fsync_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_FSYNC,
            9,
            a_entry.nodeid,
            &fsync_body,
        ))
        .await
        .unwrap();
    let mut cur = &fsync_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    assert_eq!(server.state.lock().unwrap().fsync_count, 1);

    // FUSE_READDIRPLUS pagination with tight buffer (fits ~2 direntplus records per call).
    let opendir_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_OPENDIR,
            10,
            FUSE_ROOT_ID,
            &[0u8; 8],
        ))
        .await
        .unwrap();
    let mut cur = &opendir_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let dir_fh = FuseOpenOut::decode(&mut cur).unwrap().fh;

    let mut collected = Vec::new();
    let mut offset = 0u64;
    loop {
        let mut rd_body = BytesMut::new();
        FuseReadIn {
            fh: dir_fh,
            offset,
            size: 360, // tightly sized to force multi-page pagination
            read_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        }
        .encode(&mut rd_body);
        let page_rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_READDIRPLUS,
                11 + offset,
                FUSE_ROOT_ID,
                &rd_body,
            ))
            .await
            .unwrap();
        let mut cur = &page_rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        if cur.is_empty() {
            break;
        }
        let batch = decode_direntplus_stream(cur).unwrap();
        assert!(!batch.is_empty());
        offset = batch.last().unwrap().off;
        for d in batch {
            collected.push(d.name);
        }
    }
    assert_eq!(
        collected,
        vec![".", "..", "a.txt", "b.txt", "c.txt", "link.sym"]
    );
    // c.txt was returned exactly once across pages so its nlookup must be exactly 1!
    let c_ino = cache.ino_of_path("/c.txt").unwrap();
    assert_eq!(cache.nlookup_of(c_ino), 1);

    // FUSE_BATCH_FORGET releases c.txt and link.sym without emitting a wire reply.
    let mut bf_body = BytesMut::new();
    bf_body.put_u32_le(2);
    bf_body.put_u32_le(0);
    bf_body.put_u64_le(c_ino);
    bf_body.put_u64_le(1);
    bf_body.put_u64_le(sym_entry.nodeid);
    bf_body.put_u64_le(2);
    assert!(
        fs.handle_raw_request(&build_fuse_request(FUSE_BATCH_FORGET, 20, 0, &bf_body))
            .await
            .is_none()
    );
    assert_eq!(cache.nlookup_of(c_ino), 0);
    assert_eq!(cache.nlookup_of(sym_entry.nodeid), 0);

    // FUSE_DESTROY closes remaining open handle cleanly.
    let destroy_rep = fs
        .handle_raw_request(&build_fuse_request(FUSE_DESTROY, 21, 0, &[]))
        .await
        .unwrap();
    let mut cur = &destroy_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    assert!(fs.is_destroyed());
    assert!(server.state.lock().unwrap().open_files.is_empty());
}

#[tokio::test]
async fn fuse_rename2_noreplace_uses_atomic_sftp_rename_and_rejects_unsupported_flags() {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let mut init_state = MockServerState::with_root();
    init_state.put_file("/src.txt", b"source-bytes");
    init_state.put_file("/dst.txt", b"existing-dest");

    let server = spawn_mock_sftp_server(server_io, init_state, MockServerOptions::default());
    let (sftp, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
        .await
        .unwrap();
    let cache = Arc::new(InodeTable::new("/", CacheConfig::default()));
    let fs = FuseFilesystem::new(
        sftp,
        Arc::clone(&cache),
        InFlightWriteBarrier::new(),
        FuseFsConfig::default(),
    );

    let make_rename2 = |flags: u32, old_name: &str, new_name: &str| {
        let mut body = BytesMut::new();
        body.put_u64_le(FUSE_ROOT_ID);
        body.put_u32_le(flags);
        body.put_u32_le(0);
        body.put_slice(old_name.as_bytes());
        body.put_u8(0);
        body.put_slice(new_name.as_bytes());
        body.put_u8(0);
        body
    };

    // 1. RENAME_NOREPLACE onto existing destination: MUST use atomic SSH_FXP_RENAME
    // directly with ZERO lstat/stat calls and ZERO posix-rename calls.
    let rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_RENAME2,
            1,
            FUSE_ROOT_ID,
            &make_rename2(RENAME_NOREPLACE, "src.txt", "dst.txt"),
        ))
        .await
        .unwrap();
    let mut cur = &rep[..];
    assert_eq!(
        FuseOutHeader::decode(&mut cur).unwrap().error,
        -libc::EEXIST
    );
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.standard_rename_count, 1);
        assert_eq!(st.posix_rename_count, 0);
        assert_eq!(st.lstat_count, 0);
        assert_eq!(st.stat_count, 0);
        assert_eq!(st.read_file("/src.txt"), Some(b"source-bytes".to_vec()));
        assert_eq!(st.read_file("/dst.txt"), Some(b"existing-dest".to_vec()));
    }

    // 2. RENAME_NOREPLACE onto absent destination: succeeds atomically via SSH_FXP_RENAME
    // with ZERO lstat/stat/posix-rename calls.
    let rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_RENAME2,
            2,
            FUSE_ROOT_ID,
            &make_rename2(RENAME_NOREPLACE, "src.txt", "moved.txt"),
        ))
        .await
        .unwrap();
    let mut cur = &rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.standard_rename_count, 2);
        assert_eq!(st.posix_rename_count, 0);
        assert_eq!(st.lstat_count, 0);
        assert_eq!(st.stat_count, 0);
        assert_eq!(st.read_file("/src.txt"), None);
        assert_eq!(st.read_file("/moved.txt"), Some(b"source-bytes".to_vec()));
    }

    // 3. Unsupported flags (RENAME_EXCHANGE, RENAME_WHITEOUT, combinations, unknown bits)
    // must cleanly return -EOPNOTSUPP without issuing any SFTP request.
    for (idx, bad_flags) in [
        RENAME_EXCHANGE,
        RENAME_WHITEOUT,
        RENAME_NOREPLACE | RENAME_EXCHANGE,
        1u32 << 10,
    ]
    .into_iter()
    .enumerate()
    {
        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_RENAME2,
                10 + idx as u64,
                FUSE_ROOT_ID,
                &make_rename2(bad_flags, "moved.txt", "dst.txt"),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(
            FuseOutHeader::decode(&mut cur).unwrap().error,
            -libc::EOPNOTSUPP,
            "flags {bad_flags:#x} must return -EOPNOTSUPP"
        );
    }
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.standard_rename_count, 2);
        assert_eq!(st.posix_rename_count, 0);
        assert_eq!(st.lstat_count, 0);
        assert_eq!(st.stat_count, 0);
    }

    // 4. Plain FUSE_RENAME2 with flags == 0 uses atomic posix-rename@openssh.com to overwrite.
    let rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_RENAME2,
            20,
            FUSE_ROOT_ID,
            &make_rename2(0, "moved.txt", "dst.txt"),
        ))
        .await
        .unwrap();
    let mut cur = &rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.standard_rename_count, 2);
        assert_eq!(st.posix_rename_count, 1);
        assert_eq!(st.read_file("/dst.txt"), Some(b"source-bytes".to_vec()));
    }
}

#[allow(clippy::too_many_arguments)]
fn build_setattr_body(
    valid: u32,
    fh: u64,
    size: u64,
    atime: u64,
    mtime: u64,
    mode: u32,
    uid: u32,
    gid: u32,
) -> BytesMut {
    let mut out = BytesMut::with_capacity(88);
    out.put_u32_le(valid);
    out.put_u32_le(0); // padding
    out.put_u64_le(fh);
    out.put_u64_le(size);
    out.put_u64_le(0); // lock_owner
    out.put_u64_le(atime);
    out.put_u64_le(mtime);
    out.put_u64_le(0); // ctime
    out.put_u32_le(0); // atimensec
    out.put_u32_le(0); // mtimensec
    out.put_u32_le(0); // ctimensec
    out.put_u32_le(mode);
    out.put_u32_le(0); // unused4
    out.put_u32_le(uid);
    out.put_u32_le(gid);
    out.put_u32_le(0); // unused5
    debug_assert_eq!(out.len(), 88);
    out
}

#[test]
fn fuse_attr_ownership_squashing_and_mode_preservation() {
    // 1. Host root-owned dir (0755) and file (0644) squashed to uid=1000, gid=1000.
    let dir_sftp = SftpAttrs {
        size: Some(4096),
        uid: Some(0),
        gid: Some(0),
        permissions: Some(libc::S_IFDIR | 0o755),
        mtime: Some(1_700_000_000),
        ..SftpAttrs::default()
    };
    let dir_attr = FuseAttr::from_sftp(2, &dir_sftp, 1000, 1000, Some(1000), Some(1000), 2);
    assert_eq!(dir_attr.uid, 1000);
    assert_eq!(dir_attr.gid, 1000);
    assert_eq!(dir_attr.mode, libc::S_IFDIR | 0o755);

    let file_sftp = SftpAttrs {
        size: Some(42),
        uid: Some(0),
        gid: Some(0),
        permissions: Some(libc::S_IFREG | 0o644),
        mtime: Some(1_700_000_000),
        ..SftpAttrs::default()
    };
    let file_attr = FuseAttr::from_sftp(3, &file_sftp, 1000, 1000, Some(1000), Some(1000), 1);
    assert_eq!(file_attr.uid, 1000);
    assert_eq!(file_attr.gid, 1000);
    assert_eq!(file_attr.mode, libc::S_IFREG | 0o644);

    // 2. Read-only 0444 mode MUST stay 0444 (never OR'd with 0700 -> 0744).
    let ro_sftp = SftpAttrs {
        size: Some(10),
        uid: Some(0),
        gid: Some(0),
        permissions: Some(libc::S_IFREG | 0o444),
        ..SftpAttrs::default()
    };
    let ro_attr = FuseAttr::from_sftp(4, &ro_sftp, 1000, 1000, Some(1000), Some(1000), 1);
    assert_eq!(ro_attr.uid, 1000);
    assert_eq!(ro_attr.gid, 1000);
    assert_eq!(ro_attr.mode, libc::S_IFREG | 0o444);

    // 3. Executable 0755 bit MUST be preserved accurately.
    let exec_sftp = SftpAttrs {
        size: Some(100),
        uid: Some(0),
        gid: Some(0),
        permissions: Some(libc::S_IFREG | 0o755),
        ..SftpAttrs::default()
    };
    let exec_attr = FuseAttr::from_sftp(5, &exec_sftp, 1000, 1000, Some(1000), Some(1000), 1);
    assert_eq!(exec_attr.uid, 1000);
    assert_eq!(exec_attr.gid, 1000);
    assert_eq!(exec_attr.mode, libc::S_IFREG | 0o755);

    // 4. Independent explicit `Some(0)` overrides MUST take effect (never fall back to remote uid/gid).
    let remote_nonroot = SftpAttrs {
        size: Some(12),
        uid: Some(1001),
        gid: Some(2002),
        permissions: Some(libc::S_IFREG | 0o640),
        ..SftpAttrs::default()
    };
    let force_uid_zero = FuseAttr::from_sftp(6, &remote_nonroot, 500, 500, Some(0), None, 1);
    assert_eq!(force_uid_zero.uid, 0);
    assert_eq!(force_uid_zero.gid, 2002);
    assert_eq!(force_uid_zero.mode, libc::S_IFREG | 0o640);

    let force_gid_zero = FuseAttr::from_sftp(7, &remote_nonroot, 500, 500, None, Some(0), 1);
    assert_eq!(force_gid_zero.uid, 1001);
    assert_eq!(force_gid_zero.gid, 0);

    let force_both_zero = FuseAttr::from_sftp(8, &remote_nonroot, 500, 500, Some(0), Some(0), 1);
    assert_eq!(force_both_zero.uid, 0);
    assert_eq!(force_both_zero.gid, 0);

    // 5. Unforced (`None`) preserves remote uid/gid and falls back to default when absent.
    let unforced_present = FuseAttr::from_sftp(9, &remote_nonroot, 500, 600, None, None, 1);
    assert_eq!(unforced_present.uid, 1001);
    assert_eq!(unforced_present.gid, 2002);

    let remote_missing_ids = SftpAttrs {
        size: Some(1),
        permissions: Some(libc::S_IFREG | 0o600),
        ..SftpAttrs::default()
    };
    let unforced_fallback = FuseAttr::from_sftp(10, &remote_missing_ids, 500, 600, None, None, 1);
    assert_eq!(unforced_fallback.uid, 500);
    assert_eq!(unforced_fallback.gid, 600);

    // 6. CLI `-o uid=0,gid=0` parses to `Some(0)` (distinct from omitted `None`).
    let CliAction::Mount(zero_args) =
        parse_args(["u@127.0.0.1:/w", "/mnt", "-o", "uid=0,gid=0"]).unwrap()
    else {
        panic!("expected Mount");
    };
    assert_eq!(zero_args.uid, Some(0));
    assert_eq!(zero_args.gid, Some(0));

    let CliAction::Mount(omitted_args) = parse_args(["u@127.0.0.1:/w", "/mnt"]).unwrap() else {
        panic!("expected Mount");
    };
    assert_eq!(omitted_args.uid, None);
    assert_eq!(omitted_args.gid, None);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_mount_flags_always_include_nosuid_and_nodev() {
    let rw_opts = LinuxMountOptions {
        fsname: "agent@10.0.0.1:/workspace".to_owned(),
        read_only: false,
        allow_other: true,
        default_permissions: true,
        uid: 1000,
        gid: 1000,
        max_read_buf: 1024 * 1024,
    };
    let rw_flags = rw_opts.mount_flags();
    assert_ne!(rw_flags & (libc::MS_NOSUID as libc::c_ulong), 0);
    assert_ne!(rw_flags & (libc::MS_NODEV as libc::c_ulong), 0);
    assert_eq!(rw_flags & (libc::MS_RDONLY as libc::c_ulong), 0);

    let ro_opts = LinuxMountOptions {
        read_only: true,
        ..rw_opts
    };
    let ro_flags = ro_opts.mount_flags();
    assert_ne!(ro_flags & (libc::MS_NOSUID as libc::c_ulong), 0);
    assert_ne!(ro_flags & (libc::MS_NODEV as libc::c_ulong), 0);
    assert_ne!(ro_flags & (libc::MS_RDONLY as libc::c_ulong), 0);
}

#[tokio::test]
async fn fuse_forced_ownership_consistent_across_all_attr_returning_opcodes() {
    let (client_io, server_io) = tokio::io::duplex(512 * 1024);
    let mut init_state = MockServerState::with_root_owner(0, 0);
    init_state.put_dir_mode("/dir", libc::S_IFDIR | 0o755);
    init_state.put_file_mode("/rw.txt", b"hello", libc::S_IFREG | 0o644);
    init_state.put_file_mode("/ro.txt", b"readonly", libc::S_IFREG | 0o444);
    init_state.put_file_mode("/run.sh", b"#!/bin/sh\n", libc::S_IFREG | 0o755);

    let _server = spawn_mock_sftp_server(server_io, init_state, MockServerOptions::default());
    let (sftp, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
        .await
        .unwrap();

    let cache = Arc::new(InodeTable::new(
        "/",
        CacheConfig {
            attr_ttl: Duration::from_secs(60),
            entry_ttl: Duration::from_secs(60),
            dir_ttl: Duration::from_secs(60),
            default_uid: 1000,
            default_gid: 1000,
            force_uid: Some(1000),
            force_gid: Some(1000),
        },
    ));
    let fs = FuseFilesystem::new(
        sftp,
        Arc::clone(&cache),
        InFlightWriteBarrier::new(),
        FuseFsConfig::default(),
    );

    // 1. GETATTR on root (host 0:0, 0755 -> 1000:1000, 0755).
    let ga_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_GETATTR,
            1,
            FUSE_ROOT_ID,
            &[0u8; 16],
        ))
        .await
        .unwrap();
    let mut cur = &ga_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let root_attr = FuseAttrOut::decode(&mut cur).unwrap().attr;
    assert_eq!(root_attr.uid, 1000);
    assert_eq!(root_attr.gid, 1000);
    assert_eq!(root_attr.mode, libc::S_IFDIR | 0o755);

    // 2. LOOKUP on dir (0755), rw.txt (0644), ro.txt (0444), run.sh (0755).
    let mut rw_ino = 0u64;
    for (idx, (name, expected_mode)) in [
        ("dir", libc::S_IFDIR | 0o755),
        ("rw.txt", libc::S_IFREG | 0o644),
        ("ro.txt", libc::S_IFREG | 0o444),
        ("run.sh", libc::S_IFREG | 0o755),
    ]
    .into_iter()
    .enumerate()
    {
        let mut body = BytesMut::from(name.as_bytes());
        body.put_u8(0);
        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_LOOKUP,
                10 + idx as u64,
                FUSE_ROOT_ID,
                &body,
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let entry = FuseEntryOut::decode(&mut cur).unwrap();
        assert_eq!(entry.attr.uid, 1000, "LOOKUP uid mismatch for {name}");
        assert_eq!(entry.attr.gid, 1000, "LOOKUP gid mismatch for {name}");
        assert_eq!(
            entry.attr.mode, expected_mode,
            "LOOKUP mode mismatch for {name}"
        );
        if name == "rw.txt" {
            rw_ino = entry.nodeid;
        }
    }

    // 3. READDIRPLUS on root.
    let opendir_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_OPENDIR,
            20,
            FUSE_ROOT_ID,
            &[0u8; 8],
        ))
        .await
        .unwrap();
    let mut cur = &opendir_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let dir_fh = FuseOpenOut::decode(&mut cur).unwrap().fh;

    let mut rd_body = BytesMut::new();
    FuseReadIn {
        fh: dir_fh,
        offset: 0,
        size: 8192,
        read_flags: 0,
        lock_owner: 0,
        flags: 0,
        padding: 0,
    }
    .encode(&mut rd_body);
    let rdp_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_READDIRPLUS,
            21,
            FUSE_ROOT_ID,
            &rd_body,
        ))
        .await
        .unwrap();
    let mut cur = &rdp_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let dirents = decode_direntplus_stream(cur).unwrap();
    for d in dirents.iter().filter(|d| d.name != "." && d.name != "..") {
        assert_eq!(d.entry_out.attr.uid, 1000, "READDIRPLUS uid for {}", d.name);
        assert_eq!(d.entry_out.attr.gid, 1000, "READDIRPLUS gid for {}", d.name);
        if d.name == "ro.txt" {
            assert_eq!(d.entry_out.attr.mode, libc::S_IFREG | 0o444);
        } else if d.name == "run.sh" {
            assert_eq!(d.entry_out.attr.mode, libc::S_IFREG | 0o755);
        }
    }

    // 4. CREATE (host creates as 0:0 -> mapped to 1000:1000).
    let mut create_body = BytesMut::new();
    create_body.put_u32_le((libc::O_RDWR | libc::O_CREAT) as u32);
    create_body.put_u32_le(0o640);
    create_body.put_u32_le(0);
    create_body.put_u32_le(0);
    create_body.put_slice(b"created.txt\0");
    let create_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_CREATE,
            30,
            FUSE_ROOT_ID,
            &create_body,
        ))
        .await
        .unwrap();
    let mut cur = &create_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let created_entry = FuseEntryOut::decode(&mut cur).unwrap();
    assert_eq!(created_entry.attr.uid, 1000);
    assert_eq!(created_entry.attr.gid, 1000);
    assert_eq!(created_entry.attr.mode, libc::S_IFREG | 0o640);

    // 5. MKDIR (host creates as 0:0 -> mapped to 1000:1000).
    let mut mkdir_body = BytesMut::new();
    mkdir_body.put_u32_le(0o750);
    mkdir_body.put_u32_le(0);
    mkdir_body.put_slice(b"newdir\0");
    let mkdir_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_MKDIR,
            31,
            FUSE_ROOT_ID,
            &mkdir_body,
        ))
        .await
        .unwrap();
    let mut cur = &mkdir_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let mkdir_entry = FuseEntryOut::decode(&mut cur).unwrap();
    assert_eq!(mkdir_entry.attr.uid, 1000);
    assert_eq!(mkdir_entry.attr.gid, 1000);
    assert_eq!(mkdir_entry.attr.mode, libc::S_IFDIR | 0o750);

    // 6. MKNOD (host creates as 0:0 -> mapped to 1000:1000).
    let mut mknod_body = BytesMut::new();
    mknod_body.put_u32_le(libc::S_IFREG | 0o600);
    mknod_body.put_u32_le(0);
    mknod_body.put_u32_le(0);
    mknod_body.put_u32_le(0);
    mknod_body.put_slice(b"nod.txt\0");
    let mknod_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_MKNOD,
            32,
            FUSE_ROOT_ID,
            &mknod_body,
        ))
        .await
        .unwrap();
    let mut cur = &mknod_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let mknod_entry = FuseEntryOut::decode(&mut cur).unwrap();
    assert_eq!(mknod_entry.attr.uid, 1000);
    assert_eq!(mknod_entry.attr.gid, 1000);
    assert_eq!(mknod_entry.attr.mode, libc::S_IFREG | 0o600);

    // 7. SYMLINK (host creates as 0:0 -> mapped to 1000:1000).
    let sym_rep = fs
        .handle_raw_request(&build_fuse_request(
            FUSE_SYMLINK,
            33,
            FUSE_ROOT_ID,
            b"sym.lnk\0rw.txt\0",
        ))
        .await
        .unwrap();
    let mut cur = &sym_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let sym_entry = FuseEntryOut::decode(&mut cur).unwrap();
    assert_eq!(sym_entry.attr.uid, 1000);
    assert_eq!(sym_entry.attr.gid, 1000);
    assert_eq!(sym_entry.attr.mode, libc::S_IFLNK | 0o777);

    // 8. LINK (hardlink of host 0:0 file -> mapped to 1000:1000).
    let mut link_body = BytesMut::new();
    link_body.put_u64_le(rw_ino);
    link_body.put_slice(b"rw-hard.txt\0");
    let link_rep = fs
        .handle_raw_request(&build_fuse_request(FUSE_LINK, 34, FUSE_ROOT_ID, &link_body))
        .await
        .unwrap();
    let mut cur = &link_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let link_entry = FuseEntryOut::decode(&mut cur).unwrap();
    assert_eq!(link_entry.attr.uid, 1000);
    assert_eq!(link_entry.attr.gid, 1000);
    assert_eq!(link_entry.attr.mode, libc::S_IFREG | 0o644);

    // 9. SETATTR (mode + mtime -> mapped to 1000:1000 & cache refreshed).
    let sa_body = build_setattr_body(
        FATTR_MODE | FATTR_MTIME,
        0,
        0,
        0,
        1_700_000_777,
        0o755,
        0,
        0,
    );
    let sa_rep = fs
        .handle_raw_request(&build_fuse_request(FUSE_SETATTR, 35, rw_ino, &sa_body))
        .await
        .unwrap();
    let mut cur = &sa_rep[..];
    assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
    let sa_attr = FuseAttrOut::decode(&mut cur).unwrap().attr;
    assert_eq!(sa_attr.uid, 1000);
    assert_eq!(sa_attr.gid, 1000);
    assert_eq!(sa_attr.mode, libc::S_IFREG | 0o755);
    assert_eq!(sa_attr.mtime, 1_700_000_777);
    assert_eq!(cache.get_cached_attr(rw_ino), Some(sa_attr));
}

#[tokio::test]
async fn fuse_setattr_forced_ownership_eperm_noop_mixed_partial_unforced_and_erofs() {
    // --- Case 1: Both force_uid=Some(1000) and force_gid=Some(1000) on host 0:0 file ---
    {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let mut init_state = MockServerState::with_root_owner(0, 0);
        init_state.put_file_mode("/f.txt", b"0123456789", libc::S_IFREG | 0o644);
        let server = spawn_mock_sftp_server(server_io, init_state, MockServerOptions::default());
        let (sftp, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
            .await
            .unwrap();
        let cache = Arc::new(InodeTable::new(
            "/",
            CacheConfig {
                attr_ttl: Duration::from_secs(60),
                entry_ttl: Duration::from_secs(60),
                dir_ttl: Duration::from_secs(60),
                default_uid: 1000,
                default_gid: 1000,
                force_uid: Some(1000),
                force_gid: Some(1000),
            },
        ));
        let fs = FuseFilesystem::new(
            sftp,
            Arc::clone(&cache),
            InFlightWriteBarrier::new(),
            FuseFsConfig::default(),
        );

        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_LOOKUP,
                1,
                FUSE_ROOT_ID,
                b"f.txt\0",
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let f_ino = FuseEntryOut::decode(&mut cur).unwrap().nodeid;

        // 1a. Changing uid away from forced 1000 -> -EPERM, zero SFTP setstat calls.
        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                2,
                f_ino,
                &build_setattr_body(FATTR_UID, 0, 0, 0, 0, 0, 0, 0),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, -libc::EPERM);

        // 1b. Changing gid away from forced 1000 -> -EPERM.
        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                3,
                f_ino,
                &build_setattr_body(FATTR_GID, 0, 0, 0, 0, 0, 0, 2000),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, -libc::EPERM);

        // 1c. Mixed FATTR_SIZE | FATTR_UID with mismatched uid -> -EPERM before mutating size!
        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                4,
                f_ino,
                &build_setattr_body(FATTR_SIZE | FATTR_UID, 0, 2, 0, 0, 0, 999, 0),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, -libc::EPERM);
        assert!(server.state.lock().unwrap().setstat_log.is_empty());
        assert_eq!(
            server
                .state
                .lock()
                .unwrap()
                .read_file("/f.txt")
                .unwrap()
                .len(),
            10
        );

        // 1d. Same forced uid/gid -> no-op, succeeds with ZERO SFTP setstat sent!
        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                5,
                f_ino,
                &build_setattr_body(FATTR_UID | FATTR_GID, 0, 0, 0, 0, 0, 1000, 1000),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let attr = FuseAttrOut::decode(&mut cur).unwrap().attr;
        assert_eq!(attr.uid, 1000);
        assert_eq!(attr.gid, 1000);
        assert!(server.state.lock().unwrap().setstat_log.is_empty());

        // 1e. Mixed FATTR_SIZE | FATTR_UID with same forced uid -> forwards ONLY size, refreshes cache.
        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                6,
                f_ino,
                &build_setattr_body(FATTR_SIZE | FATTR_UID, 0, 4, 0, 0, 0, 1000, 0),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let attr = FuseAttrOut::decode(&mut cur).unwrap().attr;
        assert_eq!(attr.size, 4);
        assert_eq!(attr.uid, 1000);
        assert_eq!(attr.gid, 1000);
        assert_eq!(cache.get_cached_attr(f_ino), Some(attr));
        {
            let st = server.state.lock().unwrap();
            assert_eq!(st.setstat_log.len(), 1);
            assert_eq!(st.setstat_log[0].size, Some(4));
            assert_eq!(st.setstat_log[0].uid, None);
            assert_eq!(st.setstat_log[0].gid, None);
        }

        // 1f. Mixed FATTR_MODE | FATTR_MTIME -> forwards mode & mtime without uid/gid, refreshes cache.
        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                7,
                f_ino,
                &build_setattr_body(
                    FATTR_MODE | FATTR_MTIME,
                    0,
                    0,
                    0,
                    1_700_000_888,
                    0o750,
                    0,
                    0,
                ),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let attr = FuseAttrOut::decode(&mut cur).unwrap().attr;
        assert_eq!(attr.mode, libc::S_IFREG | 0o750);
        assert_eq!(attr.mtime, 1_700_000_888);
        assert_eq!(attr.uid, 1000);
        assert_eq!(attr.gid, 1000);
        assert_eq!(cache.get_cached_attr(f_ino), Some(attr));
        {
            let st = server.state.lock().unwrap();
            assert_eq!(st.setstat_log.len(), 2);
            assert_eq!(st.setstat_log[1].permissions, Some(0o750));
            assert_eq!(st.setstat_log[1].mtime, Some(1_700_000_888));
            assert_eq!(st.setstat_log[1].uid, None);
            assert_eq!(st.setstat_log[1].gid, None);
        }

        // 1g. Mixed FATTR_FH | FATTR_SIZE | FATTR_GID (open handle fsetstat path).
        let mut open_body = BytesMut::new();
        open_body.put_u32_le(libc::O_RDWR as u32);
        open_body.put_u32_le(0);
        let open_rep = fs
            .handle_raw_request(&build_fuse_request(FUSE_OPEN, 8, f_ino, &open_body))
            .await
            .unwrap();
        let mut cur = &open_rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let fh = FuseOpenOut::decode(&mut cur).unwrap().fh;

        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                9,
                f_ino,
                &build_setattr_body(FATTR_FH | FATTR_SIZE | FATTR_GID, fh, 2, 0, 0, 0, 0, 1000),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let attr = FuseAttrOut::decode(&mut cur).unwrap().attr;
        assert_eq!(attr.size, 2);
        assert_eq!(attr.uid, 1000);
        assert_eq!(attr.gid, 1000);
        {
            let st = server.state.lock().unwrap();
            assert_eq!(st.setstat_log.len(), 3);
            assert_eq!(st.setstat_log[2].size, Some(2));
            assert_eq!(st.setstat_log[2].uid, None);
            assert_eq!(st.setstat_log[2].gid, None);
        }
    }

    // --- Case 2: Explicit force_uid=Some(0), force_gid=Some(0) on remote 1000:1000 file ---
    {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let mut init_state = MockServerState::with_root_owner(1000, 1000);
        init_state.put_file("/z.txt", b"zero");
        let server = spawn_mock_sftp_server(server_io, init_state, MockServerOptions::default());
        let (sftp, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
            .await
            .unwrap();
        let fs = FuseFilesystem::new(
            sftp,
            Arc::new(InodeTable::new(
                "/",
                CacheConfig {
                    default_uid: 1000,
                    default_gid: 1000,
                    force_uid: Some(0),
                    force_gid: Some(0),
                    ..CacheConfig::default()
                },
            )),
            InFlightWriteBarrier::new(),
            FuseFsConfig::default(),
        );

        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_LOOKUP,
                1,
                FUSE_ROOT_ID,
                b"z.txt\0",
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let entry = FuseEntryOut::decode(&mut cur).unwrap();
        assert_eq!(entry.attr.uid, 0);
        assert_eq!(entry.attr.gid, 0);

        // Matching forced 0:0 is a no-op.
        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                2,
                entry.nodeid,
                &build_setattr_body(FATTR_UID | FATTR_GID, 0, 0, 0, 0, 0, 0, 0),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        assert!(server.state.lock().unwrap().setstat_log.is_empty());

        // Attempting to change to 1000 returns -EPERM.
        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                3,
                entry.nodeid,
                &build_setattr_body(FATTR_UID, 0, 0, 0, 0, 0, 1000, 0),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, -libc::EPERM);
    }

    // --- Case 3: Partial force (force_uid=Some(1000), force_gid=None) preserves remote uid ---
    {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let mut init_state = MockServerState::with_root_owner(501, 501);
        init_state.put_file("/p.txt", b"partial");
        let server = spawn_mock_sftp_server(server_io, init_state, MockServerOptions::default());
        let (sftp, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
            .await
            .unwrap();
        let fs = FuseFilesystem::new(
            sftp,
            Arc::new(InodeTable::new(
                "/",
                CacheConfig {
                    default_uid: 1000,
                    default_gid: 1000,
                    force_uid: Some(1000),
                    force_gid: None,
                    ..CacheConfig::default()
                },
            )),
            InFlightWriteBarrier::new(),
            FuseFsConfig::default(),
        );

        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_LOOKUP,
                1,
                FUSE_ROOT_ID,
                b"p.txt\0",
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let entry = FuseEntryOut::decode(&mut cur).unwrap();
        assert_eq!(entry.attr.uid, 1000);
        assert_eq!(entry.attr.gid, 501);

        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                2,
                entry.nodeid,
                &build_setattr_body(FATTR_GID, 0, 0, 0, 0, 0, 0, 2000),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let attr = FuseAttrOut::decode(&mut cur).unwrap().attr;
        assert_eq!(attr.uid, 1000);
        assert_eq!(attr.gid, 2000);
        let st = server.state.lock().unwrap();
        assert_eq!(st.setstat_log.len(), 1);
        assert_eq!(st.setstat_log[0].uid, Some(501));
        assert_eq!(st.setstat_log[0].gid, Some(2000));
    }

    // --- Case 4: Unforced (force_uid=None, force_gid=None) preserves existing forwarding ---
    {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let mut init_state = MockServerState::with_root_owner(1000, 1000);
        init_state.put_file("/u.txt", b"unforced");
        let server = spawn_mock_sftp_server(server_io, init_state, MockServerOptions::default());
        let (sftp, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
            .await
            .unwrap();
        let fs = FuseFilesystem::new(
            sftp,
            Arc::new(InodeTable::new("/", CacheConfig::default())),
            InFlightWriteBarrier::new(),
            FuseFsConfig::default(),
        );

        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_LOOKUP,
                1,
                FUSE_ROOT_ID,
                b"u.txt\0",
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let f_ino = FuseEntryOut::decode(&mut cur).unwrap().nodeid;

        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_SETATTR,
                2,
                f_ino,
                &build_setattr_body(FATTR_UID | FATTR_GID, 0, 0, 0, 0, 0, 501, 502),
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let attr = FuseAttrOut::decode(&mut cur).unwrap().attr;
        assert_eq!(attr.uid, 501);
        assert_eq!(attr.gid, 502);
        let st = server.state.lock().unwrap();
        assert_eq!(st.setstat_log.len(), 1);
        assert_eq!(st.setstat_log[0].uid, Some(501));
        assert_eq!(st.setstat_log[0].gid, Some(502));
    }

    // --- Case 5: read_only mount rejects SETATTR with -EROFS ---
    {
        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let mut init_state = MockServerState::with_root_owner(0, 0);
        init_state.put_file("/ro.txt", b"immutable");
        let _server = spawn_mock_sftp_server(server_io, init_state, MockServerOptions::default());
        let (sftp, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
            .await
            .unwrap();
        let fs = FuseFilesystem::new(
            sftp,
            Arc::new(InodeTable::new(
                "/",
                CacheConfig {
                    default_uid: 1000,
                    default_gid: 1000,
                    force_uid: Some(1000),
                    force_gid: Some(1000),
                    ..CacheConfig::default()
                },
            )),
            InFlightWriteBarrier::new(),
            FuseFsConfig {
                read_only: true,
                ..FuseFsConfig::default()
            },
        );

        let rep = fs
            .handle_raw_request(&build_fuse_request(
                FUSE_LOOKUP,
                1,
                FUSE_ROOT_ID,
                b"ro.txt\0",
            ))
            .await
            .unwrap();
        let mut cur = &rep[..];
        assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, 0);
        let ro_ino = FuseEntryOut::decode(&mut cur).unwrap().nodeid;

        for (unique, body) in [
            (2, build_setattr_body(FATTR_SIZE, 0, 0, 0, 0, 0, 0, 0)),
            (3, build_setattr_body(FATTR_UID, 0, 0, 0, 0, 0, 0, 0)),
        ] {
            let rep = fs
                .handle_raw_request(&build_fuse_request(FUSE_SETATTR, unique, ro_ino, &body))
                .await
                .unwrap();
            let mut cur = &rep[..];
            assert_eq!(FuseOutHeader::decode(&mut cur).unwrap().error, -libc::EROFS);
        }
    }
}
