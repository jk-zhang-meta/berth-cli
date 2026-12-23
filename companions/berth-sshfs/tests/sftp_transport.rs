//! Integration tests for SFTP v3 wire codec, 1 MiB pipelined concurrent I/O,
//! vendor extensions, fallback behavior, and authentic `russh` SSH host-key pinning.

mod common;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId};

use berth_sshfs::sftp_client::{
    SftpClient, SftpClientConfig, SshConnectConfig, build_ssh_client_config,
    connect_ssh_sftp_over_stream, parse_openssh_pubkey,
};
use berth_sshfs::sftp_wire::*;

use common::{MockServerOptions, MockServerState, spawn_mock_sftp_server};

#[test]
fn sftp_v3_and_extended_packet_roundtrip() {
    let attrs = SftpAttrs {
        size: Some(65536),
        uid: Some(1000),
        gid: Some(1000),
        permissions: Some(libc::S_IFREG | 0o644),
        atime: Some(1_700_000_001),
        mtime: Some(1_700_000_002),
        extended: vec![("nlink".to_owned(), 2u32.to_be_bytes().to_vec())],
    };
    let bin_handle = SftpHandle(vec![0x00, 0x00, 0x00, 0x80]);

    let packets = vec![
        SftpPacket::Init {
            version: 3,
            extensions: vec![("ext".to_owned(), "1".to_owned())],
        },
        SftpPacket::Version {
            version: 3,
            extensions: HashMap::from([(EXT_POSIX_RENAME.to_owned(), "1".to_owned())]),
        },
        SftpPacket::Open {
            id: 1,
            filename: "/workspace/a.txt".to_owned(),
            pflags: SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT,
            attrs: attrs.clone(),
        },
        SftpPacket::Close {
            id: 2,
            handle: bin_handle.clone(),
        },
        SftpPacket::Read {
            id: 3,
            handle: bin_handle.clone(),
            offset: 4096,
            len: MAX_IO_CHUNK_BYTES as u32,
        },
        SftpPacket::Write {
            id: 4,
            handle: bin_handle.clone(),
            offset: 0,
            data: Bytes::from_static(b"hello world"),
        },
        SftpPacket::Lstat {
            id: 5,
            path: "/a".to_owned(),
        },
        SftpPacket::Fstat {
            id: 6,
            handle: bin_handle.clone(),
        },
        SftpPacket::Setstat {
            id: 7,
            path: "/a".to_owned(),
            attrs: attrs.clone(),
        },
        SftpPacket::Fsetstat {
            id: 8,
            handle: bin_handle.clone(),
            attrs: attrs.clone(),
        },
        SftpPacket::Opendir {
            id: 9,
            path: "/dir".to_owned(),
        },
        SftpPacket::Readdir {
            id: 10,
            handle: bin_handle.clone(),
        },
        SftpPacket::Remove {
            id: 11,
            filename: "/a".to_owned(),
        },
        SftpPacket::Mkdir {
            id: 12,
            path: "/dir2".to_owned(),
            attrs: attrs.clone(),
        },
        SftpPacket::Rmdir {
            id: 13,
            path: "/dir2".to_owned(),
        },
        SftpPacket::Realpath {
            id: 14,
            path: ".".to_owned(),
        },
        SftpPacket::Stat {
            id: 15,
            path: "/a".to_owned(),
        },
        SftpPacket::Rename {
            id: 16,
            oldpath: "/a".to_owned(),
            newpath: "/b".to_owned(),
        },
        SftpPacket::Readlink {
            id: 17,
            path: "/sym".to_owned(),
        },
        SftpPacket::Symlink {
            id: 18,
            linkpath: "/sym".to_owned(),
            targetpath: "/target".to_owned(),
        },
        SftpPacket::Status {
            id: 19,
            code: SftpStatusCode::NoSuchFile,
            message: "not found".to_owned(),
            language: "en".to_owned(),
        },
        SftpPacket::Handle {
            id: 20,
            handle: bin_handle,
        },
        SftpPacket::Data {
            id: 21,
            data: Bytes::from_static(b"\x00\xff\x01"),
        },
        SftpPacket::Name {
            id: 22,
            entries: vec![SftpNameEntry {
                filename: "file.rs".to_owned(),
                longname: "-rw-r--r-- 1 u g 65536 file.rs".to_owned(),
                attrs: attrs.clone(),
            }],
        },
        SftpPacket::Attrs { id: 23, attrs },
        SftpPacket::Extended {
            id: 24,
            request: EXT_POSIX_RENAME.to_owned(),
            data: encode_two_paths_payload("/old", "/new"),
        },
        SftpPacket::ExtendedReply {
            id: 25,
            data: encode_barrier_ack_payload(99),
        },
    ];

    for pkt in packets {
        let framed = pkt.encode_framed().unwrap();
        let len = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
        assert_eq!(len, framed.len() - 4);
        let decoded = SftpPacket::decode_body(&framed[4..]).unwrap();
        assert_eq!(decoded, pkt);
    }
}

#[test]
fn notify_inval_decodes_all_wire_framing_variants() {
    let notif = InvalNotification {
        seq: 42,
        kind: InvalKind::Entry,
        path: "/src/main.rs".to_owned(),
        parent: Some("/src".to_owned()),
        name: Some("main.rs".to_owned()),
    };
    let json = serde_json::to_vec(&notif).unwrap();

    // Variant 1: raw JSON in ExtendedReply(id=0).
    assert_eq!(decode_notify_inval_payload(&json).unwrap(), notif);

    // Variant 2: SSH string length-prefixed JSON.
    let mut v2 = BytesMut::new();
    v2.put_u32(json.len() as u32);
    v2.put_slice(&json);
    assert_eq!(decode_notify_inval_payload(&v2).unwrap(), notif);

    // Variant 3: SSH string "notify-inval@openssh.ext" + raw JSON.
    let mut v3 = BytesMut::new();
    v3.put_u32(EXT_NOTIFY_INVAL.len() as u32);
    v3.put_slice(EXT_NOTIFY_INVAL.as_bytes());
    v3.put_slice(&json);
    assert_eq!(decode_notify_inval_payload(&v3).unwrap(), notif);

    // Variant 4: SSH string "notify-inval@openssh.ext" + SSH string JSON.
    let mut v4 = BytesMut::new();
    v4.put_u32(EXT_NOTIFY_INVAL.len() as u32);
    v4.put_slice(EXT_NOTIFY_INVAL.as_bytes());
    v4.put_u32(json.len() as u32);
    v4.put_slice(&json);
    assert_eq!(decode_notify_inval_payload(&v4).unwrap(), notif);
}

#[tokio::test]
async fn pipelined_1mib_concurrent_read_write_out_of_order_and_backpressure() {
    let (client_io, server_io) = tokio::io::duplex(4 * 1024 * 1024);
    let mut init = MockServerState::with_root();
    init.put_file("/big.bin", &[]);

    let server = spawn_mock_sftp_server(
        server_io,
        init,
        MockServerOptions {
            reorder_io: true,
            ..MockServerOptions::default()
        },
    );

    // Cap in-flight requests to 3 to verify semaphore backpressure across 5 x 1 MiB chunks.
    let cfg = SftpClientConfig {
        max_in_flight: 3,
        io_chunk_bytes: MAX_IO_CHUNK_BYTES,
        ..SftpClientConfig::default()
    };
    let (client, _notify_rx) = SftpClient::connect_stream(client_io, cfg).await.unwrap();

    // 4.5 MiB deterministic payload spanning 5 pipelined 1 MiB chunks.
    let total_len = 4 * MAX_IO_CHUNK_BYTES + (MAX_IO_CHUNK_BYTES / 2);
    let payload: Vec<u8> = (0..total_len)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 11)) & 0xff) as u8)
        .collect();

    let handle = client
        .open(
            "/big.bin",
            SSH_FXF_READ | SSH_FXF_WRITE,
            SftpAttrs::default(),
        )
        .await
        .unwrap();
    let written = client
        .write_all_pipelined(&handle, 0, Bytes::from(payload.clone()))
        .await
        .unwrap();
    assert_eq!(written, total_len);

    // Verify backpressure semaphore was honored AND concurrency occurred (>1 in flight, <=3 max).
    let max_seen = server.max_observed_io.load(Ordering::Acquire);
    assert!(
        (2..=3).contains(&max_seen),
        "expected pipelined concurrency in [2..=3], got {max_seen}"
    );

    // Read back with out-of-order server replies + request beyond EOF to verify clean truncation.
    let read_back = client
        .read_range_pipelined(&handle, 0, total_len + 128 * 1024)
        .await
        .unwrap();
    assert_eq!(read_back.len(), total_len);
    assert_eq!(read_back, payload);

    client.close(&handle).await.unwrap();
}

#[tokio::test]
async fn vendor_extensions_and_readdirplus_roundtrip() {
    let (client_io, server_io) = tokio::io::duplex(512 * 1024);
    let mut init = MockServerState::with_root();
    init.put_dir("/work");
    init.put_file("/work/alpha.txt", b"alpha-v1");
    init.put_file("/work/beta.txt", b"beta-old");

    let server = spawn_mock_sftp_server(server_io, init, MockServerOptions::default());
    let (client, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
        .await
        .unwrap();

    // posix-rename@openssh.com overwrites existing destination atomically.
    client
        .posix_rename("/work/alpha.txt", "/work/beta.txt")
        .await
        .unwrap();
    assert_eq!(
        server.state.lock().unwrap().read_file("/work/beta.txt"),
        Some(b"alpha-v1".to_vec())
    );
    assert_eq!(server.state.lock().unwrap().posix_rename_count, 1);

    // hardlink@openssh.com shares data between both names.
    client
        .hardlink("/work/beta.txt", "/work/beta-link.txt")
        .await
        .unwrap();
    assert_eq!(server.state.lock().unwrap().hardlink_count, 1);

    // Write via hardlink + fsync@openssh.com.
    let h = client
        .open("/work/beta-link.txt", SSH_FXF_WRITE, SftpAttrs::default())
        .await
        .unwrap();
    client
        .write(&h, 0, Bytes::from_static(b"updated!"))
        .await
        .unwrap();
    client.fsync(&h).await.unwrap();
    client.close(&h).await.unwrap();
    assert_eq!(server.state.lock().unwrap().fsync_count, 1);
    assert_eq!(
        server.state.lock().unwrap().read_file("/work/beta.txt"),
        Some(b"updated!".to_vec())
    );

    // statvfs@openssh.com.
    let st = client.statvfs("/work").await.unwrap();
    assert_eq!(st.bsize, 4096);
    assert_eq!(st.blocks, 1_000_000);
    assert_eq!(st.namemax, 255);

    // readdirplus@openssh.ext batched in one roundtrip.
    let entries = client.readdirplus("/work").await.unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.filename.as_str()).collect();
    assert_eq!(names, vec!["beta-link.txt", "beta.txt"]);
    assert_eq!(server.state.lock().unwrap().readdirplus_count, 1);
    assert_eq!(server.state.lock().unwrap().standard_readdir_count, 0);
}

#[tokio::test]
async fn readdirplus_automatically_falls_back_when_not_advertised() {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let mut init = MockServerState::with_root();
    init.put_dir("/plain");
    init.put_file("/plain/one.txt", b"1");
    init.put_file("/plain/two.txt", b"22");

    let server = spawn_mock_sftp_server(
        server_io,
        init,
        MockServerOptions {
            advertise_extensions: true,
            advertise_readdirplus: false,
            ..MockServerOptions::default()
        },
    );
    let (client, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
        .await
        .unwrap();
    assert!(!client.supports_extension(EXT_READDIRPLUS));

    let entries = client.readdirplus("/plain").await.unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.filename.as_str()).collect();
    assert_eq!(names, vec!["one.txt", "two.txt"]);
    assert_eq!(server.state.lock().unwrap().readdirplus_count, 0);
    assert!(server.state.lock().unwrap().standard_readdir_count >= 1);
}

// ---- Real `russh` SSH transport test (Ed25519 auth + pinned host key + AES-128-GCM + SFTP) ----

struct TestSshServer {
    allowed_client_key: PublicKey,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    sftp_state: MockServerState,
}

impl server::Handler for TestSshServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        public_key: &PublicKey,
    ) -> Result<server::Auth, Self::Error> {
        if public_key.key_data() == self.allowed_client_key.key_data() {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().unwrap().insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let Some(channel) = self.channels.lock().unwrap().remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        session.channel_success(channel_id)?;
        let stream = channel.into_stream();
        let _ = spawn_mock_sftp_server(
            stream,
            self.sftp_state.clone_for_test(),
            MockServerOptions::default(),
        );
        Ok(())
    }
}

trait CloneState {
    fn clone_for_test(&self) -> Self;
}

impl CloneState for MockServerState {
    fn clone_for_test(&self) -> Self {
        let mut s = MockServerState::with_root();
        for (k, v) in &self.nodes {
            s.nodes.insert(k.clone(), v.clone());
        }
        s
    }
}

#[tokio::test]
async fn real_russh_ssh_ed25519_pinned_host_key_and_aes128_gcm() {
    let mut rng = russh::keys::key::safe_rng();
    let server_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let wrong_server_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let client_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();

    // Confirm AES-128-GCM is preferred first in our SSH client config.
    let cfg_ok = SshConnectConfig {
        host: "10.200.0.10".to_owned(),
        port: 22,
        username: "agent".to_owned(),
        client_private_key: client_key.clone(),
        pinned_host_pubkey: parse_openssh_pubkey(&server_key.public_key().to_openssh().unwrap())
            .unwrap(),
        connect_timeout: Duration::from_secs(5),
        keepalive_interval: None,
        keepalive_max: 3,
        sftp: SftpClientConfig::default(),
    };
    let russh_cfg = build_ssh_client_config(&cfg_ok);
    assert_eq!(russh_cfg.preferred.cipher[0], russh::cipher::AES_128_GCM);

    // Start real russh server over duplex stream.
    let mut srv_cfg = server::Config::default();
    srv_cfg.keys.push(server_key.clone());
    srv_cfg.preferred.cipher = std::borrow::Cow::Borrowed(&[russh::cipher::AES_128_GCM]);
    let srv_cfg = Arc::new(srv_cfg);

    let mut fs_state = MockServerState::with_root();
    fs_state.put_file("/hello.txt", b"authentic-ssh-sftp");

    let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
    let srv_handler = TestSshServer {
        allowed_client_key: client_key.public_key().clone(),
        channels: Arc::new(Mutex::new(HashMap::new())),
        sftp_state: fs_state.clone_for_test(),
    };
    tokio::spawn({
        let srv_cfg = Arc::clone(&srv_cfg);
        async move {
            let _ = server::run_stream(srv_cfg, server_stream, srv_handler).await;
        }
    });

    // 1. Valid pinned Ed25519 host key succeeds and serves SFTP over encrypted SSH!
    let (session, _notify_rx) = connect_ssh_sftp_over_stream(&cfg_ok, client_stream)
        .await
        .unwrap();
    let h = session
        .client
        .open("/hello.txt", SSH_FXF_READ, SftpAttrs::default())
        .await
        .unwrap();
    let got = session.client.read(&h, 0, 64).await.unwrap();
    assert_eq!(got.as_ref(), b"authentic-ssh-sftp");
    session.client.close(&h).await.unwrap();
    session.disconnect().await;

    // 2. Wrong pinned Ed25519 host key MUST be rejected with HostKeyMismatch!
    let (bad_client_stream, bad_server_stream) = tokio::io::duplex(256 * 1024);
    let srv_handler2 = TestSshServer {
        allowed_client_key: client_key.public_key().clone(),
        channels: Arc::new(Mutex::new(HashMap::new())),
        sftp_state: fs_state,
    };
    tokio::spawn(async move {
        let _ = server::run_stream(srv_cfg, bad_server_stream, srv_handler2).await;
    });

    let mut cfg_bad = cfg_ok;
    cfg_bad.pinned_host_pubkey = wrong_server_key.public_key().clone();
    let err = match connect_ssh_sftp_over_stream(&cfg_bad, bad_client_stream).await {
        Ok(_) => panic!("mismatched host key must fail"),
        Err(e) => e,
    };
    assert!(
        matches!(err, SftpError::HostKeyMismatch(_)),
        "expected HostKeyMismatch, got {err:?}"
    );
}

#[tokio::test]
async fn sftp_transport_drop_wakes_all_in_flight_waiters_without_hanging() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (mut srv_rd, mut srv_wr) = tokio::io::split(server_io);

    // Complete INIT/VERSION handshake, then drop the server stream mid-RPC!
    let server_task = tokio::spawn(async move {
        let _init = berth_sshfs::sftp_client::read_framed_packet(&mut srv_rd)
            .await
            .unwrap();
        let ver = SftpPacket::Version {
            version: SFTP_VERSION_3,
            extensions: HashMap::new(),
        };
        tokio::io::AsyncWriteExt::write_all(&mut srv_wr, &ver.encode_framed().unwrap())
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::flush(&mut srv_wr).await.unwrap();

        // Read first request then abruptly close transport without replying.
        let _req = berth_sshfs::sftp_client::read_framed_packet(&mut srv_rd).await;
        drop(srv_rd);
        drop(srv_wr);
    });

    let (client, _rx) = SftpClient::connect_stream(client_io, SftpClientConfig::default())
        .await
        .unwrap();

    let err = tokio::time::timeout(Duration::from_secs(3), client.lstat("/any"))
        .await
        .expect("lstat hung instead of waking on transport close")
        .unwrap_err();
    assert!(matches!(err, SftpError::TransportClosed));
    server_task.await.unwrap();
}

#[tokio::test]
async fn chunked_write_advances_offsets_accurately_and_fails_closed_on_error_or_overflow() {
    // 1. Multi-chunk sequential `write` loops across `io_chunk_bytes` and advances offsets accurately.
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let mut init = MockServerState::with_root();
    init.put_file("/chunked.bin", &[0u8; 200]);

    let server = spawn_mock_sftp_server(server_io, init, MockServerOptions::default());
    let cfg = SftpClientConfig {
        io_chunk_bytes: 4096,
        ..SftpClientConfig::default()
    };
    let (client, _rx) = SftpClient::connect_stream(client_io, cfg.clone())
        .await
        .unwrap();

    let payload: Vec<u8> = (0..10_000usize)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xff) as u8)
        .collect();
    let handle = client
        .open(
            "/chunked.bin",
            SSH_FXF_READ | SSH_FXF_WRITE,
            SftpAttrs::default(),
        )
        .await
        .unwrap();

    let written = client
        .write(&handle, 137, Bytes::from(payload.clone()))
        .await
        .unwrap();
    assert_eq!(written, payload.len());
    assert_eq!(
        server.state.lock().unwrap().write_chunks,
        vec![(137, 4096), (4233, 4096), (8329, 1808)]
    );
    let stored = server
        .state
        .lock()
        .unwrap()
        .read_file("/chunked.bin")
        .unwrap();
    assert_eq!(stored.len(), 137 + payload.len());
    assert_eq!(&stored[..137], &[0u8; 137][..]);
    assert_eq!(&stored[137..], &payload[..]);

    // 2. Offset overflow MUST fail closed without sending any write packets.
    let prev_chunks = server.state.lock().unwrap().write_chunks.len();
    let err_seq = client
        .write(&handle, u64::MAX - 4, Bytes::from_static(b"0123456789"))
        .await
        .unwrap_err();
    assert_eq!(err_seq.to_errno(), libc::EFBIG);
    let err_pipe = client
        .write_all_pipelined(&handle, u64::MAX - 4, Bytes::from_static(b"0123456789"))
        .await
        .unwrap_err();
    assert_eq!(err_pipe.to_errno(), libc::EFBIG);
    assert_eq!(server.state.lock().unwrap().write_chunks.len(), prev_chunks);
    client.close(&handle).await.unwrap();

    // 3. Mid-stream chunk failure MUST fail closed for BOTH `write` and `write_all_pipelined`.
    let (client_io2, server_io2) = tokio::io::duplex(256 * 1024);
    let mut init2 = MockServerState::with_root();
    init2.put_file("/fail.bin", &[]);
    let _server2 = spawn_mock_sftp_server(
        server_io2,
        init2,
        MockServerOptions {
            fail_write_at_offset: Some(4096),
            ..MockServerOptions::default()
        },
    );
    let (client2, _rx2) = SftpClient::connect_stream(client_io2, cfg).await.unwrap();
    let h2 = client2
        .open("/fail.bin", SSH_FXF_WRITE, SftpAttrs::default())
        .await
        .unwrap();

    let err_w = client2
        .write(&h2, 0, Bytes::from(vec![0xAB; 10_000]))
        .await
        .unwrap_err();
    assert!(matches!(
        err_w,
        SftpError::Status {
            code: SftpStatusCode::Failure,
            ..
        }
    ));

    let err_p = client2
        .write_all_pipelined(&h2, 0, Bytes::from(vec![0xCD; 12_000]))
        .await
        .unwrap_err();
    assert!(matches!(
        err_p,
        SftpError::Status {
            code: SftpStatusCode::Failure,
            ..
        }
    ));
    client2.close(&h2).await.unwrap();
}
