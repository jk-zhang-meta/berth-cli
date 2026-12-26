use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use berth_guestd::init::{GUEST_INBOX_DIR, MockGuestOsOps, contains_forbidden_guest_brand};
use berth_guestd::session::{MockMountRunner, NamespaceMode, StreamBind};
use berth_guestd::session_sync::{reassemble_sync_chunks, sha256_hex};
use berth_guestd::status::{PublishedStatusRecord, QUOTA_FILENAME, WORKSTATION_PROMPT_FILENAME};
use berth_guestd::{GuestDaemon, GuestDaemonConfig, SyncSourceConfig, SyncSourceKind};
use berth_protocol::{
    BarrierPhase, ChannelKind, ControlEnvelope, ControlMessage, PROTOCOL_VERSION, StreamMux,
    SyncedAssetFile,
};
use bytes::Bytes;
use rusqlite::Connection;
use serde_json::json;

fn make_daemon_config(base: &std::path::Path) -> GuestDaemonConfig {
    GuestDaemonConfig {
        vm_epoch: 42,
        guest_version: "8.0.0-test".to_string(),
        sessions_base_dir: base.join("sessions"),
        home_dir: base.join("home/dev"),
        fusectl_root: base.join("fusectl"),
        mountinfo_path: base.join("mountinfo"),
        namespace_mode: NamespaceMode::Simulated,
        dev_uid: 1000,
        dev_gid: 1000,
        sync_sources: Vec::new(),
        auto_discover_sync_sources: true,
        default_account_key: "default".to_string(),
    }
}

fn start_session_msg(session_id: &str, argv: Vec<&str>, prompt: Option<&str>) -> ControlMessage {
    let mut env = BTreeMap::new();
    env.insert(
        "BERTH_LEAK_TEST".to_string(),
        "must_be_stripped".to_string(),
    );
    env.insert("SAFE_VAR".to_string(), "ok".to_string());
    ControlMessage::StartSession {
        session_id: session_id.to_string(),
        agent: "claude".to_string(),
        argv: argv.into_iter().map(String::from).collect(),
        env,
        guest_cwd: "/workspace".to_string(),
        term: "xterm-256color".to_string(),
        cols: 120,
        rows: 40,
        workstation_enabled: true,
        read_only_workspace: false,
        prompt_file_path: Some("/run/berth/legacy-should-be-ignored.txt".to_string()),
        prompt_content: prompt.map(String::from),
        gateway_loopback_port: 18443,
        session_token: "super-secret-token-never-expose".to_string(),
        timezone: None,
        locale: None,
        strict_region: false,
        workstation_host_os: Some("linux".to_string()),
        workstation_host_arch: Some("x86_64".to_string()),
        workstation_shell: Some("/bin/sh".to_string()),
        workstation_mode: Some("standard".to_string()),
    }
}

#[tokio::test]
async fn two_concurrent_sessions_have_isolated_status_inbox_and_netframe_streams() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    fs::create_dir_all(&cfg.home_dir).expect("mkdir home");

    let mock_ops = Arc::new(MockGuestOsOps::new().with_fstrim_bytes(4096));
    let daemon = GuestDaemon::new(cfg.clone(), mock_ops.clone());

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(server_io).await })
    };

    let client_mux = StreamMux::new_client(client_io);
    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("open control");

    // 1. Handshake
    ctrl.send_control(&ControlEnvelope::new(
        1,
        ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            vm_epoch: 42,
            account_key: "acct-main".to_string(),
            client_nonce: "n1".to_string(),
        },
    ))
    .await
    .expect("send hello");
    let ack = ctrl.recv_control().await.expect("recv hello").expect("ack");
    assert!(matches!(
        ack.payload,
        ControlMessage::HelloAck { vm_epoch: 42, .. }
    ));

    // 2. Start two concurrent sessions (alpha & beta).
    ctrl.send_control(&ControlEnvelope::new(
        2,
        start_session_msg(
            "sess-alpha",
            vec!["/bin/sh", "-c", "sleep 20"],
            Some("alpha prompt"),
        ),
    ))
    .await
    .expect("start alpha");
    let r_alpha = ctrl
        .recv_control()
        .await
        .expect("recv")
        .expect("alpha started");
    assert!(matches!(
        r_alpha.payload,
        ControlMessage::SessionStarted { ref session_id, pid } if session_id == "sess-alpha" && pid > 0
    ));

    ctrl.send_control(&ControlEnvelope::new(
        3,
        start_session_msg(
            "sess-beta",
            vec!["/bin/sh", "-c", "sleep 20"],
            Some("beta prompt"),
        ),
    ))
    .await
    .expect("start beta");
    let r_beta = ctrl
        .recv_control()
        .await
        .expect("recv")
        .expect("beta started");
    assert!(matches!(
        r_beta.payload,
        ControlMessage::SessionStarted { ref session_id, pid } if session_id == "sess-beta" && pid > 0
    ));

    let ctx_alpha = daemon
        .session_manager()
        .get("sess-alpha")
        .expect("ctx alpha");
    let ctx_beta = daemon.session_manager().get("sess-beta").expect("ctx beta");

    // Verify prompts landed in separate neutral paths (never `/run/berth/...`).
    assert_eq!(
        fs::read_to_string(
            ctx_alpha
                .paths
                .sys_state_dir
                .join(WORKSTATION_PROMPT_FILENAME)
        )
        .expect("alpha prompt"),
        "alpha prompt"
    );
    assert_eq!(
        fs::read_to_string(
            ctx_beta
                .paths
                .sys_state_dir
                .join(WORKSTATION_PROMPT_FILENAME)
        )
        .expect("beta prompt"),
        "beta prompt"
    );

    // 3. Push distinct StatusSnapshots over ChannelKind::StatusPush.
    let status_stream = client_mux
        .open_stream(ChannelKind::StatusPush)
        .await
        .expect("open status push");
    status_stream
        .send_control(&ControlEnvelope::new(
            10,
            ControlMessage::StatusSnapshot {
                schema_version: 2,
                session_id: "sess-alpha".to_string(),
                lease_generation: 1,
                sequence: 1,
                updated_at_unix: 1_760_000_000,
                expires_at_unix: None,
                stale: false,
                account_label: "acct-alpha".to_string(),
                workspace_label: "ws-alpha".to_string(),
                platform: "linux".to_string(),
                account_type: "oauth".to_string(),
                auth_mode: "gateway".to_string(),
                payload_json: json!({"quota_pct": 91}),
            },
        ))
        .await
        .expect("push alpha status");
    status_stream
        .send_control(&ControlEnvelope::new(
            11,
            ControlMessage::StatusSnapshot {
                schema_version: 2,
                session_id: "sess-beta".to_string(),
                lease_generation: 1,
                sequence: 1,
                updated_at_unix: 1_760_000_000,
                expires_at_unix: None,
                stale: false,
                account_label: "acct-beta".to_string(),
                workspace_label: "ws-beta".to_string(),
                platform: "linux".to_string(),
                account_type: "api_key".to_string(),
                auth_mode: "direct".to_string(),
                payload_json: json!({"quota_pct": 14}),
            },
        ))
        .await
        .expect("push beta status");

    // Wait briefly for both atomic quota.json files to appear.
    let alpha_quota_path = ctx_alpha.paths.sys_state_dir.join(QUOTA_FILENAME);
    let beta_quota_path = ctx_beta.paths.sys_state_dir.join(QUOTA_FILENAME);
    for _ in 0..50 {
        if alpha_quota_path.exists() && beta_quota_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let alpha_raw = fs::read_to_string(&alpha_quota_path).expect("alpha quota");
    let beta_raw = fs::read_to_string(&beta_quota_path).expect("beta quota");
    assert!(!contains_forbidden_guest_brand(&alpha_raw));
    assert!(!contains_forbidden_guest_brand(&beta_raw));

    let alpha_status: PublishedStatusRecord = serde_json::from_str(&alpha_raw).expect("parse a");
    let beta_status: PublishedStatusRecord = serde_json::from_str(&beta_raw).expect("parse b");
    assert_eq!(alpha_status.account_label, "acct-alpha");
    assert_eq!(alpha_status.payload["quota_pct"], 91);
    assert_eq!(beta_status.account_label, "acct-beta");
    assert_eq!(beta_status.payload["quota_pct"], 14);
    assert!(!alpha_raw.contains("acct-beta"));
    assert!(!beta_raw.contains("acct-alpha"));

    // 4. Deliver distinct inbox attachments over ChannelKind::InboxPush and verify zero cross-leak.
    let inbox_stream = client_mux
        .open_stream(ChannelKind::InboxPush)
        .await
        .expect("open inbox");

    let alpha_body = b"secret attachment for alpha only";
    inbox_stream
        .send_control(&ControlEnvelope::new(
            20,
            ControlMessage::InboxDeliver {
                session_id: "sess-alpha".to_string(),
                file_id: "f-a".to_string(),
                filename: "alpha.txt".to_string(),
                sha256_hex: sha256_hex(alpha_body),
                size_bytes: alpha_body.len() as u64,
                mime: "text/plain".to_string(),
                data_b64: BASE64_STD.encode(alpha_body),
            },
        ))
        .await
        .expect("deliver alpha");
    let ack_a = inbox_stream
        .recv_control()
        .await
        .expect("recv")
        .expect("ack a");
    assert_eq!(
        ack_a.payload,
        ControlMessage::InboxDeliverAck {
            session_id: "sess-alpha".to_string(),
            guest_path: format!("{GUEST_INBOX_DIR}/alpha.txt"),
            ok: true,
            error: None,
        }
    );

    let beta_body = b"secret attachment for beta only";
    inbox_stream
        .send_control(&ControlEnvelope::new(
            21,
            ControlMessage::InboxDeliver {
                session_id: "sess-beta".to_string(),
                file_id: "f-b".to_string(),
                filename: "beta.txt".to_string(),
                sha256_hex: sha256_hex(beta_body),
                size_bytes: beta_body.len() as u64,
                mime: "text/plain".to_string(),
                data_b64: BASE64_STD.encode(beta_body),
            },
        ))
        .await
        .expect("deliver beta");
    let ack_b = inbox_stream
        .recv_control()
        .await
        .expect("recv")
        .expect("ack b");
    assert_eq!(
        ack_b.payload,
        ControlMessage::InboxDeliverAck {
            session_id: "sess-beta".to_string(),
            guest_path: format!("{GUEST_INBOX_DIR}/beta.txt"),
            ok: true,
            error: None,
        }
    );

    assert!(ctx_alpha.paths.inbox_dir.join("alpha.txt").exists());
    assert!(!ctx_alpha.paths.inbox_dir.join("beta.txt").exists());
    assert!(ctx_beta.paths.inbox_dir.join("beta.txt").exists());
    assert!(!ctx_beta.paths.inbox_dir.join("alpha.txt").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode_a = fs::metadata(ctx_alpha.paths.inbox_dir.join("alpha.txt"))
            .expect("meta a")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode_a, 0o400, "inbox attachment must be 0400 read-only");
    }

    // Purging alpha's inbox does NOT touch beta's inbox.
    inbox_stream
        .send_control(&ControlEnvelope::new(
            22,
            ControlMessage::InboxPurge {
                session_id: "sess-alpha".to_string(),
            },
        ))
        .await
        .expect("purge alpha");
    for _ in 0..50 {
        if !ctx_alpha.paths.inbox_dir.join("alpha.txt").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!ctx_alpha.paths.inbox_dir.join("alpha.txt").exists());
    assert!(ctx_beta.paths.inbox_dir.join("beta.txt").exists());

    // 5. Verify per-session NetFrame <-> tun0 isolation (Landmine #1: 10.200.0.10:22).
    let net_alpha = client_mux
        .open_stream(ChannelKind::NetFrame)
        .await
        .expect("open net alpha");
    net_alpha
        .send_message(
            StreamBind {
                session_id: "sess-alpha".to_string(),
            }
            .encode_bytes()
            .expect("bind"),
        )
        .await
        .expect("send bind alpha");

    let net_beta = client_mux
        .open_stream(ChannelKind::NetFrame)
        .await
        .expect("open net beta");
    net_beta
        .send_message(
            StreamBind {
                session_id: "sess-beta".to_string(),
            }
            .encode_bytes()
            .expect("bind"),
        )
        .await
        .expect("send bind beta");

    let mut ep_alpha = ctx_alpha.take_net_endpoint().expect("alpha net ep");
    let mut ep_beta = ctx_beta.take_net_endpoint().expect("beta net ep");

    // Both sessions talk to the exact same VIP `10.200.0.10:22` inside their
    // private netns; each NetFrame stream MUST receive ONLY its own session's packets!
    ep_alpha
        .tx_to_host
        .send(Bytes::from_static(b"IPV4_TO_10.200.0.10:22_FROM_ALPHA"))
        .await
        .expect("alpha tx");
    ep_beta
        .tx_to_host
        .send(Bytes::from_static(b"IPV4_TO_10.200.0.10:22_FROM_BETA"))
        .await
        .expect("beta tx");

    let host_got_alpha = net_alpha.recv().await.expect("recv a").expect("pkt a");
    let host_got_beta = net_beta.recv().await.expect("recv b").expect("pkt b");
    assert_eq!(
        host_got_alpha.as_ref(),
        b"IPV4_TO_10.200.0.10:22_FROM_ALPHA"
    );
    assert_eq!(host_got_beta.as_ref(), b"IPV4_TO_10.200.0.10:22_FROM_BETA");

    // Host replies flow exclusively back into the matching session's netns.
    net_alpha
        .send_message(Bytes::from_static(b"SSH_BANNER_FOR_ALPHA"))
        .await
        .expect("reply alpha");
    net_beta
        .send_message(Bytes::from_static(b"SSH_BANNER_FOR_BETA"))
        .await
        .expect("reply beta");

    let guest_got_alpha = ep_alpha.rx_from_host.recv().await.expect("guest a");
    let guest_got_beta = ep_beta.rx_from_host.recv().await.expect("guest b");
    assert_eq!(guest_got_alpha.as_ref(), b"SSH_BANNER_FOR_ALPHA");
    assert_eq!(guest_got_beta.as_ref(), b"SSH_BANNER_FOR_BETA");

    // 6. Graceful Shutdown with fstrim on /home/dev.
    ctrl.send_control(&ControlEnvelope::new(
        99,
        ControlMessage::Shutdown {
            grace_ms: 1_000,
            fstrim: true,
        },
    ))
    .await
    .expect("send shutdown");

    let report = daemon_task.await.expect("join daemon").expect("daemon ok");
    assert!(report.graceful);
    assert_eq!(report.sessions_drained, 2);
    assert!(report.fstrim_invoked);
    assert_eq!(report.fstrim_trimmed_bytes, 4096);
    assert_eq!(mock_ops.fstrim_calls(), vec![cfg.home_dir]);
}

#[tokio::test]
async fn out_of_order_status_rejected_and_marked_stale_on_disconnect() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg, mock_ops);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(server_io).await })
    };

    let client_mux = StreamMux::new_client(client_io);
    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("open ctrl");

    ctrl.send_control(&ControlEnvelope::new(
        1,
        start_session_msg("sess-status", vec!["/bin/sh", "-c", "sleep 20"], None),
    ))
    .await
    .expect("start");
    let _ = ctrl.recv_control().await.expect("recv").expect("started");
    let ctx = daemon.session_manager().get("sess-status").expect("ctx");

    let status_stream = client_mux
        .open_stream(ChannelKind::StatusPush)
        .await
        .expect("open status");

    // Accept seq 5 on lease 1.
    status_stream
        .send_control(&ControlEnvelope::new(
            10,
            ControlMessage::StatusSnapshot {
                schema_version: 2,
                session_id: "sess-status".to_string(),
                lease_generation: 1,
                sequence: 5,
                updated_at_unix: 1_760_000_000,
                expires_at_unix: None,
                stale: false,
                account_label: "acct-s".to_string(),
                workspace_label: "ws-s".to_string(),
                platform: "linux".to_string(),
                account_type: "oauth".to_string(),
                auth_mode: "gateway".to_string(),
                payload_json: json!({"seq": 5}),
            },
        ))
        .await
        .expect("send seq 5");

    // Send out-of-order seq 3 on same lease 1 -> server MUST reject with Error.
    status_stream
        .send_control(&ControlEnvelope::new(
            11,
            ControlMessage::StatusSnapshot {
                schema_version: 2,
                session_id: "sess-status".to_string(),
                lease_generation: 1,
                sequence: 3,
                updated_at_unix: 1_760_000_001,
                expires_at_unix: None,
                stale: false,
                account_label: "acct-s".to_string(),
                workspace_label: "ws-s".to_string(),
                platform: "linux".to_string(),
                account_type: "oauth".to_string(),
                auth_mode: "gateway".to_string(),
                payload_json: json!({"seq": 3}),
            },
        ))
        .await
        .expect("send seq 3");

    let err_env = status_stream
        .recv_control()
        .await
        .expect("recv err")
        .expect("error msg");
    assert_eq!(err_env.id, 11);
    assert!(matches!(
        err_env.payload,
        ControlMessage::Error { ref code, .. } if code == "E_STATUS_SNAPSHOT"
    ));

    // Confirm on-disk file still holds seq 5 (not overwritten by seq 3).
    let quota_path = ctx.paths.sys_state_dir.join(QUOTA_FILENAME);
    let before: PublishedStatusRecord =
        serde_json::from_str(&fs::read_to_string(&quota_path).expect("read before"))
            .expect("parse before");
    assert_eq!(before.sequence, 5);
    assert!(!before.stale);

    // Abruptly disconnect client mux without Shutdown!
    drop(status_stream);
    drop(ctrl);
    client_mux.close().await;

    let report = daemon_task
        .await
        .expect("join daemon")
        .expect("daemon report");
    assert!(!report.graceful);
    assert_eq!(report.disconnect_stale_sessions, 1);

    // Verify quota.json was atomically marked stale: true.
    let after: PublishedStatusRecord =
        serde_json::from_str(&fs::read_to_string(&quota_path).expect("read after"))
            .expect("parse after");
    assert!(after.stale);
    assert_eq!(after.stale_reason.as_deref(), Some("host_disconnected"));
    assert_eq!(after.sequence, 5);
}

#[tokio::test]
async fn fuse_watchdog_aborts_on_revoke_and_on_host_disconnect_over_mux() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());

    // Populate fake fusectl directories and mountinfo entries.
    let conn42 = cfg.fusectl_root.join("42");
    let conn88 = cfg.fusectl_root.join("88");
    fs::create_dir_all(&conn42).expect("mkdir 42");
    fs::create_dir_all(&conn88).expect("mkdir 88");
    fs::write(
        &cfg.mountinfo_path,
        "\
101 22 0:42 / /workspace rw,nosuid,nodev shared:1 - fuse.sshfs fs@10.200.0.10:/ws rw
102 22 0:88 / /mnt/workstation/data ro,nosuid,nodev shared:2 - fuse.sshfs fs@10.200.0.10:/data ro
",
    )
    .expect("write mountinfo");

    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg, mock_ops.clone());

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(server_io).await })
    };

    let client_mux = StreamMux::new_client(client_io);
    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("ctrl");

    ctrl.send_control(&ControlEnvelope::new(
        1,
        start_session_msg("sess-fuse", vec!["/bin/sh", "-c", "sleep 20"], None),
    ))
    .await
    .expect("start");
    let _ = ctrl.recv_control().await.expect("recv").expect("started");

    // Grant two FUSE mounts.
    for (req_id, mid, mp) in [
        (2, "m-ws", "/workspace"),
        (3, "m-data", "/mnt/workstation/data"),
    ] {
        ctrl.send_control(&ControlEnvelope::new(
            req_id,
            ControlMessage::MountGrant {
                session_id: "sess-fuse".to_string(),
                mount_id: mid.to_string(),
                mount_point: mp.to_string(),
                export_name: mid.to_string(),
                read_only: mid == "m-data",
                ssh_user: "fs".to_string(),
                ssh_private_key_openssh: "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET".to_string(),
                ssh_host_pubkey_openssh: "ssh-ed25519 AAAA".to_string(),
            },
        ))
        .await
        .expect("grant");
        let ack = ctrl.recv_control().await.expect("recv").expect("ack");
        assert!(matches!(
            ack.payload,
            ControlMessage::MountGrantAck { ok: true, .. }
        ));
    }

    // Exercise WorkstationBarrier (PreDrain & PostInvalidate).
    ctrl.send_control(&ControlEnvelope::new(
        4,
        ControlMessage::WorkstationBarrier {
            session_id: "sess-fuse".to_string(),
            phase: BarrierPhase::PreDrain,
            changed_paths: vec!["src/lib.rs".to_string()],
            overflow_subtree: None,
        },
    ))
    .await
    .expect("barrier");
    let b_ack = ctrl.recv_control().await.expect("recv").expect("b_ack");
    assert_eq!(
        b_ack.payload,
        ControlMessage::BarrierAck {
            session_id: "sess-fuse".to_string(),
            seq: 1,
        }
    );

    // Revoke m-ws with force_abort_fuse: true -> conn 42 MUST be aborted with "1".
    ctrl.send_control(&ControlEnvelope::new(
        5,
        ControlMessage::RevokeGrant {
            session_id: "sess-fuse".to_string(),
            mount_id: "m-ws".to_string(),
            force_abort_fuse: true,
        },
    ))
    .await
    .expect("revoke");
    let r_ack = ctrl
        .recv_control()
        .await
        .expect("recv")
        .expect("revoke ack");
    assert_eq!(
        r_ack.payload,
        ControlMessage::RevokeGrantAck {
            session_id: "sess-fuse".to_string(),
            mount_id: "m-ws".to_string(),
            aborted: true,
        }
    );
    assert_eq!(fs::read_to_string(conn42.join("abort")).expect("42"), "1");
    assert!(!conn88.join("abort").exists());

    // Now drop host connection abruptly -> conn 88 MUST be aborted automatically!
    drop(ctrl);
    client_mux.close().await;

    let report = daemon_task.await.expect("join").expect("daemon report");
    assert!(!report.graceful);
    assert_eq!(fs::read_to_string(conn88.join("abort")).expect("88"), "1");
    assert!(
        report
            .disconnect_fuse_aborts
            .iter()
            .any(|a| a.conn_id == Some(88) && a.aborted)
    );
    assert_eq!(
        mock_ops.umount_calls(),
        vec![
            (PathBuf::from("/workspace"), true, true),
            (PathBuf::from("/mnt/workstation/data"), true, true),
        ]
    );
}

#[tokio::test]
async fn pty_io_sigwinch_resize_and_session_exited_work_over_mux() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg, mock_ops);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(server_io).await })
    };

    let client_mux = StreamMux::new_client(client_io);
    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("ctrl");

    // Child prints READY + checks no BERTH env vars exist (excluding Simulated-mode
    // host PWD), then waits for SIGWINCH.
    let script = r#"
trap 'echo GOT_WINCH; exit 0' WINCH
if env | grep -v '^PWD=' | grep -qi berth; then echo LEAKED_BRAND; exit 9; fi
echo READY
i=0
while [ $i -lt 150 ]; do
    sleep 0.1
    i=$((i + 1))
done
exit 7
"#;
    ctrl.send_control(&ControlEnvelope::new(
        1,
        start_session_msg("sess-pty", vec!["/bin/sh", "-c", script], None),
    ))
    .await
    .expect("start pty");
    let started = ctrl.recv_control().await.expect("recv").expect("started");
    assert!(matches!(
        started.payload,
        ControlMessage::SessionStarted { .. }
    ));

    // Attach PTY stream.
    let pty = client_mux
        .open_stream(ChannelKind::Pty)
        .await
        .expect("open pty");
    pty.send_message(
        StreamBind {
            session_id: "sess-pty".to_string(),
        }
        .encode_bytes()
        .expect("bind"),
    )
    .await
    .expect("send bind");

    // Read until READY appears.
    let mut output = String::new();
    while !output.contains("READY") {
        let chunk = tokio::time::timeout(Duration::from_secs(5), pty.recv())
            .await
            .expect("pty ready timeout")
            .expect("pty recv")
            .expect("pty data");
        output.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(!output.contains("LEAKED_BRAND"), "child env leaked brand!");

    // Send PtyResize -> triggers TIOCSWINSZ + SIGWINCH!
    ctrl.send_control(&ControlEnvelope::new(
        2,
        ControlMessage::PtyResize {
            session_id: "sess-pty".to_string(),
            cols: 140,
            rows: 45,
        },
    ))
    .await
    .expect("send resize");

    // Collect remaining PTY output until clean EOF (FIN).
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), pty.recv())
        .await
        .expect("pty eof timeout")
        .expect("pty recv must not be cancelled")
    {
        output.push_str(&String::from_utf8_lossy(&chunk));
    }
    drop(pty);
    assert!(
        output.contains("GOT_WINCH"),
        "expected SIGWINCH output, got: {output:?}"
    );

    // Control stream receives clean SessionExited { exit_code: 0 }.
    let exited = tokio::time::timeout(Duration::from_secs(5), ctrl.recv_control())
        .await
        .expect("exited timeout")
        .expect("recv exited")
        .expect("exited env");
    assert_eq!(
        exited.payload,
        ControlMessage::SessionExited {
            session_id: "sess-pty".to_string(),
            exit_code: 0,
            signal: None,
        }
    );

    // Also test WorkflowAssetSync rejection over Control stream + CancelSession.
    ctrl.send_control(&ControlEnvelope::new(
        3,
        start_session_msg("sess-cancel", vec!["/bin/sh", "-c", "sleep 30"], None),
    ))
    .await
    .expect("start cancel");
    let _ = ctrl.recv_control().await.expect("recv").expect("started");

    // Send forbidden credential file in WorkflowAssetSync -> MUST return Error.
    let bad_bytes = b"API_KEY=12345";
    ctrl.send_control(&ControlEnvelope::new(
        4,
        ControlMessage::WorkflowAssetSync {
            session_id: "sess-cancel".to_string(),
            generation: 1,
            files: vec![SyncedAssetFile {
                rel_path: "secrets/.env".to_string(),
                sha256_hex: sha256_hex(bad_bytes),
                mode: Some(0o444),
                data_b64: BASE64_STD.encode(bad_bytes),
            }],
        },
    ))
    .await
    .expect("send bad workflow");
    let wf_err = ctrl.recv_control().await.expect("recv").expect("wf err");
    assert!(matches!(
        wf_err.payload,
        ControlMessage::Error { ref code, .. } if code == "E_WORKFLOW_ASSET"
    ));

    // CancelSession -> receives SessionExited promptly.
    ctrl.send_control(&ControlEnvelope::new(
        5,
        ControlMessage::CancelSession {
            session_id: "sess-cancel".to_string(),
        },
    ))
    .await
    .expect("cancel");
    let cancel_exited = tokio::time::timeout(Duration::from_secs(5), ctrl.recv_control())
        .await
        .expect("cancel exit timeout")
        .expect("recv")
        .expect("cancel exited");
    assert!(matches!(
        cancel_exited.payload,
        ControlMessage::SessionExited { ref session_id, .. } if session_id == "sess-cancel"
    ));

    ctrl.send_control(&ControlEnvelope::new(
        6,
        ControlMessage::Shutdown {
            grace_ms: 500,
            fstrim: false,
        },
    ))
    .await
    .expect("shutdown");

    let report = daemon_task.await.expect("join").expect("ok");
    assert!(report.graceful);
    assert!(!report.fstrim_invoked);
}

#[tokio::test]
async fn unix_socket_transport_syncs_jsonl_and_sqlite_then_shutdown_fstrims_home() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = make_daemon_config(tmp.path());
    fs::create_dir_all(&cfg.home_dir).expect("mkdir home");

    // Seed a live JSONL transcript + WAL-mode SQLite DB inside home_dir.
    let jsonl_path = cfg.home_dir.join("transcript.jsonl");
    fs::write(&jsonl_path, b"{\"turn\":1}\n").expect("write jsonl");

    let db_path = cfg.home_dir.join("sessions.db");
    {
        let conn = Connection::open(&db_path).expect("open db");
        conn.pragma_update(None, "journal_mode", "WAL")
            .expect("wal");
        conn.execute(
            "CREATE TABLE events (id INTEGER PRIMARY KEY, body TEXT)",
            [],
        )
        .expect("create table");
        conn.execute("INSERT INTO events (body) VALUES ('first')", [])
            .expect("insert 1");
    }

    cfg.sync_sources = vec![
        SyncSourceConfig {
            account_key: "acct-sync".to_string(),
            provider: "claude-code".to_string(),
            rel_path: "transcript.jsonl".to_string(),
            abs_path: jsonl_path.clone(),
            kind: SyncSourceKind::Jsonl,
        },
        SyncSourceConfig {
            account_key: "acct-sync".to_string(),
            provider: "opencode".to_string(),
            rel_path: "sessions.db".to_string(),
            abs_path: db_path.clone(),
            kind: SyncSourceKind::Sqlite,
        },
    ];

    let sock_path = tmp.path().join("guestd.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind unix sock");

    let mock_ops = Arc::new(MockGuestOsOps::new().with_fstrim_bytes(8192));
    let daemon = GuestDaemon::new(cfg.clone(), mock_ops.clone());

    let server_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept unix");
            d.serve_transport(stream).await
        })
    };

    let client_stream = tokio::net::UnixStream::connect(&sock_path)
        .await
        .expect("connect unix");
    let client_mux = StreamMux::new_client(client_stream);

    // Pull initial JSONL & SQLite snapshots over ChannelKind::SessionSync.
    let sync_stream = client_mux
        .open_stream(ChannelKind::SessionSync)
        .await
        .expect("open sync");

    sync_stream
        .send_control(&ControlEnvelope::new(
            1,
            ControlMessage::SessionSyncRequest {
                account_key: "acct-sync".to_string(),
                provider: "claude-code".to_string(),
                since_generation: 0,
            },
        ))
        .await
        .expect("req jsonl");
    let j_env = sync_stream
        .recv_control()
        .await
        .expect("recv")
        .expect("j chunk");
    let (j_bytes, _) =
        reassemble_sync_chunks(std::slice::from_ref(&j_env.payload)).expect("reassemble jsonl");
    assert_eq!(j_bytes, b"{\"turn\":1}\n");

    // Send durable ACK so checkpoint advances past turn 1.
    sync_stream
        .send_control(&ControlEnvelope::new(
            2,
            ControlMessage::SessionSyncAck {
                generation: 1,
                offset: j_bytes.len() as u64,
                durable: true,
            },
        ))
        .await
        .expect("ack jsonl");

    // Append final delta to JSONL and commit new row to SQLite before Shutdown!
    tokio::time::sleep(Duration::from_millis(30)).await;
    fs::write(&jsonl_path, b"{\"turn\":1}\n{\"turn\":2,\"final\":true}\n").expect("append jsonl");
    {
        let conn = Connection::open(&db_path).expect("open db");
        conn.execute("INSERT INTO events (body) VALUES ('final')", [])
            .expect("insert 2");
    }

    // Open Control stream and request graceful Shutdown { grace_ms: 500, fstrim: true }.
    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("open ctrl");
    ctrl.send_control(&ControlEnvelope::new(
        10,
        ControlMessage::Shutdown {
            grace_ms: 500,
            fstrim: true,
        },
    ))
    .await
    .expect("send shutdown");

    // Collect final replicated chunks emitted on Control before mux closes.
    let mut final_chunks = Vec::new();
    while let Ok(Some(env)) = ctrl.recv_control().await {
        if matches!(env.payload, ControlMessage::SessionSyncChunk { .. }) {
            final_chunks.push(env.payload);
        }
    }

    let report = server_task.await.expect("join server").expect("server ok");
    assert!(report.graceful);
    assert!(report.final_sync_chunks_sent >= 2);
    assert_eq!(final_chunks.len(), report.final_sync_chunks_sent);
    assert!(report.fstrim_invoked);
    assert_eq!(report.fstrim_trimmed_bytes, 8192);
    assert_eq!(mock_ops.fstrim_calls(), vec![cfg.home_dir]);

    // Verify final JSONL delta contains ONLY turn 2 (incremental from durable ACK!).
    let jsonl_final: Vec<_> = final_chunks
        .iter()
        .filter(|m| {
            matches!(
                m,
                ControlMessage::SessionSyncChunk { rel_path, .. } if rel_path == "transcript.jsonl"
            )
        })
        .cloned()
        .collect();
    let (delta_bytes, _) = reassemble_sync_chunks(&jsonl_final).expect("reassemble final jsonl");
    assert_eq!(delta_bytes, b"{\"turn\":2,\"final\":true}\n");

    // Verify final SQLite snapshot is valid and contains both 'first' and 'final' rows!
    let db_final: Vec<_> = final_chunks
        .iter()
        .filter(|m| {
            matches!(
                m,
                ControlMessage::SessionSyncChunk { rel_path, .. } if rel_path == "sessions.db"
            )
        })
        .cloned()
        .collect();
    let (db_bytes, _) = reassemble_sync_chunks(&db_final).expect("reassemble final db");
    let restored = tmp.path().join("restored-final.db");
    fs::write(&restored, &db_bytes).expect("write restored");
    let conn = Connection::open(&restored).expect("open restored");
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .expect("count");
    assert_eq!(count, 2);
}

#[tokio::test]
async fn protocol_security_rejections_and_session_signal_forwarding() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg, mock_ops);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(server_io).await })
    };

    let client_mux = StreamMux::new_client(client_io);
    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("ctrl");

    // 1. Reject unsupported protocol version.
    ctrl.send_control(&ControlEnvelope::new(
        1,
        ControlMessage::Hello {
            protocol_version: 999,
            vm_epoch: 1,
            account_key: "acct".to_string(),
            client_nonce: "n".to_string(),
        },
    ))
    .await
    .expect("send bad hello");
    let err_hello = ctrl.recv_control().await.expect("recv").expect("err");
    assert!(matches!(
        err_hello.payload,
        ControlMessage::Error { ref code, .. } if code == "E_PROTOCOL_VERSION"
    ));

    // 2. Start a session that traps SIGUSR1.
    let script = "trap 'echo GOT_USR1; exit 0' USR1; echo WAIT_USR1; i=0; while [ $i -lt 150 ]; do sleep 0.1; i=$((i+1)); done; exit 9";
    ctrl.send_control(&ControlEnvelope::new(
        2,
        start_session_msg("sess-sec", vec!["/bin/sh", "-c", script], None),
    ))
    .await
    .expect("start");
    let _ = ctrl.recv_control().await.expect("recv").expect("started");

    // 3. Reject MountGrant with brand-leaking or out-of-bounds mount_point.
    for (req_id, bad_mp) in [(3, "/run/berth/work"), (4, "/etc/shadow")] {
        ctrl.send_control(&ControlEnvelope::new(
            req_id,
            ControlMessage::MountGrant {
                session_id: "sess-sec".to_string(),
                mount_id: format!("m-{req_id}"),
                mount_point: bad_mp.to_string(),
                export_name: "bad".to_string(),
                read_only: true,
                ssh_user: "fs".to_string(),
                ssh_private_key_openssh: "key".to_string(),
                ssh_host_pubkey_openssh: "pub".to_string(),
            },
        ))
        .await
        .expect("grant bad");
        let ack = ctrl.recv_control().await.expect("recv").expect("ack");
        assert!(matches!(
            ack.payload,
            ControlMessage::MountGrantAck {
                ok: false,
                error: Some(_),
                ..
            }
        ));
    }

    // 4. Reject InboxDeliver with traversal filename or bad SHA-256 checksum.
    ctrl.send_control(&ControlEnvelope::new(
        5,
        ControlMessage::InboxDeliver {
            session_id: "sess-sec".to_string(),
            file_id: "f1".to_string(),
            filename: "../escape.txt".to_string(),
            sha256_hex: sha256_hex(b"hi"),
            size_bytes: 2,
            mime: "text/plain".to_string(),
            data_b64: BASE64_STD.encode(b"hi"),
        },
    ))
    .await
    .expect("bad inbox traversal");
    let ack5 = ctrl.recv_control().await.expect("recv").expect("ack5");
    assert!(matches!(
        ack5.payload,
        ControlMessage::InboxDeliverAck { ok: false, .. }
    ));

    ctrl.send_control(&ControlEnvelope::new(
        6,
        ControlMessage::InboxDeliver {
            session_id: "sess-sec".to_string(),
            file_id: "f2".to_string(),
            filename: "good.txt".to_string(),
            sha256_hex: "0000000000000000".to_string(),
            size_bytes: 2,
            mime: "text/plain".to_string(),
            data_b64: BASE64_STD.encode(b"hi"),
        },
    ))
    .await
    .expect("bad inbox sha");
    let ack6 = ctrl.recv_control().await.expect("recv").expect("ack6");
    assert!(matches!(
        ack6.payload,
        ControlMessage::InboxDeliverAck { ok: false, .. }
    ));

    // 5. Attach PTY and deliver SIGUSR1 via SessionSignal.
    let pty = client_mux
        .open_stream(ChannelKind::Pty)
        .await
        .expect("open pty");
    pty.send_message(
        StreamBind {
            session_id: "sess-sec".to_string(),
        }
        .encode_bytes()
        .expect("bind"),
    )
    .await
    .expect("bind");

    let mut out = String::new();
    while !out.contains("WAIT_USR1") {
        let chunk = tokio::time::timeout(Duration::from_secs(5), pty.recv())
            .await
            .expect("wait usr1 timeout")
            .expect("pty recv")
            .expect("chunk");
        out.push_str(&String::from_utf8_lossy(&chunk));
    }

    ctrl.send_control(&ControlEnvelope::new(
        7,
        ControlMessage::SessionSignal {
            session_id: "sess-sec".to_string(),
            signal: libc::SIGUSR1,
        },
    ))
    .await
    .expect("send sigusr1");

    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), pty.recv())
        .await
        .expect("eof timeout")
        .expect("pty recv")
    {
        out.push_str(&String::from_utf8_lossy(&chunk));
    }
    drop(pty);
    assert!(out.contains("GOT_USR1"), "expected GOT_USR1, got: {out:?}");

    let exited = tokio::time::timeout(Duration::from_secs(5), ctrl.recv_control())
        .await
        .expect("exit timeout")
        .expect("recv")
        .expect("exited");
    assert_eq!(
        exited.payload,
        ControlMessage::SessionExited {
            session_id: "sess-sec".to_string(),
            exit_code: 0,
            signal: None,
        }
    );

    ctrl.send_control(&ControlEnvelope::new(
        8,
        ControlMessage::Shutdown {
            grace_ms: 500,
            fstrim: false,
        },
    ))
    .await
    .expect("shutdown");
    let report = daemon_task.await.expect("join").expect("ok");
    assert!(report.graceful);
}

#[tokio::test]
async fn mount_grant_runner_and_real_workstation_barrier_over_mux() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    fs::write(
        &cfg.mountinfo_path,
        "101 22 0:42 / /workspace rw,nosuid,nodev shared:1 - fuse.sshfs fs@10.200.0.10:/ws rw\n",
    )
    .expect("write mountinfo");

    let mock_ops = Arc::new(MockGuestOsOps::new());
    let mock_runner = Arc::new(MockMountRunner::new(cfg.mountinfo_path.clone()));
    let daemon = GuestDaemon::with_mount_runner(cfg, mock_ops, mock_runner.clone());

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(server_io).await })
    };

    let client_mux = StreamMux::new_client(client_io);
    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("ctrl");

    ctrl.send_control(&ControlEnvelope::new(
        1,
        start_session_msg("sess-mb", vec!["/bin/sh", "-c", "sleep 20"], None),
    ))
    .await
    .expect("start");
    let _ = ctrl.recv_control().await.expect("recv").expect("started");

    // 1. WorkstationBarrier BEFORE any mount MUST return E_BARRIER (never fake-ACK!).
    ctrl.send_control(&ControlEnvelope::new(
        2,
        ControlMessage::WorkstationBarrier {
            session_id: "sess-mb".to_string(),
            phase: BarrierPhase::PreDrain,
            changed_paths: vec!["README.md".to_string()],
            overflow_subtree: None,
        },
    ))
    .await
    .expect("barrier without mount");
    let err_no_mount = ctrl.recv_control().await.expect("recv").expect("err");
    assert!(matches!(
        err_no_mount.payload,
        ControlMessage::Error { ref code, .. } if code == "E_BARRIER"
    ));

    // 2. Grant mount with real SSH credentials -> recorded by MockMountRunner.
    ctrl.send_control(&ControlEnvelope::new(
        3,
        ControlMessage::MountGrant {
            session_id: "sess-mb".to_string(),
            mount_id: "m-main".to_string(),
            mount_point: "/workspace".to_string(),
            export_name: "ws".to_string(),
            read_only: false,
            ssh_user: "berthfs".to_string(),
            ssh_private_key_openssh: "-----BEGIN OPENSSH PRIVATE KEY-----\nMUX_KEY".to_string(),
            ssh_host_pubkey_openssh: "ssh-ed25519 AAAAC3MUXHOST".to_string(),
        },
    ))
    .await
    .expect("grant");
    let m_ack = ctrl.recv_control().await.expect("recv").expect("m_ack");
    assert_eq!(
        m_ack.payload,
        ControlMessage::MountGrantAck {
            session_id: "sess-mb".to_string(),
            mount_id: "m-main".to_string(),
            ok: true,
            error: None,
        }
    );
    let mount_calls = mock_runner.mount_calls();
    assert_eq!(mount_calls.len(), 1);
    assert_eq!(mount_calls[0].ssh_user, "berthfs");
    assert!(mount_calls[0].ssh_private_key_openssh.contains("MUX_KEY"));
    assert_eq!(
        mount_calls[0].ssh_host_pubkey_openssh,
        "ssh-ed25519 AAAAC3MUXHOST"
    );

    // 3. Inject barrier failure -> MUST return E_BARRIER!
    mock_runner.fail_barrier_for("sess-mb", "fuse pre-drain stalled");
    ctrl.send_control(&ControlEnvelope::new(
        4,
        ControlMessage::WorkstationBarrier {
            session_id: "sess-mb".to_string(),
            phase: BarrierPhase::PreDrain,
            changed_paths: vec!["README.md".to_string()],
            overflow_subtree: None,
        },
    ))
    .await
    .expect("barrier fail");
    let err_fail = ctrl.recv_control().await.expect("recv").expect("err fail");
    assert!(matches!(
        err_fail.payload,
        ControlMessage::Error { ref code, .. } if code == "E_BARRIER"
    ));

    // 4. Clear barrier failure -> PreDrain + PostInvalidate succeed with BarrierAck!
    mock_runner.clear_fail_barrier_for("sess-mb");
    ctrl.send_control(&ControlEnvelope::new(
        5,
        ControlMessage::WorkstationBarrier {
            session_id: "sess-mb".to_string(),
            phase: BarrierPhase::PreDrain,
            changed_paths: vec!["README.md".to_string()],
            overflow_subtree: None,
        },
    ))
    .await
    .expect("pre-drain");
    let ack1 = ctrl.recv_control().await.expect("recv").expect("ack1");
    assert_eq!(
        ack1.payload,
        ControlMessage::BarrierAck {
            session_id: "sess-mb".to_string(),
            seq: 1,
        }
    );

    ctrl.send_control(&ControlEnvelope::new(
        6,
        ControlMessage::WorkstationBarrier {
            session_id: "sess-mb".to_string(),
            phase: BarrierPhase::PostInvalidate,
            changed_paths: vec!["README.md".to_string()],
            overflow_subtree: Some("src/".to_string()),
        },
    ))
    .await
    .expect("post-inval");
    let ack2 = ctrl.recv_control().await.expect("recv").expect("ack2");
    assert_eq!(
        ack2.payload,
        ControlMessage::BarrierAck {
            session_id: "sess-mb".to_string(),
            seq: 2,
        }
    );
    assert_eq!(mock_runner.barrier_calls().len(), 2);

    ctrl.send_control(&ControlEnvelope::new(
        7,
        ControlMessage::Shutdown {
            grace_ms: 500,
            fstrim: false,
        },
    ))
    .await
    .expect("shutdown");
    let report = daemon_task.await.expect("join").expect("ok");
    assert!(report.graceful);
}

#[tokio::test]
async fn auto_discovered_concurrent_jsonl_sources_correlate_acks_without_cross_advancing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    assert!(
        cfg.sync_sources.is_empty(),
        "test starts with empty explicit sync_sources to verify auto-discovery"
    );

    // Seed two 100-byte JSONL files under standard `.claude/projects` directory.
    let claude_dir = cfg.home_dir.join(".claude/projects/repo-x");
    fs::create_dir_all(&claude_dir).expect("mkdir claude");
    let file_a = claude_dir.join("file-a.jsonl");
    let file_b = claude_dir.join("file-b.jsonl");
    let body_a = format!("{{\"file\":\"A\",\"pad\":\"{}\"}}\n", "a".repeat(78));
    let body_b = format!("{{\"file\":\"B\",\"pad\":\"{}\"}}\n", "b".repeat(78));
    assert_eq!(body_a.len(), 100);
    assert_eq!(body_b.len(), 100);
    fs::write(&file_a, &body_a).expect("write a");
    fs::write(&file_b, &body_b).expect("write b");

    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg, mock_ops);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(server_io).await })
    };

    let client_mux = StreamMux::new_client(client_io);
    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("open ctrl");
    ctrl.send_control(&ControlEnvelope::new(
        1,
        ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            vm_epoch: 42,
            account_key: "acct-auto".to_string(),
            client_nonce: "nonce".to_string(),
        },
    ))
    .await
    .expect("hello");
    let _ = ctrl.recv_control().await.expect("recv").expect("hello ack");

    let sync = client_mux
        .open_stream(ChannelKind::SessionSync)
        .await
        .expect("open sync");
    sync.send_control(&ControlEnvelope::new(
        2,
        ControlMessage::SessionSyncRequest {
            account_key: "acct-auto".to_string(),
            provider: "claude-code".to_string(),
            since_generation: 0,
        },
    ))
    .await
    .expect("sync req");

    let chunk1 = sync.recv_control().await.expect("recv1").expect("c1");
    let chunk2 = sync.recv_control().await.expect("recv2").expect("c2");
    let mut gen_a = 0u64;
    let mut gen_b = 0u64;
    for env in [chunk1, chunk2] {
        let ControlMessage::SessionSyncChunk {
            rel_path,
            generation,
            total_bytes,
            ..
        } = env.payload
        else {
            panic!("expected SessionSyncChunk");
        };
        assert_eq!(total_bytes, Some(100));
        if rel_path.ends_with("file-a.jsonl") {
            gen_a = generation;
        } else if rel_path.ends_with("file-b.jsonl") {
            gen_b = generation;
        }
    }
    assert!(gen_a > 0 && gen_b > 0 && gen_a != gen_b);

    // ACK ONLY File A at offset 100.
    sync.send_control(&ControlEnvelope::new(
        3,
        ControlMessage::SessionSyncAck {
            generation: gen_a,
            offset: 100,
            durable: true,
        },
    ))
    .await
    .expect("ack A");

    // Send an unmatched ACK -> server MUST reject cleanly with E_SYNC_ACK!
    sync.send_control(&ControlEnvelope::new(
        4,
        ControlMessage::SessionSyncAck {
            generation: 7777,
            offset: 100,
            durable: true,
        },
    ))
    .await
    .expect("bad ack");
    let ack_err = sync.recv_control().await.expect("recv err").expect("err");
    assert_eq!(ack_err.id, 4);
    assert!(matches!(
        ack_err.payload,
        ControlMessage::Error { ref code, .. } if code == "E_SYNC_ACK"
    ));

    // Request sync again -> ONLY File B should be emitted (File A is durably at 100; File B stayed at 0!).
    sync.send_control(&ControlEnvelope::new(
        5,
        ControlMessage::SessionSyncRequest {
            account_key: "acct-auto".to_string(),
            provider: "claude".to_string(),
            since_generation: 0,
        },
    ))
    .await
    .expect("sync req 2");
    let re_chunk = sync.recv_control().await.expect("recv b").expect("chunk b");
    match &re_chunk.payload {
        ControlMessage::SessionSyncChunk {
            rel_path,
            generation,
            offset,
            total_bytes,
            ..
        } => {
            assert!(
                rel_path.ends_with("file-b.jsonl"),
                "expected only File B to re-emit, got {rel_path}"
            );
            assert_eq!(*generation, gen_b);
            assert_eq!(*offset, 0);
            assert_eq!(*total_bytes, Some(100));
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    ctrl.send_control(&ControlEnvelope::new(
        6,
        ControlMessage::Shutdown {
            grace_ms: 500,
            fstrim: false,
        },
    ))
    .await
    .expect("shutdown");
    let report = daemon_task.await.expect("join").expect("ok");
    assert!(report.graceful);
}

#[tokio::test]
async fn exec_channel_clean_pipe_eof_and_stream_bind_over_mux() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg, mock_ops);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(server_io).await })
    };

    let client_mux = StreamMux::new_client(client_io);
    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("open ctrl");

    // 1. Start a non-interactive exec session (`term = "dumb"`) that reads stdin until EOF
    //    and emits pristine JSONL on stdout (plus noisy stderr that must NOT corrupt stdout).
    let mut start_msg = start_session_msg(
        "sess-exec-1",
        vec![
            "/bin/sh",
            "-c",
            "echo diagnostic-stderr >&2; input=$(cat); printf '{\"type\":\"result\",\"echo\":\"%s\"}\\n' \"$input\"",
        ],
        None,
    );
    if let ControlMessage::StartSession { ref mut term, .. } = start_msg {
        *term = "dumb".to_string();
    }

    ctrl.send_control(&ControlEnvelope::new(1, start_msg))
        .await
        .expect("send start");
    let started = ctrl.recv_control().await.expect("recv").expect("started");
    assert!(matches!(
        started.payload,
        ControlMessage::SessionStarted { ref session_id, pid } if session_id == "sess-exec-1" && pid > 0
    ));

    // Open ChannelKind::Exec, send StreamBind frame 1, write stdin payload, and close write end (FIN -> pipe EOF!).
    let exec_stream = client_mux
        .open_stream(ChannelKind::Exec)
        .await
        .expect("open exec");
    exec_stream
        .send_message(
            StreamBind {
                session_id: "sess-exec-1".to_string(),
            }
            .encode_bytes()
            .expect("bind"),
        )
        .await
        .expect("send bind");
    exec_stream
        .send(Bytes::from_static(b"hello-clean-eof"))
        .await
        .expect("send stdin");
    exec_stream.finish().await.expect("finish stdin");

    let mut out = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), exec_stream.recv())
        .await
        .expect("exec output timeout")
        .expect("exec recv ok")
    {
        out.extend_from_slice(&chunk);
    }
    let out_str = String::from_utf8(out).expect("utf8 stdout");
    // Must have ZERO PTY echo, ZERO CRLF mangling, and ZERO stderr corruption!
    assert_eq!(
        out_str,
        "{\"type\":\"result\",\"echo\":\"hello-clean-eof\"}\n"
    );
    assert!(!out_str.contains('\r'));

    let exited = tokio::time::timeout(Duration::from_secs(5), ctrl.recv_control())
        .await
        .expect("exited timeout")
        .expect("recv")
        .expect("exited");
    assert_eq!(
        exited.payload,
        ControlMessage::SessionExited {
            session_id: "sess-exec-1".to_string(),
            exit_code: 0,
            signal: None,
        }
    );

    // 2. When stdout is empty and command fails on stderr, exec stream surfaces stderr error text.
    let mut err_start = start_session_msg(
        "sess-exec-err",
        vec!["/bin/sh", "-c", "echo fatal-stderr >&2; exit 4"],
        None,
    );
    if let ControlMessage::StartSession { ref mut term, .. } = err_start {
        *term = "dumb".to_string();
    }
    ctrl.send_control(&ControlEnvelope::new(2, err_start))
        .await
        .expect("start err");
    let _ = ctrl.recv_control().await.expect("recv").expect("started");

    let exec_err = client_mux
        .open_stream(ChannelKind::Exec)
        .await
        .expect("open exec err");
    exec_err
        .send_message(
            StreamBind {
                session_id: "sess-exec-err".to_string(),
            }
            .encode_bytes()
            .expect("bind"),
        )
        .await
        .expect("send bind");
    exec_err.finish().await.expect("finish");

    let mut err_out = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), exec_err.recv())
        .await
        .expect("err out timeout")
        .expect("recv ok")
    {
        err_out.extend_from_slice(&chunk);
    }
    assert_eq!(String::from_utf8_lossy(&err_out), "fatal-stderr\n");

    let exited_err = tokio::time::timeout(Duration::from_secs(5), ctrl.recv_control())
        .await
        .expect("exited err timeout")
        .expect("recv")
        .expect("exited err");
    assert_eq!(
        exited_err.payload,
        ControlMessage::SessionExited {
            session_id: "sess-exec-err".to_string(),
            exit_code: 4,
            signal: None,
        }
    );

    ctrl.send_control(&ControlEnvelope::new(
        3,
        ControlMessage::Shutdown {
            grace_ms: 500,
            fstrim: false,
        },
    ))
    .await
    .expect("shutdown");
    let report = daemon_task.await.expect("join").expect("ok");
    assert!(report.graceful);
}

#[tokio::test]
async fn gateway_channel_loopback_tcp_to_stream_mux_proxy_roundtrip() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg, mock_ops);

    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(server_io).await })
    };

    let client_mux = Arc::new(StreamMux::new_client(client_io));
    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("open ctrl");

    ctrl.send_control(&ControlEnvelope::new(
        1,
        start_session_msg("sess-gw", vec!["/bin/sh", "-c", "sleep 20"], None),
    ))
    .await
    .expect("start gw session");
    let _ = ctrl.recv_control().await.expect("recv").expect("started");

    // Bind an ephemeral loopback listener and attach it as the session's gateway proxy.
    let std_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
    let bound_addr = std_listener.local_addr().expect("local addr");
    daemon
        .session_manager()
        .attach_gateway_listener_for_session("sess-gw", std_listener)
        .expect("attach gateway listener");

    // Host side accepts the guest-initiated ChannelKind::Gateway stream, verifies
    // StreamBind frame 1, reads the full HTTP request, and returns an HTTP response.
    let host_mux = Arc::clone(&client_mux);
    let host_gw_task = tokio::spawn(async move {
        let stream = tokio::time::timeout(Duration::from_secs(5), host_mux.accept_stream())
            .await
            .expect("accept gateway timeout")
            .expect("gateway stream");
        assert_eq!(stream.channel(), ChannelKind::Gateway);

        let bind_frame = stream.recv().await.expect("recv bind").expect("bind bytes");
        let bind = StreamBind::decode_bytes(&bind_frame).expect("decode bind");
        assert_eq!(bind.session_id, "sess-gw");

        let mut req_bytes = Vec::new();
        while let Some(chunk) = stream.recv().await.expect("recv req") {
            req_bytes.extend_from_slice(&chunk);
        }
        assert_eq!(
            req_bytes,
            b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n{\"msg\":\"ping\"}"
        );

        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong";
        stream
            .send(Bytes::from_static(response))
            .await
            .expect("send resp");
        stream.finish().await.expect("finish resp");
    });

    // Guest process connects to 127.0.0.1:<port>, sends request, half-closes write side,
    // and reads full response.
    let mut tcp = tokio::net::TcpStream::connect(bound_addr)
        .await
        .expect("connect loopback gateway");
    tcp.write_all(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n{\"msg\":\"ping\"}")
        .await
        .expect("write req");
    tcp.shutdown().await.expect("half-close tcp write");

    let mut resp_bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut resp_bytes))
        .await
        .expect("read resp timeout")
        .expect("read resp ok");
    assert_eq!(
        resp_bytes,
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong"
    );

    host_gw_task.await.expect("host gateway task ok");

    ctrl.send_control(&ControlEnvelope::new(
        2,
        ControlMessage::Shutdown {
            grace_ms: 500,
            fstrim: false,
        },
    ))
    .await
    .expect("shutdown");
    let report = daemon_task.await.expect("join").expect("ok");
    assert!(report.graceful);
}

#[cfg(unix)]
#[test]
fn exec_trampoline_waits_for_gate_then_chdirs_into_late_mounted_dir_and_execs() {
    use std::process::{Command, Stdio};

    let tmp = tempfile::tempdir().expect("tempdir");
    let fifo_path = tmp.path().join("start.gate");
    let target_dir = tmp.path().join("late-mounted-workspace");
    let marker_file = tmp.path().join("ran.marker");

    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("spawn mkfifo");
    assert!(mkfifo_status.success(), "mkfifo failed");

    let guestd_bin = env!("CARGO_BIN_EXE_berth-guestd");
    // Spawn shell that opens FIFO on fd 3 and execs `berth-guestd --exec-trampoline`.
    // Notice `target_dir` does NOT exist yet! It will be created AFTER the trampoline starts.
    let child_cmd = format!(
        "exec 3<'{}'; exec '{}' --exec-trampoline --gate-fd 3 --cwd '{}' -- /bin/sh -c 'pwd; touch \"{}\"; echo TRAMPOLINE_OK'",
        fifo_path.display(),
        guestd_bin,
        target_dir.display(),
        marker_file.display()
    );
    let mut child = Command::new("/bin/sh")
        .args(["-c", &child_cmd])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn trampoline");

    // Open FIFO write end: this unblocks `exec 3<fifo`, starts `--exec-trampoline`,
    // and keeps the gate CLOSED while we hold `gate_wr` open!
    let gate_wr = fs::OpenOptions::new()
        .write(true)
        .open(&fifo_path)
        .expect("open fifo writer");

    std::thread::sleep(Duration::from_millis(80));
    assert!(
        !marker_file.exists(),
        "target command MUST NOT execute before start gate closes"
    );
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "trampoline child must stay alive waiting on start gate"
    );

    // Simulate late FUSE mount creating `/workspace` while child is parked on the start gate.
    fs::create_dir_all(&target_dir).expect("create late target dir");

    // Drop write end -> EOF on fd 3 -> trampoline closes fd 3, chdirs into target_dir, and execvp's!
    drop(gate_wr);

    let output = child.wait_with_output().expect("wait trampoline");
    assert!(
        output.status.success(),
        "trampoline failed (stderr={:?})",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "unexpected trampoline stdout: {stdout:?}");
    assert_eq!(
        fs::canonicalize(lines[0]).expect("canon pwd"),
        fs::canonicalize(&target_dir).expect("canon target")
    );
    assert_eq!(lines[1], "TRAMPOLINE_OK");
    assert!(marker_file.exists());
}
