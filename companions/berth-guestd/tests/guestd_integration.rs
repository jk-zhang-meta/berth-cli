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
        ephemeral_session_mount_relpath: None,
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
            stderr: None,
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
            truncated: Some(false),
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
            stderr: None,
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
            stderr: Some("diagnostic-stderr\n".to_string()),
        }
    );

    // 2. When stdout is empty and command fails on stderr, stdout stays clean
    //    (never polluting `-o`) and `SessionExited.stderr` surfaces the error text!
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
    assert_eq!(
        String::from_utf8_lossy(&err_out),
        "",
        "stderr must stay separated from exec stdout stream"
    );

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
            stderr: Some("fatal-stderr\n".to_string()),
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

#[tokio::test]
async fn ephemeral_phantom_projection_preserves_legacy_home_skips_seeded_baseline_and_drains_before_exit()
 {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;

    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    let legacy_dir = cfg.home_dir.join(".claude/projects/-workspace");
    fs::create_dir_all(&legacy_dir).expect("mkdir legacy");
    let legacy_file = legacy_dir.join("legacy-pre-v870.jsonl");
    fs::write(&legacy_file, b"{\"legacy\":true}\n").expect("write legacy");

    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg.clone(), mock_ops);

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let client_mux = Arc::new(StreamMux::new_client(client_io));
    let server_mux = Arc::new(StreamMux::new_server(server_io));
    let daemon_task = tokio::spawn({
        let d = Arc::clone(&daemon);
        let m = Arc::clone(&server_mux);
        async move { d.serve_mux(m).await }
    });

    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("open control");

    // 1. Hello advertises `session-projection-v1`.
    ctrl.send_control(&ControlEnvelope::new(
        1,
        ControlMessage::Hello {
            protocol_version: berth_protocol::PROTOCOL_VERSION,
            vm_epoch: 1,
            account_key: "acct-v870".to_string(),
            client_nonce: "nonce".to_string(),
        },
    ))
    .await
    .expect("send hello");
    let hello_ack = ctrl.recv_control().await.expect("recv").expect("hello ack");
    match hello_ack.payload {
        ControlMessage::HelloAck { capabilities, .. } => {
            assert!(
                capabilities.iter().any(|c| c == "session-projection-v1"),
                "expected session-projection-v1 in {capabilities:?}"
            );
        }
        other => panic!("expected HelloAck, got {other:?}"),
    }

    // 2. Start session with ephemeral `.claude/projects` phantom mount.
    // The shell sleeps briefly so we can seed, attach live watcher, append new
    // lines into the phantom backing dir, and verify final drain happens BEFORE exit.
    let mut start_msg = start_session_msg("sess-phantom", vec!["/bin/sh", "-c", "sleep 0.6"], None);
    if let ControlMessage::StartSession {
        ref mut ephemeral_session_mount_relpath,
        ..
    } = start_msg
    {
        *ephemeral_session_mount_relpath = Some(".claude/projects".to_string());
    }
    ctrl.send_control(&ControlEnvelope::new(2, start_msg))
        .await
        .expect("send start");
    let started = ctrl.recv_control().await.expect("recv").expect("started");
    assert!(matches!(
        started.payload,
        ControlMessage::SessionStarted { .. }
    ));

    // 3. Seed an existing host session into the phantom directory.
    let seeded_rel = ".claude/projects/-workspace/11111111-1111-4111-8111-111111111111.jsonl";
    let seeded_bytes = b"{\"type\":\"user\",\"cwd\":\"/workspace\",\"text\":\"seed\"}\n";
    let seeded_sha = berth_guestd::session_sync::sha256_hex(seeded_bytes);
    ctrl.send_control(&ControlEnvelope::new(
        3,
        ControlMessage::SeedHomeFileChunk {
            session_id: "sess-phantom".to_string(),
            rel_path: seeded_rel.to_string(),
            offset: 0,
            total_bytes: seeded_bytes.len() as u64,
            sha256_hex: seeded_sha,
            mtime_secs: None,
            data_b64: BASE64_STD.encode(seeded_bytes),
            eof: true,
        },
    ))
    .await
    .expect("send seed");
    let seed_ack = ctrl.recv_control().await.expect("recv").expect("seed ack");
    assert!(matches!(
        seed_ack.payload,
        ControlMessage::SeedHomeFileAck { ref status, .. } if status == "written"
    ));

    // Legacy home_dir MUST NOT contain the seeded phantom file AND MUST still hold legacy_file!
    assert!(!cfg.home_dir.join(seeded_rel).exists());
    assert_eq!(
        fs::read(&legacy_file).expect("legacy"),
        b"{\"legacy\":true}\n"
    );

    // 4. Open bidirectional `ChannelKind::SessionSync` live watcher.
    let sync_stream = client_mux
        .open_stream(ChannelKind::SessionSync)
        .await
        .expect("open sync");
    let (sync_rd, sync_wr) = sync_stream.split();
    sync_wr
        .send_control(&ControlEnvelope::new(
            10,
            ControlMessage::SessionProjectionWatch {
                session_id: "sess-phantom".to_string(),
                account_key: "acct-v870".to_string(),
                provider: "claude".to_string(),
            },
        ))
        .await
        .expect("send watch");
    let ready = sync_rd.recv_control().await.expect("recv").expect("ready");
    assert!(matches!(
        ready.payload,
        ControlMessage::SessionProjectionReady {
            baseline_files: 1,
            ..
        }
    ));

    // 5. Append a new turn to the seeded file AND create a brand-new session inside phantom dir.
    let phantom_root = cfg.sessions_base_dir.join("sess-phantom/session-phantom");
    let appended_line = b"{\"type\":\"assistant\",\"cwd\":\"/workspace\",\"text\":\"new_turn\"}\n";
    {
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(phantom_root.join("-workspace/11111111-1111-4111-8111-111111111111.jsonl"))
            .expect("open phantom seeded");
        f.write_all(appended_line).expect("append");
    }
    let brand_new_line = b"{\"type\":\"user\",\"cwd\":\"/workspace\",\"text\":\"brand_new\"}\n";
    fs::write(
        phantom_root.join("-workspace/22222222-2222-4222-8222-222222222222.jsonl"),
        brand_new_line,
    )
    .expect("write brand new");

    // 6. Receive deltas, ACK them durably, and assert `SessionProjectionDrained` arrives
    // cleanly without ever replaying the seeded prefix!
    let mut received: std::collections::BTreeMap<String, Vec<(u64, Vec<u8>)>> =
        std::collections::BTreeMap::new();
    let mut saw_drained = false;
    while let Ok(Some(env)) = sync_rd.recv_control().await {
        match env.payload {
            ControlMessage::SessionSyncChunk {
                rel_path,
                generation,
                offset,
                total_bytes,
                data_b64,
                eof,
                ..
            } => {
                let raw = BASE64_STD.decode(data_b64).expect("b64");
                received.entry(rel_path).or_default().push((offset, raw));
                if eof {
                    sync_wr
                        .send_control(&ControlEnvelope::new(
                            env.id,
                            ControlMessage::SessionSyncAck {
                                generation,
                                offset: total_bytes.unwrap_or(offset),
                                durable: true,
                            },
                        ))
                        .await
                        .expect("send durable ack");
                }
            }
            ControlMessage::SessionProjectionDrained {
                synced_files,
                synced_chunks,
                ..
            } => {
                assert_eq!(synced_files, 2);
                assert!(synced_chunks >= 2);
                saw_drained = true;
                let _ = sync_wr.finish().await;
                break;
            }
            other => panic!("unexpected SessionSync message: {other:?}"),
        }
    }
    assert!(
        saw_drained,
        "expected SessionProjectionDrained on clean exit"
    );

    // Verify seeded file ONLY sent the newly appended bytes starting at seeded_bytes.len()!
    let seeded_deltas = received.get(seeded_rel).expect("seeded file delta");
    assert_eq!(seeded_deltas.len(), 1);
    assert_eq!(seeded_deltas[0].0, seeded_bytes.len() as u64);
    assert_eq!(seeded_deltas[0].1.as_slice(), appended_line);

    // Verify brand-new file streamed from offset 0.
    let new_rel = ".claude/projects/-workspace/22222222-2222-4222-8222-222222222222.jsonl";
    let new_deltas = received.get(new_rel).expect("brand new file delta");
    assert_eq!(new_deltas[0].0, 0);
    assert_eq!(new_deltas[0].1.as_slice(), brand_new_line);

    // Verify SessionExited arrives cleanly after drain.
    let exited = ctrl.recv_control().await.expect("recv").expect("exited");
    assert!(matches!(
        exited.payload,
        ControlMessage::SessionExited { exit_code: 0, .. }
    ));

    // Legacy home file STILL untouched!
    assert_eq!(
        fs::read(&legacy_file).expect("legacy"),
        b"{\"legacy\":true}\n"
    );

    client_mux.close().await;
    let _ = daemon_task.await;
}

#[tokio::test]
async fn ephemeral_phantom_nack_emits_incomplete_error_while_still_draining_healthy_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    let sessions_base = cfg.sessions_base_dir.clone();
    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg.clone(), mock_ops);

    let (client_io, server_io) = tokio::io::duplex(512 * 1024);
    let client_mux = Arc::new(StreamMux::new_client(client_io));
    let server_mux = Arc::new(StreamMux::new_server(server_io));
    let daemon_task = tokio::spawn({
        let d = Arc::clone(&daemon);
        let m = Arc::clone(&server_mux);
        async move { d.serve_mux(m).await }
    });

    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("open control");

    let sid = "sess-phantom-nack-1";
    let mut start_msg = start_session_msg(sid, vec!["/bin/sh", "-c", "sleep 0.1"], None);
    if let ControlMessage::StartSession {
        ref mut ephemeral_session_mount_relpath,
        ..
    } = start_msg
    {
        *ephemeral_session_mount_relpath = Some(".claude/projects".to_string());
    }
    ctrl.send_control(&ControlEnvelope::new(1, start_msg))
        .await
        .expect("send start");
    let started = ctrl.recv_control().await.expect("recv").expect("started");
    assert!(matches!(
        started.payload,
        ControlMessage::SessionStarted { .. }
    ));

    let phantom_ws = sessions_base
        .join(sid)
        .join("session-phantom")
        .join("-workspace");
    fs::create_dir_all(&phantom_ws).expect("mkdir phantom ws");

    let sync_stream = client_mux
        .open_stream(ChannelKind::SessionSync)
        .await
        .expect("open sync");
    let (sync_rd, sync_wr) = sync_stream.split();
    sync_wr
        .send_control(&ControlEnvelope::new(
            2,
            ControlMessage::SessionProjectionWatch {
                session_id: sid.to_string(),
                account_key: "acct-nack".to_string(),
                provider: "claude".to_string(),
            },
        ))
        .await
        .expect("send watch");
    let ready = sync_rd.recv_control().await.expect("recv").expect("ready");
    assert!(matches!(
        ready.payload,
        ControlMessage::SessionProjectionReady { .. }
    ));

    // Write one bad file (that host will NACK) and one good file (that host will ACK).
    fs::write(
        phantom_ws.join("aaaa1111-1111-4111-8111-111111111111.jsonl"),
        b"{\"bad\":true}\n",
    )
    .expect("write bad");
    fs::write(
        phantom_ws.join("bbbb2222-2222-4222-8222-222222222222.jsonl"),
        b"{\"good\":true}\n",
    )
    .expect("write good");

    // Release start_gate via Pty so child runs and exits.
    let pty = client_mux
        .open_stream(ChannelKind::Pty)
        .await
        .expect("open pty");
    pty.send_message(bytes::Bytes::from(
        serde_json::to_vec(&serde_json::json!({ "session_id": sid })).unwrap(),
    ))
    .await
    .expect("bind pty");

    let mut acked_good = false;
    let mut saw_incomplete_err = false;
    while let Ok(Some(env)) = sync_rd.recv_control().await {
        match env.payload {
            ControlMessage::SessionSyncChunk {
                rel_path,
                generation,
                offset,
                total_bytes,
                eof,
                ..
            } => {
                if eof {
                    let is_good = rel_path.contains("bbbb2222");
                    if is_good {
                        acked_good = true;
                    }
                    sync_wr
                        .send_control(&ControlEnvelope::new(
                            env.id,
                            ControlMessage::SessionSyncAck {
                                generation,
                                offset: total_bytes.unwrap_or(offset),
                                durable: is_good,
                            },
                        ))
                        .await
                        .expect("send ack/nack");
                }
            }
            ControlMessage::Error { code, .. } if code == "E_PROJECTION_DRAIN_INCOMPLETE" => {
                saw_incomplete_err = true;
                let _ = sync_wr.finish().await;
                break;
            }
            ControlMessage::SessionProjectionDrained { .. } => {
                panic!("MUST NOT emit SessionProjectionDrained after unrecovered host NACK!");
            }
            other => panic!("unexpected SessionSync message: {other:?}"),
        }
    }
    assert!(
        acked_good,
        "healthy sibling file MUST still drain despite NACK on bad file"
    );
    assert!(
        saw_incomplete_err,
        "must emit E_PROJECTION_DRAIN_INCOMPLETE instead of Drained on unrecovered NACK"
    );

    let exited = ctrl.recv_control().await.expect("recv").expect("exited");
    assert!(matches!(
        exited.payload,
        ControlMessage::SessionExited { exit_code: 0, .. }
    ));

    client_mux.close().await;
    let _ = daemon_task.await;
}

#[tokio::test]
async fn phantom_double_fault_refuses_shutdown_until_emergency_recovery_acks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    // Block guest `/home/dev/.local` by placing a regular file where the
    // durable recovery directory would be created -> forces double fault!
    fs::create_dir_all(&cfg.home_dir).expect("mkdir home");
    fs::write(cfg.home_dir.join(".local"), b"block-recovery-dir").expect("block .local");
    let sessions_base = cfg.sessions_base_dir.clone();

    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg, mock_ops);

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let client_mux = Arc::new(StreamMux::new_client(client_io));
    let server_mux = Arc::new(StreamMux::new_server(server_io));
    let daemon_task = tokio::spawn({
        let d = Arc::clone(&daemon);
        let m = Arc::clone(&server_mux);
        async move { d.serve_mux(m).await }
    });

    let ctrl = client_mux
        .open_stream(ChannelKind::Control)
        .await
        .expect("open ctrl");

    ctrl.send_control(&ControlEnvelope::new(
        1,
        ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            vm_epoch: 1,
            account_key: "acct-df".to_string(),
            client_nonce: "nonce-df".to_string(),
        },
    ))
    .await
    .expect("hello");
    let _ = ctrl.recv_control().await.expect("recv").expect("hello ack");

    let sid = "sess-phantom-df";
    let mut start = start_session_msg(sid, vec!["/bin/sh", "-c", "sleep 0.1"], None);
    if let ControlMessage::StartSession {
        ref mut ephemeral_session_mount_relpath,
        ..
    } = start
    {
        *ephemeral_session_mount_relpath = Some(".claude/projects".to_string());
    }
    ctrl.send_control(&ControlEnvelope::new(2, start))
        .await
        .expect("start");
    let _ = ctrl.recv_control().await.expect("recv").expect("started");

    let phantom_ws = sessions_base
        .join(sid)
        .join("session-phantom")
        .join("-workspace");
    fs::create_dir_all(&phantom_ws).expect("mkdir phantom ws");
    let payload = b"{\"msg\":\"MUST_SURVIVE_DOUBLE_FAULT\"}\n";
    fs::write(
        phantom_ws.join("dddd4444-4444-4444-8444-444444444444.jsonl"),
        payload,
    )
    .expect("write transcript");

    let sync = client_mux
        .open_stream(ChannelKind::SessionSync)
        .await
        .expect("open sync");
    let (sync_rd, sync_wr) = sync.split();
    sync_wr
        .send_control(&ControlEnvelope::new(
            3,
            ControlMessage::SessionProjectionWatch {
                session_id: sid.to_string(),
                account_key: "acct-df".to_string(),
                provider: "claude".to_string(),
            },
        ))
        .await
        .expect("watch");
    let _ = sync_rd.recv_control().await.expect("recv").expect("ready");

    // Release child via PTY.
    let pty = client_mux
        .open_stream(ChannelKind::Pty)
        .await
        .expect("open pty");
    pty.send_message(bytes::Bytes::from(
        serde_json::to_vec(&serde_json::json!({ "session_id": sid })).unwrap(),
    ))
    .await
    .expect("bind pty");

    // Host NACKs the chunk -> forces guest into durable `/home/dev` recovery,
    // which ALSO fails because `.local` is a file!
    while let Ok(Some(env)) = sync_rd.recv_control().await {
        match env.payload {
            ControlMessage::SessionSyncChunk {
                generation,
                offset,
                total_bytes,
                eof,
                ..
            } => {
                if eof {
                    sync_wr
                        .send_control(&ControlEnvelope::new(
                            env.id,
                            ControlMessage::SessionSyncAck {
                                generation,
                                offset: total_bytes.unwrap_or(offset),
                                durable: false,
                            },
                        ))
                        .await
                        .expect("nack");
                }
            }
            ControlMessage::Error { code, .. } if code == "E_PROJECTION_DRAIN_INCOMPLETE" => {
                let _ = sync_wr.finish().await;
                break;
            }
            _ => {}
        }
    }

    // Control stream MUST emit E_PHANTOM_RECOVERY_FAILED immediately before SessionExited!
    let recovery_err = ctrl.recv_control().await.expect("recv").expect("rec err");
    assert!(
        matches!(
            recovery_err.payload,
            ControlMessage::Error { ref code, .. } if code == "E_PHANTOM_RECOVERY_FAILED"
        ),
        "expected E_PHANTOM_RECOVERY_FAILED before SessionExited, got {:?}",
        recovery_err.payload
    );
    let exited = ctrl.recv_control().await.expect("recv").expect("exited");
    assert!(matches!(
        exited.payload,
        ControlMessage::SessionExited { exit_code: 0, .. }
    ));

    // Attempt Shutdown while volatile phantom is STILL unpreserved -> MUST BE REFUSED!
    ctrl.send_control(&ControlEnvelope::new(
        10,
        ControlMessage::Shutdown {
            grace_ms: 500,
            fstrim: false,
        },
    ))
    .await
    .expect("send refused shutdown");
    let refused = ctrl.recv_control().await.expect("recv").expect("refused");
    assert_eq!(refused.id, 10);
    assert!(
        matches!(
            refused.payload,
            ControlMessage::Error { ref code, .. } if code == "E_SHUTDOWN_REFUSED_UNPRESERVED_DATA"
        ),
        "Shutdown MUST be refused while volatile phantom holds unpreserved data, got {:?}",
        refused.payload
    );

    // Host performs emergency `__phantom_recovery__` pull and ACKs durably!
    let rec = client_mux
        .open_stream(ChannelKind::SessionSync)
        .await
        .expect("open rec sync");
    let (rec_rd, rec_wr) = rec.split();
    rec_wr
        .send_control(&ControlEnvelope::new(
            11,
            ControlMessage::SessionSyncRequest {
                account_key: "acct-df".to_string(),
                provider: "__phantom_recovery__".to_string(),
                since_generation: 0,
            },
        ))
        .await
        .expect("req rec");

    let mut recovered_bytes = Vec::new();
    let mut rec_drained = false;
    while let Ok(Some(env)) = rec_rd.recv_control().await {
        match env.payload {
            ControlMessage::SessionSyncChunk {
                generation,
                data_b64,
                total_bytes,
                eof,
                ..
            } => {
                use base64::Engine as _;
                let chunk = base64::engine::general_purpose::STANDARD
                    .decode(data_b64.as_bytes())
                    .expect("b64");
                recovered_bytes.extend_from_slice(&chunk);
                if eof {
                    rec_wr
                        .send_control(&ControlEnvelope::new(
                            env.id,
                            ControlMessage::SessionSyncAck {
                                generation,
                                offset: total_bytes.unwrap_or(recovered_bytes.len() as u64),
                                durable: true,
                            },
                        ))
                        .await
                        .expect("rec ack");
                }
            }
            ControlMessage::SessionProjectionDrained { session_id, .. }
                if session_id == "__phantom_recovery__" =>
            {
                rec_drained = true;
                let _ = rec_wr.finish().await;
                break;
            }
            other => panic!("unexpected recovery msg: {other:?}"),
        }
    }
    assert!(rec_drained, "emergency recovery MUST complete cleanly");
    assert_eq!(recovered_bytes, payload);

    // NOW Shutdown MUST succeed cleanly!
    ctrl.send_control(&ControlEnvelope::new(
        12,
        ControlMessage::Shutdown {
            grace_ms: 500,
            fstrim: false,
        },
    ))
    .await
    .expect("send final shutdown");
    let report = daemon_task.await.expect("join").expect("ok");
    assert!(report.graceful);
}

#[tokio::test]
async fn two_clients_through_vm_mux_hub_run_isolated_concurrent_guest_sessions() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    fs::create_dir_all(&cfg.home_dir).expect("mkdir home");

    let mock_ops = Arc::new(MockGuestOsOps::new().with_fstrim_bytes(8192));
    let daemon = GuestDaemon::new(cfg.clone(), mock_ops.clone());

    // Wire ONE GuestDaemon <-> ONE VmMuxHub over an in-memory duplex transport.
    let (hub_up_io, guest_io) = tokio::io::duplex(256 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(guest_io).await })
    };
    let hub = berth_protocol::VmMuxHub::new(StreamMux::new_client(hub_up_io));

    // Attach TWO independent CLI clients concurrently through the shared hub.
    let (cli_a_io, hub_a_io) = tokio::io::duplex(128 * 1024);
    let (cli_b_io, hub_b_io) = tokio::io::duplex(128 * 1024);
    let serve_a = {
        let h = Arc::clone(&hub);
        tokio::spawn(async move { h.serve_client(hub_a_io).await })
    };
    let serve_b = {
        let h = Arc::clone(&hub);
        tokio::spawn(async move { h.serve_client(hub_b_io).await })
    };

    let mux_a = StreamMux::new_client(cli_a_io);
    let mux_b = StreamMux::new_client(cli_b_io);
    let ctrl_a = mux_a
        .open_stream(ChannelKind::Control)
        .await
        .expect("ctrl_a");
    let ctrl_b = mux_b
        .open_stream(ChannelKind::Control)
        .await
        .expect("ctrl_b");

    // 1. Both clients send Hello with colliding req_id=1 and receive independent HelloAcks.
    for (ctrl, nonce) in [(&ctrl_a, "nonce-a"), (&ctrl_b, "nonce-b")] {
        ctrl.send_control(&ControlEnvelope::new(
            1,
            ControlMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                vm_epoch: 42,
                account_key: "acct-26".to_string(),
                client_nonce: nonce.to_string(),
            },
        ))
        .await
        .expect("send hello");
    }
    let ack_a = ctrl_a.recv_control().await.expect("recv a").expect("ack a");
    let ack_b = ctrl_b.recv_control().await.expect("recv b").expect("ack b");
    assert_eq!(ack_a.id, 1);
    assert_eq!(ack_b.id, 1);
    assert!(matches!(
        ack_a.payload,
        ControlMessage::HelloAck { vm_epoch: 42, .. }
    ));
    assert!(matches!(
        ack_b.payload,
        ControlMessage::HelloAck { vm_epoch: 42, .. }
    ));
    assert_eq!(hub.active_clients(), 2);

    // 2. Start two concurrent sessions (claude on client A, codex on client B) with colliding req_id=2.
    let start_a = start_session_msg(
        "hub-sess-a",
        vec!["/bin/sh", "-c", "echo READY_A; sleep 30"],
        Some("prompt-a"),
    );
    let mut start_b = start_session_msg(
        "hub-sess-b",
        vec![
            "/bin/sh",
            "-c",
            "echo READY_B; sleep 0.4; echo DONE_B; exit 0",
        ],
        Some("prompt-b"),
    );
    if let ControlMessage::StartSession { ref mut agent, .. } = start_b {
        *agent = "codex".to_string();
    }

    ctrl_a
        .send_control(&ControlEnvelope::new(2, start_a))
        .await
        .expect("start a");
    ctrl_b
        .send_control(&ControlEnvelope::new(2, start_b))
        .await
        .expect("start b");

    let st_a = ctrl_a.recv_control().await.expect("recv").expect("st_a");
    let st_b = ctrl_b.recv_control().await.expect("recv").expect("st_b");
    assert_eq!(st_a.id, 2);
    assert_eq!(st_b.id, 2);
    assert!(matches!(
        st_a.payload,
        ControlMessage::SessionStarted { ref session_id, pid } if session_id == "hub-sess-a" && pid > 0
    ));
    assert!(matches!(
        st_b.payload,
        ControlMessage::SessionStarted { ref session_id, pid } if session_id == "hub-sess-b" && pid > 0
    ));

    // 3. WorkflowAssetSync (claude + codex) + Hello completion fence on both clients!
    let claude_rules = b"# Claude Hub Rules\n";
    let codex_rules = b"# Codex Hub Rules\n";
    ctrl_a
        .send_control(&ControlEnvelope::new(
            3,
            ControlMessage::WorkflowAssetSync {
                session_id: "hub-sess-a".to_string(),
                generation: 1,
                files: vec![SyncedAssetFile {
                    rel_path: ".claude/CLAUDE.md".to_string(),
                    sha256_hex: sha256_hex(claude_rules),
                    data_b64: BASE64_STD.encode(claude_rules),
                    mode: Some(0o444),
                }],
                truncated: Some(false),
            },
        ))
        .await
        .expect("sync a");
    ctrl_a
        .send_control(&ControlEnvelope::new(
            4,
            ControlMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                vm_epoch: 42,
                account_key: "acct-26".to_string(),
                client_nonce: "fence-a".to_string(),
            },
        ))
        .await
        .expect("fence a");

    ctrl_b
        .send_control(&ControlEnvelope::new(
            3,
            ControlMessage::WorkflowAssetSync {
                session_id: "hub-sess-b".to_string(),
                generation: 1,
                files: vec![SyncedAssetFile {
                    rel_path: ".codex/AGENTS.md".to_string(),
                    sha256_hex: sha256_hex(codex_rules),
                    data_b64: BASE64_STD.encode(codex_rules),
                    mode: Some(0o444),
                }],
                truncated: Some(false),
            },
        ))
        .await
        .expect("sync b");
    ctrl_b
        .send_control(&ControlEnvelope::new(
            4,
            ControlMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                vm_epoch: 42,
                account_key: "acct-26".to_string(),
                client_nonce: "fence-b".to_string(),
            },
        ))
        .await
        .expect("fence b");

    let fence_a = ctrl_a.recv_control().await.expect("recv").expect("fence a");
    let fence_b = ctrl_b.recv_control().await.expect("recv").expect("fence b");
    assert_eq!(fence_a.id, 4);
    assert_eq!(fence_b.id, 4);
    assert!(matches!(fence_a.payload, ControlMessage::HelloAck { .. }));
    assert!(matches!(fence_b.payload, ControlMessage::HelloAck { .. }));

    let ctx_a = daemon.session_manager().get("hub-sess-a").expect("ctx a");
    let ctx_b = daemon.session_manager().get("hub-sess-b").expect("ctx b");

    // Both clients' WorkflowAssetSync completed strictly before their respective Hello fences!
    assert_eq!(
        fs::read(ctx_a.paths.workflow_dir.join("current/.claude/CLAUDE.md")).expect("claude rules"),
        claude_rules
    );
    assert!(
        !ctx_a
            .paths
            .workflow_dir
            .join("current/.codex/AGENTS.md")
            .exists()
    );
    assert_eq!(
        fs::read(ctx_b.paths.workflow_dir.join("current/.codex/AGENTS.md")).expect("codex rules"),
        codex_rules
    );
    assert!(
        !ctx_b
            .paths
            .workflow_dir
            .join("current/.claude/CLAUDE.md")
            .exists()
    );

    // 4. Push distinct StatusSnapshots over separate StatusPush streams.
    let status_a = mux_a
        .open_stream(ChannelKind::StatusPush)
        .await
        .expect("status_a");
    let status_b = mux_b
        .open_stream(ChannelKind::StatusPush)
        .await
        .expect("status_b");
    status_a
        .send_control(&ControlEnvelope::new(
            10,
            ControlMessage::StatusSnapshot {
                schema_version: 2,
                session_id: "hub-sess-a".to_string(),
                lease_generation: 1,
                sequence: 1,
                updated_at_unix: 1_760_000_000,
                expires_at_unix: None,
                stale: false,
                account_label: "acct-26-a".to_string(),
                workspace_label: "ws-a".to_string(),
                platform: "linux".to_string(),
                account_type: "oauth".to_string(),
                auth_mode: "gateway".to_string(),
                payload_json: json!({"quota_pct": 88}),
            },
        ))
        .await
        .expect("push a");
    status_b
        .send_control(&ControlEnvelope::new(
            10,
            ControlMessage::StatusSnapshot {
                schema_version: 2,
                session_id: "hub-sess-b".to_string(),
                lease_generation: 1,
                sequence: 1,
                updated_at_unix: 1_760_000_000,
                expires_at_unix: None,
                stale: false,
                account_label: "acct-26-b".to_string(),
                workspace_label: "ws-b".to_string(),
                platform: "linux".to_string(),
                account_type: "oauth".to_string(),
                auth_mode: "gateway".to_string(),
                payload_json: json!({"quota_pct": 44}),
            },
        ))
        .await
        .expect("push b");

    let quota_a_path = ctx_a.paths.sys_state_dir.join(QUOTA_FILENAME);
    let quota_b_path = ctx_b.paths.sys_state_dir.join(QUOTA_FILENAME);
    for _ in 0..50 {
        if quota_a_path.exists() && quota_b_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let rec_a: PublishedStatusRecord =
        serde_json::from_str(&fs::read_to_string(&quota_a_path).expect("qa")).expect("pa");
    let rec_b: PublishedStatusRecord =
        serde_json::from_str(&fs::read_to_string(&quota_b_path).expect("qb")).expect("pb");
    assert_eq!(rec_a.account_label, "acct-26-a");
    assert_eq!(rec_a.payload["quota_pct"], 88);
    assert_eq!(rec_b.account_label, "acct-26-b");
    assert_eq!(rec_b.payload["quota_pct"], 44);

    // 5. Attach independent PTY streams and verify isolated output.
    let pty_a = mux_a.open_stream(ChannelKind::Pty).await.expect("pty_a");
    pty_a
        .send_message(
            StreamBind {
                session_id: "hub-sess-a".to_string(),
            }
            .encode_bytes()
            .expect("bind a"),
        )
        .await
        .expect("send bind a");

    let pty_b = mux_b.open_stream(ChannelKind::Pty).await.expect("pty_b");
    pty_b
        .send_message(
            StreamBind {
                session_id: "hub-sess-b".to_string(),
            }
            .encode_bytes()
            .expect("bind b"),
        )
        .await
        .expect("send bind b");

    let mut out_a = String::new();
    while !out_a.contains("READY_A") {
        let chunk = tokio::time::timeout(Duration::from_secs(5), pty_a.recv())
            .await
            .expect("pty_a timeout")
            .expect("pty_a ok")
            .expect("pty_a bytes");
        out_a.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(!out_a.contains("READY_B"));

    let mut out_b = String::new();
    while !out_b.contains("READY_B") {
        let chunk = tokio::time::timeout(Duration::from_secs(5), pty_b.recv())
            .await
            .expect("pty_b timeout")
            .expect("pty_b ok")
            .expect("pty_b bytes");
        out_b.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(!out_b.contains("READY_A"));

    // 6. Client A trying to shut down the shared VM while Client B is connected gets E_VM_BUSY!
    ctrl_a
        .send_control(&ControlEnvelope::new(
            5,
            ControlMessage::Shutdown {
                grace_ms: 500,
                fstrim: false,
            },
        ))
        .await
        .expect("send busy shutdown");
    let busy_reply = ctrl_a
        .recv_control()
        .await
        .expect("recv busy")
        .expect("busy env");
    assert_eq!(busy_reply.id, 5);
    assert!(matches!(
        busy_reply.payload,
        ControlMessage::Error { ref code, .. } if code == "E_VM_BUSY"
    ));

    // 7. Crash Client A abruptly -> VmMuxHub sends CancelSession("hub-sess-a") ONLY,
    //    leaving Client B's session running to clean completion!
    drop(pty_a);
    drop(status_a);
    drop(ctrl_a);
    mux_a.close().await;
    let _ = serve_a.await;
    assert_eq!(hub.active_clients(), 1);
    assert!(!hub.is_upstream_closed());

    // Wait for hub-sess-a to be cancelled and cleaned up inside GuestDaemon.
    for _ in 0..100 {
        if daemon.session_manager().get("hub-sess-a").is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        daemon.session_manager().get("hub-sess-a").is_none(),
        "crashed Client A's session MUST be cancelled inside GuestDaemon"
    );

    // Client B's PTY finishes cleanly with DONE_B and ctrl_b receives SessionExited(exit_code=0)!
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), pty_b.recv())
        .await
        .expect("pty_b eof timeout")
        .expect("pty_b ok")
    {
        out_b.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(out_b.contains("DONE_B"), "got out_b={out_b:?}");

    let exited_b = tokio::time::timeout(Duration::from_secs(5), ctrl_b.recv_control())
        .await
        .expect("exited_b timeout")
        .expect("exited_b ok")
        .expect("exited_b env");
    assert!(matches!(
        exited_b.payload,
        ControlMessage::SessionExited {
            ref session_id,
            exit_code: 0,
            ..
        } if session_id == "hub-sess-b"
    ));

    // 8. Sole remaining Client B requests graceful Shutdown with fstrim -> succeeds cleanly!
    ctrl_b
        .send_control(&ControlEnvelope::new(
            99,
            ControlMessage::Shutdown {
                grace_ms: 1_000,
                fstrim: true,
            },
        ))
        .await
        .expect("send shutdown b");
    let report = daemon_task.await.expect("join daemon").expect("daemon ok");
    assert!(report.graceful);
    assert!(report.fstrim_invoked);
    assert_eq!(report.fstrim_trimmed_bytes, 8192);
    drop(pty_b);
    drop(status_b);
    drop(ctrl_b);
    mux_b.close().await;
    let _ = serve_b.await;
}

#[tokio::test]
async fn guest_daemon_reaps_completed_stream_tasks_across_repeated_hub_reattachments() {
    // Regression test for Round 11 P2-1: across repeated client attach/disconnect
    // cycles over one persistent VmMuxHub <-> GuestDaemon upstream transport,
    // completed stream tasks MUST be reaped promptly so bookkeeping stays bounded.
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = make_daemon_config(tmp.path());
    fs::create_dir_all(&cfg.home_dir).expect("mkdir home");

    let mock_ops = Arc::new(MockGuestOsOps::new());
    let daemon = GuestDaemon::new(cfg, mock_ops);

    let (hub_up_io, guest_io) = tokio::io::duplex(256 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(guest_io).await })
    };
    let hub = berth_protocol::VmMuxHub::new(StreamMux::new_client(hub_up_io));

    for idx in 0..10u64 {
        let (cli_io, hub_cli_io) = tokio::io::duplex(64 * 1024);
        let serve = {
            let h = Arc::clone(&hub);
            tokio::spawn(async move { h.serve_client(hub_cli_io).await })
        };
        let mux = StreamMux::new_client(cli_io);
        let ctrl = mux.open_stream(ChannelKind::Control).await.expect("ctrl");
        ctrl.send_control(&ControlEnvelope::new(
            1,
            ControlMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                vm_epoch: 1,
                account_key: "acct-reap".to_string(),
                client_nonce: format!("nonce-{idx}"),
            },
        ))
        .await
        .expect("hello");
        let _ = ctrl.recv_control().await.expect("ack").expect("ack env");

        // Open and cleanly close an auxiliary SessionSync stream on every cycle.
        let aux = mux
            .open_stream(ChannelKind::SessionSync)
            .await
            .expect("aux");
        aux.send_control(&ControlEnvelope::new(
            2,
            ControlMessage::SessionSyncRequest {
                account_key: "acct-reap".to_string(),
                provider: "claude".to_string(),
                since_generation: 0,
            },
        ))
        .await
        .expect("sync req");
        aux.finish().await.expect("aux finish");
        while let Ok(Some(_)) = aux.recv_control().await {}
        drop(aux);
        drop(ctrl);
        mux.close().await;
        let _ = serve.await;
    }

    // Wait briefly for JoinSet to reap the last finished auxiliary stream task;
    // only the persistent shared upstream Control stream task (<= 1) should remain!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if daemon.tracked_stream_task_count() <= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        daemon.tracked_stream_task_count() <= 1,
        "guest stream task bookkeeping leaked across warm reattachments: count={}",
        daemon.tracked_stream_task_count()
    );

    hub.close().await;
    let _ = daemon_task.await;
}

#[tokio::test]
async fn r9_p1_06_legacy_workflow_sync_frame_without_truncated_never_prunes_modern_guest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config = make_daemon_config(tmp.path());
    fs::create_dir_all(&config.home_dir).expect("mkdir home");
    let daemon = GuestDaemon::new(config, Arc::new(MockGuestOsOps::new()));
    let (hub_up_io, guest_io) = tokio::io::duplex(256 * 1024);
    let daemon_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move { d.serve_transport(guest_io).await })
    };
    // Route through real `VmMuxHub` to verify relay reserialization preserves
    // `Some(false)`, `Some(true)`, AND `None` end-to-end!
    let hub = berth_protocol::VmMuxHub::new(StreamMux::new_client(hub_up_io));
    let (cli_io, hub_cli_io) = tokio::io::duplex(256 * 1024);
    let serve = {
        let h = Arc::clone(&hub);
        tokio::spawn(async move { h.serve_client(hub_cli_io).await })
    };

    let mux = StreamMux::new_client(cli_io);
    let ctrl = mux.open_stream(ChannelKind::Control).await.expect("ctrl");

    ctrl.send_control(&ControlEnvelope::new(
        1,
        ControlMessage::StartSession {
            session_id: "sess-legacy-wf".to_string(),
            agent: "claude".to_string(),
            argv: vec!["/bin/sleep".to_string(), "30".to_string()],
            env: BTreeMap::new(),
            guest_cwd: tmp.path().to_string_lossy().into_owned(),
            term: "xterm-256color".to_string(),
            cols: 80,
            rows: 24,
            workstation_enabled: false,
            read_only_workspace: false,
            prompt_file_path: None,
            prompt_content: None,
            gateway_loopback_port: 0,
            session_token: "tok-legacy-wf".to_string(),
            timezone: None,
            locale: None,
            strict_region: false,
            workstation_host_os: None,
            workstation_host_arch: None,
            workstation_shell: None,
            workstation_mode: None,
            ephemeral_session_mount_relpath: None,
        },
    ))
    .await
    .expect("start");
    let _ = ctrl.recv_control().await.expect("recv").expect("started");

    // 1. Modern complete generation (`truncated: Some(false)`) through `VmMuxHub`.
    let alpha = b"# Alpha\n";
    let beta = b"# Beta\n";
    ctrl.send_control(&ControlEnvelope::new(
        2,
        ControlMessage::WorkflowAssetSync {
            session_id: "sess-legacy-wf".to_string(),
            generation: 1,
            files: vec![
                SyncedAssetFile {
                    rel_path: ".claude/skills/alpha/SKILL.md".to_string(),
                    sha256_hex: sha256_hex(alpha),
                    mode: Some(0o444),
                    data_b64: BASE64_STD.encode(alpha),
                },
                SyncedAssetFile {
                    rel_path: ".claude/skills/beta/SKILL.md".to_string(),
                    sha256_hex: sha256_hex(beta),
                    mode: Some(0o444),
                    data_b64: BASE64_STD.encode(beta),
                },
            ],
            truncated: Some(false),
        },
    ))
    .await
    .expect("gen1");
    ctrl.send_control(&ControlEnvelope::new(
        3,
        ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            vm_epoch: 1,
            account_key: "acct-leg".to_string(),
            client_nonce: "fence-1".to_string(),
        },
    ))
    .await
    .expect("fence1");
    let _ = ctrl.recv_control().await.expect("recv").expect("ack1");
    let ctx = daemon.session_manager().get("sess-legacy-wf").expect("ctx");
    assert!(
        !ctx.last_workflow_truncated(),
        "modern complete generation (`Some(false)`) relayed via VmMuxHub MUST permit pruning"
    );

    // 2. Raw legacy `87434fb` frame omitting `truncated` -> decoded as `None`
    //    -> MUST set `last_workflow_truncated() == true` (fail closed, NEVER prune!).
    let legacy_wire = serde_json::json!({
        "id": 4,
        "payload": {
            "type": "workflow_asset_sync",
            "session_id": "sess-legacy-wf",
            "generation": 2,
            "files": [{
                "rel_path": ".claude/skills/alpha/SKILL.md",
                "sha256_hex": sha256_hex(b"# Alpha2\n"),
                "mode": 292,
                "data_b64": BASE64_STD.encode(b"# Alpha2\n"),
            }]
        }
    });
    let legacy_env =
        ControlEnvelope::decode_json_bytes(legacy_wire.to_string().as_bytes()).expect("decode");
    ctrl.send_control(&legacy_env).await.expect("gen2");
    ctrl.send_control(&ControlEnvelope::new(
        5,
        ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            vm_epoch: 1,
            account_key: "acct-leg".to_string(),
            client_nonce: "fence-2".to_string(),
        },
    ))
    .await
    .expect("fence2");
    let _ = ctrl.recv_control().await.expect("recv").expect("ack2");
    assert!(
        ctx.last_workflow_truncated(),
        "raw legacy WorkflowAssetSync frame omitting `truncated` MUST withhold pruning"
    );

    // 3. Modern explicitly truncated generation (`Some(true)`) through `VmMuxHub`.
    ctrl.send_control(&ControlEnvelope::new(
        6,
        ControlMessage::WorkflowAssetSync {
            session_id: "sess-legacy-wf".to_string(),
            generation: 3,
            files: vec![SyncedAssetFile {
                rel_path: ".claude/skills/alpha/SKILL.md".to_string(),
                sha256_hex: sha256_hex(b"# Alpha3\n"),
                mode: Some(0o444),
                data_b64: BASE64_STD.encode(b"# Alpha3\n"),
            }],
            truncated: Some(true),
        },
    ))
    .await
    .expect("gen3");
    ctrl.send_control(&ControlEnvelope::new(
        7,
        ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            vm_epoch: 1,
            account_key: "acct-leg".to_string(),
            client_nonce: "fence-3".to_string(),
        },
    ))
    .await
    .expect("fence3");
    let _ = ctrl.recv_control().await.expect("recv").expect("ack3");
    assert!(
        ctx.last_workflow_truncated(),
        "modern truncated generation (`Some(true)`) relayed via VmMuxHub MUST withhold pruning"
    );

    let _ = ctrl
        .send_control(&ControlEnvelope::new(
            8,
            ControlMessage::CancelSession {
                session_id: "sess-legacy-wf".to_string(),
            },
        ))
        .await;
    drop(ctrl);
    mux.close().await;
    let _ = serve.await;
    hub.close().await;
    let _ = daemon_task.await;
}
