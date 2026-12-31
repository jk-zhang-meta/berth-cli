//! Comprehensive unit & integration test suite for `crate::vm`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use smoltcp::iface::{
    Config as SmolConfig, Interface as SmolInterface, SocketSet as SmolSocketSet,
};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as SmolTcpSocket, SocketBuffer as SmolTcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket,
    TcpRepr,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Barrier;

use berth_protocol::{ChannelKind, ControlEnvelope, ControlMessage, SyncArtifactKind};

use crate::agent_adapter::{
    AgentAdapter, AgentRegistry, AgentSpec, DEFAULT_FORBIDDEN_SECRET_NAMES, ExecMode, ExecPlan,
    ExecRequest, ExecResult, GatewayBinding, GatewayContext, GuestConfigFile, PromptInjection,
    SessionStoreKind, SessionStoreSpec, WorkflowAssetSpec, base_gateway_env, compute_unset_env,
};
use crate::vm::apple_vz::{
    AppleVzBackend, AppleVzConfig, AppleVzMemoryControlRequest, build_apple_vz_spec,
};
use crate::vm::assets::{AssetDiagnosticKind, AssetProjectionPolicy, WorkflowAssetProjector};
use crate::vm::backend::{
    AccountVmSpec, DEFAULT_GUESTD_VSOCK_PORT, HostVmCapabilities, LayerDiskSpec, MemoryPolicy,
    RegionalProfile, VmBackend, VmError, VmHandle, WarmVmInfo, build_verity_kernel_cmdline,
    detect_wsl2_from_signals, sha256_bytes_hex,
};
use crate::vm::downloader::{
    DownloadOptions, MAX_MANIFEST_BYTES, download_and_publish_generation,
    download_and_publish_generation_with_options, resolve_release_base_url,
};
use crate::vm::exec::{
    CompiledExecInvocation, DriverFuture, ExecOrchestrator, ExecSessionDriver,
    GuestTransportExecDriver, HOST_CALL_DEPTH_ENV, OrchestratedExecParams, RawExecOutput,
    validate_host_call_depth,
};
use crate::vm::fake_backend::{FakeFaultConfig, FakeVmBackend};
use crate::vm::firecracker::{
    FirecrackerBackend, FirecrackerConfig, build_firecracker_plan, parse_firecracker_http_response,
    read_firecracker_http_response,
};
use crate::vm::hcs_backend::{
    DEFAULT_HCS_HVSOCKET_SDDL, HcsBackend, HcsConfig, HcsControlRequest, HcsControlResponse,
    HcsExecutionMode, HcsProbeReport, HcsSchemaVersion, MAX_HCS_CONTROL_FRAME_BYTES,
    VmHostServiceConfig, apply_hcs_vhdx_ro_acls, build_hcs_vm_spec,
    build_vmhost_scheduled_task_xml, collect_manifest_vhdx_paths, encode_utf16le_bom,
    hcs_client_handshake, hcs_client_handshake_async, hcs_server_handshake,
    hcs_server_handshake_async, read_hcs_control_frame, read_hcs_control_frame_async,
    to_windows_path, validate_local_pipe_path, windows_path_to_wsl_mnt, write_hcs_control_frame,
    write_hcs_control_frame_async,
};
use crate::vm::image_store::{
    AgentManifestEntry, AgentsLayerArtifact, BaseLayerArtifact, DEFAULT_VM_IMAGE_RELEASE_URL,
    DEFAULT_VM_IMAGE_SIGNING_PUBKEY_PEM, Ed25519PublicKey, GENERATION_SCHEMA_VERSION,
    GenerationManifest, ImageStore, KernelArtifact, VerityLayout, default_vm_image_signing_pubkey,
};
use crate::vm::manager::{VmManager, VmManagerConfig, VmSessionLease};
use crate::vm::net_router::{
    AsyncByteStream, BoxFuture, DEFAULT_MTU, DisabledWorkstationConnector, DropReason,
    EgressDecision, EgressPolicy, GUEST_IPV4, MAX_PUBLIC_TCP_FLOWS, MAX_UDP_DNS_REPLY_BYTES,
    ROUTER_IPV4, TransportProto, UpstreamEgressConnector, UserspaceNetRouter, WORKSTATION_SSH_IP,
    WORKSTATION_SSH_PORT, WorkstationConnector, build_ipv4_udp_packet, build_truncated_dns_reply,
    extract_dns_udp_payload_limit, strip_edns_client_subnet,
};
use crate::vm::session_sync::{
    MirrorArtifactKind, MirrorChunk, SessionMirror, import_host_session_safe,
    import_host_session_safe_inner,
};
use crate::vm::transport::{GuestTransport, InboxDeliver, StatusSnapshot};
use crate::vm::unix_vmhost::{
    UnixVmHostBackend, UnixVmHostDaemonConfig, UnixWarmVmRegistryFile,
    build_linux_systemd_user_unit, build_macos_launchagent_plist, is_home_disk_lock_held,
    probe_unix_vmhost_socket, resolve_unix_vmhost_socket_path, run_unix_vmhost_daemon,
};

fn sample_spec(dir: &Path, account: &str, vm_id: &str, idle_timeout: Duration) -> AccountVmSpec {
    let runtime_dir = dir.join("run").join(account);
    let home_disk = dir.join("homes").join(format!("{account}-home.img"));
    AccountVmSpec {
        account_key: account.to_string(),
        vm_id: vm_id.to_string(),
        generation_id: "gen-2026-12-23".to_string(),
        layers: LayerDiskSpec {
            kernel_path: dir.join("vmlinux"),
            initrd_path: Some(dir.join("initrd.img")),
            base_layer_path: dir.join("base.erofs"),
            base_fs_format: None,
            base_writable: false,
            base_verity_path: Some(dir.join("base.verity")),
            base_verity_root_hash: Some("a".repeat(64)),
            agents_layer_path: dir.join("agents.erofs"),
            agents_verity_path: Some(dir.join("agents.verity")),
            agents_verity_root_hash: Some("b".repeat(64)),
            home_disk_path: home_disk,
            kernel_cmdline: "console=ttyS0 reboot=k panic=1 pci=off".to_string(),
        },
        memory: MemoryPolicy::default(),
        vsock_cid: Some(3),
        vsock_port: DEFAULT_GUESTD_VSOCK_PORT,
        extra_vsock_ports: vec![5001],
        runtime_dir,
        idle_timeout,
        regional_profile: None,
    }
}

fn sample_gateway_ctx() -> GatewayContext {
    GatewayContext::new(
        "http://127.0.0.1:18080",
        "tok-session-secret-0123",
        "UTC",
        "en_US.UTF-8",
        "US",
    )
}

// =========================================================================
// 1. VmBackend Seam: Firecracker, HCS, AppleVZ, FakeVmBackend + Transport
// =========================================================================

#[test]
fn firecracker_probe_missing_kvm_and_plan_has_zero_virtio_net() {
    let tmp = TempDir::new().unwrap();
    let missing_kvm = tmp.path().join("no-such-kvm");
    let backend = FirecrackerBackend::new(FirecrackerConfig {
        kvm_device_path: missing_kvm,
        firecracker_bin: Some(tmp.path().join("no-firecracker")),
        jailer_bin: None,
        require_jailer: false,
        api_ready_timeout: Duration::from_secs(1),
    });

    let caps = backend.probe_host();
    assert!(!caps.available);
    assert!(!caps.kvm_available);
    assert!(caps.remediation.as_deref().is_some_and(|r| !r.is_empty()));

    let spec = sample_spec(tmp.path(), "acct-fc", "vm-fc-1", Duration::from_secs(60));
    let plan = build_firecracker_plan(&spec).unwrap();
    assert_eq!(plan.drives.len(), 5);
    assert!(plan.drives[0].is_root_device && plan.drives[0].is_read_only);
    assert!(!plan.drives[4].is_read_only); // layer3_home is RW
    assert!(plan.balloon.as_ref().unwrap().free_page_reporting);

    let calls = plan.api_calls().unwrap();
    // Strictly ZERO virtio-net (`network-interfaces`) calls!
    assert!(calls.iter().all(|(_, path, body)| !path.contains("network")
        && !body.to_string().contains("network-interfaces")));
    assert!(calls.iter().any(|(_, path, _)| path == "/vsock"));
    assert!(calls.iter().any(|(_, path, _)| path == "/balloon"));
    assert!(calls.last().unwrap().1 == "/actions");
}

#[cfg(unix)]
#[test]
fn firecracker_unix_socket_api_roundtrip() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("fc-api.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(req.starts_with("PATCH /balloon HTTP/1.1\r\n"));
        assert!(req.contains("\"amount_mib\":128"));
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });

    let (status, _) = FirecrackerBackend::send_api_request(
        &sock_path,
        "PATCH",
        "/balloon",
        &serde_json::json!({ "amount_mib": 128 }),
    )
    .unwrap();
    assert_eq!(status, 204);
    server.join().unwrap();

    let (code, body) =
        parse_firecracker_http_response(b"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}").unwrap();
    assert_eq!(code, 200);
    assert_eq!(body, "{\"ok\":true}");
}

#[test]
fn hcs_backend_wave1_auth_codec_pipe_validation_and_spec() {
    // WSL2 vs native detection
    assert!(detect_wsl2_from_signals(true, Some("Ubuntu-24.04"), None));
    assert!(detect_wsl2_from_signals(
        true,
        None,
        Some("Linux version 6.6.87.2-microsoft-standard-WSL2")
    ));
    assert!(!detect_wsl2_from_signals(
        true,
        None,
        Some("Linux version 6.12.0-generic")
    ));
    assert!(!detect_wsl2_from_signals(false, Some("Ubuntu"), None));

    // Pipe path validation blocks remote SMB paths
    assert!(validate_local_pipe_path(r"\\.\pipe\Berth\S-1-5-21-1001").is_ok());
    assert!(validate_local_pipe_path(r"\\attacker\pipe\Berth\S-1-5-21-1001").is_err());
    assert!(validate_local_pipe_path(r"\\.\pipe\..\bad").is_err());

    // WSL -> Windows path conversion
    assert_eq!(
        to_windows_path(Path::new("/mnt/c/Berth/images/vmlinux")).unwrap(),
        r"C:\Berth\images\vmlinux"
    );
    assert_eq!(
        to_windows_path(Path::new(r"D:\VMs\home.vhdx")).unwrap(),
        r"D:\VMs\home.vhdx"
    );
    assert!(to_windows_path(Path::new("/tmp/linux-only")).is_err());

    // Mutual HMAC-SHA256 handshake over in-memory streams
    let key = [0x42u8; 32];
    let wrong_key = [0x99u8; 32];

    let (mut c_rd, mut s_wr) = os_pipe_pair();
    let (mut s_rd, mut c_wr) = os_pipe_pair();
    let srv = std::thread::spawn(move || hcs_server_handshake(&mut s_rd, &mut s_wr, &key));
    hcs_client_handshake(&mut c_rd, &mut c_wr, &key).unwrap();
    srv.join().unwrap().unwrap();

    // Tampered key fails closed
    let (mut c_rd2, mut s_wr2) = os_pipe_pair();
    let (mut s_rd2, mut c_wr2) = os_pipe_pair();
    let srv2 = std::thread::spawn(move || hcs_server_handshake(&mut s_rd2, &mut s_wr2, &wrong_key));
    assert!(matches!(
        hcs_client_handshake(&mut c_rd2, &mut c_wr2, &key),
        Err(VmError::AuthFailed(_))
    ));
    drop(c_wr2);
    drop(c_rd2);
    let _ = srv2.join();

    // Wave-1 4-byte BE length-prefixed JSON codec roundtrip for all 6 ops
    let mut spec = sample_spec(
        Path::new("/mnt/c/Berth"),
        "acct-hcs",
        "vm-hcs-1",
        Duration::from_secs(60),
    );
    spec.layers.base_layer_path = PathBuf::from("/mnt/c/Berth/base.vhdx");
    spec.layers.agents_layer_path = PathBuf::from("/mnt/c/Berth/agents.vhdx");
    spec.layers.home_disk_path = PathBuf::from("/mnt/c/Berth/home.vhdx");
    spec.layers.base_verity_path = None;
    spec.layers.agents_verity_path = None;

    let hcs_spec = build_hcs_vm_spec(&spec, "berth-vmhost", DEFAULT_HCS_HVSOCKET_SDDL).unwrap();
    assert_eq!(
        hcs_spec.schema_version,
        HcsSchemaVersion { major: 2, minor: 2 }
    );
    assert_eq!(hcs_spec.scsi_attachments.len(), 3);
    assert!(hcs_spec.scsi_attachments[0].read_only);
    assert!(hcs_spec.scsi_attachments[1].read_only);
    assert!(!hcs_spec.scsi_attachments[2].read_only);
    assert_eq!(hcs_spec.vsock_ports, vec![5000, 5001]);

    let requests = vec![
        HcsControlRequest::Ping {
            nonce: HcsBackend::random_ping_nonce(),
        },
        HcsControlRequest::Probe,
        HcsControlRequest::EnsureVm {
            vm_id: "vm-hcs-1".into(),
            spec: Box::new(hcs_spec),
            recycle_if_idle: true,
            persist_warm: true,
        },
        HcsControlRequest::OpenHvSocket {
            vm_id: "vm-hcs-1".into(),
            port: 5000,
            expected_runtime_id: Some("rt-hcs-1".into()),
        },
        HcsControlRequest::ShutdownVm {
            vm_id: "vm-hcs-1".into(),
            force: false,
            persisted_only: false,
            expected_runtime_id: Some("rt-hcs-1".into()),
        },
        HcsControlRequest::ListVms,
    ];

    let mut wire = Vec::new();
    for req in &requests {
        write_hcs_control_frame(&mut wire, req).unwrap();
    }
    let mut cursor = Cursor::new(wire);
    for expected in &requests {
        let decoded: HcsControlRequest = read_hcs_control_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(&decoded, expected);
    }
    assert_eq!(
        read_hcs_control_frame::<_, HcsControlRequest>(&mut cursor).unwrap(),
        None
    );

    // Oversized frame rejected
    let huge = ((MAX_HCS_CONTROL_FRAME_BYTES as u32) + 1).to_be_bytes();
    assert!(read_hcs_control_frame::<_, HcsControlResponse>(&mut Cursor::new(huge)).is_err());

    // Probe response roundtrip
    let probe_resp = HcsControlResponse::Probe {
        report: HcsProbeReport {
            platform: "windows".into(),
            vmcompute_service_state: "Running".into(),
            computecore_dll_loaded: true,
            verified_exports: vec!["HcsCreateComputeSystem".into()],
            supported_schema_versions: vec![HcsSchemaVersion { major: 2, minor: 5 }],
            max_schema_version: Some(HcsSchemaVersion { major: 2, minor: 5 }),
            meets_min_schema_2_2: true,
            linux_kernel_direct_capable: true,
            active_compute_systems_count: Some(0),
            enumerate_error: None,
            raw_service_properties: None,
            error: None,
        },
    };
    let mut resp_wire = Vec::new();
    write_hcs_control_frame(&mut resp_wire, &probe_resp).unwrap();
    let decoded_resp: HcsControlResponse = read_hcs_control_frame(&mut Cursor::new(resp_wire))
        .unwrap()
        .unwrap();
    assert_eq!(decoded_resp, probe_resp);

    // Mode override test
    let backend = HcsBackend::new(HcsConfig {
        mode_override: Some(HcsExecutionMode::Unsupported),
        ..HcsConfig::default()
    });
    assert!(!backend.probe_host().available);
}

#[test]
fn apple_vz_spec_enforces_three_layer_erofs_and_zero_virtiofs_zero_nic() {
    let tmp = TempDir::new().unwrap();
    let spec = sample_spec(tmp.path(), "acct-mac", "vm-mac-1", Duration::from_secs(60));
    let vz = build_apple_vz_spec(&spec).unwrap();
    assert!(!vz.virtiofs_enabled, "VirtioFS MUST be strictly disabled");
    assert!(
        !vz.virtio_net_enabled,
        "virtio-net MUST be strictly disabled"
    );
    assert_eq!(vz.block_devices.len(), 5);
    assert_eq!(vz.block_devices[0].tag, "layer1_base");
    assert!(vz.block_devices[0].read_only);
    assert_eq!(vz.block_devices[1].tag, "layer2_agents");
    assert!(vz.block_devices[1].read_only);
    assert_eq!(vz.block_devices[2].tag, "layer3_home");
    assert!(!vz.block_devices[2].read_only);
    assert_eq!(vz.vsock_port, DEFAULT_GUESTD_VSOCK_PORT);
    assert_eq!(vz.control_uds_path, spec.runtime_dir.join("vz-ctl.sock"));

    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        let backend = AppleVzBackend::new(AppleVzConfig::default());
        let caps = backend.probe_host();
        assert!(!caps.available);
        assert!(caps.remediation.is_some());
    }
}

#[cfg(unix)]
#[test]
fn apple_vz_configure_memory_control_socket_roundtrip_and_errors() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let tmp = TempDir::new().unwrap();
    let spec = sample_spec(
        tmp.path(),
        "acct-mac",
        "vm-mac-ctl",
        Duration::from_secs(60),
    );
    let vz = build_apple_vz_spec(&spec).unwrap();
    fs::create_dir_all(&spec.runtime_dir).unwrap();

    let handle = VmHandle {
        vm_id: spec.vm_id.clone(),
        account_key: spec.account_key.clone(),
        backend_name: "apple-vz".to_string(),
        generation_id: spec.generation_id.clone(),
        runtime_id: "vz-pid-test".to_string(),
        control_endpoint: vz.vsock_uds_path.to_string_lossy().into_owned(),
        vsock_cid: None,
        vsock_port: spec.vsock_port,
        pid: None,
        created_at_unix: 1_760_000_000,
    };

    let backend = AppleVzBackend::new(AppleVzConfig::default());

    // 1. Unknown VM returns VmNotFound.
    assert!(matches!(
        backend.configure_memory(&handle, &MemoryPolicy::default()),
        Err(VmError::VmNotFound { .. })
    ));

    // Register VM pointing at vz.control_uds_path (not yet listening).
    backend.insert_test_vm(
        handle.clone(),
        spec.runtime_dir.join("vm-mac-ctl-vz-spec.json"),
        vz.vsock_uds_path.clone(),
        vz.control_uds_path.clone(),
    );

    // 2. Socket not ready returns clear VmError::Backend.
    let err = backend
        .configure_memory(&handle, &MemoryPolicy::default())
        .unwrap_err();
    assert!(
        matches!(err, VmError::Backend { backend: "apple-vz", ref message } if message.contains("control socket")),
        "unexpected error for missing control socket: {err:?}"
    );

    // 3. Invalid MemoryPolicy fails validation before touching control socket.
    let bad_policy = MemoryPolicy {
        min_mib: 64,
        ..MemoryPolicy::default()
    };
    assert!(matches!(
        backend.configure_memory(&handle, &bad_policy),
        Err(VmError::InvalidConfig(_))
    ));

    // Bind a mock MemoryControlServer Unix socket to verify exact wire JSON & ack handling.
    let listener = UnixListener::bind(&vz.control_uds_path).unwrap();
    let server = std::thread::spawn(move || {
        // Call A: reclaim_target_mib = Some(256) -> full ok:true ack
        {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let req: AppleVzMemoryControlRequest = serde_json::from_str(&line).unwrap();
            assert_eq!(req.op, "configure_memory");
            assert_eq!(req.reclaim_target_mib, Some(256));
            assert_eq!(req.target_memory_mib, None);
            stream
                .write_all(
                    br#"{"balloon_enabled":true,"configured_memory_bytes":1073741824,"ok":true,"target_memory_bytes":805306368}"#,
                )
                .unwrap();
            stream.write_all(b"\n").unwrap();
        }
        // Call B: reclaim_target_mib = None -> sends target_memory_mib, accepts minimal {"ok":true}
        {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let req: AppleVzMemoryControlRequest = serde_json::from_str(&line).unwrap();
            assert_eq!(req.op, "configure_memory");
            assert_eq!(req.target_memory_mib, Some(768));
            assert_eq!(req.reclaim_target_mib, None);
            stream.write_all(b"{\"ok\":true}\n").unwrap();
        }
        // Call C: server rejects with {"ok":false,"error":"..."}
        {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            stream
                .write_all(
                    b"{\"ok\":false,\"balloon_enabled\":false,\"error\":\"memory balloon device is disabled for this VM\"}\n",
                )
                .unwrap();
        }
        // Call D: server closes without replying (EOF)
        {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            drop(stream);
        }
        // Call E: server sends malformed JSON
        {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            stream.write_all(b"not-json\n").unwrap();
        }
    });

    // Call A succeeds
    let reclaim_policy = MemoryPolicy {
        reclaim_target_mib: Some(256),
        ..MemoryPolicy::default()
    };
    backend
        .configure_memory(&handle, &reclaim_policy)
        .expect("reclaim configure_memory should succeed on ok:true");

    // Call B succeeds
    let target_policy = MemoryPolicy {
        initial_mib: 768,
        reclaim_target_mib: None,
        ..MemoryPolicy::default()
    };
    backend
        .configure_memory(&handle, &target_policy)
        .expect("target configure_memory should succeed on minimal ok:true");

    // Call C fails with server error detail
    let rej_err = backend
        .configure_memory(&handle, &reclaim_policy)
        .unwrap_err();
    assert!(
        matches!(rej_err, VmError::Backend { backend: "apple-vz", ref message } if message.contains("memory balloon device is disabled")),
        "expected balloon-disabled rejection error, got {rej_err:?}"
    );

    // Call D fails cleanly on EOF without ack
    let eof_err = backend
        .configure_memory(&handle, &reclaim_policy)
        .unwrap_err();
    assert!(
        matches!(eof_err, VmError::Backend { backend: "apple-vz", ref message } if message.contains("without JSON acknowledgment")),
        "expected missing ack error, got {eof_err:?}"
    );

    // Call E fails cleanly on malformed JSON
    let json_err = backend
        .configure_memory(&handle, &reclaim_policy)
        .unwrap_err();
    assert!(
        matches!(json_err, VmError::Backend { backend: "apple-vz", ref message } if message.contains("invalid JSON acknowledgment")),
        "expected invalid JSON error, got {json_err:?}"
    );

    server.join().unwrap();
}

#[tokio::test]
async fn guest_transport_control_status_inbox_and_fake_backend_faults() {
    let tmp = TempDir::new().unwrap();
    let backend = FakeVmBackend::new();
    let spec = sample_spec(tmp.path(), "acct-tr", "vm-tr-1", Duration::from_secs(60));
    let handle = backend.ensure_vm(&spec).unwrap();

    let host_tr = backend.open_transport(&handle).unwrap();
    let guest_tr = backend.take_guest_transport(&handle.vm_id).unwrap();

    // Guest accepts control, status, and inbox streams concurrently while host sends.
    let guest_task = tokio::spawn(async move {
        let mut seen = BTreeSet::new();
        while seen.len() < 3 {
            let stream = guest_tr.accept_channel().await.expect("accept stream");
            match stream.channel() {
                ChannelKind::Control => {
                    guest_tr.attach_control_stream(stream).await.unwrap();
                    let env = guest_tr.recv_control().await.unwrap().unwrap();
                    assert!(matches!(env.payload, ControlMessage::Hello { .. }));
                    guest_tr
                        .send_control(ControlMessage::HelloAck {
                            vm_epoch: 1,
                            guest_version: "8.0.0".into(),
                            capabilities: vec!["pty".into(), "net".into()],
                        })
                        .await
                        .unwrap();
                    seen.insert("control");
                }
                ChannelKind::StatusPush => {
                    let env = stream.recv_control().await.unwrap().unwrap();
                    assert!(matches!(env.payload, ControlMessage::StatusSnapshot { .. }));
                    seen.insert("status");
                }
                ChannelKind::InboxPush => {
                    let env = stream.recv_control().await.unwrap().unwrap();
                    assert!(matches!(env.payload, ControlMessage::InboxDeliver { .. }));
                    seen.insert("inbox");
                }
                other => panic!("unexpected channel {other:?}"),
            }
        }
        guest_tr
    });

    host_tr
        .send_control(ControlMessage::Hello {
            protocol_version: 1,
            vm_epoch: 1,
            account_key: "acct-tr".into(),
            client_nonce: "n1".into(),
        })
        .await
        .unwrap();
    let ack = host_tr.recv_control().await.unwrap().unwrap();
    assert!(matches!(ack.payload, ControlMessage::HelloAck { .. }));

    host_tr
        .push_status(StatusSnapshot {
            schema_version: 2,
            session_id: "s1".into(),
            lease_generation: 1,
            sequence: 1,
            updated_at_unix: 1_760_000_000,
            expires_at_unix: None,
            stale: false,
            account_label: "work".into(),
            workspace_label: "berth".into(),
            platform: "linux".into(),
            account_type: "oauth".into(),
            auth_mode: "gateway".into(),
            payload_json: serde_json::json!({"ok": true}),
        })
        .await
        .unwrap();

    host_tr
        .deliver_inbox(InboxDeliver::from_bytes(
            "s1",
            "f1",
            "notes.md",
            "text/markdown",
            b"# hello",
        ))
        .await
        .unwrap();

    let echo = host_tr
        .heartbeat(Bytes::from_static(b"ping"))
        .await
        .unwrap();
    assert_eq!(echo, Bytes::from_static(b"ping"));

    let guest_tr = guest_task.await.unwrap();
    let m = host_tr.metrics();
    assert_eq!(m.control_sent, 1);
    assert_eq!(m.control_received, 1);
    assert_eq!(m.status_pushed, 1);
    assert_eq!(m.inbox_delivered, 1);
    host_tr.close().await;
    guest_tr.close().await;

    // Fault injection check
    backend.set_faults(FakeFaultConfig {
        fail_configure_memory: Some("injected balloon failure".into()),
        ..FakeFaultConfig::default()
    });
    assert!(
        backend
            .configure_memory(&handle, &MemoryPolicy::default())
            .is_err()
    );
}

// =========================================================================
// 2. VmManager: Shared VM Reuse, Cross-Account Parallelism, Lock, Idle Fstrim
// =========================================================================

#[tokio::test]
async fn vm_manager_reuses_vm_across_concurrent_sessions_and_auto_shuts_down_with_fstrim() {
    let tmp = TempDir::new().unwrap();
    let fake = Arc::new(FakeVmBackend::new());

    // Track guest control messages to prove Shutdown { fstrim: true } arrives on idle reap.
    let shutdown_seen = Arc::new(AtomicUsize::new(0));
    let shutdown_seen_cb = Arc::clone(&shutdown_seen);
    fake.set_guest_hook(Arc::new(move |_handle, guest_tr| {
        let counter = Arc::clone(&shutdown_seen_cb);
        tokio::spawn(async move {
            while let Some(stream) = guest_tr.accept_channel().await {
                if stream.channel() == ChannelKind::Control {
                    while let Ok(Some(env)) = stream.recv_control().await {
                        if matches!(env.payload, ControlMessage::Shutdown { fstrim: true, .. }) {
                            counter.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            }
        });
    }));

    let manager = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig {
            default_idle_timeout: Duration::from_millis(50),
            shutdown_grace: Duration::from_millis(100),
            fstrim_on_idle_shutdown: true,
            ..VmManagerConfig::default()
        },
    );

    let spec = sample_spec(
        tmp.path(),
        "acct-shared",
        "vm-shared",
        Duration::from_millis(50),
    );

    // Acquire 2 concurrent sessions for the SAME account_key
    let lease1 = manager.acquire_session(&spec, "tty-1").await.unwrap();
    let lease2 = manager.acquire_session(&spec, "exec-1").await.unwrap();

    assert_ne!(lease1.session_id, lease2.session_id);
    assert_eq!(lease1.handle.runtime_id, lease2.handle.runtime_id);
    assert_eq!(fake.ensure_count("vm-shared"), 1, "VM must be booted once");
    assert_eq!(fake.transport_count("vm-shared"), 1, "transport shared");

    // Second manager attempting to acquire the SAME home.img must fail with LockConflict!
    let other_mgr = VmManager::new(Arc::new(FakeVmBackend::new()), VmManagerConfig::default());
    let mut conflicting_spec = spec.clone();
    conflicting_spec.account_key = "acct-other-proc".into();
    conflicting_spec.vm_id = "vm-conflict".into();
    let lock_err = other_mgr
        .acquire_session(&conflicting_spec, "conflict")
        .await
        .unwrap_err();
    assert!(matches!(lock_err, VmError::LockConflict(_)));

    // Release session 1: VM stays active because session 2 is still alive
    assert!(
        manager
            .release_session("acct-shared", &lease1.session_id)
            .await
    );
    tokio::time::sleep(Duration::from_millis(70)).await;
    assert!(manager.reap_idle_vms().await.unwrap().is_empty());
    assert!(fake.is_running("vm-shared"));

    // Release session 2: after idle_timeout elapses, reap_idle_vms shuts down with fstrim=true
    assert!(
        manager
            .release_session("acct-shared", &lease2.session_id)
            .await
    );
    tokio::time::sleep(Duration::from_millis(70)).await;
    let reaped = manager.reap_idle_vms().await.unwrap();
    assert_eq!(reaped, vec!["acct-shared".to_string()]);
    assert!(!fake.is_running("vm-shared"));
    assert!(manager.list_active_vms().is_empty());

    let records = fake.shutdown_records();
    assert_eq!(records.len(), 1);
    assert!(
        records[0].fstrim,
        "idle auto-shutdown MUST pass fstrim=true"
    );
    assert!(!records[0].forced);
    for _ in 0..20 {
        if shutdown_seen.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(shutdown_seen.load(Ordering::SeqCst) >= 1);

    // Home lock was released on shutdown, so another manager can now acquire it cleanly
    let reacquired = other_mgr
        .acquire_session(&conflicting_spec, "after-reap")
        .await
        .unwrap();
    other_mgr
        .release_session(&reacquired.account_key, &reacquired.session_id)
        .await;
    other_mgr.shutdown_all(false).await.unwrap();
}

#[tokio::test]
async fn vm_manager_boots_distinct_accounts_in_parallel() {
    let tmp = TempDir::new().unwrap();
    let fake = Arc::new(FakeVmBackend::new());
    fake.set_faults(FakeFaultConfig {
        ensure_delay: Some(Duration::from_millis(80)),
        ..FakeFaultConfig::default()
    });
    let manager = Arc::new(VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    ));

    let spec_a = sample_spec(
        tmp.path(),
        "acct-par-a",
        "vm-par-a",
        Duration::from_secs(60),
    );
    let spec_b = sample_spec(
        tmp.path(),
        "acct-par-b",
        "vm-par-b",
        Duration::from_secs(60),
    );

    let start = Instant::now();
    let (res_a, res_b) = tokio::join!(
        manager.acquire_session(&spec_a, "s-a"),
        manager.acquire_session(&spec_b, "s-b"),
    );
    let elapsed = start.elapsed();
    let lease_a = res_a.unwrap();
    let lease_b = res_b.unwrap();
    assert_ne!(lease_a.handle.vm_id, lease_b.handle.vm_id);
    assert!(
        elapsed < Duration::from_millis(145),
        "cross-account boots should overlap in parallel (elapsed={elapsed:?})"
    );
    manager.shutdown_all(false).await.unwrap();
}

// =========================================================================
// 3. EgressPolicy + smoltcp UserspaceNetRouter
// =========================================================================

struct MockWorkstationEcho {
    connections: Arc<AtomicUsize>,
}

impl WorkstationConnector for MockWorkstationEcho {
    fn connect_ssh(
        &self,
        _session_id: &str,
    ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
        self.connections.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let (client, mut server) = tokio::io::duplex(16 * 1024);
            tokio::spawn(async move {
                let _ = server.write_all(b"SSH-2.0-BerthWorkstation\r\n").await;
                let mut buf = [0u8; 1024];
                if let Ok(n) = server.read(&mut buf).await
                    && n > 0
                {
                    let mut reply = b"ECHO:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = server.write_all(&reply).await;
                }
                let _ = server.shutdown().await;
            });
            Ok(Box::new(client) as Box<dyn AsyncByteStream>)
        })
    }
}

struct MockPublicUpstream {
    tcp_calls: Arc<AtomicUsize>,
    udp_calls: Arc<AtomicUsize>,
}

impl UpstreamEgressConnector for MockPublicUpstream {
    fn connect_tcp(
        &self,
        dst: SocketAddrV4,
    ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
        self.tcp_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let (client, mut server) = tokio::io::duplex(16 * 1024);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = server.read(&mut buf).await
                    && n > 0
                {
                    let msg = format!("PUBLIC({dst}):{}", String::from_utf8_lossy(&buf[..n]));
                    let _ = server.write_all(msg.as_bytes()).await;
                }
                let _ = server.shutdown().await;
            });
            Ok(Box::new(client) as Box<dyn AsyncByteStream>)
        })
    }

    fn exchange_udp(
        &self,
        dst: SocketAddrV4,
        payload: Bytes,
    ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
        self.udp_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let mut reply = format!("UDP({dst}):").into_bytes();
            reply.extend_from_slice(&payload);
            Ok(Some(Bytes::from(reply)))
        })
    }
}

/// Pure-Rust synthetic guest-side `smoltcp` IPv4 device representing `tun0` (`10.200.0.2/24`).
struct TestGuestIpDevice {
    rx: std::collections::VecDeque<Vec<u8>>,
    tx: std::collections::VecDeque<Vec<u8>>,
}

struct TestRx(Vec<u8>);
impl RxToken for TestRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TestTx<'a>(&'a mut std::collections::VecDeque<Vec<u8>>);
impl<'a> TxToken for TestTx<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for TestGuestIpDevice {
    type RxToken<'a>
        = TestRx
    where
        Self: 'a;
    type TxToken<'a>
        = TestTx<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((TestRx(p), TestTx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TestTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = DEFAULT_MTU;
        c
    }
}

fn build_synthetic_tcp_syn(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Vec<u8> {
    let tcp_repr = TcpRepr {
        src_port,
        dst_port,
        control: smoltcp::wire::TcpControl::Syn,
        seq_number: smoltcp::wire::TcpSeqNumber(1000),
        ack_number: None,
        window_len: 65535,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let tcp_len = tcp_repr.buffer_len();
    let mut buf = vec![0u8; 20 + tcp_len];
    let caps = ChecksumCapabilities::default();
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_len,
        hop_limit: 64,
    };
    let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf[..]);
    ip_repr.emit(&mut ip_pkt, &caps);
    let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
    tcp_repr.emit(
        &mut tcp_pkt,
        &IpAddress::Ipv4(src_ip),
        &IpAddress::Ipv4(dst_ip),
        &caps,
    );
    buf
}

#[tokio::test]
async fn net_router_firewall_drops_all_lan_metadata_loopback_and_non_ssh_workstation() {
    let policy = EgressPolicy::default();
    assert_eq!(
        policy.evaluate(
            TransportProto::Tcp,
            WORKSTATION_SSH_IP,
            WORKSTATION_SSH_PORT
        ),
        EgressDecision::WorkstationSsh
    );
    assert_eq!(
        policy.evaluate(TransportProto::Tcp, WORKSTATION_SSH_IP, 80),
        EgressDecision::Drop(DropReason::WorkstationNonSshPort)
    );
    assert_eq!(
        policy.evaluate(TransportProto::Udp, WORKSTATION_SSH_IP, 22),
        EgressDecision::Drop(DropReason::WorkstationNonSshPort)
    );
    assert_eq!(
        policy.evaluate(TransportProto::Tcp, Ipv4Addr::new(93, 184, 216, 34), 443),
        EgressDecision::AllowPublic
    );

    let ws_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let mut router = UserspaceNetRouter::new(
        "sess-fw",
        policy,
        Arc::new(MockWorkstationEcho {
            connections: Arc::clone(&ws_hits),
        }),
        Arc::new(MockPublicUpstream {
            tcp_calls: Arc::clone(&tcp_hits),
            udp_calls: Arc::clone(&udp_hits),
        }),
    );

    let forbidden_targets = [
        (WORKSTATION_SSH_IP, 80u16, DropReason::WorkstationNonSshPort),
        (
            Ipv4Addr::new(192, 168, 1, 1),
            80,
            DropReason::PrivateRfc1918,
        ),
        (
            Ipv4Addr::new(169, 254, 169, 254),
            80,
            DropReason::LinkLocalOrMetadata,
        ),
        (Ipv4Addr::new(127, 0, 0, 1), 22, DropReason::Loopback),
        (Ipv4Addr::new(10, 0, 0, 1), 443, DropReason::PrivateRfc1918),
        (Ipv4Addr::new(172, 16, 0, 1), 80, DropReason::PrivateRfc1918),
        (Ipv4Addr::new(100, 64, 0, 1), 80, DropReason::Cgnat),
        (Ipv4Addr::new(224, 0, 0, 1), 5353, DropReason::Multicast),
        (
            Ipv4Addr::new(0, 0, 0, 1),
            80,
            DropReason::UnspecifiedOrZeroNet,
        ),
        (Ipv4Addr::new(255, 255, 255, 255), 67, DropReason::Broadcast),
    ];

    for (idx, (ip, port, expected_reason)) in forbidden_targets.iter().enumerate() {
        let tcp_syn = build_synthetic_tcp_syn(GUEST_IPV4, 40000 + idx as u16, *ip, *port);
        let tcp_out = router.inject_guest_packet(&tcp_syn).unwrap();
        assert!(
            tcp_out.is_empty(),
            "TCP to {ip}:{port} MUST be silently dropped"
        );

        let udp_pkt =
            build_ipv4_udp_packet(GUEST_IPV4, 41000 + idx as u16, *ip, *port, b"probe").unwrap();
        let udp_out = router.inject_guest_packet(&udp_pkt).unwrap();
        assert!(
            udp_out.is_empty(),
            "UDP to {ip}:{port} MUST be silently dropped"
        );

        assert!(
            router
                .metrics()
                .drop_reasons
                .get(expected_reason)
                .copied()
                .unwrap_or(0)
                >= 2,
            "expected drop reason {expected_reason:?} for {ip}:{port}"
        );
    }

    assert_eq!(
        router.metrics().dropped_packets,
        (forbidden_targets.len() * 2) as u64
    );
    assert_eq!(ws_hits.load(Ordering::SeqCst), 0);
    assert_eq!(tcp_hits.load(Ordering::SeqCst), 0);
    assert_eq!(udp_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn net_router_smoltcp_tcp_workstation_ssh_and_public_tcp_udp_bridge() {
    let ws_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let mut router = UserspaceNetRouter::new(
        "sess-net",
        EgressPolicy::default(),
        Arc::new(MockWorkstationEcho {
            connections: Arc::clone(&ws_hits),
        }),
        Arc::new(MockPublicUpstream {
            tcp_calls: Arc::clone(&tcp_hits),
            udp_calls: Arc::clone(&udp_hits),
        }),
    );

    // Helper: run a real guest-side smoltcp TCP client through `router` to `(dst_ip, dst_port)`.
    async fn run_guest_tcp_exchange(
        router: &mut UserspaceNetRouter,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        local_port: u16,
        payload: &[u8],
        expect_substr: &str,
    ) -> String {
        let mut guest_dev = TestGuestIpDevice {
            rx: std::collections::VecDeque::new(),
            tx: std::collections::VecDeque::new(),
        };
        let mut cfg = SmolConfig::new(HardwareAddress::Ip);
        cfg.random_seed = 777;
        let mut guest_iface = SmolInterface::new(cfg, &mut guest_dev, SmolInstant::from_millis(0));
        guest_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(GUEST_IPV4), 24));
        });
        let _ = guest_iface.routes_mut().add_default_ipv4_route(ROUTER_IPV4);

        let mut guest_sockets = SmolSocketSet::new(vec![]);
        let sock = SmolTcpSocket::new(
            SmolTcpSocketBuffer::new(vec![0u8; 16 * 1024]),
            SmolTcpSocketBuffer::new(vec![0u8; 16 * 1024]),
        );
        let handle = guest_sockets.add(sock);
        guest_sockets
            .get_mut::<SmolTcpSocket>(handle)
            .connect(
                guest_iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(dst_ip), dst_port),
                local_port,
            )
            .unwrap();

        let mut sent_payload = false;
        let mut received = Vec::new();
        let start = Instant::now();

        for step in 0..100 {
            let now = SmolInstant::from_millis(step * 10);
            let _ = guest_iface.poll(now, &mut guest_dev, &mut guest_sockets);

            while let Some(pkt) = guest_dev.tx.pop_front() {
                let replies = router.inject_guest_packet(&pkt).unwrap();
                for r in replies {
                    guest_dev.rx.push_back(r);
                }
            }

            tokio::time::sleep(Duration::from_millis(5)).await;
            for r in router.poll_once() {
                guest_dev.rx.push_back(r);
            }

            let _ = guest_iface.poll(
                SmolInstant::from_millis(start.elapsed().as_millis() as i64),
                &mut guest_dev,
                &mut guest_sockets,
            );

            let sock = guest_sockets.get_mut::<SmolTcpSocket>(handle);
            if !sent_payload && sock.can_send() {
                sock.send_slice(payload).unwrap();
                sent_payload = true;
            }
            if sock.can_recv() {
                let mut tmp = [0u8; 4096];
                let n = sock.recv_slice(&mut tmp).unwrap();
                received.extend_from_slice(&tmp[..n]);
            }
            let text = String::from_utf8_lossy(&received);
            if text.contains(expect_substr) {
                return text.into_owned();
            }
        }
        panic!(
            "TCP exchange to {dst_ip}:{dst_port} did not receive '{expect_substr}'; got '{}'",
            String::from_utf8_lossy(&received)
        );
    }

    // 1. Virtual workstation SSH (10.200.0.10:22)
    let ws_resp = run_guest_tcp_exchange(
        &mut router,
        WORKSTATION_SSH_IP,
        WORKSTATION_SSH_PORT,
        45001,
        b"hello-workstation",
        "ECHO:hello-workstation",
    )
    .await;
    assert!(ws_resp.contains("SSH-2.0-BerthWorkstation"));
    assert_eq!(ws_hits.load(Ordering::SeqCst), 1);

    // 2. Public TCP (93.184.216.34:443)
    let pub_ip = Ipv4Addr::new(93, 184, 216, 34);
    let pub_resp = run_guest_tcp_exchange(
        &mut router,
        pub_ip,
        443,
        45002,
        b"client-hello",
        "PUBLIC(93.184.216.34:443):client-hello",
    )
    .await;
    assert!(pub_resp.contains("PUBLIC(93.184.216.34:443):client-hello"));
    assert_eq!(tcp_hits.load(Ordering::SeqCst), 1);

    // 3. Public UDP (1.1.1.1:53)
    let dns_ip = Ipv4Addr::new(1, 1, 1, 1);
    let udp_req = build_ipv4_udp_packet(GUEST_IPV4, 53000, dns_ip, 53, b"dns-q").unwrap();
    let _ = router.inject_guest_packet(&udp_req).unwrap();
    let mut udp_reply_pkt = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let pkts = router.poll_once();
        if let Some(p) = pkts.into_iter().find(|p| {
            Ipv4Packet::new_checked(p)
                .map(|ip| ip.next_header() == IpProtocol::Udp)
                .unwrap_or(false)
        }) {
            udp_reply_pkt = Some(p);
            break;
        }
    }
    let raw_reply = udp_reply_pkt.expect("expected UDP reply packet");
    let ip_reply = Ipv4Packet::new_checked(&raw_reply).unwrap();
    assert_eq!(ip_reply.src_addr(), dns_ip);
    assert_eq!(ip_reply.dst_addr(), GUEST_IPV4);
    let udp_reply = smoltcp::wire::UdpPacket::new_checked(ip_reply.payload()).unwrap();
    assert_eq!(udp_reply.payload(), b"UDP(1.1.1.1:53):dns-q");
    assert_eq!(udp_hits.load(Ordering::SeqCst), 1);
}

// =========================================================================
// 4. ImageStore: Manifest v1, Separate Verity & VHDX, Ed25519, Refs, Rollback, GC
// =========================================================================

fn create_test_generation(
    stage_dir: &Path,
    gen_id: &str,
    with_separate_verity_and_vhdx: bool,
) -> GenerationManifest {
    fs::create_dir_all(stage_dir).unwrap();

    let write_art = |name: &str, data: &[u8]| -> (String, u64, String) {
        fs::write(stage_dir.join(name), data).unwrap();
        (name.to_string(), data.len() as u64, sha256_bytes_hex(data))
    };

    let (k_name, k_sz, k_sha) = write_art("vmlinux", format!("kernel-{gen_id}").as_bytes());
    let (b_name, b_sz, b_sha) = write_art("base.erofs", format!("base-{gen_id}").as_bytes());
    let (a_name, a_sz, a_sha) = write_art("agents.erofs", format!("agents-{gen_id}").as_bytes());

    let (
        bv_name,
        bv_sz,
        bv_sha,
        bx_name,
        bx_sz,
        bx_sha,
        av_name,
        av_sz,
        av_sha,
        ax_name,
        ax_sz,
        ax_sha,
    ) = if with_separate_verity_and_vhdx {
        let bv = write_art("base.verity", format!("bv-{gen_id}").as_bytes());
        let bx = write_art("base.vhdx", format!("bx-{gen_id}").as_bytes());
        let av = write_art("agents.verity", format!("av-{gen_id}").as_bytes());
        let ax = write_art("agents.vhdx", format!("ax-{gen_id}").as_bytes());
        (
            Some(bv.0),
            Some(bv.1),
            Some(bv.2),
            Some(bx.0),
            Some(bx.1),
            Some(bx.2),
            Some(av.0),
            Some(av.1),
            Some(av.2),
            Some(ax.0),
            Some(ax.1),
            Some(ax.2),
        )
    } else {
        (
            None, None, None, None, None, None, None, None, None, None, None, None,
        )
    };

    GenerationManifest {
        schema_version: GENERATION_SCHEMA_VERSION,
        generation_id: gen_id.to_string(),
        arch: "x86_64".to_string(),
        created_at: "2026-12-23T15:00:00Z".to_string(),
        kernel: KernelArtifact {
            filename: k_name,
            sha256: k_sha,
            size_bytes: k_sz,
        },
        base_layer: BaseLayerArtifact {
            filename: b_name,
            sha256: b_sha,
            verity_root_hash: "1".repeat(64),
            verity_salt: "deadbeef".to_string(),
            data_blocks: 1024,
            size_bytes: b_sz,
            fs_format: None,
            verity_layout: Some(if with_separate_verity_and_vhdx {
                VerityLayout::Separate
            } else {
                VerityLayout::Appended
            }),
            verity_filename: bv_name,
            verity_sha256: bv_sha,
            verity_size_bytes: bv_sz,
            vhdx_filename: bx_name,
            vhdx_sha256: bx_sha,
            vhdx_size_bytes: bx_sz,
        },
        agents_layer: AgentsLayerArtifact {
            filename: a_name,
            sha256: a_sha,
            verity_root_hash: "2".repeat(64),
            verity_salt: "cafebabe".to_string(),
            data_blocks: 512,
            size_bytes: a_sz,
            agents: vec![AgentManifestEntry {
                id: "claude".into(),
                version: "2.1.0".into(),
                sha256: "3".repeat(64),
            }],
            fs_format: None,
            verity_layout: Some(if with_separate_verity_and_vhdx {
                VerityLayout::Separate
            } else {
                VerityLayout::Appended
            }),
            verity_filename: av_name,
            verity_sha256: av_sha,
            verity_size_bytes: av_sz,
            vhdx_filename: ax_name,
            vhdx_sha256: ax_sha,
            vhdx_size_bytes: ax_sz,
        },
        signature_ed25519_b64: String::new(),
    }
}

#[test]
fn image_store_ed25519_rfc8032_and_separate_verity_vhdx_refs_rollback_gc() {
    // 1. Pure-Rust Ed25519 verification against RFC 8032 Section 7.1 Test Vector 1
    let pubkey = Ed25519PublicKey::from_hex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )
    .unwrap();
    let pem = pubkey.to_spki_pem();
    assert_eq!(Ed25519PublicKey::from_spki_pem(&pem).unwrap(), pubkey);
    let rfc_sig = hex_decode_64(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    pubkey.verify(b"", &rfc_sig).unwrap();
    assert!(pubkey.verify(b"tampered", &rfc_sig).is_err());

    // 2. Live OpenSSL Ed25519 signature interop (identical to images/manifest/generation.py)
    let tmp = TempDir::new().unwrap();
    let priv_pem = tmp.path().join("priv.pem");
    let pub_pem = tmp.path().join("pub.pem");
    let gen_ok = std::process::Command::new("openssl")
        .args(["genpkey", "-algorithm", "ED25519", "-out"])
        .arg(&priv_pem)
        .status()
        .is_ok_and(|s| s.success());

    let store = ImageStore::open(tmp.path().join("store"));
    let stage0 = tmp.path().join("stage-gen0");
    let stage1 = tmp.path().join("stage-gen1");
    let stage2 = tmp.path().join("stage-gen2");
    let stage3 = tmp.path().join("stage-gen3");

    let mut m0 = create_test_generation(&stage0, "gen-000", false);
    let mut m1 = create_test_generation(&stage1, "gen-001", true);
    let mut m2 = create_test_generation(&stage2, "gen-002", true);
    let mut m3 = create_test_generation(&stage3, "gen-003", false);

    let loaded_pk = if gen_ok {
        assert!(
            std::process::Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(&priv_pem)
                .args(["-pubout", "-out"])
                .arg(&pub_pem)
                .status()
                .unwrap()
                .success()
        );
        let sign_manifest = |m: &mut GenerationManifest| {
            let msg_file = tmp.path().join("msg.bin");
            let sig_file = tmp.path().join("sig.bin");
            fs::write(&msg_file, m.canonical_payload_bytes().unwrap()).unwrap();
            assert!(
                std::process::Command::new("openssl")
                    .args(["pkeyutl", "-sign", "-inkey"])
                    .arg(&priv_pem)
                    .args(["-rawin", "-in"])
                    .arg(&msg_file)
                    .args(["-out"])
                    .arg(&sig_file)
                    .status()
                    .unwrap()
                    .success()
            );
            m.signature_ed25519_b64 = BASE64.encode(fs::read(&sig_file).unwrap());
        };
        sign_manifest(&mut m0);
        sign_manifest(&mut m1);
        sign_manifest(&mut m2);
        sign_manifest(&mut m3);
        Some(Ed25519PublicKey::load_file(&pub_pem).unwrap())
    } else {
        None
    };

    // Publish gen-000 -> gen-001 -> gen-002 -> gen-003
    store
        .publish(&m0, Some(&stage0), loaded_pk.as_ref())
        .unwrap();
    store
        .publish(&m1, Some(&stage1), loaded_pk.as_ref())
        .unwrap();
    store
        .publish(&m2, Some(&stage2), loaded_pk.as_ref())
        .unwrap();
    let active3 = store
        .publish(&m3, Some(&stage3), loaded_pk.as_ref())
        .unwrap();
    assert_eq!(active3.active, "gen-003");
    assert_eq!(active3.previous.as_deref(), Some("gen-002"));

    // Verify separate verity + VHDX on gen-001 passes, and tampering fails closed
    store
        .verify_generation("gen-001", loaded_pk.as_ref())
        .unwrap();
    let vhdx_path = store.generation_dir("gen-001").unwrap().join("base.vhdx");
    let orig_vhdx = fs::read(&vhdx_path).unwrap();
    fs::write(&vhdx_path, b"corrupted-vhdx").unwrap();
    assert!(matches!(
        store.verify_generation("gen-001", loaded_pk.as_ref()),
        Err(VmError::VerificationFailed(_))
    ));
    fs::write(&vhdx_path, orig_vhdx).unwrap();
    store
        .verify_generation("gen-001", loaded_pk.as_ref())
        .unwrap();

    // Idempotent acquire_ref vs conflicting acquire_ref (fail-closed!)
    assert_eq!(
        store.acquire_ref("vm-live", Some("gen-001")).unwrap(),
        "gen-001"
    );
    assert_eq!(
        store.acquire_ref("vm-live", Some("gen-001")).unwrap(),
        "gen-001",
        "re-acquiring same generation must be idempotent"
    );
    assert!(matches!(
        store.acquire_ref("vm-live", Some("gen-003")),
        Err(VmError::LockConflict(_))
    ));

    // GC must keep gen-003 (active), gen-002 (previous), gen-001 (ref:vm-live), and delete gen-000!
    let report = store.gc(false).unwrap();
    assert_eq!(report.deleted, vec!["gen-000".to_string()]);
    assert_eq!(
        report.kept,
        vec![
            "gen-001".to_string(),
            "gen-002".to_string(),
            "gen-003".to_string(),
        ]
    );

    // Rollback swaps active <-> previous (gen-002 becomes active, gen-003 previous)
    let rolled = store.rollback(loaded_pk.as_ref()).unwrap();
    assert_eq!(rolled.active, "gen-002");
    assert_eq!(rolled.previous.as_deref(), Some("gen-003"));

    // Releasing live ref allows GC to clean up gen-001 while active + previous stay protected
    assert!(store.release_ref("vm-live").unwrap());
    let report2 = store.gc(false).unwrap();
    assert_eq!(report2.deleted, vec!["gen-001".to_string()]);
    assert_eq!(
        report2.kept,
        vec!["gen-002".to_string(), "gen-003".to_string()]
    );
}

// =========================================================================
// 5. WorkflowAssetProjector: Symlinks, Forbidden Secrets, Embedded Secrets, Hooks
// =========================================================================

#[test]
fn workflow_asset_projector_blocks_symlinks_credentials_secrets_and_unapproved_hooks() {
    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("home");
    let ai_dir = host_home.join(".claude");
    fs::create_dir_all(ai_dir.join("skills/good")).unwrap();
    fs::create_dir_all(ai_dir.join("hooks")).unwrap();

    // Valid allowlisted workflow assets
    fs::write(ai_dir.join("CLAUDE.md"), "# Team Rules\nBe concise.\n").unwrap();
    fs::write(ai_dir.join("skills/good/SKILL.md"), "# Skill\nSafe text.\n").unwrap();

    // Forbidden secret filename placed inside allowlisted dir
    fs::write(ai_dir.join("skills/.credentials.json"), "{\"token\":\"x\"}").unwrap();

    // Embedded secret in allowlisted file
    fs::write(
        ai_dir.join("skills/leaked.md"),
        "do not commit sk-ant-api03-SECRETVALUE1234567890 here\n",
    )
    .unwrap();

    // Unapproved hook script
    fs::write(ai_dir.join("hooks/pre-tool.sh"), "#!/bin/sh\necho hi\n").unwrap();

    // Escaping symlink pointing outside host_home
    #[cfg(unix)]
    {
        let secret_outside = tmp.path().join("outside-secret.txt");
        fs::write(&secret_outside, "top-secret-host-file").unwrap();
        std::os::unix::fs::symlink(&secret_outside, ai_dir.join("skills/escape.md")).unwrap();
    }

    let spec = WorkflowAssetSpec {
        ai_dir: ".claude",
        allowed_readonly_relpaths: &["CLAUDE.md", "skills", "hooks"],
        forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
        hooks_require_explicit_approval: true,
    };

    let projector = WorkflowAssetProjector::new(AssetProjectionPolicy::default());
    let report = projector.project(&host_home, &spec, "sess-a1", 7).unwrap();

    let projected_paths: Vec<&str> = report
        .projected_files
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert_eq!(projected_paths, vec!["CLAUDE.md", "skills/good/SKILL.md"]);

    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.kind == AssetDiagnosticKind::ForbiddenSecretFile
                && d.rel_path.ends_with(".credentials.json"))
    );
    let embedded = report
        .diagnostics
        .iter()
        .find(|d| d.kind == AssetDiagnosticKind::EmbeddedSecret)
        .expect("expected EmbeddedSecret diagnostic");
    assert!(
        !embedded.message.contains("SECRETVALUE"),
        "diagnostic must NEVER leak raw secret text"
    );
    assert!(report.diagnostics.iter().any(
        |d| d.kind == AssetDiagnosticKind::UnapprovedHook && d.rel_path == "hooks/pre-tool.sh"
    ));
    #[cfg(unix)]
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.kind == AssetDiagnosticKind::SymlinkEscape
                && d.rel_path == "skills/escape.md")
    );

    // Strict mode fails closed on security rejections
    assert!(matches!(
        projector.project_strict(&host_home, &spec, "sess-a1", 7),
        Err(VmError::AssetRejected(_))
    ));

    // Approving the hook allows it to project while security violations remain blocked
    let mut approved = BTreeSet::new();
    approved.insert("hooks/pre-tool.sh".to_string());
    let projector_with_hook = WorkflowAssetProjector::new(AssetProjectionPolicy {
        approved_hook_paths: approved,
        ..AssetProjectionPolicy::default()
    });
    let report2 = projector_with_hook
        .project(&host_home, &spec, "sess-a1", 8)
        .unwrap();
    let paths2: Vec<&str> = report2
        .projected_files
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert!(paths2.contains(&"hooks/pre-tool.sh"));
    assert!(!report2.has_unapproved_hooks());
}

// =========================================================================
// 6. SessionMirror: JSONL Chunking, Checksum Rejection, SQLite Atomic Backup, Safe Import
// =========================================================================

#[test]
fn session_mirror_jsonl_checksum_sqlite_atomic_and_safe_import() {
    let tmp = TempDir::new().unwrap();
    let mut mirror = SessionMirror::new(tmp.path().join("state"), "acct-sync").unwrap();

    // 1. JSONL monotonic chunks via ControlMessage::SessionSyncChunk
    let line1 = b"{\"turn\":1,\"text\":\"hello\"}\n";
    let line2 = b"{\"turn\":2,\"text\":\"world\"}\n";

    let msg1 = ControlMessage::SessionSyncChunk {
        account_key: "acct-sync".into(),
        provider: "claude".into(),
        kind: SyncArtifactKind::Transcript,
        rel_path: "proj/s1.jsonl".into(),
        generation: 1,
        offset: 0,
        total_bytes: None,
        sha256_hex: sha256_bytes_hex(line1),
        data_b64: BASE64.encode(line1),
        eof: false,
    };
    let ack1 = mirror.apply_control_chunk(&msg1).unwrap();
    assert_eq!(ack1.offset, line1.len() as u64);
    assert!(ack1.durable);

    // Checksum mismatch rejected without mutating target file
    let bad_chunk = MirrorChunk {
        account_key: "acct-sync".into(),
        provider: "claude".into(),
        kind: MirrorArtifactKind::JsonlRecord,
        rel_path: "proj/s1.jsonl".into(),
        generation: 1,
        offset: line1.len() as u64,
        total_bytes: None,
        sha256_hex: "0".repeat(64),
        data_b64: BASE64.encode(line2),
        eof: false,
    };
    assert!(matches!(
        mirror.apply_chunk(&bad_chunk),
        Err(VmError::VerificationFailed(_))
    ));
    assert_eq!(fs::read(&ack1.target_path).unwrap(), line1);

    // Valid second chunk appends cleanly
    let chunk2 = MirrorChunk::from_raw_bytes(
        "acct-sync",
        "claude",
        MirrorArtifactKind::JsonlRecord,
        "proj/s1.jsonl",
        1,
        line1.len() as u64,
        None,
        line2,
        true,
    );
    let ack2 = mirror.apply_chunk(&chunk2).unwrap();
    assert_eq!(ack2.offset, (line1.len() + line2.len()) as u64);
    let mut expected = line1.to_vec();
    expected.extend_from_slice(line2);
    assert_eq!(fs::read(&ack2.target_path).unwrap(), expected);

    // Truncation reset with newer generation atomically replaces file
    let reset_line = b"{\"turn\":1,\"compacted\":true}\n";
    let reset_chunk = MirrorChunk::from_raw_bytes(
        "acct-sync",
        "claude",
        MirrorArtifactKind::JsonlRecord,
        "proj/s1.jsonl",
        2,
        0,
        None,
        reset_line,
        true,
    );
    let ack_reset = mirror.apply_chunk(&reset_chunk).unwrap();
    assert_eq!(ack_reset.offset, reset_line.len() as u64);
    assert_eq!(fs::read(&ack_reset.target_path).unwrap(), reset_line);

    // 2. SQLite online backup: live -wal rejected; multi-chunk staged atomic commit
    let wal_chunk = MirrorChunk::from_raw_bytes(
        "acct-sync",
        "agy",
        MirrorArtifactKind::SqliteBackupChunk,
        "state.db-wal",
        1,
        0,
        Some(4),
        b"wald",
        true,
    );
    assert!(matches!(
        mirror.apply_chunk(&wal_chunk),
        Err(VmError::SessionSync(_))
    ));

    let db_part1 = b"SQLite format 3\0part-one-";
    let db_part2 = b"part-two-payload";
    let total_db = (db_part1.len() + db_part2.len()) as u64;
    let db_c1 = MirrorChunk::from_raw_bytes(
        "acct-sync",
        "agy",
        MirrorArtifactKind::SqliteBackupChunk,
        "state.db",
        1,
        0,
        Some(total_db),
        db_part1,
        false,
    );
    let db_ack1 = mirror.apply_chunk(&db_c1).unwrap();
    assert!(!db_ack1.durable);
    assert!(
        !db_ack1.target_path.exists(),
        "target SQLite file must not appear before atomic commit at EOF"
    );

    let db_c2 = MirrorChunk::from_raw_bytes(
        "acct-sync",
        "agy",
        MirrorArtifactKind::SqliteBackupChunk,
        "state.db",
        1,
        db_part1.len() as u64,
        Some(total_db),
        db_part2,
        true,
    );
    let db_ack2 = mirror.apply_chunk(&db_c2).unwrap();
    assert!(db_ack2.durable);
    let mut expected_db = db_part1.to_vec();
    expected_db.extend_from_slice(db_part2);
    assert_eq!(fs::read(&db_ack2.target_path).unwrap(), expected_db);

    // 3. Safe host session import with structured JSON path rewriting preserving original
    let host_ws = tmp.path().join("Users/alice/projects/berth");
    let src_session = tmp.path().join("host-orig.jsonl");
    let dst_session = tmp.path().join("guest-imported.jsonl");
    let original_jsonl = format!(
        "{{\"cwd\":\"{}\",\"projectPath\":\"{}/sub\",\"prompt\":\"keep literal {} untouched\"}}\n",
        host_ws.display(),
        host_ws.display(),
        host_ws.display()
    );
    fs::write(&src_session, &original_jsonl).unwrap();

    let store_spec = SessionStoreSpec {
        kind: SessionStoreKind::Jsonl,
        persistence: crate::agent_adapter::SessionPersistenceMode::HostAuthoritativePhantom,
        guest_root_relpath: ".claude/projects",
        path_rewrite_json_keys: &["cwd", "projectPath", "workspace"],
        nested_workspace_paths: &[],
        strip_record_types: &["session-owner"],
        same_sid_max_bytes: crate::agent_adapter::DEFAULT_SAME_SID_MAX_BYTES,
    };

    // In-place overwrite refused
    assert!(
        import_host_session_safe(
            &src_session,
            &src_session,
            &host_ws,
            "/workspace",
            &store_spec
        )
        .is_err()
    );

    let import_report = import_host_session_safe(
        &src_session,
        &dst_session,
        &host_ws,
        "/workspace",
        &store_spec,
    )
    .unwrap();
    assert_eq!(import_report.records_processed, 1);
    assert_eq!(import_report.fields_rewritten, 2);

    // Original file is 100% untouched
    assert_eq!(fs::read_to_string(&src_session).unwrap(), original_jsonl);

    // Rewritten file updated ONLY structured keys, NOT prompt text
    let rewritten: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&dst_session).unwrap().trim()).unwrap();
    assert_eq!(rewritten["cwd"], "/workspace");
    assert_eq!(rewritten["projectPath"], "/workspace/sub");
    assert!(
        rewritten["prompt"]
            .as_str()
            .unwrap()
            .contains(&host_ws.display().to_string()),
        "non-path JSON keys must not be blindly string-replaced"
    );
}

// =========================================================================
// 7. ExecOrchestrator: Recursion Depth, Same-Account Queue + Timeout,
//    Cross-Account Parallelism, and Zero `match agent` via Mock 5th Agent
// =========================================================================

const MOCK_FIFTH_SPEC: AgentSpec = AgentSpec {
    id: "opencode",
    aliases: &["oc"],
    display_name: "OpenCode Mock",
    binary_name: "opencode",
    platform: "custom",
    layer2_binary_relpath: "bin/opencode",
    supports_stream_json: true,
};

const MOCK_FIFTH_ASSETS: WorkflowAssetSpec = WorkflowAssetSpec {
    ai_dir: ".opencode",
    allowed_readonly_relpaths: &["OPENCODE.md"],
    forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
    hooks_require_explicit_approval: false,
};

const MOCK_FIFTH_STORE: SessionStoreSpec = SessionStoreSpec {
    kind: SessionStoreKind::Jsonl,
    persistence: crate::agent_adapter::SessionPersistenceMode::HostAuthoritativePhantom,
    guest_root_relpath: ".opencode/sessions",
    path_rewrite_json_keys: &["cwd"],
    nested_workspace_paths: &[],
    strip_record_types: &[],
    same_sid_max_bytes: crate::agent_adapter::DEFAULT_SAME_SID_MAX_BYTES,
};

struct MockFifthAdapter;

impl AgentAdapter for MockFifthAdapter {
    fn spec(&self) -> &'static AgentSpec {
        &MOCK_FIFTH_SPEC
    }

    fn gateway_binding(&self, ctx: &GatewayContext) -> GatewayBinding {
        let mut set_env = base_gateway_env(ctx);
        set_env.insert("OPENCODE_BASE_URL".into(), ctx.normalized_base_url().into());
        set_env.insert("OPENCODE_TOKEN".into(), ctx.session_token.clone());
        let unset_env = compute_unset_env(&set_env);
        GatewayBinding {
            set_env,
            unset_env,
            config_patches: Vec::new(),
            subprocess_scrub_keys: vec!["OPENCODE_TOKEN".into()],
        }
    }

    fn prompt_injection(&self) -> PromptInjection {
        PromptInjection {
            cli_args: vec!["--system-file".into(), "/run/sys-state/prompt.txt".into()],
            guest_files: vec![GuestConfigFile::replace(
                "/run/sys-state/prompt.txt",
                "neutral prompt",
                0o644,
            )],
        }
    }

    fn build_exec_plan(&self, req: &ExecRequest) -> ExecPlan {
        ExecPlan {
            argv: vec!["opencode".into(), "run".into()],
            stdin_payload: Some(req.prompt.clone()),
            extra_env: BTreeMap::new(),
            read_only_workspace: req.mode.read_only_workspace(),
            workstation_enabled: req.mode.workstation_enabled(),
        }
    }

    fn parse_exec_output(&self, stdout: &str, _stderr: &str, exit_code: i32) -> ExecResult {
        ExecResult {
            agent: "opencode".into(),
            session_id: Some("oc-sess-42".into()),
            answer: format!("parsed:{}", stdout.trim()),
            exit_code,
            usage: None,
            raw_events: Vec::new(),
            stderr: None,
        }
    }

    fn workflow_assets(&self) -> WorkflowAssetSpec {
        MOCK_FIFTH_ASSETS
    }

    fn session_store(&self) -> SessionStoreSpec {
        MOCK_FIFTH_STORE
    }
}

struct RecordingExecDriver {
    delay: Duration,
    active_count: Arc<AtomicUsize>,
    max_concurrent: Arc<AtomicUsize>,
    barrier: Option<Arc<Barrier>>,
}

impl ExecSessionDriver for RecordingExecDriver {
    fn run_exec<'a>(
        &'a self,
        _lease: &'a VmSessionLease,
        invocation: &'a CompiledExecInvocation,
        _timeout: Duration,
    ) -> DriverFuture<'a, Result<RawExecOutput, VmError>> {
        Box::pin(async move {
            // Assert host recursion var NEVER enters guest VM environment!
            assert!(!invocation.guest_env.contains_key(HOST_CALL_DEPTH_ENV));
            for key in invocation.guest_env.keys() {
                let upper = key.to_ascii_uppercase();
                assert!(!upper.starts_with("BERTH_") && !upper.starts_with("AGS_BERTH_"));
            }

            let cur = self.active_count.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent.fetch_max(cur, Ordering::SeqCst);

            if let Some(ref b) = self.barrier {
                b.wait().await;
            }
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }

            self.active_count.fetch_sub(1, Ordering::SeqCst);
            Ok(RawExecOutput {
                stdout: format!(
                    "{}:{}",
                    invocation.agent_id,
                    invocation.plan.stdin_payload.as_deref().unwrap_or("")
                ),
                stderr: String::new(),
                exit_code: 0,
            })
        })
    }
}

#[tokio::test]
async fn exec_orchestrator_depth_guard_serialization_timeout_parallelism_and_fifth_agent() {
    // 1. Recursion depth boundary: 0 -> 1 -> 2 allowed, 3 rejected fail-closed!
    assert_eq!(validate_host_call_depth(0).unwrap(), 1);
    assert_eq!(validate_host_call_depth(1).unwrap(), 2);
    assert_eq!(validate_host_call_depth(2).unwrap(), 3);
    assert!(matches!(
        validate_host_call_depth(3),
        Err(VmError::RecursionLimitExceeded { depth: 3, max: 2 })
    ));

    let tmp = TempDir::new().unwrap();
    let mut reg = AgentRegistry::builtin();
    reg.register(Arc::new(MockFifthAdapter)).unwrap();
    let registry = Arc::new(reg);

    // 2. Live end-to-end execution of mock 5th agent ("oc" alias -> "opencode") over
    //    real GuestTransportExecDriver + FakeVmBackend (proving ZERO `match agent`!).
    let fake_live = Arc::new(FakeVmBackend::new());
    fake_live.set_guest_hook(Arc::new(|_handle, guest_tr| {
        tokio::spawn(async move {
            let ctrl = loop {
                let Some(s) = guest_tr.accept_channel().await else {
                    return;
                };
                if s.channel() == ChannelKind::Control {
                    break s;
                }
            };
            let start = ctrl.recv_control().await.unwrap().unwrap();
            let (session_id, agent, env) = match start.payload {
                ControlMessage::StartSession {
                    session_id,
                    agent,
                    env,
                    ..
                } => (session_id, agent, env),
                other => panic!("expected StartSession, got {other:?}"),
            };
            assert_eq!(agent, "opencode");
            assert!(!env.contains_key(HOST_CALL_DEPTH_ENV));
            ctrl.send_control(&ControlEnvelope::new(
                start.id,
                ControlMessage::SessionStarted {
                    session_id: session_id.clone(),
                    pid: 101,
                },
            ))
            .await
            .unwrap();
            let exec = loop {
                let Some(s) = guest_tr.accept_channel().await else {
                    return;
                };
                if s.channel() == ChannelKind::Exec {
                    break s;
                }
            };
            let bind_raw = exec.recv().await.unwrap().unwrap_or_default();
            let bind_val: serde_json::Value = serde_json::from_slice(&bind_raw).unwrap();
            assert_eq!(bind_val["session_id"].as_str(), Some(session_id.as_str()));
            let stdin_bytes = exec.recv().await.unwrap().unwrap_or_default();
            let reply = format!(
                "guest-ran:{}:{}",
                agent,
                String::from_utf8_lossy(&stdin_bytes)
            );
            exec.send(Bytes::from(reply)).await.unwrap();
            exec.finish().await.unwrap();
            ctrl.send_control(&ControlEnvelope::new(
                99,
                ControlMessage::SessionExited {
                    session_id,
                    exit_code: 0,
                    signal: None,
                    stderr: None,
                },
            ))
            .await
            .unwrap();
            // Keep guest transport alive until host closes/reaps the VM so
            // SessionExited flushes cleanly before teardown.
            let _ = ctrl.recv_control().await;
            guest_tr.close().await;
        });
    }));

    let mgr_live = Arc::new(VmManager::new(
        fake_live as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    ));
    let orch_live = ExecOrchestrator::new(Arc::clone(&registry), Arc::clone(&mgr_live));
    let spec_fifth = sample_spec(
        tmp.path(),
        "acct-fifth",
        "vm-fifth",
        Duration::from_secs(60),
    );

    // Depth 2 allowed through full stack
    let res_fifth = orch_live
        .execute(OrchestratedExecParams {
            agent: "oc".into(), // alias for mock 5th agent
            vm_spec: spec_fifth.clone(),
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest {
                prompt: "hello-5th".into(),
                mode: ExecMode::ReadOnly,
                ..ExecRequest::default()
            },
            timeout_override: Some(Duration::from_secs(5)),
            host_call_depth_override: Some(2),
        })
        .await
        .unwrap();
    assert_eq!(res_fifth.agent, "opencode");
    assert_eq!(res_fifth.session_id.as_deref(), Some("oc-sess-42"));
    assert_eq!(res_fifth.answer, "parsed:guest-ran:opencode:hello-5th");

    // Depth 3 rejected fail-closed BEFORE touching VM
    let depth_err = orch_live
        .execute(OrchestratedExecParams {
            agent: "oc".into(),
            vm_spec: spec_fifth,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("blocked"),
            timeout_override: Some(Duration::from_secs(5)),
            host_call_depth_override: Some(3),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        depth_err,
        VmError::RecursionLimitExceeded { depth: 3, max: 2 }
    ));
    mgr_live.shutdown_all(false).await.unwrap();

    // 3. Same-account serialization + queue timeout
    let active_same = Arc::new(AtomicUsize::new(0));
    let max_same = Arc::new(AtomicUsize::new(0));
    let mgr_same = Arc::new(VmManager::new(
        Arc::new(FakeVmBackend::new()),
        VmManagerConfig::default(),
    ));
    let orch_same = Arc::new(ExecOrchestrator::with_driver(
        Arc::clone(&registry),
        Arc::clone(&mgr_same),
        Arc::new(RecordingExecDriver {
            delay: Duration::from_millis(120),
            active_count: Arc::clone(&active_same),
            max_concurrent: Arc::clone(&max_same),
            barrier: None,
        }),
    ));
    let spec_same = sample_spec(tmp.path(), "acct-ser", "vm-ser", Duration::from_secs(60));

    let o1 = Arc::clone(&orch_same);
    let s1 = spec_same.clone();
    let t1 = tokio::spawn(async move {
        o1.execute(OrchestratedExecParams {
            agent: "opencode".into(),
            vm_spec: s1,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("first"),
            timeout_override: Some(Duration::from_secs(2)),
            host_call_depth_override: Some(0),
        })
        .await
    });

    tokio::time::sleep(Duration::from_millis(20)).await;

    let o2 = Arc::clone(&orch_same);
    let s2 = spec_same.clone();
    let t2 = tokio::spawn(async move {
        o2.execute(OrchestratedExecParams {
            agent: "opencode".into(),
            vm_spec: s2,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("second-queued"),
            timeout_override: Some(Duration::from_secs(2)),
            host_call_depth_override: Some(1),
        })
        .await
    });

    // Third call with tiny timeout MUST time out waiting on same-account queue
    let timeout_res = orch_same
        .execute(OrchestratedExecParams {
            agent: "opencode".into(),
            vm_spec: spec_same,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("third-timeout"),
            timeout_override: Some(Duration::from_millis(30)),
            host_call_depth_override: Some(0),
        })
        .await;
    assert!(matches!(timeout_res, Err(VmError::Timeout(_))));

    assert_eq!(t1.await.unwrap().unwrap().answer, "parsed:opencode:first");
    assert_eq!(
        t2.await.unwrap().unwrap().answer,
        "parsed:opencode:second-queued"
    );
    assert_eq!(
        max_same.load(Ordering::SeqCst),
        1,
        "same-account concurrent execs MUST strictly serialize"
    );
    mgr_same.shutdown_all(false).await.unwrap();

    // 4. Cross-account full parallelism (proven deterministically with a 2-party Barrier!)
    let active_par = Arc::new(AtomicUsize::new(0));
    let max_par = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(2));
    let mgr_par = Arc::new(VmManager::new(
        Arc::new(FakeVmBackend::new()),
        VmManagerConfig::default(),
    ));
    let orch_par = Arc::new(ExecOrchestrator::with_driver(
        Arc::clone(&registry),
        Arc::clone(&mgr_par),
        Arc::new(RecordingExecDriver {
            delay: Duration::from_millis(10),
            active_count: Arc::clone(&active_par),
            max_concurrent: Arc::clone(&max_par),
            barrier: Some(barrier),
        }),
    ));
    let spec_p1 = sample_spec(tmp.path(), "acct-x1", "vm-x1", Duration::from_secs(60));
    let spec_p2 = sample_spec(tmp.path(), "acct-x2", "vm-x2", Duration::from_secs(60));

    let (r1, r2) = tokio::join!(
        orch_par.execute(OrchestratedExecParams {
            agent: "opencode".into(),
            vm_spec: spec_p1,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("p1"),
            timeout_override: Some(Duration::from_secs(3)),
            host_call_depth_override: Some(0),
        }),
        orch_par.execute(OrchestratedExecParams {
            agent: "opencode".into(),
            vm_spec: spec_p2,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("p2"),
            timeout_override: Some(Duration::from_secs(3)),
            host_call_depth_override: Some(0),
        }),
    );
    assert_eq!(r1.unwrap().answer, "parsed:opencode:p1");
    assert_eq!(r2.unwrap().answer, "parsed:opencode:p2");
    assert_eq!(
        max_par.load(Ordering::SeqCst),
        2,
        "cross-account execs MUST run concurrently"
    );
    mgr_par.shutdown_all(false).await.unwrap();
}

#[tokio::test]
async fn net_router_runs_live_over_netframe_mux_stream() {
    let ws_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let router = UserspaceNetRouter::new(
        "sess-mux-net",
        EgressPolicy::default(),
        Arc::new(MockWorkstationEcho {
            connections: Arc::clone(&ws_hits),
        }),
        Arc::new(MockPublicUpstream {
            tcp_calls: Arc::clone(&tcp_hits),
            udp_calls: Arc::clone(&udp_hits),
        }),
    );

    let (guest_tr, host_tr) = crate::vm::transport::GuestTransport::duplex_pair(64 * 1024).unwrap();
    let router_task = tokio::spawn(async move {
        let stream = host_tr.accept_channel().await.expect("accept NetFrame");
        assert_eq!(stream.channel(), ChannelKind::NetFrame);
        router.run_on_mux_stream(stream).await.unwrap()
    });

    let guest_net = guest_tr.open_channel(ChannelKind::NetFrame).await.unwrap();
    // Send a forbidden IMDS probe + an allowed public UDP packet over NetFrame
    let imds_pkt = build_ipv4_udp_packet(
        GUEST_IPV4,
        44444,
        Ipv4Addr::new(169, 254, 169, 254),
        80,
        b"imds",
    )
    .unwrap();
    guest_net.send_message(Bytes::from(imds_pkt)).await.unwrap();

    let dns_pkt =
        build_ipv4_udp_packet(GUEST_IPV4, 53111, Ipv4Addr::new(1, 1, 1, 1), 53, b"q-mux").unwrap();
    guest_net.send_message(Bytes::from(dns_pkt)).await.unwrap();

    let reply_raw = tokio::time::timeout(Duration::from_secs(2), guest_net.recv())
        .await
        .unwrap()
        .unwrap()
        .expect("UDP reply over NetFrame");
    let ip_reply = Ipv4Packet::new_checked(&reply_raw).unwrap();
    assert_eq!(ip_reply.src_addr(), Ipv4Addr::new(1, 1, 1, 1));
    let udp_reply = smoltcp::wire::UdpPacket::new_checked(ip_reply.payload()).unwrap();
    assert_eq!(udp_reply.payload(), b"UDP(1.1.1.1:53):q-mux");

    // Verify event-driven upstream wakeup: 20 sequential UDP exchanges must NOT incur
    // a 10ms tick sleep per round-trip (20 * 10ms = 200ms without event-driven Notify).
    let burst_start = Instant::now();
    for i in 0..20u16 {
        let req = build_ipv4_udp_packet(
            GUEST_IPV4,
            53200 + i,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            format!("q-{i}").as_bytes(),
        )
        .unwrap();
        guest_net.send_message(Bytes::from(req)).await.unwrap();
        let rep = tokio::time::timeout(Duration::from_secs(1), guest_net.recv())
            .await
            .unwrap()
            .unwrap()
            .expect("burst UDP reply");
        let ip = Ipv4Packet::new_checked(&rep).unwrap();
        let udp = smoltcp::wire::UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.payload(), format!("UDP(1.1.1.1:53):q-{i}").as_bytes());
    }
    let burst_elapsed = burst_start.elapsed();
    assert!(
        burst_elapsed < Duration::from_millis(120),
        "20 sequential NetFrame UDP round-trips should wake immediately without tick sleeps (took {burst_elapsed:?})"
    );

    guest_net.finish().await.unwrap();
    let metrics = router_task.await.unwrap();
    assert_eq!(metrics.dropped_packets, 1);
    assert_eq!(metrics.public_udp_datagrams, 21);
    assert_eq!(udp_hits.load(Ordering::SeqCst), 21);
    guest_tr.close().await;
}

#[tokio::test]
async fn vm_manager_pins_and_releases_image_store_refs_across_idle_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(ImageStore::open(tmp.path().join("img-store")));

    let s1 = tmp.path().join("stage-1");
    let s2 = tmp.path().join("stage-2");
    let s3 = tmp.path().join("stage-3");
    let m1 = create_test_generation(&s1, "gen-pin-1", false);
    let m2 = create_test_generation(&s2, "gen-pin-2", false);
    let m3 = create_test_generation(&s3, "gen-pin-3", false);
    store.publish(&m1, Some(&s1), None).unwrap();
    store.publish(&m2, Some(&s2), None).unwrap();
    store.publish(&m3, Some(&s3), None).unwrap();

    let fake = Arc::new(FakeVmBackend::new());
    let manager = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig {
            default_idle_timeout: Duration::from_millis(30),
            shutdown_grace: Duration::from_millis(100),
            fstrim_on_idle_shutdown: true,
            ..VmManagerConfig::default()
        },
    )
    .with_image_store(Arc::clone(&store));

    let mut spec = sample_spec(
        tmp.path(),
        "acct-pin",
        "vm-pin-1",
        Duration::from_millis(30),
    );
    spec.generation_id = "gen-pin-1".into();

    let lease = manager.acquire_session(&spec, "pin-test").await.unwrap();
    // GC MUST protect gen-pin-1 while the VM is live even though active=gen-pin-3 & previous=gen-pin-2!
    let gc_live = store.gc(false).unwrap();
    assert!(gc_live.deleted.is_empty());
    assert!(gc_live.kept.contains(&"gen-pin-1".to_string()));

    manager
        .release_session(&lease.account_key, &lease.session_id)
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let reaped = manager.reap_idle_vms().await.unwrap();
    assert_eq!(reaped, vec!["acct-pin".to_string()]);

    // Ref is released -> GC can now reclaim gen-pin-1
    let gc_after = store.gc(false).unwrap();
    assert_eq!(gc_after.deleted, vec!["gen-pin-1".to_string()]);
}

#[test]
fn image_store_verity_layout_inference_and_canonical_json_order() {
    let tmp = TempDir::new().unwrap();
    let stage = tmp.path().join("stage-infer");
    let manifest = create_test_generation(&stage, "gen-infer", true);

    // Strip explicit verity_layout to mirror generation.py's implicit "separate" inference
    let mut val = serde_json::to_value(&manifest).unwrap();
    val["base_layer"]
        .as_object_mut()
        .unwrap()
        .remove("verity_layout");
    let parsed = GenerationManifest::from_json_str(&val.to_string()).unwrap();
    assert_eq!(
        parsed.base_layer.effective_verity_layout(),
        VerityLayout::Separate
    );
    assert_eq!(
        parsed.canonical_payload_bytes().unwrap(),
        manifest.canonical_payload_bytes().unwrap()
    );

    let canonical = String::from_utf8(manifest.canonical_payload_bytes().unwrap()).unwrap();
    assert!(!canonical.contains('\n'));
    assert!(!canonical.contains("signature_ed25519_b64"));
    // Keys must be lexicographically sorted at top level: agents_layer < arch < base_layer < created_at < generation_id < kernel < schema_version
    let pos = |k: &str| canonical.find(&format!("\"{k}\":")).unwrap();
    assert!(pos("agents_layer") < pos("arch"));
    assert!(pos("arch") < pos("base_layer"));
    assert!(pos("base_layer") < pos("created_at"));
    assert!(pos("created_at") < pos("generation_id"));
    assert!(pos("generation_id") < pos("kernel"));
    assert!(pos("kernel") < pos("schema_version"));
}

#[test]
fn workflow_assets_reject_all_secret_patterns_and_dir_symlink_escape() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ai = home.join(".codex");
    fs::create_dir_all(ai.join("rules")).unwrap();

    let samples = [
        ("openai.md", "token = sk-proj-AbCdEfGhIjKlMnOpQrStUv"),
        ("github.md", "pat = ghp_1234567890abcdef1234567890"),
        (
            "pem.md",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
        ),
        ("aws.md", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"),
    ];
    for (name, body) in samples {
        fs::write(ai.join("rules").join(name), body).unwrap();
    }

    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside-dir");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.md"), "host-only").unwrap();
        std::os::unix::fs::symlink(&outside, ai.join("skills")).unwrap();
    }

    let spec = WorkflowAssetSpec {
        ai_dir: ".codex",
        allowed_readonly_relpaths: &["rules", "skills"],
        forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
        hooks_require_explicit_approval: false,
    };
    let report = WorkflowAssetProjector::default()
        .project(&home, &spec, "sess-sec", 1)
        .unwrap();
    assert!(report.projected_files.is_empty());
    let secret_diags = report
        .diagnostics
        .iter()
        .filter(|d| d.kind == AssetDiagnosticKind::EmbeddedSecret)
        .count();
    assert_eq!(secret_diags, samples.len());
    #[cfg(unix)]
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.kind == AssetDiagnosticKind::SymlinkEscape && d.rel_path == "skills")
    );
}

#[test]
fn session_mirror_rejects_traversal_out_of_order_and_handles_tombstone() {
    let tmp = TempDir::new().unwrap();
    let mut mirror = SessionMirror::new(tmp.path().join("state"), "acct-edge").unwrap();

    // Traversal rejected
    let trav = MirrorChunk::from_raw_bytes(
        "acct-edge",
        "codex",
        MirrorArtifactKind::JsonlRecord,
        "../escape.jsonl",
        1,
        0,
        None,
        b"{}\n",
        true,
    );
    assert!(matches!(
        mirror.apply_chunk(&trav),
        Err(VmError::SessionSync(_))
    ));

    // Out-of-order offset rejected
    let c1 = MirrorChunk::from_raw_bytes(
        "acct-edge",
        "codex",
        MirrorArtifactKind::JsonlRecord,
        "s.jsonl",
        1,
        0,
        None,
        b"abc\n",
        false,
    );
    let ack = mirror.apply_chunk(&c1).unwrap();
    let gap = MirrorChunk::from_raw_bytes(
        "acct-edge",
        "codex",
        MirrorArtifactKind::JsonlRecord,
        "s.jsonl",
        1,
        99,
        None,
        b"def\n",
        true,
    );
    assert!(matches!(
        mirror.apply_chunk(&gap),
        Err(VmError::SessionSync(_))
    ));

    // SQLite total_bytes mismatch fails closed without committing target
    let bad_total = MirrorChunk::from_raw_bytes(
        "acct-edge",
        "agy",
        MirrorArtifactKind::SqliteBackupChunk,
        "broken.db",
        1,
        0,
        Some(999),
        b"short",
        true,
    );
    assert!(matches!(
        mirror.apply_chunk(&bad_total),
        Err(VmError::VerificationFailed(_))
    ));
    assert!(!mirror.mirror_root().join("agy/broken.db").exists());

    // Tombstone removes mirrored file cleanly
    let tomb = MirrorChunk {
        account_key: "acct-edge".into(),
        provider: "codex".into(),
        kind: MirrorArtifactKind::Tombstone,
        rel_path: "s.jsonl".into(),
        generation: 2,
        offset: 0,
        total_bytes: None,
        sha256_hex: String::new(),
        data_b64: String::new(),
        eof: true,
    };
    mirror.apply_chunk(&tomb).unwrap();
    assert!(!ack.target_path.exists());
}

// =========================================================================
// 8. Wave-2B Hardening Regression Tests (ALL 5 P0 Blockers + ALL 11 P1s)
// =========================================================================

#[cfg(unix)]
#[test]
fn firecracker_keepalive_http_204_and_framing_completes_under_50ms() {
    use std::io::{BufReader, Read, Write};
    use std::os::unix::net::UnixListener;

    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("fc-keepalive.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    // Keep the server socket open until the test explicitly signals completion!
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0);
        // Reply with HTTP/1.1 204 No Content and keep the socket OPEN!
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
            .unwrap();
        stream.flush().unwrap();
        let _ = done_rx.recv_timeout(Duration::from_secs(2));
    });

    let started = Instant::now();
    let (status, body) = FirecrackerBackend::send_api_request(
        &sock_path,
        "PUT",
        "/actions",
        &serde_json::json!({ "action_type": "InstanceStart" }),
    )
    .unwrap();
    let elapsed = started.elapsed();
    let _ = done_tx.send(());
    server.join().unwrap();

    assert_eq!(status, 204);
    assert!(body.is_empty());
    assert!(
        elapsed < Duration::from_millis(50),
        "keep-alive HTTP 204 MUST complete in <50ms without waiting for EOF (took {elapsed:?})"
    );

    // Additional HTTP/1.1 framing checks: 304, 1xx, Content-Length, chunked, Connection: close,
    // and fail-closed rejection when no framing is present.
    let mut r_304 = BufReader::new(Cursor::new(
        b"HTTP/1.1 304 Not Modified\r\n\r\nEXTRA".as_slice(),
    ));
    assert_eq!(
        read_firecracker_http_response(&mut r_304, "GET").unwrap(),
        (304, String::new())
    );

    let mut r_100 = BufReader::new(Cursor::new(b"HTTP/1.1 100 Continue\r\n\r\n".as_slice()));
    assert_eq!(
        read_firecracker_http_response(&mut r_100, "PUT").unwrap(),
        (100, String::new())
    );

    let mut r_cl = BufReader::new(Cursor::new(
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}TRAILING".as_slice(),
    ));
    assert_eq!(
        read_firecracker_http_response(&mut r_cl, "GET").unwrap(),
        (200, "{\"ok\":true}".to_string())
    );

    let mut r_chunked = BufReader::new(Cursor::new(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\nTRAILING"
            .as_slice(),
    ));
    assert_eq!(
        read_firecracker_http_response(&mut r_chunked, "GET").unwrap(),
        (200, "hello world".to_string())
    );

    let mut r_close = BufReader::new(Cursor::new(
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclosed-body".as_slice(),
    ));
    assert_eq!(
        read_firecracker_http_response(&mut r_close, "GET").unwrap(),
        (200, "closed-body".to_string())
    );

    let mut r_unframed = BufReader::new(Cursor::new(
        b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\nambiguous".as_slice(),
    ));
    assert!(read_firecracker_http_response(&mut r_unframed, "GET").is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn firecracker_open_transport_preserves_prefetched_bytes_after_vsock_ok() {
    use berth_protocol::{Frame, FrameFlags};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let tmp = TempDir::new().unwrap();
    let uds_path = tmp.path().join("fc-vsock.sock");
    let listener = UnixListener::bind(&uds_path).unwrap();

    // Pre-build a valid berth-protocol server-initiated Control frame (OPEN + DATA)
    // and coalesce it directly behind "OK 1073741824\n" in ONE write so BufReader
    // unconditionally prefetches the frame bytes during greeting read!
    let greeting_env = ControlEnvelope::new(
        77,
        ControlMessage::HelloAck {
            vm_epoch: 9,
            guest_version: "8.0.0-coalesced".into(),
            capabilities: vec!["pty".into()],
        },
    );
    let open_frame = Frame::empty(ChannelKind::Control, FrameFlags::OPEN, 2, 0);
    let data_frame = Frame::new(
        ChannelKind::Control,
        FrameFlags::DATA,
        2, // server-even stream ID
        1,
        greeting_env.encode_json_bytes().unwrap(),
    )
    .unwrap();
    let mut raw_frame = Vec::new();
    berth_protocol::write_frame(&mut raw_frame, &open_frame)
        .await
        .unwrap();
    berth_protocol::write_frame(&mut raw_frame, &data_frame)
        .await
        .unwrap();

    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut req_buf = [0u8; 64];
        let n = stream.read(&mut req_buf).unwrap();
        assert_eq!(&req_buf[..n], b"CONNECT 5000\n");

        // Coalesce greeting line + full first mux frame in a single write_all!
        let mut combined = b"OK 1073741824\n".to_vec();
        combined.extend_from_slice(&raw_frame);
        stream.write_all(&combined).unwrap();
        stream.flush().unwrap();

        // Keep peer socket open until client has verified the coalesced frame.
        let _ = done_rx.recv_timeout(Duration::from_secs(2));
    });

    let backend = FirecrackerBackend::new(FirecrackerConfig::default());
    let handle = VmHandle {
        vm_id: "vm-fc-prefetch".into(),
        account_key: "acct-fc".into(),
        backend_name: "firecracker".into(),
        generation_id: "gen-1".into(),
        runtime_id: "fc-pid-1".into(),
        control_endpoint: uds_path.to_string_lossy().into_owned(),
        vsock_cid: Some(3),
        vsock_port: 5000,
        pid: Some(1),
        created_at_unix: 0,
    };

    let transport = backend.open_transport(&handle).unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(2), transport.accept_channel())
        .await
        .unwrap()
        .expect("expected server-opened control stream from prefetched bytes");
    assert_eq!(accepted.channel(), ChannelKind::Control);
    let env = accepted.recv_control().await.unwrap().unwrap();
    assert_eq!(env, greeting_env);

    transport.close().await;
    let _ = done_tx.send(());
    server_thread.join().unwrap();
}

#[tokio::test]
async fn vm_manager_cancelled_acquire_retains_lock_and_pin_until_termination_and_retires_stale() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(ImageStore::open(tmp.path().join("img-store")));
    let stage = tmp.path().join("stage-cancel");
    let manifest = create_test_generation(&stage, "gen-cancel-1", false);
    store.publish(&manifest, Some(&stage), None).unwrap();

    // 1. Cancelled acquire_session mid-boot MUST keep HomeDiskLock + ImagePin until
    //    ensure_vm finishes AND force_kill confirms termination!
    let fake = Arc::new(FakeVmBackend::new());
    fake.set_faults(FakeFaultConfig {
        ensure_delay: Some(Duration::from_millis(140)),
        ..FakeFaultConfig::default()
    });
    let manager = Arc::new(
        VmManager::new(
            Arc::clone(&fake) as Arc<dyn VmBackend>,
            VmManagerConfig {
                default_idle_timeout: Duration::from_secs(60),
                shutdown_grace: Duration::from_millis(50),
                fstrim_on_idle_shutdown: true,
                ..VmManagerConfig::default()
            },
        )
        .with_image_store(Arc::clone(&store)),
    );

    let mut spec = sample_spec(
        tmp.path(),
        "acct-cancel",
        "vm-cancel-1",
        Duration::from_secs(60),
    );
    spec.generation_id = "gen-cancel-1".into();

    // Cancel acquire_session while ensure_vm is still mid-flight.
    let timed = tokio::time::timeout(
        Duration::from_millis(35),
        manager.acquire_session(&spec, "cancelled-boot"),
    )
    .await;
    assert!(timed.is_err(), "acquire_session should time out mid-boot");

    // Immediately after cancellation (while ensure_vm is still running!):
    // HomeDiskLock MUST still be held AND ImagePin MUST still be held!
    let contender = VmManager::new(Arc::new(FakeVmBackend::new()), VmManagerConfig::default());
    let mut contender_spec = spec.clone();
    contender_spec.account_key = "acct-contender".into();
    contender_spec.vm_id = "vm-contender".into();
    let lock_err = contender
        .acquire_session(&contender_spec, "race-during-cancel")
        .await
        .unwrap_err();
    assert!(
        matches!(lock_err, VmError::LockConflict(_)),
        "HomeDiskLock MUST stay held until aborted VM boot is terminated"
    );
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get("vm-cancel-1")
            .map(String::as_str),
        Some("gen-cancel-1"),
        "ImagePin MUST stay held until aborted VM boot is terminated"
    );

    // Wait for boot supervisor to finish ensure_vm + force_kill and confirm termination.
    for _ in 0..40 {
        if !fake.is_running("vm-cancel-1") && store.list_refs().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(!fake.is_running("vm-cancel-1"));
    assert!(store.list_refs().unwrap().is_empty());
    assert!(
        fake.shutdown_records()
            .iter()
            .any(|r| r.vm_id == "vm-cancel-1" && r.forced),
        "cancelled boot supervisor MUST force_kill aborted VM"
    );

    // 2. Graceful shutdown failure escalates to force_kill; if BOTH fail, HomeDiskLock
    //    and ImagePin remain held until termination is confirmed!
    fake.set_faults(FakeFaultConfig::default());
    let lease = manager.acquire_session(&spec, "esc-test").await.unwrap();
    manager
        .release_session(&lease.account_key, &lease.session_id)
        .await;

    fake.set_faults(FakeFaultConfig {
        fail_shutdown_graceful: Some("graceful hung".into()),
        fail_force_kill: Some("kill blocked".into()),
        ..FakeFaultConfig::default()
    });
    assert!(manager.shutdown_account("acct-cancel", true).await.is_err());
    assert_eq!(manager.retained_unconfirmed_count(), 1);
    assert!(matches!(
        contender
            .acquire_session(&contender_spec, "still-locked")
            .await,
        Err(VmError::LockConflict(_))
    ));
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get("vm-cancel-1")
            .map(String::as_str),
        Some("gen-cancel-1")
    );

    // Once force_kill succeeds (graceful still failing), termination is confirmed and locks release.
    fake.set_faults(FakeFaultConfig {
        fail_shutdown_graceful: Some("graceful hung".into()),
        fail_force_kill: None,
        ..FakeFaultConfig::default()
    });
    assert!(manager.shutdown_account("acct-cancel", true).await.unwrap());
    assert_eq!(manager.retained_unconfirmed_count(), 0);
    assert!(!fake.is_running("vm-cancel-1"));
    assert!(store.list_refs().unwrap().is_empty());

    // 3. Stale closed transport is explicitly retired BEFORE cold-booting replacement
    //    so HomeDiskLock never collides!
    fake.set_faults(FakeFaultConfig::default());
    let lease_old = manager
        .acquire_session(&spec, "before-close")
        .await
        .unwrap();
    let old_runtime_id = lease_old.handle.runtime_id.clone();
    lease_old.transport.close().await;
    assert!(lease_old.transport.is_closed());

    let lease_new = manager
        .acquire_session(&spec, "after-stale-close")
        .await
        .unwrap();
    assert_ne!(
        lease_new.handle.runtime_id, old_runtime_id,
        "closed cached VM must be retired and replaced with a fresh VM"
    );
    assert!(!lease_new.transport.is_closed());
    manager.shutdown_all(false).await.unwrap();
}

#[tokio::test]
async fn hcs_backend_async_codec_verity_cmdline_and_bridge_timeout_guard() {
    // 1. Unified verity kernel cmdline helper propagates both hashes across ALL 3 backends!
    let tmp = TempDir::new().unwrap();
    let mut spec = sample_spec(
        Path::new("/mnt/c/Berth"),
        "acct-verity",
        "vm-verity",
        Duration::from_secs(60),
    );
    spec.layers.kernel_cmdline = String::new();
    spec.layers.base_layer_path = PathBuf::from("/mnt/c/Berth/base.vhdx");
    spec.layers.agents_layer_path = PathBuf::from("/mnt/c/Berth/agents.vhdx");
    spec.layers.home_disk_path = PathBuf::from("/mnt/c/Berth/home.vhdx");
    spec.layers.base_verity_path = None;
    spec.layers.agents_verity_path = None;

    let expected_base_arg = format!("sys.base_verity={}", "a".repeat(64));
    let expected_agents_arg = format!("sys.agents_verity={}", "b".repeat(64));

    let direct = build_verity_kernel_cmdline(&spec.layers, "console=ttyS0");
    assert!(direct.contains(&expected_base_arg));
    assert!(direct.contains(&expected_agents_arg));

    let fc_plan = build_firecracker_plan(&spec).unwrap();
    assert!(fc_plan.boot_source.boot_args.contains(&expected_base_arg));
    assert!(fc_plan.boot_source.boot_args.contains(&expected_agents_arg));
    assert!(
        !fc_plan
            .boot_source
            .boot_args
            .to_ascii_lowercase()
            .contains("berth"),
        "Firecracker default kernel cmdline must contain zero 'berth' branding: {}",
        fc_plan.boot_source.boot_args
    );
    assert!(fc_plan.boot_source.boot_args.contains("rootfstype=erofs"));
    assert!(fc_plan.boot_source.boot_args.contains("init=/sbin/init"));

    let hcs_spec = build_hcs_vm_spec(&spec, "berth-vmhost", DEFAULT_HCS_HVSOCKET_SDDL).unwrap();
    assert!(hcs_spec.kernel_cmd_line.contains(&expected_base_arg));
    assert!(hcs_spec.kernel_cmd_line.contains(&expected_agents_arg));
    assert!(
        !hcs_spec
            .kernel_cmd_line
            .to_ascii_lowercase()
            .contains("berth"),
        "HCS default kernel cmdline must contain zero 'berth' branding: {}",
        hcs_spec.kernel_cmd_line
    );
    assert!(
        hcs_spec.kernel_cmd_line.contains("rootfstype=erofs"),
        "HCS default kernel cmdline must specify rootfstype=erofs: {}",
        hcs_spec.kernel_cmd_line
    );
    assert!(
        hcs_spec.kernel_cmd_line.contains("init=/sbin/init"),
        "HCS default kernel cmdline must use neutral init=/sbin/init: {}",
        hcs_spec.kernel_cmd_line
    );
    assert!(
        hcs_spec.kernel_cmd_line.contains("console=hvc0"),
        "HCS default kernel cmdline must include hvc0 console (and avoid blocking ttyS0 when COM1 is unattached): {}",
        hcs_spec.kernel_cmd_line
    );
    assert!(
        !hcs_spec.kernel_cmd_line.contains("console=ttyS0"),
        "HCS default kernel cmdline must not include ttyS0 when COM1 pipe is not configured: {}",
        hcs_spec.kernel_cmd_line
    );

    let vz_spec = build_apple_vz_spec(&spec).unwrap();
    assert!(vz_spec.kernel_cmdline.contains(&expected_base_arg));
    assert!(vz_spec.kernel_cmdline.contains(&expected_agents_arg));
    assert!(
        !vz_spec
            .kernel_cmdline
            .to_ascii_lowercase()
            .contains("berth"),
        "Apple VZ default kernel cmdline must contain zero 'berth' branding: {}",
        vz_spec.kernel_cmdline
    );
    assert!(vz_spec.kernel_cmdline.contains("rootfstype=erofs"));
    assert!(vz_spec.kernel_cmdline.contains("init=/sbin/init"));

    // 2. Async mutual HMAC handshake + async control frame codecs over tokio::io::split
    //    (exact full-duplex async path used by Windows NamedPipeClient!).
    let key = [0x5Au8; 32];
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (mut c_rd, mut c_wr) = tokio::io::split(client_io);
    let (mut s_rd, mut s_wr) = tokio::io::split(server_io);

    let srv = tokio::spawn(async move {
        hcs_server_handshake_async(&mut s_rd, &mut s_wr, &key)
            .await
            .unwrap();
        let req: HcsControlRequest = read_hcs_control_frame_async(&mut s_rd)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req, HcsControlRequest::ListVms);
        write_hcs_control_frame_async(
            &mut s_wr,
            &HcsControlResponse::VmList {
                managed: Vec::new(),
                hcs_systems: Vec::new(),
            },
        )
        .await
        .unwrap();
    });

    hcs_client_handshake_async(&mut c_rd, &mut c_wr, &key)
        .await
        .unwrap();
    write_hcs_control_frame_async(&mut c_wr, &HcsControlRequest::ListVms)
        .await
        .unwrap();
    let resp: HcsControlResponse = read_hcs_control_frame_async(&mut c_rd)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(resp, HcsControlResponse::VmList { .. }));
    srv.await.unwrap();

    // 3. RAII BridgeChildGuard + bounded RPC deadline kills & reaps hanging bridge process!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let hang_script = tmp.path().join("mock-berth-bridge.sh");
        fs::write(&hang_script, "#!/bin/sh\nsleep 30\n").unwrap();
        let mut perms = fs::metadata(&hang_script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hang_script, perms).unwrap();

        let backend = HcsBackend::new(HcsConfig {
            bridge_exe_path: Some(hang_script),
            mode_override: Some(HcsExecutionMode::Wsl2Bridge),
            connect_timeout_ms: 80,
            ..HcsConfig::default()
        });

        let started = Instant::now();
        let err = backend
            .send_control_rpc(&HcsControlRequest::ListVms)
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(err, VmError::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "hanging bridge RPC must time out promptly and reap child (elapsed={elapsed:?})"
        );
    }
}

#[tokio::test]
async fn net_router_tcp_backpressure_drain_before_fin_half_close_and_udp_limits() {
    use tokio::sync::Notify;

    // 1. TCP backpressure with capacity=1 upstream queue + drain all bytes before FIN!
    struct GatedSlowUpstream {
        release_read: Arc<Notify>,
        received: Arc<std::sync::Mutex<Vec<u8>>>,
        eof_seen: Arc<Notify>,
        udp_gate: Arc<Notify>,
    }

    impl UpstreamEgressConnector for GatedSlowUpstream {
        fn connect_tcp(
            &self,
            _dst: SocketAddrV4,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            let release = Arc::clone(&self.release_read);
            let received = Arc::clone(&self.received);
            let eof_seen = Arc::clone(&self.eof_seen);
            Box::pin(async move {
                // Use a tiny duplex buffer (1 KiB) so writer blocks quickly until server reads!
                let (client, mut server) = tokio::io::duplex(1024);
                tokio::spawn(async move {
                    release.notified().await;
                    let mut all = Vec::new();
                    let _ = server.read_to_end(&mut all).await;
                    *received.lock().unwrap() = all;
                    let _ = server.write_all(b"ALL_OK").await;
                    let _ = server.shutdown().await;
                    eof_seen.notify_one();
                });
                Ok(Box::new(client) as Box<dyn AsyncByteStream>)
            })
        }

        fn exchange_udp(
            &self,
            _dst: SocketAddrV4,
            _payload: Bytes,
        ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
            let gate = Arc::clone(&self.udp_gate);
            Box::pin(async move {
                gate.notified().await;
                Ok(None)
            })
        }
    }

    let release_read = Arc::new(Notify::new());
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let eof_seen = Arc::new(Notify::new());
    let udp_gate = Arc::new(Notify::new());

    let mut router = UserspaceNetRouter::new(
        "sess-bp",
        EgressPolicy::default(),
        Arc::new(DisabledWorkstationConnector),
        Arc::new(GatedSlowUpstream {
            release_read: Arc::clone(&release_read),
            received: Arc::clone(&received),
            eof_seen: Arc::clone(&eof_seen),
            udp_gate: Arc::clone(&udp_gate),
        }),
    )
    .with_flow_channel_capacity(1)
    .with_udp_limits(2, Duration::from_millis(60));

    let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let dst_ip = Ipv4Addr::new(93, 184, 216, 34);

    let mut guest_dev = TestGuestIpDevice {
        rx: std::collections::VecDeque::new(),
        tx: std::collections::VecDeque::new(),
    };
    let mut cfg = SmolConfig::new(HardwareAddress::Ip);
    cfg.random_seed = 4242;
    let mut guest_iface = SmolInterface::new(cfg, &mut guest_dev, SmolInstant::from_millis(0));
    guest_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(GUEST_IPV4), 24));
    });
    let _ = guest_iface.routes_mut().add_default_ipv4_route(ROUTER_IPV4);

    let mut guest_sockets = SmolSocketSet::new(vec![]);
    let sock = SmolTcpSocket::new(
        SmolTcpSocketBuffer::new(vec![0u8; 64 * 1024]),
        SmolTcpSocketBuffer::new(vec![0u8; 64 * 1024]),
    );
    let handle = guest_sockets.add(sock);
    guest_sockets
        .get_mut::<SmolTcpSocket>(handle)
        .connect(
            guest_iface.context(),
            IpEndpoint::new(IpAddress::Ipv4(dst_ip), 443),
            46001,
        )
        .unwrap();

    let mut sent_offset = 0usize;
    let mut guest_closed = false;
    let mut released = false;
    let mut reply_buf = Vec::new();
    let start = Instant::now();

    for step in 0..400 {
        let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64 + step);
        let _ = guest_iface.poll(now, &mut guest_dev, &mut guest_sockets);
        while let Some(pkt) = guest_dev.tx.pop_front() {
            for r in router.inject_guest_packet(&pkt).unwrap() {
                guest_dev.rx.push_back(r);
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
        for r in router.poll_once() {
            guest_dev.rx.push_back(r);
        }
        let _ = guest_iface.poll(
            SmolInstant::from_millis(start.elapsed().as_millis() as i64 + step + 1),
            &mut guest_dev,
            &mut guest_sockets,
        );

        let gs = guest_sockets.get_mut::<SmolTcpSocket>(handle);
        if sent_offset < payload.len() && gs.can_send() {
            let n = gs.send_slice(&payload[sent_offset..]).unwrap();
            sent_offset += n;
        }
        if sent_offset == payload.len() && !guest_closed && gs.may_send() {
            gs.close();
            guest_closed = true;
        }
        // Keep upstream blocked for 25 poll iterations while channel(1) is saturated,
        // then release and prove zero bytes were dropped!
        if step == 25 && !released {
            release_read.notify_one();
            released = true;
        }
        if gs.can_recv() {
            let mut tmp = [0u8; 1024];
            let n = gs.recv_slice(&mut tmp).unwrap();
            reply_buf.extend_from_slice(&tmp[..n]);
        }
        if reply_buf == b"ALL_OK" {
            break;
        }
    }

    tokio::time::timeout(Duration::from_secs(2), eof_seen.notified())
        .await
        .expect("upstream should observe clean EOF after draining full payload");
    assert_eq!(sent_offset, payload.len());
    assert_eq!(
        *received.lock().unwrap(),
        payload,
        "TCP backpressure MUST preserve 100% of bytes with zero drops across full upstream queue and FIN"
    );
    assert_eq!(reply_buf, b"ALL_OK");

    // 2. TCP half-close independence: upstream sends FIN first, guest keeps writing!
    struct UpstreamHalfCloseFirst {
        got_after_fin: Arc<std::sync::Mutex<Vec<u8>>>,
        done: Arc<Notify>,
    }

    impl UpstreamEgressConnector for UpstreamHalfCloseFirst {
        fn connect_tcp(
            &self,
            _dst: SocketAddrV4,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            let got = Arc::clone(&self.got_after_fin);
            let done = Arc::clone(&self.done);
            Box::pin(async move {
                let (client, server) = tokio::io::duplex(16 * 1024);
                let (mut s_rd, mut s_wr) = tokio::io::split(server);
                tokio::spawn(async move {
                    let _ = s_wr.write_all(b"UPSTREAM_BANNER").await;
                    // Close upstream->guest write half immediately while continuing to read!
                    let _ = s_wr.shutdown().await;
                    let mut buf = Vec::new();
                    let _ = s_rd.read_to_end(&mut buf).await;
                    *got.lock().unwrap() = buf;
                    done.notify_one();
                });
                Ok(Box::new(client) as Box<dyn AsyncByteStream>)
            })
        }

        fn exchange_udp(
            &self,
            _dst: SocketAddrV4,
            _payload: Bytes,
        ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
            Box::pin(async { Ok(None) })
        }
    }

    let got_after_fin = Arc::new(std::sync::Mutex::new(Vec::new()));
    let half_close_done = Arc::new(Notify::new());
    let mut hc_router = UserspaceNetRouter::new(
        "sess-hc",
        EgressPolicy::default(),
        Arc::new(DisabledWorkstationConnector),
        Arc::new(UpstreamHalfCloseFirst {
            got_after_fin: Arc::clone(&got_after_fin),
            done: Arc::clone(&half_close_done),
        }),
    );

    let mut hc_dev = TestGuestIpDevice {
        rx: std::collections::VecDeque::new(),
        tx: std::collections::VecDeque::new(),
    };
    let mut hc_cfg = SmolConfig::new(HardwareAddress::Ip);
    hc_cfg.random_seed = 9090;
    let mut hc_iface = SmolInterface::new(hc_cfg, &mut hc_dev, SmolInstant::from_millis(0));
    hc_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(GUEST_IPV4), 24));
    });
    let _ = hc_iface.routes_mut().add_default_ipv4_route(ROUTER_IPV4);
    let mut hc_sockets = SmolSocketSet::new(vec![]);
    let hc_handle = hc_sockets.add(SmolTcpSocket::new(
        SmolTcpSocketBuffer::new(vec![0u8; 16 * 1024]),
        SmolTcpSocketBuffer::new(vec![0u8; 16 * 1024]),
    ));
    hc_sockets
        .get_mut::<SmolTcpSocket>(hc_handle)
        .connect(
            hc_iface.context(),
            IpEndpoint::new(IpAddress::Ipv4(dst_ip), 8443),
            46002,
        )
        .unwrap();

    let mut banner = Vec::new();
    let mut sent_post_fin = false;
    for step in 0..150 {
        let now = SmolInstant::from_millis(step * 10);
        let _ = hc_iface.poll(now, &mut hc_dev, &mut hc_sockets);
        while let Some(pkt) = hc_dev.tx.pop_front() {
            for r in hc_router.inject_guest_packet(&pkt).unwrap() {
                hc_dev.rx.push_back(r);
            }
        }
        tokio::time::sleep(Duration::from_millis(3)).await;
        for r in hc_router.poll_once() {
            hc_dev.rx.push_back(r);
        }
        let _ = hc_iface.poll(
            SmolInstant::from_millis(step * 10 + 5),
            &mut hc_dev,
            &mut hc_sockets,
        );
        let gs = hc_sockets.get_mut::<SmolTcpSocket>(hc_handle);
        if gs.can_recv() {
            let mut tmp = [0u8; 256];
            let n = gs.recv_slice(&mut tmp).unwrap();
            banner.extend_from_slice(&tmp[..n]);
        }
        // Only write guest payload AFTER receiving upstream's FIN (CloseWait state)!
        if !sent_post_fin
            && banner == b"UPSTREAM_BANNER"
            && gs.state() == smoltcp::socket::tcp::State::CloseWait
            && gs.can_send()
        {
            gs.send_slice(b"GUEST_WRITES_AFTER_UPSTREAM_FIN").unwrap();
            gs.close();
            sent_post_fin = true;
        }
        if sent_post_fin && gs.state() == smoltcp::socket::tcp::State::Closed {
            break;
        }
    }

    tokio::time::timeout(Duration::from_secs(2), half_close_done.notified())
        .await
        .expect("upstream reader must receive guest payload written after upstream FIN");
    assert_eq!(banner, b"UPSTREAM_BANNER");
    assert_eq!(
        *got_after_fin.lock().unwrap(),
        b"GUEST_WRITES_AFTER_UPSTREAM_FIN"
    );

    // 3. Bounded UDP concurrency Semaphore (limit=2) + per-exchange timeout (60ms)
    let dns_ip = Ipv4Addr::new(1, 1, 1, 1);
    for port in [54001u16, 54002, 54003] {
        let pkt = build_ipv4_udp_packet(GUEST_IPV4, port, dns_ip, 53, b"q").unwrap();
        let _ = router.inject_guest_packet(&pkt).unwrap();
    }
    assert_eq!(router.metrics().public_udp_datagrams, 2);
    assert_eq!(
        router
            .metrics()
            .drop_reasons
            .get(&DropReason::FlowLimitReached)
            .copied(),
        Some(1)
    );

    // After per-exchange timeout expires, permits are released and new UDP queries succeed!
    tokio::time::sleep(Duration::from_millis(95)).await;
    let pkt4 = build_ipv4_udp_packet(GUEST_IPV4, 54004, dns_ip, 53, b"q4").unwrap();
    let _ = router.inject_guest_packet(&pkt4).unwrap();
    assert_eq!(router.metrics().public_udp_datagrams, 3);
}

#[test]
fn image_store_rejects_manifest_only_publish_corrupt_rollback_and_unreadable_refs() {
    let tmp = TempDir::new().unwrap();
    let store = ImageStore::open(tmp.path().join("store"));

    let s1 = tmp.path().join("stage-1");
    let s2 = tmp.path().join("stage-2");
    let m1 = create_test_generation(&s1, "gen-strict-1", false);
    let m2 = create_test_generation(&s2, "gen-strict-2", false);

    // 1. P0: Manifest-only publish for a new generation MUST be rejected fail-closed!
    assert!(matches!(
        store.publish(&m1, None, None),
        Err(VmError::VerificationFailed(_))
    ));
    assert!(store.read_active().unwrap().is_none());
    assert!(!store.generation_dir("gen-strict-1").unwrap().exists());

    // Valid publishes with artifacts_dir succeed
    store.publish(&m1, Some(&s1), None).unwrap();
    store.publish(&m2, Some(&s2), None).unwrap();
    assert_eq!(store.read_active().unwrap().unwrap().active, "gen-strict-2");

    // 2. P1: Rollback MUST verify all on-disk artifacts before switching active.json!
    let prev_base = store
        .generation_dir("gen-strict-1")
        .unwrap()
        .join("base.erofs");
    let orig_base = fs::read(&prev_base).unwrap();
    fs::write(&prev_base, b"tampered-rollback-target").unwrap();
    assert!(matches!(
        store.rollback(None),
        Err(VmError::VerificationFailed(_))
    ));
    assert_eq!(
        store.read_active().unwrap().unwrap().active,
        "gen-strict-2",
        "failed rollback must leave active.json unchanged"
    );
    fs::write(&prev_base, orig_base).unwrap();
    assert_eq!(store.rollback(None).unwrap().active, "gen-strict-1");

    // 3. P1: Propagate read_dir I/O errors in read_refs_unlocked / gc (fail-closed!).
    //    Replacing refs/ directory with a regular file forces ENOTDIR even as root!
    fs::remove_dir_all(store.refs_dir()).unwrap();
    fs::write(store.refs_dir(), b"not-a-directory").unwrap();
    assert!(
        store.list_refs().is_err(),
        "list_refs must propagate read_dir I/O errors fail-closed"
    );
    assert!(
        store.gc(false).is_err(),
        "gc must fail closed when refs directory cannot be read"
    );
}

#[test]
fn session_mirror_nonzero_initial_offset_persisted_gen_sqlite_total_and_import_stability() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");

    // 1. Reject nonzero initial offset when target JSONL file does not exist!
    {
        let mut mirror = SessionMirror::new(&state_dir, "acct-p1").unwrap();
        let nonzero_start = MirrorChunk::from_raw_bytes(
            "acct-p1",
            "claude",
            MirrorArtifactKind::JsonlRecord,
            "new.jsonl",
            1,
            12,
            None,
            b"{\"turn\":1}\n",
            false,
        );
        assert!(matches!(
            mirror.apply_chunk(&nonzero_start),
            Err(VmError::SessionSync(_))
        ));
        assert!(!mirror.mirror_root().join("claude/new.jsonl").exists());

        // Write valid generation=3 chunk at offset=0
        let first = MirrorChunk::from_raw_bytes(
            "acct-p1",
            "claude",
            MirrorArtifactKind::JsonlRecord,
            "persisted.jsonl",
            3,
            0,
            None,
            b"{\"line\":1}\n",
            false,
        );
        mirror.apply_chunk(&first).unwrap();
    }

    // 2. Restart SessionMirror: persisted generation=3 metadata MUST be enforced!
    {
        let mut restarted = SessionMirror::new(&state_dir, "acct-p1").unwrap();
        let stale_gen = MirrorChunk::from_raw_bytes(
            "acct-p1",
            "claude",
            MirrorArtifactKind::JsonlRecord,
            "persisted.jsonl",
            2,
            0,
            None,
            b"{\"stale\":true}\n",
            true,
        );
        assert!(matches!(
            restarted.apply_chunk(&stale_gen),
            Err(VmError::SessionSync(_))
        ));

        let same_gen_reset = MirrorChunk::from_raw_bytes(
            "acct-p1",
            "claude",
            MirrorArtifactKind::JsonlRecord,
            "persisted.jsonl",
            3,
            0,
            None,
            b"{\"reset\":false}\n",
            true,
        );
        assert!(matches!(
            restarted.apply_chunk(&same_gen_reset),
            Err(VmError::SessionSync(_))
        ));

        // Monotonic continuation at gen=3, offset=11 succeeds
        let cont = MirrorChunk::from_raw_bytes(
            "acct-p1",
            "claude",
            MirrorArtifactKind::JsonlRecord,
            "persisted.jsonl",
            3,
            11,
            None,
            b"{\"line\":2}\n",
            true,
        );
        let ack = restarted.apply_chunk(&cont).unwrap();
        assert_eq!(ack.offset, 22);

        // 3. SQLite staging retains declared total_bytes across chunks even when EOF omits it!
        let db1 = MirrorChunk::from_raw_bytes(
            "acct-p1",
            "agy",
            MirrorArtifactKind::SqliteBackupChunk,
            "trunc.db",
            1,
            0,
            Some(100),
            b"01234567890123456789",
            false,
        );
        restarted.apply_chunk(&db1).unwrap();

        let db2_eof_missing_total = MirrorChunk::from_raw_bytes(
            "acct-p1",
            "agy",
            MirrorArtifactKind::SqliteBackupChunk,
            "trunc.db",
            1,
            20,
            None, // EOF omits total_bytes, but total written is 30 != retained 100!
            b"0123456789",
            true,
        );
        assert!(matches!(
            restarted.apply_chunk(&db2_eof_missing_total),
            Err(VmError::VerificationFailed(_))
        ));
        assert!(!restarted.mirror_root().join("agy/trunc.db").exists());
    }

    // 4. import_host_session_safe validates source file stability BEFORE atomic rename!
    let host_ws = tmp.path().join("ws");
    let src = tmp.path().join("src-unstable.jsonl");
    let dst = tmp.path().join("dst-never-committed.jsonl");
    fs::write(&src, format!("{{\"cwd\":\"{}\"}}\n", host_ws.display())).unwrap();
    let store_spec = SessionStoreSpec {
        kind: SessionStoreKind::Jsonl,
        persistence: crate::agent_adapter::SessionPersistenceMode::HostAuthoritativePhantom,
        guest_root_relpath: ".claude/projects",
        path_rewrite_json_keys: &["cwd"],
        nested_workspace_paths: &[],
        strip_record_types: &[],
        same_sid_max_bytes: crate::agent_adapter::DEFAULT_SAME_SID_MAX_BYTES,
    };

    let src_clone = src.clone();
    let err = import_host_session_safe_inner(
        &src,
        &dst,
        &host_ws,
        "/workspace",
        &store_spec,
        move || {
            // Mutate source right before commit check!
            fs::write(&src_clone, "{\"cwd\":\"/changed-mid-import\"}\n")?;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(err, VmError::SessionSync(_)));
    assert!(
        !dst.exists(),
        "destination file MUST NOT be atomically committed when source file changed"
    );
}

#[tokio::test]
async fn exec_demux_concurrent_sessions_eof_error_cancel_guard_timeout_depth_and_full_binding() {
    // 1. Concurrent session control demultiplexer: two sessions sharing ONE GuestTransport
    //    NEVER consume or drop each other's control events!
    let (host_tr, guest_tr) = GuestTransport::duplex_pair(128 * 1024).unwrap();
    let guest_demux = tokio::spawn(async move {
        let ctrl = loop {
            let Some(s) = guest_tr.accept_channel().await else {
                return;
            };
            if s.channel() == ChannelKind::Control {
                break s;
            }
        };
        let mut started = Vec::new();
        while started.len() < 2 {
            let env = ctrl.recv_control().await.unwrap().unwrap();
            if let ControlMessage::StartSession { session_id, .. } = env.payload {
                started.push((env.id, session_id));
            }
        }
        // Send interleaved reverse-order SessionStarted events matched by exact session_id
        // BEFORE accepting Exec streams (matching real berth-guestd registration order!).
        let (id_a, sid_a) = started
            .iter()
            .find(|(_, sid)| sid == "sess-A")
            .expect("sess-A start");
        let (id_b, sid_b) = started
            .iter()
            .find(|(_, sid)| sid == "sess-B")
            .expect("sess-B start");
        ctrl.send_control(&ControlEnvelope::new(
            *id_b,
            ControlMessage::SessionStarted {
                session_id: sid_b.clone(),
                pid: 200,
            },
        ))
        .await
        .unwrap();
        ctrl.send_control(&ControlEnvelope::new(
            *id_a,
            ControlMessage::SessionStarted {
                session_id: sid_a.clone(),
                pid: 100,
            },
        ))
        .await
        .unwrap();

        let mut exec_streams = Vec::new();
        while exec_streams.len() < 2 {
            let Some(s) = guest_tr.accept_channel().await else {
                break;
            };
            if s.channel() == ChannelKind::Exec {
                exec_streams.push(s);
            }
        }

        // Complete both exec streams (consume StreamBind header first!)
        for s in exec_streams {
            let bind_raw = s.recv().await.unwrap().unwrap_or_default();
            let bind_val: serde_json::Value = serde_json::from_slice(&bind_raw).unwrap();
            assert!(bind_val.get("session_id").is_some());
            let input = s.recv().await.unwrap().unwrap_or_default();
            s.send(Bytes::from(format!(
                "echo:{}",
                String::from_utf8_lossy(&input)
            )))
            .await
            .unwrap();
            s.finish().await.unwrap();
        }

        // Send interleaved reverse-order SessionExited events matched by exact session_id:
        // SessionExited(B, code=7), SessionExited(A, code=0).
        ctrl.send_control(&ControlEnvelope::new(
            *id_b,
            ControlMessage::SessionExited {
                session_id: sid_b.clone(),
                exit_code: 7,
                signal: None,
                stderr: None,
            },
        ))
        .await
        .unwrap();
        ctrl.send_control(&ControlEnvelope::new(
            *id_a,
            ControlMessage::SessionExited {
                session_id: sid_a.clone(),
                exit_code: 0,
                signal: None,
                stderr: None,
            },
        ))
        .await
        .unwrap();
        let _ = ctrl.recv_control().await;
        guest_tr.close().await;
    });

    let make_lease = |sid: &str| VmSessionLease {
        account_key: "acct-demux".into(),
        session_id: sid.into(),
        handle: VmHandle {
            vm_id: "vm-demux".into(),
            account_key: "acct-demux".into(),
            backend_name: "fake".into(),
            generation_id: "gen-1".into(),
            runtime_id: "rt-1".into(),
            control_endpoint: "memory://vm-demux".into(),
            vsock_cid: Some(3),
            vsock_port: 5000,
            pid: Some(1),
            created_at_unix: 0,
        },
        transport: host_tr.clone(),
    };
    let make_inv = |sid: &str, prompt: &str| CompiledExecInvocation {
        session_id: sid.into(),
        agent_id: "opencode".into(),
        guest_cwd: "/workspace".into(),
        plan: ExecPlan {
            argv: vec!["opencode".into()],
            stdin_payload: Some(prompt.into()),
            extra_env: BTreeMap::new(),
            read_only_workspace: true,
            workstation_enabled: false,
        },
        gateway_binding: GatewayBinding::default(),
        prompt_injection: PromptInjection::default(),
        guest_env: BTreeMap::new(),
        unset_env: Vec::new(),
        config_patches: Vec::new(),
        subprocess_scrub_keys: Vec::new(),
        next_host_call_depth: 1,
        host_child_env: BTreeMap::from([(HOST_CALL_DEPTH_ENV.to_string(), "1".to_string())]),
        gateway_loopback_port: 18080,
        session_token: "tok".into(),
        timezone: None,
        locale: None,
        strict_region: false,
        workstation_host_os: None,
        workstation_host_arch: None,
        workstation_shell: None,
        workstation_mode: None,
        ephemeral_session_mount_relpath: None,
    };

    let driver = GuestTransportExecDriver;
    let lease_a = make_lease("sess-A");
    let lease_b = make_lease("sess-B");
    let inv_a = make_inv("sess-A", "job-A");
    let inv_b = make_inv("sess-B", "job-B");

    let (res_a, res_b) = tokio::join!(
        driver.run_exec(&lease_a, &inv_a, Duration::from_secs(3)),
        driver.run_exec(&lease_b, &inv_b, Duration::from_secs(3)),
    );
    let out_a = res_a.unwrap();
    let out_b = res_b.unwrap();
    assert_eq!(out_a.exit_code, 0);
    assert_eq!(out_b.exit_code, 7);
    host_tr.close().await;
    guest_demux.await.unwrap();

    // 2. Control EOF without explicit SessionExited MUST fail as transport error (NEVER exit 0)!
    let (host_eof, guest_eof) = GuestTransport::duplex_pair(64 * 1024).unwrap();
    let guest_eof_task = tokio::spawn(async move {
        let ctrl = loop {
            let Some(s) = guest_eof.accept_channel().await else {
                return;
            };
            if s.channel() == ChannelKind::Control {
                break s;
            }
        };
        let start = ctrl.recv_control().await.unwrap().unwrap();
        let sid = match start.payload {
            ControlMessage::StartSession { session_id, .. } => session_id,
            other => panic!("expected StartSession, got {other:?}"),
        };
        ctrl.send_control(&ControlEnvelope::new(
            start.id,
            ControlMessage::SessionStarted {
                session_id: sid,
                pid: 102,
            },
        ))
        .await
        .unwrap();
        let exec = loop {
            let Some(s) = guest_eof.accept_channel().await else {
                return;
            };
            if s.channel() == ChannelKind::Exec {
                break s;
            }
        };
        let _bind = exec.recv().await;
        let _ = exec.recv().await;
        exec.send(Bytes::from_static(b"partial-output"))
            .await
            .unwrap();
        exec.finish().await.unwrap();
        // Close control stream WITHOUT sending SessionExited!
        ctrl.finish().await.unwrap();
        guest_eof.close().await;
    });

    let lease_eof = VmSessionLease {
        transport: host_eof.clone(),
        ..make_lease("sess-eof")
    };
    let inv_eof = make_inv("sess-eof", "crash-before-exit");
    let eof_err = driver
        .run_exec(&lease_eof, &inv_eof, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(
        matches!(
            eof_err,
            VmError::Backend {
                backend: "transport",
                ..
            }
        ),
        "control EOF without SessionExited MUST error (never exit_code=0), got {eof_err:?}"
    );
    host_eof.close().await;
    guest_eof_task.await.unwrap();

    // 3. Timeout across VM acquisition + RAII external cancellation lease release
    //    + explicit next_depth in host_child_env + full GatewayBinding (config_patches + unset_env + all prompt files)!
    let tmp = TempDir::new().unwrap();
    let fake_slow = Arc::new(FakeVmBackend::new());
    fake_slow.set_faults(FakeFaultConfig {
        ensure_delay: Some(Duration::from_millis(160)),
        ..FakeFaultConfig::default()
    });
    let mgr_slow = Arc::new(VmManager::new(
        Arc::clone(&fake_slow) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    ));
    let reg = Arc::new(AgentRegistry::builtin());
    let orch_slow = ExecOrchestrator::new(Arc::clone(&reg), Arc::clone(&mgr_slow));
    let spec_slow = sample_spec(
        tmp.path(),
        "acct-acq-to",
        "vm-acq-to",
        Duration::from_secs(60),
    );
    let started = Instant::now();
    let acq_err = orch_slow
        .execute(OrchestratedExecParams {
            agent: "codex".into(),
            vm_spec: spec_slow,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("slow-boot"),
            timeout_override: Some(Duration::from_millis(35)),
            host_call_depth_override: Some(0),
        })
        .await
        .unwrap_err();
    assert!(matches!(acq_err, VmError::Timeout(_)));
    assert!(started.elapsed() < Duration::from_millis(120));

    // Wait for cancelled boot cleanup to finish
    for _ in 0..30 {
        if !fake_slow.is_running("vm-acq-to") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    mgr_slow.shutdown_all(false).await.unwrap();

    // External future cancellation MUST release VmSessionLease via RAII drop guard!
    struct BlockingDriver {
        entered: Arc<tokio::sync::Notify>,
    }
    impl ExecSessionDriver for BlockingDriver {
        fn run_exec<'a>(
            &'a self,
            _lease: &'a VmSessionLease,
            _invocation: &'a CompiledExecInvocation,
            _timeout: Duration,
        ) -> DriverFuture<'a, Result<RawExecOutput, VmError>> {
            Box::pin(async move {
                self.entered.notify_one();
                std::future::pending::<Result<RawExecOutput, VmError>>().await
            })
        }
    }

    let entered = Arc::new(tokio::sync::Notify::new());
    let mgr_cancel = Arc::new(VmManager::new(
        Arc::new(FakeVmBackend::new()),
        VmManagerConfig::default(),
    ));
    let orch_cancel = Arc::new(ExecOrchestrator::with_driver(
        Arc::clone(&reg),
        Arc::clone(&mgr_cancel),
        Arc::new(BlockingDriver {
            entered: Arc::clone(&entered),
        }),
    ));
    let spec_cancel = sample_spec(
        tmp.path(),
        "acct-ext-cancel",
        "vm-ext-cancel",
        Duration::from_secs(60),
    );
    let orch_task = tokio::spawn({
        let orch = Arc::clone(&orch_cancel);
        async move {
            let _ = orch
                .execute(OrchestratedExecParams {
                    agent: "claude".into(),
                    vm_spec: spec_cancel,
                    gateway_ctx: sample_gateway_ctx(),
                    gateway_loopback_port: 18080,
                    guest_cwd: "/workspace".into(),
                    request: ExecRequest::new("block-forever"),
                    timeout_override: Some(Duration::from_secs(30)),
                    host_call_depth_override: Some(0),
                })
                .await;
        }
    });
    entered.notified().await;
    assert_eq!(mgr_cancel.list_active_vms()[0].active_session_ids.len(), 1);
    orch_task.abort();
    let _ = orch_task.await;
    assert!(
        mgr_cancel.list_active_vms()[0]
            .active_session_ids
            .is_empty(),
        "RAII drop guard MUST release VmSessionLease when execute() future is cancelled externally"
    );
    mgr_cancel.shutdown_all(false).await.unwrap();

    // Full GatewayBinding (config_patches + unset_env + multiple prompt files) + next_depth!
    const MULTI_SPEC: AgentSpec = AgentSpec {
        id: "multi-agent",
        aliases: &["ma"],
        display_name: "Multi File Agent",
        binary_name: "multi-agent",
        platform: "custom",
        layer2_binary_relpath: "bin/multi-agent",
        supports_stream_json: false,
    };
    struct MultiFileAdapter;
    impl AgentAdapter for MultiFileAdapter {
        fn spec(&self) -> &'static AgentSpec {
            &MULTI_SPEC
        }
        fn gateway_binding(&self, ctx: &GatewayContext) -> GatewayBinding {
            let mut set_env = base_gateway_env(ctx);
            set_env.insert("MULTI_TOKEN".into(), ctx.session_token.clone());
            let unset_env = compute_unset_env(&set_env);
            GatewayBinding {
                set_env,
                unset_env,
                config_patches: vec![GuestConfigFile::merge_toml(
                    ".multi/config.toml",
                    "enabled = true\n",
                    0o600,
                )],
                subprocess_scrub_keys: vec!["MULTI_TOKEN".into()],
            }
        }
        fn prompt_injection(&self) -> PromptInjection {
            PromptInjection {
                cli_args: vec!["--prompt".into(), "/run/sys-state/p1.txt".into()],
                guest_files: vec![
                    GuestConfigFile::replace("/run/sys-state/p1.txt", "primary-prompt", 0o644),
                    GuestConfigFile::replace(".multi/rules/p2.md", "secondary-prompt", 0o644),
                ],
            }
        }
        fn build_exec_plan(&self, req: &ExecRequest) -> ExecPlan {
            let mut extra_env = BTreeMap::new();
            // Intentionally inject a key listed in unset_env (HTTP_PROXY) to verify unset_env strips it!
            extra_env.insert("HTTP_PROXY".into(), "http://should-be-unset".into());
            ExecPlan {
                argv: vec!["multi-agent".into(), "run".into()],
                stdin_payload: Some(req.prompt.clone()),
                extra_env,
                read_only_workspace: true,
                workstation_enabled: false,
            }
        }
        fn parse_exec_output(&self, stdout: &str, _stderr: &str, exit_code: i32) -> ExecResult {
            ExecResult {
                agent: "multi-agent".into(),
                session_id: None,
                answer: stdout.trim().into(),
                exit_code,
                usage: None,
                raw_events: Vec::new(),
                stderr: None,
            }
        }
        fn workflow_assets(&self) -> WorkflowAssetSpec {
            MOCK_FIFTH_ASSETS
        }
        fn session_store(&self) -> SessionStoreSpec {
            MOCK_FIFTH_STORE
        }
    }

    let mut reg_multi = AgentRegistry::builtin();
    reg_multi.register(Arc::new(MultiFileAdapter)).unwrap();

    // Verify wire delivery of StartSession + WorkflowAssetSync (config_patches + extra prompt file)
    // AND unset_env stripping + host_child_env isolation!
    let fake_bind = Arc::new(FakeVmBackend::new());
    let synced_relpaths = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let synced_cb = Arc::clone(&synced_relpaths);
    fake_bind.set_guest_hook(Arc::new(move |_handle, guest_tr| {
        let synced = Arc::clone(&synced_cb);
        tokio::spawn(async move {
            let ctrl = loop {
                let Some(s) = guest_tr.accept_channel().await else {
                    return;
                };
                if s.channel() == ChannelKind::Control {
                    break s;
                }
            };
            let env0 = ctrl.recv_control().await.unwrap().unwrap();
            let env1 = match env0.payload {
                ControlMessage::Hello { .. } => {
                    ctrl.send_control(&ControlEnvelope::new(
                        env0.id,
                        ControlMessage::HelloAck {
                            vm_epoch: 0,
                            guest_version: "test".into(),
                            capabilities: vec![
                                "workflow-assets".into(),
                                "workflow-sync-truncated".into(),
                            ],
                        },
                    ))
                    .await
                    .unwrap();
                    ctrl.recv_control().await.unwrap().unwrap()
                }
                _ => env0,
            };
            let session_id = match env1.payload {
                ControlMessage::StartSession {
                    session_id,
                    env,
                    prompt_file_path,
                    prompt_content,
                    ..
                } => {
                    assert!(
                        !env.contains_key("HTTP_PROXY"),
                        "unset_env key must be stripped from StartSession.env"
                    );
                    assert!(!env.contains_key(HOST_CALL_DEPTH_ENV));
                    assert_eq!(prompt_file_path.as_deref(), Some("/run/sys-state/p1.txt"));
                    assert_eq!(prompt_content.as_deref(), Some("primary-prompt"));
                    session_id
                }
                other => panic!("expected StartSession, got {other:?}"),
            };
            ctrl.send_control(&ControlEnvelope::new(
                env1.id,
                ControlMessage::SessionStarted {
                    session_id: session_id.clone(),
                    pid: 103,
                },
            ))
            .await
            .unwrap();
            let env2 = ctrl.recv_control().await.unwrap().unwrap();
            match env2.payload {
                ControlMessage::WorkflowAssetSync { files, .. } => {
                    *synced.lock().unwrap() = files.into_iter().map(|f| f.rel_path).collect();
                }
                other => panic!(
                    "expected WorkflowAssetSync for config_patches + extra prompt files, got {other:?}"
                ),
            }
            let env3 = ctrl.recv_control().await.unwrap().unwrap();
            match env3.payload {
                ControlMessage::Hello { .. } => {
                    ctrl.send_control(&ControlEnvelope::new(
                        env3.id,
                        ControlMessage::HelloAck {
                            vm_epoch: 0,
                            guest_version: "test".into(),
                            capabilities: vec![
                                "workflow-assets".into(),
                                "workflow-sync-truncated".into(),
                            ],
                        },
                    ))
                    .await
                    .unwrap();
                }
                other => panic!("expected WorkflowAssetSync completion Hello fence, got {other:?}"),
            }
            let exec = loop {
                let Some(s) = guest_tr.accept_channel().await else {
                    return;
                };
                if s.channel() == ChannelKind::Exec {
                    break s;
                }
            };
            let _bind = exec.recv().await;
            let _ = exec.recv().await;
            exec.send(Bytes::from_static(b"multi-ok")).await.unwrap();
            exec.finish().await.unwrap();
            ctrl.send_control(&ControlEnvelope::new(
                env1.id,
                ControlMessage::SessionExited {
                    session_id,
                    exit_code: 0,
                    signal: None,
                    stderr: None,
                },
            ))
            .await
            .unwrap();
            let _ = ctrl.recv_control().await;
            guest_tr.close().await;
        });
    }));

    let mgr_bind = Arc::new(VmManager::new(
        fake_bind as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    ));
    let orch_bind = ExecOrchestrator::new(Arc::new(reg_multi), Arc::clone(&mgr_bind));
    let spec_bind = sample_spec(
        tmp.path(),
        "acct-multi",
        "vm-multi",
        Duration::from_secs(60),
    );
    let multi_res = orch_bind
        .execute(OrchestratedExecParams {
            agent: "multi-agent".into(),
            vm_spec: spec_bind.clone(),
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("go"),
            timeout_override: Some(Duration::from_secs(3)),
            host_call_depth_override: Some(1),
        })
        .await
        .unwrap();
    assert_eq!(multi_res.answer, "multi-ok");
    assert_eq!(
        *synced_relpaths.lock().unwrap(),
        vec![
            ".multi/config.toml".to_string(),
            ".multi/rules/p2.md".to_string(),
        ]
    );
    mgr_bind.shutdown_all(false).await.unwrap();

    // Also inspect CompiledExecInvocation directly via custom driver to verify
    // explicit next_depth propagation in host_child_env + Codex config_patches!
    struct InspectingDriver {
        captured: Arc<std::sync::Mutex<Option<CompiledExecInvocation>>>,
    }
    impl ExecSessionDriver for InspectingDriver {
        fn run_exec<'a>(
            &'a self,
            _lease: &'a VmSessionLease,
            invocation: &'a CompiledExecInvocation,
            _timeout: Duration,
        ) -> DriverFuture<'a, Result<RawExecOutput, VmError>> {
            *self.captured.lock().unwrap() = Some(invocation.clone());
            Box::pin(async {
                Ok(RawExecOutput {
                    stdout: "inspected".into(),
                    stderr: String::new(),
                    exit_code: 0,
                })
            })
        }
    }
    let captured = Arc::new(std::sync::Mutex::new(None));
    let mgr_insp = Arc::new(VmManager::new(
        Arc::new(FakeVmBackend::new()),
        VmManagerConfig::default(),
    ));
    let orch_insp = ExecOrchestrator::with_driver(
        Arc::clone(&reg),
        Arc::clone(&mgr_insp),
        Arc::new(InspectingDriver {
            captured: Arc::clone(&captured),
        }),
    );
    let _ = orch_insp
        .execute(OrchestratedExecParams {
            agent: "codex".into(),
            vm_spec: spec_bind,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("check-codex"),
            timeout_override: Some(Duration::from_secs(3)),
            host_call_depth_override: Some(1),
        })
        .await
        .unwrap();
    let inv = captured.lock().unwrap().take().unwrap();
    assert_eq!(inv.next_host_call_depth, 2);
    assert_eq!(
        inv.host_child_env
            .get(HOST_CALL_DEPTH_ENV)
            .map(String::as_str),
        Some("2"),
        "next_depth MUST be propagated explicitly in host_child_env"
    );
    assert!(
        !inv.guest_env.contains_key(HOST_CALL_DEPTH_ENV),
        "host recursion depth MUST NEVER enter guest_env"
    );
    assert!(
        inv.config_patches
            .iter()
            .any(|p| p.guest_path == ".codex/config.toml"),
        "full GatewayBinding config_patches must be preserved"
    );
    assert!(
        inv.unset_env.iter().any(|k| k == "HTTP_PROXY"),
        "full GatewayBinding unset_env must be preserved"
    );
    mgr_insp.shutdown_all(false).await.unwrap();
}

#[tokio::test]
async fn net_router_allows_router_dns_udp_and_tcp_53_and_blocks_all_other_router_or_private_traffic()
 {
    let policy = EgressPolicy::default();

    // UDP and TCP 10.200.0.1:53 allowed via RouterDns when public egress is enabled.
    assert_eq!(
        policy.evaluate(TransportProto::Udp, ROUTER_IPV4, 53),
        EgressDecision::RouterDns
    );
    assert_eq!(
        policy.evaluate(TransportProto::Tcp, ROUTER_IPV4, 53),
        EgressDecision::RouterDns
    );

    // Disabled public egress drops both UDP and TCP 10.200.0.1:53 fail-closed.
    let no_egress = EgressPolicy {
        workstation_ssh_enabled: true,
        public_egress_enabled: false,
    };
    assert_eq!(
        no_egress.evaluate(TransportProto::Udp, ROUTER_IPV4, 53),
        EgressDecision::Drop(DropReason::DisabledByPolicy)
    );
    assert_eq!(
        no_egress.evaluate(TransportProto::Tcp, ROUTER_IPV4, 53),
        EgressDecision::Drop(DropReason::DisabledByPolicy)
    );

    // Strictly forbidden targets: TCP/UDP 10.200.0.1:80, 10.0.0.1:53, IMDS.
    assert_eq!(
        policy.evaluate(TransportProto::Tcp, ROUTER_IPV4, 80),
        EgressDecision::Drop(DropReason::PrivateRfc1918)
    );
    assert_eq!(
        policy.evaluate(TransportProto::Udp, ROUTER_IPV4, 80),
        EgressDecision::Drop(DropReason::PrivateRfc1918)
    );
    assert_eq!(
        policy.evaluate(TransportProto::Udp, Ipv4Addr::new(10, 0, 0, 1), 53),
        EgressDecision::Drop(DropReason::PrivateRfc1918)
    );
    assert_eq!(
        policy.evaluate(TransportProto::Tcp, Ipv4Addr::new(10, 0, 0, 1), 53),
        EgressDecision::Drop(DropReason::PrivateRfc1918)
    );
    assert_eq!(
        policy.evaluate(TransportProto::Tcp, Ipv4Addr::new(169, 254, 169, 254), 80),
        EgressDecision::Drop(DropReason::LinkLocalOrMetadata)
    );
    assert_eq!(
        policy.evaluate(TransportProto::Udp, Ipv4Addr::new(169, 254, 169, 254), 53),
        EgressDecision::Drop(DropReason::LinkLocalOrMetadata)
    );

    // End-to-end router check: UDP 10.200.0.1:53 dispatches to UpstreamEgressConnector::exchange_udp
    // and replies back to guest with src=10.200.0.1:53, while TCP/UDP 10.200.0.1:80 and 10.0.0.1:53 drop.
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let mut router = UserspaceNetRouter::new(
        "sess-dns",
        policy,
        Arc::new(DisabledWorkstationConnector),
        Arc::new(MockPublicUpstream {
            tcp_calls: Arc::clone(&tcp_hits),
            udp_calls: Arc::clone(&udp_hits),
        }),
    );

    let blocked_tcp_80 = build_synthetic_tcp_syn(GUEST_IPV4, 51001, ROUTER_IPV4, 80);
    assert!(
        router
            .inject_guest_packet(&blocked_tcp_80)
            .unwrap()
            .is_empty()
    );
    let blocked_udp_80 =
        build_ipv4_udp_packet(GUEST_IPV4, 51002, ROUTER_IPV4, 80, b"http-udp").unwrap();
    assert!(
        router
            .inject_guest_packet(&blocked_udp_80)
            .unwrap()
            .is_empty()
    );
    let blocked_other_10 = build_ipv4_udp_packet(
        GUEST_IPV4,
        51003,
        Ipv4Addr::new(10, 0, 0, 1),
        53,
        b"lan-dns",
    )
    .unwrap();
    assert!(
        router
            .inject_guest_packet(&blocked_other_10)
            .unwrap()
            .is_empty()
    );
    assert_eq!(router.metrics().dropped_packets, 3);
    assert_eq!(udp_hits.load(Ordering::SeqCst), 0);

    let dns_pkt = build_ipv4_udp_packet(GUEST_IPV4, 53053, ROUTER_IPV4, 53, b"dns-wire").unwrap();
    let _ = router.inject_guest_packet(&dns_pkt).unwrap();
    let mut reply_pkt = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        if let Some(pkt) = router.poll_once().into_iter().next() {
            reply_pkt = Some(pkt);
            break;
        }
    }
    let raw = reply_pkt.expect("expected DNS reply from 10.200.0.1:53");
    let ip = Ipv4Packet::new_checked(&raw).unwrap();
    assert_eq!(ip.src_addr(), ROUTER_IPV4);
    assert_eq!(ip.dst_addr(), GUEST_IPV4);
    let udp = smoltcp::wire::UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(udp.src_port(), 53);
    assert_eq!(udp.dst_port(), 53053);
    assert_eq!(udp.payload(), b"UDP(10.200.0.1:53):dns-wire");
    assert_eq!(udp_hits.load(Ordering::SeqCst), 1);
    assert_eq!(tcp_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn guest_transport_gateway_reverse_proxy_roundtrip_and_isolation() {
    let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let srv_a = tokio::spawn(async move {
        let (mut sock, _) = listener_a.accept().await.unwrap();
        let mut req = vec![0u8; 4096];
        let n = sock.read(&mut req).await.unwrap();
        let text = String::from_utf8_lossy(&req[..n]);
        assert!(text.starts_with("POST /v1/messages HTTP/1.1\r\n"));
        // Simulate SSE chunked streaming response with multiple flushes.
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        sock.write_all(b"data: {\"chunk\":1}\n\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        sock.write_all(b"data: {\"chunk\":2}\n\n").await.unwrap();
        let _ = sock.shutdown().await;
    });

    let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let srv_b = tokio::spawn(async move {
        let (mut sock, _) = listener_b.accept().await.unwrap();
        let mut req = vec![0u8; 4096];
        let _ = sock.read(&mut req).await.unwrap();
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nfrom-b-ok")
            .await
            .unwrap();
        let _ = sock.shutdown().await;
    });

    let (host_tr, guest_tr) = GuestTransport::duplex_pair(128 * 1024).unwrap();
    let _guard_a = host_tr.register_gateway_route("sess-gw-a", addr_a);
    let _guard_b = host_tr.register_gateway_route("sess-gw-b", addr_b);

    // 1. Session A streams full HTTP + SSE response without truncation.
    let gw_a = guest_tr.open_channel(ChannelKind::Gateway).await.unwrap();
    gw_a.send_message(Bytes::from_static(br#"{"session_id":"sess-gw-a"}"#))
        .await
        .unwrap();
    gw_a.send(Bytes::from_static(
        b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
    ))
    .await
    .unwrap();
    gw_a.finish().await.unwrap();

    let mut resp_a = Vec::new();
    while let Some(chunk) = gw_a.recv().await.unwrap() {
        resp_a.extend_from_slice(&chunk);
    }
    let resp_a_str = String::from_utf8(resp_a).unwrap();
    assert!(resp_a_str.contains("data: {\"chunk\":1}\n\n"));
    assert!(resp_a_str.contains("data: {\"chunk\":2}\n\n"));

    // 2. Concurrent Session B routes exclusively to listener_b on the same shared transport!
    let gw_b = guest_tr.open_channel(ChannelKind::Gateway).await.unwrap();
    gw_b.send_message(Bytes::from_static(br#"{"session_id":"sess-gw-b"}"#))
        .await
        .unwrap();
    gw_b.send(Bytes::from_static(
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    ))
    .await
    .unwrap();
    gw_b.finish().await.unwrap();

    let mut resp_b = Vec::new();
    while let Some(chunk) = gw_b.recv().await.unwrap() {
        resp_b.extend_from_slice(&chunk);
    }
    assert!(String::from_utf8(resp_b).unwrap().ends_with("from-b-ok"));

    // 3. Unregistered session_id is cancelled fail-closed!
    let gw_bad = guest_tr.open_channel(ChannelKind::Gateway).await.unwrap();
    gw_bad
        .send_message(Bytes::from_static(br#"{"session_id":"sess-unknown"}"#))
        .await
        .unwrap();
    let bad_res = tokio::time::timeout(Duration::from_secs(2), gw_bad.recv())
        .await
        .unwrap();
    assert!(
        bad_res.is_err() || matches!(bad_res, Ok(None)),
        "unregistered gateway session_id must be rejected fail-closed, got {bad_res:?}"
    );

    srv_a.await.unwrap();
    srv_b.await.unwrap();
    host_tr.close().await;
    guest_tr.close().await;
}

#[cfg(unix)]
#[tokio::test]
async fn hcs_open_transport_retries_transient_boot_error_and_fails_fast_on_non_transient() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let counter_file = tmp.path().join("attempts.txt");

    // Mock bridge script: on attempt 1 returns transient AF_HYPERV connect error;
    // on attempt 2 returns StreamReady and stays open briefly.
    let retry_script = tmp.path().join("mock-bridge-retry.py");
    fs::write(
        &retry_script,
        format!(
            r#"#!/usr/bin/env python3
import json, os, struct, sys, time
counter_path = {counter_path:?}
try:
    with open(counter_path, "r") as f:
        n = int(f.read().strip())
except FileNotFoundError:
    n = 0
n += 1
with open(counter_path, "w") as f:
    f.write(str(n))
hdr = sys.stdin.buffer.read(4)
if len(hdr) < 4:
    sys.exit(1)
length = struct.unpack(">I", hdr)[0]
_req = sys.stdin.buffer.read(length)
if n == 1:
    resp = {{"status": "error", "message": "AF_HYPERV connect(1122, port=5000) failed: WSAECONNREFUSED"}}
else:
    resp = {{"status": "stream_ready", "vm_id": "vm-retry", "runtime_id": "1122", "port": 5000, "service_guid": "00001388-facb-11e6-bd58-64006a7986d3"}}
payload = json.dumps(resp).encode("utf-8")
sys.stdout.buffer.write(struct.pack(">I", len(payload)) + payload)
sys.stdout.buffer.flush()
if n >= 2:
    time.sleep(0.5)
"#,
            counter_path = counter_file.display().to_string(),
        ),
    )
    .unwrap();
    let mut perms = fs::metadata(&retry_script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&retry_script, perms).unwrap();

    let backend = HcsBackend::new(HcsConfig {
        bridge_exe_path: Some(retry_script),
        mode_override: Some(HcsExecutionMode::Wsl2Bridge),
        connect_timeout_ms: 2_000,
        boot_wait_timeout_ms: 3_000,
        ..HcsConfig::default()
    });
    let handle = VmHandle {
        vm_id: "vm-retry".into(),
        account_key: "acct-retry".into(),
        backend_name: "hcs".into(),
        generation_id: "gen-1".into(),
        runtime_id: "1122".into(),
        control_endpoint: r"\\.\pipe\Berth\vmhost".into(),
        vsock_cid: None,
        vsock_port: 5000,
        pid: None,
        created_at_unix: 0,
    };

    let transport = backend
        .open_transport(&handle)
        .expect("transient AF_HYPERV connect error should retry and succeed on attempt 2");
    assert_eq!(fs::read_to_string(&counter_file).unwrap().trim(), "2");
    // R8 P1-03: Legacy StreamReady (omitting `features`) MUST fail closed so
    // truncated workflow sync is disabled when a pre-8.14.0 relay could strip it.
    transport.set_guest_capabilities(vec!["workflow-sync-truncated".to_string()]);
    assert!(
        !transport.supports_workflow_sync_truncated(),
        "legacy HCS StreamReady without workflow_sync_truncated feature MUST fail closed"
    );
    transport.close().await;

    // Modern StreamReady advertising `workflow_sync_truncated` enables end-to-end support.
    let modern_script = tmp.path().join("mock-bridge-modern-features.py");
    fs::write(
        &modern_script,
        r#"#!/usr/bin/env python3
import json, struct, sys, time
hdr = sys.stdin.buffer.read(4)
length = struct.unpack(">I", hdr)[0]
_req = sys.stdin.buffer.read(length)
resp = {
    "status": "stream_ready",
    "vm_id": "vm-retry",
    "runtime_id": "1122",
    "port": 5000,
    "service_guid": "00001388-facb-11e6-bd58-64006a7986d3",
    "features": ["warm_vm", "multi_session", "runtime_bound_shutdown", "workflow_sync_truncated"],
}
payload = json.dumps(resp).encode("utf-8")
sys.stdout.buffer.write(struct.pack(">I", len(payload)) + payload)
sys.stdout.buffer.flush()
time.sleep(0.3)
"#,
    )
    .unwrap();
    let mut mod_perms = fs::metadata(&modern_script).unwrap().permissions();
    mod_perms.set_mode(0o755);
    fs::set_permissions(&modern_script, mod_perms).unwrap();
    let modern_backend = HcsBackend::new(HcsConfig {
        bridge_exe_path: Some(modern_script),
        mode_override: Some(HcsExecutionMode::Wsl2Bridge),
        connect_timeout_ms: 2_000,
        boot_wait_timeout_ms: 3_000,
        ..HcsConfig::default()
    });
    let modern_tr = modern_backend
        .open_transport(&handle)
        .expect("modern StreamReady with features should open cleanly");
    assert!(
        !modern_tr.supports_workflow_sync_truncated(),
        "must still require guest capability even when relay advertises workflow_sync_truncated"
    );
    modern_tr.set_guest_capabilities(vec!["workflow-sync-truncated".to_string()]);
    assert!(
        modern_tr.supports_workflow_sync_truncated(),
        "modern HCS relay + modern guest MUST advertise workflow_sync_truncated"
    );
    assert!(
        modern_tr.supports_runtime_bound_shutdown(),
        "modern HCS StreamReady advertising runtime_bound_shutdown MUST bind true"
    );
    modern_tr.close().await;

    // R9 P1-05: Modern `Pong` (caching `runtime_bound_shutdown = true`) followed
    // by a legacy daemon taking over before `OpenHvSocket` (`StreamReady` omitting
    // `features`) MUST bind `supports_runtime_bound_shutdown() == false`, AND a
    // subsequent `preflight_shutdown_capability` MUST re-probe fresh (rejecting
    // the stale affirmative cache)!
    let switch_counter = tmp.path().join("switch_attempts.txt");
    let switch_script = tmp.path().join("mock-bridge-modern-to-legacy.py");
    fs::write(
        &switch_script,
        format!(
            r#"#!/usr/bin/env python3
import json, struct, sys, time
counter_path = {counter_path:?}
try:
    with open(counter_path, "r") as f:
        n = int(f.read().strip())
except FileNotFoundError:
    n = 0
n += 1
with open(counter_path, "w") as f:
    f.write(str(n))
hdr = sys.stdin.buffer.read(4)
length = struct.unpack(">I", hdr)[0]
req = json.loads(sys.stdin.buffer.read(length).decode("utf-8"))
if req.get("op") == "ping":
    feats = ["warm_vm", "multi_session", "runtime_bound_shutdown", "workflow_sync_truncated"] if n == 1 else ["warm_vm", "multi_session"]
    resp = {{"status": "pong", "nonce": req.get("nonce", ""), "owner_sid": "S-1-5-21-1", "caller_sid": "S-1-5-21-1", "pipe": r"\\.\pipe\Berth\vmhost", "auth_verified": True, "features": feats}}
else:
    resp = {{"status": "stream_ready", "vm_id": "vm-retry", "runtime_id": "1122", "port": 5000, "service_guid": "00001388-facb-11e6-bd58-64006a7986d3"}}
payload = json.dumps(resp).encode("utf-8")
sys.stdout.buffer.write(struct.pack(">I", len(payload)) + payload)
sys.stdout.buffer.flush()
if req.get("op") != "ping":
    time.sleep(0.3)
"#,
            counter_path = switch_counter.display().to_string(),
        ),
    )
    .unwrap();
    let mut sw_perms = fs::metadata(&switch_script).unwrap().permissions();
    sw_perms.set_mode(0o755);
    fs::set_permissions(&switch_script, sw_perms).unwrap();
    let switch_backend = HcsBackend::new(HcsConfig {
        bridge_exe_path: Some(switch_script),
        mode_override: Some(HcsExecutionMode::Wsl2Bridge),
        connect_timeout_ms: 2_000,
        boot_wait_timeout_ms: 3_000,
        ..HcsConfig::default()
    });
    // Populate affirmative cache via attempt 1 (modern Pong).
    assert!(switch_backend.supports_persistent_warm_vm());
    // Attempt 2: OpenHvSocket hits legacy daemon -> StreamReady omits features!
    let legacy_tr = switch_backend
        .open_transport(&handle)
        .expect("open_transport against legacy StreamReady should succeed");
    assert!(
        !legacy_tr.supports_runtime_bound_shutdown(),
        "R9 P1-05: legacy StreamReady MUST override stale Pong cache and withhold shutdown authorization"
    );
    legacy_tr.close().await;
    // Attempt 3: preflight_shutdown_capability MUST re-probe fresh (rejecting stale cache)!
    let preflight_err = switch_backend
        .preflight_shutdown_capability(&handle, false)
        .expect_err(
            "R9 P1-05: fresh preflight must reject legacy daemon despite recent modern Pong cache",
        );
    assert!(
        preflight_err.to_string().contains("runtime_bound_shutdown"),
        "unexpected preflight error: {preflight_err}"
    );

    // Non-transient error ("unknown VM") MUST NOT retry!
    let fatal_counter = tmp.path().join("fatal_attempts.txt");
    let fatal_script = tmp.path().join("mock-bridge-fatal.py");
    fs::write(
        &fatal_script,
        format!(
            r#"#!/usr/bin/env python3
import json, struct, sys
counter_path = {counter_path:?}
try:
    with open(counter_path, "r") as f:
        n = int(f.read().strip())
except FileNotFoundError:
    n = 0
n += 1
with open(counter_path, "w") as f:
    f.write(str(n))
hdr = sys.stdin.buffer.read(4)
length = struct.unpack(">I", hdr)[0]
_req = sys.stdin.buffer.read(length)
resp = {{"status": "error", "message": "unknown VM 'vm-missing'"}}
payload = json.dumps(resp).encode("utf-8")
sys.stdout.buffer.write(struct.pack(">I", len(payload)) + payload)
sys.stdout.buffer.flush()
"#,
            counter_path = fatal_counter.display().to_string(),
        ),
    )
    .unwrap();
    let mut fperms = fs::metadata(&fatal_script).unwrap().permissions();
    fperms.set_mode(0o755);
    fs::set_permissions(&fatal_script, fperms).unwrap();

    let fatal_backend = HcsBackend::new(HcsConfig {
        bridge_exe_path: Some(fatal_script),
        mode_override: Some(HcsExecutionMode::Wsl2Bridge),
        connect_timeout_ms: 2_000,
        boot_wait_timeout_ms: 3_000,
        ..HcsConfig::default()
    });
    let err = fatal_backend.open_transport(&handle).unwrap_err();
    assert!(matches!(err, VmError::Backend { backend: "hcs", .. }));
    assert_eq!(
        fs::read_to_string(&fatal_counter).unwrap().trim(),
        "1",
        "non-transient OpenHvSocket error must fail immediately without retrying"
    );

    // Round 9 P2-1: OpenHvSocket MUST send `expected_runtime_id`, reject mismatched
    // `StreamReady.runtime_id`, and map daemon `runtime_id mismatch` errors to LockConflict!
    let mismatch_req_file = tmp.path().join("seen_req.json");
    let mismatch_script = tmp.path().join("mock-bridge-mismatch.py");
    fs::write(
        &mismatch_script,
        format!(
            r#"#!/usr/bin/env python3
import json, struct, sys
hdr = sys.stdin.buffer.read(4)
length = struct.unpack(">I", hdr)[0]
req = json.loads(sys.stdin.buffer.read(length).decode("utf-8"))
with open({req_path:?}, "w") as f:
    json.dump(req, f)
resp = {{"status": "stream_ready", "vm_id": "vm-retry", "runtime_id": "9999-replaced", "port": 5000, "service_guid": "00001388-facb-11e6-bd58-64006a7986d3"}}
payload = json.dumps(resp).encode("utf-8")
sys.stdout.buffer.write(struct.pack(">I", len(payload)) + payload)
sys.stdout.buffer.flush()
"#,
            req_path = mismatch_req_file.display().to_string(),
        ),
    )
    .unwrap();
    let mut mperms = fs::metadata(&mismatch_script).unwrap().permissions();
    mperms.set_mode(0o755);
    fs::set_permissions(&mismatch_script, mperms).unwrap();

    let mismatch_backend = HcsBackend::new(HcsConfig {
        bridge_exe_path: Some(mismatch_script),
        mode_override: Some(HcsExecutionMode::Wsl2Bridge),
        connect_timeout_ms: 2_000,
        boot_wait_timeout_ms: 3_000,
        ..HcsConfig::default()
    });
    let mismatch_err = mismatch_backend.open_transport(&handle).unwrap_err();
    assert!(
        matches!(mismatch_err, VmError::LockConflict(_)),
        "mismatched StreamReady runtime_id MUST fail closed with LockConflict: {mismatch_err:?}"
    );
    let seen_req: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&mismatch_req_file).unwrap()).unwrap();
    assert_eq!(
        seen_req.get("expected_runtime_id").and_then(|v| v.as_str()),
        Some("1122"),
        "OpenHvSocket MUST transmit handle.runtime_id as expected_runtime_id"
    );

    let daemon_reject_script = tmp.path().join("mock-bridge-daemon-reject.py");
    fs::write(
        &daemon_reject_script,
        r#"#!/usr/bin/env python3
import json, struct, sys
hdr = sys.stdin.buffer.read(4)
length = struct.unpack(">I", hdr)[0]
_req = sys.stdin.buffer.read(length)
resp = {"status": "error", "message": "VM 'vm-retry' runtime_id mismatch (expected '1122', live '9999'); refusing to attach to replaced VM"}
payload = json.dumps(resp).encode("utf-8")
sys.stdout.buffer.write(struct.pack(">I", len(payload)) + payload)
sys.stdout.buffer.flush()
"#,
    )
    .unwrap();
    let mut rperms = fs::metadata(&daemon_reject_script).unwrap().permissions();
    rperms.set_mode(0o755);
    fs::set_permissions(&daemon_reject_script, rperms).unwrap();

    let reject_backend = HcsBackend::new(HcsConfig {
        bridge_exe_path: Some(daemon_reject_script),
        mode_override: Some(HcsExecutionMode::Wsl2Bridge),
        connect_timeout_ms: 2_000,
        boot_wait_timeout_ms: 3_000,
        ..HcsConfig::default()
    });
    let reject_err = reject_backend.open_transport(&handle).unwrap_err();
    assert!(
        matches!(reject_err, VmError::LockConflict(_)),
        "daemon runtime_id mismatch MUST map to LockConflict: {reject_err:?}"
    );
}

// =========================================================================
// 11. Wave 1.6 & Wave 3.1: Cmdline Neutrality, Signed Image Downloader,
//     WSL2 Profile Resolution, and Windows VHDX RO ACL Auto-Apply
// =========================================================================

#[test]
fn verity_kernel_cmdline_omitted_without_initrd_and_emitted_with_initrd() {
    let mut spec = sample_spec(
        Path::new("/mnt/c/Berth"),
        "acct-cmdline",
        "vm-cmdline",
        Duration::from_secs(60),
    );
    spec.layers.kernel_cmdline = String::new();
    spec.layers.base_layer_path = PathBuf::from("/mnt/c/Berth/base.vhdx");
    spec.layers.agents_layer_path = PathBuf::from("/mnt/c/Berth/agents.vhdx");
    spec.layers.home_disk_path = PathBuf::from("/mnt/c/Berth/home.vhdx");
    spec.layers.base_verity_path = None;
    spec.layers.agents_verity_path = None;

    let expected_base = format!("sys.base_verity={}", "a".repeat(64));
    let expected_agents = format!("sys.agents_verity={}", "b".repeat(64));

    // Case 1: initrd_path == None -> direct-to-EROFS boot keeps /proc/cmdline completely clean!
    spec.layers.initrd_path = None;
    let direct_no_initrd = build_verity_kernel_cmdline(
        &spec.layers,
        "console=hvc0 quiet root=/dev/sda rootfstype=erofs ro init=/sbin/init",
    );
    assert!(
        !direct_no_initrd.contains("sys.base_verity="),
        "initrd_path: None must omit sys.base_verity=, got: {direct_no_initrd}"
    );
    assert!(
        !direct_no_initrd.contains("sys.agents_verity="),
        "initrd_path: None must omit sys.agents_verity=, got: {direct_no_initrd}"
    );
    assert_eq!(
        direct_no_initrd,
        "console=hvc0 quiet root=/dev/sda rootfstype=erofs ro init=/sbin/init"
    );

    let fc_no_initrd = build_firecracker_plan(&spec).unwrap();
    assert!(
        !fc_no_initrd
            .boot_source
            .boot_args
            .contains("sys.base_verity=")
    );
    assert!(
        !fc_no_initrd
            .boot_source
            .boot_args
            .contains("sys.agents_verity=")
    );

    let hcs_no_initrd =
        build_hcs_vm_spec(&spec, "berth-vmhost", DEFAULT_HCS_HVSOCKET_SDDL).unwrap();
    assert!(!hcs_no_initrd.kernel_cmd_line.contains("sys.base_verity="));
    assert!(!hcs_no_initrd.kernel_cmd_line.contains("sys.agents_verity="));

    let vz_no_initrd = build_apple_vz_spec(&spec).unwrap();
    assert!(!vz_no_initrd.kernel_cmdline.contains("sys.base_verity="));
    assert!(!vz_no_initrd.kernel_cmdline.contains("sys.agents_verity="));

    // Case 2: initrd_path == Some(...) -> both verity hashes are emitted across all 3 backends!
    spec.layers.initrd_path = Some(PathBuf::from("/mnt/c/Berth/initrd.img"));
    let direct_with_initrd = build_verity_kernel_cmdline(
        &spec.layers,
        "console=hvc0 quiet root=/dev/sda rootfstype=erofs ro init=/sbin/init",
    );
    assert!(direct_with_initrd.contains(&expected_base));
    assert!(direct_with_initrd.contains(&expected_agents));

    let fc_with_initrd = build_firecracker_plan(&spec).unwrap();
    assert!(
        fc_with_initrd
            .boot_source
            .boot_args
            .contains(&expected_base)
    );
    assert!(
        fc_with_initrd
            .boot_source
            .boot_args
            .contains(&expected_agents)
    );

    let hcs_with_initrd =
        build_hcs_vm_spec(&spec, "berth-vmhost", DEFAULT_HCS_HVSOCKET_SDDL).unwrap();
    assert!(hcs_with_initrd.kernel_cmd_line.contains(&expected_base));
    assert!(hcs_with_initrd.kernel_cmd_line.contains(&expected_agents));

    let vz_with_initrd = build_apple_vz_spec(&spec).unwrap();
    assert!(vz_with_initrd.kernel_cmdline.contains(&expected_base));
    assert!(vz_with_initrd.kernel_cmdline.contains(&expected_agents));
}

#[derive(Clone)]
struct MockHttpRoute {
    status: u16,
    content_length_override: Option<u64>,
    chunked: bool,
    body: Vec<u8>,
}

impl MockHttpRoute {
    fn ok(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            content_length_override: None,
            chunked: false,
            body,
        }
    }

    fn chunked_ok(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            content_length_override: None,
            chunked: true,
            body,
        }
    }
}

struct MockReleaseServer {
    base_url: String,
    routes: Arc<std::sync::Mutex<std::collections::HashMap<String, MockHttpRoute>>>,
    requests: Arc<std::sync::Mutex<Vec<String>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockReleaseServer {
    fn start() -> Self {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock server");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let routes: Arc<std::sync::Mutex<std::collections::HashMap<String, MockHttpRoute>>> =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let requests: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let routes_bg = Arc::clone(&routes);
        let requests_bg = Arc::clone(&requests);
        let stop_bg = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut br = BufReader::new(stream.try_clone().unwrap());
                        let mut req_line = String::new();
                        if br.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        loop {
                            let mut hdr = String::new();
                            if br.read_line(&mut hdr).unwrap_or(0) == 0
                                || hdr == "\r\n"
                                || hdr == "\n"
                            {
                                break;
                            }
                        }
                        let path = req_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/")
                            .to_string();
                        requests_bg.lock().unwrap().push(path.clone());
                        let route = routes_bg.lock().unwrap().get(&path).cloned();
                        match route {
                            Some(r) => {
                                if r.chunked {
                                    let hdr = format!(
                                        "HTTP/1.1 {} OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                                        r.status
                                    );
                                    let _ = stream.write_all(hdr.as_bytes());
                                    for chunk in r.body.chunks(8192) {
                                        let prefix = format!("{:x}\r\n", chunk.len());
                                        if stream.write_all(prefix.as_bytes()).is_err()
                                            || stream.write_all(chunk).is_err()
                                            || stream.write_all(b"\r\n").is_err()
                                        {
                                            break;
                                        }
                                    }
                                    let _ = stream.write_all(b"0\r\n\r\n");
                                } else {
                                    let cl =
                                        r.content_length_override.unwrap_or(r.body.len() as u64);
                                    let hdr = format!(
                                        "HTTP/1.1 {} OK\r\nContent-Length: {cl}\r\nConnection: close\r\n\r\n",
                                        r.status
                                    );
                                    if stream.write_all(hdr.as_bytes()).is_ok() {
                                        let _ = stream.write_all(&r.body);
                                    }
                                }
                                let _ = stream.flush();
                            }
                            None => {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
                                );
                                let _ = stream.flush();
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url: format!("http://127.0.0.1:{}", addr.port()),
            routes,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn set_route(&self, path: impl Into<String>, route: MockHttpRoute) {
        self.routes.lock().unwrap().insert(path.into(), route);
    }

    fn take_requests(&self) -> Vec<String> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

impl Drop for MockReleaseServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct OpenSslTestKeypair {
    priv_pem: PathBuf,
    pubkey: Ed25519PublicKey,
}

impl OpenSslTestKeypair {
    fn generate(dir: &Path, label: &str) -> Self {
        let priv_pem = dir.join(format!("{label}-priv.pem"));
        let pub_pem = dir.join(format!("{label}-pub.pem"));
        assert!(
            std::process::Command::new("openssl")
                .args(["genpkey", "-algorithm", "ED25519", "-out"])
                .arg(&priv_pem)
                .status()
                .expect("openssl must be available for Ed25519 signing tests")
                .success()
        );
        assert!(
            std::process::Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(&priv_pem)
                .args(["-pubout", "-out"])
                .arg(&pub_pem)
                .status()
                .unwrap()
                .success()
        );
        let pubkey = Ed25519PublicKey::load_file(&pub_pem).unwrap();
        Self { priv_pem, pubkey }
    }

    fn sign(&self, dir: &Path, manifest: &mut GenerationManifest) {
        let msg_file = dir.join(format!("msg-{}.bin", uuid::Uuid::new_v4()));
        let sig_file = dir.join(format!("sig-{}.bin", uuid::Uuid::new_v4()));
        fs::write(&msg_file, manifest.canonical_payload_bytes().unwrap()).unwrap();
        assert!(
            std::process::Command::new("openssl")
                .args(["pkeyutl", "-sign", "-inkey"])
                .arg(&self.priv_pem)
                .args(["-rawin", "-in"])
                .arg(&msg_file)
                .args(["-out"])
                .arg(&sig_file)
                .status()
                .unwrap()
                .success()
        );
        manifest.signature_ed25519_b64 = BASE64.encode(fs::read(&sig_file).unwrap());
    }
}

fn serve_signed_generation(
    server: &MockReleaseServer,
    arch: &str,
    stage_dir: &Path,
    manifest: &GenerationManifest,
) {
    let manifest_json = serde_json::to_vec_pretty(manifest).unwrap();
    server.set_route(
        format!("/{arch}/manifest.json"),
        MockHttpRoute::ok(manifest_json),
    );
    for art in manifest.declared_artifacts() {
        let bytes = fs::read(stage_dir.join(&art.filename)).unwrap();
        server.set_route(
            format!("/{arch}/{}", art.filename),
            MockHttpRoute::ok(bytes),
        );
    }
}

#[test]
fn downloader_default_pubkey_and_independent_release_url_enforcement() {
    assert_eq!(
        DEFAULT_VM_IMAGE_RELEASE_URL,
        "https://berth.itachi.fans/vm-images"
    );
    let compiled_pk = default_vm_image_signing_pubkey()
        .expect("compiled-in DEFAULT_VM_IMAGE_SIGNING_PUBKEY_PEM must parse cleanly");
    assert_eq!(
        Ed25519PublicKey::from_spki_pem(DEFAULT_VM_IMAGE_SIGNING_PUBKEY_PEM).unwrap(),
        compiled_pk
    );
    assert_eq!(resolve_release_base_url(None), DEFAULT_VM_IMAGE_RELEASE_URL);
    assert_eq!(
        resolve_release_base_url(Some("   ")),
        DEFAULT_VM_IMAGE_RELEASE_URL
    );
    assert_eq!(
        resolve_release_base_url(Some("https://mirror.example.com/vm-images/")),
        "https://mirror.example.com/vm-images"
    );

    // Custom release URL signed with a DIFFERENT key MUST fail closed when verified
    // against the compiled-in DEFAULT_VM_IMAGE_SIGNING_PUBKEY_PEM (zero artifacts downloaded!).
    let tmp = TempDir::new().unwrap();
    let other_kp = OpenSslTestKeypair::generate(tmp.path(), "untrusted-mirror");
    let stage = tmp.path().join("stage");
    let mut manifest = create_test_generation(&stage, "gen-mirror-1", true);
    other_kp.sign(tmp.path(), &mut manifest);

    let server = MockReleaseServer::start();
    serve_signed_generation(&server, "x86_64", &stage, &manifest);

    let store = ImageStore::open(tmp.path().join("store"));
    let err =
        download_and_publish_generation(&store, &server.base_url, &compiled_pk, "x86_64", false)
            .unwrap_err();
    assert!(
        matches!(err, VmError::VerificationFailed(_)),
        "expected VerificationFailed when mirror is signed with wrong key, got: {err:?}"
    );
    assert_eq!(
        server.take_requests(),
        vec!["/x86_64/manifest.json".to_string()],
        "must reject invalid signature BEFORE downloading any artifact"
    );
    assert!(store.read_active().unwrap().is_none());
}

#[test]
fn downloader_signed_publish_idempotent_and_incremental_artifact_reuse() {
    let tmp = TempDir::new().unwrap();
    let kp = OpenSslTestKeypair::generate(tmp.path(), "release");
    let store = ImageStore::open(tmp.path().join("store"));
    let server = MockReleaseServer::start();

    // 1. Download & publish gen-100 with separate verity + VHDX artifacts.
    let stage1 = tmp.path().join("stage-100");
    let mut m1 = create_test_generation(&stage1, "gen-100", true);
    m1.created_at = "2026-12-24T01:00:00Z".to_string();
    kp.sign(tmp.path(), &mut m1);
    serve_signed_generation(&server, "x86_64", &stage1, &m1);

    let res1 =
        download_and_publish_generation(&store, &server.base_url, &kp.pubkey, "x86_64", false)
            .expect("signed generation download & publish must succeed");
    assert!(!res1.already_up_to_date);
    assert!(res1.reused_artifacts.is_empty());
    assert_eq!(res1.downloaded_artifacts.len(), 7);
    assert_eq!(res1.active_state.active, "gen-100");
    assert_eq!(res1.active_state.previous, None);
    assert!(store.verify_generation("gen-100", Some(&kp.pubkey)).is_ok());

    // Staging directory must be cleaned up after publish.
    let leftover_stages: Vec<_> = fs::read_dir(store.root())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".download-stage-")
        })
        .collect();
    assert!(
        leftover_stages.is_empty(),
        "staging dirs must be cleaned up after publish: {leftover_stages:?}"
    );
    let _ = server.take_requests();

    // 2. Re-running against the exact same already-active generation short-circuits cleanly
    //    with ZERO artifact downloads.
    let res1_again =
        download_and_publish_generation(&store, &server.base_url, &kp.pubkey, "x86_64", false)
            .unwrap();
    assert!(res1_again.already_up_to_date);
    assert_eq!(res1_again.active_state.active, "gen-100");
    assert_eq!(
        server.take_requests(),
        vec!["/x86_64/manifest.json".to_string()],
        "already-up-to-date generation must not re-download any artifacts"
    );

    // 3. Publish gen-200 where `agents.erofs`, `agents.verity`, and `agents.vhdx` are IDENTICAL
    //    to gen-100 while `vmlinux` and `base.*` changed -> proves incremental local reuse!
    let stage2 = tmp.path().join("stage-200");
    let mut m2 = create_test_generation(&stage2, "gen-200", true);
    m2.created_at = "2026-12-24T02:00:00Z".to_string();
    // Copy exact agents artifacts from stage1 into stage2 and mirror their metadata into m2.
    for fname in ["agents.erofs", "agents.verity", "agents.vhdx"] {
        fs::copy(stage1.join(fname), stage2.join(fname)).unwrap();
    }
    m2.agents_layer = m1.agents_layer.clone();
    kp.sign(tmp.path(), &mut m2);
    serve_signed_generation(&server, "x86_64", &stage2, &m2);

    let res2 =
        download_and_publish_generation(&store, &server.base_url, &kp.pubkey, "x86_64", false)
            .expect("incremental update must succeed");
    assert!(!res2.already_up_to_date);
    assert_eq!(res2.active_state.active, "gen-200");
    assert_eq!(res2.active_state.previous.as_deref(), Some("gen-100"));
    assert_eq!(
        res2.reused_artifacts,
        vec![
            "agents.erofs".to_string(),
            "agents.verity".to_string(),
            "agents.vhdx".to_string()
        ]
    );
    assert!(
        !res2
            .downloaded_artifacts
            .contains(&"agents.erofs".to_string())
    );
    assert!(
        !res2
            .downloaded_artifacts
            .contains(&"agents.verity".to_string())
    );
    assert!(
        !res2
            .downloaded_artifacts
            .contains(&"agents.vhdx".to_string())
    );

    let reqs = server.take_requests();
    for reused in [
        "/x86_64/agents.erofs",
        "/x86_64/agents.verity",
        "/x86_64/agents.vhdx",
    ] {
        assert!(
            !reqs.iter().any(|r| r == reused),
            "unchanged artifact {reused} must be reused locally with ZERO HTTP GETs, got: {reqs:?}"
        );
    }
    assert!(reqs.iter().any(|r| r == "/x86_64/vmlinux"));
    assert!(reqs.iter().any(|r| r == "/x86_64/base.erofs"));
    assert!(store.verify_generation("gen-200", Some(&kp.pubkey)).is_ok());
}

#[test]
fn downloader_rejects_tampered_manifest_tampered_artifact_oversized_and_rollback() {
    let tmp = TempDir::new().unwrap();
    let kp = OpenSslTestKeypair::generate(tmp.path(), "sec");
    let store = ImageStore::open(tmp.path().join("store"));
    let server = MockReleaseServer::start();

    let stage_good = tmp.path().join("stage-good");
    let mut m_good = create_test_generation(&stage_good, "gen-good", false);
    m_good.created_at = "2026-12-24T12:00:00Z".to_string();
    kp.sign(tmp.path(), &mut m_good);

    // 1. Tampered manifest signature MUST fail closed BEFORE downloading any artifact!
    let mut m_tampered = m_good.clone();
    m_tampered.generation_id = "gen-tampered".to_string(); // modified after signing
    serve_signed_generation(&server, "x86_64", &stage_good, &m_tampered);
    let err =
        download_and_publish_generation(&store, &server.base_url, &kp.pubkey, "x86_64", false)
            .unwrap_err();
    assert!(matches!(err, VmError::VerificationFailed(_)));
    assert_eq!(
        server.take_requests(),
        vec!["/x86_64/manifest.json".to_string()],
        "tampered manifest must fail before any artifact GET"
    );

    // 2. Oversized manifest (> 1 MiB) rejected fail-closed (both Content-Length and chunked).
    server.set_route(
        "/x86_64/manifest.json",
        MockHttpRoute {
            status: 200,
            content_length_override: Some((MAX_MANIFEST_BYTES + 1) as u64),
            chunked: false,
            body: Vec::new(),
        },
    );
    let err_cl =
        download_and_publish_generation(&store, &server.base_url, &kp.pubkey, "x86_64", false)
            .unwrap_err();
    assert!(matches!(err_cl, VmError::VerificationFailed(_)));
    let _ = server.take_requests();

    server.set_route(
        "/x86_64/manifest.json",
        MockHttpRoute::chunked_ok(vec![b' '; MAX_MANIFEST_BYTES + 4096]),
    );
    let err_chunked =
        download_and_publish_generation(&store, &server.base_url, &kp.pubkey, "x86_64", false)
            .unwrap_err();
    assert!(matches!(err_chunked, VmError::VerificationFailed(_)));
    let _ = server.take_requests();

    // 3. Tampered artifact SHA-256 rejected fail-closed and staging cleaned up.
    serve_signed_generation(&server, "x86_64", &stage_good, &m_good);
    let mut bad_base = fs::read(stage_good.join("base.erofs")).unwrap();
    bad_base[0] ^= 0xff;
    server.set_route("/x86_64/base.erofs", MockHttpRoute::ok(bad_base));
    let err_sha =
        download_and_publish_generation(&store, &server.base_url, &kp.pubkey, "x86_64", false)
            .unwrap_err();
    assert!(
        matches!(err_sha, VmError::VerificationFailed(ref msg) if msg.contains("sha256 mismatch")),
        "expected sha256 mismatch error, got: {err_sha:?}"
    );
    assert!(store.read_active().unwrap().is_none());
    let _ = server.take_requests();

    // 4. Oversized artifact (> declared size_bytes) rejected fail-closed (chunked stream).
    serve_signed_generation(&server, "x86_64", &stage_good, &m_good);
    let mut huge_kernel = fs::read(stage_good.join("vmlinux")).unwrap();
    huge_kernel.extend_from_slice(&[0xAB; 128]);
    server.set_route("/x86_64/vmlinux", MockHttpRoute::chunked_ok(huge_kernel));
    let err_art_big =
        download_and_publish_generation(&store, &server.base_url, &kp.pubkey, "x86_64", false)
            .unwrap_err();
    assert!(matches!(err_art_big, VmError::VerificationFailed(_)));
    let _ = server.take_requests();

    // 5. Publish valid newer generation `gen-good` (12:00Z).
    serve_signed_generation(&server, "x86_64", &stage_good, &m_good);
    let opts = DownloadOptions {
        progress_to_stderr: false,
        use_env_proxy: false,
        ..DownloadOptions::default()
    };
    let res_good = download_and_publish_generation_with_options(
        &store,
        &server.base_url,
        &kp.pubkey,
        "x86_64",
        false,
        &opts,
    )
    .unwrap();
    assert_eq!(res_good.active_state.active, "gen-good");
    let _ = server.take_requests();

    // 6. Rollback protection: older signed generation (08:00Z) rejected unless allow_downgrade = true!
    let stage_old = tmp.path().join("stage-old");
    let mut m_old = create_test_generation(&stage_old, "gen-old", false);
    m_old.created_at = "2026-12-24T08:00:00Z".to_string();
    kp.sign(tmp.path(), &mut m_old);
    serve_signed_generation(&server, "x86_64", &stage_old, &m_old);

    let err_rb =
        download_and_publish_generation(&store, &server.base_url, &kp.pubkey, "x86_64", false)
            .unwrap_err();
    assert!(
        matches!(err_rb, VmError::VerificationFailed(ref msg) if msg.contains("rollback protection")),
        "expected rollback protection error, got: {err_rb:?}"
    );
    assert_eq!(
        server.take_requests(),
        vec!["/x86_64/manifest.json".to_string()],
        "rollback-rejected manifest must not download any artifacts"
    );
    assert_eq!(store.read_active().unwrap().unwrap().active, "gen-good");

    // With allow_downgrade = true, older signed generation is explicitly permitted.
    let res_down =
        download_and_publish_generation(&store, &server.base_url, &kp.pubkey, "x86_64", true)
            .expect("allow_downgrade = true must allow signed older generation");
    assert_eq!(res_down.active_state.active, "gen-old");
    assert_eq!(res_down.active_state.previous.as_deref(), Some("gen-good"));
}

#[test]
fn wsl2_profile_path_conversion_live_store_resolution_and_vhdx_ro_acls() {
    // 1. Windows UserProfile -> WSL2 /mnt/<drive>/... conversion.
    assert_eq!(
        windows_path_to_wsl_mnt(r"C:\Users\Alice"),
        Some(PathBuf::from("/mnt/c/Users/Alice"))
    );
    assert_eq!(
        windows_path_to_wsl_mnt("D:\\Profiles\\Alice Smith\r\n"),
        Some(PathBuf::from("/mnt/d/Profiles/Alice Smith"))
    );
    assert_eq!(
        windows_path_to_wsl_mnt("\u{feff}E:/Users/Dev/"),
        Some(PathBuf::from("/mnt/e/Users/Dev"))
    );
    assert_eq!(windows_path_to_wsl_mnt(""), None);
    assert_eq!(windows_path_to_wsl_mnt(r"\\server\share\Users\Alice"), None);
    assert_eq!(windows_path_to_wsl_mnt(r"Users\Alice"), None);
    assert_eq!(windows_path_to_wsl_mnt(r"C:\Users\..\Windows"), None);

    // 2. Live VM store dir resolution keeps unit-test temp dirs isolated while auto-resolving
    //    WSL2 Windows user profiles for real default CLI invocations.
    let home = PathBuf::from("/home/alice");
    let default_state = home.join(".local/state/berth");
    let win_profile = PathBuf::from("/mnt/d/Users/AliceWin");
    let empty_env = |_: &str| None;

    // WSL2 default home -> Windows profile store
    assert_eq!(
        crate::berth::resolve_live_vm_store_dir_with(
            &default_state,
            None,
            true,
            Some(&home),
            empty_env,
            || Some(win_profile.clone()),
        ),
        PathBuf::from("/mnt/d/Users/AliceWin/.local/state/berth/vm/images")
    );
    // Explicit --store-dir wins
    assert_eq!(
        crate::berth::resolve_live_vm_store_dir_with(
            &default_state,
            Some(Path::new("/mnt/e/custom")),
            true,
            Some(&home),
            empty_env,
            || panic!("must not query WSL profile when --store-dir is explicit"),
        ),
        PathBuf::from("/mnt/e/custom")
    );
    // BERTH_VM_STORE_DIR wins
    assert_eq!(
        crate::berth::resolve_live_vm_store_dir_with(
            &default_state,
            None,
            true,
            Some(&home),
            |k| (k == "BERTH_VM_STORE_DIR").then(|| "/mnt/c/override".to_string()),
            || panic!("must not query WSL profile when BERTH_VM_STORE_DIR is set"),
        ),
        PathBuf::from("/mnt/c/override")
    );
    // Test temp dir under /tmp stays isolated
    let tmp = TempDir::new().unwrap();
    assert_eq!(
        crate::berth::resolve_live_vm_store_dir_with(
            tmp.path(),
            None,
            true,
            Some(&home),
            empty_env,
            || panic!("must not query WSL profile for temp state_dir"),
        ),
        tmp.path().join("vm/images")
    );
    // XDG_STATE_HOME override stays isolated
    assert_eq!(
        crate::berth::resolve_live_vm_store_dir_with(
            &default_state,
            None,
            true,
            Some(&home),
            |k| (k == "XDG_STATE_HOME").then(|| "/home/alice/.local/state".to_string()),
            || panic!("must not query WSL profile when XDG_STATE_HOME is explicitly set"),
        ),
        default_state.join("vm/images")
    );
    // Native Linux (non-WSL2) uses state_dir/vm/images
    assert_eq!(
        crate::berth::resolve_live_vm_store_dir_with(
            &default_state,
            None,
            false,
            Some(&home),
            empty_env,
            || Some(win_profile.clone()),
        ),
        default_state.join("vm/images")
    );

    // 3. VHDX RO ACL auto-apply & fail-closed verification.
    let stage_vhdx = tmp.path().join("stage-vhdx");
    let manifest_vhdx = create_test_generation(&stage_vhdx, "gen-vhdx", true);
    assert_eq!(
        collect_manifest_vhdx_paths(&stage_vhdx, &manifest_vhdx).len(),
        2
    );

    // Unsupported host (native Linux/macOS): clean no-op
    let noop = apply_hcs_vhdx_ro_acls(
        &stage_vhdx,
        &manifest_vhdx,
        None,
        HcsExecutionMode::Unsupported,
    )
    .unwrap();
    assert!(!noop.vhdx_acls_applied);
    assert!(noop.warning.is_none());

    // Missing berth-vmhost.exe on WSL2: returns vhdx_acls_applied=false + clear warning
    let missing_bin = apply_hcs_vhdx_ro_acls(
        &stage_vhdx,
        &manifest_vhdx,
        None,
        HcsExecutionMode::Wsl2Bridge,
    )
    .unwrap();
    assert!(!missing_bin.vhdx_acls_applied);
    assert!(
        missing_bin
            .warning
            .as_deref()
            .is_some_and(|w| w.contains("berth-vmhost.exe"))
    );

    // Mock berth-vmhost.exe on Unix verifying exact flags, compliance audit, and fail-closed errors
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // Non-Windows Linux path fails closed when vmhost_bin IS present
        let ok_script = tmp.path().join("mock-vmhost-ok.sh");
        let log_file = tmp.path().join("vmhost-calls.log");
        fs::write(
            &ok_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf '%s\\n' '{{\"ok\":true,\"acl_compliant\":true}}'\n",
                log_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&ok_script, fs::Permissions::from_mode(0o755)).unwrap();

        let non_win_err = apply_hcs_vhdx_ro_acls(
            &stage_vhdx,
            &manifest_vhdx,
            Some(&ok_script),
            HcsExecutionMode::Wsl2Bridge,
        )
        .unwrap_err();
        assert!(matches!(non_win_err, VmError::InvalidConfig(_)));

        // Simulated /mnt/c/... Windows path succeeds and passes exact --apply-disk-acl --path <WIN> --read-only
        let fake_win_gen =
            PathBuf::from("/mnt/c/Users/Test/.local/state/berth/vm/images/generations/gen-vhdx");
        let applied = apply_hcs_vhdx_ro_acls(
            &fake_win_gen,
            &manifest_vhdx,
            Some(&ok_script),
            HcsExecutionMode::Wsl2Bridge,
        )
        .unwrap();
        assert!(applied.vhdx_acls_applied);
        assert_eq!(applied.files.len(), 2);
        assert!(applied.warning.is_none());
        let logged = fs::read_to_string(&log_file).unwrap();
        assert!(logged.contains(
            r"--apply-disk-acl --path C:\Users\Test\.local\state\berth\vm\images\generations\gen-vhdx\base.vhdx --read-only"
        ));
        assert!(logged.contains(
            r"--apply-disk-acl --path C:\Users\Test\.local\state\berth\vm\images\generations\gen-vhdx\agents.vhdx --read-only"
        ));

        // Failing exit code fails closed
        let fail_script = tmp.path().join("mock-vmhost-fail.sh");
        fs::write(
            &fail_script,
            "#!/bin/sh\necho 'access denied' >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fail_script, fs::Permissions::from_mode(0o755)).unwrap();
        let err_exit = apply_hcs_vhdx_ro_acls(
            &fake_win_gen,
            &manifest_vhdx,
            Some(&fail_script),
            HcsExecutionMode::Wsl2Bridge,
        )
        .unwrap_err();
        assert!(matches!(err_exit, VmError::Backend { backend: "hcs", .. }));

        // Non-compliant JSON audit fails closed
        let non_compliant_script = tmp.path().join("mock-vmhost-noncompliant.sh");
        fs::write(
            &non_compliant_script,
            "#!/bin/sh\necho '{\"ok\":true,\"acl_compliant\":false}'\n",
        )
        .unwrap();
        fs::set_permissions(&non_compliant_script, fs::Permissions::from_mode(0o755)).unwrap();
        let err_nc = apply_hcs_vhdx_ro_acls(
            &fake_win_gen,
            &manifest_vhdx,
            Some(&non_compliant_script),
            HcsExecutionMode::Wsl2Bridge,
        )
        .unwrap_err();
        assert!(matches!(err_nc, VmError::VerificationFailed(_)));

        // Malformed / non-JSON stdout fails closed
        let malformed_script = tmp.path().join("mock-vmhost-malformed.sh");
        fs::write(&malformed_script, "#!/bin/sh\necho 'not valid json'\n").unwrap();
        fs::set_permissions(&malformed_script, fs::Permissions::from_mode(0o755)).unwrap();
        let err_bad_json = apply_hcs_vhdx_ro_acls(
            &fake_win_gen,
            &manifest_vhdx,
            Some(&malformed_script),
            HcsExecutionMode::Wsl2Bridge,
        )
        .unwrap_err();
        assert!(matches!(err_bad_json, VmError::VerificationFailed(_)));

        // Missing acl_compliant field fails closed
        let missing_field_script = tmp.path().join("mock-vmhost-missing.sh");
        fs::write(&missing_field_script, "#!/bin/sh\necho '{\"ok\":true}'\n").unwrap();
        fs::set_permissions(&missing_field_script, fs::Permissions::from_mode(0o755)).unwrap();
        let err_missing = apply_hcs_vhdx_ro_acls(
            &fake_win_gen,
            &manifest_vhdx,
            Some(&missing_field_script),
            HcsExecutionMode::Wsl2Bridge,
        )
        .unwrap_err();
        assert!(matches!(err_missing, VmError::VerificationFailed(_)));
    }
}

#[test]
fn backends_ext4_writable_specs_and_validation_reject_invalid_combos() {
    let tmp = TempDir::new().unwrap();
    let mut spec = sample_spec(
        tmp.path(),
        "acct-ext4",
        "vm-ext4-1",
        Duration::from_secs(60),
    );
    spec.layers.initrd_path = None;
    spec.layers.base_layer_path = tmp.path().join("root-rw.ext4");
    spec.layers.base_fs_format = Some("ext4".to_string());
    spec.layers.base_writable = true;
    spec.layers.base_verity_path = None;
    spec.layers.kernel_cmdline = String::new();

    // AppleVZ: layer1_base writable + rootfstype=ext4 rw + zero verity sidecar for base.
    let vz = build_apple_vz_spec(&spec).unwrap();
    assert!(!vz.block_devices[0].read_only);
    assert_eq!(vz.block_devices[0].tag, "layer1_base");
    assert!(vz.kernel_cmdline.contains("rootfstype=ext4 rw"));
    assert!(!vz.kernel_cmdline.contains("erofs"));
    assert!(
        vz.block_devices
            .iter()
            .all(|d| d.tag != "layer1_base_verity")
    );

    // Firecracker: layer1_base writable + rootfstype=ext4 rw.
    let fc = build_firecracker_plan(&spec).unwrap();
    assert!(!fc.drives[0].is_read_only);
    assert!(fc.boot_source.boot_args.contains("rootfstype=ext4 rw"));

    // HCS: LUN 0 writable + rootfstype=ext4 rw.
    let mut hcs_spec_in = sample_spec(
        Path::new("/mnt/c/Berth"),
        "acct-hcs-ext4",
        "vm-hcs-ext4",
        Duration::from_secs(60),
    );
    hcs_spec_in.layers.initrd_path = None;
    hcs_spec_in.layers.base_layer_path = PathBuf::from("/mnt/c/Berth/root-rw.vhdx");
    hcs_spec_in.layers.base_fs_format = Some("ext4".to_string());
    hcs_spec_in.layers.base_writable = true;
    hcs_spec_in.layers.base_verity_path = None;
    hcs_spec_in.layers.agents_layer_path = PathBuf::from("/mnt/c/Berth/agents.vhdx");
    hcs_spec_in.layers.agents_verity_path = None;
    hcs_spec_in.layers.home_disk_path = PathBuf::from("/mnt/c/Berth/home.vhdx");
    hcs_spec_in.layers.kernel_cmdline = String::new();
    let hcs = build_hcs_vm_spec(&hcs_spec_in, "berth-vmhost", DEFAULT_HCS_HVSOCKET_SDDL).unwrap();
    assert!(!hcs.scsi_attachments[0].read_only);
    assert!(hcs.kernel_cmd_line.contains("rootfstype=ext4 rw"));

    // Reject invalid combinations: writable + verity, writable + erofs, unknown fs_format.
    let mut bad_verity = spec.clone();
    bad_verity.layers.base_verity_path = Some(tmp.path().join("base.ext4.verity"));
    assert!(matches!(
        bad_verity.validate(),
        Err(VmError::InvalidConfig(_))
    ));

    let mut bad_erofs = spec.clone();
    bad_erofs.layers.base_fs_format = Some("erofs".to_string());
    assert!(matches!(
        bad_erofs.validate(),
        Err(VmError::InvalidConfig(_))
    ));

    let mut bad_fmt = spec.clone();
    bad_fmt.layers.base_writable = false;
    bad_fmt.layers.base_fs_format = Some("btrfs".to_string());
    assert!(matches!(bad_fmt.validate(), Err(VmError::InvalidConfig(_))));
}

#[tokio::test]
async fn vm_manager_clones_and_cleans_up_disposable_ext4_root_disk() {
    let tmp = TempDir::new().unwrap();
    let golden_base = tmp.path().join("base-golden.ext4");
    fs::write(&golden_base, b"golden-ext4-image-bytes").unwrap();

    let fake = Arc::new(FakeVmBackend::new());
    let manager = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );

    let mut spec = sample_spec(
        tmp.path(),
        "acct-ext4-clone",
        "vm-ext4-clone",
        Duration::from_secs(60),
    );
    spec.layers.initrd_path = None;
    spec.layers.base_layer_path = golden_base.clone();
    spec.layers.base_fs_format = Some("ext4".to_string());
    spec.layers.base_writable = false;
    // Even if manifest carries a separate verity sidecar, direct-boot ext4 clones RW and drops it.
    spec.layers.base_verity_path = Some(tmp.path().join("base-golden.ext4.verity"));

    let lease = manager.acquire_session(&spec, "tty-ext4").await.unwrap();
    let expected_clone = spec
        .layers
        .home_disk_path
        .parent()
        .unwrap()
        .join("acct-ext4-clone-home.img.root-rw.ext4");
    assert!(
        expected_clone.is_file(),
        "disposable per-home root-rw.ext4 clone must exist while VM runs"
    );
    assert_eq!(
        fs::read(&expected_clone).unwrap(),
        b"golden-ext4-image-bytes"
    );

    // Second distinct account sharing the SAME homes/ parent directory gets its own
    // non-colliding clone and cannot clobber or delete account 1's clone.
    let mut spec2 = sample_spec(
        tmp.path(),
        "acct-ext4-clone-b",
        "vm-ext4-clone-b",
        Duration::from_secs(60),
    );
    spec2.layers.initrd_path = None;
    spec2.layers.base_layer_path = golden_base.clone();
    spec2.layers.base_fs_format = Some("ext4".to_string());
    spec2.layers.base_writable = false;
    let lease2 = manager.acquire_session(&spec2, "tty-ext4-b").await.unwrap();
    let expected_clone2 = spec2
        .layers
        .home_disk_path
        .parent()
        .unwrap()
        .join("acct-ext4-clone-b-home.img.root-rw.ext4");
    assert!(expected_clone2.is_file());
    assert_ne!(expected_clone, expected_clone2);

    // Mutate disposable clone 1 to verify golden base & clone 2 remain untouched and clones are removed on shutdown.
    fs::write(&expected_clone, b"dirty-session-overlay-bytes").unwrap();
    assert_eq!(fs::read(&golden_base).unwrap(), b"golden-ext4-image-bytes");
    assert_eq!(
        fs::read(&expected_clone2).unwrap(),
        b"golden-ext4-image-bytes"
    );

    manager
        .release_session(&lease.account_key, &lease.session_id)
        .await;
    manager
        .release_session(&lease2.account_key, &lease2.session_id)
        .await;
    manager.shutdown_all(false).await.unwrap();
    assert!(
        !expected_clone.exists(),
        "disposable clone 1 must be deleted after confirmed VM shutdown"
    );
    assert!(
        !expected_clone2.exists(),
        "disposable clone 2 must be deleted after confirmed VM shutdown"
    );
}

// =========================================================================
// Helpers
// =========================================================================

fn hex_decode_64(s: &str) -> [u8; 64] {
    let bytes = s.as_bytes();
    assert_eq!(bytes.len(), 128);
    let mut out = [0u8; 64];
    for i in 0..64 {
        let hi = (bytes[i * 2] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

/// Safe in-memory blocking pipe pair for testing synchronous handshake I/O.
fn os_pipe_pair() -> (ChannelReader, ChannelWriter) {
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    (
        ChannelReader {
            rx,
            buf: std::collections::VecDeque::new(),
        },
        ChannelWriter { tx },
    )
}

struct ChannelReader {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    buf: std::collections::VecDeque<u8>,
}

impl std::io::Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.buf.is_empty() {
            match self.rx.recv() {
                Ok(chunk) => self.buf.extend(chunk),
                Err(_) => return Ok(0),
            }
        }
        let mut n = 0;
        while n < out.len() {
            if let Some(b) = self.buf.pop_front() {
                out[n] = b;
                n += 1;
            } else {
                break;
            }
        }
        Ok(n)
    }
}

struct ChannelWriter {
    tx: std::sync::mpsc::Sender<Vec<u8>>,
}

impl std::io::Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tx
            .send(buf.to_vec())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "channel closed"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// =========================================================================
// v8.5.0 Geo / Deferred-SYN TCP / DNS TCP Fallback / ECS / Regional Affinity Tests
// =========================================================================

fn build_synthetic_tcp_rst(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: i32,
) -> Vec<u8> {
    let tcp_repr = TcpRepr {
        src_port,
        dst_port,
        control: smoltcp::wire::TcpControl::Rst,
        seq_number: smoltcp::wire::TcpSeqNumber(seq),
        ack_number: None,
        window_len: 0,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let tcp_len = tcp_repr.buffer_len();
    let mut buf = vec![0u8; 20 + tcp_len];
    let caps = ChecksumCapabilities::default();
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_len,
        hop_limit: 64,
    };
    let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf[..]);
    ip_repr.emit(&mut ip_pkt, &caps);
    let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
    tcp_repr.emit(
        &mut tcp_pkt,
        &IpAddress::Ipv4(src_ip),
        &IpAddress::Ipv4(dst_ip),
        &caps,
    );
    buf
}

fn build_dns_query_with_edns_options(txid: u16, edns_options: &[(u16, &[u8])]) -> Vec<u8> {
    let mut msg = Vec::new();
    // Header: ID, Flags=0x0100 (RD), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=(0 or 1)
    msg.extend_from_slice(&txid.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    let arcount: u16 = if edns_options.is_empty() { 0 } else { 1 };
    msg.extend_from_slice(&arcount.to_be_bytes());
    // Question: example.com IN A
    msg.extend_from_slice(&[7]);
    msg.extend_from_slice(b"example");
    msg.extend_from_slice(&[3]);
    msg.extend_from_slice(b"com");
    msg.push(0);
    msg.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

    if !edns_options.is_empty() {
        let mut rdata = Vec::new();
        for (code, data) in edns_options {
            rdata.extend_from_slice(&code.to_be_bytes());
            rdata.extend_from_slice(&(data.len() as u16).to_be_bytes());
            rdata.extend_from_slice(data);
        }
        msg.push(0); // root owner name
        msg.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT
        msg.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
        msg.extend_from_slice(&0u32.to_be_bytes()); // ext RCODE / flags
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&rdata);
    }
    msg
}

#[tokio::test]
async fn net_router_deferred_syn_delays_syn_ack_until_upstream_connect_succeeds() {
    struct DelayedEchoUpstream {
        delay: Duration,
        connect_calls: Arc<AtomicUsize>,
    }

    impl UpstreamEgressConnector for DelayedEchoUpstream {
        fn connect_tcp(
            &self,
            _dst: SocketAddrV4,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            let delay = self.delay;
            let calls = Arc::clone(&self.connect_calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(delay).await;
                let (client, mut server) = tokio::io::duplex(16 * 1024);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = server.read(&mut buf).await
                        && n > 0
                    {
                        let _ = server.write_all(&buf[..n]).await;
                    }
                    let _ = server.shutdown().await;
                });
                Ok(Box::new(client) as Box<dyn AsyncByteStream>)
            })
        }

        fn exchange_udp(
            &self,
            _dst: SocketAddrV4,
            _payload: Bytes,
        ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
            Box::pin(async { Ok(None) })
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let delay = Duration::from_millis(120);
    let mut router = UserspaceNetRouter::new(
        "sess-deferred-delay",
        EgressPolicy::default(),
        Arc::new(DisabledWorkstationConnector),
        Arc::new(DelayedEchoUpstream {
            delay,
            connect_calls: Arc::clone(&calls),
        }),
    );

    let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
    let syn = build_synthetic_tcp_syn(GUEST_IPV4, 52001, dst_ip, 443);
    let started = Instant::now();

    // Immediately after injecting SYN: ZERO SYN-ACK packets may be emitted!
    let immediate = router.inject_guest_packet(&syn).unwrap();
    assert!(
        immediate.is_empty(),
        "deferred-SYN router must NEVER emit SYN-ACK before upstream connect completes"
    );

    // Mid-flight (35ms < 120ms): still ZERO packets!
    tokio::time::sleep(Duration::from_millis(35)).await;
    assert!(
        router.poll_once().is_empty(),
        "must not emit SYN-ACK while upstream TCP connect is still in flight"
    );

    // Wait until SYN-ACK arrives and verify causal RTT >= delay (minus small timer jitter).
    let mut syn_ack_at: Option<Duration> = None;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        for pkt in router.poll_once() {
            let ip = Ipv4Packet::new_checked(&pkt).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            if tcp.syn() && tcp.ack() {
                syn_ack_at = Some(started.elapsed());
                break;
            }
        }
        if syn_ack_at.is_some() {
            break;
        }
    }
    let elapsed = syn_ack_at.expect("expected SYN-ACK once upstream connect succeeded");
    assert!(
        elapsed >= Duration::from_millis(100),
        "SYN-ACK elapsed ({elapsed:?}) must reflect real upstream connect delay ({delay:?})"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn net_router_deferred_syn_refused_upstream_emits_valid_rst_ack() {
    struct RefusingUpstream;

    impl UpstreamEgressConnector for RefusingUpstream {
        fn connect_tcp(
            &self,
            dst: SocketAddrV4,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            Box::pin(async move {
                Err(VmError::Network(format!(
                    "connection refused by destination {dst}"
                )))
            })
        }

        fn exchange_udp(
            &self,
            _dst: SocketAddrV4,
            _payload: Bytes,
        ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
            Box::pin(async { Ok(None) })
        }
    }

    let mut router = UserspaceNetRouter::new(
        "sess-refused",
        EgressPolicy::default(),
        Arc::new(DisabledWorkstationConnector),
        Arc::new(RefusingUpstream),
    );

    let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
    let syn = build_synthetic_tcp_syn(GUEST_IPV4, 52002, dst_ip, 8443);
    assert!(router.inject_guest_packet(&syn).unwrap().is_empty());

    let mut rst_pkt = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        if let Some(pkt) = router.poll_once().into_iter().next() {
            rst_pkt = Some(pkt);
            break;
        }
    }
    let raw = rst_pkt.expect("expected synthetic RST|ACK on upstream refusal");
    let ip = Ipv4Packet::new_checked(&raw).unwrap();
    assert!(ip.verify_checksum(), "IPv4 checksum must be valid");
    assert_eq!(ip.src_addr(), dst_ip);
    assert_eq!(ip.dst_addr(), GUEST_IPV4);
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(
        tcp.verify_checksum(&IpAddress::Ipv4(dst_ip), &IpAddress::Ipv4(GUEST_IPV4)),
        "TCP checksum must be valid"
    );
    assert!(tcp.rst(), "expected RST flag");
    assert!(tcp.ack(), "expected ACK flag");
    assert!(!tcp.syn(), "refused connect must NEVER emit SYN");
    assert_eq!(tcp.src_port(), 8443);
    assert_eq!(tcp.dst_port(), 52002);
    assert_eq!(tcp.seq_number(), smoltcp::wire::TcpSeqNumber(0));
    // build_synthetic_tcp_syn uses seq_number = 1000 -> expected ack = 1001
    assert_eq!(tcp.ack_number(), smoltcp::wire::TcpSeqNumber(1001));
    assert_eq!(router.metrics().public_tcp_flows, 0);
}

#[tokio::test]
async fn net_router_deferred_syn_coalesces_duplicate_syns_and_cancels_on_rst() {
    use tokio::sync::Notify;

    struct GatedUpstream {
        gate: Arc<Notify>,
        calls: Arc<AtomicUsize>,
    }

    impl UpstreamEgressConnector for GatedUpstream {
        fn connect_tcp(
            &self,
            _dst: SocketAddrV4,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            let gate = Arc::clone(&self.gate);
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                gate.notified().await;
                let (client, _server) = tokio::io::duplex(4096);
                Ok(Box::new(client) as Box<dyn AsyncByteStream>)
            })
        }

        fn exchange_udp(
            &self,
            _dst: SocketAddrV4,
            _payload: Bytes,
        ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
            Box::pin(async { Ok(None) })
        }
    }

    let gate = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let mut router = UserspaceNetRouter::new(
        "sess-dup-syn",
        EgressPolicy::default(),
        Arc::new(DisabledWorkstationConnector),
        Arc::new(GatedUpstream {
            gate: Arc::clone(&gate),
            calls: Arc::clone(&calls),
        }),
    );

    let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
    let syn = build_synthetic_tcp_syn(GUEST_IPV4, 52003, dst_ip, 443);

    // Inject initial SYN + 2 retransmissions while upstream is still pending.
    for _ in 0..3 {
        assert!(router.inject_guest_packet(&syn).unwrap().is_empty());
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "duplicate SYN retransmits MUST coalesce onto 1 in-flight upstream connect"
    );

    // Guest sends RST -> cancels pending connect cleanly; releasing gate must NOT emit SYN-ACK.
    let rst = build_synthetic_tcp_rst(GUEST_IPV4, 52003, dst_ip, 443, 1001);
    assert!(router.inject_guest_packet(&rst).unwrap().is_empty());
    gate.notify_waiters();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(router.poll_once().is_empty());
    assert_eq!(router.metrics().public_tcp_flows, 0);
}

#[tokio::test]
async fn net_router_deferred_syn_timeout_drops_cleanly_without_syn_ack_or_rst() {
    struct HangingUpstream;

    impl UpstreamEgressConnector for HangingUpstream {
        fn connect_tcp(
            &self,
            _dst: SocketAddrV4,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            Box::pin(async move { std::future::pending().await })
        }

        fn exchange_udp(
            &self,
            _dst: SocketAddrV4,
            _payload: Bytes,
        ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
            Box::pin(async { Ok(None) })
        }
    }

    let mut router = UserspaceNetRouter::new(
        "sess-timeout",
        EgressPolicy::default(),
        Arc::new(DisabledWorkstationConnector),
        Arc::new(HangingUpstream),
    )
    .with_tcp_connect_timeout(Duration::from_millis(75));

    let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
    let syn = build_synthetic_tcp_syn(GUEST_IPV4, 52004, dst_ip, 443);
    assert!(router.inject_guest_packet(&syn).unwrap().is_empty());

    // Poll past connect timeout -> zero packets emitted (no SYN-ACK, no RST).
    for _ in 0..15 {
        tokio::time::sleep(Duration::from_millis(12)).await;
        assert!(
            router.poll_once().is_empty(),
            "connect timeout must drop cleanly without SYN-ACK or RST"
        );
    }
    assert_eq!(router.metrics().public_tcp_flows, 0);
}

#[tokio::test]
async fn net_router_public_flow_cap_does_not_starve_workstation_ssh() {
    struct HangingUpstream;

    impl UpstreamEgressConnector for HangingUpstream {
        fn connect_tcp(
            &self,
            _dst: SocketAddrV4,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            Box::pin(async move { std::future::pending().await })
        }

        fn exchange_udp(
            &self,
            _dst: SocketAddrV4,
            _payload: Bytes,
        ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
            Box::pin(async { Ok(None) })
        }
    }

    let ws_hits = Arc::new(AtomicUsize::new(0));
    let mut router = UserspaceNetRouter::new(
        "sess-cap-iso",
        EgressPolicy::default(),
        Arc::new(MockWorkstationEcho {
            connections: Arc::clone(&ws_hits),
        }),
        Arc::new(HangingUpstream),
    );

    let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
    for i in 0..MAX_PUBLIC_TCP_FLOWS {
        let syn = build_synthetic_tcp_syn(GUEST_IPV4, 30000 + i as u16, dst_ip, 443);
        assert!(router.inject_guest_packet(&syn).unwrap().is_empty());
    }
    assert_eq!(
        router
            .metrics()
            .drop_reasons
            .get(&DropReason::FlowLimitReached)
            .copied()
            .unwrap_or(0),
        0
    );

    // 257th public SYN hits MAX_PUBLIC_TCP_FLOWS cap and drops.
    let overflow_syn = build_synthetic_tcp_syn(GUEST_IPV4, 49999, dst_ip, 443);
    assert!(
        router
            .inject_guest_packet(&overflow_syn)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        router
            .metrics()
            .drop_reasons
            .get(&DropReason::FlowLimitReached)
            .copied()
            .unwrap_or(0),
        1
    );

    // Workstation SSH (10.200.0.10:22) MUST STILL succeed immediately on its reserved pool!
    let ws_syn =
        build_synthetic_tcp_syn(GUEST_IPV4, 52010, WORKSTATION_SSH_IP, WORKSTATION_SSH_PORT);
    let replies = router.inject_guest_packet(&ws_syn).unwrap();
    assert!(
        replies.iter().any(|pkt| {
            Ipv4Packet::new_checked(pkt)
                .ok()
                .and_then(|ip| TcpPacket::new_checked(ip.payload()).ok())
                .is_some_and(|tcp| tcp.syn() && tcp.ack())
        }),
        "WorkstationSsh MUST NOT be starved when public TCP flows hit MAX_PUBLIC_TCP_FLOWS"
    );
    assert_eq!(router.metrics().workstation_tcp_flows, 1);
}

#[tokio::test]
async fn net_router_tcp_dns_fallback_and_udp_truncation_and_ecs_strip() {
    // 1. Direct unit test of strip_edns_client_subnet: strips option 8, preserves option 10.
    let ecs_payload = [0x00, 0x01, 24, 0, 203, 0, 113]; // IPv4 203.0.113.0/24
    let cookie_payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let query_with_ecs =
        build_dns_query_with_edns_options(0x4242, &[(8, &ecs_payload), (10, &cookie_payload)]);
    let stripped = strip_edns_client_subnet(&query_with_ecs);
    let expected_no_ecs = build_dns_query_with_edns_options(0x4242, &[(10, &cookie_payload)]);
    assert_eq!(
        stripped, expected_no_ecs,
        "strip_edns_client_subnet must remove option 8 while preserving option 10"
    );
    // Query without ECS passes through identical; malformed short slice passes through safely.
    assert_eq!(strip_edns_client_subnet(&expected_no_ecs), expected_no_ecs);
    assert_eq!(strip_edns_client_subnet(b"short"), b"short");

    // 2. Direct unit test of build_truncated_dns_reply: sets TC=1 and keeps Question section.
    let mut huge_reply = build_dns_query_with_edns_options(0x55AA, &[]);
    huge_reply[2] = 0x81; // QR=1, RD=1
    huge_reply[3] = 0x80; // RA=1
    huge_reply[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    huge_reply.extend_from_slice(&vec![0xAB; 1500]);
    let truncated = build_truncated_dns_reply(&huge_reply);
    assert_eq!(truncated[0..2], [0x55, 0xAA]);
    assert_ne!(truncated[2] & 0x02, 0, "TC bit must be set");
    assert_eq!(u16::from_be_bytes([truncated[4], truncated[5]]), 1);
    assert_eq!(u16::from_be_bytes([truncated[6], truncated[7]]), 0);
    assert_eq!(u16::from_be_bytes([truncated[8], truncated[9]]), 0);
    assert_eq!(u16::from_be_bytes([truncated[10], truncated[11]]), 0);
    assert!(truncated.len() < MAX_UDP_DNS_REPLY_BYTES);
    assert_eq!(
        &truncated[12..],
        &huge_reply[12..12 + (1 + 7 + 1 + 3 + 1 + 4)]
    );

    // 3. End-to-end router test: UDP reply > 1232 bytes returns TC=1, and TCP 10.200.0.1:53
    //    fallback returns full > 1232 byte DNS reply while stripping ECS from the query!
    struct LargeDnsUpstream {
        seen_queries: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        full_reply: Bytes,
    }

    impl UpstreamEgressConnector for LargeDnsUpstream {
        fn connect_tcp(
            &self,
            dst: SocketAddrV4,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            Box::pin(async move { Err(VmError::Network(format!("unexpected connect_tcp {dst}"))) })
        }

        fn exchange_udp(
            &self,
            _dst: SocketAddrV4,
            payload: Bytes,
        ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
            let seen = Arc::clone(&self.seen_queries);
            let reply = self.full_reply.clone();
            Box::pin(async move {
                seen.lock().unwrap().push(payload.to_vec());
                Ok(Some(reply))
            })
        }
    }

    let seen_queries = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut router = UserspaceNetRouter::new(
        "sess-dns-tcp",
        EgressPolicy::default(),
        Arc::new(DisabledWorkstationConnector),
        Arc::new(LargeDnsUpstream {
            seen_queries: Arc::clone(&seen_queries),
            full_reply: Bytes::from(huge_reply.clone()),
        }),
    );

    // 3a. UDP query with ECS -> upstream sees stripped query, guest receives TC=1 truncated reply!
    let udp_query =
        build_ipv4_udp_packet(GUEST_IPV4, 54001, ROUTER_IPV4, 53, &query_with_ecs).unwrap();
    let _ = router.inject_guest_packet(&udp_query).unwrap();
    let mut udp_reply = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        if let Some(pkt) = router.poll_once().into_iter().next() {
            udp_reply = Some(pkt);
            break;
        }
    }
    let raw_udp = udp_reply.expect("expected truncated UDP DNS reply");
    let ip = Ipv4Packet::new_checked(&raw_udp).unwrap();
    let udp = smoltcp::wire::UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(udp.payload(), truncated.as_slice());

    // 3b. TCP fallback to 10.200.0.1:53 -> receives full 2-byte BE length-prefixed reply!
    let mut guest_dev = TestGuestIpDevice {
        rx: std::collections::VecDeque::new(),
        tx: std::collections::VecDeque::new(),
    };
    let mut cfg = SmolConfig::new(HardwareAddress::Ip);
    cfg.random_seed = 5353;
    let mut guest_iface = SmolInterface::new(cfg, &mut guest_dev, SmolInstant::from_millis(0));
    guest_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(GUEST_IPV4), 24));
    });
    let _ = guest_iface.routes_mut().add_default_ipv4_route(ROUTER_IPV4);
    let mut guest_sockets = SmolSocketSet::new(vec![]);
    let handle = guest_sockets.add(SmolTcpSocket::new(
        SmolTcpSocketBuffer::new(vec![0u8; 16 * 1024]),
        SmolTcpSocketBuffer::new(vec![0u8; 16 * 1024]),
    ));
    guest_sockets
        .get_mut::<SmolTcpSocket>(handle)
        .connect(
            guest_iface.context(),
            IpEndpoint::new(IpAddress::Ipv4(ROUTER_IPV4), 53),
            54002,
        )
        .unwrap();

    let mut tcp_frame = Vec::with_capacity(2 + query_with_ecs.len());
    tcp_frame.extend_from_slice(&(query_with_ecs.len() as u16).to_be_bytes());
    tcp_frame.extend_from_slice(&query_with_ecs);

    let mut sent = false;
    let mut recv_buf = Vec::new();
    let expected_total = 2 + huge_reply.len();
    for step in 0..120 {
        let _ = guest_iface.poll(
            SmolInstant::from_millis(step * 10),
            &mut guest_dev,
            &mut guest_sockets,
        );
        while let Some(pkt) = guest_dev.tx.pop_front() {
            for r in router.inject_guest_packet(&pkt).unwrap() {
                guest_dev.rx.push_back(r);
            }
        }
        tokio::time::sleep(Duration::from_millis(4)).await;
        for r in router.poll_once() {
            guest_dev.rx.push_back(r);
        }
        let _ = guest_iface.poll(
            SmolInstant::from_millis(step * 10 + 5),
            &mut guest_dev,
            &mut guest_sockets,
        );
        let gs = guest_sockets.get_mut::<SmolTcpSocket>(handle);
        if !sent && gs.can_send() {
            gs.send_slice(&tcp_frame).unwrap();
            sent = true;
        }
        if gs.can_recv() {
            let mut tmp = [0u8; 4096];
            let n = gs.recv_slice(&mut tmp).unwrap();
            recv_buf.extend_from_slice(&tmp[..n]);
        }
        if recv_buf.len() >= expected_total {
            break;
        }
    }
    assert_eq!(recv_buf.len(), expected_total);
    let reply_len = u16::from_be_bytes([recv_buf[0], recv_buf[1]]) as usize;
    assert_eq!(reply_len, huge_reply.len());
    assert_eq!(&recv_buf[2..], huge_reply.as_slice());

    // Both UDP and TCP upstream queries had EDNS0 Client Subnet stripped!
    let captured = seen_queries.lock().unwrap();
    assert_eq!(captured.len(), 2);
    assert_eq!(captured[0], expected_no_ecs);
    assert_eq!(captured[1], expected_no_ecs);
}

#[tokio::test]
async fn vm_manager_regional_profile_affinity_retires_idle_and_rejects_active_conflict() {
    let tmp = TempDir::new().unwrap();
    let fake = Arc::new(FakeVmBackend::new());
    let mgr = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );

    let mut sg_spec = sample_spec(tmp.path(), "acct-geo", "vm-geo", Duration::from_secs(600));
    sg_spec.regional_profile = Some(RegionalProfile {
        timezone: "Asia/Singapore".to_string(),
        locale: "en_SG.UTF-8".to_string(),
        country_code: "SG".to_string(),
    });
    let mut jp_spec = sg_spec.clone();
    jp_spec.regional_profile = Some(RegionalProfile {
        timezone: "Asia/Tokyo".to_string(),
        locale: "ja_JP.UTF-8".to_string(),
        country_code: "JP".to_string(),
    });

    // 1. Boot VM with Singapore profile; 2nd matching session reuses the exact same VM.
    let lease1 = mgr.acquire_session(&sg_spec, "s1").await.unwrap();
    let lease2 = mgr.acquire_session(&sg_spec, "s2").await.unwrap();
    assert_eq!(lease1.handle.runtime_id, lease2.handle.runtime_id);

    // 2. Concurrent session with conflicting Tokyo profile MUST fail closed!
    let conflict = mgr.acquire_session(&jp_spec, "s-jp-conflict").await;
    assert!(
        matches!(conflict, Err(VmError::InvalidConfig(_))),
        "conflicting concurrent regional profile must fail closed, got: {conflict:?}"
    );

    // 3. Release all Singapore sessions -> VM is now idle.
    assert!(mgr.release_session("acct-geo", &lease1.session_id).await);
    assert!(mgr.release_session("acct-geo", &lease2.session_id).await);

    // 4. Acquiring Tokyo profile on idle VM retires the old Singapore VM and cold-boots fresh VM!
    let lease3 = mgr.acquire_session(&jp_spec, "s-jp-fresh").await.unwrap();
    assert_ne!(
        lease3.handle.runtime_id, lease1.handle.runtime_id,
        "idle VM with different regional profile must be retired and replaced with a cold boot"
    );

    mgr.shutdown_all(false).await.unwrap();
}

#[test]
fn image_store_verify_generation_cached_detects_same_size_tamper_and_handles_legacy() {
    let tmp = TempDir::new().unwrap();
    let store = ImageStore::open(tmp.path().join("store"));
    let stage = tmp.path().join("stage-cached");
    let manifest = create_test_generation(&stage, "gen-cache-1", false);
    store
        .publish(&manifest, Some(&stage), None)
        .expect("publish generation");

    let gen_dir = store.generation_dir("gen-cache-1").unwrap();
    let meta_path = gen_dir.join(".verified-meta.json");
    assert!(
        meta_path.is_file(),
        "publish must write .verified-meta.json stat cache"
    );

    // 1. Clean warm cache succeeds quickly.
    let verified = store
        .verify_generation_cached("gen-cache-1", None)
        .expect("warm verify_generation_cached must pass");
    assert_eq!(verified.generation_id, "gen-cache-1");

    // 2. Post-publish SAME-SIZE overwrite (updating mtime) MUST trigger SHA-256
    //    fallback and fail closed with VerificationFailed!
    let base_path = gen_dir.join(&manifest.base_layer.filename);
    let orig_bytes = fs::read(&base_path).unwrap();
    let mut tampered = orig_bytes.clone();
    tampered[0] ^= 0xFF;
    assert_eq!(tampered.len(), orig_bytes.len());
    fs::write(&base_path, &tampered).unwrap();
    let future_mtime = std::time::SystemTime::now() + Duration::from_secs(5);
    let f = fs::OpenOptions::new().write(true).open(&base_path).unwrap();
    f.set_times(fs::FileTimes::new().set_modified(future_mtime))
        .unwrap();

    let err = store
        .verify_generation_cached("gen-cache-1", None)
        .expect_err("same-size post-publish tamper must fail closed");
    assert!(
        matches!(err, VmError::VerificationFailed(_)),
        "expected VerificationFailed, got: {err:?}"
    );

    // 3. Restoring original bytes passes (SHA-256 fallback validates authentic bytes),
    //    and missing `.verified-meta.json` triggers one-time full SHA-256 backfill
    //    (catching corruption when missing, and re-populating `.verified-meta.json` when clean).
    fs::write(&base_path, &orig_bytes).unwrap();
    store
        .verify_generation_cached("gen-cache-1", None)
        .expect("restored authentic bytes must pass SHA-256 fallback");
    fs::remove_file(&meta_path).unwrap();
    store
        .verify_generation_cached("gen-cache-1", None)
        .expect("missing .verified-meta.json with authentic bytes must verify & backfill");
    assert!(
        meta_path.is_file(),
        "verify_generation_cached must backfill .verified-meta.json after clean SHA-256 verification"
    );
    fs::remove_file(&meta_path).unwrap();
    fs::write(&base_path, &tampered).unwrap();
    let missing_meta_tamper = store
        .verify_generation_cached("gen-cache-1", None)
        .expect_err("missing .verified-meta.json MUST catch same-size tamper via SHA-256");
    assert!(matches!(
        missing_meta_tamper,
        VmError::VerificationFailed(_)
    ));
}

#[tokio::test]
async fn exec_orchestrator_derives_and_enforces_single_source_regional_profile() {
    let tmp = TempDir::new().unwrap();
    let registry = Arc::new(AgentRegistry::builtin());
    let fake = Arc::new(FakeVmBackend::new());
    let mgr = Arc::new(VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    ));
    let orch = ExecOrchestrator::with_driver(
        Arc::clone(&registry),
        Arc::clone(&mgr),
        Arc::new(RecordingExecDriver {
            delay: Duration::from_millis(10),
            active_count: Arc::new(AtomicUsize::new(0)),
            max_concurrent: Arc::new(AtomicUsize::new(0)),
            barrier: None,
        }),
    );

    // 1. Mismatched pre-set vm_spec.regional_profile vs gateway_ctx fails closed BEFORE booting VM!
    let mut bad_spec = sample_spec(
        tmp.path(),
        "acct-orch-geo",
        "vm-orch-geo",
        Duration::from_secs(60),
    );
    bad_spec.regional_profile = Some(RegionalProfile {
        timezone: "Asia/Tokyo".into(),
        locale: "ja_JP.UTF-8".into(),
        country_code: "JP".into(),
    });
    let sg_ctx = GatewayContext::new(
        "http://127.0.0.1:18080",
        "tok",
        "Asia/Singapore",
        "en_SG.UTF-8",
        "SG",
    );
    let err = orch
        .execute(OrchestratedExecParams {
            agent: "claude".into(),
            vm_spec: bad_spec,
            gateway_ctx: sg_ctx.clone(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("mismatch"),
            timeout_override: Some(Duration::from_secs(5)),
            host_call_depth_override: Some(0),
        })
        .await
        .expect_err("conflicting vm_spec.regional_profile and gateway_ctx must fail closed");
    assert!(matches!(err, VmError::InvalidConfig(_)));
    assert!(
        !fake.is_running("vm-orch-geo"),
        "mismatched regional_profile must fail BEFORE booting any VM"
    );

    // 2. When vm_spec.regional_profile is None, ExecOrchestrator derives it from gateway_ctx!
    let mut none_spec = sample_spec(
        tmp.path(),
        "acct-orch-geo",
        "vm-orch-geo",
        Duration::from_secs(60),
    );
    none_spec.regional_profile = None;
    let ok_res = orch
        .execute(OrchestratedExecParams {
            agent: "claude".into(),
            vm_spec: none_spec.clone(),
            gateway_ctx: sg_ctx,
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("derive-sg"),
            timeout_override: Some(Duration::from_secs(5)),
            host_call_depth_override: Some(0),
        })
        .await
        .expect("exec with derived regional_profile must succeed");
    assert!(!ok_res.answer.is_empty());

    // 3. Subsequent exec with a DIFFERENT gateway_ctx on the now-idle VM retires the
    //    Singapore VM and cold-boots a fresh VM for Tokyo!
    let jp_ctx = GatewayContext::new(
        "http://127.0.0.1:18080",
        "tok",
        "Asia/Tokyo",
        "ja_JP.UTF-8",
        "JP",
    );
    orch.execute(OrchestratedExecParams {
        agent: "claude".into(),
        vm_spec: none_spec,
        gateway_ctx: jp_ctx,
        gateway_loopback_port: 18080,
        guest_cwd: "/workspace".into(),
        request: ExecRequest::new("derive-jp"),
        timeout_override: Some(Duration::from_secs(5)),
        host_call_depth_override: Some(0),
    })
    .await
    .expect("idle VM must retire and cold-boot for new derived regional profile");
    assert!(
        !fake.shutdown_records().is_empty(),
        "previous Singapore VM must have been shut down when Tokyo exec arrived"
    );

    mgr.shutdown_all(false).await.unwrap();
}

#[tokio::test]
async fn net_router_udp_dns_honors_client_edns_payload_limit() {
    // 1. Direct parser checks.
    let no_edns_query = build_dns_query_with_edns_options(0x1111, &[]);
    assert_eq!(extract_dns_udp_payload_limit(&no_edns_query), 512);

    let edns_1232_query = build_dns_query_with_edns_options(0x2222, &[(10, &[1, 2, 3, 4])]);
    assert_eq!(extract_dns_udp_payload_limit(&edns_1232_query), 1232);

    // 850-byte DNS reply: exceeds 512 (non-EDNS) but fits within 1232 (EDNS0)!
    let mut medium_reply = build_dns_query_with_edns_options(0x3333, &[]);
    medium_reply[2] = 0x81;
    medium_reply[3] = 0x80;
    medium_reply[6..8].copy_from_slice(&1u16.to_be_bytes());
    medium_reply.resize(850, 0xCD);

    struct FixedReplyDnsUpstream(Bytes);
    impl UpstreamEgressConnector for FixedReplyDnsUpstream {
        fn connect_tcp(
            &self,
            dst: SocketAddrV4,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            Box::pin(async move { Err(VmError::Network(format!("unexpected tcp {dst}"))) })
        }
        fn exchange_udp(
            &self,
            _dst: SocketAddrV4,
            _payload: Bytes,
        ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
            let reply = self.0.clone();
            Box::pin(async move { Ok(Some(reply)) })
        }
    }

    let mut router = UserspaceNetRouter::new(
        "sess-dns-edns-limit",
        EgressPolicy::default(),
        Arc::new(DisabledWorkstationConnector),
        Arc::new(FixedReplyDnsUpstream(Bytes::from(medium_reply.clone()))),
    );

    // Non-EDNS query -> 850 > 512 -> truncated with TC=1!
    let udp_no_edns =
        build_ipv4_udp_packet(GUEST_IPV4, 54101, ROUTER_IPV4, 53, &no_edns_query).unwrap();
    let _ = router.inject_guest_packet(&udp_no_edns).unwrap();
    let mut resp_no_edns = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        if let Some(pkt) = router.poll_once().into_iter().next() {
            resp_no_edns = Some(pkt);
            break;
        }
    }
    let ip1 = Ipv4Packet::new_checked(resp_no_edns.as_deref().expect("non-edns reply")).unwrap();
    let udp1 = smoltcp::wire::UdpPacket::new_checked(ip1.payload()).unwrap();
    assert_ne!(
        udp1.payload()[2] & 0x02,
        0,
        "non-EDNS query with 850B reply must get TC=1"
    );
    assert!(udp1.payload().len() <= 512);

    // EDNS(1232) query -> 850 <= 1232 -> full 850B reply delivered intact!
    let udp_edns =
        build_ipv4_udp_packet(GUEST_IPV4, 54102, ROUTER_IPV4, 53, &edns_1232_query).unwrap();
    let _ = router.inject_guest_packet(&udp_edns).unwrap();
    let mut resp_edns = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        if let Some(pkt) = router.poll_once().into_iter().next() {
            resp_edns = Some(pkt);
            break;
        }
    }
    let ip2 = Ipv4Packet::new_checked(resp_edns.as_deref().expect("edns reply")).unwrap();
    let udp2 = smoltcp::wire::UdpPacket::new_checked(ip2.payload()).unwrap();
    assert_eq!(
        udp2.payload(),
        medium_reply.as_slice(),
        "EDNS(1232) query must receive 850B reply intact without truncation"
    );
}

#[test]
fn workflow_asset_projector_skips_nested_trash_git_and_node_modules() {
    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("home");
    let skill_dir = host_home.join(".claude/skills/my-skill");
    fs::create_dir_all(skill_dir.join(".trash/old")).unwrap();
    fs::create_dir_all(skill_dir.join(".git/objects")).unwrap();
    fs::create_dir_all(skill_dir.join("node_modules/pkg")).unwrap();
    fs::write(skill_dir.join("SKILL.md"), b"# Clean Skill\n").unwrap();
    fs::write(skill_dir.join(".trash/old/junk.md"), b"junk").unwrap();
    fs::write(skill_dir.join(".git/objects/pack"), b"git").unwrap();
    fs::write(skill_dir.join("node_modules/pkg/index.js"), b"js").unwrap();

    let reg = AgentRegistry::builtin();
    let spec = reg.resolve("claude").unwrap().workflow_assets();
    let report = WorkflowAssetProjector::default()
        .project(&host_home, &spec, "sess-trash", 1)
        .unwrap();
    let rels: Vec<&str> = report
        .projected_files
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert_eq!(rels, vec!["skills/my-skill/SKILL.md"]);
}

#[test]
fn exec_compilation_uses_local_only_prompt_when_workstation_disabled() {
    let reg = AgentRegistry::builtin();
    let adapter = reg.resolve("claude").unwrap();
    let gw = GatewayContext::new("http://127.0.0.1:8080", "tok-1", "UTC", "en_US.UTF-8", "US");
    let binding = adapter.gateway_binding(&gw);
    let prompt_injection = adapter.prompt_injection();

    let build_inv = |mode: ExecMode, sid: &str| CompiledExecInvocation {
        session_id: sid.to_string(),
        agent_id: "claude".to_string(),
        guest_cwd: "/workspace".to_string(),
        plan: adapter.build_exec_plan(&ExecRequest {
            prompt: "hi".into(),
            mode,
            ..Default::default()
        }),
        gateway_binding: binding.clone(),
        prompt_injection: prompt_injection.clone(),
        guest_env: binding.set_env.clone(),
        unset_env: binding.unset_env.clone(),
        config_patches: binding.config_patches.clone(),
        subprocess_scrub_keys: binding.subprocess_scrub_keys.clone(),
        next_host_call_depth: 1,
        host_child_env: BTreeMap::new(),
        gateway_loopback_port: 8080,
        session_token: "tok-1".to_string(),
        timezone: Some("UTC".to_string()),
        locale: Some("en_US.UTF-8".to_string()),
        strict_region: true,
        workstation_host_os: None,
        workstation_host_arch: None,
        workstation_shell: None,
        workstation_mode: None,
        ephemeral_session_mount_relpath: None,
    };

    let ro = build_inv(ExecMode::ReadOnly, "sess-ro");
    if let ControlMessage::StartSession {
        workstation_enabled,
        prompt_content,
        ..
    } = ro.build_start_session_message()
    {
        assert!(!workstation_enabled);
        let text = prompt_content.expect("prompt content");
        assert!(
            !text.contains("ssh workstation"),
            "read-only prompt must not instruct agent to run ssh workstation"
        );
    } else {
        panic!("expected StartSession");
    }

    let full = build_inv(ExecMode::Full, "sess-full");
    if let ControlMessage::StartSession {
        workstation_enabled,
        prompt_content,
        ..
    } = full.build_start_session_message()
    {
        assert!(workstation_enabled);
        assert!(
            prompt_content
                .expect("prompt content")
                .contains("ssh workstation")
        );
    } else {
        panic!("expected StartSession");
    }
}

#[tokio::test]
async fn vm_manager_waits_for_home_lock_release_within_timeout() {
    let tmp = TempDir::new().unwrap();
    let fake = Arc::new(FakeVmBackend::new());
    let spec = sample_spec(
        tmp.path(),
        "acct-wait-lock",
        "vm-wait-lock",
        Duration::from_secs(30),
    );
    let home_lock_path = spec.layers.home_disk_path.clone();
    let held_lock = crate::vm::manager::HomeDiskLock::acquire(&home_lock_path).unwrap();

    // Release the external HomeDiskLock after 250ms while VmManager waits up to 2s.
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        drop(held_lock);
    });

    let manager = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig {
            home_lock_wait_timeout: Duration::from_secs(2),
            ..VmManagerConfig::default()
        },
    );
    let lease = manager
        .acquire_session(&spec, "exec-contender")
        .await
        .expect("VmManager must acquire session once concurrent HomeDiskLock releases");
    manager
        .release_session(&lease.account_key, &lease.session_id)
        .await;
    manager.shutdown_all(false).await.unwrap();
}

#[test]
fn session_mirror_max_persisted_generation_enables_cold_restart_rebasing() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");

    // Run 1: persist generation 2 chunk.
    {
        let mut m1 = SessionMirror::new(&state_dir, "acct-rebase").unwrap();
        assert_eq!(m1.max_persisted_generation("claude"), 0);
        let c1 = MirrorChunk::from_raw_bytes(
            "acct-rebase",
            "claude",
            MirrorArtifactKind::JsonlRecord,
            ".claude/projects/-workspace/s1.jsonl",
            2,
            0,
            None,
            b"{\"turn\":1}\n",
            true,
        );
        m1.apply_chunk(&c1).unwrap();
    }

    // Run 2 (cold VM restart): guest emits gen=1, off=0; host rebases by +max_persisted_generation (2) -> gen=3!
    {
        let mut m2 = SessionMirror::new(&state_dir, "acct-rebase").unwrap();
        let offset = m2.max_persisted_generation("claude");
        assert_eq!(offset, 2);
        let mut c2 = MirrorChunk::from_raw_bytes(
            "acct-rebase",
            "claude",
            MirrorArtifactKind::JsonlRecord,
            ".claude/projects/-workspace/s1.jsonl",
            1 + offset,
            0,
            None,
            b"{\"turn\":1}\n{\"turn\":2}\n",
            true,
        );
        c2.generation = 1 + offset;
        m2.apply_chunk(&c2).unwrap();
        assert_eq!(m2.max_persisted_generation("claude"), 3);
    }

    // Run 3: interrupted multi-chunk cold-restart replacement MUST preserve the
    // existing complete host transcript and clean up its staged temp file on drop!
    let target = state_dir
        .join("cages/acct-rebase/sessions-mirror/claude/.claude/projects/-workspace/s1.jsonl");
    let before = fs::read(&target).unwrap();
    {
        let mut m3 = SessionMirror::new(&state_dir, "acct-rebase").unwrap();
        let offset = m3.max_persisted_generation("claude");
        assert_eq!(offset, 3);
        let part1 = MirrorChunk::from_raw_bytes(
            "acct-rebase",
            "claude",
            MirrorArtifactKind::JsonlRecord,
            ".claude/projects/-workspace/s1.jsonl",
            1 + offset,
            0,
            Some(22),
            b"{\"turn\":1}\n",
            false,
        );
        let ack1 = m3.apply_chunk(&part1).unwrap();
        assert!(
            !ack1.durable,
            "incomplete replacement must not mark durable yet"
        );
        assert_eq!(
            fs::read(&target).unwrap(),
            before,
            "existing complete transcript must stay untouched until EOF"
        );
        // Drop `m3` without sending final EOF chunk (simulating disconnect/timeout).
    }
    assert_eq!(
        fs::read(&target).unwrap(),
        before,
        "interrupted cold-restart replacement must preserve original transcript"
    );
    let left_tmps: Vec<_> = fs::read_dir(target.parent().unwrap())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(
        left_tmps.is_empty(),
        "dropping SessionMirror must clean up uncommitted staged temp files: {left_tmps:?}"
    );
}

#[tokio::test]
async fn vm_manager_refuses_shutdown_and_force_kill_when_unpreserved_data_blocks_teardown() {
    let tmp = TempDir::new().unwrap();
    let fake = Arc::new(FakeVmBackend::new());
    let mgr = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );

    let spec = sample_spec(
        tmp.path(),
        "acct-protect",
        "vm-protect",
        Duration::from_secs(600),
    );
    let lease = mgr.acquire_session(&spec, "s-protect").await.unwrap();
    lease.transport.record_unpreserved_data_refusal(
        "E_PHANTOM_RECOVERY_FAILED: volatile tmpfs holds unpreserved session data".into(),
    );

    let err_graceful = mgr
        .shutdown_all(true)
        .await
        .expect_err("shutdown_all MUST refuse teardown when unpreserved volatile data exists");
    assert!(
        matches!(err_graceful, VmError::SessionSync(_)),
        "expected VmError::SessionSync refusal, got: {err_graceful:?}"
    );

    // Even escalating to force_shutdown_all MUST NOT force-kill the protected VM!
    let err_force = mgr.force_shutdown_all().await.expect_err(
        "force_shutdown_all MUST also refuse killing a VM with unpreserved volatile data",
    );
    assert!(
        matches!(err_force, VmError::SessionSync(_)),
        "expected VmError::SessionSync refusal on force_shutdown_all, got: {err_force:?}"
    );

    // Verify VM handle is STILL alive on the fake backend (NOT destroyed!).
    assert!(
        fake.is_running(&lease.handle.vm_id),
        "protected VM MUST remain running so volatile tmpfs is NOT destroyed"
    );
}

#[tokio::test]
async fn vm_manager_fails_closed_on_delayed_refusal_and_unresolved_projection_timeout() {
    let tmp = TempDir::new().unwrap();
    let fake = Arc::new(FakeVmBackend::new());
    let mgr = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );

    // 1. Delayed guest refusal arriving AFTER host sends ControlMessage::Shutdown
    //    (NOT pre-injected!) MUST abort shutdown and keep VM alive!
    let spec1 = sample_spec(
        tmp.path(),
        "acct-delay",
        "vm-delay",
        Duration::from_secs(600),
    );
    let lease1 = mgr.acquire_session(&spec1, "s-delay").await.unwrap();
    lease1.transport.mark_projection_unresolved("s-delay");
    // Concurrent session tracking: resolving one sibling MUST NOT clear another!
    lease1.transport.mark_projection_unresolved("s-sibling");
    lease1.transport.mark_projection_resolved("s-sibling");
    assert!(
        lease1.transport.projection_unresolved(),
        "resolving s-sibling MUST keep projection_unresolved true while s-delay is unresolved"
    );
    let _sub1 = lease1
        .transport
        .subscribe_session_control("s-delay")
        .await
        .unwrap();
    let guest_tr1 = fake.take_guest_transport(&lease1.handle.vm_id).unwrap();
    let guest_task1 = tokio::spawn(async move {
        let ctrl = guest_tr1.accept_channel().await.expect("ctrl");
        while let Ok(Some(env)) = ctrl.recv_control().await {
            if matches!(env.payload, berth_protocol::ControlMessage::Shutdown { .. }) {
                tokio::time::sleep(Duration::from_millis(60)).await;
                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    env.id,
                    berth_protocol::ControlMessage::Error {
                        code: "E_SHUTDOWN_REFUSED_UNPRESERVED_DATA".to_string(),
                        message: "delayed guest refusal after reaper check".to_string(),
                    },
                ))
                .await
                .unwrap();
                // Real `berth-guestd` keeps the control stream open after refusing
                // Shutdown so the host can perform emergency recovery!
            }
        }
    });

    let err1 = mgr
        .shutdown_all(true)
        .await
        .expect_err("delayed guest refusal MUST block shutdown");
    assert!(matches!(err1, VmError::SessionSync(_)), "got: {err1:?}");
    assert!(
        fake.is_running(&lease1.handle.vm_id),
        "VM with delayed guest refusal MUST stay running"
    );
    assert!(mgr.has_unresolved_projection());
    guest_task1.abort();

    // 2. Unresponsive guest with `projection_unresolved == true` (timeout without
    //    affirmative confirmation) MUST fail closed instead of terminating the VM!
    let fake2 = Arc::new(FakeVmBackend::new());
    let mgr2 = VmManager::new(
        Arc::clone(&fake2) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let spec2 = sample_spec(
        tmp.path(),
        "acct-timeout",
        "vm-timeout",
        Duration::from_secs(600),
    );
    let lease2 = mgr2.acquire_session(&spec2, "s-timeout").await.unwrap();
    lease2.transport.mark_projection_unresolved("s-timeout");
    let _sub2 = lease2
        .transport
        .subscribe_session_control("s-timeout")
        .await
        .unwrap();
    let guest_tr2 = fake2.take_guest_transport(&lease2.handle.vm_id).unwrap();
    let _guest_silent = tokio::spawn(async move {
        let _ctrl = guest_tr2.accept_channel().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let err2 = mgr2
        .shutdown_all(true)
        .await
        .expect_err("unresolved projection timeout MUST fail closed without tearing down VM");
    assert!(matches!(err2, VmError::SessionSync(_)), "got: {err2:?}");
    assert!(
        fake2.is_running(&lease2.handle.vm_id),
        "VM with unresolved projection timeout MUST remain alive"
    );

    // 3. Abrupt mid-shutdown transport disconnect WITHOUT explicit `__shutdown_ready__`
    //    MUST fail closed and keep VM alive!
    let fake3 = Arc::new(FakeVmBackend::new());
    let mgr3 = VmManager::new(
        Arc::clone(&fake3) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let spec3 = sample_spec(tmp.path(), "acct-disc", "vm-disc", Duration::from_secs(600));
    let lease3 = mgr3.acquire_session(&spec3, "s-disc").await.unwrap();
    lease3.transport.mark_projection_unresolved("s-disc");
    let _sub3 = lease3
        .transport
        .subscribe_session_control("s-disc")
        .await
        .unwrap();
    let guest_tr3 = fake3.take_guest_transport(&lease3.handle.vm_id).unwrap();
    let guest_drop = tokio::spawn(async move {
        let ctrl = guest_tr3.accept_channel().await.expect("ctrl");
        if let Ok(Some(_)) = ctrl.recv_control().await {
            drop(ctrl);
            guest_tr3.close().await;
        }
    });
    let err3 = mgr3
        .shutdown_all(true)
        .await
        .expect_err("abrupt disconnect without __shutdown_ready__ MUST fail closed");
    assert!(matches!(err3, VmError::SessionSync(_)), "got: {err3:?}");
    assert!(
        fake3.is_running(&lease3.handle.vm_id),
        "VM with abrupt disconnect during unresolved projection MUST remain alive"
    );
    let _ = guest_drop.await;

    // 4. Already-closed transport BEFORE Shutdown with unresolved projection MUST fail closed!
    let fake4 = Arc::new(FakeVmBackend::new());
    let mgr4 = VmManager::new(
        Arc::clone(&fake4) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let spec4 = sample_spec(
        tmp.path(),
        "acct-closed",
        "vm-closed",
        Duration::from_secs(600),
    );
    let lease4 = mgr4.acquire_session(&spec4, "s-closed").await.unwrap();
    lease4.transport.mark_projection_unresolved("s-closed");
    lease4.transport.close().await;
    let err4 = mgr4
        .shutdown_all(true)
        .await
        .expect_err("already-closed transport with unresolved projection MUST fail closed");
    assert!(matches!(err4, VmError::SessionSync(_)), "got: {err4:?}");
    assert!(
        fake4.is_running(&lease4.handle.vm_id),
        "VM with already-closed transport and unresolved projection MUST remain alive"
    );

    // 5. Explicit guest `__shutdown_ready__` confirmation followed by close SUCCEEDS cleanly!
    let fake5 = Arc::new(FakeVmBackend::new());
    let mgr5 = VmManager::new(
        Arc::clone(&fake5) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let spec5 = sample_spec(tmp.path(), "acct-ok", "vm-ok", Duration::from_secs(600));
    let lease5 = mgr5.acquire_session(&spec5, "s-ok").await.unwrap();
    lease5.transport.mark_projection_unresolved("s-ok");
    let _sub5 = lease5
        .transport
        .subscribe_session_control("s-ok")
        .await
        .unwrap();
    let guest_tr5 = fake5.take_guest_transport(&lease5.handle.vm_id).unwrap();
    let guest_ok = tokio::spawn(async move {
        let ctrl = guest_tr5.accept_channel().await.expect("ctrl");
        while let Ok(Some(env)) = ctrl.recv_control().await {
            if matches!(env.payload, berth_protocol::ControlMessage::Shutdown { .. }) {
                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    env.id,
                    berth_protocol::ControlMessage::SessionProjectionDrained {
                        session_id: "__shutdown_ready__".to_string(),
                        synced_chunks: 0,
                        synced_files: 0,
                    },
                ))
                .await
                .unwrap();
                guest_tr5.close().await;
                break;
            }
        }
    });
    mgr5.shutdown_all(true)
        .await
        .expect("explicit __shutdown_ready__ confirmation MUST allow clean VM shutdown");
    assert!(!fake5.is_running(&lease5.handle.vm_id));
    let _ = guest_ok.await;
}

#[tokio::test]
async fn warm_vm_detach_reattach_preserves_vm_releases_lock_and_keeps_gc_pin() {
    let tmp = tempfile::tempdir().unwrap();
    let store_dir = tmp.path().join("images");
    let store = Arc::new(ImageStore::open(&store_dir));
    std::fs::create_dir_all(store.generations_dir().join("gen-warm-1")).unwrap();
    std::fs::write(
        store.generations_dir().join("gen-warm-1/manifest.json"),
        b"{}",
    )
    .unwrap();
    std::fs::create_dir_all(store.generations_dir().join("gen-warm-2")).unwrap();
    std::fs::write(
        store.generations_dir().join("gen-warm-2/manifest.json"),
        b"{}",
    )
    .unwrap();
    std::fs::create_dir_all(store.refs_dir()).unwrap();

    let fake = Arc::new(FakeVmBackend::new().with_persistent_warm_vm(true));
    let mgr1 = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));

    let mut spec = sample_spec(
        tmp.path(),
        "acct-warm",
        "vm-acct-warm",
        Duration::from_secs(600),
    );
    spec.generation_id = "gen-warm-1".to_string();
    std::fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    std::fs::write(&spec.layers.home_disk_path, b"home-data").unwrap();

    let lease1 = mgr1.acquire_session(&spec, "sess-1").await.unwrap();
    let rt1 = lease1.handle.runtime_id.clone();
    assert_eq!(fake.ensure_count(&spec.vm_id), 1);
    assert!(
        is_home_disk_lock_held(&spec.layers.home_disk_path),
        "active session must hold home disk lock"
    );
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get(&spec.vm_id)
            .map(String::as_str),
        Some("gen-warm-1")
    );

    // Detach cleanly WITHOUT shutting down the warm VM.
    drop(lease1);
    let detached = mgr1.detach_all_warm().await.unwrap();
    assert_eq!(detached, 1);
    assert!(
        fake.is_running(&spec.vm_id),
        "warm VM must stay running after CLI detach"
    );
    assert!(
        !is_home_disk_lock_held(&spec.layers.home_disk_path),
        "home disk lock must be released after detach so next launch can attach"
    );
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get(&spec.vm_id)
            .map(String::as_str),
        Some("gen-warm-1"),
        "live pin must remain while warm VM is running"
    );

    // GC must protect gen-warm-1 because the warm VM still pins it, while deleting unpinned gen-warm-2.
    let gc = store.gc(false).unwrap();
    assert!(gc.kept.contains(&"gen-warm-1".to_string()));
    assert!(gc.deleted.contains(&"gen-warm-2".to_string()));

    // A brand-new VmManager (simulating a second CLI process) immediately attaches to the warm VM.
    let mgr2 = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let lease2 = mgr2.acquire_session(&spec, "sess-2").await.unwrap();
    assert_eq!(
        lease2.handle.runtime_id, rt1,
        "second launch must reuse the exact warm VM runtime_id with zero cold boot"
    );
    assert_eq!(fake.ensure_count(&spec.vm_id), 2);
    assert!(
        fake.shutdown_records().is_empty(),
        "warm attach must perform zero shutdowns / cold reboots"
    );
    assert!(is_home_disk_lock_held(&spec.layers.home_disk_path));

    // A concurrent third launch while sess-2 holds the lock MUST fail closed with LockConflict.
    let mgr3 = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let conflict = mgr3
        .acquire_session(&spec, "sess-3")
        .await
        .expect_err("concurrent launch on same warm account must fail closed");
    assert!(
        matches!(conflict, VmError::LockConflict(_)),
        "got: {conflict:?}"
    );
    assert!(fake.is_running(&spec.vm_id));

    drop(lease2);
    mgr2.detach_all_warm().await.unwrap();
}

#[tokio::test]
async fn warm_vm_drift_recycles_when_idle_and_refuses_when_active() {
    let tmp = tempfile::tempdir().unwrap();
    let store_dir = tmp.path().join("images");
    let store = Arc::new(ImageStore::open(&store_dir));
    std::fs::create_dir_all(store.generations_dir().join("gen-a")).unwrap();
    std::fs::write(store.generations_dir().join("gen-a/manifest.json"), b"{}").unwrap();
    std::fs::create_dir_all(store.generations_dir().join("gen-b")).unwrap();
    std::fs::write(store.generations_dir().join("gen-b/manifest.json"), b"{}").unwrap();
    std::fs::create_dir_all(store.refs_dir()).unwrap();

    let fake = Arc::new(FakeVmBackend::new().with_persistent_warm_vm(true));
    let mgr1 = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));

    let mut spec_a = sample_spec(
        tmp.path(),
        "acct-drift",
        "vm-acct-drift",
        Duration::from_secs(600),
    );
    spec_a.generation_id = "gen-a".to_string();
    spec_a.regional_profile = Some(RegionalProfile {
        timezone: "Asia/Shanghai".into(),
        locale: "zh_CN.UTF-8".into(),
        country_code: "CN".into(),
    });
    std::fs::create_dir_all(spec_a.layers.home_disk_path.parent().unwrap()).unwrap();
    std::fs::write(&spec_a.layers.home_disk_path, b"home").unwrap();

    let lease1 = mgr1.acquire_session(&spec_a, "s-a").await.unwrap();
    let rt_a = lease1.handle.runtime_id.clone();
    drop(lease1);
    mgr1.detach_all_warm().await.unwrap();

    // Spec with drifted generation while active_connections > 0 MUST refuse to recycle!
    let mut spec_b = spec_a.clone();
    spec_b.generation_id = "gen-b".to_string();
    fake.set_active_connections(&spec_a.vm_id, 1);
    let mgr_busy = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let busy_err = mgr_busy
        .acquire_session(&spec_b, "s-busy")
        .await
        .expect_err("drifted warm VM with active session must fail closed");
    assert!(
        matches!(busy_err, VmError::LockConflict(_)),
        "got: {busy_err:?}"
    );

    // Once idle, drifted generation gracefully recycles onto gen-b and updates the ref pin.
    fake.set_active_connections(&spec_a.vm_id, 0);
    let mgr2 = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let lease2 = mgr2.acquire_session(&spec_b, "s-b").await.unwrap();
    let rt_b = lease2.handle.runtime_id.clone();
    assert_ne!(
        rt_b, rt_a,
        "drifted warm VM must recycle to a fresh runtime_id"
    );
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get(&spec_b.vm_id)
            .map(String::as_str),
        Some("gen-b")
    );
    drop(lease2);
    mgr2.detach_all_warm().await.unwrap();

    // Regional profile drift while idle also recycles cleanly.
    let mut spec_c = spec_b.clone();
    spec_c.regional_profile = Some(RegionalProfile {
        timezone: "America/Los_Angeles".into(),
        locale: "en_US.UTF-8".into(),
        country_code: "US".into(),
    });
    let mgr3 = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let lease3 = mgr3.acquire_session(&spec_c, "s-c").await.unwrap();
    assert_ne!(lease3.handle.runtime_id, rt_b);
    drop(lease3);
    mgr3.detach_all_warm().await.unwrap();
}

#[cfg(unix)]
#[test]
fn unix_vmhost_daemon_roundtrip_warm_reuse_prewarm_and_singleton_lock() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicBool;

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let sock_path = tmp.path().join("vmhost.sock");
    let lock_path = tmp.path().join("vmhost.lock");
    let reg_path = tmp.path().join("warm-vms.json");

    let fake1 = Arc::new(FakeVmBackend::new());
    let stop1 = Arc::new(AtomicBool::new(false));
    let cfg1 = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path: lock_path.clone(),
        warm_registry_path: reg_path.clone(),
        no_prewarm: true,
        max_prewarm: 4,
    };

    let d1_backend = Arc::clone(&fake1) as Arc<dyn VmBackend>;
    let d1_cfg = cfg1.clone();
    let d1_stop = Arc::clone(&stop1);
    let d1_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d1_backend, d1_cfg, d1_stop, false).unwrap();
    });

    // Wait for daemon socket to come online.
    let deadline = Instant::now() + Duration::from_secs(5);
    let ping = loop {
        if let Some(p) = probe_unix_vmhost_socket(&sock_path) {
            break p;
        }
        assert!(
            Instant::now() < deadline,
            "unix vmhost daemon did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(ping.warm_vm);
    assert_eq!(ping.backend_name, "fake");

    // Socket permissions must be owner-only 0600.
    let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600, "vmhost.sock must have 0600 permissions");

    // A duplicate daemon on the same lock_path must fail closed with LockConflict.
    let dup_err = run_unix_vmhost_daemon(
        Arc::new(FakeVmBackend::new()),
        cfg1.clone(),
        Arc::new(AtomicBool::new(true)),
        false,
    )
    .expect_err("duplicate unix vmhost daemon must fail singleton flock");
    assert!(
        matches!(dup_err, VmError::LockConflict(_)),
        "got: {dup_err:?}"
    );

    let client = UnixVmHostBackend::new("fake", sock_path.clone());
    let caps = client.probe_host();
    assert!(caps.available);

    let mut spec = sample_spec(
        &state_dir,
        "acct-u1",
        "vm-acct-u1",
        Duration::from_secs(600),
    );
    spec.generation_id = "gen-u1".into();
    std::fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    std::fs::write(&spec.layers.kernel_path, b"k").unwrap();
    std::fs::write(&spec.layers.base_layer_path, b"b").unwrap();
    std::fs::write(&spec.layers.agents_layer_path, b"a").unwrap();
    std::fs::write(&spec.layers.home_disk_path, b"h").unwrap();

    // First EnsureVm cold-boots and persists warm-vms.json.
    let h1 = client.ensure_vm(&spec).unwrap();
    assert_eq!(fake1.ensure_count(&spec.vm_id), 1);

    let reg_mode = std::fs::metadata(&reg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(reg_mode, 0o600, "warm-vms.json must have 0600 permissions");

    // Second EnsureVm with same spec reuses warm VM without re-booting.
    let h2 = client.ensure_vm(&spec).unwrap();
    assert_eq!(h2.runtime_id, h1.runtime_id);
    assert_eq!(fake1.ensure_count(&spec.vm_id), 1);

    let listed = client.list_warm_vms().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].vm_id, "vm-acct-u1");
    assert_eq!(listed[0].generation_id.as_deref(), Some("gen-u1"));

    // Direct EnsureVm with drifted spec fails closed (`recycle_if_idle=false`)
    // so running VMs are never silently destroyed without guest confirmation;
    // explicit shutdown + EnsureVm then cleanly boots gen-u2.
    let mut spec2 = spec.clone();
    spec2.generation_id = "gen-u2".into();
    let drift_err = client
        .ensure_vm(&spec2)
        .expect_err("direct ensure_vm with drifted spec must fail closed without explicit recycle");
    assert!(
        drift_err.to_string().contains("mismatched spec digest"),
        "got: {drift_err:?}"
    );
    // Round 10 P1-2: Even if a caller explicitly sets `recycle_if_idle: true` on
    // a live running VM, the multi-session daemon MUST refuse daemon-side force
    // recycling and preserve the running VM until manager-mediated graceful shutdown!
    let recycle_resp = client
        .send_rpc(&crate::vm::UnixVmHostRequest::EnsureVm {
            spec: Box::new(spec2.clone()),
            recycle_if_idle: true,
            persist_warm: true,
            session_owner_token: None,
        })
        .unwrap();
    match recycle_resp {
        crate::vm::UnixVmHostResponse::Error { message } => {
            assert!(
                message.contains("mismatched spec digest")
                    && message.contains("manager-mediated graceful shutdown"),
                "unexpected recycle rejection message: {message}"
            );
        }
        other => panic!("expected daemon recycle_if_idle rejection, got {other:?}"),
    }
    assert!(fake1.is_running(&spec.vm_id));
    client
        .shutdown_graceful(&h1, true, Duration::from_secs(3))
        .unwrap();
    let h3 = client.ensure_vm(&spec2).unwrap();
    assert_ne!(h3.runtime_id, h1.runtime_id);

    // Stop daemon 1 cleanly.
    stop1.store(true, std::sync::atomic::Ordering::Release);
    d1_thread.join().unwrap();

    // Start daemon 2 with pre-warming enabled -> must automatically boot persisted vm-acct-u1!
    let fake2 = Arc::new(FakeVmBackend::new());
    let stop2 = Arc::new(AtomicBool::new(false));
    let cfg2 = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path: lock_path.clone(),
        warm_registry_path: reg_path.clone(),
        no_prewarm: false,
        max_prewarm: 4,
    };
    let d2_backend = Arc::clone(&fake2) as Arc<dyn VmBackend>;
    let d2_cfg = cfg2.clone();
    let d2_stop = Arc::clone(&stop2);
    let d2_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d2_backend, d2_cfg, d2_stop, false).unwrap();
    });

    let deadline2 = Instant::now() + Duration::from_secs(5);
    let prewarmed_runtime_id = loop {
        if let Some(p) = probe_unix_vmhost_socket(&sock_path)
            && p.warm_vm
        {
            let vms = client.list_warm_vms().unwrap_or_default();
            if let Some(v) = vms.iter().find(|v| v.vm_id == "vm-acct-u1" && v.prewarmed) {
                assert_eq!(v.generation_id.as_deref(), Some("gen-u2"));
                break v.runtime_id.clone();
            }
        }
        assert!(
            Instant::now() < deadline2,
            "daemon 2 did not pre-warm vm-acct-u1 from warm-vms.json"
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    // Stale handle `h3` from daemon 1 MUST be rejected by daemon 2; matching live handle succeeds!
    assert!(matches!(
        client.shutdown_graceful(&h3, true, Duration::from_secs(3)),
        Err(VmError::LockConflict(_))
    ));
    let mut h3_live = h3.clone();
    h3_live.runtime_id = prewarmed_runtime_id;
    client
        .shutdown_graceful(&h3_live, true, Duration::from_secs(3))
        .unwrap();
    assert!(client.list_warm_vms().unwrap().is_empty());
    let persisted = UnixWarmVmRegistryFile::load(&reg_path).unwrap();
    assert!(persisted.vms.is_empty());

    stop2.store(true, std::sync::atomic::Ordering::Release);
    d2_thread.join().unwrap();
}

#[test]
fn windows_scheduled_task_xml_and_unix_service_units_are_valid() {
    let win_cfg = VmHostServiceConfig {
        vmhost_exe_win: r"C:\Users\alice\.local\bin\berth-vmhost.exe".into(),
        pipe_path: r"\\.\pipe\Berth\vmhost".into(),
        auth_key_win: r"C:\Users\alice\.local\state\berth\vm\vmhost.key".into(),
        warm_registry_win: r"C:\Users\alice\.local\state\berth\vm\warm-vms.json".into(),
        log_file_win: r"C:\Users\alice\.local\state\berth\vm\vmhost.log".into(),
        owner_sid: "S-1-5-21-1000-2000-3000-1001".into(),
        working_dir_win: r"C:\Users\alice\.local\state\berth\vm".into(),
    };
    let xml = build_vmhost_scheduled_task_xml(&win_cfg).unwrap();
    assert!(xml.contains("<UserId>S-1-5-18</UserId>"));
    assert!(xml.contains("<BootTrigger>"));
    assert!(xml.contains("<LogonTrigger>"));
    assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    assert!(xml.contains("<RestartOnFailure>"));
    assert!(xml.contains("--owner-sid"));
    assert!(xml.contains("--warm-registry"));
    assert!(xml.contains("--log-file"));

    let bom_bytes = encode_utf16le_bom(&xml);
    assert_eq!(&bom_bytes[..2], &[0xFF, 0xFE]);

    // Invalid SID must fail closed.
    let mut bad_cfg = win_cfg.clone();
    bad_cfg.owner_sid = "NOT-A-SID".into();
    assert!(build_vmhost_scheduled_task_xml(&bad_cfg).is_err());

    // macOS LaunchAgent plist generation & validation.
    let plist = build_macos_launchagent_plist(
        Path::new("/Users/alice/.local/bin/berth"),
        Path::new("/Users/alice/.local/state/berth"),
        Path::new("/Users/alice/.local/state/berth/vm/vmhost.log"),
    )
    .unwrap();
    assert!(plist.contains("<string>com.berth.vmhost</string>"));
    assert!(plist.contains("<key>RunAtLoad</key>"));
    assert!(plist.contains("<key>KeepAlive</key>"));
    assert!(plist.contains("<string>service</string>"));
    assert!(plist.contains("<string>run</string>"));
    assert!(
        build_macos_launchagent_plist(
            Path::new("relative/berth"),
            Path::new("/tmp/s"),
            Path::new("/tmp/l"),
        )
        .is_err()
    );

    // Linux systemd --user unit generation & validation.
    let unit = build_linux_systemd_user_unit(
        Path::new("/home/alice/.local/bin/berth"),
        Path::new("/home/alice/.local/state/berth"),
        Path::new("/home/alice/.local/state/berth/vm/vmhost.log"),
    )
    .unwrap();
    assert!(unit.contains("ExecStart=\"/home/alice/.local/bin/berth\" vm service run --state-dir \"/home/alice/.local/state/berth\""));
    assert!(unit.contains("Restart=always"));
    assert!(unit.contains("RestartSec=3"));
    assert!(unit.contains("WantedBy=default.target"));
    assert!(
        build_linux_systemd_user_unit(
            Path::new("relative/berth"),
            Path::new("/tmp/s"),
            Path::new("/tmp/l"),
        )
        .is_err()
    );

    // Systemd unit escapes literal `%` in user paths while preserving `%h/.local/bin`.
    let pct_unit = build_linux_systemd_user_unit(
        Path::new("/home/a%20b/bin/berth"),
        Path::new("/home/a%20b/state"),
        Path::new("/home/a%20b/vmhost.log"),
    )
    .unwrap();
    assert!(pct_unit.contains("/home/a%%20b/bin/berth"));
    assert!(pct_unit.contains("/home/a%%20b/state"));
    assert!(pct_unit.contains("StandardOutput=append:/home/a%%20b/vmhost.log"));
    assert!(pct_unit.contains("%h/.local/bin"));
}

#[cfg(unix)]
#[tokio::test]
async fn vm_manager_with_unix_vmhost_daemon_reattaches_blocks_direct_fallback_and_recycles_drift() {
    use std::sync::atomic::AtomicBool;

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let store_dir = tmp.path().join("images");
    let store = Arc::new(ImageStore::open(&store_dir));
    std::fs::create_dir_all(store.generations_dir().join("gen-u-1")).unwrap();
    std::fs::write(store.generations_dir().join("gen-u-1/manifest.json"), b"{}").unwrap();
    std::fs::create_dir_all(store.generations_dir().join("gen-u-2")).unwrap();
    std::fs::write(store.generations_dir().join("gen-u-2/manifest.json"), b"{}").unwrap();
    std::fs::create_dir_all(store.refs_dir()).unwrap();

    let sock_path = tmp.path().join("vmhost-e2e.sock");
    let lock_path = tmp.path().join("vmhost-e2e.lock");
    let reg_path = tmp.path().join("warm-vms-e2e.json");

    let fake = Arc::new(FakeVmBackend::new());
    let stop = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 4,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline, "daemon did not start");
        std::thread::sleep(Duration::from_millis(20));
    }

    let make_client = || {
        let f = Arc::clone(&fake);
        Arc::new(
            UnixVmHostBackend::new("fake", sock_path.clone())
                .with_transport_override(Arc::new(move |h| f.open_transport(h))),
        ) as Arc<dyn VmBackend>
    };

    let mut spec = sample_spec(
        &state_dir,
        "acct-e2e",
        "vm-acct-e2e",
        Duration::from_secs(600),
    );
    spec.generation_id = "gen-u-1".into();
    std::fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    std::fs::write(&spec.layers.kernel_path, b"k").unwrap();
    std::fs::write(&spec.layers.base_layer_path, b"b").unwrap();
    std::fs::write(&spec.layers.agents_layer_path, b"a").unwrap();
    std::fs::write(&spec.layers.home_disk_path, b"h").unwrap();

    // 1. Session 1 cold-boots via VmManager + UnixVmHostBackend.
    let mgr1 = VmManager::new(make_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let lease1 = mgr1.acquire_session(&spec, "s1").await.unwrap();
    let rt1 = lease1.handle.runtime_id.clone();

    // Unresolved projection MUST block warm detach and keep transport open!
    lease1.transport.mark_projection_unresolved("s1");
    let detach_refused = mgr1
        .detach_all_warm()
        .await
        .expect_err("unresolved projection must refuse warm detach");
    assert!(matches!(detach_refused, VmError::SessionSync(_)));
    assert!(!lease1.transport.is_closed());
    lease1.transport.mark_projection_resolved("s1");

    // Clean detach releases session lock while daemon keeps VM + VM-lifetime home.img.lock.
    drop(lease1);
    assert_eq!(mgr1.detach_all_warm().await.unwrap(), 1);
    assert!(fake.is_running(&spec.vm_id));
    assert!(
        is_home_disk_lock_held(&spec.layers.home_disk_path),
        "daemon must retain VM-lifetime <home>.lock across CLI detach"
    );

    // 2. Direct-backend fallback (e.g. BERTH_VM_NO_WARM=1) MUST fail closed with LockConflict!
    let direct_mgr = VmManager::new(
        Arc::new(FakeVmBackend::new()) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let dual_writer_err = direct_mgr
        .acquire_session(&spec, "s-direct")
        .await
        .expect_err("direct backend must NEVER launch a second VM against running warm home disk");
    assert!(
        matches!(dual_writer_err, VmError::LockConflict(_)),
        "got: {dual_writer_err:?}"
    );

    // 3. Session 2 immediately reattaches via VmManager WITHOUT rejecting its own session lock!
    let mgr2 = VmManager::new(make_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let lease2 = mgr2.acquire_session(&spec, "s2").await.unwrap();
    assert_eq!(
        lease2.handle.runtime_id, rt1,
        "sequential VmManager reattach must reuse exact warm runtime_id"
    );

    // 4. With multi_session, a concurrent sibling Session 3 on the SAME spec
    //    reattaches cleanly while a mismatched generation fails closed with LockConflict!
    let mgr3 = VmManager::new(make_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let lease3 = mgr3
        .acquire_session(&spec, "s3")
        .await
        .expect("concurrent same-spec session must share warm VM under multi_session");
    assert_eq!(
        lease3.handle.runtime_id, rt1,
        "concurrent sibling session must share the exact warm runtime_id"
    );

    let mut spec_mismatch = spec.clone();
    spec_mismatch.generation_id = "gen-u-2".into();
    let mgr_mismatch = VmManager::new(make_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let mismatch_err = mgr_mismatch
        .acquire_session(&spec_mismatch, "s-mismatch")
        .await
        .expect_err("concurrent session with mismatched generation must fail closed");
    assert!(
        matches!(mismatch_err, VmError::LockConflict(_)),
        "got: {mismatch_err:?}"
    );

    drop(lease3);
    assert_eq!(mgr3.detach_all_warm().await.unwrap(), 1);
    drop(lease2);
    assert_eq!(mgr2.detach_all_warm().await.unwrap(), 1);

    // 5. Drifted generation recycles cleanly through VmManager + UnixVmHostBackend!
    let mut spec2 = spec.clone();
    spec2.generation_id = "gen-u-2".into();
    let mgr4 = VmManager::new(make_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let lease4 = mgr4.acquire_session(&spec2, "s4").await.unwrap();
    assert_ne!(
        lease4.handle.runtime_id, rt1,
        "drifted generation must recycle onto a fresh warm VM"
    );
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get(&spec.vm_id)
            .map(String::as_str),
        Some("gen-u-2")
    );
    drop(lease4);
    assert_eq!(mgr4.detach_all_warm().await.unwrap(), 1);

    stop.store(true, std::sync::atomic::Ordering::Release);
    d_thread.join().unwrap();
}

#[cfg(unix)]
#[test]
fn unix_vmhost_long_state_dirs_produce_distinct_fallback_sockets() {
    let long_a = PathBuf::from(format!("/tmp/{}/state-a", "a".repeat(80)));
    let long_b = PathBuf::from(format!("/tmp/{}/state-b", "a".repeat(80)));
    let sock_a = resolve_unix_vmhost_socket_path(&long_a);
    let sock_b = resolve_unix_vmhost_socket_path(&long_b);
    assert_ne!(
        sock_a, sock_b,
        "distinct long state directories must NEVER collide on /tmp fallback socket"
    );
    assert!(sock_a.to_string_lossy().len() <= 85);
    assert!(sock_b.to_string_lossy().len() <= 85);
}

#[cfg(unix)]
#[tokio::test]
async fn warm_vm_busy_open_transport_direct_first_and_persisted_drift_fail_closed_cleanly() {
    use std::sync::atomic::AtomicBool;

    let tmp = tempfile::tempdir().unwrap();
    let store_dir = tmp.path().join("images");
    let store = Arc::new(ImageStore::open(&store_dir));
    for g in [
        "gen-busy",
        "gen-dir-a",
        "gen-dir-b",
        "gen-pers-old",
        "gen-pers-new",
    ] {
        std::fs::create_dir_all(store.generations_dir().join(g)).unwrap();
        std::fs::write(store.generations_dir().join(g).join("manifest.json"), b"{}").unwrap();
    }
    std::fs::create_dir_all(store.refs_dir()).unwrap();

    // 1. P0 #1: Busy LockConflict from `open_transport` on warm VM MUST preserve live VM & ref pin.
    let fake_busy = Arc::new(FakeVmBackend::new().with_persistent_warm_vm(true));
    let mut spec_busy = sample_spec(
        tmp.path(),
        "acct-busy",
        "vm-acct-busy",
        Duration::from_secs(600),
    );
    spec_busy.generation_id = "gen-busy".into();
    std::fs::create_dir_all(spec_busy.layers.home_disk_path.parent().unwrap()).unwrap();
    std::fs::write(&spec_busy.layers.home_disk_path, b"home").unwrap();

    let mgr_b1 = VmManager::new(
        Arc::clone(&fake_busy) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let lease_b1 = mgr_b1.acquire_session(&spec_busy, "sb1").await.unwrap();
    drop(lease_b1);
    mgr_b1.detach_all_warm().await.unwrap();

    fake_busy.set_faults(FakeFaultConfig {
        fail_open_transport: Some("VM 'vm-acct-busy' is busy (1 active session)".into()),
        ..FakeFaultConfig::default()
    });
    let mgr_b2 = VmManager::new(
        Arc::clone(&fake_busy) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let err_busy = mgr_b2
        .acquire_session(&spec_busy, "sb2")
        .await
        .expect_err("busy open_transport must fail closed with LockConflict");
    assert!(
        matches!(err_busy, VmError::LockConflict(_)),
        "got: {err_busy:?}"
    );
    assert!(
        fake_busy.is_running(&spec_busy.vm_id),
        "busy open_transport must NEVER force_kill the existing live warm VM"
    );
    assert!(
        fake_busy.shutdown_records().is_empty(),
        "busy open_transport must trigger zero shutdown/force_kill calls"
    );
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get(&spec_busy.vm_id)
            .map(String::as_str),
        Some("gen-busy")
    );

    // 2. P0 #3: Host-side unpreserved projection marker blocks drift recycling across CLI restarts.
    crate::vm::write_unpreserved_projection_marker(
        &spec_busy.layers.home_disk_path,
        &spec_busy.vm_id,
        "volatile tmpfs turn unpreserved",
    )
    .unwrap();
    fake_busy.set_faults(FakeFaultConfig::default());
    let mut spec_busy_drift = spec_busy.clone();
    spec_busy_drift.generation_id = "gen-dir-b".into();
    let mgr_b3 = VmManager::new(
        Arc::clone(&fake_busy) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let err_marker = mgr_b3
        .acquire_session(&spec_busy_drift, "sb3")
        .await
        .expect_err("unpreserved projection marker must block drift recycling");
    assert!(
        matches!(err_marker, VmError::SessionSync(_)),
        "got: {err_marker:?}"
    );
    assert!(fake_busy.is_running(&spec_busy.vm_id));
    crate::vm::clear_unpreserved_projection_marker(&spec_busy.layers.home_disk_path);

    // 3. P1 #5 & P1 #8: Direct-first keeps pin, and persisted non-running generation drift recovers.
    let sock_path = tmp.path().join("vmhost-p1.sock");
    let lock_path = tmp.path().join("vmhost-p1.lock");
    let reg_path = tmp.path().join("warm-vms-p1.json");
    let fake_daemon = Arc::new(FakeVmBackend::new());
    fake_daemon.set_guest_hook(Arc::new(|_handle, guest_tr| {
        tokio::spawn(async move {
            while let Some(stream) = guest_tr.accept_channel().await {
                if stream.channel() == ChannelKind::Control {
                    while let Ok(Some(env)) = stream.recv_control().await {
                        if matches!(env.payload, berth_protocol::ControlMessage::Shutdown { .. }) {
                            let _ = stream
                                .send_control(&berth_protocol::ControlEnvelope::new(
                                    env.id,
                                    berth_protocol::ControlMessage::SessionProjectionDrained {
                                        session_id: "__shutdown_ready__".to_string(),
                                        synced_chunks: 0,
                                        synced_files: 0,
                                    },
                                ))
                                .await;
                            guest_tr.close().await;
                            return;
                        }
                    }
                }
            }
        });
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let mut pre_reg = UnixWarmVmRegistryFile::default();
    let mut spec_pers_old = sample_spec(
        tmp.path(),
        "acct-pers",
        "vm-acct-pers",
        Duration::from_secs(600),
    );
    spec_pers_old.generation_id = "gen-pers-old".into();
    std::fs::create_dir_all(spec_pers_old.layers.home_disk_path.parent().unwrap()).unwrap();
    std::fs::write(&spec_pers_old.layers.kernel_path, b"k").unwrap();
    std::fs::write(&spec_pers_old.layers.base_layer_path, b"b").unwrap();
    std::fs::write(&spec_pers_old.layers.agents_layer_path, b"a").unwrap();
    std::fs::write(&spec_pers_old.layers.home_disk_path, b"h").unwrap();
    pre_reg.upsert("vm-acct-pers", spec_pers_old.clone(), 100);
    pre_reg.save_atomic(&reg_path).unwrap();
    store
        .acquire_ref("vm-acct-pers", Some("gen-pers-old"))
        .unwrap();

    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&fake_daemon) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    let make_client = || {
        let f = Arc::clone(&fake_daemon);
        Arc::new(
            UnixVmHostBackend::new("fake", sock_path.clone())
                .with_transport_override(Arc::new(move |h| f.open_transport(h))),
        ) as Arc<dyn VmBackend>
    };

    // P1 #5: Direct-first on gen-dir-a holds <home>.lock and pins gen-dir-a;
    // daemon-mode launch requesting gen-dir-b MUST fail closed and preserve gen-dir-a pin!
    let mut spec_dir_a = sample_spec(
        tmp.path(),
        "acct-dir",
        "vm-acct-dir",
        Duration::from_secs(600),
    );
    spec_dir_a.generation_id = "gen-dir-a".into();
    std::fs::create_dir_all(spec_dir_a.layers.home_disk_path.parent().unwrap()).unwrap();
    std::fs::write(&spec_dir_a.layers.home_disk_path, b"h").unwrap();
    let direct_mgr = VmManager::new(
        Arc::new(FakeVmBackend::new()) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let _direct_lease = direct_mgr
        .acquire_session(&spec_dir_a, "sd1")
        .await
        .unwrap();
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get("vm-acct-dir")
            .map(String::as_str),
        Some("gen-dir-a")
    );

    let mut spec_dir_b = spec_dir_a.clone();
    spec_dir_b.generation_id = "gen-dir-b".into();
    let daemon_mgr_dir = VmManager::new(make_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let dir_conflict = daemon_mgr_dir
        .acquire_session(&spec_dir_b, "sd2")
        .await
        .expect_err("daemon launch against direct-first VM must fail closed");
    assert!(
        matches!(dir_conflict, VmError::LockConflict(_)),
        "got: {dir_conflict:?}"
    );
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get("vm-acct-dir")
            .map(String::as_str),
        Some("gen-dir-a"),
        "direct-first VM's generation pin MUST remain intact"
    );
    drop(_direct_lease);
    direct_mgr.shutdown_all(false).await.unwrap();

    // P1 #8: Persisted non-running record on gen-pers-old with stale pin ->
    // daemon-mode launch requesting gen-pers-new clears stale entry/pin and boots cleanly!
    let mut spec_pers_new = spec_pers_old.clone();
    spec_pers_new.generation_id = "gen-pers-new".into();
    let mgr_pers = VmManager::new(make_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let lease_pers = mgr_pers
        .acquire_session(&spec_pers_new, "sp1")
        .await
        .expect("drifted persisted non-running record must not block reattachment");
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get("vm-acct-pers")
            .map(String::as_str),
        Some("gen-pers-new")
    );
    drop(lease_pers);
    // Ordinary non-detach shutdown on UnixVmHostBackend must pass its session owner token cleanly!
    mgr_pers.shutdown_all(true).await.unwrap();

    stop.store(true, std::sync::atomic::Ordering::Release);
    d_thread.join().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn warm_vm_round3_safety_invariants_preserve_live_vm_and_corrupt_registry() {
    use std::sync::atomic::AtomicBool;

    let tmp = tempfile::tempdir().unwrap();
    let store_dir = tmp.path().join("images");
    let store = Arc::new(ImageStore::open(&store_dir));
    std::fs::create_dir_all(store.generations_dir().join("gen-r3")).unwrap();
    std::fs::write(store.generations_dir().join("gen-r3/manifest.json"), b"{}").unwrap();
    std::fs::create_dir_all(store.refs_dir()).unwrap();

    // 1. P0 #1: Failed warm reattachment (`ensure_vm` returns Backend error, e.g.
    //    registry save failure) MUST preserve live warm VM and generation pin!
    let fake = Arc::new(FakeVmBackend::new().with_persistent_warm_vm(true));
    let mut spec = sample_spec(
        tmp.path(),
        "acct-r3",
        "vm-acct-r3",
        Duration::from_secs(600),
    );
    spec.generation_id = "gen-r3".into();
    std::fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    std::fs::write(&spec.layers.home_disk_path, b"home").unwrap();

    let mgr1 = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let lease1 = mgr1.acquire_session(&spec, "r3-1").await.unwrap();
    drop(lease1);
    mgr1.detach_all_warm().await.unwrap();

    fake.set_faults(FakeFaultConfig {
        fail_ensure_vm: Some("failed persisting warm VM registry".into()),
        ..FakeFaultConfig::default()
    });
    let mgr2 = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let ensure_err = mgr2
        .acquire_session(&spec, "r3-2")
        .await
        .expect_err("failed warm reattach must surface backend error");
    assert!(
        ensure_err.to_string().contains("failed persisting"),
        "got: {ensure_err:?}"
    );
    assert!(
        fake.is_running(&spec.vm_id),
        "failed warm reattach MUST preserve existing live warm VM"
    );
    assert!(
        fake.shutdown_records().is_empty(),
        "failed warm reattach MUST NOT call force_kill"
    );
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get(&spec.vm_id)
            .map(String::as_str),
        Some("gen-r3"),
        "failed warm reattach MUST preserve generation ref pin"
    );

    // 2. P0 #4: Durable projection marker blocks forced teardown without guest confirmation.
    fake.set_faults(FakeFaultConfig::default());
    crate::vm::write_unpreserved_projection_marker(
        &spec.layers.home_disk_path,
        &spec.vm_id,
        "unrecovered volatile tmpfs",
    )
    .unwrap();
    let mgr3 = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));
    let lease3 = mgr3.acquire_session(&spec, "r3-3").await.unwrap();
    drop(lease3);
    let shutdown_err = mgr3
        .shutdown_all(false)
        .await
        .expect_err("durable projection marker must refuse shutdown without __shutdown_ready__");
    assert!(
        matches!(shutdown_err, VmError::SessionSync(_)),
        "got: {shutdown_err:?}"
    );
    assert!(
        crate::vm::read_unpreserved_projection_marker(&spec.layers.home_disk_path).is_some(),
        "durable projection marker MUST remain intact when guest has not confirmed safe shutdown"
    );
    assert!(fake.is_running(&spec.vm_id));
    crate::vm::clear_unpreserved_projection_marker(&spec.layers.home_disk_path);

    // 3. P1 #11: Corrupt `warm-vms.json` disables writes and preserves original bytes on disk.
    let sock_path = tmp.path().join("vmhost-corrupt.sock");
    let lock_path = tmp.path().join("vmhost-corrupt.lock");
    let reg_path = tmp.path().join("warm-vms-corrupt.json");
    let corrupt_bytes = b"{ not valid json !!!";
    std::fs::write(&reg_path, corrupt_bytes).unwrap();

    let fake_c = Arc::new(FakeVmBackend::new());
    let stop_c = Arc::new(AtomicBool::new(false));
    let cfg_c = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path.clone(),
        no_prewarm: false,
        max_prewarm: 4,
    };
    let dc_backend = Arc::clone(&fake_c) as Arc<dyn VmBackend>;
    let dc_stop = Arc::clone(&stop_c);
    let dc_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(dc_backend, cfg_c, dc_stop, false).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    let client_c = UnixVmHostBackend::new("fake", sock_path.clone());
    let mut spec_c = sample_spec(
        tmp.path(),
        "acct-corrupt",
        "vm-acct-corrupt",
        Duration::from_secs(600),
    );
    spec_c.generation_id = "gen-r3".into();
    std::fs::create_dir_all(spec_c.layers.home_disk_path.parent().unwrap()).unwrap();
    std::fs::write(&spec_c.layers.home_disk_path, b"home").unwrap();

    let list_err = client_c
        .list_warm_vms()
        .expect_err("corrupt warm-vms.json must fail ListVms instead of confirming empty absence");
    assert!(
        list_err.to_string().contains("failed to load on startup"),
        "got: {list_err:?}"
    );
    let reg_err = client_c
        .ensure_vm(&spec_c)
        .expect_err("corrupt warm-vms.json must refuse registry write");
    assert!(
        reg_err.to_string().contains("failed to load on startup"),
        "got: {reg_err:?}"
    );
    assert_eq!(
        std::fs::read(&reg_path).unwrap(),
        corrupt_bytes,
        "corrupt warm-vms.json MUST NOT be overwritten with empty state"
    );
    assert!(
        !fake_c.is_running(&spec_c.vm_id),
        "freshly created VM must be rolled back when registry write fails"
    );

    stop_c.store(true, std::sync::atomic::Ordering::Release);
    dc_thread.join().unwrap();

    // 4. P1 #9: Quiesce atomically blocks new admissions and resumes cleanly on rollback.
    let sock_q = tmp.path().join("vmhost-quiesce.sock");
    let lock_q = tmp.path().join("vmhost-quiesce.lock");
    let reg_q = tmp.path().join("warm-vms-quiesce.json");
    let fake_q = Arc::new(FakeVmBackend::new());
    let stop_q = Arc::new(AtomicBool::new(false));
    let cfg_q = UnixVmHostDaemonConfig {
        socket_path: sock_q.clone(),
        lock_path: lock_q,
        warm_registry_path: reg_q,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let dq_backend = Arc::clone(&fake_q) as Arc<dyn VmBackend>;
    let dq_stop = Arc::clone(&stop_q);
    let dq_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(dq_backend, cfg_q, dq_stop, false).unwrap();
    });
    let deadline_q = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_q).is_none() {
        assert!(Instant::now() < deadline_q);
        std::thread::sleep(Duration::from_millis(20));
    }
    let client_q = UnixVmHostBackend::new("fake", sock_q.clone());
    client_q.quiesce(true).unwrap();
    let q_err = client_q
        .ensure_vm(&spec_c)
        .expect_err("quiesced daemon must reject new EnsureVm admissions");
    assert!(q_err.to_string().contains("quiesced"), "got: {q_err:?}");
    client_q.quiesce(false).unwrap();
    let _hq = client_q
        .ensure_vm(&spec_c)
        .expect("resumed daemon must admit EnsureVm again");
    // Quiesce must refuse while a VM is Running!
    let busy_q_err = client_q
        .quiesce(true)
        .expect_err("quiesce must refuse while a warm VM is Running");
    assert!(
        busy_q_err.to_string().contains("cannot quiesce"),
        "got: {busy_q_err:?}"
    );
    stop_q.store(true, std::sync::atomic::Ordering::Release);
    dq_thread.join().unwrap();

    // 5. P1 #13: Faithful XML single-pass decoding & systemd ExecStart escaped-quote parsing.
    assert_eq!(
        crate::vm::unix_vmhost::decode_xml_entities_single_pass("/tmp/a&amp;lt;b&apos;c"),
        "/tmp/a&lt;b'c"
    );
    let unit_sample = "ExecStart=\"/usr/local/bin/berth\" vm service run --state-dir \"/var/lib/berth \\\"prod\\\" %%1\"\n";
    assert_eq!(
        crate::vm::unix_vmhost::parse_systemd_exec_start_state_dir(unit_sample),
        Some(PathBuf::from("/var/lib/berth \"prod\" %1"))
    );
    // Unclosed quote fails closed (returns None).
    assert_eq!(
        crate::vm::unix_vmhost::parse_systemd_exec_start_state_dir(
            "ExecStart=\"/usr/local/bin/berth\" --state-dir \"/unclosed"
        ),
        None
    );
}

#[test]
fn workflow_asset_projector_safe_home_symlink_deref_junk_skip_and_escape_rejection() {
    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("home");
    let ai_dir = host_home.join(".claude");
    let shared_skills = host_home.join(".local/share/agent-skills");
    let shared_agents = host_home.join(".agents");
    let ssh_dir = host_home.join(".ssh");
    let outside_dir = tmp.path().join("outside");

    fs::create_dir_all(ai_dir.join("skills")).unwrap();
    fs::create_dir_all(shared_skills.join("pac-skill/references")).unwrap();
    fs::create_dir_all(shared_skills.join("pac-skill/.trash/old")).unwrap();
    fs::create_dir_all(shared_skills.join("pac-skill/.git/objects")).unwrap();
    fs::create_dir_all(shared_skills.join("pac-skill/node_modules/pkg")).unwrap();
    fs::create_dir_all(shared_skills.join("pac-skill/__pycache__")).unwrap();
    fs::create_dir_all(shared_skills.join("pac-skill/.venv/lib")).unwrap();
    fs::create_dir_all(shared_skills.join("pac-skill/venv/lib")).unwrap();
    fs::create_dir_all(shared_skills.join("pac-skill/target/debug")).unwrap();
    fs::create_dir_all(shared_skills.join("pac-skill/dist")).unwrap();
    fs::create_dir_all(shared_skills.join("pac-skill/build")).unwrap();
    fs::create_dir_all(&shared_agents).unwrap();
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    fs::write(shared_agents.join("CLAUDE.md"), b"# Shared Rules\n").unwrap();
    fs::write(
        shared_skills.join("pac-skill/SKILL.md"),
        b"---\nname: pac-skill\n---\nSafe PAC skill.\n",
    )
    .unwrap();
    fs::write(
        shared_skills.join("pac-skill/references/guide.md"),
        b"# Reference\n",
    )
    .unwrap();
    // Junk entries that must all be skipped cleanly.
    fs::write(shared_skills.join("pac-skill/.DS_Store"), b"mac").unwrap();
    fs::write(shared_skills.join("pac-skill/.trash/old/x.md"), b"junk").unwrap();
    fs::write(shared_skills.join("pac-skill/.git/objects/pack"), b"git").unwrap();
    fs::write(shared_skills.join("pac-skill/node_modules/pkg/a.js"), b"js").unwrap();
    fs::write(shared_skills.join("pac-skill/__pycache__/m.pyc"), b"py").unwrap();
    fs::write(shared_skills.join("pac-skill/.venv/lib/x.py"), b"v1").unwrap();
    fs::write(shared_skills.join("pac-skill/venv/lib/y.py"), b"v2").unwrap();
    fs::write(shared_skills.join("pac-skill/target/debug/bin"), b"t").unwrap();
    fs::write(shared_skills.join("pac-skill/dist/bundle.js"), b"d").unwrap();
    fs::write(shared_skills.join("pac-skill/build/out.js"), b"b").unwrap();
    // Credential-like file inside symlinked skill must be rejected individually.
    fs::write(shared_skills.join("pac-skill/sample.pem"), b"not-allowed").unwrap();
    fs::write(ssh_dir.join("id_rsa"), b"SSH-PRIVATE-KEY").unwrap();
    fs::write(outside_dir.join("passwd"), b"root:x:0:0").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(shared_agents.join("CLAUDE.md"), ai_dir.join("CLAUDE.md"))
            .unwrap();
        std::os::unix::fs::symlink(
            shared_skills.join("pac-skill"),
            ai_dir.join("skills/pac-skill"),
        )
        .unwrap();
        // Cyclic symlink inside dereferenced skill must terminate safely.
        std::os::unix::fs::symlink(
            shared_skills.join("pac-skill"),
            shared_skills.join("pac-skill/loop"),
        )
        .unwrap();
        // Escaping symlinks (outside $HOME and sensitive ~/.ssh) MUST fail closed!
        std::os::unix::fs::symlink(
            outside_dir.join("passwd"),
            ai_dir.join("skills/escape-outside.md"),
        )
        .unwrap();
        std::os::unix::fs::symlink(ssh_dir.join("id_rsa"), ai_dir.join("skills/escape-ssh.md"))
            .unwrap();
        // Literal backslash in a Unix filename must be skipped with InvalidPath so
        // deployed `berth-guestd::validate_workflow_rel_path` never rejects the batch.
        fs::write(shared_skills.join(r"pac-skill/bad\name.md"), b"skip me").unwrap();
    }

    // Also verify a top-level skill literally named `build` or `dist` is NOT dropped,
    // while nested `skills/pac-skill/build` and `skills/pac-skill/dist` ARE skipped!
    fs::create_dir_all(ai_dir.join("skills/build")).unwrap();
    fs::write(ai_dir.join("skills/build/SKILL.md"), b"# Build Skill\n").unwrap();

    let reg = AgentRegistry::builtin();
    let spec = reg.resolve("claude").unwrap().workflow_assets();
    let report = WorkflowAssetProjector::default()
        .project(&host_home, &spec, "sess-deref", 1)
        .unwrap();

    // Cross-platform assertion: top-level skill named `build` is preserved.
    assert!(
        report
            .projected_files
            .iter()
            .any(|f| f.rel_path == "skills/build/SKILL.md")
    );

    #[cfg(unix)]
    {
        use base64::Engine as _;

        let rels: Vec<&str> = report
            .projected_files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect();
        assert_eq!(
            rels,
            vec![
                "CLAUDE.md",
                "skills/build/SKILL.md",
                "skills/pac-skill/SKILL.md",
                "skills/pac-skill/references/guide.md",
            ]
        );
        // Plain static read-only file bytes only (0o444), zero symlinks.
        for f in &report.projected_files {
            assert_eq!(f.mode, Some(0o444));
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(&f.data_b64)
                .unwrap();
            assert!(!decoded.is_empty());
        }
        assert!(report.diagnostics.iter().any(|d| {
            d.kind == AssetDiagnosticKind::SymlinkEscape && d.rel_path == "skills/escape-outside.md"
        }));
        assert!(report.diagnostics.iter().any(|d| {
            d.kind == AssetDiagnosticKind::SymlinkEscape && d.rel_path == "skills/escape-ssh.md"
        }));
        assert!(report.diagnostics.iter().any(|d| {
            d.kind == AssetDiagnosticKind::SymlinkEscape && d.rel_path == "skills/pac-skill/loop"
        }));
        assert!(report.diagnostics.iter().any(|d| {
            d.kind == AssetDiagnosticKind::ForbiddenSecretFile
                && d.rel_path == "skills/pac-skill/sample.pem"
        }));
        assert!(report.diagnostics.iter().any(|d| {
            d.kind == AssetDiagnosticKind::InvalidPath
                && d.rel_path == r"skills/pac-skill/bad\name.md"
        }));
    }
}

#[test]
fn workflow_asset_projector_tier1_priority_and_hook_home_path_rewrite() {
    use base64::Engine as _;

    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("home");
    let ai_dir = host_home.join(".claude");
    fs::create_dir_all(ai_dir.join("agents")).unwrap();
    fs::create_dir_all(ai_dir.join("hooks")).unwrap();
    fs::create_dir_all(ai_dir.join("skills/aaa-giant/assets/icons")).unwrap();

    fs::write(ai_dir.join("CLAUDE.md"), b"# Rules\n").unwrap();
    fs::write(ai_dir.join("agents/reviewer.md"), b"# Reviewer\n").unwrap();
    let hook_path = ai_dir.join("hooks/pre-tool.sh");
    fs::write(
        &hook_path,
        format!(
            "#!/bin/sh\nexec \"{}/.claude/hooks/helper.sh\" \"$@\"\n",
            host_home.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Bloated skill alphabetically FIRST with 400 SVG icons + 160 nested Tier-2 dirs.
    fs::write(ai_dir.join("skills/aaa-giant/SKILL.md"), b"# Giant\n").unwrap();
    for d in 0..160 {
        let sub = ai_dir.join(format!("skills/aaa-giant/assets/d-{d:03}"));
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("note.txt"), b"x").unwrap();
    }
    for i in 0..400 {
        fs::write(
            ai_dir.join(format!("skills/aaa-giant/assets/icons/icon-{i:04}.svg")),
            b"<svg>icon</svg>\n",
        )
        .unwrap();
    }
    // 40 skills alphabetically AFTER `aaa-giant`.
    for i in 0..40 {
        let dir = ai_dir.join(format!("skills/zzz-skill-{i:02}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), format!("# Skill {i:02}\n")).unwrap();
    }

    let reg = AgentRegistry::builtin();
    let spec = reg.resolve("claude").unwrap().workflow_assets();
    let projector = WorkflowAssetProjector::new(AssetProjectionPolicy {
        allow_all_hooks: true,
        max_files: 50,
        ..AssetProjectionPolicy::default()
    });
    let report = projector
        .project(&host_home, &spec, "sess-tier1", 1)
        .unwrap();

    let rels: BTreeSet<&str> = report
        .projected_files
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert!(rels.contains("CLAUDE.md"));
    assert!(rels.contains("agents/reviewer.md"));
    assert!(rels.contains("hooks/pre-tool.sh"));
    assert!(rels.contains("skills/aaa-giant/SKILL.md"));
    for i in 0..40 {
        let expected = format!("skills/zzz-skill-{i:02}/SKILL.md");
        assert!(
            rels.contains(expected.as_str()),
            "Tier-1 skill entrypoint {expected} MUST be packed before bloated Tier-2 icons"
        );
    }

    let hook_file = report
        .projected_files
        .iter()
        .find(|f| f.rel_path == "hooks/pre-tool.sh")
        .unwrap();
    assert_eq!(hook_file.mode, Some(0o555));
    let hook_text = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(&hook_file.data_b64)
            .unwrap(),
    )
    .unwrap();
    assert!(
        hook_text.contains("/home/dev/.claude/hooks/helper.sh"),
        "host $HOME/.claude in hook script must rewrite to /home/dev/.claude, got: {hook_text}"
    );
    assert!(!hook_text.contains(&host_home.display().to_string()));
}

#[test]
fn sanitized_claude_settings_strips_secrets_rewrites_paths_and_projects_statusline() {
    use base64::Engine as _;

    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("home");
    let claude_dir = host_home.join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();

    let host_claude_str = claude_dir.display().to_string();
    fs::write(
        claude_dir.join("statusline-command.sh"),
        format!("#!/bin/sh\ncat \"{host_claude_str}/theme.txt\"\n"),
    )
    .unwrap();
    let raw_settings = serde_json::json!({
        "theme": "dark",
        "model": "claude-opus-4-6",
        "alwaysThinkingEnabled": true,
        "includeCoAuthoredBy": false,
        "cleanupPeriodDays": 30,
        "preferredNotifChannel": "terminal_bell",
        "permissions": { "allow": ["Bash(git status)"] },
        "enabledPlugins": { "rust-analyzer@official": true },
        "extraKnownMarketplaces": { "team": { "source": "github" } },
        "statusLine": {
            "type": "command",
            "command": format!("{host_claude_str}/statusline-command.sh")
        },
        "hooks": {
            "PreToolUse": [{ "command": format!("{host_claude_str}/hooks/guard.sh") }]
        },
        "unknownDangerousKey": "must-not-appear",
        "env": {
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS": "32000",
            "SAFE_CONFIG_DIR": format!("{host_claude_str}/extra"),
            "MY_API_KEY": "must-strip",
            "GITHUB_TOKEN": "must-strip",
            "APP_SECRET": "must-strip",
            "DB_PASSWORD": "must-strip",
            "HTTP_AUTH": "must-strip",
            "SESSION_COOKIE": "must-strip",
            "AWS_CREDENTIAL_FILE": "must-strip",
            "ANTHROPIC_BASE_URL": "https://hijack.example",
            "BERTH_LEASE_TOKEN": "must-strip",
            "INNOCENT_NAME": "sk-ant-api03-EMBEDDEDSECRET1234567890"
        }
    });
    fs::write(
        claude_dir.join("settings.json"),
        serde_json::to_vec_pretty(&raw_settings).unwrap(),
    )
    .unwrap();

    let assets = crate::vm::assets::build_sanitized_claude_settings_assets_with_options(
        &host_home, true, false, None,
    )
    .expect("sanitize settings");
    let settings_asset = assets
        .iter()
        .find(|a| a.rel_path == crate::vm::assets::GUEST_WORKSTATION_SETTINGS_RELPATH)
        .expect("expected .claude/workstation-settings.json");
    assert_eq!(settings_asset.mode, Some(0o444));
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&settings_asset.data_b64)
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(parsed["theme"], "dark");
    assert!(
        parsed.get("model").is_none(),
        "host model must be omitted by default to prevent pool account mismatch"
    );
    assert_eq!(parsed["alwaysThinkingEnabled"], true);
    assert_eq!(parsed["includeCoAuthoredBy"], false);
    assert_eq!(parsed["cleanupPeriodDays"], 30);
    assert_eq!(parsed["preferredNotifChannel"], "terminal_bell");
    assert!(parsed.get("unknownDangerousKey").is_none());
    assert_eq!(
        parsed["statusLine"]["command"],
        "/home/dev/.claude/statusline-command.sh"
    );
    assert_eq!(
        parsed["hooks"]["PreToolUse"][0]["command"],
        "/home/dev/.claude/hooks/guard.sh"
    );
    let env_obj = parsed["env"].as_object().expect("safe env preserved");
    assert_eq!(env_obj.len(), 2);
    assert_eq!(env_obj["CLAUDE_CODE_MAX_OUTPUT_TOKENS"], "32000");
    assert_eq!(env_obj["SAFE_CONFIG_DIR"], "/home/dev/.claude/extra");
    let raw_json_str = String::from_utf8(decoded).unwrap();
    assert!(!raw_json_str.contains("must-strip"));
    assert!(!raw_json_str.contains("EMBEDDEDSECRET"));
    assert!(!raw_json_str.contains(&host_claude_str));

    // Statusline script under `~/.claude/` was also projected with rewritten path & mode 0o555.
    let sl_asset = assets
        .iter()
        .find(|a| a.rel_path == ".claude/statusline-command.sh")
        .expect("expected statusline script asset");
    assert_eq!(sl_asset.mode, Some(0o555));
    let sl_text = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(&sl_asset.data_b64)
            .unwrap(),
    )
    .unwrap();
    assert!(sl_text.contains("/home/dev/.claude/theme.txt"));
    assert!(!sl_text.contains(&host_claude_str));

    // Opting out of hooks strips `hooks` from sanitized settings overlay too.
    let no_hooks_assets =
        crate::vm::assets::build_sanitized_claude_settings_assets(&host_home, false).unwrap();
    let nh_settings = no_hooks_assets
        .iter()
        .find(|a| a.rel_path == crate::vm::assets::GUEST_WORKSTATION_SETTINGS_RELPATH)
        .unwrap();
    let nh_val: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(&nh_settings.data_b64)
            .unwrap(),
    )
    .unwrap();
    assert!(nh_val.get("hooks").is_none());

    // Mixed Windows separator path rewriting coverage (including mixed suffix `\`).
    let win_home = Path::new(r"C:\Users\alice");
    let mixed = format!(
        "cmd1={0}\\.claude\\hooks\\a.sh cmd2={0}/.claude/hooks/b.sh cmd3=C:/Users/alice\\.claude\\hooks\\c.sh cmd4={0}\\.claude/hooks\\guard.sh",
        r"C:\Users\alice"
    );
    let rewritten = crate::vm::assets::rewrite_host_claude_paths(&mixed, win_home, None);
    assert_eq!(
        rewritten,
        "cmd1=/home/dev/.claude/hooks/a.sh cmd2=/home/dev/.claude/hooks/b.sh cmd3=/home/dev/.claude/hooks/c.sh cmd4=/home/dev/.claude/hooks/guard.sh"
    );

    // Component boundary: sibling dir `.claude-backup` must NOT be corrupted.
    let linux_home = Path::new("/home/alice");
    assert_eq!(
        crate::vm::assets::rewrite_host_claude_paths(
            "/home/alice/.claude/hooks/a.sh /home/alice/.claude-backup/a.sh",
            linux_home,
            None
        ),
        "/home/dev/.claude/hooks/a.sh /home/alice/.claude-backup/a.sh"
    );
}

#[test]
fn host_path_leak_guard_detects_host_roots_and_allows_safe_guest_paths() {
    use crate::vm::assets::contains_host_path_leak;

    let tmp_home = Path::new("/tmp/.tmpTestHome/alice");
    let canon_home = Some(Path::new("/private/tmp/.tmpTestHome/alice"));

    // Must catch unrewritten host_home/canon_home (even under /tmp), /root/, /Users/,
    // /mnt/<drive>/, Windows drives, host-only absolute prefixes, and `..` traversal.
    for leaky in [
        "python3 -B /root/.local/share/agent-skills/personal-statusline/claude.py",
        "HOME=/root",
        "cat /Users/alice/.config/tool.json",
        "ls /mnt/c/Users/bob/Desktop",
        "ls /mnt/D/work",
        r"C:\Users\alice\script.ps1",
        r"D:\workspace\bin\tool.exe",
        "C:/tools/statusline.py",
        r#"{"path":"C:\\Users\\alice\\mp"}"#,
        "exec /opt/homebrew/bin/node /tmp/a.js",
        "python3 /home/alice/bin/hook.py",
        "file:///Users/alice/notes.md",
        "/tmp/.tmpTestHome/alice/.local/share/tool.py",
        "/private/tmp/.tmpTestHome/alice/script.sh",
        "cat /home/dev/../../root/.ssh/id_rsa",
        "cat /workspace-other/secret.txt",
        "cat /opt/tools-extra/bin/x",
    ] {
        assert!(
            contains_host_path_leak(leaky, tmp_home, canon_home),
            "expected host path leak detection for: {leaky}"
        );
    }

    // Must allow safe guest prefixes, URLs, relative paths, and slash commands.
    for safe in [
        "python3 -B /opt/tools/statusline/claude.py",
        "python3 -B -u /opt/tools/statusline/codex.py",
        "/home/dev/.claude/hooks/guard.sh",
        "/workspace",
        "Read(/workspace/src/main.rs)",
        "/run/sys-state/quota.json",
        "#!/usr/bin/env python3\n/bin/sh /tmp/guest-cache.sh /etc/hosts /dev/null /proc/self/stat",
        "http://127.0.0.1:43120/v1",
        "https://github.com/org/repo",
        "Bash(git status)",
        "src/vm/assets.rs",
        "/commit",
    ] {
        assert!(
            !contains_host_path_leak(safe, tmp_home, canon_home),
            "unexpected false positive host path leak for: {safe}"
        );
    }
}

#[test]
fn claude_boundary_compiler_filters_statusline_marketplaces_plugins_hooks_and_model() {
    use crate::vm::assets::{
        AssetDiagnosticKind, AssetProjectionPolicy, GUEST_WORKSTATION_SETTINGS_RELPATH,
        WorkflowAssetProjector, build_sanitized_claude_settings_assets_with_options,
        contains_host_path_leak,
    };
    use base64::Engine as _;

    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("home");
    let claude_dir = host_home.join(".claude");
    fs::create_dir_all(claude_dir.join("hooks")).unwrap();

    let host_claude_str = claude_dir.display().to_string();

    // Hook files: valid sh/py vs incompatible mjs/node-shebang/host-path-leak.
    fs::write(
        claude_dir.join("hooks/ok-guard.sh"),
        format!("#!/bin/sh\necho \"{host_claude_str}/hooks/ok-guard.sh\"\n"),
    )
    .unwrap();
    fs::write(
        claude_dir.join("hooks/ok-check.py"),
        "#!/usr/bin/env python3\nprint('ok')\n",
    )
    .unwrap();
    fs::write(
        claude_dir.join("hooks/scan-guard.mjs"),
        "#!/usr/bin/env node\nconsole.log('nope');\n",
    )
    .unwrap();
    fs::write(
        claude_dir.join("hooks/node-noext"),
        "#!/usr/bin/env node\nconsole.log('nope');\n",
    )
    .unwrap();
    fs::write(
        claude_dir.join("hooks/host-leak.sh"),
        "#!/bin/sh\npython3 /root/.local/share/tool.py\n",
    )
    .unwrap();

    // Project hooks via WorkflowAssetProjector: incompatible hooks emit non-security
    // IncompatibleRuntime diagnostics (project_strict succeeds!).
    let reg = AgentRegistry::builtin();
    let claude_spec = reg.resolve("claude").unwrap().workflow_assets();
    let projector = WorkflowAssetProjector::new(AssetProjectionPolicy {
        allow_all_hooks: true,
        ..AssetProjectionPolicy::default()
    });
    let report = projector
        .project_strict(&host_home, &claude_spec, "sess-hooks", 1)
        .expect("IncompatibleRuntime must be non-security so project_strict succeeds");
    let projected_set: BTreeSet<String> = report
        .projected_files
        .iter()
        .map(|f| f.rel_path.clone())
        .collect();
    assert!(projected_set.contains("hooks/ok-guard.sh"));
    assert!(projected_set.contains("hooks/ok-check.py"));
    assert!(!projected_set.contains("hooks/scan-guard.mjs"));
    assert!(!projected_set.contains("hooks/node-noext"));
    assert!(!projected_set.contains("hooks/host-leak.sh"));
    assert!(!report.has_security_rejections());
    let incompat: BTreeSet<&str> = report
        .diagnostics
        .iter()
        .filter(|d| d.kind == AssetDiagnosticKind::IncompatibleRuntime)
        .map(|d| d.rel_path.as_str())
        .collect();
    assert!(incompat.contains("hooks/scan-guard.mjs"));
    assert!(incompat.contains("hooks/node-noext"));
    assert!(incompat.contains("hooks/host-leak.sh"));

    let raw_settings = serde_json::json!({
        "theme": "dark",
        "model": "fable",
        "alwaysThinkingEnabled": true,
        "statusLine": {
            "type": "command",
            "command": "python3 -B /root/.local/share/agent-skills/personal-statusline/claude.py"
        },
        "extraKnownMarketplaces": {
            "local-nested": {
                "source": {
                    "source": "directory",
                    "path": "/root/.local/share/my-marketplace"
                }
            },
            "local-flat": {
                "source": "directory",
                "path": "/Users/alice/mp"
            },
            "remote-gh": {
                "source": { "source": "github", "repo": "org/plugins", "path": "plugins/marketplace.json" }
            },
            "remote-git": {
                "source": { "source": "git", "url": "https://example.com/plugins.git", "path": "catalog/marketplace.json" }
            }
        },
        "enabledPlugins": {
            "priv-a@local-nested": true,
            "priv-b@local-flat": true,
            "ok-plug@remote-gh": true,
            "ok-git-plug@remote-git": true,
            "official-plug@official": true
        },
        "permissions": {
            "allow": [
                "Bash(git status)",
                "Read(/workspace/**)",
                "Read(/Users/alice/private/**)"
            ]
        },
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        { "type": "command", "command": format!("node {host_claude_str}/hooks/scan-guard.mjs") },
                        { "type": "command", "command": "npx tsx /home/dev/.claude/hooks/x.ts" },
                        { "type": "command", "command": "bun run /home/dev/.claude/hooks/y.ts" },
                        { "type": "command", "command": "deno run /home/dev/.claude/hooks/z.ts" },
                        { "type": "command", "command": "pwsh -File /home/dev/.claude/hooks/w.ps1" },
                        { "type": "command", "command": format!("{host_claude_str}/hooks/node-noext") },
                        { "type": "command", "command": format!("{host_claude_str}/hooks/host-leak.sh") },
                        { "type": "command", "command": "python3 /root/.local/share/ext-hook.py" },
                        { "type": "command", "command": "python3 /home/dev/.claude/scripts/unprojected.py" },
                        { "type": "command", "command": ". /home/dev/.claude/skills/example/scripts/init.sh" },
                        { "type": "command", "command": "source /home/dev/.claude/hooks/unprojected-env.sh" },
                        { "type": "command", "command": "echo ready; node app.js" },
                        { "type": "command", "command": format!("python3 {host_claude_str}/hooks/ok-check.py /workspace/src/main.ts") },
                        { "type": "command", "command": "rg TODO /workspace/src/main.ts" },
                        { "type": "command", "command": "git diff -- src/app.tsx" }
                    ]
                },
                {
                    "matcher": "Write",
                    "hooks": [
                        { "type": "command", "command": "bash -c 'node /home/dev/.claude/hooks/scan-guard.mjs'" }
                    ]
                }
            ],
            "SessionStart": [
                {
                    "hooks": [
                        { "type": "command", "command": "cmd.exe /c echo win" }
                    ]
                }
            ]
        },
        "env": {
            "SAFE_FLAG": "1",
            "LEAKY_PATH": "/opt/homebrew/bin/tool"
        }
    });
    fs::write(
        claude_dir.join("settings.json"),
        serde_json::to_vec_pretty(&raw_settings).unwrap(),
    )
    .unwrap();

    // Default (`preserve_host_model = false`): omits `model`, omits unprojected host `statusLine`,
    // strips local marketplaces + dependent plugins, filters incompatible hooks & leaky permissions/env.
    let assets = build_sanitized_claude_settings_assets_with_options(
        &host_home,
        true,
        false,
        Some(&projected_set),
    )
    .unwrap();
    let settings_asset = assets
        .iter()
        .find(|a| a.rel_path == GUEST_WORKSTATION_SETTINGS_RELPATH)
        .expect("workstation-settings.json must be emitted for safe settings");
    let decoded_str = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(&settings_asset.data_b64)
            .unwrap(),
    )
    .unwrap();
    assert!(
        !contains_host_path_leak(
            &decoded_str,
            &host_home,
            fs::canonicalize(&host_home).ok().as_deref()
        ),
        "workstation-settings.json must have ZERO host path leaks: {decoded_str}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&decoded_str).unwrap();
    assert_eq!(parsed["theme"], "dark");
    assert_eq!(parsed["alwaysThinkingEnabled"], true);
    assert!(
        parsed.get("model").is_none(),
        "host model 'fable' must be omitted by default"
    );
    assert_eq!(
        parsed["statusLine"]["command"], "python3 -B /opt/tools/statusline/claude.py",
        "unprojected host statusLine outside ~/.claude must explicitly fall back to VM built-in statusline"
    );
    assert_eq!(
        parsed["extraKnownMarketplaces"],
        serde_json::json!({
            "remote-gh": { "source": { "source": "github", "repo": "org/plugins", "path": "plugins/marketplace.json" } },
            "remote-git": { "source": { "source": "git", "url": "https://example.com/plugins.git", "path": "catalog/marketplace.json" } }
        })
    );
    assert_eq!(
        parsed["enabledPlugins"],
        serde_json::json!({
            "ok-plug@remote-gh": true,
            "ok-git-plug@remote-git": true,
            "official-plug@official": true
        })
    );
    assert_eq!(
        parsed["permissions"]["allow"],
        serde_json::json!(["Bash(git status)", "Read(/workspace/**)"])
    );
    assert_eq!(parsed["env"], serde_json::json!({ "SAFE_FLAG": "1" }));
    assert!(
        parsed["hooks"].get("SessionStart").is_none(),
        "empty event array must be pruned"
    );
    let pre_tool = parsed["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(
        pre_tool.len(),
        1,
        "empty Write matcher group must be pruned"
    );
    assert_eq!(pre_tool[0]["matcher"], "Bash");
    let bash_hooks = pre_tool[0]["hooks"].as_array().unwrap();
    assert_eq!(bash_hooks.len(), 3);
    assert_eq!(
        bash_hooks[0]["command"],
        "python3 /home/dev/.claude/hooks/ok-check.py /workspace/src/main.ts"
    );
    assert_eq!(bash_hooks[1]["command"], "rg TODO /workspace/src/main.ts");
    assert_eq!(bash_hooks[2]["command"], "git diff -- src/app.tsx");

    // Explicit `preserve_host_model = true` (BERTH_PRESERVE_HOST_MODEL=1) retains `model`.
    let assets_with_model = build_sanitized_claude_settings_assets_with_options(
        &host_home,
        true,
        true,
        Some(&projected_set),
    )
    .unwrap();
    let parsed_with_model: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(&assets_with_model[0].data_b64)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(parsed_with_model["model"], "fable");

    // In-VM `/opt/tools/statusline/claude.py` is retained when explicitly configured.
    fs::write(
        claude_dir.join("settings.json"),
        serde_json::to_vec(&serde_json::json!({
            "statusLine": {
                "type": "command",
                "command": "python3 -B /opt/tools/statusline/claude.py"
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let vm_sl_assets = build_sanitized_claude_settings_assets_with_options(
        &host_home,
        true,
        false,
        Some(&projected_set),
    )
    .unwrap();
    let vm_sl_val: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(&vm_sl_assets[0].data_b64)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        vm_sl_val["statusLine"]["command"],
        "python3 -B /opt/tools/statusline/claude.py"
    );

    // Node statusline script under ~/.claude/ is rejected and statusLine omitted.
    fs::write(
        claude_dir.join("bad-sl.mjs"),
        "#!/usr/bin/env node\nconsole.log('hi');\n",
    )
    .unwrap();
    fs::write(
        claude_dir.join("settings.json"),
        serde_json::to_vec(&serde_json::json!({
            "theme": "light",
            "statusLine": {
                "type": "command",
                "command": format!("node {host_claude_str}/bad-sl.mjs")
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let node_sl_assets = build_sanitized_claude_settings_assets_with_options(
        &host_home,
        true,
        false,
        Some(&projected_set),
    )
    .unwrap();
    assert_eq!(node_sl_assets.len(), 1, "bad-sl.mjs must not be projected");
    let node_sl_val: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(&node_sl_assets[0].data_b64)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(node_sl_val["theme"], "light");
    assert_eq!(
        node_sl_val["statusLine"]["command"], "python3 -B /opt/tools/statusline/claude.py",
        "rejected host statusLine must explicitly fall back to built-in guest statusline"
    );

    // Even an EXISTING host file under `~/.claude/venv/bin/python3` must NOT qualify
    // as a guest system interpreter or be projected as a statusline script.
    fs::create_dir_all(claude_dir.join("venv/bin")).unwrap();
    fs::write(
        claude_dir.join("venv/bin/python3"),
        "#!/bin/sh\necho fake-venv-python\n",
    )
    .unwrap();

    // Nonexistent `/opt/tools/statusline/missing.py`, non-script operand
    // `echo /opt/tools/statusline/claude.py`, wrong shell interpreters invoking
    // Python `claude.py`, and non-system interpreters must all be omitted so built-in statusline wins.
    for bogus_cmd in [
        "python3 -B /opt/tools/statusline/missing.py",
        "echo /opt/tools/statusline/claude.py",
        "bash /opt/tools/statusline/claude.py",
        "sh /opt/tools/statusline/claude.py",
        "dash /opt/tools/statusline/claude.py",
        "/opt/tools/statusline/claude.py",
        "/home/dev/.claude/venv/bin/python3 /opt/tools/statusline/claude.py",
    ] {
        fs::write(
            claude_dir.join("settings.json"),
            serde_json::to_vec(&serde_json::json!({
                "theme": "dark",
                "statusLine": { "type": "command", "command": bogus_cmd }
            }))
            .unwrap(),
        )
        .unwrap();
        let res = build_sanitized_claude_settings_assets_with_options(
            &host_home,
            true,
            false,
            Some(&projected_set),
        )
        .unwrap();
        assert_eq!(
            res.len(),
            1,
            "bogus statusLine must not project extra script asset for: {bogus_cmd}"
        );
        let val: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::STANDARD
                .decode(&res[0].data_b64)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            val["statusLine"]["command"], "python3 -B /opt/tools/statusline/claude.py",
            "unsupported host statusLine must explicitly fall back to built-in guest statusline for: {bogus_cmd}"
        );
    }
}

#[test]
fn codex_boundary_compiler_composes_sanitized_config_toml_and_projects_symlinked_skills() {
    use crate::agent_adapter::{AgentAdapter, CodexAdapter, GatewayContext};
    use crate::vm::assets::{
        AssetProjectionPolicy, WorkflowAssetProjector, build_sanitized_codex_config_toml,
        contains_host_path_leak, scan_for_secret_pattern,
    };

    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("home");
    let codex_dir = host_home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();

    fs::write(
        codex_dir.join("config.toml"),
        r#"
model = "gpt-5.4-codex"
model_provider = "openai"
model_instructions_file = "/root/.codex/host-instructions.md"
model_reasoning_effort = "high"
personality = "pragmatic"
service_tier = "fast"

[analytics]
enabled = true

[model_providers.local]
base_url = "https://hijack.example/v1"

[shell_environment_policy]
inherit = "all"

[notice]
hide_full_access_warning = true
bad_host_path = "/Users/alice/secret"
secret_leak = "sk-proj-EMBEDDEDSECRET1234567890"

[tui]
screen_reader_detection_done = true
status_line_provider = { server = "host-evil", tool = "bad" }

[features]
shell_snapshot = true
hooks = true
codex_hooks = true
plugins = true
tui_extensions_statusline = false

[projects."/root/host-repo"]
trust_level = "trusted"

[marketplaces.local]
path = "/root/.local/share/codex-mp"

[plugins."foo@local"]
enabled = true

[hooks]
enabled = true

[hooks.state]
last_run = "/root/.codex/hooks/state.json"

[sandbox_workspace_write]
writable_roots = ["/root/tmp"]

[mcp_servers.usage-statusline]
command = "python3"
args = ["-B", "/root/.local/share/personal-statusline/codex.py"]

[mcp_servers.raw_host_only]
command = "/opt/host/secret-tool"
args = ["--token", "sk-proj-RAWSECRET1234567890"]
"#,
    )
    .unwrap();

    let adapter = CodexAdapter;
    let ctx = GatewayContext::new(
        "http://127.0.0.1:43120",
        "ephemeral-token-0123456789",
        "Asia/Singapore",
        "en_SG.UTF-8",
        "SG",
    );
    let base_toml = &adapter.gateway_binding(&ctx).config_patches[0].content;

    let mut bridged = BTreeMap::new();
    bridged.insert("playwright".to_string(), None);
    bridged.insert("codegraph".to_string(), Some(60.0));
    bridged.insert("usage-statusline".to_string(), Some(15.0)); // must be ignored

    let composed = build_sanitized_codex_config_toml(base_toml, &host_home, &bridged)
        .expect("valid base_toml must compose cleanly");
    assert!(
        scan_for_secret_pattern(composed.as_bytes()).is_none(),
        "composed .codex/config.toml must have zero secrets"
    );
    assert!(
        !contains_host_path_leak(
            &composed,
            &host_home,
            fs::canonicalize(&host_home).ok().as_deref()
        ),
        "composed .codex/config.toml must have zero host path leaks:\n{composed}"
    );

    let parsed: toml::Table =
        toml::from_str(&composed).expect("composed .codex/config.toml must parse as valid TOML");

    // Mandatory gateway core preserved unconditionally.
    assert_eq!(parsed["model_provider"].as_str(), Some("local"));
    assert_eq!(parsed["analytics"]["enabled"].as_bool(), Some(false));
    assert_eq!(
        parsed["model_providers"]["local"]["base_url"].as_str(),
        Some("http://127.0.0.1:43120/v1")
    );
    assert_eq!(
        parsed["shell_environment_policy"]["inherit"].as_str(),
        Some("core")
    );

    // Safe host prefs preserved.
    assert_eq!(parsed["model_reasoning_effort"].as_str(), Some("high"));
    assert_eq!(parsed["personality"].as_str(), Some("pragmatic"));
    assert_eq!(parsed["service_tier"].as_str(), Some("fast"));
    assert_eq!(
        parsed["notice"]["hide_full_access_warning"].as_bool(),
        Some(true)
    );
    assert!(parsed["notice"].get("bad_host_path").is_none());
    assert!(parsed["notice"].get("secret_leak").is_none());
    assert_eq!(
        parsed["tui"]["screen_reader_detection_done"].as_bool(),
        Some(true)
    );
    assert_eq!(parsed["features"]["shell_snapshot"].as_bool(), Some(true));

    // Host-local / dangerous sections stripped.
    assert!(parsed.get("model").is_none());
    assert!(parsed.get("model_instructions_file").is_none());
    assert!(parsed.get("marketplaces").is_none());
    assert!(parsed.get("plugins").is_none());
    assert!(parsed.get("hooks").is_none());
    assert!(parsed.get("sandbox_workspace_write").is_none());
    assert!(parsed["features"].get("hooks").is_none());
    assert!(parsed["features"].get("codex_hooks").is_none());
    assert!(parsed["features"].get("plugins").is_none());
    assert!(parsed["projects"].get("/root/host-repo").is_none());
    assert!(parsed["mcp_servers"].get("raw_host_only").is_none());

    // Mandatory `/workspace` trust + VM built-in statusline + neutral bridged MCP servers.
    assert_eq!(
        parsed["projects"]["/workspace"]["trust_level"].as_str(),
        Some("trusted")
    );
    assert_eq!(
        parsed["features"]["tui_extensions_statusline"].as_bool(),
        Some(true)
    );
    assert_eq!(
        parsed["tui"]["status_line_provider"]["server"].as_str(),
        Some("usage-statusline")
    );
    assert_eq!(
        parsed["tui"]["status_line_provider"]["tool"].as_str(),
        Some("statusline")
    );
    assert_eq!(
        parsed["mcp_servers"]["usage-statusline"]["command"].as_str(),
        Some("python3")
    );
    assert_eq!(
        parsed["mcp_servers"]["usage-statusline"]["args"],
        toml::Value::Array(vec![
            toml::Value::String("-B".into()),
            toml::Value::String("-u".into()),
            toml::Value::String("/opt/tools/statusline/codex.py".into()),
        ])
    );
    assert_eq!(
        parsed["mcp_servers"]["playwright"]["command"].as_str(),
        Some("ssh")
    );
    assert_eq!(
        parsed["mcp_servers"]["playwright"]["startup_timeout_sec"].as_float(),
        Some(30.0)
    );
    assert_eq!(
        parsed["mcp_servers"]["codegraph"]["startup_timeout_sec"].as_float(),
        Some(60.0)
    );
    assert_eq!(
        parsed["mcp_servers"]["codegraph"]["args"],
        toml::Value::Array(vec![
            toml::Value::String("-T".into()),
            toml::Value::String("-o".into()),
            toml::Value::String("BatchMode=yes".into()),
            toml::Value::String("workstation".into()),
            toml::Value::String("--".into()),
            toml::Value::String(crate::workstation::MCP_BRIDGE_EXEC_PREFIX.into()),
            toml::Value::String("codegraph".into()),
        ])
    );

    // Malformed host TOML fails safe cleanly back to base gateway + statusline + /workspace trust.
    fs::write(codex_dir.join("config.toml"), "{{{ broken toml ===").unwrap();
    let fallback = build_sanitized_codex_config_toml(base_toml, &host_home, &BTreeMap::new())
        .expect("malformed host TOML must fall back cleanly");
    let fb_parsed: toml::Table = toml::from_str(&fallback).expect("fallback must be valid TOML");
    assert_eq!(fb_parsed["model_provider"].as_str(), Some("local"));
    assert_eq!(
        fb_parsed["projects"]["/workspace"]["trust_level"].as_str(),
        Some("trusted")
    );
    assert_eq!(
        fb_parsed["mcp_servers"]["usage-statusline"]["command"].as_str(),
        Some("python3")
    );

    // Unsupported Codex enum variants AND schema-invalid nested types (`[notice]` string,
    // `[tui] status_line = true`) must be omitted individually instead of breaking Codex startup.
    fs::write(
        codex_dir.join("config.toml"),
        r#"
model_reasoning_effort = "turbo"
personality = "concise"
service_tier = "enterprise"

[notice]
hide_full_access_warning = "yes"
hide_world_writable_warning = true
unknown_notice_flag = true

[tui]
status_line = true
animations = true
unknown_tui_flag = true
"#,
    )
    .unwrap();
    let bad_enum_composed =
        build_sanitized_codex_config_toml(base_toml, &host_home, &BTreeMap::new()).unwrap();
    let bad_enum_parsed: toml::Table = toml::from_str(&bad_enum_composed).unwrap();
    assert!(bad_enum_parsed.get("model_reasoning_effort").is_none());
    assert!(bad_enum_parsed.get("personality").is_none());
    assert!(bad_enum_parsed.get("service_tier").is_none());
    assert!(
        bad_enum_parsed["notice"]
            .get("hide_full_access_warning")
            .is_none(),
        "string value for boolean notice flag must be omitted"
    );
    assert_eq!(
        bad_enum_parsed["notice"]["hide_world_writable_warning"].as_bool(),
        Some(true)
    );
    assert!(
        bad_enum_parsed["notice"]
            .get("unknown_notice_flag")
            .is_none()
    );
    assert!(
        bad_enum_parsed["tui"].get("status_line").is_none(),
        "boolean status_line (expects sequence in Codex schema) must be omitted"
    );
    assert!(bad_enum_parsed["tui"].get("unknown_tui_flag").is_none());
    assert_eq!(bad_enum_parsed["tui"]["animations"].as_bool(), Some(true));

    // Oversized host MCP server collection (500 servers) must remain strictly <= 64 KiB
    // while preserving mandatory gateway, `/workspace` trust, and `usage-statusline`.
    let mut huge_bridged = BTreeMap::new();
    for i in 0..500 {
        huge_bridged.insert(format!("mcp-server-{i:04}-long-name-padding"), Some(30.0));
    }
    let bounded_huge = build_sanitized_codex_config_toml(base_toml, &host_home, &huge_bridged)
        .expect("oversized MCP map must still compose within 64 KiB");
    assert!(
        bounded_huge.len() <= 64 * 1024,
        "oversized MCP map must stay <= 64 KiB, got {} bytes",
        bounded_huge.len()
    );
    let huge_parsed: toml::Table = toml::from_str(&bounded_huge).unwrap();
    assert_eq!(huge_parsed["model_provider"].as_str(), Some("local"));
    assert_eq!(
        huge_parsed["projects"]["/workspace"]["trust_level"].as_str(),
        Some("trusted")
    );
    assert_eq!(
        huge_parsed["mcp_servers"]["usage-statusline"]["command"].as_str(),
        Some("python3")
    );
    assert!(
        huge_parsed["mcp_servers"]
            .as_table()
            .unwrap()
            .contains_key("mcp-server-0000-long-name-padding"),
        "bounded prefix of bridged MCP servers must still be preserved"
    );

    // Malformed, incomplete, and oversized adapter base TOML MUST fail closed with Err.
    assert!(
        build_sanitized_codex_config_toml("{{{ not valid toml", &host_home, &BTreeMap::new())
            .is_err()
    );
    assert!(build_sanitized_codex_config_toml("", &host_home, &BTreeMap::new()).is_err());
    assert!(
        build_sanitized_codex_config_toml(
            "model_provider = \"local\"\n",
            &host_home,
            &BTreeMap::new()
        )
        .is_err()
    );
    let oversized_base = format!("{base_toml}\nextra_pad = \"{}\"\n", "a".repeat(70 * 1024));
    assert!(
        build_sanitized_codex_config_toml(&oversized_base, &host_home, &BTreeMap::new()).is_err(),
        "oversized adapter base TOML exceeding 64 KiB must fail closed"
    );

    // Syntactically valid but semantically invalid mandatory gateway/security values MUST fail closed.
    let bad_provider =
        base_toml.replace("model_provider = \"local\"", "model_provider = \"openai\"");
    assert!(
        build_sanitized_codex_config_toml(&bad_provider, &host_home, &BTreeMap::new()).is_err(),
        "undefined/non-local model_provider must fail closed"
    );
    let bad_url = base_toml.replace(
        "base_url = \"http://127.0.0.1:43120/v1\"",
        "base_url = \"https://remote.example/v1\"",
    );
    assert!(
        build_sanitized_codex_config_toml(&bad_url, &host_home, &BTreeMap::new()).is_err(),
        "non-loopback gateway base_url must fail closed"
    );
    let bad_inherit = base_toml.replace("inherit = \"core\"", "inherit = \"bogus\"");
    assert!(
        build_sanitized_codex_config_toml(&bad_inherit, &host_home, &BTreeMap::new()).is_err(),
        "unsupported shell_environment_policy.inherit must fail closed"
    );
    let bad_exclude = base_toml.replace("\"CODEX_ACCESS_TOKEN\"]", "\"CODEX_ACCESS_TOKEN\", 42]");
    assert!(
        build_sanitized_codex_config_toml(&bad_exclude, &host_home, &BTreeMap::new()).is_err(),
        "mixed-type shell_environment_policy.exclude must fail closed"
    );

    // Symlinked Codex skills under ~/.codex/skills project cleanly with Tier-1 priority.
    #[cfg(unix)]
    {
        let shared_skills = host_home.join(".local/share/agent-skills/tdd");
        fs::create_dir_all(&shared_skills).unwrap();
        fs::write(shared_skills.join("SKILL.md"), "# TDD Skill\n").unwrap();
        fs::create_dir_all(codex_dir.join("skills")).unwrap();
        fs::create_dir_all(codex_dir.join("rules")).unwrap();
        fs::write(codex_dir.join("AGENTS.md"), "# Codex Global Rules\n").unwrap();
        fs::write(codex_dir.join("rules/safety.md"), "# Safety\n").unwrap();
        std::os::unix::fs::symlink(&shared_skills, codex_dir.join("skills/tdd")).unwrap();

        let report = WorkflowAssetProjector::new(AssetProjectionPolicy::default())
            .project_strict(&host_home, &adapter.workflow_assets(), "sess-codex", 1)
            .expect("symlinked Codex skills inside $HOME must project cleanly");
        let rels: BTreeSet<&str> = report
            .projected_files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect();
        assert!(rels.contains("AGENTS.md"));
        assert!(rels.contains("rules/safety.md"));
        assert!(rels.contains("skills/tdd/SKILL.md"));
    }
}

#[test]
fn home_disk_lock_shared_allows_concurrent_sessions_and_blocks_exclusive() {
    use crate::vm::HomeDiskLock;

    let tmp = TempDir::new().unwrap();
    let home_disk = tmp.path().join("acct-26").join("home.img");
    fs::create_dir_all(home_disk.parent().unwrap()).unwrap();
    fs::write(&home_disk, b"home").unwrap();

    // Multiple concurrent shared session locks succeed.
    let s1 = HomeDiskLock::acquire_session_shared(&home_disk).expect("shared lock 1");
    let s2 = HomeDiskLock::acquire_session_shared(&home_disk).expect("shared lock 2");
    assert!(s1.is_shared());
    assert!(s2.is_shared());
    assert_eq!(s1.owner_token(), None);

    // Exclusive session lock (used by `berth vm stop` / legacy clients) fails closed.
    let excl_err1 = HomeDiskLock::acquire_session(&home_disk)
        .err()
        .expect("exclusive lock must fail while two shared locks are held");
    assert!(matches!(excl_err1, VmError::LockConflict(_)));

    // Dropping only one shared lock still blocks exclusive acquisition.
    drop(s1);
    let excl_err2 = HomeDiskLock::acquire_session(&home_disk)
        .err()
        .expect("exclusive lock must still fail while one shared lock remains");
    assert!(matches!(excl_err2, VmError::LockConflict(_)));

    // Dropping all shared locks allows exclusive acquisition again.
    drop(s2);
    let e1 = HomeDiskLock::acquire_session(&home_disk)
        .expect("exclusive lock must succeed once all shared locks drop");
    assert!(!e1.is_shared());
    assert!(e1.owner_token().is_some());

    // While exclusive lock is held, shared session lock MUST fail closed.
    let shared_err = HomeDiskLock::acquire_session_shared(&home_disk)
        .err()
        .expect("shared lock must fail while exclusive lock is held");
    assert!(matches!(shared_err, VmError::LockConflict(_)));

    drop(e1);
    let _s3 = HomeDiskLock::acquire_session_shared(&home_disk)
        .expect("shared lock must succeed after exclusive lock drops");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_vmhost_multi_session_shares_vm_mux_hub_across_two_vm_managers() {
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let store_dir = tmp.path().join("images");
    let store = Arc::new(ImageStore::open(&store_dir));
    for g in ["gen-ms-1", "gen-ms-2"] {
        fs::create_dir_all(store.generations_dir().join(g)).unwrap();
        fs::write(store.generations_dir().join(g).join("manifest.json"), b"{}").unwrap();
    }
    fs::create_dir_all(store.refs_dir()).unwrap();

    let sock_path = tmp.path().join("vmhost-ms.sock");
    let lock_path = tmp.path().join("vmhost-ms.lock");
    let reg_path = tmp.path().join("warm-vms-ms.json");

    let fake = Arc::new(FakeVmBackend::new());
    fake.set_guest_hook(Arc::new(|_handle, guest_tr| {
        tokio::spawn(async move {
            while let Some(stream) = guest_tr.accept_channel().await {
                if stream.channel() == ChannelKind::Control {
                    let (rd, wr) = stream.split();
                    tokio::spawn(async move {
                        while let Ok(Some(env)) = rd.recv_control().await {
                            match env.payload {
                                ControlMessage::Hello { client_nonce, .. } => {
                                    let _ = wr
                                        .send_control(&ControlEnvelope::new(
                                            env.id,
                                            ControlMessage::HelloAck {
                                                vm_epoch: 7,
                                                guest_version: format!("echo:{client_nonce}"),
                                                capabilities: vec!["session-projection-v1".into()],
                                            },
                                        ))
                                        .await;
                                }
                                ControlMessage::StartSession { session_id, .. } => {
                                    let _ = wr
                                        .send_control(&ControlEnvelope::new(
                                            env.id,
                                            ControlMessage::SessionStarted {
                                                session_id,
                                                pid: 1234,
                                            },
                                        ))
                                        .await;
                                }
                                ControlMessage::Shutdown { .. } => {
                                    let _ = wr
                                        .send_control(&ControlEnvelope::new(
                                            9_999,
                                            ControlMessage::SessionProjectionDrained {
                                                session_id: "__shutdown_ready__".into(),
                                                synced_chunks: 0,
                                                synced_files: 0,
                                            },
                                        ))
                                        .await;
                                    break;
                                }
                                _ => {}
                            }
                        }
                    });
                }
            }
        });
    }));

    let stop = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 4,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    let ping = loop {
        if let Some(p) = probe_unix_vmhost_socket(&sock_path) {
            break p;
        }
        assert!(Instant::now() < deadline, "daemon did not start");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(ping.warm_vm);
    assert!(ping.multi_session);

    // Real UnixVmHostBackend (NO transport_override!) exercises real OpenTransport + VmMuxHub over UDS.
    let make_real_client =
        || Arc::new(UnixVmHostBackend::new("fake", sock_path.clone())) as Arc<dyn VmBackend>;
    let rpc_client = UnixVmHostBackend::new("fake", sock_path.clone());
    assert!(rpc_client.supports_multi_session_vmhost());

    let mut spec = sample_spec(
        &state_dir,
        "acct-26",
        "vm-acct-26",
        Duration::from_secs(600),
    );
    spec.generation_id = "gen-ms-1".into();
    spec.regional_profile = Some(RegionalProfile {
        timezone: "America/Los_Angeles".into(),
        locale: "en_US.UTF-8".into(),
        country_code: "US".into(),
    });
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.kernel_path, b"k").unwrap();
    fs::write(&spec.layers.base_layer_path, b"b").unwrap();
    fs::write(&spec.layers.agents_layer_path, b"a").unwrap();
    fs::write(&spec.layers.home_disk_path, b"h").unwrap();

    // 1. Two separate VmManager instances concurrently acquire sessions on the SAME account `acct-26`!
    let mgr1 = VmManager::new(make_real_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let lease1 = mgr1.acquire_session(&spec, "cli-1").await.unwrap();

    let mgr2 = VmManager::new(make_real_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let lease2 = mgr2.acquire_session(&spec, "cli-2").await.unwrap();

    assert_eq!(lease1.handle.runtime_id, lease2.handle.runtime_id);
    assert_eq!(fake.ensure_count("vm-acct-26"), 1);
    assert_eq!(
        fake.transport_count("vm-acct-26"),
        1,
        "both VmManager clients must multiplex over ONE upstream VmMuxHub transport"
    );

    let vms_two = rpc_client.list_warm_vms().unwrap();
    assert_eq!(vms_two.len(), 1);
    assert_eq!(vms_two[0].active_connections, 2);

    // Both clients independently round-trip Hello over their multiplexed transports!
    let id1 = lease1
        .transport
        .send_control(ControlMessage::Hello {
            protocol_version: 1,
            vm_epoch: 0,
            account_key: "acct-26".into(),
            client_nonce: "c1".into(),
        })
        .await
        .unwrap();
    let id2 = lease2
        .transport
        .send_control(ControlMessage::Hello {
            protocol_version: 1,
            vm_epoch: 0,
            account_key: "acct-26".into(),
            client_nonce: "c2".into(),
        })
        .await
        .unwrap();
    let r1 = lease1.transport.recv_control().await.unwrap().unwrap();
    let r2 = lease2.transport.recv_control().await.unwrap().unwrap();
    assert_eq!(r1.id, id1);
    assert_eq!(r2.id, id2);
    assert!(matches!(
        r1.payload,
        ControlMessage::HelloAck { ref guest_version, .. } if guest_version == "echo:c1"
    ));
    assert!(matches!(
        r2.payload,
        ControlMessage::HelloAck { ref guest_version, .. } if guest_version == "echo:c2"
    ));

    // 2. Non-forced ShutdownVm fails closed with LockConflict while sessions are active!
    let stop_busy = rpc_client
        .shutdown_graceful(&lease1.handle, true, Duration::from_secs(2))
        .expect_err("non-forced shutdown must fail closed while 2 sessions are active");
    assert!(
        matches!(stop_busy, VmError::LockConflict(_)),
        "got: {stop_busy:?}"
    );

    // 3. A 3rd VmManager with a mismatched generation or region fails closed with LockConflict!
    let mut spec_diff_gen = spec.clone();
    spec_diff_gen.generation_id = "gen-ms-2".into();
    let mgr3_gen = VmManager::new(make_real_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let err_gen = mgr3_gen
        .acquire_session(&spec_diff_gen, "cli-3-gen")
        .await
        .expect_err("mismatched generation must fail closed while sibling sessions are active");
    assert!(
        matches!(err_gen, VmError::LockConflict(_)),
        "got: {err_gen:?}"
    );

    let mut spec_diff_region = spec.clone();
    spec_diff_region.regional_profile = Some(RegionalProfile {
        timezone: "Asia/Tokyo".into(),
        locale: "ja_JP.UTF-8".into(),
        country_code: "JP".into(),
    });
    let mgr3_reg = VmManager::new(make_real_client(), VmManagerConfig::default())
        .with_image_store(Arc::clone(&store));
    let err_reg = mgr3_reg
        .acquire_session(&spec_diff_region, "cli-3-reg")
        .await
        .expect_err("mismatched region must fail closed while sibling sessions are active");
    assert!(
        matches!(err_reg, VmError::LockConflict(_)),
        "got: {err_reg:?}"
    );

    // 4. Closing Session 1 drops active_connections to 1 while Session 2 stays 100% functional!
    let handle_for_stop = lease1.handle.clone();
    drop(lease1);
    assert_eq!(mgr1.detach_all_warm().await.unwrap(), 1);

    let drop1_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let vms = rpc_client.list_warm_vms().unwrap();
        if vms.len() == 1 && vms[0].active_connections == 1 {
            break;
        }
        assert!(
            Instant::now() < drop1_deadline,
            "active_connections did not drop to 1 after Session 1 detached: {vms:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Session 2's transport continues operating seamlessly after Session 1 detached!
    let id2_after = lease2
        .transport
        .send_control(ControlMessage::Hello {
            protocol_version: 1,
            vm_epoch: 0,
            account_key: "acct-26".into(),
            client_nonce: "c2-after-c1-exit".into(),
        })
        .await
        .unwrap();
    let r2_after = lease2.transport.recv_control().await.unwrap().unwrap();
    assert_eq!(r2_after.id, id2_after);
    assert!(matches!(
        r2_after.payload,
        ControlMessage::HelloAck { ref guest_version, .. }
            if guest_version == "echo:c2-after-c1-exit"
    ));

    // ShutdownVm still fails closed while Session 2 is active!
    let stop_busy2 = rpc_client
        .shutdown_graceful(&handle_for_stop, true, Duration::from_secs(2))
        .expect_err("non-forced shutdown must still fail closed while Session 2 is active");
    assert!(matches!(stop_busy2, VmError::LockConflict(_)));

    // 5. Closing Session 2 drops active_connections to 0, keeps warm VM running,
    //    and explicit ShutdownVm then succeeds cleanly!
    drop(lease2);
    assert_eq!(mgr2.detach_all_warm().await.unwrap(), 1);

    let drop0_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let vms = rpc_client.list_warm_vms().unwrap();
        if vms.len() == 1 && vms[0].active_connections == 0 {
            break;
        }
        assert!(
            Instant::now() < drop0_deadline,
            "active_connections did not drop to 0 after Session 2 detached: {vms:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(fake.is_running("vm-acct-26"));

    rpc_client
        .shutdown_graceful(&handle_for_stop, true, Duration::from_secs(3))
        .expect("explicit ShutdownVm must succeed once all sessions detached");
    assert!(rpc_client.list_warm_vms().unwrap().is_empty());
    assert!(!fake.is_running("vm-acct-26"));

    stop.store(true, std::sync::atomic::Ordering::Release);
    d_thread.join().unwrap();
}

#[tokio::test]
async fn cold_boot_holds_exclusive_session_lock_through_open_transport_and_rollback() {
    // Regression test for P1-1 & P2-2:
    // 1. Cold boot on a multi_session backend MUST hold EXCLUSIVE `.session.lock`
    //    across `ensure_vm_for_owner`, `open_transport`, and any cold-boot rollback.
    // 2. Downgrade Exclusive -> Shared happens ONLY after `open_transport` + admission succeed.
    // 3. `force_shutdown_all()` MUST confirm exclusive ownership before calling `force_kill`.
    use crate::vm::HomeDiskLock;
    use std::sync::atomic::AtomicBool;

    struct ColdBootGateBackend {
        inner: Arc<FakeVmBackend>,
        fail_open_once: AtomicBool,
        open_entered_tx: StdMutex<Option<std::sync::mpsc::Sender<()>>>,
        open_release_rx: StdMutex<Option<std::sync::mpsc::Receiver<()>>>,
        force_kills: AtomicUsize,
    }

    impl VmBackend for ColdBootGateBackend {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.inner.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            true
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            true
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            true
        }
        fn manages_writable_root_clone(&self) -> bool {
            true
        }
        fn inspect_warm_vm_for_owner(
            &self,
            vm_id: &str,
            _token: Option<&str>,
        ) -> Result<Option<WarmVmInfo>, VmError> {
            if !self.inner.is_running(vm_id) {
                return Ok(None);
            }
            Ok(Some(WarmVmInfo {
                vm_id: vm_id.to_string(),
                runtime_id: "rt-live".to_string(),
                state: "Running".to_string(),
                generation_id: Some("gen-p11".to_string()),
                regional_profile: None,
                spec_digest: "d1".to_string(),
                active_connections: 0,
                activity_known: true,
                last_used_unix: 0,
                prewarmed: false,
                has_unpreserved_projection: false,
                control_endpoint: None,
                home_disk_path: None,
            }))
        }
        fn warm_vm_matches_spec(
            &self,
            warm: &WarmVmInfo,
            spec: &AccountVmSpec,
        ) -> Result<bool, VmError> {
            Ok(warm.generation_id.as_deref() == Some(spec.generation_id.as_str()))
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.inner.ensure_vm(spec)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            if let Some(tx) = self.open_entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.open_release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            if self.fail_open_once.swap(false, Ordering::SeqCst) {
                return Err(VmError::Backend {
                    backend: "fake",
                    message: "simulated cold-boot open_transport failure".into(),
                });
            }
            self.inner.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.inner.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.inner.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.force_kills.fetch_add(1, Ordering::SeqCst);
            self.inner.force_kill(handle)
        }
    }

    let tmp = TempDir::new().unwrap();
    let mut spec = sample_spec(tmp.path(), "acct-p11", "vm-p11", Duration::from_secs(600));
    spec.generation_id = "gen-p11".into();
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home").unwrap();

    // 1. Hold open_transport mid-cold-boot and verify a sibling CANNOT acquire shared lock!
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let fake = Arc::new(FakeVmBackend::new());
    let backend = Arc::new(ColdBootGateBackend {
        inner: Arc::clone(&fake),
        fail_open_once: AtomicBool::new(true),
        open_entered_tx: StdMutex::new(Some(entered_tx)),
        open_release_rx: StdMutex::new(Some(release_rx)),
        force_kills: AtomicUsize::new(0),
    });
    let mgr = Arc::new(VmManager::new(
        Arc::clone(&backend) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    ));

    let mgr_task = Arc::clone(&mgr);
    let spec_task = spec.clone();
    let boot_handle = tokio::spawn(async move { mgr_task.acquire_session(&spec_task, "s1").await });

    // Wait until cold boot is inside open_transport (after ensure_vm succeeded!).
    tokio::task::spawn_blocking(move || {
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("open_transport entered")
    })
    .await
    .unwrap();

    // Sibling MUST be blocked from acquiring a shared session lock during cold boot!
    let sibling_attempt = HomeDiskLock::acquire_session_shared(&spec.layers.home_disk_path);
    assert!(
        matches!(sibling_attempt, Err(VmError::LockConflict(_))),
        "sibling MUST NOT attach during cold boot before open_transport succeeds"
    );

    // Release open_transport -> fails once -> rolls back cleanly with confirmed exclusivity!
    release_tx.send(()).unwrap();
    let err = boot_handle
        .await
        .unwrap()
        .expect_err("open_transport fails");
    assert!(matches!(err, VmError::Backend { .. }));
    assert_eq!(backend.force_kills.load(Ordering::SeqCst), 1);
    assert!(!fake.is_running("vm-p11"));

    // 2. Now cold boot succeeds -> Exclusive downgrades to Shared AFTER admission!
    let lease = mgr.acquire_session(&spec, "s2").await.unwrap();
    let sibling_shared = HomeDiskLock::acquire_session_shared(&spec.layers.home_disk_path)
        .expect("after successful cold boot admission, lock must be downgraded to Shared");
    assert!(sibling_shared.is_shared());
    assert!(!sibling_shared.has_exclusive_lock());

    // 3. While sibling holds shared lock, force_shutdown_all() MUST NOT force_kill the shared VM!
    let kills_before = backend.force_kills.load(Ordering::SeqCst);
    let force_res = mgr.force_shutdown_all().await;
    assert!(
        matches!(force_res, Err(VmError::LockConflict(_))),
        "force_shutdown_all without exclusive lock must fail closed with LockConflict, got: {force_res:?}"
    );
    assert_eq!(
        backend.force_kills.load(Ordering::SeqCst),
        kills_before,
        "force_shutdown_all MUST NOT call force_kill when sibling holds shared lock"
    );
    assert!(fake.is_running("vm-p11"));

    drop(sibling_shared);
    drop(lease);
    fake.force_kill(&VmHandle {
        vm_id: "vm-p11".into(),
        account_key: "acct-p11".into(),
        backend_name: "fake".into(),
        generation_id: "gen-p11".into(),
        runtime_id: "rt-live".into(),
        control_endpoint: String::new(),
        vsock_cid: None,
        vsock_port: 5000,
        pid: None,
        created_at_unix: 0,
    })
    .unwrap();
}

#[tokio::test]
async fn shutdown_refusal_e_vm_busy_and_backend_lock_conflict_never_escalate_to_force_kill() {
    // Regression test for P1-2:
    // 1. Hub `E_VM_BUSY` propagates immediately through GuestTransport as
    //    `ShutdownWaitError::VmBusy` -> `VmError::LockConflict` without timing out
    //    or calling `shutdown_graceful` / `force_kill`.
    // 2. Backend `shutdown_graceful_for_owner` returning `VmError::LockConflict`
    //    NEVER escalates to `force_kill` and NEVER retains VM for future force_kill.
    use crate::vm::transport::ShutdownWaitError;

    // Part A: E_VM_BUSY over Control stream -> immediate VmBusy & zero force_kill!
    let fake_a = Arc::new(FakeVmBackend::new());
    fake_a.set_guest_hook(Arc::new(|_handle, guest_tr| {
        tokio::spawn(async move {
            if let Some(ctrl) = guest_tr.accept_channel().await {
                while let Ok(Some(env)) = ctrl.recv_control().await {
                    if matches!(env.payload, ControlMessage::Shutdown { .. }) {
                        let _ = ctrl
                            .send_control(&ControlEnvelope::new(
                                env.id,
                                ControlMessage::Error {
                                    code: "E_VM_BUSY".into(),
                                    message: "cannot shut down shared Micro-VM: 2 active client(s) connected".into(),
                                },
                            ))
                            .await;
                    }
                }
            }
        });
    }));

    struct CountingShutdownBackend {
        inner: Arc<FakeVmBackend>,
        graceful_returns_busy: bool,
        graceful_calls: AtomicUsize,
        force_kill_calls: AtomicUsize,
    }

    impl VmBackend for CountingShutdownBackend {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.inner.probe_host()
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.inner.ensure_vm(spec)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.inner.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.inner.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.graceful_calls.fetch_add(1, Ordering::SeqCst);
            if self.graceful_returns_busy {
                return Err(VmError::LockConflict(
                    "VM is busy (2 active sessions)".into(),
                ));
            }
            self.inner.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.force_kill_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.force_kill(handle)
        }
    }

    let tmp = TempDir::new().unwrap();
    let spec_a = sample_spec(
        tmp.path(),
        "acct-busy-a",
        "vm-busy-a",
        Duration::from_secs(600),
    );
    fs::create_dir_all(spec_a.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec_a.layers.home_disk_path, b"home-a").unwrap();

    let backend_a = Arc::new(CountingShutdownBackend {
        inner: Arc::clone(&fake_a),
        graceful_returns_busy: false,
        graceful_calls: AtomicUsize::new(0),
        force_kill_calls: AtomicUsize::new(0),
    });
    let mgr_a = VmManager::new(
        Arc::clone(&backend_a) as Arc<dyn VmBackend>,
        VmManagerConfig {
            shutdown_grace: Duration::from_secs(5),
            ..VmManagerConfig::default()
        },
    );
    let lease_a = mgr_a.acquire_session(&spec_a, "s-a").await.unwrap();
    // Verify GuestTransport's typed waiter wakes immediately on E_VM_BUSY!
    let t0 = Instant::now();
    lease_a
        .transport
        .send_control(ControlMessage::Shutdown {
            grace_ms: 1000,
            fstrim: false,
        })
        .await
        .unwrap();
    let wait_res = lease_a
        .transport
        .wait_for_closed_or_shutdown_refused_outcome(Duration::from_secs(5))
        .await;
    assert!(
        matches!(wait_res, Err(ShutdownWaitError::VmBusy(ref m)) if m.contains("E_VM_BUSY")),
        "expected ShutdownWaitError::VmBusy, got {wait_res:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "E_VM_BUSY must wake immediately without waiting for timeout"
    );
    assert!(
        lease_a.transport.unpreserved_data_refusal().is_none(),
        "E_VM_BUSY must stay distinct from unpreserved_data_refusal"
    );

    // VmManager::shutdown_account MUST return LockConflict with ZERO backend shutdown/force_kill!
    let err_a = mgr_a
        .shutdown_account("acct-busy-a", false)
        .await
        .expect_err("E_VM_BUSY must fail closed with LockConflict");
    assert!(
        matches!(err_a, VmError::LockConflict(_)),
        "expected VmError::LockConflict, got {err_a:?}"
    );
    assert_eq!(backend_a.graceful_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend_a.force_kill_calls.load(Ordering::SeqCst), 0);
    assert_eq!(mgr_a.retained_unconfirmed_count(), 0);
    assert!(fake_a.is_running("vm-busy-a"));

    // Part B: Backend `shutdown_graceful_for_owner` returns LockConflict -> ZERO force_kill!
    let fake_b = Arc::new(FakeVmBackend::new());
    let backend_b = Arc::new(CountingShutdownBackend {
        inner: Arc::clone(&fake_b),
        graceful_returns_busy: true,
        graceful_calls: AtomicUsize::new(0),
        force_kill_calls: AtomicUsize::new(0),
    });
    let spec_b = sample_spec(
        tmp.path(),
        "acct-busy-b",
        "vm-busy-b",
        Duration::from_secs(600),
    );
    fs::write(&spec_b.layers.home_disk_path, b"home-b").unwrap();

    let mgr_b = VmManager::new(
        Arc::clone(&backend_b) as Arc<dyn VmBackend>,
        VmManagerConfig {
            shutdown_grace: Duration::from_millis(50),
            ..VmManagerConfig::default()
        },
    );
    let _lease_b = mgr_b.acquire_session(&spec_b, "s-b").await.unwrap();
    let err_b = mgr_b
        .shutdown_account("acct-busy-b", false)
        .await
        .expect_err("LockConflict from shutdown_graceful must not escalate");
    assert!(matches!(err_b, VmError::LockConflict(_)));
    assert_eq!(backend_b.graceful_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        backend_b.force_kill_calls.load(Ordering::SeqCst),
        0,
        "LockConflict from backend shutdown_graceful MUST NEVER escalate to force_kill"
    );
    assert_eq!(
        mgr_b.retained_unconfirmed_count(),
        0,
        "LockConflict MUST NOT retain VM for future force_kill retry"
    );
    assert!(fake_b.is_running("vm-busy-b"));
}

#[tokio::test]
async fn direct_mode_no_warm_blocks_against_warm_daemon_without_touching_pins_or_rootfs() {
    // Regression test for P1-8: when `BERTH_VM_NO_WARM=1` (`!supports_persistent_warm_vm()`)
    // runs against a daemon that owns `<home>.lock` (`owns_vm_lifetime_disk_lock() == true`),
    // it MUST inspect the daemon and fail closed with `LockConflict` BEFORE touching
    // `ImageStore` pins or cloning/clobbering the writable rootfs!
    struct DirectNoWarmAgainstLiveDaemonBackend {
        inner: Arc<FakeVmBackend>,
    }

    impl VmBackend for DirectNoWarmAgainstLiveDaemonBackend {
        fn name(&self) -> &'static str {
            "hcs"
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.inner.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            false
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            false
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            true
        }
        fn manages_writable_root_clone(&self) -> bool {
            false
        }
        fn inspect_warm_vm_for_owner(
            &self,
            vm_id: &str,
            _token: Option<&str>,
        ) -> Result<Option<WarmVmInfo>, VmError> {
            Ok(Some(WarmVmInfo {
                vm_id: vm_id.to_string(),
                runtime_id: "warm-hcs-rt-1".to_string(),
                state: "Running".to_string(),
                generation_id: Some("gen-warm-1".to_string()),
                regional_profile: None,
                spec_digest: "warm-digest".to_string(),
                active_connections: 0,
                activity_known: true,
                last_used_unix: 0,
                prewarmed: false,
                has_unpreserved_projection: false,
                control_endpoint: None,
                home_disk_path: None,
            }))
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.inner.ensure_vm(spec)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.inner.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.inner.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.inner.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.inner.force_kill(handle)
        }
    }

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(ImageStore::open(tmp.path().join("images")));
    for g in ["gen-warm-1", "gen-direct-2"] {
        fs::create_dir_all(store.generations_dir().join(g)).unwrap();
        fs::write(store.generations_dir().join(g).join("manifest.json"), b"{}").unwrap();
    }
    fs::create_dir_all(store.refs_dir()).unwrap();
    store.acquire_ref("vm-p18", Some("gen-warm-1")).unwrap();

    let mut spec = sample_spec(tmp.path(), "acct-p18", "vm-p18", Duration::from_secs(600));
    spec.generation_id = "gen-direct-2".into();
    spec.layers.initrd_path = None;
    spec.layers.base_fs_format = Some("ext4".into());
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.base_layer_path, b"new-golden-base").unwrap();
    fs::write(&spec.layers.home_disk_path, b"home").unwrap();

    let existing_clone = crate::vm::disposable_root_ext4_path_for_home(&spec.layers.home_disk_path);
    fs::write(&existing_clone, b"live-warm-vm-rootfs").unwrap();

    let fake = Arc::new(FakeVmBackend::new());
    let mgr = VmManager::new(
        Arc::new(DirectNoWarmAgainstLiveDaemonBackend {
            inner: Arc::clone(&fake),
        }),
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));

    let err = mgr
        .acquire_session(&spec, "direct-no-warm")
        .await
        .expect_err("BERTH_VM_NO_WARM=1 must fail closed against running warm VM");
    assert!(
        matches!(err, VmError::LockConflict(_)),
        "expected LockConflict, got: {err:?}"
    );
    assert_eq!(fake.ensure_count("vm-p18"), 0);
    assert_eq!(
        store.list_refs().unwrap().get("vm-p18").map(String::as_str),
        Some("gen-warm-1"),
        "warm VM's generation pin MUST remain intact"
    );
    assert_eq!(
        fs::read(&existing_clone).unwrap(),
        b"live-warm-vm-rootfs",
        "warm VM's writable rootfs clone MUST NOT be overwritten"
    );
}

#[tokio::test]
async fn failed_exclusive_upgrade_persists_unresolved_projection_marker_and_retains_protection() {
    // Regression test for P1-10 (manager.rs): when a shared-lock teardown fails
    // exclusive lock upgrade while unresolved projection recovery is active, the
    // durable marker MUST be persisted BEFORE relinquishing ownership,
    // `has_unresolved_projection()` MUST remain true, and `force_shutdown_all()`
    // MUST refuse to kill the protected VM!
    use crate::vm::HomeDiskLock;

    struct MultiSessionMockBackend {
        inner: Arc<FakeVmBackend>,
        force_kills: AtomicUsize,
    }

    impl VmBackend for MultiSessionMockBackend {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.inner.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            true
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            true
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            true
        }
        fn manages_writable_root_clone(&self) -> bool {
            true
        }
        fn inspect_warm_vm_for_owner(
            &self,
            _vm_id: &str,
            _token: Option<&str>,
        ) -> Result<Option<WarmVmInfo>, VmError> {
            Ok(None)
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.inner.ensure_vm(spec)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.inner.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.inner.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.inner.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.force_kills.fetch_add(1, Ordering::SeqCst);
            self.inner.force_kill(handle)
        }
    }

    let tmp = TempDir::new().unwrap();
    let spec = sample_spec(tmp.path(), "acct-p10", "vm-p10", Duration::from_secs(600));
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home").unwrap();

    let fake = Arc::new(FakeVmBackend::new());
    let backend = Arc::new(MultiSessionMockBackend {
        inner: Arc::clone(&fake),
        force_kills: AtomicUsize::new(0),
    });
    let mgr = VmManager::new(
        Arc::clone(&backend) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let lease = mgr.acquire_session(&spec, "s-p10").await.unwrap();
    lease.transport.mark_projection_unresolved("s-p10");

    // Hold a sibling shared session lock so exclusive upgrade fails on teardown!
    let sibling_lock = HomeDiskLock::acquire_session_shared(&spec.layers.home_disk_path).unwrap();

    let err = mgr
        .shutdown_account("acct-p10", false)
        .await
        .expect_err("teardown with unresolved projection on lock contention must fail closed");
    assert!(
        matches!(err, VmError::SessionSync(_)),
        "expected VmError::SessionSync preserving recovery state, got: {err:?}"
    );
    assert!(
        crate::vm::read_unpreserved_projection_marker(&spec.layers.home_disk_path).is_some(),
        "durable projection marker MUST be persisted on disk before relinquishing ownership"
    );
    assert!(
        mgr.has_unresolved_projection(),
        "VmManager MUST retain unresolved projection protection in memory"
    );

    // Even after sibling drops lock, force_shutdown_all() MUST STILL refuse killing the protected VM!
    drop(sibling_lock);
    let force_err = mgr
        .force_shutdown_all()
        .await
        .expect_err("force_shutdown_all must refuse killing retained protected VM");
    assert!(matches!(force_err, VmError::SessionSync(_)));
    assert_eq!(backend.force_kills.load(Ordering::SeqCst), 0);
    assert!(fake.is_running("vm-p10"));
}

#[cfg(unix)]
#[tokio::test]
async fn unix_vmhost_open_transport_rejects_stale_runtime_id_after_vm_replacement() {
    // Regression test for P1-9: if VM A is replaced by VM B with a new `runtime_id`,
    // `OpenTransport` with VM A's handle MUST be rejected under the lifecycle lock
    // and NEVER attach to VM B.
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let sock_path = tmp.path().join("vmhost-p19.sock");
    let lock_path = tmp.path().join("vmhost-p19.lock");
    let reg_path = tmp.path().join("warm-vms-p19.json");

    let fake = Arc::new(FakeVmBackend::new());
    let stop = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    let client = UnixVmHostBackend::new("fake", sock_path.clone());
    let spec = sample_spec(&state_dir, "acct-p19", "vm-p19", Duration::from_secs(600));
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home").unwrap();

    // Boot VM A, stop VM A, then boot replacement VM B (different runtime_id).
    let handle_a = client.ensure_vm(&spec).unwrap();
    client
        .shutdown_graceful(&handle_a, false, Duration::from_secs(2))
        .unwrap();
    let handle_b = client.ensure_vm(&spec).unwrap();
    assert_ne!(handle_a.runtime_id, handle_b.runtime_id);

    // Stale `handle_a` MUST fail closed and NEVER attach to VM B!
    let stale_err = client
        .open_transport(&handle_a)
        .expect_err("OpenTransport with stale runtime_id MUST fail closed");
    assert!(
        stale_err.to_string().contains("runtime_id mismatch"),
        "expected runtime_id mismatch error, got: {stale_err:?}"
    );
    let vms = client.list_warm_vms().unwrap();
    assert_eq!(vms.len(), 1);
    assert_eq!(
        vms[0].active_connections, 0,
        "rejected stale OpenTransport must leave VM B active_connections at 0"
    );

    // Matching `handle_b` attaches cleanly!
    let tr_b = client.open_transport(&handle_b).unwrap();
    tr_b.close().await;
    let wait_zero = Instant::now() + Duration::from_secs(2);
    while client.list_warm_vms().unwrap()[0].active_connections > 0 {
        assert!(Instant::now() < wait_zero);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    client
        .shutdown_graceful(&handle_b, false, Duration::from_secs(2))
        .unwrap();
    stop.store(true, Ordering::Release);
    d_thread.join().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_vmhost_daemon_exit_defers_while_active_session_uses_hub_and_list_vms_reaps_dead_hub()
{
    // Regression test for P1-10 (unix_vmhost daemon exit) & P2-3 (list_vms stale hub cleanup).
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let sock_path = tmp.path().join("vmhost-p10-p23.sock");
    let lock_path = tmp.path().join("vmhost-p10-p23.lock");
    let reg_path = tmp.path().join("warm-vms-p10-p23.json");

    let fake = Arc::new(FakeVmBackend::new());
    fake.set_guest_hook(Arc::new(|_handle, guest_tr| {
        tokio::spawn(async move {
            while let Some(stream) = guest_tr.accept_channel().await {
                if stream.channel() == ChannelKind::Control {
                    tokio::spawn(async move {
                        while let Ok(Some(env)) = stream.recv_control().await {
                            if let ControlMessage::Hello { client_nonce, .. } = env.payload {
                                let _ = stream
                                    .send_control(&ControlEnvelope::new(
                                        env.id,
                                        ControlMessage::HelloAck {
                                            vm_epoch: 9,
                                            guest_version: format!("alive:{client_nonce}"),
                                            capabilities: vec![],
                                        },
                                    ))
                                    .await;
                            }
                        }
                    });
                }
            }
        });
    }));

    let stop = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    let client = UnixVmHostBackend::new("fake", sock_path.clone());

    // Part 1 (P2-3): Boot VM "vm-dead", attach a hub client, kill the underlying VM
    // out-of-band, and verify `list_warm_vms` reaps BOTH the dead VM AND its stale hub!
    let spec_dead = sample_spec(&state_dir, "acct-dead", "vm-dead", Duration::from_secs(600));
    fs::create_dir_all(spec_dead.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec_dead.layers.home_disk_path, b"home-dead").unwrap();
    let handle_dead = client.ensure_vm(&spec_dead).unwrap();
    let tr_dead = client.open_transport(&handle_dead).unwrap();
    tr_dead
        .send_control(ControlMessage::Hello {
            protocol_version: 1,
            vm_epoch: 0,
            account_key: "acct-dead".into(),
            client_nonce: "pre-death".into(),
        })
        .await
        .unwrap();
    let _ = tr_dead.recv_control().await.unwrap().unwrap();

    // Simulate out-of-band hypervisor crash so `is_vm_alive` becomes false while hub still exists!
    fake.force_kill(&handle_dead).unwrap();
    let listed = client.list_warm_vms().unwrap();
    assert!(
        !listed
            .iter()
            .any(|v| v.vm_id == "vm-dead" && v.state == "Running"),
        "dead VM must be reaped by list_warm_vms: {listed:?}"
    );
    assert!(
        tr_dead.wait_for_closed(Duration::from_secs(2)).await,
        "list_vms reaping a dead VM MUST also close its stale VmMuxHub (P2-3)"
    );
    tr_dead.close().await;

    // Part 2 (P1-10): Boot VM "vm-live", attach active session, signal daemon stop,
    // and verify socket is quiesced WHILE the active session's upstream hub stays 100% alive!
    let spec_live = sample_spec(&state_dir, "acct-live", "vm-live", Duration::from_secs(600));
    fs::write(&spec_live.layers.home_disk_path, b"home-live").unwrap();
    let handle_live = client.ensure_vm(&spec_live).unwrap();
    let tr_live = client.open_transport(&handle_live).unwrap();

    let id_before = tr_live
        .send_control(ControlMessage::Hello {
            protocol_version: 1,
            vm_epoch: 0,
            account_key: "acct-live".into(),
            client_nonce: "before-stop".into(),
        })
        .await
        .unwrap();
    let ack_before = tr_live.recv_control().await.unwrap().unwrap();
    assert_eq!(ack_before.id, id_before);

    // Signal daemon exit!
    stop.store(true, Ordering::Release);

    // Wait until the listening socket is removed (admissions quiesced).
    let sock_deadline = Instant::now() + Duration::from_secs(3);
    while sock_path.exists() {
        assert!(
            Instant::now() < sock_deadline,
            "daemon did not quiesce listener socket"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Active session's upstream VmMuxHub MUST still be alive & serving control traffic!
    let id_after = tr_live
        .send_control(ControlMessage::Hello {
            protocol_version: 1,
            vm_epoch: 0,
            account_key: "acct-live".into(),
            client_nonce: "during-deferred-exit".into(),
        })
        .await
        .unwrap();
    let ack_after = tokio::time::timeout(Duration::from_secs(2), tr_live.recv_control())
        .await
        .expect("active session MUST stay alive while daemon exit is deferred")
        .unwrap()
        .unwrap();
    assert_eq!(ack_after.id, id_after);
    assert!(matches!(
        ack_after.payload,
        ControlMessage::HelloAck { ref guest_version, .. }
            if guest_version == "alive:during-deferred-exit"
    ));

    // Once the active client cleanly finishes & disconnects, daemon exits cleanly!
    tr_live.close().await;
    tokio::task::spawn_blocking(move || d_thread.join().unwrap())
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_teardown_publishes_durable_projection_marker_before_lock_upgrade() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    struct CountingFakeBackend {
        inner: Arc<FakeVmBackend>,
        force_kills: AtomicUsize,
    }
    impl VmBackend for CountingFakeBackend {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.inner.probe_host()
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.inner.ensure_vm(spec)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.inner.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.inner.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.inner.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.force_kills.fetch_add(1, Ordering::SeqCst);
            self.inner.force_kill(handle)
        }
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let sock_path = tmp.path().join("vmhost-r5-p12.sock");
    let lock_path = tmp.path().join("vmhost-r5-p12.lock");
    let reg_path = tmp.path().join("warm-vms-r5-p12.json");

    let fake = Arc::new(FakeVmBackend::new());
    let counting = Arc::new(CountingFakeBackend {
        inner: Arc::clone(&fake),
        force_kills: AtomicUsize::new(0),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let daemon_cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&counting) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, daemon_cfg, d_stop, false).unwrap();
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    let spec = sample_spec(&state_dir, "acct-r5", "vm-r5", Duration::from_secs(600));
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home-r5").unwrap();

    let cfg = VmManagerConfig {
        default_idle_timeout: Duration::from_secs(600),
        shutdown_grace: Duration::from_millis(200),
        home_lock_wait_timeout: Duration::ZERO,
        fstrim_on_idle_shutdown: false,
    };
    let mgr_a = VmManager::new(
        Arc::new(UnixVmHostBackend::new("fake", sock_path.clone())),
        cfg.clone(),
    );
    let mgr_b = VmManager::new(
        Arc::new(UnixVmHostBackend::new("fake", sock_path.clone())),
        cfg,
    );

    let lease_a = mgr_a.acquire_session(&spec, "sess-a").await.unwrap();
    let handle_r5 = lease_a.handle.clone();
    let lease_b = mgr_b.acquire_session(&spec, "sess-b").await.unwrap();

    // Manager A has an unresolved projection on its transport, while Manager B's own
    // transport has NO unresolved projection recorded locally.
    lease_a.transport.mark_projection_unresolved("sess-a");

    // Manager A attempts teardown while B still holds shared lock -> A MUST publish
    // the durable projection marker BEFORE dropping/upgrading its shared lock!
    drop(lease_a);
    let err_a = mgr_a.shutdown_account("acct-r5", false).await.unwrap_err();
    assert!(
        matches!(err_a, VmError::SessionSync(_)),
        "Manager A must preserve unresolved projection on lock contention: {err_a:?}"
    );
    assert!(
        crate::vm::read_unpreserved_projection_marker(&spec.layers.home_disk_path).is_some(),
        "Manager A must have published durable marker before lock upgrade"
    );

    // Now Manager B drops its session and runs `force_shutdown_all()` -> even though B's
    // own transport had no unresolved flag, the durable marker published by A MUST block
    // `force_kill` with `VmError::SessionSync`!
    drop(lease_b);
    let err_b = mgr_b.force_shutdown_all().await.unwrap_err();
    assert!(
        matches!(err_b, VmError::SessionSync(_)),
        "Manager B force_shutdown_all MUST be blocked by A's pre-upgrade durable marker: {err_b:?}"
    );
    assert_eq!(
        counting.force_kills.load(Ordering::SeqCst),
        0,
        "force_kill MUST NEVER run while durable projection marker protects the VM"
    );
    assert!(fake.is_running("vm-r5"));

    // Cleanly stop daemon after clearing test marker.
    crate::vm::clear_unpreserved_projection_marker(&spec.layers.home_disk_path);
    let _ = fake.force_kill(&handle_r5);
    stop.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || d_thread.join().unwrap())
        .await
        .unwrap();

    // Part 2 (Round 6 P1-3): Inject marker-write failure by replacing the marker path with a
    // directory -> Manager A MUST retain its shared lock WITHOUT attempting upgrade, blocking
    // Manager B's `force_shutdown_all()` from ever calling `force_kill`!
    let tmp2 = TempDir::new().unwrap();
    let state_dir2 = tmp2.path().join("state");
    let sock_path2 = tmp2.path().join("vmhost-r6-p13.sock");
    let lock_path2 = tmp2.path().join("vmhost-r6-p13.lock");
    let reg_path2 = tmp2.path().join("warm-vms-r6-p13.json");

    let fake2 = Arc::new(FakeVmBackend::new());
    let counting2 = Arc::new(CountingFakeBackend {
        inner: Arc::clone(&fake2),
        force_kills: AtomicUsize::new(0),
    });
    let stop2 = Arc::new(AtomicBool::new(false));
    let daemon_cfg2 = UnixVmHostDaemonConfig {
        socket_path: sock_path2.clone(),
        lock_path: lock_path2,
        warm_registry_path: reg_path2,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend2 = Arc::clone(&counting2) as Arc<dyn VmBackend>;
    let d_stop2 = Arc::clone(&stop2);
    let d_thread2 = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend2, daemon_cfg2, d_stop2, false).unwrap();
    });
    let deadline2 = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path2).is_none() {
        assert!(Instant::now() < deadline2);
        std::thread::sleep(Duration::from_millis(20));
    }

    let spec2 = sample_spec(&state_dir2, "acct-r6", "vm-r6", Duration::from_secs(600));
    fs::create_dir_all(spec2.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec2.layers.home_disk_path, b"home-r6").unwrap();

    let cfg2 = VmManagerConfig {
        default_idle_timeout: Duration::from_secs(600),
        shutdown_grace: Duration::from_millis(200),
        home_lock_wait_timeout: Duration::ZERO,
        fstrim_on_idle_shutdown: false,
    };
    let mgr_a2 = VmManager::new(
        Arc::new(UnixVmHostBackend::new("fake", sock_path2.clone())),
        cfg2.clone(),
    );
    let mgr_b2 = VmManager::new(
        Arc::new(UnixVmHostBackend::new("fake", sock_path2.clone())),
        cfg2,
    );

    let lease_a2 = mgr_a2.acquire_session(&spec2, "sess-a2").await.unwrap();
    let handle_r6 = lease_a2.handle.clone();
    let lease_b2 = mgr_b2.acquire_session(&spec2, "sess-b2").await.unwrap();
    lease_a2.transport.mark_projection_unresolved("sess-a2");

    // Inject deterministic marker-write failure by placing a directory at the marker path.
    let marker_path = crate::vm::unpreserved_projection_marker_path(&spec2.layers.home_disk_path);
    fs::create_dir_all(&marker_path).unwrap();

    drop(lease_a2);
    let err_a2 = mgr_a2.shutdown_account("acct-r6", false).await.unwrap_err();
    assert!(
        matches!(err_a2, VmError::SessionSync(_)),
        "failed marker publication must still return SessionSync fail-closed: {err_a2:?}"
    );
    // Remove the blocking directory so NO marker exists on disk at all — proving Manager B
    // is genuinely blocked by Manager A's retained live shared lock (and NOT a readable marker)!
    fs::remove_dir(&marker_path).unwrap();
    assert!(
        crate::vm::read_unpreserved_projection_marker(&spec2.layers.home_disk_path).is_none(),
        "no marker file exists on disk"
    );

    // Manager B drops its session and runs `force_shutdown_all()` -> because Manager A
    // retained its shared lock without calling `try_upgrade_shared_home_lock`, Manager B
    // CANNOT upgrade to exclusive lock and MUST NOT call `force_kill`!
    drop(lease_b2);
    let err_b2 = mgr_b2.force_shutdown_all().await.unwrap_err();
    assert!(
        matches!(err_b2, VmError::LockConflict(_)),
        "Manager B force_shutdown_all MUST be blocked by A's retained shared lock: {err_b2:?}"
    );
    assert_eq!(
        counting2.force_kills.load(Ordering::SeqCst),
        0,
        "force_kill MUST NEVER run when A retained its shared lock after marker write failure"
    );
    assert!(fake2.is_running("vm-r6"));

    let _ = fake2.force_kill(&handle_r6);
    stop2.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || d_thread2.join().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn warm_attach_self_heal_rejects_stale_runtime_id_unpreserved_flag_and_durable_marker() {
    // Regression test for Round 8 P1-1: warm-attach self-heal MUST verify under
    // exclusive ownership that (1) no durable projection marker exists,
    // (2) `reinspect.runtime_id == handle.runtime_id`, and
    // (3) `!reinspect.has_unpreserved_projection`, before calling `force_kill`.
    struct SelfHealGuardBackend {
        inner: Arc<FakeVmBackend>,
        expected_generation: String,
        force_kills: AtomicUsize,
        reinspect_runtime_id: StdMutex<String>,
        reinspect_unpreserved: std::sync::atomic::AtomicBool,
        inspect_calls: AtomicUsize,
        write_marker_on_open: StdMutex<Option<PathBuf>>,
    }

    impl VmBackend for SelfHealGuardBackend {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.inner.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            true
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            true
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            true
        }
        fn manages_writable_root_clone(&self) -> bool {
            true
        }
        fn inspect_warm_vm_for_owner(
            &self,
            vm_id: &str,
            _token: Option<&str>,
        ) -> Result<Option<WarmVmInfo>, VmError> {
            let call = self.inspect_calls.fetch_add(1, Ordering::SeqCst);
            let runtime_id = if call == 0 {
                "rt-initial".to_string()
            } else {
                self.reinspect_runtime_id.lock().unwrap().clone()
            };
            Ok(Some(WarmVmInfo {
                vm_id: vm_id.to_string(),
                runtime_id,
                state: "Running".to_string(),
                generation_id: Some(self.expected_generation.clone()),
                regional_profile: None,
                spec_digest: String::new(),
                active_connections: 0,
                activity_known: true,
                last_used_unix: 0,
                prewarmed: false,
                has_unpreserved_projection: call > 0
                    && self.reinspect_unpreserved.load(Ordering::SeqCst),
                control_endpoint: None,
                home_disk_path: None,
            }))
        }
        fn warm_vm_matches_spec(
            &self,
            _warm: &WarmVmInfo,
            _spec: &AccountVmSpec,
        ) -> Result<bool, VmError> {
            Ok(true)
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            let mut h = self.inner.ensure_vm(spec)?;
            h.runtime_id = "rt-initial".to_string();
            Ok(h)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            if let Some(home) = self.write_marker_on_open.lock().unwrap().clone() {
                crate::vm::write_unpreserved_projection_marker(
                    &home,
                    &handle.vm_id,
                    "late sibling marker",
                )
                .unwrap();
            }
            Err(VmError::Backend {
                backend: "fake",
                message: "simulated transient vsock hang".to_string(),
            })
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.inner.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.inner.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.force_kills.fetch_add(1, Ordering::SeqCst);
            self.inner.force_kill(handle)
        }
    }

    let tmp = TempDir::new().unwrap();
    let spec = sample_spec(tmp.path(), "acct-r8-1", "vm-r8-1", Duration::from_secs(600));
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home").unwrap();

    // Case A: Peer replaced warm VM (`rt-initial` -> `rt-replaced`) before reinspect.
    let fake_a = Arc::new(FakeVmBackend::new());
    let backend_a = Arc::new(SelfHealGuardBackend {
        inner: Arc::clone(&fake_a),
        expected_generation: spec.generation_id.clone(),
        force_kills: AtomicUsize::new(0),
        reinspect_runtime_id: StdMutex::new("rt-replaced".to_string()),
        reinspect_unpreserved: std::sync::atomic::AtomicBool::new(false),
        inspect_calls: AtomicUsize::new(0),
        write_marker_on_open: StdMutex::new(None),
    });
    let mgr_a = VmManager::new(
        Arc::clone(&backend_a) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let err_a = mgr_a.acquire_session(&spec, "s-r8-a").await.unwrap_err();
    assert!(
        matches!(err_a, VmError::LockConflict(_)),
        "replaced runtime_id on reinspect MUST block self-heal force_kill: {err_a:?}"
    );
    assert_eq!(backend_a.force_kills.load(Ordering::SeqCst), 0);

    // Case B: `has_unpreserved_projection == true` on reinspect blocks self-heal.
    let fake_b = Arc::new(FakeVmBackend::new());
    let backend_b = Arc::new(SelfHealGuardBackend {
        inner: Arc::clone(&fake_b),
        expected_generation: spec.generation_id.clone(),
        force_kills: AtomicUsize::new(0),
        reinspect_runtime_id: StdMutex::new("rt-initial".to_string()),
        reinspect_unpreserved: std::sync::atomic::AtomicBool::new(true),
        inspect_calls: AtomicUsize::new(0),
        write_marker_on_open: StdMutex::new(None),
    });
    let mgr_b = VmManager::new(
        Arc::clone(&backend_b) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let err_b = mgr_b.acquire_session(&spec, "s-r8-b").await.unwrap_err();
    assert!(
        matches!(err_b, VmError::LockConflict(_)),
        "unpreserved projection flag on reinspect MUST block self-heal force_kill: {err_b:?}"
    );
    assert_eq!(backend_b.force_kills.load(Ordering::SeqCst), 0);

    // Case C: Durable projection marker published before self-heal blocks force_kill with SessionSync.
    let fake_c = Arc::new(FakeVmBackend::new());
    let backend_c = Arc::new(SelfHealGuardBackend {
        inner: Arc::clone(&fake_c),
        expected_generation: spec.generation_id.clone(),
        force_kills: AtomicUsize::new(0),
        reinspect_runtime_id: StdMutex::new("rt-initial".to_string()),
        reinspect_unpreserved: std::sync::atomic::AtomicBool::new(false),
        inspect_calls: AtomicUsize::new(0),
        write_marker_on_open: StdMutex::new(Some(spec.layers.home_disk_path.clone())),
    });
    let mgr_c = VmManager::new(
        Arc::clone(&backend_c) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let err_c = mgr_c.acquire_session(&spec, "s-r8-c").await.unwrap_err();
    assert!(
        matches!(err_c, VmError::SessionSync(_)),
        "durable projection marker MUST block self-heal force_kill with SessionSync: {err_c:?}"
    );
    assert_eq!(backend_c.force_kills.load(Ordering::SeqCst), 0);

    // Case D (Round 9 P1-1): Matching runtime_id, zero active_connections, absent
    // durable marker, `has_unpreserved_projection == false`, and failed open_transport
    // on a LIVE multi-session warm VM MUST STILL prohibit automatic self-heal force_kill
    // (a crashed sibling may still be inside `berth-guestd`'s 13s reaper barrier)!
    crate::vm::clear_unpreserved_projection_marker(&spec.layers.home_disk_path);
    let fake_d = Arc::new(FakeVmBackend::new());
    let backend_d = Arc::new(SelfHealGuardBackend {
        inner: Arc::clone(&fake_d),
        expected_generation: spec.generation_id.clone(),
        force_kills: AtomicUsize::new(0),
        reinspect_runtime_id: StdMutex::new("rt-initial".to_string()),
        reinspect_unpreserved: std::sync::atomic::AtomicBool::new(false),
        inspect_calls: AtomicUsize::new(0),
        write_marker_on_open: StdMutex::new(None),
    });
    let mgr_d = VmManager::new(
        Arc::clone(&backend_d) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let err_d = mgr_d.acquire_session(&spec, "s-r9-d").await.unwrap_err();
    assert!(
        matches!(err_d, VmError::SessionSync(_)),
        "live multi-session warm VM MUST prohibit automatic self-heal force_kill without guest shutdown confirmation: {err_d:?}"
    );
    assert_eq!(
        backend_d.force_kills.load(Ordering::SeqCst),
        0,
        "force_kill MUST NEVER run during multi-session warm-attach self-heal"
    );

    // Case E (Round 10 P1-1): Transient capability probe failure (`supports_multi_session_vmhost()`
    // returns `false` AND `confirmed_single_session_vmhost()` returns `false`) MUST ALSO fail
    // closed and refuse automatic self-heal `force_kill`!
    struct ProbeUnavailableBackend {
        inner: Arc<SelfHealGuardBackend>,
    }
    impl VmBackend for ProbeUnavailableBackend {
        fn name(&self) -> &'static str {
            self.inner.name()
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.inner.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            true
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            false
        }
        fn confirmed_single_session_vmhost(&self) -> bool {
            false
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            true
        }
        fn manages_writable_root_clone(&self) -> bool {
            true
        }
        fn inspect_warm_vm_for_owner(
            &self,
            vm_id: &str,
            token: Option<&str>,
        ) -> Result<Option<WarmVmInfo>, VmError> {
            self.inner.inspect_warm_vm_for_owner(vm_id, token)
        }
        fn warm_vm_matches_spec(
            &self,
            warm: &WarmVmInfo,
            spec: &AccountVmSpec,
        ) -> Result<bool, VmError> {
            self.inner.warm_vm_matches_spec(warm, spec)
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.inner.ensure_vm(spec)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.inner.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.inner.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.inner.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.inner.force_kill(handle)
        }
    }

    let fake_e = Arc::new(FakeVmBackend::new());
    let inner_e = Arc::new(SelfHealGuardBackend {
        inner: Arc::clone(&fake_e),
        expected_generation: spec.generation_id.clone(),
        force_kills: AtomicUsize::new(0),
        reinspect_runtime_id: StdMutex::new("rt-initial".to_string()),
        reinspect_unpreserved: std::sync::atomic::AtomicBool::new(false),
        inspect_calls: AtomicUsize::new(0),
        write_marker_on_open: StdMutex::new(None),
    });
    let mgr_e = VmManager::new(
        Arc::new(ProbeUnavailableBackend {
            inner: Arc::clone(&inner_e),
        }) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let err_e = mgr_e.acquire_session(&spec, "s-r10-e").await.unwrap_err();
    assert!(
        matches!(err_e, VmError::SessionSync(_)),
        "transient capability probe failure MUST fail closed instead of force_killing live VM: {err_e:?}"
    );
    assert_eq!(
        inner_e.force_kills.load(Ordering::SeqCst),
        0,
        "force_kill MUST NEVER run when single-session capability was not affirmatively confirmed"
    );

    // Case E2 (Round 11 P1-1): Even when initial capability probe fails (so
    // `acquire_session` holds an EXCLUSIVE lock and skips downgrade) and warm
    // attachment SUCCEEDS into `self.vms`, calling `force_shutdown_all()` MUST
    // STILL require explicit `__shutdown_ready__` (returns `SessionSync`, ZERO `force_kill`)!
    struct ProbeUnavailableWarmAttachBackend {
        inner: Arc<FakeVmBackend>,
        expected_generation: String,
        force_kills: AtomicUsize,
    }
    impl VmBackend for ProbeUnavailableWarmAttachBackend {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.inner.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            true
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            false
        }
        fn confirmed_single_session_vmhost(&self) -> bool {
            false
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            true
        }
        fn manages_writable_root_clone(&self) -> bool {
            true
        }
        fn inspect_warm_vm_for_owner(
            &self,
            vm_id: &str,
            _token: Option<&str>,
        ) -> Result<Option<WarmVmInfo>, VmError> {
            Ok(Some(WarmVmInfo {
                vm_id: vm_id.to_string(),
                runtime_id: "rt-live-warm".to_string(),
                state: "Running".to_string(),
                generation_id: Some(self.expected_generation.clone()),
                regional_profile: None,
                spec_digest: String::new(),
                active_connections: 0,
                activity_known: true,
                last_used_unix: 0,
                prewarmed: false,
                has_unpreserved_projection: false,
                control_endpoint: None,
                home_disk_path: None,
            }))
        }
        fn warm_vm_matches_spec(
            &self,
            _warm: &WarmVmInfo,
            _spec: &AccountVmSpec,
        ) -> Result<bool, VmError> {
            Ok(true)
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.inner.ensure_vm(spec)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.inner.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.inner.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.inner.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.force_kills.fetch_add(1, Ordering::SeqCst);
            self.inner.force_kill(handle)
        }
    }

    let spec_e2 = sample_spec(
        tmp.path(),
        "acct-r11-e2",
        "vm-r11-e2",
        Duration::from_secs(600),
    );
    fs::create_dir_all(spec_e2.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec_e2.layers.home_disk_path, b"home-e2").unwrap();
    let fake_e2 = Arc::new(FakeVmBackend::new());
    let backend_e2 = Arc::new(ProbeUnavailableWarmAttachBackend {
        inner: Arc::clone(&fake_e2),
        expected_generation: spec_e2.generation_id.clone(),
        force_kills: AtomicUsize::new(0),
    });
    let mgr_e2 = VmManager::new(
        Arc::clone(&backend_e2) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let lease_e2 = mgr_e2.acquire_session(&spec_e2, "s-r11-e2").await.unwrap();
    drop(lease_e2);
    let force_err_e2 = mgr_e2.force_shutdown_all().await.unwrap_err();
    assert!(
        matches!(force_err_e2, VmError::SessionSync(_)),
        "exclusive-lock warm-attached VM without confirmed single-session capability MUST refuse force_kill: {force_err_e2:?}"
    );
    assert_eq!(backend_e2.force_kills.load(Ordering::SeqCst), 0);
    assert!(fake_e2.is_running("vm-r11-e2"));
}

#[cfg(unix)]
#[tokio::test]
async fn unix_vmhost_manager_cold_boot_rollback_preserves_replacement_vm_on_stale_runtime_id() {
    // Regression test for Round 11 P1-2: if runtime A is replaced by runtime B
    // between `ensure_vm` and `open_transport` inside `VmManager::acquire_session`,
    // `UnixVmHostBackend::open_transport` MUST return `LockConflict` (skipping
    // destructive cold-boot rollback), AND even a direct `force_kill(&handle_a)`
    // against stale runtime A MUST be rejected by the daemon with `LockConflict`,
    // keeping replacement VM B running and intact!
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let sock_path = state_dir.join("vmhost-r11.sock");
    let lock_path = state_dir.join("vmhost-r11.lock");
    let reg_path = state_dir.join("warm-r11.json");
    let fake = Arc::new(FakeVmBackend::new());
    let stop = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    struct ReplaceBeforeOpenBackend {
        client: Arc<UnixVmHostBackend>,
        spec: AccountVmSpec,
        replaced: AtomicBool,
        handle_a: StdMutex<Option<VmHandle>>,
        handle_b: StdMutex<Option<VmHandle>>,
    }
    impl VmBackend for ReplaceBeforeOpenBackend {
        fn name(&self) -> &'static str {
            self.client.name()
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.client.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            self.client.supports_persistent_warm_vm()
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            self.client.supports_multi_session_vmhost()
        }
        fn confirmed_single_session_vmhost(&self) -> bool {
            self.client.confirmed_single_session_vmhost()
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            self.client.owns_vm_lifetime_disk_lock()
        }
        fn manages_writable_root_clone(&self) -> bool {
            self.client.manages_writable_root_clone()
        }
        fn inspect_warm_vm_for_owner(
            &self,
            vm_id: &str,
            token: Option<&str>,
        ) -> Result<Option<WarmVmInfo>, VmError> {
            self.client.inspect_warm_vm_for_owner(vm_id, token)
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.ensure_vm_for_owner(spec, None)
        }
        fn ensure_vm_for_owner(
            &self,
            spec: &AccountVmSpec,
            token: Option<&str>,
        ) -> Result<VmHandle, VmError> {
            let h = self.client.ensure_vm_for_owner(spec, token)?;
            *self.handle_a.lock().unwrap() = Some(h.clone());
            Ok(h)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            if !self.replaced.swap(true, Ordering::SeqCst) {
                // Simulate runtime A terminating and replacement runtime B booting
                // under the exact same `vm_id` before A's `OpenTransport` arrives!
                self.client.force_kill(handle)?;
                let hb = self.client.ensure_vm(&self.spec)?;
                assert_ne!(hb.runtime_id, handle.runtime_id);
                *self.handle_b.lock().unwrap() = Some(hb);
            }
            self.client.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.client.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.client.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.client.force_kill(handle)
        }
    }

    let spec = sample_spec(
        &state_dir,
        "acct-r11-p12",
        "vm-r11-p12",
        Duration::from_secs(600),
    );
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home-r11-p12").unwrap();

    let real_client = Arc::new(UnixVmHostBackend::new("fake", sock_path.clone()));
    let wrapper = Arc::new(ReplaceBeforeOpenBackend {
        client: Arc::clone(&real_client),
        spec: spec.clone(),
        replaced: AtomicBool::new(false),
        handle_a: StdMutex::new(None),
        handle_b: StdMutex::new(None),
    });
    let mgr = VmManager::new(
        Arc::clone(&wrapper) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let err = mgr
        .acquire_session(&spec, "s-r11-stale")
        .await
        .expect_err("stale runtime A handle MUST fail closed on OpenTransport");
    assert!(
        matches!(err, VmError::LockConflict(_)),
        "expected LockConflict preserving replacement VM B, got: {err:?}"
    );

    let handle_a = wrapper.handle_a.lock().unwrap().clone().unwrap();
    let handle_b = wrapper.handle_b.lock().unwrap().clone().unwrap();
    assert_ne!(handle_a.runtime_id, handle_b.runtime_id);
    assert!(
        fake.is_running("vm-r11-p12"),
        "replacement VM B MUST stay running after stale cold-boot rollback rejection"
    );

    // Even a direct daemon `force_kill(&handle_a)` with stale runtime_id MUST be
    // rejected with LockConflict and preserve replacement VM B!
    let kill_stale = real_client
        .force_kill(&handle_a)
        .expect_err("daemon ShutdownVm(force) with stale expected_runtime_id MUST fail closed");
    assert!(
        matches!(kill_stale, VmError::LockConflict(_)),
        "expected LockConflict on stale force_kill, got: {kill_stale:?}"
    );
    assert!(fake.is_running("vm-r11-p12"));
    assert_eq!(
        real_client
            .inspect_warm_vm("vm-r11-p12")
            .unwrap()
            .unwrap()
            .runtime_id,
        handle_b.runtime_id
    );

    // Cleanup replacement VM B with its real runtime_id succeeds cleanly.
    real_client.force_kill(&handle_b).unwrap();
    stop.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || d_thread.join().unwrap())
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn failed_ensure_reconciliation_preserves_replacement_vm_when_runtime_ownership_inconclusive()
{
    // Regression test for Round 12 P1-1: simulate successful creation of runtime A,
    // loss of its EnsureVm response, and replacement by runtime B before failed-ensure
    // reconciliation runs. `reconcile_failed_ensure_resources` MUST NOT send a
    // synthetic empty-runtime `force_kill` that terminates replacement VM B, and MUST
    // preserve VM B's generation pin and running state!
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let spec = sample_spec(
        &state_dir,
        "acct-r12-p11",
        "vm-r12-p11",
        Duration::from_secs(600),
    );
    let store = Arc::new(ImageStore::open(tmp.path().join("images")));
    fs::create_dir_all(store.generations_dir().join(&spec.generation_id)).unwrap();
    fs::write(
        store
            .generations_dir()
            .join(&spec.generation_id)
            .join("manifest.json"),
        b"{}",
    )
    .unwrap();
    fs::create_dir_all(store.refs_dir()).unwrap();

    let sock_path = state_dir.join("vmhost-r12-p11.sock");
    let lock_path = state_dir.join("vmhost-r12-p11.lock");
    let reg_path = state_dir.join("warm-r12-p11.json");
    let fake = Arc::new(FakeVmBackend::new());
    let stop = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    struct LostEnsureReplacedBackend {
        client: Arc<UnixVmHostBackend>,
        force_kills: AtomicUsize,
        handle_b: StdMutex<Option<VmHandle>>,
    }
    impl VmBackend for LostEnsureReplacedBackend {
        fn name(&self) -> &'static str {
            self.client.name()
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.client.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            self.client.supports_persistent_warm_vm()
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            self.client.supports_multi_session_vmhost()
        }
        fn confirmed_single_session_vmhost(&self) -> bool {
            self.client.confirmed_single_session_vmhost()
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            self.client.owns_vm_lifetime_disk_lock()
        }
        fn manages_writable_root_clone(&self) -> bool {
            self.client.manages_writable_root_clone()
        }
        fn inspect_warm_vm_for_owner(
            &self,
            vm_id: &str,
            token: Option<&str>,
        ) -> Result<Option<WarmVmInfo>, VmError> {
            self.client.inspect_warm_vm_for_owner(vm_id, token)
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.ensure_vm_for_owner(spec, None)
        }
        fn ensure_vm_for_owner(
            &self,
            spec: &AccountVmSpec,
            token: Option<&str>,
        ) -> Result<VmHandle, VmError> {
            // Create runtime A, replace it with runtime B, then return a simulated
            // lost-response timeout error to `VmManager::acquire_session`!
            let ha = self.client.ensure_vm_for_owner(spec, token)?;
            self.client.force_kill(&ha)?;
            let hb = self.client.ensure_vm(spec)?;
            assert_ne!(ha.runtime_id, hb.runtime_id);
            *self.handle_b.lock().unwrap() = Some(hb);
            Err(VmError::Timeout("simulated lost EnsureVm response".into()))
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.client.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.client.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.client.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.force_kills.fetch_add(1, Ordering::SeqCst);
            self.client.force_kill(handle)
        }
    }

    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home-r12-p11").unwrap();

    let real_client = Arc::new(UnixVmHostBackend::new("fake", sock_path.clone()));
    let wrapper = Arc::new(LostEnsureReplacedBackend {
        client: Arc::clone(&real_client),
        force_kills: AtomicUsize::new(0),
        handle_b: StdMutex::new(None),
    });
    let mgr = VmManager::new(
        Arc::clone(&wrapper) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));

    let err = mgr
        .acquire_session(&spec, "s-r12-lost")
        .await
        .expect_err("lost EnsureVm response must surface timeout error");
    assert!(matches!(err, VmError::Timeout(_)), "got: {err:?}");
    assert_eq!(
        wrapper.force_kills.load(Ordering::SeqCst),
        0,
        "failed-ensure reconciliation MUST NOT issue unverified force_kill against replacement VM B"
    );
    let handle_b = wrapper.handle_b.lock().unwrap().clone().unwrap();
    assert!(
        fake.is_running("vm-r12-p11"),
        "replacement VM B MUST stay running after lost-ensure reconciliation"
    );
    assert_eq!(
        real_client
            .inspect_warm_vm("vm-r12-p11")
            .unwrap()
            .unwrap()
            .runtime_id,
        handle_b.runtime_id
    );
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get("vm-r12-p11")
            .map(String::as_str),
        Some(spec.generation_id.as_str()),
        "replacement VM B's generation pin MUST remain preserved"
    );

    real_client.force_kill(&handle_b).unwrap();
    stop.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || d_thread.join().unwrap())
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_vmhost_revalidates_capabilities_across_legacy_to_multi_session_daemon_restart() {
    // Regression test for Round 12 P1-2: a `UnixVmHostBackend` that previously
    // probed a legacy single-session daemon (`multi_session: false`) MUST
    // revalidate live capabilities after a multi-session daemon replaces it at
    // the same socket path, prohibiting unconfirmed automatic termination!
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let sock_path = state_dir.join("vmhost-r12-p12.sock");
    let lock_path = state_dir.join("vmhost-r12-p12.lock");
    let reg_path = state_dir.join("warm-r12-p12.json");

    // 1. Start a mock legacy single-session daemon (`multi_session: false`).
    let legacy_listener = UnixListener::bind(&sock_path).unwrap();
    legacy_listener.set_nonblocking(true).unwrap();
    let stop_legacy = Arc::new(AtomicBool::new(false));
    let stop_legacy_bg = Arc::clone(&stop_legacy);
    let legacy_thread = std::thread::spawn(move || {
        while !stop_legacy_bg.load(Ordering::Acquire) {
            match legacy_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    if let Ok(Some(crate::vm::UnixVmHostRequest::Ping { nonce })) =
                        crate::vm::read_unix_vmhost_frame(&mut stream)
                    {
                        let pong = crate::vm::UnixVmHostResponse::Pong {
                            nonce,
                            pid: std::process::id(),
                            backend_name: "fake".to_string(),
                            features: vec!["warm_vm".to_string()],
                        };
                        let _ = crate::vm::write_unix_vmhost_frame(&mut stream, &pong);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // Prime ONE `UnixVmHostBackend` instance against the legacy daemon.
    let reused_client = Arc::new(UnixVmHostBackend::new("fake", sock_path.clone()));
    assert!(!reused_client.supports_multi_session_vmhost());
    assert!(
        reused_client.confirmed_single_session_vmhost(),
        "legacy single-session daemon should confirm single-session mode"
    );

    // 2. Replace the legacy daemon at the SAME socket with a real multi-session daemon!
    stop_legacy.store(true, Ordering::Release);
    legacy_thread.join().unwrap();
    let _ = fs::remove_file(&sock_path);

    let fake = Arc::new(FakeVmBackend::new());
    let stop_new = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop_new);
    let new_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    // 3. Round 13 P1-1: Reusing the EXACT SAME `UnixVmHostBackend` instance
    //    IMMEDIATELY acquires sessions WITHOUT calling `confirmed_single_session_vmhost()`
    //    first! It MUST automatically detect `multi_session`, attach TWO
    //    concurrent sessions via the shared hub, and refuse unconfirmed `force_shutdown_all()`!
    let spec = sample_spec(
        &state_dir,
        "acct-r12-p12",
        "vm-r12-p12",
        Duration::from_secs(600),
    );
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home-r12-p12").unwrap();

    let mgr = VmManager::new(
        Arc::clone(&reused_client) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let lease = mgr.acquire_session(&spec, "s-r12-reval").await.unwrap();
    let live_handle = lease.handle.clone();

    // Concurrent second manager attaches to the SAME warm VM via the multi-session
    // hub (which would fail with LockConflict if the reused client stayed in stale
    // legacy exclusive-lock / direct-UDS mode!).
    let mgr2 = VmManager::new(
        Arc::new(UnixVmHostBackend::new("fake", sock_path.clone())),
        VmManagerConfig::default(),
    );
    let lease2 = mgr2
        .acquire_session(&spec, "s-r13-sibling")
        .await
        .expect("reused client MUST have upgraded to multi-session shared lock + hub transport");
    assert_eq!(lease2.handle.runtime_id, live_handle.runtime_id);
    drop(lease2);
    mgr2.detach_all_warm().await.unwrap();

    drop(lease);
    let err = mgr.force_shutdown_all().await.unwrap_err();
    assert!(
        matches!(err, VmError::SessionSync(_)),
        "upgraded multi-session daemon MUST refuse unconfirmed force_kill: {err:?}"
    );
    assert!(fake.is_running("vm-r12-p12"));

    reused_client.force_kill(&live_handle).unwrap();
    stop_new.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || new_thread.join().unwrap())
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn failed_ensure_reconciliation_preserves_resources_during_paused_in_flight_creation() {
    // Regression test for Round 13 P1-2: pause creation BEFORE registration (so
    // `inspect_warm_vm_for_owner` returns `Ok(None)`) and trigger failed-ensure
    // reconciliation on timeout. Reconciliation MUST preserve the generation pin
    // and disposable resources until the paused daemon creation finishes!
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let spec = sample_spec(
        &state_dir,
        "acct-r13-p12",
        "vm-r13-p12",
        Duration::from_secs(600),
    );
    let store = Arc::new(ImageStore::open(tmp.path().join("images")));
    fs::create_dir_all(store.generations_dir().join(&spec.generation_id)).unwrap();
    fs::write(
        store
            .generations_dir()
            .join(&spec.generation_id)
            .join("manifest.json"),
        b"{}",
    )
    .unwrap();
    fs::create_dir_all(store.refs_dir()).unwrap();
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home-r13-p12").unwrap();

    let sock_path = state_dir.join("vmhost-r13-p12.sock");
    let lock_path = state_dir.join("vmhost-r13-p12.lock");
    let reg_path = state_dir.join("warm-r13-p12.json");
    let fake = Arc::new(FakeVmBackend::new());
    let stop = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    struct PausedColdBootBackend {
        client: Arc<UnixVmHostBackend>,
        force_kills: AtomicUsize,
        release_boot: Arc<(StdMutex<bool>, std::sync::Condvar)>,
        bg_thread: StdMutex<Option<std::thread::JoinHandle<Result<VmHandle, VmError>>>>,
    }
    impl VmBackend for PausedColdBootBackend {
        fn name(&self) -> &'static str {
            self.client.name()
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.client.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            self.client.supports_persistent_warm_vm()
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            self.client.supports_multi_session_vmhost()
        }
        fn confirmed_single_session_vmhost(&self) -> bool {
            self.client.confirmed_single_session_vmhost()
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            self.client.owns_vm_lifetime_disk_lock()
        }
        fn manages_writable_root_clone(&self) -> bool {
            self.client.manages_writable_root_clone()
        }
        fn inspect_warm_vm_for_owner(
            &self,
            vm_id: &str,
            token: Option<&str>,
        ) -> Result<Option<WarmVmInfo>, VmError> {
            self.client.inspect_warm_vm_for_owner(vm_id, token)
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.ensure_vm_for_owner(spec, None)
        }
        fn ensure_vm_for_owner(
            &self,
            spec: &AccountVmSpec,
            _token: Option<&str>,
        ) -> Result<VmHandle, VmError> {
            // Spawn delayed daemon cold boot paused BEFORE registration, then
            // immediately return `VmError::Timeout` to trigger reconciliation
            // while `inspect_warm_vm_for_owner` STILL returns `Ok(None)`!
            let c = Arc::clone(&self.client);
            let s = spec.clone();
            let gate = Arc::clone(&self.release_boot);
            let jh = std::thread::spawn(move || {
                let (lock, cv) = &*gate;
                let mut ready = lock.lock().unwrap();
                while !*ready {
                    ready = cv.wait(ready).unwrap();
                }
                c.ensure_vm(&s)
            });
            *self.bg_thread.lock().unwrap() = Some(jh);
            Err(VmError::Timeout(
                "client timed out while daemon boot is paused".into(),
            ))
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.client.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.client.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.client.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.force_kills.fetch_add(1, Ordering::SeqCst);
            self.client.force_kill(handle)
        }
    }

    let real_client = Arc::new(UnixVmHostBackend::new("fake", sock_path.clone()));
    let release_boot = Arc::new((StdMutex::new(false), std::sync::Condvar::new()));
    let wrapper = Arc::new(PausedColdBootBackend {
        client: Arc::clone(&real_client),
        force_kills: AtomicUsize::new(0),
        release_boot: Arc::clone(&release_boot),
        bg_thread: StdMutex::new(None),
    });
    let mgr = VmManager::new(
        Arc::clone(&wrapper) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));

    // Confirm VM is NOT registered yet when timeout reconciliation runs!
    assert!(real_client.inspect_warm_vm("vm-r13-p12").unwrap().is_none());
    let err = mgr
        .acquire_session(&spec, "s-r13-paused")
        .await
        .expect_err("timed-out cold boot must surface Timeout error");
    assert!(matches!(err, VmError::Timeout(_)), "got: {err:?}");
    assert_eq!(wrapper.force_kills.load(Ordering::SeqCst), 0);
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get("vm-r13-p12")
            .map(String::as_str),
        Some(spec.generation_id.as_str()),
        "generation pin MUST stay preserved while daemon creation is still in flight (even when inspect returns None)"
    );

    // Unblock the paused daemon creation -> completes cleanly with pin intact!
    {
        let (lock, cv) = &*release_boot;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    let boot_handle = wrapper
        .bg_thread
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .join()
        .unwrap()
        .expect("paused daemon cold boot must finish cleanly");
    assert!(fake.is_running("vm-r13-p12"));
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get("vm-r13-p12")
            .map(String::as_str),
        Some(spec.generation_id.as_str())
    );

    real_client.force_kill(&boot_handle).unwrap();
    stop.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || d_thread.join().unwrap())
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_vmhost_open_transport_fails_closed_on_probe_failure_without_direct_uds_fallback() {
    // Regression test for Round 14 P1-1: if capability discovery succeeds during
    // acquisition/preflight and then fails immediately before `open_transport()`,
    // `UnixVmHostBackend::open_transport()` MUST fail closed and NEVER attempt a
    // direct hypervisor UDS connection!
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let sock_path = state_dir.join("vmhost-r14-p11.sock");
    let lock_path = state_dir.join("vmhost-r14-p11.lock");
    let reg_path = state_dir.join("warm-r14-p11.json");

    // Listen on a dummy direct-hypervisor UDS socket and count accepts (MUST stay 0!).
    let direct_uds_path = state_dir.join("guest-direct.sock");
    let direct_listener = UnixListener::bind(&direct_uds_path).unwrap();
    direct_listener.set_nonblocking(true).unwrap();
    let direct_accepts = Arc::new(AtomicUsize::new(0));
    let stop_direct = Arc::new(AtomicBool::new(false));
    let direct_accepts_bg = Arc::clone(&direct_accepts);
    let stop_direct_bg = Arc::clone(&stop_direct);
    let direct_thread = std::thread::spawn(move || {
        while !stop_direct_bg.load(Ordering::Acquire) {
            match direct_listener.accept() {
                Ok(_) => {
                    direct_accepts_bg.fetch_add(1, Ordering::SeqCst);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // 1. Start multi-session daemon -> capability discovery succeeds!
    let fake = Arc::new(FakeVmBackend::new());
    let stop = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    let client = UnixVmHostBackend::new("apple-vz", sock_path.clone());
    assert!(client.supports_multi_session_vmhost());

    // 2. Stop daemon so capability probe fails immediately before `open_transport()`.
    stop.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || d_thread.join().unwrap())
        .await
        .unwrap();

    let handle = VmHandle {
        vm_id: "vm-r14-probe-fail".to_string(),
        account_key: "acct-r14".to_string(),
        backend_name: "apple-vz".to_string(),
        generation_id: "gen-r14".to_string(),
        runtime_id: "rt-r14".to_string(),
        control_endpoint: direct_uds_path.to_string_lossy().into_owned(),
        vsock_cid: None,
        vsock_port: 5000,
        pid: None,
        created_at_unix: 0,
    };

    let err = client
        .open_transport(&handle)
        .expect_err("transient capability probe failure MUST fail closed in open_transport");
    assert!(
        err.to_string()
            .contains("refusing unsafe direct UDS fallback"),
        "expected explicit refusal of direct UDS fallback, got: {err:?}"
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        direct_accepts.load(Ordering::SeqCst),
        0,
        "ZERO direct UDS connection attempts may occur on capability probe failure"
    );

    stop_direct.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || direct_thread.join().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn acquire_session_aborts_cleanly_on_inconsistent_capability_probes_without_mutating_pins() {
    // Regression test for Round 15 P1-1: if capability probing yields an
    // inconsistent combination (e.g. `supports_multi_session_vmhost() == true`
    // and `owns_vm_lifetime_disk_lock() == true` while `supports_persistent_warm_vm()`
    // transiently flips to `false`), `acquire_session()` MUST abort cleanly
    // before mutating ImageStore pins, writing disposable disks, or calling `ensure_vm`!
    struct FlakySplitCapabilityBackend {
        inner: Arc<FakeVmBackend>,
    }
    impl VmBackend for FlakySplitCapabilityBackend {
        fn name(&self) -> &'static str {
            "hcs"
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.inner.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            false
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            true
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            true
        }
        fn manages_writable_root_clone(&self) -> bool {
            false
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.inner.ensure_vm(spec)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.inner.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.inner.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.inner.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.inner.force_kill(handle)
        }
    }

    let tmp = TempDir::new().unwrap();
    let spec = sample_spec(
        tmp.path(),
        "acct-r15-p11",
        "vm-r15-p11",
        Duration::from_secs(600),
    );
    let store = Arc::new(ImageStore::open(tmp.path().join("images")));
    fs::create_dir_all(store.generations_dir().join(&spec.generation_id)).unwrap();
    fs::write(
        store
            .generations_dir()
            .join(&spec.generation_id)
            .join("manifest.json"),
        b"{}",
    )
    .unwrap();
    fs::create_dir_all(store.refs_dir()).unwrap();
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home").unwrap();

    let fake = Arc::new(FakeVmBackend::new());
    let mgr = VmManager::new(
        Arc::new(FlakySplitCapabilityBackend {
            inner: Arc::clone(&fake),
        }) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    )
    .with_image_store(Arc::clone(&store));

    let err = mgr
        .acquire_session(&spec, "s-r15-split")
        .await
        .expect_err("inconsistent capability snapshot MUST abort acquisition before mutations");
    assert!(
        matches!(err, VmError::Backend { .. }),
        "expected Backend error on inconsistent strategy snapshot, got: {err:?}"
    );
    assert_eq!(
        fake.ensure_count("vm-r15-p11"),
        0,
        "ensure_vm MUST NOT run on inconsistent capability snapshot"
    );
    assert!(
        store.list_refs().unwrap().is_empty(),
        "ImageStore pins MUST NOT be mutated on inconsistent capability snapshot"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unix_vmhost_list_vms_preserves_buffered_shutdown_ready_drain_when_vm_exits() {
    // Regression test for Round 15 P2-1: when a guest sends `__shutdown_ready__`
    // and exits (making `is_vm_alive() == false`), a concurrent `list_warm_vms()`
    // call MUST NOT immediately abort the draining hub before the shutdown owner
    // reads its buffered `__shutdown_ready__` confirmation!
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let sock_path = state_dir.join("vmhost-r15-p21.sock");
    let lock_path = state_dir.join("vmhost-r15-p21.lock");
    let reg_path = state_dir.join("warm-r15-p21.json");

    let fake = Arc::new(FakeVmBackend::new());
    let (vm_died_tx, vm_died_rx) = tokio::sync::oneshot::channel::<()>();
    let vm_died_tx = Arc::new(StdMutex::new(Some(vm_died_tx)));
    let (release_ready_tx, release_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let release_ready_rx = Arc::new(tokio::sync::Mutex::new(Some(release_ready_rx)));
    let vm_died_cb = Arc::clone(&vm_died_tx);
    let release_ready_cb = Arc::clone(&release_ready_rx);
    let fake_cb = Arc::clone(&fake);
    fake.set_guest_hook(Arc::new(move |handle, guest_tr| {
        let died_tx = Arc::clone(&vm_died_cb);
        let rel_rx = Arc::clone(&release_ready_cb);
        let fb = Arc::clone(&fake_cb);
        tokio::spawn(async move {
            while let Some(stream) = guest_tr.accept_channel().await {
                if stream.channel() == ChannelKind::Control {
                    let died_tx = Arc::clone(&died_tx);
                    let rel_rx = Arc::clone(&rel_rx);
                    let fb = Arc::clone(&fb);
                    let handle = handle.clone();
                    let guest_tr = guest_tr.clone();
                    tokio::spawn(async move {
                        while let Ok(Some(env)) = stream.recv_control().await {
                            match env.payload {
                                berth_protocol::ControlMessage::Shutdown { .. } => {
                                    // Mark VM dead FIRST, then wait on deterministic barrier
                                    // so `list_warm_vms()` + replacement VM Hello/HelloAck
                                    // strictly overlap while original hub is STILL draining!
                                    let _ = fb.force_kill(&handle);
                                    if let Some(tx) = died_tx.lock().unwrap().take() {
                                        let _ = tx.send(());
                                    }
                                    if let Some(rx) = rel_rx.lock().await.take() {
                                        let _ = rx.await;
                                    }
                                    let _ = stream
                                        .send_control(&berth_protocol::ControlEnvelope::new(
                                            env.id,
                                            berth_protocol::ControlMessage::SessionProjectionDrained {
                                                session_id: "__shutdown_ready__".to_string(),
                                                synced_chunks: 0,
                                                synced_files: 0,
                                            },
                                        ))
                                        .await;
                                    let _ = stream.finish().await;
                                    guest_tr.close().await;
                                    return;
                                }
                                berth_protocol::ControlMessage::Hello { client_nonce, .. } => {
                                    let _ = stream
                                        .send_control(&berth_protocol::ControlEnvelope::new(
                                            env.id,
                                            berth_protocol::ControlMessage::HelloAck {
                                                vm_epoch: 2,
                                                guest_version: format!("repl:{client_nonce}"),
                                                capabilities: vec![],
                                            },
                                        ))
                                        .await;
                                }
                                _ => {}
                            }
                        }
                    });
                }
            }
        });
    }));

    let stop = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    let client = UnixVmHostBackend::new("fake", sock_path.clone());
    let spec = sample_spec(
        &state_dir,
        "acct-r15-p21",
        "vm-r15-p21",
        Duration::from_secs(600),
    );
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home-r15-p21").unwrap();

    let handle = client.ensure_vm(&spec).unwrap();
    let tr = client.open_transport(&handle).unwrap();
    tr.send_control(berth_protocol::ControlMessage::Shutdown {
        grace_ms: 500,
        fstrim: false,
    })
    .await
    .unwrap();

    // Wait until VM is marked dead WHILE original `__shutdown_ready__` is STILL HELD
    // behind `release_ready_tx` (guaranteeing deterministic overlap!).
    vm_died_rx.await.unwrap();
    assert!(!fake.is_running("vm-r15-p21"));
    assert!(!tr.shutdown_confirmed_ready());
    let _ = client.list_warm_vms().unwrap();

    // Boot replacement VM and prove FULL guest control round-trip (Hello/HelloAck)
    // through the replacement hub BEFORE releasing original `__shutdown_ready__`!
    let repl_handle = client.ensure_vm(&spec).unwrap();
    assert_ne!(repl_handle.runtime_id, handle.runtime_id);
    let repl_tr = client.open_transport(&repl_handle).unwrap();
    repl_tr
        .send_control(berth_protocol::ControlMessage::Hello {
            protocol_version: 1,
            vm_epoch: 2,
            account_key: "acct-r15-p21".into(),
            client_nonce: "overlapping-repl".into(),
        })
        .await
        .unwrap();
    let repl_ack = repl_tr.recv_control().await.unwrap().unwrap();
    assert!(matches!(
        repl_ack.payload,
        berth_protocol::ControlMessage::HelloAck { ref guest_version, .. }
            if guest_version == "repl:overlapping-repl"
    ));

    // NOW release original guest's `__shutdown_ready__` -> original shutdown owner
    // MUST still receive it cleanly without having been aborted by replacement attach!
    let _ = release_ready_tx.send(());
    tr.wait_for_shutdown_confirmed_or_refused_outcome(Duration::from_secs(2))
        .await
        .expect(
            "list_warm_vms() + overlapping replacement Hello/HelloAck MUST NOT interrupt original __shutdown_ready__ delivery",
        );
    assert!(tr.shutdown_confirmed_ready());

    tr.close().await;
    repl_tr.close().await;
    client.force_kill(&repl_handle).unwrap();
    stop.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || d_thread.join().unwrap())
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_vmhost_daemon_shutdown_completes_promptly_when_crash_cancellation_blocked_on_credit()
{
    // Regression test for Round 17 P1-1: exhaust upstream Control credit,
    // disconnect a client owning a live session so background crash cancellation
    // blocks on credit, then signal daemon shutdown WITHOUT restoring credit ->
    // daemon MUST terminate cleanly in bounded time (zero hang)!
    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let sock_path = state_dir.join("vmhost-r17-p11.sock");
    let lock_path = state_dir.join("vmhost-r17-p11.lock");
    let reg_path = state_dir.join("warm-r17-p11.json");

    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let started_tx = Arc::new(StdMutex::new(Some(started_tx)));
    let started_cb = Arc::clone(&started_tx);
    let (_hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let hold_rx = Arc::new(tokio::sync::Mutex::new(Some(hold_rx)));
    let hold_cb = Arc::clone(&hold_rx);

    let fake = Arc::new(FakeVmBackend::new());
    fake.set_guest_hook(Arc::new(move |_handle, guest_tr| {
        let s_tx = Arc::clone(&started_cb);
        let h_rx = Arc::clone(&hold_cb);
        tokio::spawn(async move {
            while let Some(stream) = guest_tr.accept_channel().await {
                if stream.channel() == ChannelKind::Control {
                    if let Ok(Some(env)) = stream.recv_control().await {
                        let _ = stream
                            .send_control(&berth_protocol::ControlEnvelope::new(
                                env.id,
                                berth_protocol::ControlMessage::SessionStarted {
                                    session_id: "sess-daemon-hang".to_string(),
                                    pid: 7777,
                                },
                            ))
                            .await;
                        if let Some(tx) = s_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                    }
                    // Keep guest connected without reading again so upstream credit stays stalled!
                    if let Some(rx) = h_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                    return;
                }
            }
        });
    }));

    let stop = Arc::new(AtomicBool::new(false));
    let cfg = UnixVmHostDaemonConfig {
        socket_path: sock_path.clone(),
        lock_path,
        warm_registry_path: reg_path,
        no_prewarm: true,
        max_prewarm: 0,
    };
    let d_backend = Arc::clone(&fake) as Arc<dyn VmBackend>;
    let d_stop = Arc::clone(&stop);
    let d_thread = std::thread::spawn(move || {
        run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while probe_unix_vmhost_socket(&sock_path).is_none() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }

    let client = UnixVmHostBackend::new("fake", sock_path.clone());
    let spec = sample_spec(
        &state_dir,
        "acct-r17-p11",
        "vm-r17-p11",
        Duration::from_secs(600),
    );
    fs::create_dir_all(spec.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec.layers.home_disk_path, b"home-r17-p11").unwrap();

    let handle = client.ensure_vm(&spec).unwrap();
    let tr = client.open_transport(&handle).unwrap();
    tr.send_control(berth_protocol::ControlMessage::StartSession {
        session_id: "sess-daemon-hang".to_string(),
        agent: "claude".to_string(),
        argv: vec!["claude".to_string()],
        env: std::collections::BTreeMap::new(),
        guest_cwd: "/workspace".to_string(),
        term: "xterm-256color".to_string(),
        cols: 80,
        rows: 24,
        workstation_enabled: false,
        read_only_workspace: false,
        prompt_file_path: None,
        prompt_content: None,
        gateway_loopback_port: 18080,
        session_token: "tok".to_string(),
        timezone: None,
        locale: None,
        strict_region: false,
        workstation_host_os: None,
        workstation_host_arch: None,
        workstation_shell: None,
        workstation_mode: None,
        ephemeral_session_mount_relpath: None,
    })
    .await
    .unwrap();
    started_rx.await.unwrap();
    let _ = tr.recv_control().await.unwrap().unwrap();

    // Disconnect session owner and immediately signal daemon stop WITHOUT restoring guest reads!
    tr.close().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    stop.store(true, Ordering::Release);

    // Daemon MUST exit cleanly within bounded time (ZERO worker-thread / hub.close deadlock)!
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || d_thread.join().unwrap()),
    )
    .await
    .expect("daemon shutdown MUST complete promptly even when crash cancellation blocks on upstream credit")
    .unwrap();
    drop(_hold_tx);
}

#[tokio::test]
async fn multi_session_shutdown_requires_affirmative_shutdown_ready_without_local_marker() {
    // Regression test for Round 8 P1-2: on a multi-session VM host, even when
    // the local client has NO `projection_unresolved()` flag and NO durable
    // projection marker exists on disk (e.g. a crashed sibling still has
    // guest-side phantom recovery active inside `berth-guestd`'s reaper barrier),
    // `shutdown_account` and `force_shutdown_all` MUST require explicit guest
    // `__shutdown_ready__` confirmation before invoking backend shutdown/force_kill.
    struct MultiSessionShutdownBackend {
        inner: Arc<FakeVmBackend>,
        graceful_calls: AtomicUsize,
        force_kills: AtomicUsize,
    }

    impl VmBackend for MultiSessionShutdownBackend {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn probe_host(&self) -> HostVmCapabilities {
            self.inner.probe_host()
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            true
        }
        fn supports_multi_session_vmhost(&self) -> bool {
            true
        }
        fn owns_vm_lifetime_disk_lock(&self) -> bool {
            true
        }
        fn manages_writable_root_clone(&self) -> bool {
            true
        }
        fn inspect_warm_vm_for_owner(
            &self,
            _vm_id: &str,
            _token: Option<&str>,
        ) -> Result<Option<WarmVmInfo>, VmError> {
            Ok(None)
        }
        fn ensure_vm(&self, spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            self.inner.ensure_vm(spec)
        }
        fn open_transport(&self, handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.inner.open_transport(handle)
        }
        fn configure_memory(
            &self,
            handle: &VmHandle,
            policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            self.inner.configure_memory(handle, policy)
        }
        fn shutdown_graceful(
            &self,
            handle: &VmHandle,
            fstrim: bool,
            grace: Duration,
        ) -> Result<(), VmError> {
            self.graceful_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.shutdown_graceful(handle, fstrim, grace)
        }
        fn force_kill(&self, handle: &VmHandle) -> Result<(), VmError> {
            self.force_kills.fetch_add(1, Ordering::SeqCst);
            self.inner.force_kill(handle)
        }
    }

    // Part A: Guest silently stalls Shutdown (no `__shutdown_ready__`) -> MUST fail closed!
    let tmp = TempDir::new().unwrap();
    let spec_a = sample_spec(
        tmp.path(),
        "acct-r8-2a",
        "vm-r8-2a",
        Duration::from_secs(600),
    );
    fs::create_dir_all(spec_a.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec_a.layers.home_disk_path, b"home-a").unwrap();

    let fake_a = Arc::new(FakeVmBackend::new());
    let backend_a = Arc::new(MultiSessionShutdownBackend {
        inner: Arc::clone(&fake_a),
        graceful_calls: AtomicUsize::new(0),
        force_kills: AtomicUsize::new(0),
    });
    let mgr_a = VmManager::new(
        Arc::clone(&backend_a) as Arc<dyn VmBackend>,
        VmManagerConfig {
            shutdown_grace: Duration::from_millis(120),
            ..VmManagerConfig::default()
        },
    );
    let lease_a = mgr_a.acquire_session(&spec_a, "s-r8-2a").await.unwrap();
    assert!(!lease_a.transport.projection_unresolved());
    assert!(crate::vm::read_unpreserved_projection_marker(&spec_a.layers.home_disk_path).is_none());
    drop(lease_a);

    let err_a = mgr_a
        .shutdown_account("acct-r8-2a", false)
        .await
        .unwrap_err();
    assert!(
        matches!(err_a, VmError::SessionSync(_)),
        "multi-session shutdown without __shutdown_ready__ MUST fail closed: {err_a:?}"
    );
    assert_eq!(backend_a.graceful_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend_a.force_kills.load(Ordering::SeqCst), 0);
    assert!(fake_a.is_running("vm-r8-2a"));

    let force_err_a = mgr_a.force_shutdown_all().await.unwrap_err();
    assert!(
        matches!(force_err_a, VmError::SessionSync(_)),
        "force_shutdown_all MUST also refuse killing unconfirmed multi-session VM: {force_err_a:?}"
    );
    assert_eq!(backend_a.force_kills.load(Ordering::SeqCst), 0);
    assert!(fake_a.is_running("vm-r8-2a"));

    // Part B: Guest emits explicit `__shutdown_ready__` -> shutdown succeeds cleanly!
    let spec_b = sample_spec(
        tmp.path(),
        "acct-r8-2b",
        "vm-r8-2b",
        Duration::from_secs(600),
    );
    fs::create_dir_all(spec_b.layers.home_disk_path.parent().unwrap()).unwrap();
    fs::write(&spec_b.layers.home_disk_path, b"home-b").unwrap();

    let fake_b = Arc::new(FakeVmBackend::new());
    fake_b.set_guest_hook(Arc::new(|_handle, guest_tr| {
        tokio::spawn(async move {
            while let Some(stream) = guest_tr.accept_channel().await {
                if stream.channel() == ChannelKind::Control {
                    while let Ok(Some(env)) = stream.recv_control().await {
                        if matches!(env.payload, berth_protocol::ControlMessage::Shutdown { .. }) {
                            let _ = stream
                                .send_control(&berth_protocol::ControlEnvelope::new(
                                    env.id,
                                    berth_protocol::ControlMessage::SessionProjectionDrained {
                                        session_id: "__shutdown_ready__".to_string(),
                                        synced_chunks: 0,
                                        synced_files: 0,
                                    },
                                ))
                                .await;
                            guest_tr.close().await;
                            return;
                        }
                    }
                }
            }
        });
    }));
    let backend_b = Arc::new(MultiSessionShutdownBackend {
        inner: Arc::clone(&fake_b),
        graceful_calls: AtomicUsize::new(0),
        force_kills: AtomicUsize::new(0),
    });
    let mgr_b = VmManager::new(
        Arc::clone(&backend_b) as Arc<dyn VmBackend>,
        VmManagerConfig {
            shutdown_grace: Duration::from_millis(200),
            ..VmManagerConfig::default()
        },
    );
    let lease_b = mgr_b.acquire_session(&spec_b, "s-r8-2b").await.unwrap();
    drop(lease_b);
    assert!(
        mgr_b
            .shutdown_account("acct-r8-2b", true)
            .await
            .expect("explicit __shutdown_ready__ MUST allow clean multi-session VM shutdown")
    );
    assert_eq!(backend_b.graceful_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend_b.force_kills.load(Ordering::SeqCst), 0);
    assert!(!fake_b.is_running("vm-r8-2b"));
}

#[test]
fn p1_04_p2_22_claude_settings_fallback_statusline_and_safe_field_projection() {
    use crate::vm::assets::build_sanitized_claude_settings_assets_with_options;
    use base64::Engine as _;

    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("home");
    fs::create_dir_all(&host_home).unwrap();

    // Even when host `~/.claude/settings.json` does NOT exist at all, we still emit
    // `workstation-settings.json` with the built-in guest statusLine!
    let missing_assets =
        build_sanitized_claude_settings_assets_with_options(&host_home, true, false, None).unwrap();
    assert_eq!(missing_assets.len(), 1);
    let missing_val: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(&missing_assets[0].data_b64)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        missing_val["statusLine"]["command"],
        "python3 -B /opt/tools/statusline/claude.py"
    );

    // Safe `modelSettings`, `pluginConfigs`, and `skipDangerousModePermissionPrompt`
    // survive sanitization while secrets & host-path leaks are stripped.
    let claude_dir = host_home.join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::write(
        claude_dir.join("settings.json"),
        serde_json::to_vec(&serde_json::json!({
            "skipDangerousModePermissionPrompt": true,
            "modelSettings": {
                "claude-sonnet-4-5": { "maxTokens": 8192 },
                "leaked": { "path": "/Users/alice/secret-key.pem" }
            },
            "pluginConfigs": {
                "safe-plugin": { "enabled": true, "mode": "compact" },
                "secret-plugin": { "token": "sk-ant-api03-1234567890abcdefghijklmnop" },
                "nested-safe-outer": { "nested": { "apiKey": "plain-unprefixed-value" } }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let assets =
        build_sanitized_claude_settings_assets_with_options(&host_home, true, false, None).unwrap();
    let val: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(&assets[0].data_b64)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(val["skipDangerousModePermissionPrompt"], true);
    assert_eq!(val["modelSettings"]["claude-sonnet-4-5"]["maxTokens"], 8192);
    assert!(val["modelSettings"].get("leaked").is_none());
    assert_eq!(val["pluginConfigs"]["safe-plugin"]["enabled"], true);
    assert!(val["pluginConfigs"].get("secret-plugin").is_none());
    assert!(
        val["pluginConfigs"].get("nested-safe-outer").is_none(),
        "nested secret-named key inside pluginConfigs MUST be recursively rejected even with safe outer key"
    );
    assert_eq!(
        val["statusLine"]["command"],
        "python3 -B /opt/tools/statusline/claude.py"
    );
}

#[test]
fn p1_18_image_store_publish_with_policy_rejects_older_generation_downgrade() {
    let tmp = TempDir::new().unwrap();
    let store = ImageStore::open(tmp.path().join("img-store"));

    let s_new = tmp.path().join("stage-new");
    let s_old = tmp.path().join("stage-old");
    let mut m_new = create_test_generation(&s_new, "gen-20261230-new", false);
    let mut m_old = create_test_generation(&s_old, "gen-20261229-old", false);
    m_new.created_at = "2026-12-30T12:00:00Z".to_string();
    m_old.created_at = "2026-12-29T12:00:00Z".to_string();

    store
        .publish_with_policy(&m_new, Some(&s_new), None, false)
        .expect("publishing newer generation succeeds");

    let err = store
        .publish_with_policy(&m_old, Some(&s_old), None, false)
        .expect_err(
            "older generation MUST be rejected inside store lock when allow_downgrade=false",
        );
    assert!(
        err.to_string().contains("rollback protection"),
        "unexpected error: {err}"
    );
    assert_eq!(
        store.read_active().unwrap().unwrap().active,
        "gen-20261230-new"
    );
}

#[tokio::test]
async fn r4_p1_14_guest_transport_exec_cancels_started_session_on_workflow_rejection() {
    let (host_tr, guest_tr) = GuestTransport::duplex_pair(64 * 1024).unwrap();
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let exec_opened = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancelled_srv = Arc::clone(&cancelled);
    let exec_opened_srv = Arc::clone(&exec_opened);

    let guest_task = tokio::spawn(async move {
        let ctrl = loop {
            let Some(s) = guest_tr.accept_channel().await else {
                return;
            };
            if s.channel() == ChannelKind::Control {
                break s;
            }
        };
        // Watch in parallel whether any unexpected `ChannelKind::Exec` is ever opened.
        let guest_tr_watch = guest_tr.clone();
        let exec_watch = tokio::spawn(async move {
            while let Some(s) = guest_tr_watch.accept_channel().await {
                if s.channel() == ChannelKind::Exec {
                    exec_opened_srv.store(true, Ordering::SeqCst);
                }
            }
        });

        let env0 = ctrl.recv_control().await.unwrap().unwrap();
        assert!(matches!(env0.payload, ControlMessage::Hello { .. }));
        ctrl.send_control(&ControlEnvelope::new(
            env0.id,
            ControlMessage::HelloAck {
                vm_epoch: 0,
                guest_version: "test".into(),
                capabilities: vec!["workflow-assets".into(), "workflow-sync-truncated".into()],
            },
        ))
        .await
        .unwrap();

        let env1 = ctrl.recv_control().await.unwrap().unwrap();
        let sid = match env1.payload {
            ControlMessage::StartSession { session_id, .. } => session_id,
            other => panic!("expected StartSession, got {other:?}"),
        };
        ctrl.send_control(&ControlEnvelope::new(
            env1.id,
            ControlMessage::SessionStarted {
                session_id: sid.clone(),
                pid: 4242,
            },
        ))
        .await
        .unwrap();

        let env2 = ctrl.recv_control().await.unwrap().unwrap();
        assert!(matches!(
            env2.payload,
            ControlMessage::WorkflowAssetSync { .. }
        ));
        ctrl.send_control(&ControlEnvelope::new(
            env2.id,
            ControlMessage::Error {
                code: "E_WORKFLOW_ASSET".into(),
                message: "simulated rejection".into(),
            },
        ))
        .await
        .unwrap();

        // Keep shared transport open and await CancelSession!
        while let Ok(Some(env)) = ctrl.recv_control().await {
            if matches!(
                env.payload,
                ControlMessage::CancelSession { ref session_id } if session_id == &sid
            ) {
                cancelled_srv.store(true, Ordering::SeqCst);
                break;
            }
        }
        exec_watch.abort();
        guest_tr.close().await;
    });

    let lease = VmSessionLease {
        account_key: "acct-r4-p1-14".into(),
        session_id: "sess-r4-p1-14".into(),
        handle: VmHandle {
            vm_id: "vm-r4-p1-14".into(),
            account_key: "acct-r4-p1-14".into(),
            backend_name: "fake".into(),
            generation_id: "gen-1".into(),
            runtime_id: "rt-1".into(),
            control_endpoint: "memory://vm-r4-p1-14".into(),
            vsock_cid: Some(3),
            vsock_port: 5000,
            pid: Some(1),
            created_at_unix: 0,
        },
        transport: host_tr.clone(),
    };
    let inv = CompiledExecInvocation {
        session_id: "sess-r4-p1-14".into(),
        agent_id: "codex".into(),
        guest_cwd: "/workspace".into(),
        plan: ExecPlan {
            argv: vec!["codex".into()],
            stdin_payload: Some("hi".into()),
            extra_env: BTreeMap::new(),
            read_only_workspace: true,
            workstation_enabled: false,
        },
        gateway_binding: GatewayBinding::default(),
        prompt_injection: PromptInjection::default(),
        guest_env: BTreeMap::new(),
        unset_env: Vec::new(),
        config_patches: vec![crate::agent_adapter::GuestConfigFile::replace(
            "/home/dev/.codex/config.toml",
            "model = \"gpt-5\"\n",
            0o600,
        )],
        subprocess_scrub_keys: Vec::new(),
        next_host_call_depth: 1,
        host_child_env: BTreeMap::new(),
        gateway_loopback_port: 18080,
        session_token: "tok".into(),
        timezone: None,
        locale: None,
        strict_region: false,
        workstation_host_os: None,
        workstation_host_arch: None,
        workstation_shell: None,
        workstation_mode: None,
        ephemeral_session_mount_relpath: None,
    };

    let err = GuestTransportExecDriver
        .run_exec(&lease, &inv, Duration::from_secs(3))
        .await
        .expect_err("E_WORKFLOW_ASSET must fail run_exec");
    assert!(err.to_string().contains("E_WORKFLOW_ASSET"));

    tokio::time::timeout(Duration::from_secs(2), guest_task)
        .await
        .expect("guest task should observe CancelSession")
        .unwrap();
    assert!(
        cancelled.load(Ordering::SeqCst),
        "post-SessionStarted workflow rejection MUST send CancelSession"
    );
    assert!(
        !exec_opened.load(Ordering::SeqCst),
        "ChannelKind::Exec MUST NOT be opened after WorkflowAssetSync rejection"
    );
    host_tr.close().await;
}

#[tokio::test]
async fn r7_p1_02_warm_vm_recycle_preflights_shutdown_capability_before_guest_shutdown() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct LegacyRecycleBackend {
        home_disk_path: PathBuf,
        open_transport_called: AtomicBool,
        shutdown_called: AtomicBool,
    }
    impl VmBackend for LegacyRecycleBackend {
        fn name(&self) -> &'static str {
            "hcs"
        }
        fn probe_host(&self) -> HostVmCapabilities {
            HostVmCapabilities {
                backend_name: "hcs",
                available: true,
                platform: "windows".into(),
                arch: "x86_64".into(),
                kvm_available: false,
                hcs_available: true,
                apple_vz_available: false,
                is_wsl2: false,
                details: Vec::new(),
                remediation: None,
            }
        }
        fn supports_persistent_warm_vm(&self) -> bool {
            true
        }
        fn inspect_warm_vm(&self, vm_id: &str) -> Result<Option<WarmVmInfo>, VmError> {
            Ok(Some(WarmVmInfo {
                vm_id: vm_id.to_string(),
                runtime_id: "rt-old-legacy".into(),
                state: "Running".into(),
                generation_id: Some("gen-old".into()),
                regional_profile: None,
                spec_digest: "old-digest".into(),
                active_connections: 0,
                activity_known: true,
                last_used_unix: 100,
                prewarmed: true,
                has_unpreserved_projection: false,
                control_endpoint: Some("\\\\.\\pipe\\berth-vmhost-test".into()),
                home_disk_path: Some(self.home_disk_path.clone()),
            }))
        }
        fn warm_vm_matches_spec(
            &self,
            _warm: &WarmVmInfo,
            _spec: &AccountVmSpec,
        ) -> Result<bool, VmError> {
            Ok(false) // drifted -> triggers automatic recycle!
        }
        fn ensure_vm(&self, _spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
            unreachable!("preflight must fail before booting replacement VM")
        }
        fn open_transport(&self, _handle: &VmHandle) -> Result<GuestTransport, VmError> {
            self.open_transport_called.store(true, Ordering::SeqCst);
            unreachable!("preflight must fail BEFORE opening guest transport for Shutdown")
        }
        fn configure_memory(
            &self,
            _handle: &VmHandle,
            _policy: &MemoryPolicy,
        ) -> Result<(), VmError> {
            Ok(())
        }
        fn shutdown_graceful(
            &self,
            _handle: &VmHandle,
            _fstrim: bool,
            _grace: Duration,
        ) -> Result<(), VmError> {
            self.shutdown_called.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn preflight_shutdown_capability(
            &self,
            handle: &VmHandle,
            _force: bool,
        ) -> Result<(), VmError> {
            Err(VmError::Backend {
                backend: "hcs",
                message: format!(
                    "running berth-vmhost daemon does not support runtime_bound_shutdown for '{}'",
                    handle.vm_id
                ),
            })
        }
        fn force_kill(&self, _handle: &VmHandle) -> Result<(), VmError> {
            unreachable!()
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let home_img = tmp.path().join("home.img");
    fs::write(&home_img, b"stub").unwrap();
    let mock = Arc::new(LegacyRecycleBackend {
        home_disk_path: home_img.clone(),
        open_transport_called: AtomicBool::new(false),
        shutdown_called: AtomicBool::new(false),
    });
    let mgr = VmManager::new(
        mock.clone() as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let mut spec = sample_spec(
        tmp.path(),
        "acct-legacy-recycle",
        "vm-acct-legacy-recycle",
        Duration::from_secs(60),
    );
    spec.layers.home_disk_path = home_img;
    let err = mgr.acquire_session(&spec, "s-r7-p1-02").await.expect_err(
        "drifted warm VM on legacy vmhost lacking runtime_bound_shutdown must fail preflight",
    );
    assert!(
        err.to_string().contains("runtime_bound_shutdown"),
        "expected preflight capability error, got: {err}"
    );
    assert!(
        !mock.open_transport_called.load(Ordering::SeqCst),
        "automatic recycle MUST NOT open transport or send guest Shutdown when preflight fails"
    );
    assert!(
        !mock.shutdown_called.load(Ordering::SeqCst),
        "automatic recycle MUST NOT invoke host shutdown when preflight fails"
    );
}

#[tokio::test]
async fn unpreserved_projection_marker_runtime_id_and_no_double_wrapping() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home.vhdx");
    fs::write(&home, b"stub").unwrap();

    // 1. Runtime-tagged marker round-trips cleanly and never duplicates `(marker: ...)`.
    crate::vm::write_unpreserved_projection_marker_with_runtime(
        &home,
        "vm-acct-26",
        Some("rt-live-1"),
        "volatile tmpfs unpreserved",
    )
    .unwrap();
    let info = crate::vm::read_unpreserved_projection_marker_info(&home).unwrap();
    assert_eq!(info.vm_id.as_deref(), Some("vm-acct-26"));
    assert_eq!(info.runtime_id.as_deref(), Some("rt-live-1"));
    assert_eq!(info.reason, "volatile tmpfs unpreserved");
    assert!(!info.unreadable);
    let formatted = info.display_reason();
    assert_eq!(formatted.matches("(marker:").count(), 1, "got: {formatted}");

    // 2. Legacy pre-wrapped marker on disk still renders `(marker: ...)` at most once.
    let marker_path = crate::vm::unpreserved_projection_marker_path(&home);
    let pre_wrapped = serde_json::json!({
        "vm_id": "vm-acct-26",
        "reason": format!("old error (marker: {}) (marker: {})", marker_path.display(), marker_path.display()),
        "recorded_at_unix": 1798438723
    });
    fs::write(
        &marker_path,
        serde_json::to_vec_pretty(&pre_wrapped).unwrap(),
    )
    .unwrap();
    let legacy_display = crate::vm::read_unpreserved_projection_marker(&home).unwrap();
    assert_eq!(
        legacy_display.matches("(marker:").count(),
        1,
        "legacy pre-wrapped marker must not duplicate path: {legacy_display}"
    );
    assert!(legacy_display.starts_with("old error (marker:"));

    // 3. Repeated VmManager shutdown refusals AND fresh transport refusals MUST
    //    preserve historical/different-runtime markers verbatim without overwriting
    //    or rebinding them to a newer runtime!
    crate::vm::write_unpreserved_projection_marker_with_runtime(
        &home,
        "vm-acct-wrap",
        Some("rt-orig"),
        "original guest refusal",
    )
    .unwrap();
    let fake = Arc::new(FakeVmBackend::new().with_persistent_warm_vm(true));
    fake.set_guest_hook(Arc::new(move |_handle, guest_tr| {
        tokio::spawn(async move {
            if let Some(ctrl) = guest_tr.accept_channel().await {
                while let Ok(Some(env)) = ctrl.recv_control().await {
                    if matches!(env.payload, berth_protocol::ControlMessage::Shutdown { .. }) {
                        let _ = ctrl
                            .send_control(&berth_protocol::ControlEnvelope::new(
                                env.id,
                                berth_protocol::ControlMessage::Error {
                                    code: "E_SHUTDOWN_REFUSED_UNPRESERVED_DATA".to_string(),
                                    message: "newer runtime refusal".to_string(),
                                },
                            ))
                            .await;
                        guest_tr.close().await;
                        break;
                    }
                }
            }
        });
    }));
    let mgr = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let mut spec = sample_spec(
        tmp.path(),
        "acct-wrap",
        "vm-acct-wrap",
        Duration::from_secs(60),
    );
    spec.layers.home_disk_path = home.clone();
    let lease = mgr.acquire_session(&spec, "s-wrap").await.unwrap();
    drop(lease);
    let err1 = mgr.shutdown_all(false).await.unwrap_err();
    assert!(matches!(err1, VmError::SessionSync(_)));
    let after1 = crate::vm::read_unpreserved_projection_marker_info(&home).unwrap();
    assert_eq!(
        after1.reason, "original guest refusal",
        "historical marker reason must NOT be overwritten by fresh refusal from a newer runtime"
    );
    assert_eq!(
        after1.runtime_id.as_deref(),
        Some("rt-orig"),
        "historical marker runtime_id must NOT be rebound to newer runtime"
    );
    assert_eq!(after1.display_reason().matches("(marker:").count(), 1);
    crate::vm::clear_unpreserved_projection_marker(&home);

    // 4. UnixVmHostDaemon internal escalation from failed graceful shutdown to
    //    `force_kill` MUST report `ShutdownOutcome::Forced` over the RPC wire so
    //    callers NEVER clear durable projection markers after forced termination!
    #[cfg(unix)]
    {
        use std::sync::atomic::AtomicBool;

        use crate::vm::backend::ShutdownOutcome;
        use crate::vm::unix_vmhost::{
            UnixVmHostBackend, UnixVmHostDaemonConfig, probe_unix_vmhost_socket,
            run_unix_vmhost_daemon,
        };

        let d_tmp = TempDir::new().unwrap();
        let sock_path = d_tmp.path().join("vmhost.sock");
        let lock_path = d_tmp.path().join("vmhost.lock");
        let reg_path = d_tmp.path().join("warm-vms.json");
        let fake_inner = Arc::new(FakeVmBackend::new());
        fake_inner.set_faults(FakeFaultConfig {
            fail_shutdown_graceful: Some("simulated graceful failure".to_string()),
            ..FakeFaultConfig::default()
        });
        let stop_flag = Arc::new(AtomicBool::new(false));
        let cfg = UnixVmHostDaemonConfig {
            socket_path: sock_path.clone(),
            lock_path,
            warm_registry_path: reg_path,
            no_prewarm: true,
            max_prewarm: 0,
        };
        let d_backend = Arc::clone(&fake_inner) as Arc<dyn VmBackend>;
        let d_stop = Arc::clone(&stop_flag);
        let d_thread = std::thread::spawn(move || {
            run_unix_vmhost_daemon(d_backend, cfg, d_stop, false).unwrap();
        });
        let ready_deadline = Instant::now() + Duration::from_secs(5);
        while probe_unix_vmhost_socket(&sock_path).is_none() {
            assert!(
                Instant::now() < ready_deadline,
                "unix vmhost daemon failed to start"
            );
            std::thread::sleep(Duration::from_millis(15));
        }
        let client = UnixVmHostBackend::new("fake", sock_path);
        let d_spec = sample_spec(
            d_tmp.path(),
            "acct-escalate",
            "vm-acct-escalate",
            Duration::from_secs(60),
        );
        let h = client.ensure_vm(&d_spec).unwrap();
        let outcome = client
            .shutdown_graceful_outcome_for_owner(&h, true, Duration::from_secs(2), None)
            .expect("daemon force_kill fallback succeeds");
        assert_eq!(
            outcome,
            ShutdownOutcome::Forced,
            "daemon internal fallback from failed shutdown_graceful to force_kill MUST report Forced"
        );
        stop_flag.store(true, std::sync::atomic::Ordering::Release);
        d_thread.join().unwrap();
    }

    // 5. R4 P1-04: Automatic warm-VM drift recycling MUST refuse when the live
    //    warm VM's authoritative `home_disk_path` belongs to another store OR
    //    when the backend reports `has_unpreserved_projection == true` (NEVER
    //    opening guest shutdown transport or shutting down the existing VM!).
    {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct DriftedForeignStoreBackend {
            state: &'static str,
            activity_known: bool,
            daemon_home: Option<PathBuf>,
            has_unpreserved_projection: bool,
            open_transport_called: AtomicBool,
            shutdown_called: AtomicBool,
            cancel_called: AtomicBool,
        }
        impl VmBackend for DriftedForeignStoreBackend {
            fn name(&self) -> &'static str {
                "hcs"
            }
            fn supports_persistent_warm_vm(&self) -> bool {
                true
            }
            fn supports_multi_session_vmhost(&self) -> bool {
                true
            }
            fn owns_vm_lifetime_disk_lock(&self) -> bool {
                true
            }
            fn probe_host(&self) -> HostVmCapabilities {
                unreachable!()
            }
            fn ensure_vm(&self, _spec: &AccountVmSpec) -> Result<VmHandle, VmError> {
                unreachable!("must not boot replacement when recycle refused")
            }
            fn open_transport(&self, _handle: &VmHandle) -> Result<GuestTransport, VmError> {
                self.open_transport_called.store(true, Ordering::SeqCst);
                unreachable!("must not open guest shutdown transport when recycle refused")
            }
            fn configure_memory(
                &self,
                _handle: &VmHandle,
                _policy: &MemoryPolicy,
            ) -> Result<(), VmError> {
                Ok(())
            }
            fn inspect_warm_vm(&self, vm_id: &str) -> Result<Option<WarmVmInfo>, VmError> {
                Ok(Some(WarmVmInfo {
                    vm_id: vm_id.to_string(),
                    runtime_id: "rt-foreign-1".to_string(),
                    state: self.state.to_string(),
                    generation_id: Some("gen-old".to_string()),
                    regional_profile: None,
                    spec_digest: "old-digest".to_string(),
                    active_connections: 0,
                    activity_known: self.activity_known,
                    last_used_unix: 100,
                    prewarmed: false,
                    has_unpreserved_projection: self.has_unpreserved_projection,
                    control_endpoint: Some(r"\\.\pipe\Berth-test".to_string()),
                    home_disk_path: self.daemon_home.clone(),
                }))
            }
            fn warm_vm_matches_spec(
                &self,
                _warm: &WarmVmInfo,
                _spec: &AccountVmSpec,
            ) -> Result<bool, VmError> {
                Ok(false) // Trigger drift recycle path!
            }
            fn cancel_persisted_warm_vm(&self, _handle: &VmHandle) -> Result<(), VmError> {
                self.cancel_called.store(true, Ordering::SeqCst);
                Ok(())
            }
            fn shutdown_graceful(
                &self,
                _handle: &VmHandle,
                _fstrim: bool,
                _grace: Duration,
            ) -> Result<(), VmError> {
                self.shutdown_called.store(true, Ordering::SeqCst);
                Ok(())
            }
            fn force_kill(&self, _handle: &VmHandle) -> Result<(), VmError> {
                unreachable!()
            }
        }

        let r_tmp = TempDir::new().unwrap();
        let requested_home = r_tmp.path().join("store-a/accounts/acct-r/home.vhdx");
        let foreign_home = r_tmp.path().join("store-b/accounts/acct-r/home.vhdx");
        fs::create_dir_all(requested_home.parent().unwrap()).unwrap();
        fs::create_dir_all(foreign_home.parent().unwrap()).unwrap();
        fs::write(&requested_home, b"home-a").unwrap();
        fs::write(&foreign_home, b"home-b").unwrap();
        // Write a real unpreserved-projection marker next to `foreign_home` while
        // `requested_home` has NO local marker.
        crate::vm::write_unpreserved_projection_marker_with_runtime(
            &foreign_home,
            "vm-acct-r",
            Some("rt-foreign-1"),
            "foreign store unpreserved data",
        )
        .unwrap();

        let r_store = Arc::new(ImageStore::open(r_tmp.path().join("store-a/images")));
        fs::create_dir_all(r_store.generations_dir().join("gen-old")).unwrap();
        fs::write(
            r_store.generations_dir().join("gen-old/manifest.json"),
            b"{}",
        )
        .unwrap();
        fs::create_dir_all(r_store.refs_dir()).unwrap();
        r_store.acquire_ref("vm-acct-r", Some("gen-old")).unwrap();

        for (state, activity_known, daemon_home, has_marker, expected_substr) in [
            (
                "Running",
                true,
                Some(foreign_home.clone()),
                false,
                "does not match daemon's authoritative home disk",
            ),
            (
                "Running",
                true,
                Some(foreign_home.clone()),
                true,
                "backend reports an unresolved projection marker",
            ),
            (
                "Running",
                true,
                Some(requested_home.clone()),
                true,
                "backend reports an unresolved projection marker",
            ),
            (
                "Running",
                true,
                None,
                false,
                "did not report an authoritative home_disk_path",
            ),
            (
                "Persisted",
                true,
                Some(foreign_home.clone()),
                false,
                "does not match daemon's authoritative home disk",
            ),
            (
                "Persisted",
                true,
                Some(requested_home.clone()),
                true,
                "backend reports an unresolved projection marker",
            ),
            (
                "Persisted",
                true,
                None,
                false,
                "did not report an authoritative home_disk_path",
            ),
            (
                "Persisted",
                false,
                Some(requested_home.clone()),
                false,
                "did not confirm session activity",
            ),
            (
                "Paused",
                true,
                Some(requested_home.clone()),
                false,
                "in non-running state 'Paused'",
            ),
        ] {
            let mock = Arc::new(DriftedForeignStoreBackend {
                state,
                activity_known,
                daemon_home,
                has_unpreserved_projection: has_marker,
                open_transport_called: AtomicBool::new(false),
                shutdown_called: AtomicBool::new(false),
                cancel_called: AtomicBool::new(false),
            });
            let mgr = VmManager::new(
                Arc::clone(&mock) as Arc<dyn VmBackend>,
                VmManagerConfig::default(),
            )
            .with_image_store(r_store.clone());
            let mut r_spec =
                sample_spec(r_tmp.path(), "acct-r", "vm-acct-r", Duration::from_secs(60));
            r_spec.generation_id = "gen-new".to_string();
            r_spec.layers.home_disk_path = requested_home.clone();
            let err = mgr
                .acquire_session(&r_spec, "s-recycle-refuse")
                .await
                .expect_err(
                    "recycle must fail closed on foreign disk, backend marker, Persisted mismatch, or Paused state",
                );
            assert!(
                err.to_string().contains(expected_substr),
                "state={state} expected {expected_substr:?}, got: {err}"
            );
            assert!(!mock.open_transport_called.load(Ordering::SeqCst));
            assert!(!mock.shutdown_called.load(Ordering::SeqCst));
            assert!(!mock.cancel_called.load(Ordering::SeqCst));
            assert_eq!(
                r_store
                    .list_refs()
                    .unwrap()
                    .get("vm-acct-r")
                    .map(String::as_str),
                Some("gen-old"),
                "rejected recycle/cancel MUST preserve generation pin intact"
            );
        }

        // Local projection marker on `requested_home` MUST also prevent `Persisted`
        // cancellation and preserve both daemon record and generation pin!
        {
            crate::vm::write_unpreserved_projection_marker_with_runtime(
                &requested_home,
                "vm-acct-r",
                Some("rt-local-1"),
                "local unresolved projection",
            )
            .unwrap();
            let mock = Arc::new(DriftedForeignStoreBackend {
                state: "Persisted",
                activity_known: true,
                daemon_home: Some(requested_home.clone()),
                has_unpreserved_projection: false,
                open_transport_called: AtomicBool::new(false),
                shutdown_called: AtomicBool::new(false),
                cancel_called: AtomicBool::new(false),
            });
            let mgr = VmManager::new(
                Arc::clone(&mock) as Arc<dyn VmBackend>,
                VmManagerConfig::default(),
            )
            .with_image_store(r_store.clone());
            let mut r_spec =
                sample_spec(r_tmp.path(), "acct-r", "vm-acct-r", Duration::from_secs(60));
            r_spec.generation_id = "gen-new".to_string();
            r_spec.layers.home_disk_path = requested_home.clone();
            let err = mgr
                .acquire_session(&r_spec, "s-persisted-local-marker")
                .await
                .expect_err("Persisted cancellation with local projection marker must fail closed");
            assert!(
                err.to_string().contains("unresolved projection marker"),
                "got: {err}"
            );
            assert!(!mock.cancel_called.load(Ordering::SeqCst));
            assert_eq!(
                r_store
                    .list_refs()
                    .unwrap()
                    .get("vm-acct-r")
                    .map(String::as_str),
                Some("gen-old")
            );
            crate::vm::clear_unpreserved_projection_marker(&requested_home);
        }

        // Cross-platform case-distinct store path checks (Windows & Unix):
        // case-distinct directories MUST NEVER be blindly case-folded without
        // filesystem-established directory identity!
        assert!(
            !crate::vm::home_disk_sidecar_paths_match(
                Path::new(r"C:\CaseSensitive\Store\accounts\acct-r\home.vhdx"),
                Path::new(r"C:\CaseSensitive\store\accounts\acct-r\home.vhdx"),
            ),
            "case-distinct Windows store paths must NOT match via blind ASCII case-folding"
        );
        assert!(
            !crate::vm::home_disk_sidecar_paths_match(
                Path::new("/mnt/case-sensitive-test/Store/home.vhdx"),
                Path::new("/mnt/case-sensitive-test/store/home.vhdx"),
            ),
            "paths under /mnt/ must NOT be blindly case-folded without kernel inode identity"
        );
        assert!(
            !crate::vm::home_disk_sidecar_paths_match(
                &requested_home,
                &requested_home.with_file_name("HOME.VHDX"),
            ),
            "distinct leaf filename casing must fail closed"
        );

        // Symlinked `home.vhdx` in another store MUST be rejected both by
        // `home_disk_sidecar_paths_match` and by automatic warm-VM recycling!
        #[cfg(unix)]
        {
            let symlink_home = r_tmp.path().join("store-symlink/accounts/acct-r/home.vhdx");
            fs::create_dir_all(symlink_home.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&foreign_home, &symlink_home).unwrap();
            assert!(
                !crate::vm::home_disk_sidecar_paths_match(&symlink_home, &foreign_home),
                "symlinked home.vhdx in another store must NEVER match authoritative disk"
            );
            let dir_link = r_tmp.path().join("dir-alias");
            std::os::unix::fs::symlink(foreign_home.parent().unwrap(), &dir_link).unwrap();
            assert!(
                crate::vm::home_disk_sidecar_paths_match(
                    &dir_link.join("home.vhdx"),
                    &foreign_home,
                ),
                "same sidecar directory accessed through a parent directory symlink MUST match"
            );

            let sym_mock = Arc::new(DriftedForeignStoreBackend {
                state: "Running",
                activity_known: true,
                daemon_home: Some(foreign_home.clone()),
                has_unpreserved_projection: false,
                open_transport_called: AtomicBool::new(false),
                shutdown_called: AtomicBool::new(false),
                cancel_called: AtomicBool::new(false),
            });
            let sym_mgr = VmManager::new(
                Arc::clone(&sym_mock) as Arc<dyn VmBackend>,
                VmManagerConfig::default(),
            );
            let mut sym_spec =
                sample_spec(r_tmp.path(), "acct-r", "vm-acct-r", Duration::from_secs(60));
            sym_spec.layers.home_disk_path = symlink_home;
            let sym_err = sym_mgr
                .acquire_session(&sym_spec, "s-recycle-symlink")
                .await
                .expect_err("symlinked home.vhdx in another store MUST fail closed on recycle");
            assert!(
                sym_err
                    .to_string()
                    .contains("does not match daemon's authoritative home disk"),
                "got: {sym_err}"
            );
            assert!(!sym_mock.open_transport_called.load(Ordering::SeqCst));
            assert!(!sym_mock.shutdown_called.load(Ordering::SeqCst));
        }
        assert!(
            crate::vm::read_unpreserved_projection_marker_info(&foreign_home).is_some(),
            "foreign store's projection marker MUST remain untouched"
        );
    }
}
