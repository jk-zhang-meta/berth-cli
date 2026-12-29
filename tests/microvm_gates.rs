#![forbid(unsafe_code)]

//! Wave 3B — Top 5 Mandatory Security & Stability Acceptance Gate Integration Tests
//! for Berth Micro-VM.
//!
//! Covers all 5 GA release gates deterministically in-process with zero external
//! host daemons, zero TCP binds, and zero host config mutations:
//! 1. `gate1_cross_session_zero_misrouting_on_shared_account_vm`
//! 2. `gate2_sftp_fuse_coherence_ntfs_and_fault_injection`
//! 3. `gate3_zero_credential_or_brand_leakage_and_egress_firewall`
//! 4. `gate4_disk_lock_sqlite_backup_and_atomic_image_rollback`
//! 5. `gate5_mux_fairness_exec_recursion_and_5th_agent_extensibility`

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags, params};
use russh::ChannelMsg;
use russh::keys::PrivateKeyWithHashAlg;
use russh::keys::ssh_key::{PrivateKey, PublicKey};
use sha2::{Digest, Sha256};
use smoltcp::iface::{
    Config as SmolConfig, Interface as SmolInterface, SocketSet as SmolSocketSet,
};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    Socket as SmolTcpSocket, SocketBuffer as SmolTcpSocketBuffer, State as SmolTcpState,
};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket,
    TcpRepr,
};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Barrier, Notify};

use berth::agent_adapter::{
    AgentAdapter, AgentRegistry, AgentSpec, DEFAULT_FORBIDDEN_SECRET_NAMES, ExecMode, ExecPlan,
    ExecRequest, ExecResult, GatewayBinding, GatewayContext, GuestConfigFile,
    NEUTRAL_WORKSTATION_PROMPT, PromptInjection, SessionStoreKind, SessionStoreSpec,
    WorkflowAssetSpec, assert_prompt_is_neutral, base_gateway_env, compute_unset_env,
    is_forbidden_berth_env_key,
};
use berth::host_mounts::{MountAccess, SensitivePathGuard};
use berth::vm::exec::DriverFuture;
use berth::vm::net_router::BoxFuture;
use berth::vm::{
    AccountVmSpec, AgentManifestEntry, AgentsLayerArtifact, AssetDiagnosticKind,
    AssetProjectionPolicy, AsyncByteStream, BaseLayerArtifact, CompiledExecInvocation,
    DEFAULT_GUESTD_VSOCK_PORT, DEFAULT_MTU, DisabledEgressConnector, DropReason, EgressDecision,
    EgressPolicy, ExecOrchestrator, ExecSessionDriver, FakeFaultConfig, FakeVmBackend,
    GENERATION_SCHEMA_VERSION, GUEST_IPV4, GenerationManifest, HOST_CALL_DEPTH_ENV, ImageStore,
    KernelArtifact, LayerDiskSpec, MemoryPolicy, MirrorArtifactKind, MirrorChunk,
    OrchestratedExecParams, ROUTER_IPV4, RawExecOutput, SessionMirror, TransportProto,
    UpstreamEgressConnector, UserspaceNetRouter, VerityLayout, VmBackend, VmError, VmManager,
    VmManagerConfig, VmSessionLease, WORKSTATION_SSH_IP, WORKSTATION_SSH_PORT,
    WorkflowAssetProjector, WorkstationConnector, build_ipv4_udp_packet,
    build_verity_kernel_cmdline, import_host_session_safe, validate_host_call_depth,
};
use berth::workstation::sftp_server::{
    EXT_BARRIER_ACK, EXT_FSYNC, EXT_HARDLINK, EXT_NOTIFY_INVAL, EXT_POSIX_RENAME, EXT_READDIRPLUS,
    EXT_STATVFS, InvalKind, NotifyInvalPayload, SSH_FX_FAILURE, SSH_FX_NO_SUCH_FILE, SSH_FX_OK,
    SSH_FX_PERMISSION_DENIED, SSH_FXF_CREAT, SSH_FXF_READ, SSH_FXF_TRUNC, SSH_FXF_WRITE,
    SSH_FXP_ATTRS, SSH_FXP_CLOSE, SSH_FXP_DATA, SSH_FXP_EXTENDED, SSH_FXP_EXTENDED_REPLY,
    SSH_FXP_HANDLE, SSH_FXP_INIT, SSH_FXP_LSTAT, SSH_FXP_MKDIR, SSH_FXP_OPEN, SSH_FXP_READ,
    SSH_FXP_REMOVE, SSH_FXP_RENAME, SSH_FXP_STAT, SSH_FXP_STATUS, SSH_FXP_VERSION, SSH_FXP_WRITE,
    decode_notify_inval_payload, decode_readdirplus_reply, encode_barrier_ack_request,
    frame_sftp_packet, put_string, read_bytes, read_file_attrs, read_sftp_packet, read_string,
    read_u32, write_raw_sftp_frame,
};
use berth::workstation::{
    ExecLifecycleEvent, ExecLifecycleObserver, FsErrorKind, HostFsBackend, HostShellType,
    MountPolicyGuard, NtfsCompatValidator, POST_SSH_BARRIER_FAILURE_EXIT_CODE, PosixHostFs,
    SftpCoherenceHub, WindowsNtfsHostFs, WorkstationExtraMount, WorkstationMode,
    WorkstationSshConfig, WorkstationSshServer, WorkstationStateJson,
    generate_ephemeral_ed25519_keypair,
};
use berth_protocol::{
    BarrierPhase, ChannelKind, ControlEnvelope, ControlMessage, MuxConfig, MuxRole, MuxStream,
    ProtocolError, StreamMux,
};

// =========================================================================
// Shared Test Helpers
// =========================================================================

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sample_vm_spec(
    base_dir: &Path,
    account: &str,
    vm_id: &str,
    generation_id: &str,
    idle_timeout: Duration,
) -> AccountVmSpec {
    AccountVmSpec {
        account_key: account.to_string(),
        vm_id: vm_id.to_string(),
        generation_id: generation_id.to_string(),
        layers: LayerDiskSpec {
            kernel_path: base_dir.join("vmlinux"),
            initrd_path: Some(base_dir.join("initrd.img")),
            base_layer_path: base_dir.join("base.erofs"),
            base_fs_format: None,
            base_writable: false,
            base_verity_path: Some(base_dir.join("base.verity")),
            base_verity_root_hash: Some("a".repeat(64)),
            agents_layer_path: base_dir.join("agents.erofs"),
            agents_verity_path: Some(base_dir.join("agents.verity")),
            agents_verity_root_hash: Some("b".repeat(64)),
            home_disk_path: base_dir.join("homes").join(format!("{account}-home.img")),
            kernel_cmdline: "console=ttyS0 reboot=k panic=1 pci=off".to_string(),
        },
        memory: MemoryPolicy::default(),
        vsock_cid: Some(3),
        vsock_port: DEFAULT_GUESTD_VSOCK_PORT,
        extra_vsock_ports: vec![5001],
        runtime_dir: base_dir.join("run").join(account),
        idle_timeout,
        regional_profile: None,
    }
}

fn sample_gateway_ctx() -> GatewayContext {
    GatewayContext::new(
        "http://127.0.0.1:18080",
        "tok-gate-session-secret-0123456789",
        "UTC",
        "en_US.UTF-8",
        "US",
    )
}

struct PinnedHostKeyClientHandler {
    expected_host_key: PublicKey,
}

impl russh::client::Handler for PinnedHostKeyClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(server_public_key.key_data() == self.expected_host_key.key_data())
    }
}

struct RecordingExecObserver {
    events: Mutex<Vec<ExecLifecycleEvent>>,
}

impl RecordingExecObserver {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
        })
    }

    fn snapshot(&self) -> Vec<ExecLifecycleEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl ExecLifecycleObserver for RecordingExecObserver {
    fn on_event(&self, event: ExecLifecycleEvent) {
        self.events.lock().unwrap().push(event);
    }
}

struct SessionKeyedWorkstationConnector {
    servers: HashMap<String, Arc<WorkstationSshServer>>,
    lookups: Mutex<Vec<String>>,
}

impl SessionKeyedWorkstationConnector {
    fn new(servers: HashMap<String, Arc<WorkstationSshServer>>) -> Self {
        Self {
            servers,
            lookups: Mutex::new(Vec::new()),
        }
    }

    fn recorded_lookups(&self) -> Vec<String> {
        self.lookups.lock().unwrap().clone()
    }
}

impl WorkstationConnector for SessionKeyedWorkstationConnector {
    fn connect_ssh(
        &self,
        session_id: &str,
    ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
        self.lookups.lock().unwrap().push(session_id.to_string());
        let server = self.servers.get(session_id).cloned();
        let sid = session_id.to_string();
        Box::pin(async move {
            let Some(server) = server else {
                return Err(VmError::Network(format!(
                    "unknown or mismatched workstation session_id '{sid}'"
                )));
            };
            let (client_io, server_io) = tokio::io::duplex(256 * 1024);
            tokio::spawn(async move {
                if let Ok(session) = server.serve_stream(server_io).await {
                    let _ = session.await;
                }
            });
            Ok(Box::new(client_io) as Box<dyn AsyncByteStream>)
        })
    }
}

struct WriteBudgetInner {
    budget: usize,
    unlimited: bool,
    total_written: usize,
    writer_waker: Option<Waker>,
}

struct WriteBudgetControl {
    state: Mutex<WriteBudgetInner>,
    progress: Notify,
}

impl WriteBudgetControl {
    fn new_unlimited() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(WriteBudgetInner {
                budget: 0,
                unlimited: true,
                total_written: 0,
                writer_waker: None,
            }),
            progress: Notify::new(),
        })
    }

    fn pause(&self) {
        let mut st = self.state.lock().unwrap();
        st.unlimited = false;
        st.budget = 0;
    }

    fn grant(&self, bytes: usize) {
        let waker = {
            let mut st = self.state.lock().unwrap();
            st.budget = st.budget.saturating_add(bytes);
            st.writer_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn set_unlimited(&self) {
        let waker = {
            let mut st = self.state.lock().unwrap();
            st.unlimited = true;
            st.writer_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn total_written(&self) -> usize {
        self.state.lock().unwrap().total_written
    }

    async fn wait_written_at_least(&self, target: usize) {
        loop {
            let notified = self.progress.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.total_written() >= target {
                return;
            }
            notified.await;
        }
    }
}

struct BudgetedWriteStream {
    inner: tokio::io::DuplexStream,
    ctrl: Arc<WriteBudgetControl>,
}

impl AsyncRead for BudgetedWriteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BudgetedWriteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let allowed = {
            let mut st = self.ctrl.state.lock().unwrap();
            if st.unlimited {
                buf.len()
            } else if st.budget == 0 {
                st.writer_waker = Some(cx.waker().clone());
                return Poll::Pending;
            } else {
                buf.len().min(st.budget)
            }
        };
        match Pin::new(&mut self.inner).poll_write(cx, &buf[..allowed]) {
            Poll::Ready(Ok(n)) => {
                {
                    let mut st = self.ctrl.state.lock().unwrap();
                    if !st.unlimited {
                        st.budget = st.budget.saturating_sub(n);
                    }
                    st.total_written += n;
                }
                self.ctrl.progress.notify_waiters();
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct GuestIpDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct GuestRxToken(Vec<u8>);
impl RxToken for GuestRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct GuestTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for GuestTxToken<'a> {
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

impl Device for GuestIpDevice {
    type RxToken<'a>
        = GuestRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = GuestTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((GuestRxToken(pkt), GuestTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(GuestTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = DEFAULT_MTU;
        caps
    }
}

/// Bridges an in-process `AsyncRead + AsyncWrite` byte stream (e.g. a real `russh`
/// SSH client) onto a guest-side `smoltcp` TCP socket targeting `(dst_ip, dst_port)`
/// tunneled as raw IPv4 packets over a `ChannelKind::NetFrame` `MuxStream`.
fn spawn_guest_tcp_over_netframe(
    net_stream: MuxStream,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    local_port: u16,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    let (client_io, bridge_io) = tokio::io::duplex(256 * 1024);

    let task = tokio::spawn(async move {
        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_io);
        let (net_rd, net_wr) = net_stream.split();

        let mut dev = GuestIpDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut cfg = SmolConfig::new(HardwareAddress::Ip);
        cfg.random_seed = u64::from(local_port) ^ 0x51a7_9921;
        let mut iface = SmolInterface::new(cfg, &mut dev, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(GUEST_IPV4), 24));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(ROUTER_IPV4);

        let mut sockets = SmolSocketSet::new(vec![]);
        let tcp_sock = SmolTcpSocket::new(
            SmolTcpSocketBuffer::new(vec![0u8; 64 * 1024]),
            SmolTcpSocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        let handle = sockets.add(tcp_sock);
        sockets
            .get_mut::<SmolTcpSocket>(handle)
            .connect(
                iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(dst_ip), dst_port),
                local_port,
            )
            .expect("guest smoltcp connect");

        let started = Instant::now();
        let mut pending_to_tcp: VecDeque<u8> = VecDeque::new();
        let mut app_eof = false;
        let mut tcp_closed_tx = false;
        let mut app_wr_shutdown = false;
        let mut read_buf = [0u8; 16 * 1024];
        let mut tick = tokio::time::interval(Duration::from_millis(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let now_smol = |s: Instant| SmolInstant::from_millis(s.elapsed().as_millis() as i64);

        // Emit initial SYN immediately.
        let _ = iface.poll(now_smol(started), &mut dev, &mut sockets);
        while let Some(pkt) = dev.tx.pop_front() {
            if net_wr.send_message(Bytes::from(pkt)).await.is_err() {
                return;
            }
        }

        loop {
            tokio::select! {
                inbound = net_rd.recv() => {
                    match inbound {
                        Ok(Some(raw_pkt)) => dev.rx.push_back(raw_pkt.to_vec()),
                        Ok(None) | Err(_) => break,
                    }
                }
                read_res = bridge_rd.read(&mut read_buf), if !app_eof && pending_to_tcp.len() < 32 * 1024 => {
                    match read_res {
                        Ok(0) => app_eof = true,
                        Ok(n) => pending_to_tcp.extend(&read_buf[..n]),
                        Err(_) => app_eof = true,
                    }
                }
                _ = tick.tick() => {}
            }

            let _ = iface.poll(now_smol(started), &mut dev, &mut sockets);

            let mut to_app = Vec::new();
            let mut done = false;
            {
                let sock = sockets.get_mut::<SmolTcpSocket>(handle);
                if sock.can_send() && !pending_to_tcp.is_empty() {
                    let slice = pending_to_tcp.make_contiguous();
                    if let Ok(n) = sock.send_slice(slice)
                        && n > 0
                    {
                        pending_to_tcp.drain(..n);
                    }
                }
                if app_eof && pending_to_tcp.is_empty() && !tcp_closed_tx && sock.may_send() {
                    sock.close();
                    tcp_closed_tx = true;
                }
                while sock.can_recv() {
                    let mut tmp = [0u8; 16 * 1024];
                    match sock.recv_slice(&mut tmp) {
                        Ok(n) if n > 0 => to_app.extend_from_slice(&tmp[..n]),
                        _ => break,
                    }
                }
                if matches!(
                    sock.state(),
                    SmolTcpState::CloseWait | SmolTcpState::TimeWait | SmolTcpState::Closed
                ) && !sock.can_recv()
                    && !app_wr_shutdown
                {
                    app_wr_shutdown = true;
                    done = matches!(sock.state(), SmolTcpState::TimeWait | SmolTcpState::Closed);
                } else if matches!(sock.state(), SmolTcpState::TimeWait | SmolTcpState::Closed)
                    && !sock.can_recv()
                {
                    done = true;
                }
            }

            if !to_app.is_empty() && bridge_wr.write_all(&to_app).await.is_err() {
                app_eof = true;
            }
            if app_wr_shutdown {
                let _ = bridge_wr.shutdown().await;
            }

            let _ = iface.poll(now_smol(started), &mut dev, &mut sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                if net_wr.send_message(Bytes::from(pkt)).await.is_err() {
                    return;
                }
            }

            if done {
                break;
            }
        }

        let _ = net_wr.finish().await;
        while let Ok(Some(_)) = net_rd.recv().await {}
    });

    (client_io, task)
}

async fn connect_ssh_over_duplex(
    server: &WorkstationSshServer,
    client_key: PrivateKey,
) -> (
    russh::client::Handle<PinnedHostKeyClientHandler>,
    tokio::task::JoinHandle<()>,
) {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let host_pub = server.host_public_key();
    let srv_clone = server.clone();
    let srv_task = tokio::spawn(async move {
        if let Ok(session) = srv_clone.serve_stream(server_io).await {
            let _ = session.await;
        }
    });

    let client_cfg = Arc::new(russh::client::Config::default());
    let mut handle = russh::client::connect_stream(
        client_cfg,
        client_io,
        PinnedHostKeyClientHandler {
            expected_host_key: host_pub,
        },
    )
    .await
    .expect("russh client connect_stream");

    let authed = handle
        .authenticate_publickey(
            "workstation",
            PrivateKeyWithHashAlg::new(Arc::new(client_key), None),
        )
        .await
        .expect("russh publickey auth");
    assert!(authed.success(), "pinned client key must authenticate");
    (handle, srv_task)
}

async fn sftp_init<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
) -> BTreeMap<String, String> {
    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(stream, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .expect("send SSH_FXP_INIT");
    let (pkt_type, mut ver_pl) = read_sftp_packet(stream)
        .await
        .expect("read SSH_FXP_VERSION")
        .expect("unexpected SFTP EOF");
    assert_eq!(pkt_type, SSH_FXP_VERSION);
    assert_eq!(read_u32(&mut ver_pl), Some(3));
    let mut exts = BTreeMap::new();
    while !ver_pl.is_empty() {
        let k = read_string(&mut ver_pl).expect("ext name");
        let v = read_string(&mut ver_pl).expect("ext ver");
        exts.insert(k, v);
    }
    exts
}

async fn sftp_open<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    id: u32,
    path: &str,
    pflags: u32,
) -> Result<String, (u32, String)> {
    let mut pl = BytesMut::new();
    pl.put_u32(id);
    put_string(&mut pl, path);
    pl.put_u32(pflags);
    pl.put_u32(0); // empty ATTRS
    write_raw_sftp_frame(stream, &frame_sftp_packet(SSH_FXP_OPEN, &pl))
        .await
        .expect("send OPEN");
    let (pkt_type, mut resp) = read_sftp_packet(stream)
        .await
        .expect("read OPEN reply")
        .expect("EOF on OPEN");
    assert_eq!(read_u32(&mut resp), Some(id));
    if pkt_type == SSH_FXP_HANDLE {
        Ok(read_string(&mut resp).expect("handle string"))
    } else {
        assert_eq!(pkt_type, SSH_FXP_STATUS);
        let code = read_u32(&mut resp).expect("status code");
        let msg = read_string(&mut resp).unwrap_or_default();
        Err((code, msg))
    }
}

async fn sftp_read<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    id: u32,
    handle: &str,
    offset: u64,
    len: u32,
) -> Result<Vec<u8>, (u32, String)> {
    let mut pl = BytesMut::new();
    pl.put_u32(id);
    put_string(&mut pl, handle);
    pl.put_u64(offset);
    pl.put_u32(len);
    write_raw_sftp_frame(stream, &frame_sftp_packet(SSH_FXP_READ, &pl))
        .await
        .expect("send READ");
    let (pkt_type, mut resp) = read_sftp_packet(stream)
        .await
        .expect("read READ reply")
        .expect("EOF on READ");
    assert_eq!(read_u32(&mut resp), Some(id));
    if pkt_type == SSH_FXP_DATA {
        Ok(read_bytes(&mut resp).expect("data bytes"))
    } else {
        assert_eq!(pkt_type, SSH_FXP_STATUS);
        let code = read_u32(&mut resp).expect("status code");
        let msg = read_string(&mut resp).unwrap_or_default();
        Err((code, msg))
    }
}

async fn sftp_write<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    id: u32,
    handle: &str,
    offset: u64,
    data: &[u8],
) -> (u32, String) {
    let mut pl = BytesMut::with_capacity(32 + data.len());
    pl.put_u32(id);
    put_string(&mut pl, handle);
    pl.put_u64(offset);
    pl.put_u32(data.len() as u32);
    pl.put_slice(data);
    write_raw_sftp_frame(stream, &frame_sftp_packet(SSH_FXP_WRITE, &pl))
        .await
        .expect("send WRITE");
    let (pkt_type, mut resp) = read_sftp_packet(stream)
        .await
        .expect("read WRITE reply")
        .expect("EOF on WRITE");
    assert_eq!(pkt_type, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut resp), Some(id));
    let code = read_u32(&mut resp).expect("status code");
    let msg = read_string(&mut resp).unwrap_or_default();
    (code, msg)
}

async fn sftp_close<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    id: u32,
    handle: &str,
) -> u32 {
    let mut pl = BytesMut::new();
    pl.put_u32(id);
    put_string(&mut pl, handle);
    write_raw_sftp_frame(stream, &frame_sftp_packet(SSH_FXP_CLOSE, &pl))
        .await
        .expect("send CLOSE");
    let (pkt_type, mut resp) = read_sftp_packet(stream)
        .await
        .expect("read CLOSE reply")
        .expect("EOF on CLOSE");
    assert_eq!(pkt_type, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut resp), Some(id));
    read_u32(&mut resp).expect("status code")
}

async fn sftp_stat<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    id: u32,
    path: &str,
) -> Result<berth::workstation::WireFileAttrs, (u32, String)> {
    let mut pl = BytesMut::new();
    pl.put_u32(id);
    put_string(&mut pl, path);
    write_raw_sftp_frame(stream, &frame_sftp_packet(SSH_FXP_STAT, &pl))
        .await
        .expect("send STAT");
    let (pkt_type, mut resp) = read_sftp_packet(stream)
        .await
        .expect("read STAT reply")
        .expect("EOF on STAT");
    assert_eq!(read_u32(&mut resp), Some(id));
    if pkt_type == SSH_FXP_ATTRS {
        Ok(read_file_attrs(&mut resp).expect("wire attrs"))
    } else {
        assert_eq!(pkt_type, SSH_FXP_STATUS);
        let code = read_u32(&mut resp).expect("status code");
        let msg = read_string(&mut resp).unwrap_or_default();
        Err((code, msg))
    }
}

async fn sftp_lstat<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    id: u32,
    path: &str,
) -> Result<berth::workstation::WireFileAttrs, (u32, String)> {
    let mut pl = BytesMut::new();
    pl.put_u32(id);
    put_string(&mut pl, path);
    write_raw_sftp_frame(stream, &frame_sftp_packet(SSH_FXP_LSTAT, &pl))
        .await
        .expect("send LSTAT");
    let (pkt_type, mut resp) = read_sftp_packet(stream)
        .await
        .expect("read LSTAT reply")
        .expect("EOF on LSTAT");
    assert_eq!(read_u32(&mut resp), Some(id));
    if pkt_type == SSH_FXP_ATTRS {
        Ok(read_file_attrs(&mut resp).expect("wire attrs"))
    } else {
        assert_eq!(pkt_type, SSH_FXP_STATUS);
        let code = read_u32(&mut resp).expect("status code");
        let msg = read_string(&mut resp).unwrap_or_default();
        Err((code, msg))
    }
}

#[derive(Debug, Clone)]
struct GuestCachedFile {
    attrs: berth::workstation::WireFileAttrs,
    data: Vec<u8>,
}

#[derive(Debug, Default)]
struct GuestMetadataContentCache {
    entries: HashMap<String, GuestCachedFile>,
    sftp_fetches: usize,
    cache_hits: usize,
    evictions: usize,
}

impl GuestMetadataContentCache {
    fn contains(&self, vpath: &str) -> bool {
        self.entries.contains_key(vpath)
    }

    async fn read_cached_or_fetch<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &mut self,
        sftp: &mut S,
        next_id: &mut u32,
        vpath: &str,
    ) -> GuestCachedFile {
        if let Some(hit) = self.entries.get(vpath) {
            self.cache_hits += 1;
            return hit.clone();
        }

        let lstat_id = *next_id;
        *next_id += 1;
        let attrs = sftp_lstat(sftp, lstat_id, vpath)
            .await
            .expect("SFTP LSTAT on cache miss");

        let open_id = *next_id;
        *next_id += 1;
        let handle = sftp_open(sftp, open_id, vpath, SSH_FXF_READ)
            .await
            .expect("SFTP OPEN on cache miss");

        let read_id = *next_id;
        *next_id += 1;
        let data = sftp_read(sftp, read_id, &handle, 0, 4096)
            .await
            .expect("SFTP READ on cache miss");

        let close_id = *next_id;
        *next_id += 1;
        assert_eq!(sftp_close(sftp, close_id, &handle).await, SSH_FX_OK);

        let entry = GuestCachedFile { attrs, data };
        self.sftp_fetches += 1;
        self.entries.insert(vpath.to_string(), entry.clone());
        entry
    }

    fn handle_notify_inval(&mut self, ev: &NotifyInvalPayload) -> usize {
        let before = self.entries.len();
        match ev.kind {
            InvalKind::Inode | InvalKind::Entry => {
                self.entries.remove(&ev.path);
                if !ev.parent.is_empty() && !ev.name.is_empty() {
                    let joined = format!("{}/{}", ev.parent.trim_end_matches('/'), ev.name);
                    self.entries.remove(&joined);
                }
            }
            InvalKind::SubtreeOverflow => {
                let prefix = ev.path.trim_end_matches('/');
                if prefix.is_empty() {
                    self.entries.clear();
                } else {
                    let slash_prefix = format!("{prefix}/");
                    self.entries
                        .retain(|k, _| k != prefix && !k.starts_with(&slash_prefix));
                }
            }
        }
        let evicted = before - self.entries.len();
        self.evictions += evicted;
        evicted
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

fn create_generation_fixture(
    stage_dir: &Path,
    gen_id: &str,
    separate_verity_and_vhdx: bool,
) -> GenerationManifest {
    fs::create_dir_all(stage_dir).expect("create stage dir");
    let write_art = |name: &str, data: &[u8]| -> (String, u64, String) {
        fs::write(stage_dir.join(name), data).expect("write artifact");
        (name.to_string(), data.len() as u64, sha256_hex(data))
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
    ) = if separate_verity_and_vhdx {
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
        created_at: "2026-12-23T16:00:00Z".to_string(),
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
            verity_layout: Some(if separate_verity_and_vhdx {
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
            verity_layout: Some(if separate_verity_and_vhdx {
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

// =========================================================================
// GATE 1: Cross-Session Zero Misrouting on Shared Account VM
// =========================================================================

#[tokio::test]
async fn gate1_cross_session_zero_misrouting_on_shared_account_vm() {
    let tmp = TempDir::new().expect("tempdir");
    let base = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let home = base.join("home");
    let ws_a = home.join("ws_a");
    let ws_b = home.join("ws_b");
    let state_dir = base.join("berth_state");
    let config_dir = base.join("berth_config");

    for dir in [&home, &ws_a, &ws_b, &state_dir, &config_dir] {
        fs::create_dir_all(dir).expect("create sandbox dir");
    }
    fs::write(ws_a.join("secret_a.txt"), b"ALPHA-SECRET-ONLY").expect("write secret_a");
    fs::write(ws_b.join("secret_b.txt"), b"BETA-SECRET-ONLY").expect("write secret_b");

    let sensitive = SensitivePathGuard::new(&home, &state_dir, &config_dir, &[]);

    // Boot ONE shared account VM and acquire two concurrent sessions (Session A & Session B).
    let fake = Arc::new(FakeVmBackend::new());
    let manager = VmManager::new(
        Arc::clone(&fake) as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    );
    let spec = sample_vm_spec(
        &base,
        "acct-shared-gate1",
        "vm-shared-gate1",
        "gen-gate1",
        Duration::from_secs(60),
    );

    let lease_a = manager
        .acquire_session(&spec, "session-a")
        .await
        .expect("acquire session A");
    let lease_b = manager
        .acquire_session(&spec, "session-b")
        .await
        .expect("acquire session B");

    // Invariant 1: both concurrent sessions share ONE single account VM & VmHandle!
    assert_eq!(lease_a.handle, lease_b.handle);
    assert_ne!(lease_a.session_id, lease_b.session_id);
    assert_eq!(fake.ensure_count("vm-shared-gate1"), 1);
    assert_eq!(fake.transport_count("vm-shared-gate1"), 1);

    let guest_tr = fake
        .take_guest_transport(&lease_a.handle.vm_id)
        .expect("guest transport for shared VM");
    assert!(
        fake.take_guest_transport(&lease_a.handle.vm_id).is_none(),
        "shared account VM must open exactly one transport"
    );

    // Subscribe BOTH sessions to independent SessionControlSubscription streams BEFORE traffic.
    let mut sub_a = lease_a
        .transport
        .subscribe_session_control(&lease_a.session_id)
        .await
        .expect("subscribe session A control");
    let mut sub_b = lease_b
        .transport
        .subscribe_session_control(&lease_b.session_id)
        .await
        .expect("subscribe session B control");

    // Build completely independent per-session MountPolicyGuard + WorkstationSshServer + UserspaceNetRouter.
    let guard_a = Arc::new(MountPolicyGuard::new(
        Arc::new(PosixHostFs::new()),
        sensitive.clone(),
    ));
    guard_a
        .add_grant("workspace", &ws_a, MountAccess::Rw)
        .expect("grant ws_a");

    let guard_b = Arc::new(MountPolicyGuard::new(
        Arc::new(PosixHostFs::new()),
        sensitive,
    ));
    guard_b
        .add_grant("workspace", &ws_b, MountAccess::Rw)
        .expect("grant ws_b");

    // Direct policy-layer confinement checks for both sessions.
    assert_eq!(
        guard_a.stat("/workspace/secret_b.txt").unwrap_err().kind,
        FsErrorKind::NotFound
    );
    assert_eq!(
        guard_a
            .stat("/workspace/../ws_b/secret_b.txt")
            .unwrap_err()
            .kind,
        FsErrorKind::PermissionDenied
    );
    assert_eq!(
        guard_b.stat("/workspace/secret_a.txt").unwrap_err().kind,
        FsErrorKind::NotFound
    );
    assert_eq!(
        guard_b
            .stat("/workspace/../ws_a/secret_a.txt")
            .unwrap_err()
            .kind,
        FsErrorKind::PermissionDenied
    );

    let client_key_a = generate_ephemeral_ed25519_keypair("gate1-client-a").unwrap();
    let client_key_b = generate_ephemeral_ed25519_keypair("gate1-client-b").unwrap();

    let server_a = Arc::new(WorkstationSshServer::new(
        WorkstationSshConfig::new(
            client_key_a.public_key().clone(),
            WorkstationMode::Standard,
            SftpCoherenceHub::new(Arc::clone(&guard_a)),
            ws_a.clone(),
        )
        .unwrap(),
    ));
    let server_b = Arc::new(WorkstationSshServer::new(
        WorkstationSshConfig::new(
            client_key_b.public_key().clone(),
            WorkstationMode::Standard,
            SftpCoherenceHub::new(Arc::clone(&guard_b)),
            ws_b.clone(),
        )
        .unwrap(),
    ));
    let host_pub_a = server_a.host_public_key();
    let host_pub_b = server_b.host_public_key();
    assert_ne!(
        host_pub_a.key_data(),
        host_pub_b.key_data(),
        "each session must have a distinct ephemeral workstation host key"
    );

    // Open two session-scoped NetFrame streams on the SAME shared VM's StreamMux.
    let host_net_a = lease_a
        .transport
        .open_channel(ChannelKind::NetFrame)
        .await
        .expect("open NetFrame A");
    let host_net_b = lease_b
        .transport
        .open_channel(ChannelKind::NetFrame)
        .await
        .expect("open NetFrame B");
    let net_a_id = host_net_a.id();
    let net_b_id = host_net_b.id();

    // ONE shared WorkstationConnector keyed strictly by `session_id` serves BOTH routers,
    // proving UserspaceNetRouter genuinely routes by the supplied `session_id`.
    let mut workstation_servers = HashMap::new();
    workstation_servers.insert(lease_a.session_id.clone(), Arc::clone(&server_a));
    workstation_servers.insert(lease_b.session_id.clone(), Arc::clone(&server_b));
    let shared_connector = Arc::new(SessionKeyedWorkstationConnector::new(workstation_servers));

    let router_a = UserspaceNetRouter::new(
        &lease_a.session_id,
        EgressPolicy::default(),
        Arc::clone(&shared_connector) as Arc<dyn WorkstationConnector>,
        Arc::new(DisabledEgressConnector),
    );
    let router_b = UserspaceNetRouter::new(
        &lease_b.session_id,
        EgressPolicy::default(),
        Arc::clone(&shared_connector) as Arc<dyn WorkstationConnector>,
        Arc::new(DisabledEgressConnector),
    );

    let router_a_task = tokio::spawn(async move { router_a.run_on_mux_stream(host_net_a).await });
    let router_b_task = tokio::spawn(async move { router_b.run_on_mux_stream(host_net_b).await });

    // Accept the shared Control stream and the two session NetFrame streams on the guest side.
    let mut guest_ctrl: Option<MuxStream> = None;
    let mut guest_net_a: Option<MuxStream> = None;
    let mut guest_net_b: Option<MuxStream> = None;
    while guest_ctrl.is_none() || guest_net_a.is_none() || guest_net_b.is_none() {
        let s = tokio::time::timeout(Duration::from_secs(3), guest_tr.accept_channel())
            .await
            .expect("guest accept_channel timeout")
            .expect("unexpected mux close");
        match s.channel() {
            ChannelKind::Control => guest_ctrl = Some(s),
            ChannelKind::NetFrame if s.id() == net_a_id => guest_net_a = Some(s),
            ChannelKind::NetFrame if s.id() == net_b_id => guest_net_b = Some(s),
            other => panic!("unexpected channel {other:?} stream_id={}", s.id()),
        }
    }
    let guest_ctrl = guest_ctrl.unwrap();
    let guest_net_a = guest_net_a.unwrap();
    let guest_net_b = guest_net_b.unwrap();

    // Helper verifying one session's isolated SSH + SFTP over `10.200.0.10:22`.
    let verify_session_workstation =
        |net_stream: MuxStream,
         local_port: u16,
         client_key: PrivateKey,
         expected_host_key: PublicKey,
         own_file: &'static str,
         own_bytes: &'static [u8],
         other_file: &'static str,
         escape_path: &'static str| async move {
            let (ssh_io, bridge_task) = spawn_guest_tcp_over_netframe(
                net_stream,
                WORKSTATION_SSH_IP,
                WORKSTATION_SSH_PORT,
                local_port,
            );

            let client_cfg = Arc::new(russh::client::Config::default());
            let mut handle = russh::client::connect_stream(
                client_cfg,
                ssh_io,
                PinnedHostKeyClientHandler { expected_host_key },
            )
            .await
            .expect("russh connect over 10.200.0.10:22");

            let auth = handle
                .authenticate_publickey(
                    "workstation",
                    PrivateKeyWithHashAlg::new(Arc::new(client_key), None),
                )
                .await
                .expect("SSH publickey auth");
            assert!(auth.success(), "session SSH key must authenticate");

            // 1. SSH exec runs strictly in this session's workspace (before SFTP opens).
            let mut exec_ch = handle.channel_open_session().await.unwrap();
            exec_ch
                .exec(true, format!("cat {own_file} && test ! -e {other_file}"))
                .await
                .unwrap();
            let mut stdout = Vec::new();
            let mut exit_code = None;
            while let Some(msg) = exec_ch.wait().await {
                match msg {
                    ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                    ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            assert_eq!(exit_code, Some(0), "SSH exec must see only own workspace");
            assert_eq!(stdout, own_bytes);

            // 2. SFTP subsystem reads ONLY own workspace file and rejects sibling & `..` traversal.
            let sftp_ch = handle.channel_open_session().await.unwrap();
            sftp_ch.request_subsystem(true, "sftp").await.unwrap();
            let mut sftp = sftp_ch.into_stream();
            let _exts = sftp_init(&mut sftp).await;

            let own_vpath = format!("/workspace/{own_file}");
            let h = sftp_open(&mut sftp, 1, &own_vpath, SSH_FXF_READ)
                .await
                .expect("open own workspace file");
            let data = sftp_read(&mut sftp, 2, &h, 0, 256)
                .await
                .expect("read own workspace file");
            assert_eq!(data, own_bytes);
            assert_eq!(sftp_close(&mut sftp, 3, &h).await, SSH_FX_OK);

            // Sibling workspace's filename MUST fail with NotFound (`SSH_FX_NO_SUCH_FILE`).
            let other_vpath = format!("/workspace/{other_file}");
            let (other_code, _) = sftp_open(&mut sftp, 4, &other_vpath, SSH_FXF_READ)
                .await
                .expect_err("sibling secret must not exist in this session");
            assert_eq!(other_code, SSH_FX_NO_SUCH_FILE);

            // Traversal `../ws_b` / `../ws_a` MUST fail with PermissionDenied (`SSH_FX_PERMISSION_DENIED`).
            let (esc_code, _) = sftp_open(&mut sftp, 5, escape_path, SSH_FXF_READ)
                .await
                .expect_err("parent traversal into sibling workspace must be denied");
            assert_eq!(esc_code, SSH_FX_PERMISSION_DENIED);

            let (esc_stat_code, _) = sftp_stat(&mut sftp, 6, escape_path)
                .await
                .expect_err("stat traversal into sibling workspace must be denied");
            assert_eq!(esc_stat_code, SSH_FX_PERMISSION_DENIED);

            drop(sftp);
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await;
            let _ = tokio::time::timeout(Duration::from_secs(3), bridge_task).await;
        };

    // Interleaved control traffic from the shared guest VM targeting Session B and Session A.
    let sid_a = lease_a.session_id.clone();
    let sid_b = lease_b.session_id.clone();
    let guest_control_sender = async move {
        let events = [
            ControlEnvelope::new(
                101,
                ControlMessage::StatusSnapshot {
                    schema_version: 2,
                    session_id: sid_b.clone(),
                    lease_generation: 1,
                    sequence: 1,
                    updated_at_unix: 1_760_000_001,
                    expires_at_unix: None,
                    stale: false,
                    account_label: "acct-shared".into(),
                    workspace_label: "ws_b".into(),
                    platform: "linux".into(),
                    account_type: "oauth".into(),
                    auth_mode: "gateway".into(),
                    payload_json: serde_json::json!({"owner": "B"}),
                },
            ),
            ControlEnvelope::new(
                102,
                ControlMessage::StatusSnapshot {
                    schema_version: 2,
                    session_id: sid_a.clone(),
                    lease_generation: 1,
                    sequence: 1,
                    updated_at_unix: 1_760_000_002,
                    expires_at_unix: None,
                    stale: false,
                    account_label: "acct-shared".into(),
                    workspace_label: "ws_a".into(),
                    platform: "linux".into(),
                    account_type: "oauth".into(),
                    auth_mode: "gateway".into(),
                    payload_json: serde_json::json!({"owner": "A"}),
                },
            ),
            ControlEnvelope::new(
                103,
                ControlMessage::SessionExited {
                    session_id: sid_b.clone(),
                    exit_code: 42,
                    signal: None,
                    stderr: None,
                },
            ),
            ControlEnvelope::new(
                104,
                ControlMessage::SessionExited {
                    session_id: sid_a.clone(),
                    exit_code: 0,
                    signal: None,
                    stderr: None,
                },
            ),
        ];
        for env in &events {
            guest_ctrl
                .send_control(env)
                .await
                .expect("send control event");
        }
        guest_ctrl
    };

    let recv_a = async {
        let e1 = tokio::time::timeout(Duration::from_secs(3), sub_a.recv())
            .await
            .expect("sub_a status timeout")
            .unwrap()
            .expect("sub_a status envelope");
        let e2 = tokio::time::timeout(Duration::from_secs(3), sub_a.recv())
            .await
            .expect("sub_a exit timeout")
            .unwrap()
            .expect("sub_a exit envelope");
        (e1, e2)
    };
    let recv_b = async {
        let e1 = tokio::time::timeout(Duration::from_secs(3), sub_b.recv())
            .await
            .expect("sub_b status timeout")
            .unwrap()
            .expect("sub_b status envelope");
        let e2 = tokio::time::timeout(Duration::from_secs(3), sub_b.recv())
            .await
            .expect("sub_b exit timeout")
            .unwrap()
            .expect("sub_b exit envelope");
        (e1, e2)
    };

    // Execute Session A SSH/SFTP, Session B SSH/SFTP, and concurrent control demux simultaneously!
    let ((), (), guest_ctrl, (a_status, a_exit), (b_status, b_exit)) = tokio::join!(
        verify_session_workstation(
            guest_net_a,
            45101,
            client_key_a,
            host_pub_a,
            "secret_a.txt",
            b"ALPHA-SECRET-ONLY",
            "secret_b.txt",
            "/workspace/../ws_b/secret_b.txt",
        ),
        verify_session_workstation(
            guest_net_b,
            45102,
            client_key_b,
            host_pub_b,
            "secret_b.txt",
            b"BETA-SECRET-ONLY",
            "secret_a.txt",
            "/workspace/../ws_a/secret_a.txt",
        ),
        guest_control_sender,
        recv_a,
        recv_b,
    );

    // Verify strict session-scoped control event routing with zero cross-consumption!
    assert!(matches!(
        a_status.payload,
        ControlMessage::StatusSnapshot {
            ref session_id,
            ref workspace_label,
            ..
        } if session_id == &lease_a.session_id && workspace_label == "ws_a"
    ));
    assert!(matches!(
        a_exit.payload,
        ControlMessage::SessionExited {
            ref session_id,
            exit_code: 0,
            ..
        } if session_id == &lease_a.session_id
    ));
    assert!(matches!(
        b_status.payload,
        ControlMessage::StatusSnapshot {
            ref session_id,
            ref workspace_label,
            ..
        } if session_id == &lease_b.session_id && workspace_label == "ws_b"
    ));
    assert!(matches!(
        b_exit.payload,
        ControlMessage::SessionExited {
            ref session_id,
            exit_code: 42,
            ..
        } if session_id == &lease_b.session_id
    ));

    let metrics_a = tokio::time::timeout(Duration::from_secs(3), router_a_task)
        .await
        .expect("router A shutdown")
        .unwrap()
        .unwrap();
    let metrics_b = tokio::time::timeout(Duration::from_secs(3), router_b_task)
        .await
        .expect("router B shutdown")
        .unwrap()
        .unwrap();
    assert_eq!(metrics_a.workstation_tcp_flows, 1);
    assert_eq!(metrics_b.workstation_tcp_flows, 1);

    // Verify the shared WorkstationConnector observed exact per-session_id lookups for A and B
    // (one lookup each, zero unknown/mismatched lookups).
    let mut recorded = shared_connector.recorded_lookups();
    recorded.sort();
    let mut expected_lookups = vec![lease_a.session_id.clone(), lease_b.session_id.clone()];
    expected_lookups.sort();
    assert_eq!(
        recorded, expected_lookups,
        "shared WorkstationConnector must route strictly by supplied session_id"
    );

    // Unknown or mismatched session_id MUST fail lookup and never connect to either server.
    let unknown_err = shared_connector
        .connect_ssh("session-unknown")
        .await
        .err()
        .expect("unknown session_id must fail lookup");
    assert!(matches!(unknown_err, VmError::Network(_)));

    let mut router_mismatched = UserspaceNetRouter::new(
        "session-mismatched",
        EgressPolicy::default(),
        Arc::clone(&shared_connector) as Arc<dyn WorkstationConnector>,
        Arc::new(DisabledEgressConnector),
    );
    let mismatched_syn =
        build_synthetic_tcp_syn(GUEST_IPV4, 45199, WORKSTATION_SSH_IP, WORKSTATION_SSH_PORT);
    let _ = router_mismatched
        .inject_guest_packet(&mismatched_syn)
        .unwrap();
    let all_lookups = shared_connector.recorded_lookups();
    assert!(all_lookups.iter().any(|s| s == "session-unknown"));
    assert!(all_lookups.iter().any(|s| s == "session-mismatched"));
    assert_eq!(all_lookups.len(), 4);

    drop((sub_a, sub_b, guest_ctrl));
    manager
        .release_session(&lease_a.account_key, &lease_a.session_id)
        .await;
    manager
        .release_session(&lease_b.account_key, &lease_b.session_id)
        .await;
    manager.shutdown_all(false).await.unwrap();
    guest_tr.close().await;
}

// =========================================================================
// GATE 2: SFTP/FUSE Coherence, NTFS Validation & Fault Injection
// =========================================================================

#[tokio::test]
async fn gate2_sftp_fuse_coherence_ntfs_and_fault_injection() {
    let tmp = TempDir::new().expect("tempdir");
    let base = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let home = base.join("home");
    let workspace = home.join("workspace");
    let ntfs_dir = home.join("ntfs_ws");
    let state_dir = base.join("berth_state");
    let config_dir = base.join("berth_config");
    for dir in [&home, &workspace, &ntfs_dir, &state_dir, &config_dir] {
        fs::create_dir_all(dir).expect("create dir");
    }

    let sensitive = SensitivePathGuard::new(&home, &state_dir, &config_dir, &[]);
    let guard = Arc::new(MountPolicyGuard::new(
        Arc::new(PosixHostFs::new()),
        sensitive.clone(),
    ));
    guard
        .add_grant("workspace", &workspace, MountAccess::Rw)
        .expect("grant workspace");
    let hub = SftpCoherenceHub::new(Arc::clone(&guard));
    let observer = RecordingExecObserver::new();

    let client_key = generate_ephemeral_ed25519_keypair("gate2-client").unwrap();
    let mut cfg = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::Standard,
        Arc::clone(&hub),
        workspace.clone(),
    )
    .unwrap();
    cfg.observer = Some(observer.clone());
    let server = WorkstationSshServer::new(cfg);

    let (handle, srv_task) = connect_ssh_over_duplex(&server, client_key).await;

    let sftp_ch = handle.channel_open_session().await.unwrap();
    sftp_ch.request_subsystem(true, "sftp").await.unwrap();
    let mut sftp = sftp_ch.into_stream();

    let exts = sftp_init(&mut sftp).await;
    for req_ext in [
        EXT_POSIX_RENAME,
        EXT_HARDLINK,
        EXT_FSYNC,
        EXT_STATVFS,
        EXT_READDIRPLUS,
        EXT_NOTIFY_INVAL,
        EXT_BARRIER_ACK,
    ] {
        assert!(exts.contains_key(req_ext), "missing SFTP ext {req_ext}");
    }

    // 1. Atomic rename_no_replace fails with AlreadyExists preserving target bytes;
    //    posix-rename@openssh.com replaces cleanly; hardlink@openssh.com links inode.
    fs::write(workspace.join("src.txt"), b"replacement-atomic-bytes").unwrap();
    fs::write(workspace.join("dst.txt"), b"original-target-bytes").unwrap();
    let src_stat = sftp_stat(&mut sftp, 10, "/workspace/src.txt")
        .await
        .unwrap();
    let dst_before = sftp_stat(&mut sftp, 11, "/workspace/dst.txt")
        .await
        .unwrap();

    // Non-replacing SFTP v3 RENAME must fail and preserve dst.txt verbatim.
    let mut ren_nr = BytesMut::new();
    ren_nr.put_u32(12);
    put_string(&mut ren_nr, "/workspace/src.txt");
    put_string(&mut ren_nr, "/workspace/dst.txt");
    write_raw_sftp_frame(&mut sftp, &frame_sftp_packet(SSH_FXP_RENAME, &ren_nr))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut sftp).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(12));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_FAILURE));
    let err_msg = read_string(&mut pl).unwrap();
    assert!(
        err_msg.contains("AlreadyExists"),
        "expected AlreadyExists error, got: {err_msg}"
    );
    assert_eq!(
        guard
            .rename_no_replace("/workspace/src.txt", "/workspace/dst.txt")
            .unwrap_err()
            .kind,
        FsErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::read(workspace.join("dst.txt")).unwrap(),
        b"original-target-bytes"
    );
    assert_eq!(
        sftp_stat(&mut sftp, 13, "/workspace/dst.txt")
            .await
            .unwrap()
            .ino(),
        dst_before.ino()
    );

    // Atomic posix-rename@openssh.com replaces target preserving source inode.
    let mut posix_ren = BytesMut::new();
    posix_ren.put_u32(14);
    put_string(&mut posix_ren, EXT_POSIX_RENAME);
    put_string(&mut posix_ren, "/workspace/src.txt");
    put_string(&mut posix_ren, "/workspace/dst.txt");
    write_raw_sftp_frame(&mut sftp, &frame_sftp_packet(SSH_FXP_EXTENDED, &posix_ren))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut sftp).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(14));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));
    assert!(!workspace.join("src.txt").exists());
    assert_eq!(
        fs::read(workspace.join("dst.txt")).unwrap(),
        b"replacement-atomic-bytes"
    );
    let dst_after = sftp_stat(&mut sftp, 15, "/workspace/dst.txt")
        .await
        .unwrap();
    assert_eq!(dst_after.ino(), src_stat.ino());
    assert_eq!(dst_after.dev(), src_stat.dev());

    // hardlink@openssh.com shares identical (dev, ino) and bumps nlink == 2.
    let mut hl = BytesMut::new();
    hl.put_u32(16);
    put_string(&mut hl, EXT_HARDLINK);
    put_string(&mut hl, "/workspace/dst.txt");
    put_string(&mut hl, "/workspace/dst-hardlink.txt");
    write_raw_sftp_frame(&mut sftp, &frame_sftp_packet(SSH_FXP_EXTENDED, &hl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut sftp).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(16));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));

    let mut rdp = BytesMut::new();
    rdp.put_u32(17);
    put_string(&mut rdp, EXT_READDIRPLUS);
    put_string(&mut rdp, "/workspace");
    write_raw_sftp_frame(&mut sftp, &frame_sftp_packet(SSH_FXP_EXTENDED, &rdp))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut sftp).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_EXTENDED_REPLY);
    let (rid, entries) = decode_readdirplus_reply(&mut pl).unwrap();
    assert_eq!(rid, 17);
    let e_dst = entries.iter().find(|e| e.name == "dst.txt").unwrap();
    let e_hl = entries
        .iter()
        .find(|e| e.name == "dst-hardlink.txt")
        .unwrap();
    assert_eq!(e_dst.attrs.ino(), e_hl.attrs.ino());
    assert_eq!(e_dst.attrs.dev(), e_hl.attrs.dev());
    assert_eq!(e_dst.attrs.nlink(), Some(2));

    // 2. Literal POSIX backslash filename `a\b` MUST NOT alias `a/b`.
    #[cfg(not(windows))]
    {
        let mut mk = BytesMut::new();
        mk.put_u32(20);
        put_string(&mut mk, "/workspace/a");
        mk.put_u32(0);
        write_raw_sftp_frame(&mut sftp, &frame_sftp_packet(SSH_FXP_MKDIR, &mk))
            .await
            .unwrap();
        let (t, mut pl) = read_sftp_packet(&mut sftp).await.unwrap().unwrap();
        assert_eq!(t, SSH_FXP_STATUS);
        assert_eq!(read_u32(&mut pl), Some(20));
        assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));

        let h_slash = sftp_open(
            &mut sftp,
            21,
            "/workspace/a/b",
            SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC,
        )
        .await
        .unwrap();
        assert_eq!(
            sftp_write(&mut sftp, 22, &h_slash, 0, b"nested-slash-file")
                .await
                .0,
            SSH_FX_OK
        );
        assert_eq!(sftp_close(&mut sftp, 23, &h_slash).await, SSH_FX_OK);

        let h_bslash = sftp_open(
            &mut sftp,
            24,
            r"/workspace/a\b",
            SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC,
        )
        .await
        .unwrap();
        assert_eq!(
            sftp_write(&mut sftp, 25, &h_bslash, 0, b"literal-backslash-file")
                .await
                .0,
            SSH_FX_OK
        );
        assert_eq!(sftp_close(&mut sftp, 26, &h_bslash).await, SSH_FX_OK);

        let stat_slash = sftp_stat(&mut sftp, 27, "/workspace/a/b").await.unwrap();
        let stat_bslash = sftp_stat(&mut sftp, 28, r"/workspace/a\b").await.unwrap();
        assert_ne!(
            stat_slash.ino(),
            stat_bslash.ino(),
            "literal `a\\b` must not alias `a/b`"
        );

        let mut rm = BytesMut::new();
        rm.put_u32(29);
        put_string(&mut rm, r"/workspace/a\b");
        write_raw_sftp_frame(&mut sftp, &frame_sftp_packet(SSH_FXP_REMOVE, &rm))
            .await
            .unwrap();
        let (t, mut pl) = read_sftp_packet(&mut sftp).await.unwrap().unwrap();
        assert_eq!(t, SSH_FXP_STATUS);
        assert_eq!(read_u32(&mut pl), Some(29));
        assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));
        assert_eq!(
            sftp_stat(&mut sftp, 30, r"/workspace/a\b")
                .await
                .unwrap_err()
                .0,
            SSH_FX_NO_SUCH_FILE
        );
        assert_eq!(
            fs::read(workspace.join("a").join("b")).unwrap(),
            b"nested-slash-file"
        );
    }

    // 3. NtfsCompatValidator rejects case collision, reserved names, trailing dots/spaces.
    for bad in ["CON", "NUL.txt", "COM1", "trail.", "trail "] {
        let err = NtfsCompatValidator::validate_component(bad)
            .expect_err(&format!("NTFS must reject `{bad}`"));
        assert_eq!(err.kind, FsErrorKind::InvalidInput);
    }
    let ntfs = WindowsNtfsHostFs::new();
    let h_foo = ntfs
        .create_exclusive(&ntfs_dir, Path::new("foo.txt"), 0o644)
        .expect("create foo.txt");
    ntfs.close(h_foo).unwrap();
    assert_eq!(
        NtfsCompatValidator::check_dir_case_collision(&ntfs_dir, "Foo.txt", None)
            .unwrap_err()
            .kind,
        FsErrorKind::NameCollision
    );
    assert_eq!(
        ntfs.create_exclusive(&ntfs_dir, Path::new("Foo.txt"), 0o644)
            .unwrap_err()
            .kind,
        FsErrorKind::NameCollision
    );
    assert_eq!(
        ntfs.create_exclusive(&ntfs_dir, Path::new("NUL.txt"), 0o644)
            .unwrap_err()
            .kind,
        FsErrorKind::InvalidInput
    );

    // 4. Prime guest metadata/content cache via SFTP LSTAT/OPEN/READ BEFORE host SSH mutates
    //    the file -> pre_ssh_drain -> host modifies file -> post_ssh_invalidate delivers
    //    notify-inval@openssh.ext -> guest invalidation handler evicts primed cache BEFORE
    //    sending barrier-ack@openssh.ext -> post-SSH SFTP re-read observes fresh bytes (zero stale)!
    let initial_bytes = b"initial-cached-v1";
    let mutated_bytes = b"host-mutated-v2-fresh-bytes";
    fs::write(workspace.join("coherence.txt"), initial_bytes).unwrap();

    let mut guest_cache = GuestMetadataContentCache::default();
    let mut cache_req_id = 100u32;

    // Prime local guest cache via real SFTP LSTAT + OPEN + READ + CLOSE.
    let primed = guest_cache
        .read_cached_or_fetch(&mut sftp, &mut cache_req_id, "/workspace/coherence.txt")
        .await;
    assert_eq!(primed.data, initial_bytes);
    assert_eq!(primed.attrs.size, Some(initial_bytes.len() as u64));
    assert_eq!(guest_cache.sftp_fetches, 1);
    assert_eq!(guest_cache.cache_hits, 0);
    assert!(guest_cache.contains("/workspace/coherence.txt"));

    // Confirm a second guest read before invalidation serves directly from the primed cache.
    let cached_hit = guest_cache
        .read_cached_or_fetch(&mut sftp, &mut cache_req_id, "/workspace/coherence.txt")
        .await;
    assert_eq!(cached_hit.data, initial_bytes);
    assert_eq!(guest_cache.sftp_fetches, 1);
    assert_eq!(guest_cache.cache_hits, 1);

    let in_flight = hub.writes().begin_write();
    let mut exec_ch = handle.channel_open_session().await.unwrap();
    exec_ch
        .exec(true, "printf 'host-mutated-v2-fresh-bytes' > coherence.txt")
        .await
        .unwrap();
    assert!(matches!(exec_ch.wait().await, Some(ChannelMsg::Success)));

    // While guest write is in-flight, pre_ssh_drain blocks the host command.
    tokio::time::sleep(Duration::from_millis(45)).await;
    assert_eq!(
        fs::read(workspace.join("coherence.txt")).unwrap(),
        initial_bytes,
        "host command must wait for pre_ssh_drain before mutating coherence.txt"
    );

    // Inject concurrent watcher noise right as the write finishes.
    for i in 0..3 {
        hub.emit_watcher_overflow(format!("/workspace/noise-pre-{i}"));
    }
    drop(in_flight);

    // Read strictly increasing notify-inval frames until the exec barrier (`/workspace`) arrives.
    // Process unrelated pre-noise through the guest invalidation handler and confirm it does
    // NOT prematurely evict `/workspace/coherence.txt`.
    let mut last_seq = 0u64;
    let barrier_ev = loop {
        let (pkt_t, mut pl) =
            tokio::time::timeout(Duration::from_secs(3), read_sftp_packet(&mut sftp))
                .await
                .expect("wait for notify-inval")
                .unwrap()
                .unwrap();
        assert_eq!(pkt_t, SSH_FXP_EXTENDED);
        let ev = decode_notify_inval_payload(&mut pl).expect("decode notify-inval");
        assert!(
            ev.seq > last_seq,
            "notify-inval seq must be strictly monotonic ({} <= {last_seq})",
            ev.seq
        );
        last_seq = ev.seq;
        if ev.kind == InvalKind::SubtreeOverflow && ev.path == "/workspace" {
            break ev;
        }
        let noise_evicted = guest_cache.handle_notify_inval(&ev);
        assert_eq!(
            noise_evicted, 0,
            "unrelated pre-noise {:?} must not evict /workspace/coherence.txt",
            ev.path
        );
    };
    let barrier_seq = barrier_ev.seq;
    assert!(
        guest_cache.contains("/workspace/coherence.txt"),
        "primed cache entry must still be present until the barrier invalidation is applied"
    );

    // Emit newer watcher noise (seq > barrier_seq) and ACK that newer seq FIRST:
    // the exec barrier MUST NOT complete prematurely!
    let post_noise_seq = hub.emit_watcher_overflow("/workspace/noise-post");
    assert!(post_noise_seq > barrier_seq);
    let (nt, mut npl) = tokio::time::timeout(Duration::from_secs(2), read_sftp_packet(&mut sftp))
        .await
        .expect("read post-noise inval")
        .unwrap()
        .unwrap();
    assert_eq!(nt, SSH_FXP_EXTENDED);
    let noise_ev = decode_notify_inval_payload(&mut npl).unwrap();
    assert_eq!(noise_ev.seq, post_noise_seq);
    assert_eq!(guest_cache.handle_notify_inval(&noise_ev), 0);

    write_raw_sftp_frame(&mut sftp, &encode_barrier_ack_request(40, post_noise_seq))
        .await
        .unwrap();
    let (at, mut apl) = read_sftp_packet(&mut sftp).await.unwrap().unwrap();
    assert_eq!(at, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut apl), Some(40));
    assert_eq!(read_u32(&mut apl), Some(SSH_FX_OK));

    tokio::time::sleep(Duration::from_millis(40)).await;
    let mid_events = observer.snapshot();
    assert!(
        mid_events
            .iter()
            .any(|e| matches!(e, ExecLifecycleEvent::PostSshInvalidateStart))
    );
    assert!(
        !mid_events
            .iter()
            .any(|e| matches!(e, ExecLifecycleEvent::ExitStatusSent(_))),
        "acking newer watcher noise must NOT satisfy pending barrier {barrier_seq}"
    );

    // Process the barrier `notify-inval@openssh.ext` frame through the guest invalidation handler
    // STRICTLY BEFORE sending `barrier-ack@openssh.ext`, evicting the primed cache entry.
    let evicted = guest_cache.handle_notify_inval(&barrier_ev);
    assert_eq!(
        evicted, 1,
        "barrier invalidation must evict primed /workspace/coherence.txt entry"
    );
    assert_eq!(guest_cache.evictions, 1);
    assert!(
        !guest_cache.contains("/workspace/coherence.txt"),
        "primed cache entry must be evicted BEFORE sending barrier-ack@openssh.ext"
    );

    // Now ACK exact `barrier_seq` -> exec exits cleanly with 0 in strict lifecycle order!
    write_raw_sftp_frame(&mut sftp, &encode_barrier_ack_request(41, barrier_seq))
        .await
        .unwrap();
    let (at, mut apl) = read_sftp_packet(&mut sftp).await.unwrap().unwrap();
    assert_eq!(at, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut apl), Some(41));
    assert_eq!(read_u32(&mut apl), Some(SSH_FX_OK));

    let mut exit_status = None;
    while let Some(msg) = exec_ch.wait().await {
        match msg {
            ChannelMsg::ExitStatus { exit_status: c } => exit_status = Some(c),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    assert_eq!(exit_status, Some(0));

    // Post-SSH guest re-read MUST miss the evicted cache, re-fetch via SFTP LSTAT/OPEN/READ,
    // and observe the exact post-mutation metadata and bytes (zero stale cached bytes)!
    let fresh = guest_cache
        .read_cached_or_fetch(&mut sftp, &mut cache_req_id, "/workspace/coherence.txt")
        .await;
    assert_eq!(
        guest_cache.sftp_fetches, 2,
        "post-invalidation read must perform a fresh SFTP round-trip"
    );
    assert_eq!(
        guest_cache.cache_hits, 1,
        "evicted entry must not serve stale cached bytes"
    );
    assert_eq!(fresh.data, mutated_bytes);
    assert_eq!(fresh.attrs.size, Some(mutated_bytes.len() as u64));
    assert_eq!(
        fs::read(workspace.join("coherence.txt")).unwrap(),
        mutated_bytes
    );

    let events = observer.snapshot();
    let idx = |pred: &dyn Fn(&ExecLifecycleEvent) -> bool| -> usize {
        events
            .iter()
            .position(pred)
            .unwrap_or_else(|| panic!("missing lifecycle event in {events:?}"))
    };
    assert!(
        idx(&|e| matches!(e, ExecLifecycleEvent::PreSshDrainStart))
            < idx(&|e| matches!(e, ExecLifecycleEvent::PreSshDrainDone))
    );
    assert!(
        idx(&|e| matches!(e, ExecLifecycleEvent::PreSshDrainDone))
            < idx(&|e| matches!(e, ExecLifecycleEvent::ExecStart(_)))
    );
    assert!(
        idx(&|e| matches!(e, ExecLifecycleEvent::ExecDone(0)))
            < idx(&|e| matches!(e, ExecLifecycleEvent::PostSshInvalidateStart))
    );
    assert!(
        idx(&|e| matches!(e, ExecLifecycleEvent::PostSshInvalidateDone(s) if *s == barrier_seq))
            < idx(&|e| matches!(e, ExecLifecycleEvent::ExitStatusSent(0)))
    );

    // 5. revoke_grant immediately invalidates already-open SFTP file handles!
    let open_h = sftp_open(&mut sftp, 50, "/workspace/dst.txt", SSH_FXF_READ)
        .await
        .expect("open dst.txt before revoke");
    assert_eq!(
        sftp_read(&mut sftp, 51, &open_h, 0, 64).await.unwrap(),
        b"replacement-atomic-bytes"
    );
    assert!(hub.revoke_grant("workspace"));

    let mut rd_revoked = BytesMut::new();
    rd_revoked.put_u32(52);
    put_string(&mut rd_revoked, &open_h);
    rd_revoked.put_u64(0);
    rd_revoked.put_u32(16);
    write_raw_sftp_frame(&mut sftp, &frame_sftp_packet(SSH_FXP_READ, &rd_revoked))
        .await
        .unwrap();

    let mut saw_revoke_inval = false;
    let mut saw_denied = false;
    for _ in 0..4 {
        let (pt, mut pl) = read_sftp_packet(&mut sftp).await.unwrap().unwrap();
        if pt == SSH_FXP_EXTENDED {
            if let Some(ev) = decode_notify_inval_payload(&mut pl)
                && ev.kind == InvalKind::SubtreeOverflow
                && ev.path == "/workspace"
            {
                saw_revoke_inval = true;
            }
        } else if pt == SSH_FXP_STATUS {
            assert_eq!(read_u32(&mut pl), Some(52));
            assert_eq!(read_u32(&mut pl), Some(SSH_FX_PERMISSION_DENIED));
            saw_denied = true;
        }
        if saw_revoke_inval && saw_denied {
            break;
        }
    }
    assert!(saw_revoke_inval, "revoke must emit subtree_overflow");
    assert!(
        saw_denied,
        "already-open SFTP handle must immediately fail with PERMISSION_DENIED after revoke"
    );

    drop(sftp);
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;

    // 6. Barrier timeout fault injection: propagates non-zero exit (125), never silently 0!
    let guard_to = Arc::new(MountPolicyGuard::new(
        Arc::new(PosixHostFs::new()),
        sensitive,
    ));
    guard_to
        .add_grant("workspace", &workspace, MountAccess::Rw)
        .unwrap();
    let hub_to = SftpCoherenceHub::new(guard_to);
    let client_key_to = generate_ephemeral_ed25519_keypair("gate2-timeout-client").unwrap();
    let mut cfg_to = WorkstationSshConfig::new(
        client_key_to.public_key().clone(),
        WorkstationMode::Standard,
        hub_to,
        workspace.clone(),
    )
    .unwrap();
    cfg_to.barrier_timeout = Duration::from_millis(120);
    let server_to = WorkstationSshServer::new(cfg_to);
    let (handle_to, srv_task_to) = connect_ssh_over_duplex(&server_to, client_key_to).await;

    let sftp_ch_to = handle_to.channel_open_session().await.unwrap();
    sftp_ch_to.request_subsystem(true, "sftp").await.unwrap();
    let mut sftp_to = sftp_ch_to.into_stream();
    let _ = sftp_init(&mut sftp_to).await;

    let mut exec_to = handle_to.channel_open_session().await.unwrap();
    exec_to.exec(true, "echo cmd-ok").await.unwrap();

    // Receive notify-inval and deliberately withhold barrier-ack@openssh.ext!
    let (it, mut ipl) =
        tokio::time::timeout(Duration::from_secs(2), read_sftp_packet(&mut sftp_to))
            .await
            .expect("notify-inval push on timeout test")
            .unwrap()
            .unwrap();
    assert_eq!(it, SSH_FXP_EXTENDED);
    assert!(decode_notify_inval_payload(&mut ipl).is_some());

    let mut out_to = Vec::new();
    let mut err_to = Vec::new();
    let mut code_to = None;
    while let Some(msg) = exec_to.wait().await {
        match msg {
            ChannelMsg::Data { data } => out_to.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext: 1 } => err_to.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => code_to = Some(exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    assert_eq!(out_to, b"cmd-ok\n");
    assert_eq!(
        code_to,
        Some(POST_SSH_BARRIER_FAILURE_EXIT_CODE),
        "barrier timeout MUST propagate exit code 125, never 0"
    );
    assert_eq!(POST_SSH_BARRIER_FAILURE_EXIT_CODE, 125);
    assert!(
        String::from_utf8_lossy(&err_to).contains("post-SSH cache invalidation barrier failed")
    );

    drop(sftp_to);
    let _ = handle_to
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task_to.await;
}

// =========================================================================
// GATE 3: Zero Credential / Brand Leakage & Egress Firewall
// =========================================================================

#[tokio::test]
async fn gate3_zero_credential_or_brand_leakage_and_egress_firewall() {
    let registry = AgentRegistry::builtin();
    let ids: BTreeSet<&str> = registry.list().into_iter().map(|s| s.id).collect();
    assert_eq!(ids, BTreeSet::from(["claude", "codex", "agy", "grok"]));

    let ctx = sample_gateway_ctx();
    for spec in registry.list() {
        let adapter = registry.resolve(spec.id).expect("resolve builtin adapter");
        let binding = adapter.gateway_binding(&ctx);
        binding
            .assert_clean_env()
            .unwrap_or_else(|e| panic!("adapter {} leaked env: {e}", spec.id));
        for key in binding.set_env.keys() {
            assert!(
                !is_forbidden_berth_env_key(key),
                "adapter {} set forbidden env key `{key}`",
                spec.id
            );
            let upper = key.to_ascii_uppercase();
            assert!(!upper.starts_with("BERTH_"));
            assert!(!upper.starts_with("AGS_BERTH_"));
        }
        for legacy in [
            "BERTH_LEASE_TOKEN",
            "BERTH_STATUS_URL",
            "AGS_BERTH_LEASE_TOKEN",
        ] {
            assert!(
                binding.unset_env.iter().any(|k| k == legacy),
                "adapter {} must actively unset `{legacy}`",
                spec.id
            );
        }
    }

    // Adapter-specific invariants: Claude avoids nested bwrap env-scrub inside Micro-VM & Grok base URL.
    let claude_binding = registry.resolve("claude").unwrap().gateway_binding(&ctx);
    assert!(
        !claude_binding
            .set_env
            .contains_key("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"),
        "hardware Micro-VM must not force Claude's nested bwrap sandbox"
    );

    let grok_binding = registry.resolve("grok").unwrap().gateway_binding(&ctx);
    assert_eq!(
        grok_binding
            .set_env
            .get("GROK_XAI_API_BASE_URL")
            .map(String::as_str),
        Some("http://127.0.0.1:18080/v1")
    );

    // Neutral workstation prompt & neutral verity kernel cmdline (zero `berth` substring!).
    assert_prompt_is_neutral(NEUTRAL_WORKSTATION_PROMPT).expect("prompt must be neutral");
    assert!(assert_prompt_is_neutral("Berth sandbox marker").is_err());

    let tmp = TempDir::new().expect("tempdir");
    let mut spec = sample_vm_spec(
        tmp.path(),
        "acct-gate3",
        "vm-gate3",
        "gen-gate3",
        Duration::from_secs(60),
    );
    let cmdline = build_verity_kernel_cmdline(&spec.layers, "console=ttyS0 reboot=k panic=1");
    assert!(cmdline.contains(&format!("sys.base_verity={}", "a".repeat(64))));
    assert!(cmdline.contains(&format!("sys.agents_verity={}", "b".repeat(64))));
    assert!(
        !cmdline.to_ascii_lowercase().contains("berth"),
        "kernel cmdline must be brand-neutral: {cmdline}"
    );

    // Direct-to-EROFS boot (initrd_path: None) must keep /proc/cmdline completely clean.
    spec.layers.initrd_path = None;
    let direct_cmdline =
        build_verity_kernel_cmdline(&spec.layers, "console=ttyS0 reboot=k panic=1");
    assert!(!direct_cmdline.contains("sys.base_verity="));
    assert!(!direct_cmdline.contains("sys.agents_verity="));

    // WorkstationStateJson contains zero `berth` or `sandbox` substrings.
    for (mode, shell, os) in [
        (
            WorkstationMode::Standard.as_str(),
            HostShellType::Posix,
            "linux",
        ),
        (
            WorkstationMode::ReadOnly.as_str(),
            HostShellType::Powershell,
            "windows",
        ),
    ] {
        let ws_json = WorkstationStateJson::new(
            mode,
            shell,
            os,
            "/workspace",
            vec![WorkstationExtraMount {
                mount_point: "/mnt/ext/docs".to_string(),
                export_name: "docs".to_string(),
                read_only: true,
            }],
        )
        .to_json_pretty()
        .expect("serialize WorkstationStateJson");
        let lower = ws_json.to_ascii_lowercase();
        assert!(
            !lower.contains("berth") && !lower.contains("sandbox"),
            "WorkstationStateJson leaked branding: {ws_json}"
        );
    }

    // EgressPolicy + UserspaceNetRouter: bridges 10.200.0.10:22, strictly DROPS all forbidden IPs/ports.
    struct CountingWsConnector(Arc<AtomicUsize>);
    impl WorkstationConnector for CountingWsConnector {
        fn connect_ssh(
            &self,
            _session_id: &str,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let (client, mut server) = tokio::io::duplex(8192);
                tokio::spawn(async move {
                    let _ = server.write_all(b"SSH-2.0-Workstation\r\n").await;
                    let _ = server.shutdown().await;
                });
                Ok(Box::new(client) as Box<dyn AsyncByteStream>)
            })
        }
    }
    struct CountingUpstream(Arc<AtomicUsize>, Arc<AtomicUsize>);
    impl UpstreamEgressConnector for CountingUpstream {
        fn connect_tcp(
            &self,
            dst: SocketAddrV4,
        ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Err(VmError::Network(format!("unexpected tcp {dst}"))) })
        }
        fn exchange_udp(
            &self,
            dst: SocketAddrV4,
            _payload: Bytes,
        ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Err(VmError::Network(format!("unexpected udp {dst}"))) })
        }
    }

    let policy = EgressPolicy::default();
    assert_eq!(
        policy.evaluate(
            TransportProto::Tcp,
            WORKSTATION_SSH_IP,
            WORKSTATION_SSH_PORT
        ),
        EgressDecision::WorkstationSsh
    );

    let ws_hits = Arc::new(AtomicUsize::new(0));
    let up_tcp_hits = Arc::new(AtomicUsize::new(0));
    let up_udp_hits = Arc::new(AtomicUsize::new(0));
    let mut router = UserspaceNetRouter::new(
        "sess-gate3-fw",
        policy,
        Arc::new(CountingWsConnector(Arc::clone(&ws_hits))),
        Arc::new(CountingUpstream(
            Arc::clone(&up_tcp_hits),
            Arc::clone(&up_udp_hits),
        )),
    );

    let blocked_targets = [
        (WORKSTATION_SSH_IP, 80u16, DropReason::WorkstationNonSshPort),
        (
            Ipv4Addr::new(192, 168, 1, 1),
            443,
            DropReason::PrivateRfc1918,
        ),
        (
            Ipv4Addr::new(172, 16, 0, 1),
            443,
            DropReason::PrivateRfc1918,
        ),
        (Ipv4Addr::new(10, 0, 0, 1), 22, DropReason::PrivateRfc1918),
        (
            Ipv4Addr::new(169, 254, 169, 254),
            80,
            DropReason::LinkLocalOrMetadata,
        ),
        (Ipv4Addr::new(127, 0, 0, 1), 8080, DropReason::Loopback),
        (Ipv4Addr::new(100, 64, 0, 1), 443, DropReason::Cgnat),
    ];

    for (i, &(ip, port, reason)) in blocked_targets.iter().enumerate() {
        assert_eq!(
            policy.evaluate(TransportProto::Tcp, ip, port),
            EgressDecision::Drop(reason),
            "TCP {ip}:{port} must drop with {reason:?}"
        );
        let tcp_syn = build_synthetic_tcp_syn(GUEST_IPV4, 42000 + i as u16, ip, port);
        assert!(
            router.inject_guest_packet(&tcp_syn).unwrap().is_empty(),
            "TCP SYN to {ip}:{port} must produce zero reply packets"
        );
        let udp_pkt =
            build_ipv4_udp_packet(GUEST_IPV4, 43000 + i as u16, ip, port, b"probe").unwrap();
        assert!(
            router.inject_guest_packet(&udp_pkt).unwrap().is_empty(),
            "UDP datagram to {ip}:{port} must produce zero reply packets"
        );
    }
    assert_eq!(
        router.metrics().dropped_packets,
        (blocked_targets.len() * 2) as u64
    );
    assert_eq!(ws_hits.load(Ordering::SeqCst), 0);
    assert_eq!(up_tcp_hits.load(Ordering::SeqCst), 0);
    assert_eq!(up_udp_hits.load(Ordering::SeqCst), 0);

    // Confirm TCP 10.200.0.10:22 DOES bridge cleanly through UserspaceNetRouter!
    let ws_syn =
        build_synthetic_tcp_syn(GUEST_IPV4, 44001, WORKSTATION_SSH_IP, WORKSTATION_SSH_PORT);
    let syn_ack = router.inject_guest_packet(&ws_syn).unwrap();
    assert!(
        !syn_ack.is_empty(),
        "10.200.0.10:22 SYN must receive SYN-ACK from UserspaceNetRouter"
    );
    assert_eq!(ws_hits.load(Ordering::SeqCst), 1);
    assert_eq!(router.metrics().workstation_tcp_flows, 1);

    // WorkflowAssetProjector blocks escaping symlinks, `.credentials.json`, `sk-ant-...`, and PEM private keys!
    let host_home = tmp.path().join("asset_home");
    let ai_dir = host_home.join(".claude");
    fs::create_dir_all(ai_dir.join("skills/safe")).unwrap();
    fs::write(ai_dir.join("CLAUDE.md"), "# Safe team rules\n").unwrap();
    fs::write(ai_dir.join("skills/safe/SKILL.md"), "# Safe skill\n").unwrap();
    fs::write(
        ai_dir.join("skills/.credentials.json"),
        "{\"oauth\":\"secret\"}",
    )
    .unwrap();
    fs::write(
        ai_dir.join("skills/anthropic-leak.md"),
        "token = sk-ant-api03-SUPERSECRETKEY1234567890\n",
    )
    .unwrap();
    fs::write(
        ai_dir.join("skills/pem-leak.md"),
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();

    #[cfg(unix)]
    {
        let outside_secret = tmp.path().join("host-outside-secret.txt");
        fs::write(&outside_secret, b"DO-NOT-EXFILTRATE").unwrap();
        std::os::unix::fs::symlink(&outside_secret, ai_dir.join("skills/escape.md")).unwrap();
    }

    let asset_spec = WorkflowAssetSpec {
        ai_dir: ".claude",
        allowed_readonly_relpaths: &["CLAUDE.md", "skills"],
        forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
        hooks_require_explicit_approval: true,
    };
    let projector = WorkflowAssetProjector::new(AssetProjectionPolicy::default());
    let report = projector
        .project(&host_home, &asset_spec, "sess-gate3", 1)
        .expect("project workflow assets");

    let projected: Vec<&str> = report
        .projected_files
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert_eq!(projected, vec!["CLAUDE.md", "skills/safe/SKILL.md"]);
    assert!(report.has_security_rejections());
    assert!(report.diagnostics.iter().any(|d| {
        d.kind == AssetDiagnosticKind::ForbiddenSecretFile
            && d.rel_path.ends_with(".credentials.json")
    }));
    let embedded_diags: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.kind == AssetDiagnosticKind::EmbeddedSecret)
        .collect();
    assert_eq!(embedded_diags.len(), 2);
    for d in &embedded_diags {
        assert!(
            !d.message.contains("SUPERSECRETKEY") && !d.message.contains("MIIEvQIBADAN"),
            "diagnostic must never echo secret material"
        );
    }
    #[cfg(unix)]
    assert!(report.diagnostics.iter().any(|d| {
        d.kind == AssetDiagnosticKind::SymlinkEscape && d.rel_path == "skills/escape.md"
    }));
    assert!(matches!(
        projector.project_strict(&host_home, &asset_spec, "sess-gate3", 1),
        Err(VmError::AssetRejected(_))
    ));
}

// =========================================================================
// GATE 4: Disk Lock Safety, SQLite Backup Integrity & Atomic Image Rollback
// =========================================================================

#[tokio::test]
async fn gate4_disk_lock_sqlite_backup_and_atomic_image_rollback() {
    let tmp = TempDir::new().expect("tempdir");

    // ---------------------------------------------------------------------
    // Part A: ImageStore — manifest-only reject, full publish, pin immutability,
    //         live-pin GC protection, and verified rollback
    // ---------------------------------------------------------------------
    let store = Arc::new(ImageStore::open(tmp.path().join("image-store")));
    let s0 = tmp.path().join("stage-0");
    let s1 = tmp.path().join("stage-1");
    let s2 = tmp.path().join("stage-2");
    let s3 = tmp.path().join("stage-3");

    let m0 = create_generation_fixture(&s0, "gen-g4-0", false);
    let m1 = create_generation_fixture(&s1, "gen-g4-1", true);
    let m2 = create_generation_fixture(&s2, "gen-g4-2", true);
    let m3 = create_generation_fixture(&s3, "gen-g4-3", false);

    // Manifest-only publish for a new generation MUST fail closed!
    assert!(matches!(
        store.publish(&m0, None, None),
        Err(VmError::VerificationFailed(_))
    ));
    assert!(store.read_active().unwrap().is_none());
    assert!(!store.generation_dir("gen-g4-0").unwrap().exists());

    // Full-artifact publishes succeed cleanly.
    store.publish(&m0, Some(&s0), None).unwrap();
    store.publish(&m1, Some(&s1), None).unwrap();
    store.publish(&m2, Some(&s2), None).unwrap();
    let active3 = store.publish(&m3, Some(&s3), None).unwrap();
    assert_eq!(active3.active, "gen-g4-3");
    assert_eq!(active3.previous.as_deref(), Some("gen-g4-2"));

    // Idempotent vs conflicting acquire_ref enforces pin immutability!
    assert_eq!(
        store
            .acquire_ref("vm-pinned-live", Some("gen-g4-1"))
            .unwrap(),
        "gen-g4-1"
    );
    assert_eq!(
        store
            .acquire_ref("vm-pinned-live", Some("gen-g4-1"))
            .unwrap(),
        "gen-g4-1",
        "re-acquiring identical generation must be idempotent"
    );
    assert!(matches!(
        store.acquire_ref("vm-pinned-live", Some("gen-g4-3")),
        Err(VmError::LockConflict(_))
    ));

    // GC deletes only unpinned gen-g4-0 while protecting active, previous, and live-pinned gen-g4-1!
    let gc_report = store.gc(false).unwrap();
    assert_eq!(gc_report.deleted, vec!["gen-g4-0".to_string()]);
    assert_eq!(
        gc_report.kept,
        vec![
            "gen-g4-1".to_string(),
            "gen-g4-2".to_string(),
            "gen-g4-3".to_string(),
        ]
    );

    // Rollback verifies on-disk artifacts before activating: tampering fails closed!
    let prev_base = store.generation_dir("gen-g4-2").unwrap().join("base.erofs");
    let orig_prev_base = fs::read(&prev_base).unwrap();
    fs::write(&prev_base, b"tampered-artifact").unwrap();
    assert!(matches!(
        store.rollback(None),
        Err(VmError::VerificationFailed(_))
    ));
    assert_eq!(
        store.read_active().unwrap().unwrap().active,
        "gen-g4-3",
        "failed rollback must leave active.json untouched"
    );
    fs::write(&prev_base, orig_prev_base).unwrap();
    let rolled = store.rollback(None).unwrap();
    assert_eq!(rolled.active, "gen-g4-2");
    assert_eq!(rolled.previous.as_deref(), Some("gen-g4-3"));
    assert!(store.release_ref("vm-pinned-live").unwrap());

    // ---------------------------------------------------------------------
    // Part B: VmManager — single-writer home.img lock across cancelled boot
    //         & failed graceful shutdown, plus idle auto-shutdown with fstrim=true
    // ---------------------------------------------------------------------
    let fake = Arc::new(FakeVmBackend::new());
    let guest_fstrim_count = Arc::new(AtomicUsize::new(0));
    let guest_fstrim_cb = Arc::clone(&guest_fstrim_count);
    fake.set_guest_hook(Arc::new(move |_handle, guest_tr| {
        let counter = Arc::clone(&guest_fstrim_cb);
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

    let manager = Arc::new(
        VmManager::new(
            Arc::clone(&fake) as Arc<dyn VmBackend>,
            VmManagerConfig {
                default_idle_timeout: Duration::from_millis(40),
                shutdown_grace: Duration::from_millis(80),
                fstrim_on_idle_shutdown: true,
                ..VmManagerConfig::default()
            },
        )
        .with_image_store(Arc::clone(&store)),
    );

    let spec = sample_vm_spec(
        tmp.path(),
        "acct-g4-lock",
        "vm-g4-lock",
        "gen-g4-2",
        Duration::from_millis(40),
    );
    let contender = VmManager::new(Arc::new(FakeVmBackend::new()), VmManagerConfig::default());
    let mut contender_spec = spec.clone();
    contender_spec.account_key = "acct-g4-contender".into();
    contender_spec.vm_id = "vm-g4-contender".into();

    // 1. Cancelled boot retains home.img lock & image pin until termination is confirmed.
    fake.set_faults(FakeFaultConfig {
        ensure_delay: Some(Duration::from_millis(120)),
        ..FakeFaultConfig::default()
    });
    assert!(
        tokio::time::timeout(
            Duration::from_millis(30),
            manager.acquire_session(&spec, "cancelled-boot"),
        )
        .await
        .is_err()
    );
    assert!(matches!(
        contender
            .acquire_session(&contender_spec, "contend-cancelled-boot")
            .await,
        Err(VmError::LockConflict(_))
    ));
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get("vm-g4-lock")
            .map(String::as_str),
        Some("gen-g4-2")
    );
    for _ in 0..40 {
        if !fake.is_running("vm-g4-lock") && store.list_refs().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(!fake.is_running("vm-g4-lock"));
    assert!(
        fake.shutdown_records()
            .iter()
            .any(|r| r.vm_id == "vm-g4-lock" && r.forced)
    );

    // 2. Failed graceful shutdown + failed force_kill retains lock until termination succeeds!
    fake.set_faults(FakeFaultConfig::default());
    let lease = manager
        .acquire_session(&spec, "shutdown-fail")
        .await
        .unwrap();
    manager
        .release_session(&lease.account_key, &lease.session_id)
        .await;

    fake.set_faults(FakeFaultConfig {
        fail_shutdown_graceful: Some("graceful hung".into()),
        fail_force_kill: Some("kill EPERM".into()),
        ..FakeFaultConfig::default()
    });
    assert!(
        manager
            .shutdown_account(&spec.account_key, true)
            .await
            .is_err()
    );
    assert_eq!(manager.retained_unconfirmed_count(), 1);
    assert!(matches!(
        contender
            .acquire_session(&contender_spec, "contend-unconfirmed-shutdown")
            .await,
        Err(VmError::LockConflict(_))
    ));
    assert_eq!(
        store
            .list_refs()
            .unwrap()
            .get("vm-g4-lock")
            .map(String::as_str),
        Some("gen-g4-2")
    );

    // Once force_kill succeeds, termination is confirmed and both lock and ref release.
    fake.set_faults(FakeFaultConfig {
        fail_shutdown_graceful: Some("graceful hung".into()),
        fail_force_kill: None,
        ..FakeFaultConfig::default()
    });
    assert!(
        manager
            .shutdown_account(&spec.account_key, true)
            .await
            .unwrap()
    );
    assert_eq!(manager.retained_unconfirmed_count(), 0);
    assert!(store.list_refs().unwrap().is_empty());

    // 3. Idle auto-shutdown triggers fstrim: true cleanly and releases lock.
    fake.set_faults(FakeFaultConfig::default());
    let idle_lease = manager
        .acquire_session(&spec, "idle-fstrim-session")
        .await
        .unwrap();
    manager
        .release_session(&idle_lease.account_key, &idle_lease.session_id)
        .await;
    tokio::time::sleep(Duration::from_millis(65)).await;
    let reaped = manager.reap_idle_vms().await.unwrap();
    assert_eq!(reaped, vec![spec.account_key.clone()]);
    assert!(!fake.is_running("vm-g4-lock"));
    let last_rec = fake.shutdown_records().pop().expect("shutdown record");
    assert!(last_rec.fstrim && !last_rec.forced);
    for _ in 0..20 {
        if guest_fstrim_count.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        guest_fstrim_count.load(Ordering::SeqCst) >= 1,
        "guest must receive ControlMessage::Shutdown {{ fstrim: true }}"
    );

    // Lock was cleanly released after idle reap.
    let after_reap = contender
        .acquire_session(&contender_spec, "after-idle-reap")
        .await
        .unwrap();
    contender
        .release_session(&after_reap.account_key, &after_reap.session_id)
        .await;
    contender.shutdown_all(false).await.unwrap();

    // ---------------------------------------------------------------------
    // Part C: SessionMirror — JSONL initial-offset & monotonic SHA-256,
    //         truncated SQLite online backup rejection, & safe host import
    // ---------------------------------------------------------------------
    let mut mirror = SessionMirror::new(tmp.path().join("mirror-state"), "acct-g4-sync").unwrap();

    // Reject nonzero initial offset on missing JSONL file.
    let bad_init = MirrorChunk::from_raw_bytes(
        "acct-g4-sync",
        "claude",
        MirrorArtifactKind::JsonlRecord,
        "proj/missing.jsonl",
        1,
        16,
        None,
        b"{\"turn\":1}\n",
        false,
    );
    assert!(matches!(
        mirror.apply_chunk(&bad_init),
        Err(VmError::SessionSync(_))
    ));
    assert!(
        !mirror
            .mirror_root()
            .join("claude/proj/missing.jsonl")
            .exists()
    );

    // Monotonic advance on valid offset + SHA-256 (and bad SHA-256 rejected).
    let rec1 = b"{\"turn\":1,\"msg\":\"alpha\"}\n";
    let rec2 = b"{\"turn\":2,\"msg\":\"beta\"}\n";
    let ack1 = mirror
        .apply_chunk(&MirrorChunk::from_raw_bytes(
            "acct-g4-sync",
            "claude",
            MirrorArtifactKind::JsonlRecord,
            "proj/session.jsonl",
            1,
            0,
            None,
            rec1,
            false,
        ))
        .unwrap();
    assert_eq!(ack1.offset, rec1.len() as u64);

    let mut bad_sha = MirrorChunk::from_raw_bytes(
        "acct-g4-sync",
        "claude",
        MirrorArtifactKind::JsonlRecord,
        "proj/session.jsonl",
        1,
        rec1.len() as u64,
        None,
        rec2,
        true,
    );
    bad_sha.sha256_hex = "0".repeat(64);
    assert!(matches!(
        mirror.apply_chunk(&bad_sha),
        Err(VmError::VerificationFailed(_))
    ));

    let ack2 = mirror
        .apply_chunk(&MirrorChunk::from_raw_bytes(
            "acct-g4-sync",
            "claude",
            MirrorArtifactKind::JsonlRecord,
            "proj/session.jsonl",
            1,
            rec1.len() as u64,
            None,
            rec2,
            true,
        ))
        .unwrap();
    assert_eq!(ack2.offset, (rec1.len() + rec2.len()) as u64);
    let mut expected_jsonl = rec1.to_vec();
    expected_jsonl.extend_from_slice(rec2);
    assert_eq!(fs::read(&ack2.target_path).unwrap(), expected_jsonl);

    // Reject truncated SQLite online backup snapshot (never commits partial DB file).
    let trunc_c1 = MirrorChunk::from_raw_bytes(
        "acct-g4-sync",
        "agy",
        MirrorArtifactKind::SqliteBackupChunk,
        "state.db",
        1,
        0,
        Some(128),
        b"SQLite format 3\0header-bytes-",
        false,
    );
    let trunc_ack1 = mirror.apply_chunk(&trunc_c1).unwrap();
    assert!(!trunc_ack1.durable);
    assert!(!trunc_ack1.target_path.exists());

    let trunc_c2 = MirrorChunk::from_raw_bytes(
        "acct-g4-sync",
        "agy",
        MirrorArtifactKind::SqliteBackupChunk,
        "state.db",
        1,
        29,
        None, // total written 39 != declared 128 -> truncated!
        b"0123456789",
        true,
    );
    assert!(matches!(
        mirror.apply_chunk(&trunc_c2),
        Err(VmError::VerificationFailed(_))
    ));
    assert!(!mirror.mirror_root().join("agy/state.db").exists());

    // Reject live SQLite sidecar (-wal) directly.
    assert!(matches!(
        mirror.apply_chunk(&MirrorChunk::from_raw_bytes(
            "acct-g4-sync",
            "agy",
            MirrorArtifactKind::SqliteBackupChunk,
            "state.db-wal",
            1,
            0,
            Some(4),
            b"wald",
            true,
        )),
        Err(VmError::SessionSync(_))
    ));

    // Real live WAL-mode SQLite DB -> rusqlite::backup::Backup (Online Backup API) ->
    // multi-chunk SessionMirror::apply_chunk -> reopen mirrored DB -> PRAGMA integrity_check == "ok"
    // and exact row-for-row match!
    let live_db_path = tmp.path().join("live-guest-state.db");
    let live_conn = Connection::open(&live_db_path).expect("create live SQLite DB");
    let journal_mode: String = live_conn
        .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
        .expect("enable WAL journal mode");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    live_conn
        .execute_batch(
            "CREATE TABLE sessions (
                id INTEGER PRIMARY KEY,
                session_key TEXT NOT NULL,
                payload TEXT NOT NULL,
                turn_count INTEGER NOT NULL
            );",
        )
        .expect("create sessions table");

    let mut expected_rows: Vec<(i64, String, String, i64)> = Vec::new();
    for i in 1..=24i64 {
        let key = format!("sess-wal-{i:03}");
        let payload = format!("verified-wal-payload-{i}-{}", "x".repeat(128));
        let turns = i * 3;
        live_conn
            .execute(
                "INSERT INTO sessions (id, session_key, payload, turn_count) VALUES (?1, ?2, ?3, ?4)",
                params![i, &key, &payload, turns],
            )
            .expect("insert live WAL row");
        expected_rows.push((i, key, payload, turns));
    }
    assert!(
        tmp.path().join("live-guest-state.db-wal").exists(),
        "live WAL-mode DB must have an active -wal sidecar while connection stays open"
    );

    // Take an online backup snapshot via `rusqlite::backup::Backup` while `live_conn` stays open.
    let backup_snapshot_path = tmp.path().join("online-backup-snapshot.db");
    {
        let src_ro = Connection::open_with_flags(
            &live_db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .expect("open live WAL DB read-only for online backup");
        let mut dst_conn =
            Connection::open(&backup_snapshot_path).expect("open online backup destination");
        let backup = Backup::new(&src_ro, &mut dst_conn).expect("init rusqlite::backup::Backup");
        backup
            .run_to_completion(4, Duration::ZERO, None)
            .expect("complete rusqlite online backup");
    }

    let snapshot_bytes = fs::read(&backup_snapshot_path).expect("read online backup snapshot");
    assert!(
        snapshot_bytes.len() > 4096,
        "online backup snapshot must span multiple chunks, got {} bytes",
        snapshot_bytes.len()
    );

    // Stream backup chunks through SessionMirror::apply_chunk and verify atomic publication on EOF.
    let total_snapshot_bytes = snapshot_bytes.len() as u64;
    let chunk_size = 2048usize;
    let mut offset = 0usize;
    let mut chunks_sent = 0usize;
    let mut final_ack = None;
    while offset < snapshot_bytes.len() {
        let end = (offset + chunk_size).min(snapshot_bytes.len());
        let eof = end == snapshot_bytes.len();
        let chunk = MirrorChunk::from_raw_bytes(
            "acct-g4-sync",
            "agy",
            MirrorArtifactKind::SqliteBackupChunk,
            "state.db",
            2,
            offset as u64,
            Some(total_snapshot_bytes),
            &snapshot_bytes[offset..end],
            eof,
        );
        let ack = mirror
            .apply_chunk(&chunk)
            .expect("apply SQLite online backup chunk");
        chunks_sent += 1;
        if eof {
            assert!(ack.durable, "final EOF backup chunk must publish durably");
            assert_eq!(ack.offset, total_snapshot_bytes);
            final_ack = Some(ack);
        } else {
            assert!(
                !ack.durable,
                "intermediate backup chunk must remain staged and non-durable"
            );
            assert!(
                !ack.target_path.exists(),
                "target DB path must not exist before atomic EOF commit"
            );
        }
        offset = end;
    }
    assert!(chunks_sent >= 3, "expected multi-chunk backup stream");
    let mirrored_db_path = final_ack.expect("final SQLite backup ack").target_path;
    assert_eq!(fs::read(&mirrored_db_path).unwrap(), snapshot_bytes);
    assert!(!mirrored_db_path.with_file_name("state.db-wal").exists());
    assert!(!mirrored_db_path.with_file_name("state.db-shm").exists());

    // Reopen published mirrored SQLite DB, verify PRAGMA integrity_check == "ok" and every row!
    let mirrored_conn =
        Connection::open(&mirrored_db_path).expect("reopen published mirrored SQLite DB");
    let integrity_rows: Vec<String> = {
        let mut stmt = mirrored_conn
            .prepare("PRAGMA integrity_check;")
            .expect("prepare PRAGMA integrity_check");
        stmt.query_map([], |row| row.get::<_, String>(0))
            .expect("run PRAGMA integrity_check")
            .map(|r| r.expect("integrity_check row"))
            .collect()
    };
    assert_eq!(
        integrity_rows,
        vec!["ok".to_string()],
        "mirrored SQLite DB must pass PRAGMA integrity_check == \"ok\""
    );

    let actual_rows: Vec<(i64, String, String, i64)> = {
        let mut stmt = mirrored_conn
            .prepare("SELECT id, session_key, payload, turn_count FROM sessions ORDER BY id ASC")
            .expect("prepare SELECT sessions");
        stmt.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .expect("query mirrored sessions")
        .map(|r| r.expect("mirrored session row"))
        .collect()
    };
    assert_eq!(
        actual_rows, expected_rows,
        "every exact row in mirrored SQLite DB must match the live WAL source DB"
    );
    drop(mirrored_conn);
    drop(live_conn);

    // import_host_session_safe rewrites ONLY structured path fields, leaving original byte-identical!
    let host_ws = tmp.path().join("Users/dev/project-x");
    let src_host = tmp.path().join("host-original.jsonl");
    let dst_guest = tmp.path().join("guest-copy.jsonl");
    let original_text = format!(
        "{{\"cwd\":\"{}\",\"projectPath\":\"{}/crates/core\",\"prompt\":\"preserve literal {} path\"}}\n",
        host_ws.display(),
        host_ws.display(),
        host_ws.display()
    );
    fs::write(&src_host, &original_text).unwrap();
    let orig_bytes = fs::read(&src_host).unwrap();
    let orig_sha = sha256_hex(&orig_bytes);

    let store_spec = SessionStoreSpec {
        kind: SessionStoreKind::Jsonl,
        persistence: berth::agent_adapter::SessionPersistenceMode::HostAuthoritativePhantom,
        guest_root_relpath: ".claude/projects",
        path_rewrite_json_keys: &["cwd", "projectPath", "workspace"],
        nested_workspace_paths: &[],
        strip_record_types: &["session-owner"],
        same_sid_max_bytes: berth::agent_adapter::DEFAULT_SAME_SID_MAX_BYTES,
    };
    assert!(
        import_host_session_safe(&src_host, &src_host, &host_ws, "/workspace", &store_spec)
            .is_err()
    );

    let import_report =
        import_host_session_safe(&src_host, &dst_guest, &host_ws, "/workspace", &store_spec)
            .expect("safe host session import");
    assert_eq!(import_report.records_processed, 1);
    assert_eq!(import_report.fields_rewritten, 2);
    assert_eq!(import_report.source_sha256, orig_sha);
    assert_eq!(
        fs::read(&src_host).unwrap(),
        orig_bytes,
        "original host session file MUST remain byte-identical"
    );

    let rewritten: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&dst_guest).unwrap().trim()).unwrap();
    assert_eq!(rewritten["cwd"], "/workspace");
    assert_eq!(rewritten["projectPath"], "/workspace/crates/core");
    assert!(
        rewritten["prompt"]
            .as_str()
            .unwrap()
            .contains(&host_ws.display().to_string()),
        "unstructured prompt text must not be mutated"
    );
}

// =========================================================================
// GATE 5: StreamMux Fairness, Exec Recursion Guard & 5th-Agent Extensibility
// =========================================================================

const GATE5_FIFTH_SPEC: AgentSpec = AgentSpec {
    id: "gemini",
    aliases: &["gem"],
    display_name: "Gemini Dynamic 5th Agent",
    binary_name: "gemini",
    platform: "google",
    layer2_binary_relpath: "bin/gemini",
    supports_stream_json: true,
};

const GATE5_FIFTH_ASSETS: WorkflowAssetSpec = WorkflowAssetSpec {
    ai_dir: ".gemini",
    allowed_readonly_relpaths: &["GEMINI.md"],
    forbidden_secret_names: DEFAULT_FORBIDDEN_SECRET_NAMES,
    hooks_require_explicit_approval: false,
};

const GATE5_FIFTH_STORE: SessionStoreSpec = SessionStoreSpec {
    kind: SessionStoreKind::Jsonl,
    persistence: berth::agent_adapter::SessionPersistenceMode::HostAuthoritativePhantom,
    guest_root_relpath: ".gemini/sessions",
    path_rewrite_json_keys: &["cwd"],
    nested_workspace_paths: &[],
    strip_record_types: &[],
    same_sid_max_bytes: berth::agent_adapter::DEFAULT_SAME_SID_MAX_BYTES,
};

struct Gate5FifthAdapter;

impl AgentAdapter for Gate5FifthAdapter {
    fn spec(&self) -> &'static AgentSpec {
        &GATE5_FIFTH_SPEC
    }

    fn gateway_binding(&self, ctx: &GatewayContext) -> GatewayBinding {
        let mut set_env = base_gateway_env(ctx);
        set_env.insert("GEMINI_API_BASE".into(), ctx.normalized_base_url().into());
        set_env.insert("GEMINI_API_KEY".into(), ctx.session_token.clone());
        let unset_env = compute_unset_env(&set_env);
        GatewayBinding {
            set_env,
            unset_env,
            config_patches: Vec::new(),
            subprocess_scrub_keys: vec!["GEMINI_API_KEY".into()],
        }
    }

    fn prompt_injection(&self) -> PromptInjection {
        PromptInjection {
            cli_args: vec!["--system-file".into(), "/run/sys-state/prompt.txt".into()],
            guest_files: vec![GuestConfigFile::replace(
                "/run/sys-state/prompt.txt",
                NEUTRAL_WORKSTATION_PROMPT,
                0o644,
            )],
        }
    }

    fn build_exec_plan(&self, req: &ExecRequest) -> ExecPlan {
        ExecPlan {
            argv: vec!["gemini".into(), "exec".into()],
            stdin_payload: Some(req.prompt.clone()),
            extra_env: BTreeMap::new(),
            read_only_workspace: req.mode.read_only_workspace(),
            workstation_enabled: req.mode.workstation_enabled(),
        }
    }

    fn parse_exec_output(&self, stdout: &str, _stderr: &str, exit_code: i32) -> ExecResult {
        ExecResult {
            agent: "gemini".into(),
            session_id: Some("gem-sess-05".into()),
            answer: format!("fifth-parsed:{}", stdout.trim()),
            exit_code,
            usage: None,
            raw_events: Vec::new(),
            stderr: None,
        }
    }

    fn workflow_assets(&self) -> WorkflowAssetSpec {
        GATE5_FIFTH_ASSETS
    }

    fn session_store(&self) -> SessionStoreSpec {
        GATE5_FIFTH_STORE
    }
}

type CapturedDepths = Arc<Mutex<Vec<(u32, Option<String>)>>>;

struct Gate5RecordingDriver {
    delay: Duration,
    active: Arc<AtomicUsize>,
    max_concurrent: Arc<AtomicUsize>,
    barrier: Option<Arc<Barrier>>,
    captured_depths: CapturedDepths,
}

impl ExecSessionDriver for Gate5RecordingDriver {
    fn run_exec<'a>(
        &'a self,
        _lease: &'a VmSessionLease,
        invocation: &'a CompiledExecInvocation,
        _timeout: Duration,
    ) -> DriverFuture<'a, Result<RawExecOutput, VmError>> {
        Box::pin(async move {
            // Host recursion depth & BERTH_* vars must NEVER enter guest_env!
            assert!(!invocation.guest_env.contains_key(HOST_CALL_DEPTH_ENV));
            for key in invocation.guest_env.keys() {
                assert!(!is_forbidden_berth_env_key(key));
            }
            self.captured_depths.lock().unwrap().push((
                invocation.next_host_call_depth,
                invocation.host_child_env.get(HOST_CALL_DEPTH_ENV).cloned(),
            ));

            let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent.fetch_max(cur, Ordering::SeqCst);

            if let Some(ref b) = self.barrier {
                b.wait().await;
            }
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.active.fetch_sub(1, Ordering::SeqCst);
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
async fn gate5_mux_fairness_exec_recursion_and_5th_agent_extensibility() {
    // ---------------------------------------------------------------------
    // Part A: StreamMux — mismatched windows (32 KiB vs 8 KiB) both ways,
    //         sustained 3-tier non-starvation, & receiver drop -> StreamCancelled
    // ---------------------------------------------------------------------
    {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let client_cfg = MuxConfig {
            role: MuxRole::Client,
            stream_window_bytes: 32 * 1024,
            max_open_streams: 16,
            bulk_chunk_bytes: 4 * 1024,
            close_drain_timeout: Duration::from_millis(200),
        };
        let server_cfg = MuxConfig {
            role: MuxRole::Server,
            stream_window_bytes: 8 * 1024,
            max_open_streams: 16,
            bulk_chunk_bytes: 2 * 1024,
            close_drain_timeout: Duration::from_millis(200),
        };
        let client = Arc::new(StreamMux::with_config(a, client_cfg));
        let server = Arc::new(StreamMux::with_config(b, server_cfg));

        let xfer_len = 64 * 1024usize;
        let payload_c2s: Vec<u8> = (0..xfer_len).map(|i| (i % 251) as u8).collect();
        let payload_s2c: Vec<u8> = (0..xfer_len).map(|i| ((i * 7 + 5) % 251) as u8).collect();

        // 1. Mismatched window negotiation (32 KiB vs 8 KiB) — client-opened AND server-opened!
        for client_opens in [true, false] {
            let (c_stream, s_stream) = if client_opens {
                let c = client.open_stream(ChannelKind::Exec).await.unwrap();
                let s = server.accept_stream().await.unwrap();
                (c, s)
            } else {
                let s = server
                    .open_stream(ChannelKind::WorkstationStream)
                    .await
                    .unwrap();
                let c = client.accept_stream().await.unwrap();
                (c, s)
            };

            let (c_r, c_w) = c_stream.split();
            let (s_r, s_w) = s_stream.split();
            let tx_c = payload_c2s.clone();
            let tx_s = payload_s2c.clone();

            let t_cw = tokio::spawn(async move {
                c_w.send(tx_c).await.unwrap();
                c_w.finish().await.unwrap();
            });
            let t_sw = tokio::spawn(async move {
                s_w.send(tx_s).await.unwrap();
                s_w.finish().await.unwrap();
            });
            let t_cr = tokio::spawn(async move {
                let mut out = Vec::with_capacity(xfer_len);
                while let Some(chunk) = c_r.recv().await.unwrap() {
                    out.extend_from_slice(&chunk);
                }
                out
            });
            let t_sr = tokio::spawn(async move {
                let mut out = Vec::with_capacity(xfer_len);
                while let Some(chunk) = s_r.recv().await.unwrap() {
                    out.extend_from_slice(&chunk);
                }
                out
            });

            tokio::time::timeout(Duration::from_secs(4), async {
                t_cw.await.unwrap();
                t_sw.await.unwrap();
                assert_eq!(t_cr.await.unwrap(), payload_s2c);
                assert_eq!(t_sr.await.unwrap(), payload_c2s);
            })
            .await
            .expect("mismatched window bidirectional transfer timed out");
        }

        // Atomic send_message honors asymmetric peer windows (client->server >8KiB fails; server->client 16KiB ok).
        let c_msg = client.open_stream(ChannelKind::Control).await.unwrap();
        let s_msg = server.accept_stream().await.unwrap();
        assert!(matches!(
            c_msg.send_message(vec![0xAA; 16 * 1024]).await,
            Err(ProtocolError::FlowControlViolation { .. })
        ));
        let large_s2c = Bytes::from(vec![0x55; 16 * 1024]);
        s_msg.send_message(large_s2c.clone()).await.unwrap();
        assert_eq!(c_msg.recv().await.unwrap(), Some(large_s2c));
        c_msg.finish().await.unwrap();
        s_msg.finish().await.unwrap();
        assert_eq!(c_msg.recv().await.unwrap(), None);
        assert_eq!(s_msg.recv().await.unwrap(), None);
        drop((c_msg, s_msg));

        // 2. Sustained 3-tier (High / Normal / Bulk) non-starvation!
        let srv_ref = Arc::clone(&server);
        let server_3tier = tokio::spawn(async move {
            let mut handles = Vec::new();
            for _ in 0..4 {
                let s = srv_ref.accept_stream().await.unwrap();
                handles.push(tokio::spawn(async move {
                    match s.channel() {
                        ChannelKind::Control => {
                            let mut count = 0usize;
                            while let Some(env) = s.recv_control().await.unwrap() {
                                let ack = ControlEnvelope::new(
                                    env.id,
                                    ControlMessage::BarrierAck {
                                        session_id: "g5".into(),
                                        seq: env.id,
                                    },
                                );
                                s.send_control(&ack).await.unwrap();
                                count += 1;
                            }
                            s.finish().await.unwrap();
                            (ChannelKind::Control, count)
                        }
                        ch => {
                            let mut bytes = 0usize;
                            while let Some(chunk) = s.recv().await.unwrap() {
                                bytes += chunk.len();
                            }
                            s.finish().await.unwrap();
                            (ch, bytes)
                        }
                    }
                }));
            }
            let mut totals = HashMap::new();
            for h in handles {
                let (ch, val) = h.await.unwrap();
                totals.insert(ch, val);
            }
            totals
        });

        let ctrl_s = client.open_stream(ChannelKind::Control).await.unwrap();
        let high_s = client.open_stream(ChannelKind::Pty).await.unwrap();
        let normal_s = client.open_stream(ChannelKind::Exec).await.unwrap();
        let bulk_s = client
            .open_stream(ChannelKind::WorkstationStream)
            .await
            .unwrap();

        let t_ctrl = tokio::spawn(async move {
            let mut max_rtt = Duration::ZERO;
            for seq in 1..=24u64 {
                let st = Instant::now();
                ctrl_s
                    .send_control(&ControlEnvelope::new(
                        seq,
                        ControlMessage::WorkstationBarrier {
                            session_id: "g5".into(),
                            phase: BarrierPhase::PreDrain,
                            changed_paths: vec![],
                            overflow_subtree: None,
                        },
                    ))
                    .await
                    .unwrap();
                let resp = ctrl_s.recv_control().await.unwrap().unwrap();
                assert_eq!(resp.id, seq);
                max_rtt = max_rtt.max(st.elapsed());
            }
            ctrl_s.finish().await.unwrap();
            assert_eq!(ctrl_s.recv().await.unwrap(), None);
            max_rtt
        });
        let t_high = tokio::spawn(async move {
            for _ in 0..48 {
                high_s.send(vec![1u8; 512]).await.unwrap();
            }
            high_s.finish().await.unwrap();
            assert_eq!(high_s.recv().await.unwrap(), None);
        });
        let t_normal = tokio::spawn(async move {
            for _ in 0..48 {
                normal_s.send(vec![2u8; 1024]).await.unwrap();
            }
            normal_s.finish().await.unwrap();
            assert_eq!(normal_s.recv().await.unwrap(), None);
        });
        let t_bulk = tokio::spawn(async move {
            for _ in 0..64 {
                bulk_s.send(vec![3u8; 4096]).await.unwrap();
            }
            bulk_s.finish().await.unwrap();
            assert_eq!(bulk_s.recv().await.unwrap(), None);
        });

        let (ctrl_max_rtt, totals) = tokio::time::timeout(Duration::from_secs(4), async {
            let rtt = t_ctrl.await.unwrap();
            t_high.await.unwrap();
            t_normal.await.unwrap();
            t_bulk.await.unwrap();
            (rtt, server_3tier.await.unwrap())
        })
        .await
        .expect("3-tier transfer must complete without starvation");

        assert!(
            ctrl_max_rtt < Duration::from_millis(500),
            "High-priority Control RTT starved under Bulk load: {ctrl_max_rtt:?}"
        );
        assert_eq!(totals.get(&ChannelKind::Control), Some(&24));
        assert_eq!(totals.get(&ChannelKind::Pty), Some(&(48 * 512)));
        assert_eq!(totals.get(&ChannelKind::Exec), Some(&(48 * 1024)));
        assert_eq!(
            totals.get(&ChannelKind::WorkstationStream),
            Some(&(64 * 4096))
        );
        let cm = client.metrics();
        assert!(cm.high_priority_frames_sent >= 48 + 24);
        assert!(cm.normal_priority_frames_sent >= 48);
        assert!(cm.bulk_priority_frames_sent >= 64);

        // 3. Receiver drop immediately unblocks flow-controlled sender via StreamCancelled!
        let blocked_stream = client
            .open_stream(ChannelKind::WorkstationStream)
            .await
            .unwrap();
        let blocked_id = blocked_stream.id();
        let receiver_stream = server.accept_stream().await.unwrap();
        assert_eq!(receiver_stream.id(), blocked_id);

        let sender_task =
            tokio::spawn(async move { blocked_stream.send(vec![0x99u8; 32 * 1024]).await });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !sender_task.is_finished(),
            "sender must be blocked on 8 KiB peer window before receiver drops"
        );

        let drop_started = Instant::now();
        drop(receiver_stream);

        let send_res = tokio::time::timeout(Duration::from_millis(250), sender_task)
            .await
            .expect("receiver drop must immediately unblock flow-controlled sender")
            .expect("sender task panicked");
        assert!(
            matches!(send_res, Err(ProtocolError::StreamCancelled(id)) if id == blocked_id),
            "expected StreamCancelled({blocked_id}), got {send_res:?}"
        );
        assert!(drop_started.elapsed() < Duration::from_millis(250));
        assert_eq!(client.metrics().flow_control_violations, 0);
        assert_eq!(server.metrics().flow_control_violations, 0);

        client.close().await;
        server.close().await;
    }

    // ---------------------------------------------------------------------
    // Part A.2: Sustained simultaneous 3-tier fairness under wire backpressure
    //           (High=Pty, Normal=Exec, Bulk=WorkstationStream all continuously
    //           populated at the same time; every tier makes bounded progress
    //           in every observation epoch while competing queues remain busy!)
    // ---------------------------------------------------------------------
    {
        const PAYLOAD_BYTES: usize = 512;
        const WIRE_FRAME_BYTES: usize = 24 + PAYLOAD_BYTES;
        const EPOCHS: usize = 4;
        const FRAMES_PER_EPOCH: usize = 60;

        static HIGH_FRAME: [u8; PAYLOAD_BYTES] = [0x11; PAYLOAD_BYTES];
        static NORMAL_FRAME: [u8; PAYLOAD_BYTES] = [0x22; PAYLOAD_BYTES];
        static BULK_FRAME: [u8; PAYLOAD_BYTES] = [0x33; PAYLOAD_BYTES];

        let (raw_client_io, raw_server_io) = tokio::io::duplex(64 * 1024);
        let budget_ctrl = WriteBudgetControl::new_unlimited();
        let gated_client_io = BudgetedWriteStream {
            inner: raw_client_io,
            ctrl: Arc::clone(&budget_ctrl),
        };

        let fair_cfg = MuxConfig {
            role: MuxRole::Client,
            stream_window_bytes: 32 * 1024,
            max_open_streams: 16,
            bulk_chunk_bytes: PAYLOAD_BYTES,
            close_drain_timeout: Duration::from_millis(200),
        };
        let client = Arc::new(StreamMux::with_config(gated_client_io, fair_cfg));
        let server = Arc::new(StreamMux::with_config(
            raw_server_io,
            MuxConfig {
                role: MuxRole::Server,
                ..fair_cfg
            },
        ));

        let high_s = client.open_stream(ChannelKind::Pty).await.unwrap();
        let normal_s = client.open_stream(ChannelKind::Exec).await.unwrap();
        let bulk_s = client
            .open_stream(ChannelKind::WorkstationStream)
            .await
            .unwrap();

        let mut srv_high = None;
        let mut srv_normal = None;
        let mut srv_bulk = None;
        for _ in 0..3 {
            let s = server.accept_stream().await.unwrap();
            match s.channel() {
                ChannelKind::Pty => srv_high = Some(s),
                ChannelKind::Exec => srv_normal = Some(s),
                ChannelKind::WorkstationStream => srv_bulk = Some(s),
                other => panic!("unexpected channel {other:?}"),
            }
        }
        let srv_high = srv_high.unwrap();
        let srv_normal = srv_normal.unwrap();
        let srv_bulk = srv_bulk.unwrap();

        // Warm-up 1 frame per stream so OPEN_ACK / peer_window_capacity are fully established
        // on all 3 streams before applying wire-level backpressure.
        high_s.send(Bytes::from_static(&HIGH_FRAME)).await.unwrap();
        normal_s
            .send(Bytes::from_static(&NORMAL_FRAME))
            .await
            .unwrap();
        bulk_s.send(Bytes::from_static(&BULK_FRAME)).await.unwrap();
        assert_eq!(srv_high.recv().await.unwrap().unwrap().len(), PAYLOAD_BYTES);
        assert_eq!(
            srv_normal.recv().await.unwrap().unwrap().len(),
            PAYLOAD_BYTES
        );
        assert_eq!(srv_bulk.recv().await.unwrap().unwrap().len(), PAYLOAD_BYTES);

        // Engage wire-level backpressure on client -> server BEFORE launching continuous producers
        // so all 3 tier queues pack simultaneously inside StreamMux's OutboundScheduler.
        budget_ctrl.pause();

        let stop = Arc::new(AtomicBool::new(false));
        let enq_high = Arc::new(AtomicUsize::new(0));
        let enq_normal = Arc::new(AtomicUsize::new(0));
        let enq_bulk = Arc::new(AtomicUsize::new(0));
        let rx_high_bytes = Arc::new(AtomicUsize::new(0));
        let rx_normal_bytes = Arc::new(AtomicUsize::new(0));
        let rx_bulk_bytes = Arc::new(AtomicUsize::new(0));

        let spawn_reader = |stream: MuxStream, counter: Arc<AtomicUsize>| {
            tokio::spawn(async move {
                while let Some(chunk) = stream.recv().await.unwrap() {
                    counter.fetch_add(chunk.len(), Ordering::Release);
                }
                stream.finish().await.unwrap();
            })
        };
        let r_high = spawn_reader(srv_high, Arc::clone(&rx_high_bytes));
        let r_normal = spawn_reader(srv_normal, Arc::clone(&rx_normal_bytes));
        let r_bulk = spawn_reader(srv_bulk, Arc::clone(&rx_bulk_bytes));

        let spawn_producer = |stream: MuxStream,
                              payload: &'static [u8],
                              enq: Arc<AtomicUsize>,
                              stop_flag: Arc<AtomicBool>| {
            tokio::spawn(async move {
                while !stop_flag.load(Ordering::Acquire) {
                    stream.send(Bytes::from_static(payload)).await.unwrap();
                    enq.fetch_add(1, Ordering::Release);
                }
                stream.finish().await.unwrap();
                assert_eq!(stream.recv().await.unwrap(), None);
            })
        };
        let p_high = spawn_producer(
            high_s,
            &HIGH_FRAME,
            Arc::clone(&enq_high),
            Arc::clone(&stop),
        );
        let p_normal = spawn_producer(
            normal_s,
            &NORMAL_FRAME,
            Arc::clone(&enq_normal),
            Arc::clone(&stop),
        );
        let p_bulk = spawn_producer(
            bulk_s,
            &BULK_FRAME,
            Arc::clone(&enq_bulk),
            Arc::clone(&stop),
        );

        // Wait until ALL 3 tiers have simultaneously saturated their outbound queues under backpressure.
        tokio::time::timeout(Duration::from_secs(3), async {
            while enq_high.load(Ordering::Acquire) < 60
                || enq_normal.load(Ordering::Acquire) < 60
                || enq_bulk.load(Ordering::Acquire) < 60
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all 3 tiers must saturate simultaneously under wire backpressure");

        // Run 4 consecutive epochs while ALL 3 producers remain live & continuously backpressured.
        for epoch in 0..EPOCHS {
            let h0 = rx_high_bytes.load(Ordering::Acquire) / PAYLOAD_BYTES;
            let n0 = rx_normal_bytes.load(Ordering::Acquire) / PAYLOAD_BYTES;
            let b0 = rx_bulk_bytes.load(Ordering::Acquire) / PAYLOAD_BYTES;

            for _ in 0..FRAMES_PER_EPOCH {
                // Ensure all 3 competing queues remain non-empty before each wire scheduling step.
                tokio::time::timeout(Duration::from_secs(2), async {
                    loop {
                        let rh = rx_high_bytes.load(Ordering::Acquire) / PAYLOAD_BYTES;
                        let rn = rx_normal_bytes.load(Ordering::Acquire) / PAYLOAD_BYTES;
                        let rb = rx_bulk_bytes.load(Ordering::Acquire) / PAYLOAD_BYTES;
                        if enq_high.load(Ordering::Acquire) >= rh + 16
                            && enq_normal.load(Ordering::Acquire) >= rn + 16
                            && enq_bulk.load(Ordering::Acquire) >= rb + 16
                        {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("all 3 queues must stay continuously populated during fairness test");

                let target = budget_ctrl.total_written() + WIRE_FRAME_BYTES;
                budget_ctrl.grant(WIRE_FRAME_BYTES);
                tokio::time::timeout(
                    Duration::from_secs(2),
                    budget_ctrl.wait_written_at_least(target),
                )
                .await
                .expect("backpressured wire must advance one frame");
                tokio::task::yield_now().await;
            }

            tokio::time::timeout(Duration::from_secs(2), async {
                while (rx_high_bytes.load(Ordering::Acquire)
                    + rx_normal_bytes.load(Ordering::Acquire)
                    + rx_bulk_bytes.load(Ordering::Acquire))
                    / PAYLOAD_BYTES
                    < h0 + n0 + b0 + FRAMES_PER_EPOCH
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("server must receive all frames transmitted in epoch");

            let h1 = rx_high_bytes.load(Ordering::Acquire) / PAYLOAD_BYTES;
            let n1 = rx_normal_bytes.load(Ordering::Acquire) / PAYLOAD_BYTES;
            let b1 = rx_bulk_bytes.load(Ordering::Acquire) / PAYLOAD_BYTES;
            let eh = enq_high.load(Ordering::Acquire);
            let en = enq_normal.load(Ordering::Acquire);
            let eb = enq_bulk.load(Ordering::Acquire);

            assert!(
                !p_high.is_finished() && !p_normal.is_finished() && !p_bulk.is_finished(),
                "epoch {epoch}: all 3 producers must still be continuously running"
            );
            assert!(
                eh >= h1 + 8 && en >= n1 + 8 && eb >= b1 + 8,
                "epoch {epoch}: competing queues must remain actively backpressured (eh={eh}/h1={h1}, en={en}/n1={n1}, eb={eb}/b1={b1})"
            );

            let dh = h1 - h0;
            let dn = n1 - n0;
            let db = b1 - b0;
            assert!(
                dh >= 20,
                "epoch {epoch}: High (Pty) tier lacked bounded progress: dh={dh}, dn={dn}, db={db}"
            );
            assert!(
                dn >= 6,
                "epoch {epoch}: Normal (Exec) tier starved under High load: dh={dh}, dn={dn}, db={db}"
            );
            assert!(
                db >= 2,
                "epoch {epoch}: Bulk (WorkstationStream) tier starved under High+Normal load: dh={dh}, dn={dn}, db={db}"
            );
            assert!(
                dh > dn && dn > db,
                "epoch {epoch}: expected strict priority weighting High > Normal > Bulk > 0, got dh={dh}, dn={dn}, db={db}"
            );
        }

        // Release backpressure, stop producers, and verify clean shutdown with zero violations.
        stop.store(true, Ordering::Release);
        budget_ctrl.set_unlimited();
        tokio::time::timeout(Duration::from_secs(5), async {
            p_high.await.unwrap();
            p_normal.await.unwrap();
            p_bulk.await.unwrap();
            r_high.await.unwrap();
            r_normal.await.unwrap();
            r_bulk.await.unwrap();
        })
        .await
        .expect("sustained 3-tier fairness producers and readers must drain cleanly");

        assert_eq!(client.metrics().flow_control_violations, 0);
        assert_eq!(server.metrics().flow_control_violations, 0);
        client.close().await;
        server.close().await;
    }

    // ---------------------------------------------------------------------
    // Part B: ExecOrchestrator — recursion depth 0->1->2 allowed & 3 rejected,
    //         same-account timeout serialization, cross-account parallelism,
    //         EOF-without-SessionExited error, & dynamic 5th AgentAdapter!
    // ---------------------------------------------------------------------
    let tmp = TempDir::new().expect("tempdir");

    // 1. Host recursion depth 0 -> 1 -> 2 allowed, 3 rejected fail-closed.
    assert_eq!(validate_host_call_depth(0).unwrap(), 1);
    assert_eq!(validate_host_call_depth(1).unwrap(), 2);
    assert_eq!(validate_host_call_depth(2).unwrap(), 3);
    assert!(matches!(
        validate_host_call_depth(3),
        Err(VmError::RecursionLimitExceeded { depth: 3, max: 2 })
    ));

    // Register dynamic 5th AgentAdapter ("gemini" / alias "gem") with ZERO edits to ExecOrchestrator!
    let mut reg = AgentRegistry::builtin();
    reg.register(Arc::new(Gate5FifthAdapter))
        .expect("register dynamic 5th adapter");
    let registry = Arc::new(reg);

    // 2. End-to-end execution of dynamic 5th agent through real GuestTransportExecDriver + FakeVmBackend.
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
            let env_msg = ctrl.recv_control().await.unwrap().unwrap();
            let (sid, agent, env) = match env_msg.payload {
                ControlMessage::StartSession {
                    session_id,
                    agent,
                    env,
                    ..
                } => (session_id, agent, env),
                other => panic!("expected StartSession, got {other:?}"),
            };
            assert_eq!(agent, "gemini");
            assert!(
                !env.contains_key(HOST_CALL_DEPTH_ENV),
                "_BERTH_HOST_CALL_DEPTH must NEVER enter guest env"
            );
            for k in env.keys() {
                assert!(!is_forbidden_berth_env_key(k));
            }
            ctrl.send_control(&ControlEnvelope::new(
                env_msg.id,
                ControlMessage::SessionStarted {
                    session_id: sid.clone(),
                    pid: 104,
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
            assert_eq!(bind_val["session_id"].as_str(), Some(sid.as_str()));
            let stdin_data = exec.recv().await.unwrap().unwrap_or_default();
            exec.send(Bytes::from(format!(
                "guest-5th:{}",
                String::from_utf8_lossy(&stdin_data)
            )))
            .await
            .unwrap();
            exec.finish().await.unwrap();
            ctrl.send_control(&ControlEnvelope::new(
                env_msg.id,
                ControlMessage::SessionExited {
                    session_id: sid,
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

    let mgr_live = Arc::new(VmManager::new(
        fake_live as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    ));
    let orch_live = ExecOrchestrator::new(Arc::clone(&registry), Arc::clone(&mgr_live));
    let spec_fifth = sample_vm_spec(
        tmp.path(),
        "acct-g5-fifth",
        "vm-g5-fifth",
        "gen-g5",
        Duration::from_secs(60),
    );
    let fifth_res = orch_live
        .execute(OrchestratedExecParams {
            agent: "gem".into(), // resolved via alias for 5th adapter!
            vm_spec: spec_fifth.clone(),
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest {
                prompt: "extensibility-ok".into(),
                mode: ExecMode::ReadOnly,
                ..ExecRequest::default()
            },
            timeout_override: Some(Duration::from_secs(4)),
            host_call_depth_override: Some(2),
        })
        .await
        .expect("dynamic 5th agent execution at depth 2 must succeed");
    assert_eq!(fifth_res.agent, "gemini");
    assert_eq!(fifth_res.session_id.as_deref(), Some("gem-sess-05"));
    assert_eq!(fifth_res.answer, "fifth-parsed:guest-5th:extensibility-ok");
    assert_eq!(fifth_res.exit_code, 0);

    // Depth 3 rejected fail-closed BEFORE touching VM!
    let depth3_err = orch_live
        .execute(OrchestratedExecParams {
            agent: "gem".into(),
            vm_spec: spec_fifth,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("blocked-depth-3"),
            timeout_override: Some(Duration::from_secs(4)),
            host_call_depth_override: Some(3),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        depth3_err,
        VmError::RecursionLimitExceeded { depth: 3, max: 2 }
    ));
    mgr_live.shutdown_all(false).await.unwrap();

    // 3. Verify depths 0, 1, 2 propagate host_child_env explicitly while staying out of guest_env,
    //    AND same-account serialization + queue timeout!
    let captured_depths = Arc::new(Mutex::new(Vec::new()));
    let active_same = Arc::new(AtomicUsize::new(0));
    let max_same = Arc::new(AtomicUsize::new(0));
    let mgr_same = Arc::new(VmManager::new(
        Arc::new(FakeVmBackend::new()),
        VmManagerConfig::default(),
    ));
    let orch_same = Arc::new(ExecOrchestrator::with_driver(
        Arc::clone(&registry),
        Arc::clone(&mgr_same),
        Arc::new(Gate5RecordingDriver {
            delay: Duration::from_millis(100),
            active: Arc::clone(&active_same),
            max_concurrent: Arc::clone(&max_same),
            barrier: None,
            captured_depths: Arc::clone(&captured_depths),
        }),
    ));
    let spec_same = sample_vm_spec(
        tmp.path(),
        "acct-g5-serial",
        "vm-g5-serial",
        "gen-g5",
        Duration::from_secs(60),
    );

    let t1 = tokio::spawn({
        let orch = Arc::clone(&orch_same);
        let sp = spec_same.clone();
        async move {
            orch.execute(OrchestratedExecParams {
                agent: "gemini".into(),
                vm_spec: sp,
                gateway_ctx: sample_gateway_ctx(),
                gateway_loopback_port: 18080,
                guest_cwd: "/workspace".into(),
                request: ExecRequest::new("job-0"),
                timeout_override: Some(Duration::from_secs(3)),
                host_call_depth_override: Some(0),
            })
            .await
        }
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    let t2 = tokio::spawn({
        let orch = Arc::clone(&orch_same);
        let sp = spec_same.clone();
        async move {
            orch.execute(OrchestratedExecParams {
                agent: "gemini".into(),
                vm_spec: sp,
                gateway_ctx: sample_gateway_ctx(),
                gateway_loopback_port: 18080,
                guest_cwd: "/workspace".into(),
                request: ExecRequest::new("job-1"),
                timeout_override: Some(Duration::from_secs(3)),
                host_call_depth_override: Some(1),
            })
            .await
        }
    });

    // Third call on the SAME account with a short timeout MUST time out on the per-account queue!
    let queue_to = orch_same
        .execute(OrchestratedExecParams {
            agent: "gemini".into(),
            vm_spec: spec_same,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("job-timeout"),
            timeout_override: Some(Duration::from_millis(30)),
            host_call_depth_override: Some(0),
        })
        .await;
    assert!(matches!(queue_to, Err(VmError::Timeout(_))));

    assert_eq!(
        t1.await.unwrap().unwrap().answer,
        "fifth-parsed:gemini:job-0"
    );
    assert_eq!(
        t2.await.unwrap().unwrap().answer,
        "fifth-parsed:gemini:job-1"
    );
    assert_eq!(
        max_same.load(Ordering::SeqCst),
        1,
        "same-account execs must serialize strictly"
    );
    assert_eq!(
        *captured_depths.lock().unwrap(),
        vec![(1, Some("1".to_string())), (2, Some("2".to_string()))]
    );
    mgr_same.shutdown_all(false).await.unwrap();

    // 4. Cross-account full parallelism proven deterministically with a 2-party Barrier!
    let active_par = Arc::new(AtomicUsize::new(0));
    let max_par = Arc::new(AtomicUsize::new(0));
    let mgr_par = Arc::new(VmManager::new(
        Arc::new(FakeVmBackend::new()),
        VmManagerConfig::default(),
    ));
    let orch_par = Arc::new(ExecOrchestrator::with_driver(
        Arc::clone(&registry),
        Arc::clone(&mgr_par),
        Arc::new(Gate5RecordingDriver {
            delay: Duration::ZERO,
            active: Arc::clone(&active_par),
            max_concurrent: Arc::clone(&max_par),
            barrier: Some(Arc::new(Barrier::new(2))),
            captured_depths: Arc::new(Mutex::new(Vec::new())),
        }),
    ));
    let spec_x1 = sample_vm_spec(
        tmp.path(),
        "acct-g5-par1",
        "vm-g5-par1",
        "gen-g5",
        Duration::from_secs(60),
    );
    let spec_x2 = sample_vm_spec(
        tmp.path(),
        "acct-g5-par2",
        "vm-g5-par2",
        "gen-g5",
        Duration::from_secs(60),
    );

    let (r1, r2) = tokio::join!(
        orch_par.execute(OrchestratedExecParams {
            agent: "gemini".into(),
            vm_spec: spec_x1,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("par-1"),
            timeout_override: Some(Duration::from_secs(3)),
            host_call_depth_override: Some(0),
        }),
        orch_par.execute(OrchestratedExecParams {
            agent: "gemini".into(),
            vm_spec: spec_x2,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("par-2"),
            timeout_override: Some(Duration::from_secs(3)),
            host_call_depth_override: Some(0),
        }),
    );
    assert_eq!(r1.unwrap().answer, "fifth-parsed:gemini:par-1");
    assert_eq!(r2.unwrap().answer, "fifth-parsed:gemini:par-2");
    assert_eq!(
        max_par.load(Ordering::SeqCst),
        2,
        "distinct accounts must execute concurrently"
    );
    mgr_par.shutdown_all(false).await.unwrap();

    // 5. EOF-without-SessionExited MUST return transport error, NEVER exit code 0!
    let fake_eof = Arc::new(FakeVmBackend::new());
    fake_eof.set_guest_hook(Arc::new(|_handle, guest_tr| {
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
            let session_id = match start.payload {
                ControlMessage::StartSession { session_id, .. } => session_id,
                other => panic!("expected StartSession, got {other:?}"),
            };
            ctrl.send_control(&ControlEnvelope::new(
                start.id,
                ControlMessage::SessionStarted { session_id, pid: 1 },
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
            let _ = exec.recv().await;
            exec.send(Bytes::from_static(b"partial-output-before-crash"))
                .await
                .unwrap();
            exec.finish().await.unwrap();
            // Deliberately close control stream WITHOUT sending ControlMessage::SessionExited!
            ctrl.finish().await.unwrap();
            let _ = ctrl.recv_control().await;
            guest_tr.close().await;
        });
    }));

    let mgr_eof = Arc::new(VmManager::new(
        fake_eof as Arc<dyn VmBackend>,
        VmManagerConfig::default(),
    ));
    let orch_eof = ExecOrchestrator::new(registry, Arc::clone(&mgr_eof));
    let spec_eof = sample_vm_spec(
        tmp.path(),
        "acct-g5-eof",
        "vm-g5-eof",
        "gen-g5",
        Duration::from_secs(60),
    );
    let eof_err = orch_eof
        .execute(OrchestratedExecParams {
            agent: "gem".into(),
            vm_spec: spec_eof,
            gateway_ctx: sample_gateway_ctx(),
            gateway_loopback_port: 18080,
            guest_cwd: "/workspace".into(),
            request: ExecRequest::new("crash-no-exit"),
            timeout_override: Some(Duration::from_secs(3)),
            host_call_depth_override: Some(0),
        })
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
        "EOF without SessionExited MUST fail as transport error (never exit 0), got {eof_err:?}"
    );
    mgr_eof.shutdown_all(false).await.unwrap();
}

#[test]
fn gate_wave3_vm_init_and_update_cli_download_and_offline_modes() {
    use base64::Engine as _;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().expect("tempdir");
    let arch = berth::vm::current_host_vm_arch().expect("supported host arch");

    // Generate Ed25519 keypair via openssl for signing test generations.
    let priv_pem = tmp.path().join("release-priv.pem");
    let pub_pem = tmp.path().join("release-pub.pem");
    assert!(
        Command::new("openssl")
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&priv_pem)
            .status()
            .expect("openssl required")
            .success()
    );
    assert!(
        Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&priv_pem)
            .args(["-pubout", "-out"])
            .arg(&pub_pem)
            .status()
            .unwrap()
            .success()
    );

    let build_signed = |gen_id: &str,
                        created_at: &str,
                        base_bytes: &[u8]|
     -> (berth::vm::GenerationManifest, Vec<(String, Vec<u8>)>) {
        let k_bytes = format!("kernel-{gen_id}").into_bytes();
        let a_bytes = b"shared-agents-layer".to_vec();
        let mut manifest = berth::vm::GenerationManifest {
            schema_version: berth::vm::GENERATION_SCHEMA_VERSION,
            generation_id: gen_id.to_string(),
            arch: arch.to_string(),
            created_at: created_at.to_string(),
            kernel: berth::vm::KernelArtifact {
                filename: "vmlinux".into(),
                sha256: sha256_hex(&k_bytes),
                size_bytes: k_bytes.len() as u64,
            },
            base_layer: berth::vm::BaseLayerArtifact {
                filename: "base.erofs".into(),
                sha256: sha256_hex(base_bytes),
                verity_root_hash: "1".repeat(64),
                verity_salt: "deadbeef".into(),
                data_blocks: 64,
                size_bytes: base_bytes.len() as u64,
                fs_format: None,
                verity_layout: Some(berth::vm::VerityLayout::Appended),
                verity_filename: None,
                verity_sha256: None,
                verity_size_bytes: None,
                vhdx_filename: None,
                vhdx_sha256: None,
                vhdx_size_bytes: None,
            },
            agents_layer: berth::vm::AgentsLayerArtifact {
                filename: "agents.erofs".into(),
                sha256: sha256_hex(&a_bytes),
                verity_root_hash: "2".repeat(64),
                verity_salt: "cafebabe".into(),
                data_blocks: 32,
                size_bytes: a_bytes.len() as u64,
                agents: vec![berth::vm::AgentManifestEntry {
                    id: "claude".into(),
                    version: "2.1.0".into(),
                    sha256: "3".repeat(64),
                }],
                fs_format: None,
                verity_layout: Some(berth::vm::VerityLayout::Appended),
                verity_filename: None,
                verity_sha256: None,
                verity_size_bytes: None,
                vhdx_filename: None,
                vhdx_sha256: None,
                vhdx_size_bytes: None,
            },
            signature_ed25519_b64: String::new(),
        };
        let msg_file = tmp.path().join(format!("msg-{gen_id}.bin"));
        let sig_file = tmp.path().join(format!("sig-{gen_id}.bin"));
        fs::write(&msg_file, manifest.canonical_payload_bytes().unwrap()).unwrap();
        assert!(
            Command::new("openssl")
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
        manifest.signature_ed25519_b64 =
            base64::engine::general_purpose::STANDARD.encode(fs::read(&sig_file).unwrap());
        let files = vec![
            ("vmlinux".to_string(), k_bytes),
            ("base.erofs".to_string(), base_bytes.to_vec()),
            ("agents.erofs".to_string(), a_bytes),
        ];
        (manifest, files)
    };

    let routes: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let routes_bg = Arc::clone(&routes);
    let stop_bg = Arc::clone(&stop);
    let srv = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut br = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if br.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    loop {
                        let mut hdr = String::new();
                        if br.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" || hdr == "\n"
                        {
                            break;
                        }
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let maybe_body = routes_bg.lock().unwrap().get(path).cloned();
                    match maybe_body {
                        Some(body) => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(&body);
                        }
                        None => {
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
                            );
                        }
                    }
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let load_gen = |manifest: &berth::vm::GenerationManifest, files: &[(String, Vec<u8>)]| {
        let mut map = routes.lock().unwrap();
        map.clear();
        map.insert(
            format!("/{arch}/manifest.json"),
            serde_json::to_vec_pretty(manifest).unwrap(),
        );
        for (name, bytes) in files {
            map.insert(format!("/{arch}/{name}"), bytes.clone());
        }
    };

    let berth_bin = env!("CARGO_BIN_EXE_berth");
    let store_dir = tmp.path().join("vm-store");
    let xdg_state = tmp.path().join("xdg-state");
    let xdg_config = tmp.path().join("xdg-config");
    let base_url = format!("http://127.0.0.1:{port}");

    // 1. `berth vm init --offline --json` initializes store without network access.
    let offline_out = Command::new(berth_bin)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("BERTH_NO_AUTO_UPDATE", "1")
        .args([
            "vm",
            "init",
            "--offline",
            "--store-dir",
            store_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run berth vm init --offline");
    assert!(
        offline_out.status.success(),
        "offline init failed: {}",
        String::from_utf8_lossy(&offline_out.stderr)
    );
    let offline_json: serde_json::Value =
        serde_json::from_slice(&offline_out.stdout).expect("parse offline json");
    assert_eq!(offline_json["initialized"], true);
    assert!(offline_json["published"].is_null());
    assert_eq!(offline_json["vhdx_acls_applied"], false);

    // 2. `--release-url` WITHOUT `--pubkey` still enforces compiled-in signing key (fails closed!).
    let (m1, f1) = build_signed("gen-cli-1", "2026-12-24T01:00:00Z", b"base-v1");
    load_gen(&m1, &f1);
    let untrusted_out = Command::new(berth_bin)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("BERTH_NO_AUTO_UPDATE", "1")
        .args([
            "vm",
            "init",
            "--release-url",
            &base_url,
            "--store-dir",
            store_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run berth vm init with untrusted mirror");
    assert!(
        !untrusted_out.status.success(),
        "--release-url must NEVER disable default Ed25519 signature verification"
    );

    // 3. `berth vm init --release-url <url> --pubkey <pub> --json` downloads & publishes gen-cli-1.
    let init_out = Command::new(berth_bin)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("BERTH_NO_AUTO_UPDATE", "1")
        .args([
            "vm",
            "init",
            "--release-url",
            &base_url,
            "--pubkey",
            pub_pem.to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run berth vm init");
    assert!(
        init_out.status.success(),
        "vm init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value =
        serde_json::from_slice(&init_out.stdout).expect("parse init json");
    assert_eq!(init_json["published"]["active"], "gen-cli-1");
    assert_eq!(init_json["already_up_to_date"], false);

    // 4. Re-running `berth vm init` reports already_up_to_date = true.
    let init_again = Command::new(berth_bin)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("BERTH_NO_AUTO_UPDATE", "1")
        .args([
            "vm",
            "init",
            "--release-url",
            &base_url,
            "--pubkey",
            pub_pem.to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run berth vm init again");
    assert!(init_again.status.success());
    let init_again_json: serde_json::Value =
        serde_json::from_slice(&init_again.stdout).expect("parse init again json");
    assert_eq!(init_again_json["already_up_to_date"], true);

    // 5. `berth vm update --release-url <url> --pubkey <pub> --json` upgrades gen-cli-1 -> gen-cli-2.
    let (m2, f2) = build_signed("gen-cli-2", "2026-12-24T02:00:00Z", b"base-v2-updated");
    load_gen(&m2, &f2);
    let update_out = Command::new(berth_bin)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("BERTH_NO_AUTO_UPDATE", "1")
        .args([
            "vm",
            "update",
            "--release-url",
            &base_url,
            "--pubkey",
            pub_pem.to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run berth vm update");
    assert!(
        update_out.status.success(),
        "vm update failed: {}",
        String::from_utf8_lossy(&update_out.stderr)
    );
    let update_json: serde_json::Value =
        serde_json::from_slice(&update_out.stdout).expect("parse update json");
    assert_eq!(update_json["active"], "gen-cli-2");
    assert_eq!(update_json["previous"], "gen-cli-1");
    assert_eq!(update_json["already_up_to_date"], false);

    stop.store(true, Ordering::Release);
    let _ = srv.join();
}
