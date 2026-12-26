//! Pure-Rust host userspace IPv4 router built on `smoltcp 0.12`.
//!
//! Consumes raw IPv4 packets from a session's [`ChannelKind::NetFrame`] stream
//! (`tun0`, guest IP `10.200.0.2/24`, virtual workstation `10.200.0.10:22`):
//! - `10.200.0.10:22` (TCP): intercepted and bridged as a synthetic virtual TCP
//!   byte stream to the session's [`WorkstationConnector`].
//! - **FAIL-CLOSED DROP** on ALL host LAN / private / CGNAT / loopback /
//!   link-local / cloud metadata / multicast / unspecified / broadcast / reserved
//!   IPv4 ranges (`10.0.0.0/8` except `10.200.0.10:22`, `100.64.0.0/10`,
//!   `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`,
//!   `224.0.0.0/4`, `240.0.0.0/4`, `0.0.0.0/8`, `255.255.255.255`).
//! - Public TCP/UDP (non-LAN) routed through an injectable
//!   [`UpstreamEgressConnector`] (wired to Berth Edge ForwardProxy / L4
//!   passthrough with ZERO TLS MITM!).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket,
    UdpPacket, UdpRepr,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore, mpsc};

use berth_protocol::MuxStream;

use crate::vm::backend::VmError;

/// Guest `tun0` IPv4 address.
pub const GUEST_IPV4: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);

/// Host virtual router gateway IPv4 address.
pub const ROUTER_IPV4: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);

/// Virtual workstation SSH endpoint IPv4 address.
pub const WORKSTATION_SSH_IP: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 10);

/// Virtual workstation SSH port.
pub const WORKSTATION_SSH_PORT: u16 = 22;

/// Default MTU for the guest `tun0` link.
pub const DEFAULT_MTU: usize = 1500;

const TCP_SOCKET_BUFFER_BYTES: usize = 256 * 1024;
const FLOW_CHANNEL_CAPACITY: usize = 32;
const MAX_PENDING_TO_GUEST_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_TCP_FLOWS: usize = 256;
const MAX_CONCURRENT_UDP_TASKS: usize = 128;
const DEFAULT_UDP_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Transport-layer protocol inspected by [`EgressPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProto {
    Tcp,
    Udp,
}

/// Fail-closed firewall drop reason recorded in metrics and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DropReason {
    WorkstationNonSshPort,
    PrivateRfc1918,
    Cgnat,
    Loopback,
    LinkLocalOrMetadata,
    Multicast,
    UnspecifiedOrZeroNet,
    Broadcast,
    Reserved,
    NonIpv4OrMalformed,
    UnsupportedProtocol,
    DisabledByPolicy,
    FlowLimitReached,
}

/// Firewall classification returned by [`EgressPolicy::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressDecision {
    WorkstationSsh,
    RouterDns,
    AllowPublic,
    Drop(DropReason),
}

/// Strict fail-closed IPv4 egress firewall policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressPolicy {
    pub workstation_ssh_enabled: bool,
    pub public_egress_enabled: bool,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            workstation_ssh_enabled: true,
            public_egress_enabled: true,
        }
    }
}

impl EgressPolicy {
    /// Evaluates whether a packet to `(proto, dst_ip, dst_port)` is allowed
    /// as workstation SSH, allowed as public L4 egress, or dropped fail-closed.
    #[must_use]
    pub fn evaluate(
        &self,
        proto: TransportProto,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> EgressDecision {
        // Explicit workstation SSH intercept check comes BEFORE RFC1918 10.0.0.0/8 block.
        if dst_ip == WORKSTATION_SSH_IP {
            if proto == TransportProto::Tcp && dst_port == WORKSTATION_SSH_PORT {
                return if self.workstation_ssh_enabled {
                    EgressDecision::WorkstationSsh
                } else {
                    EgressDecision::Drop(DropReason::DisabledByPolicy)
                };
            }
            return EgressDecision::Drop(DropReason::WorkstationNonSshPort);
        }

        // Explicit router DNS-over-HTTPS intercept check: UDP 10.200.0.1:53 ONLY.
        // All TCP traffic to 10.200.0.1, all other ports on 10.200.0.1, and all
        // other 10.0.0.0/8 addresses remain strictly dropped fail-closed.
        if dst_ip == ROUTER_IPV4 && proto == TransportProto::Udp && dst_port == 53 {
            return if self.public_egress_enabled {
                EgressDecision::RouterDns
            } else {
                EgressDecision::Drop(DropReason::DisabledByPolicy)
            };
        }

        if let Some(reason) = classify_forbidden_ipv4(dst_ip) {
            return EgressDecision::Drop(reason);
        }

        if self.public_egress_enabled {
            EgressDecision::AllowPublic
        } else {
            EgressDecision::Drop(DropReason::DisabledByPolicy)
        }
    }
}

/// Classifies any non-public / host-LAN / loopback / metadata / multicast /
/// broadcast / reserved IPv4 address for immediate fail-closed DROP.
#[must_use]
pub const fn classify_forbidden_ipv4(ip: Ipv4Addr) -> Option<DropReason> {
    let [a, b, _c, _d] = ip.octets();
    if a == 255 && b == 255 && ip.octets()[2] == 255 && ip.octets()[3] == 255 {
        return Some(DropReason::Broadcast);
    }
    // 0.0.0.0/8 ("this network")
    if a == 0 {
        return Some(DropReason::UnspecifiedOrZeroNet);
    }
    // 10.0.0.0/8 (RFC 1918)
    if a == 10 {
        return Some(DropReason::PrivateRfc1918);
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale / cloud VPC)
    if a == 100 && (b & 0xc0) == 64 {
        return Some(DropReason::Cgnat);
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return Some(DropReason::Loopback);
    }
    // 169.254.0.0/16 (link-local & AWS/GCP/Azure IMDS 169.254.169.254)
    if a == 169 && b == 254 {
        return Some(DropReason::LinkLocalOrMetadata);
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (b & 0xf0) == 16 {
        return Some(DropReason::PrivateRfc1918);
    }
    // 192.168.0.0/16 (RFC 1918)
    if a == 192 && b == 168 {
        return Some(DropReason::PrivateRfc1918);
    }
    // 224.0.0.0/4 (multicast)
    if a >= 224 && a <= 239 {
        return Some(DropReason::Multicast);
    }
    // 240.0.0.0/4 (reserved Class E)
    if a >= 240 {
        return Some(DropReason::Reserved);
    }
    None
}

/// Object-safe async full-duplex byte stream used by workstation & upstream connectors.
pub trait AsyncByteStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> AsyncByteStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Session-scoped connector invoked when the guest opens TCP `10.200.0.10:22`.
pub trait WorkstationConnector: Send + Sync {
    fn connect_ssh(
        &self,
        session_id: &str,
    ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>>;
}

/// Injectable public L4 egress connector (Berth Edge ForwardProxy / passthrough,
/// ZERO TLS MITM!).
pub trait UpstreamEgressConnector: Send + Sync {
    fn connect_tcp(
        &self,
        dst: SocketAddrV4,
    ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>>;

    fn exchange_udp(
        &self,
        dst: SocketAddrV4,
        payload: Bytes,
    ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>>;
}

/// No-op workstation connector that rejects SSH when disabled or unwired.
pub struct DisabledWorkstationConnector;

impl WorkstationConnector for DisabledWorkstationConnector {
    fn connect_ssh(
        &self,
        session_id: &str,
    ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
        let session_id = session_id.to_string();
        Box::pin(async move {
            Err(VmError::Network(format!(
                "workstation SSH disabled for session '{session_id}'"
            )))
        })
    }
}

/// No-op egress connector that rejects all public connections.
pub struct DisabledEgressConnector;

impl UpstreamEgressConnector for DisabledEgressConnector {
    fn connect_tcp(
        &self,
        dst: SocketAddrV4,
    ) -> BoxFuture<'static, Result<Box<dyn AsyncByteStream>, VmError>> {
        Box::pin(async move {
            Err(VmError::Network(format!(
                "public TCP egress disabled for {dst}"
            )))
        })
    }

    fn exchange_udp(
        &self,
        dst: SocketAddrV4,
        _payload: Bytes,
    ) -> BoxFuture<'static, Result<Option<Bytes>, VmError>> {
        Box::pin(async move {
            Err(VmError::Network(format!(
                "public UDP egress disabled for {dst}"
            )))
        })
    }
}

/// Router telemetry counters for policy auditing and tests.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RouterMetrics {
    pub packets_in: u64,
    pub packets_out: u64,
    pub workstation_tcp_flows: u64,
    pub public_tcp_flows: u64,
    pub public_udp_datagrams: u64,
    pub dropped_packets: u64,
    pub drop_reasons: HashMap<DropReason, u64>,
}

/// Pure-Rust in-memory `smoltcp::phy::Device` operating on raw IPv4 packets (`Medium::Ip`).
struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }

    fn push_rx(&mut self, packet: Vec<u8>) {
        self.rx_queue.push_back(packet);
    }

    fn drain_tx(&mut self) -> Vec<Vec<u8>> {
        self.tx_queue.drain(..).collect()
    }
}

struct VirtualRxToken(Vec<u8>);

impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtualTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VirtualTxToken<'a> {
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

impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VirtualRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtualTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx_queue.pop_front()?;
        Some((VirtualRxToken(packet), VirtualTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpFourTuple {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

struct ActiveTcpFlow {
    handle: SocketHandle,
    to_upstream_tx: Option<mpsc::Sender<Bytes>>,
    from_upstream_rx: mpsc::Receiver<Bytes>,
    pending_to_guest: VecDeque<u8>,
    upstream_closed: bool,
    pump_task: tokio::task::JoinHandle<()>,
}

/// Host userspace IPv4 router powered by `smoltcp 0.12`.
pub struct UserspaceNetRouter {
    session_id: String,
    policy: EgressPolicy,
    workstation: Arc<dyn WorkstationConnector>,
    upstream: Arc<dyn UpstreamEgressConnector>,
    started_at: Instant,
    device: VirtualIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_flows: HashMap<TcpFourTuple, ActiveTcpFlow>,
    flow_channel_capacity: usize,
    max_pending_to_guest_bytes: usize,
    udp_semaphore: Arc<Semaphore>,
    udp_timeout: Duration,
    udp_reply_tx: mpsc::Sender<Vec<u8>>,
    udp_reply_rx: mpsc::Receiver<Vec<u8>>,
    upstream_notify: Arc<Notify>,
    metrics: RouterMetrics,
}

impl UserspaceNetRouter {
    /// Creates a new `smoltcp`-backed userspace IPv4 router for one session.
    pub fn new(
        session_id: impl Into<String>,
        policy: EgressPolicy,
        workstation: Arc<dyn WorkstationConnector>,
        upstream: Arc<dyn UpstreamEgressConnector>,
    ) -> Self {
        let started_at = Instant::now();
        let mut device = VirtualIpDevice::new(DEFAULT_MTU);
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random::<u64>();

        let mut iface = Interface::new(cfg, &mut device, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ROUTER_IPV4), 24));
        });
        iface.set_any_ip(true);
        let _ = iface.routes_mut().add_default_ipv4_route(ROUTER_IPV4);

        let (udp_reply_tx, udp_reply_rx) = mpsc::channel(256);

        Self {
            session_id: session_id.into(),
            policy,
            workstation,
            upstream,
            started_at,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            tcp_flows: HashMap::new(),
            flow_channel_capacity: FLOW_CHANNEL_CAPACITY,
            max_pending_to_guest_bytes: MAX_PENDING_TO_GUEST_BYTES,
            udp_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_TASKS)),
            udp_timeout: DEFAULT_UDP_EXCHANGE_TIMEOUT,
            udp_reply_tx,
            udp_reply_rx,
            upstream_notify: Arc::new(Notify::new()),
            metrics: RouterMetrics::default(),
        }
    }

    /// Configures per-TCP-flow upstream channel capacity (minimum 1).
    pub fn with_flow_channel_capacity(mut self, capacity: usize) -> Self {
        self.flow_channel_capacity = capacity.max(1);
        self
    }

    /// Configures the per-flow `pending_to_guest` byte cap for upstream->guest backpressure.
    pub fn with_max_pending_to_guest_bytes(mut self, max_bytes: usize) -> Self {
        self.max_pending_to_guest_bytes = max_bytes.max(1024);
        self
    }

    /// Configures bounded concurrent UDP tasks and per-exchange timeout.
    pub fn with_udp_limits(mut self, max_concurrent: usize, timeout: Duration) -> Self {
        self.udp_semaphore = Arc::new(Semaphore::new(max_concurrent.max(1)));
        self.udp_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Returns the current router metrics snapshot.
    pub fn metrics(&self) -> &RouterMetrics {
        &self.metrics
    }

    /// Returns the active egress policy.
    pub fn policy(&self) -> EgressPolicy {
        self.policy
    }

    fn now_smol(&self) -> SmolInstant {
        let ms = i64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(i64::MAX);
        SmolInstant::from_millis(ms)
    }

    fn record_drop(&mut self, reason: DropReason) {
        self.metrics.dropped_packets += 1;
        *self.metrics.drop_reasons.entry(reason).or_insert(0) += 1;
    }

    /// Feeds one raw IPv4 packet from the guest `tun0` into the firewall and
    /// `smoltcp` stack, returning any immediately generated egress IPv4 packets
    /// destined back to the guest.
    pub fn inject_guest_packet(&mut self, raw_ip: &[u8]) -> Result<Vec<Vec<u8>>, VmError> {
        self.metrics.packets_in += 1;

        let Ok(ipv4) = Ipv4Packet::new_checked(raw_ip) else {
            self.record_drop(DropReason::NonIpv4OrMalformed);
            return Ok(Vec::new());
        };
        if ipv4.version() != 4 {
            self.record_drop(DropReason::NonIpv4OrMalformed);
            return Ok(Vec::new());
        }

        let src_ip: Ipv4Addr = ipv4.src_addr();
        let dst_ip: Ipv4Addr = ipv4.dst_addr();

        match ipv4.next_header() {
            IpProtocol::Tcp => {
                let Ok(tcp) = TcpPacket::new_checked(ipv4.payload()) else {
                    self.record_drop(DropReason::NonIpv4OrMalformed);
                    return Ok(Vec::new());
                };
                let src_port = tcp.src_port();
                let dst_port = tcp.dst_port();
                let decision = self.policy.evaluate(TransportProto::Tcp, dst_ip, dst_port);
                match decision {
                    EgressDecision::Drop(reason) => {
                        self.record_drop(reason);
                        return Ok(Vec::new());
                    }
                    EgressDecision::RouterDns => {
                        // Never possible for TCP, fail closed defensively.
                        self.record_drop(DropReason::PrivateRfc1918);
                        return Ok(Vec::new());
                    }
                    EgressDecision::WorkstationSsh | EgressDecision::AllowPublic => {
                        let tuple = TcpFourTuple {
                            src_ip,
                            src_port,
                            dst_ip,
                            dst_port,
                        };
                        if tcp.syn() && !tcp.ack() && !self.tcp_flows.contains_key(&tuple) {
                            if self.tcp_flows.len() >= MAX_CONCURRENT_TCP_FLOWS {
                                self.record_drop(DropReason::FlowLimitReached);
                                return Ok(Vec::new());
                            }
                            self.open_tcp_flow(tuple, decision)?;
                        }
                        self.device.push_rx(raw_ip.to_vec());
                    }
                }
            }
            IpProtocol::Udp => {
                let Ok(udp) = UdpPacket::new_checked(ipv4.payload()) else {
                    self.record_drop(DropReason::NonIpv4OrMalformed);
                    return Ok(Vec::new());
                };
                let src_port = udp.src_port();
                let dst_port = udp.dst_port();
                let decision = self.policy.evaluate(TransportProto::Udp, dst_ip, dst_port);
                match decision {
                    EgressDecision::Drop(reason) => {
                        self.record_drop(reason);
                        return Ok(Vec::new());
                    }
                    EgressDecision::WorkstationSsh => {
                        // Never possible for UDP, fail closed defensively.
                        self.record_drop(DropReason::WorkstationNonSshPort);
                        return Ok(Vec::new());
                    }
                    EgressDecision::RouterDns | EgressDecision::AllowPublic => {
                        let payload = Bytes::copy_from_slice(udp.payload());
                        self.dispatch_udp(src_ip, src_port, dst_ip, dst_port, payload);
                    }
                }
            }
            _ => {
                self.record_drop(DropReason::UnsupportedProtocol);
                return Ok(Vec::new());
            }
        }

        Ok(self.poll_once())
    }

    fn open_tcp_flow(
        &mut self,
        tuple: TcpFourTuple,
        decision: EgressDecision,
    ) -> Result<(), VmError> {
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; TCP_SOCKET_BUFFER_BYTES]),
            TcpSocketBuffer::new(vec![0u8; TCP_SOCKET_BUFFER_BYTES]),
        );
        let listen_ep = IpEndpoint::new(IpAddress::Ipv4(tuple.dst_ip), tuple.dst_port);
        sock.listen(listen_ep)
            .map_err(|e| VmError::Network(format!("smoltcp listen({listen_ep}): {e:?}")))?;
        let handle = self.sockets.add(sock);

        let (to_upstream_tx, to_upstream_rx) = mpsc::channel::<Bytes>(self.flow_channel_capacity);
        let (from_upstream_tx, from_upstream_rx) =
            mpsc::channel::<Bytes>(self.flow_channel_capacity);

        let connect_fut = match decision {
            EgressDecision::WorkstationSsh => {
                self.metrics.workstation_tcp_flows += 1;
                self.workstation.connect_ssh(&self.session_id)
            }
            EgressDecision::AllowPublic => {
                self.metrics.public_tcp_flows += 1;
                self.upstream
                    .connect_tcp(SocketAddrV4::new(tuple.dst_ip, tuple.dst_port))
            }
            EgressDecision::RouterDns | EgressDecision::Drop(_) => {
                unreachable!("dropped or UDP-only packets never open TCP flows")
            }
        };

        let upstream_notify = Arc::clone(&self.upstream_notify);
        let pump_task = tokio::spawn(async move {
            let Ok(stream) = connect_fut.await else {
                drop(from_upstream_tx);
                upstream_notify.notify_one();
                return;
            };
            pump_tcp_stream(stream, to_upstream_rx, from_upstream_tx, upstream_notify).await;
        });

        self.tcp_flows.insert(
            tuple,
            ActiveTcpFlow {
                handle,
                to_upstream_tx: Some(to_upstream_tx),
                from_upstream_rx,
                pending_to_guest: VecDeque::new(),
                upstream_closed: false,
                pump_task,
            },
        );
        Ok(())
    }

    fn dispatch_udp(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: Bytes,
    ) {
        let Ok(permit) = Arc::clone(&self.udp_semaphore).try_acquire_owned() else {
            self.record_drop(DropReason::FlowLimitReached);
            return;
        };
        self.metrics.public_udp_datagrams += 1;
        let upstream = Arc::clone(&self.upstream);
        let reply_tx = self.udp_reply_tx.clone();
        let upstream_notify = Arc::clone(&self.upstream_notify);
        let udp_timeout = self.udp_timeout;
        tokio::spawn(async move {
            let _permit = permit;
            let target = SocketAddrV4::new(dst_ip, dst_port);
            if let Ok(Ok(Some(reply_payload))) =
                tokio::time::timeout(udp_timeout, upstream.exchange_udp(target, payload)).await
                && let Some(raw_ip) =
                    build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &reply_payload)
            {
                if let Ok(Ok(())) =
                    tokio::time::timeout(Duration::from_millis(250), reply_tx.send(raw_ip)).await
                {
                    upstream_notify.notify_one();
                }
            }
        });
    }

    /// Pumps `smoltcp`, exchanges buffered bytes with upstream tasks, reaps closed
    /// sockets, and drains outbound IPv4 packets bound for the guest `tun0`.
    pub fn poll_once(&mut self) -> Vec<Vec<u8>> {
        let now = self.now_smol();
        let _ = self.iface.poll(now, &mut self.device, &mut self.sockets);

        let max_pending_to_guest = self.max_pending_to_guest_bytes;
        let mut closed_tuples = Vec::new();
        for (tuple, flow) in &mut self.tcp_flows {
            let sock = self.sockets.get_mut::<TcpSocket>(flow.handle);

            // Guest -> upstream: ALWAYS reserve channel capacity via `try_reserve()`
            // BEFORE calling `socket.recv_slice()` so bytes stay inside smoltcp's
            // receive window (preserving true TCP backpressure with zero silent drops!).
            if let Some(ref tx) = flow.to_upstream_tx {
                let mut upstream_disconnected = false;
                while sock.can_recv() {
                    match tx.try_reserve() {
                        Ok(permit) => {
                            let mut buf = [0u8; 32 * 1024];
                            match sock.recv_slice(&mut buf) {
                                Ok(n) if n > 0 => {
                                    permit.send(Bytes::copy_from_slice(&buf[..n]));
                                }
                                _ => break,
                            }
                        }
                        Err(mpsc::error::TrySendError::Full(())) => {
                            // Leave remaining bytes in smoltcp rx buffer until upstream drains.
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(())) => {
                            upstream_disconnected = true;
                            break;
                        }
                    }
                }
                if upstream_disconnected {
                    flow.to_upstream_tx = None;
                }
            }

            // Propagate guest FIN to upstream ONLY after ALL buffered guest bytes
            // have been drained out of smoltcp's receive buffer.
            if matches!(
                sock.state(),
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::TimeWait
                    | tcp::State::Closed
            ) && !sock.can_recv()
                && sock.recv_queue() == 0
                && flow.to_upstream_tx.is_some()
            {
                flow.to_upstream_tx = None;
            }

            // Upstream -> guest: bound `pending_to_guest` so upstream reader pauses
            // via mpsc channel backpressure when the guest cannot keep up.
            if !flow.upstream_closed {
                while flow.pending_to_guest.len() < max_pending_to_guest {
                    match flow.from_upstream_rx.try_recv() {
                        Ok(bytes) => flow.pending_to_guest.extend(bytes),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.upstream_closed = true;
                            break;
                        }
                    }
                }
            }

            if sock.can_send() && !flow.pending_to_guest.is_empty() {
                let contiguous = flow.pending_to_guest.make_contiguous();
                if let Ok(sent) = sock.send_slice(contiguous)
                    && sent > 0
                {
                    flow.pending_to_guest.drain(..sent);
                }
            }

            if flow.upstream_closed && flow.pending_to_guest.is_empty() && sock.may_send() {
                sock.close();
            }

            if sock.state() == tcp::State::Closed
                && (flow.to_upstream_tx.is_none() || (!sock.can_recv() && sock.recv_queue() == 0))
            {
                closed_tuples.push(*tuple);
            }
        }

        // Second poll flushes any newly queued TCP payloads / FINs into device tx_queue.
        let _ = self
            .iface
            .poll(self.now_smol(), &mut self.device, &mut self.sockets);

        for tuple in closed_tuples {
            if let Some(flow) = self.tcp_flows.remove(&tuple) {
                self.sockets.remove(flow.handle);
                retire_tcp_flow(flow);
            }
        }

        let mut out = self.device.drain_tx();
        while let Ok(udp_pkt) = self.udp_reply_rx.try_recv() {
            out.push(udp_pkt);
        }
        self.metrics.packets_out += out.len() as u64;
        out
    }

    /// Runs the router asynchronously over a live [`ChannelKind::NetFrame`] [`MuxStream`].
    pub async fn run_on_mux_stream(mut self, stream: MuxStream) -> Result<RouterMetrics, VmError> {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                inbound = stream.recv() => {
                    match inbound? {
                        Some(raw_pkt) => {
                            let replies = self.inject_guest_packet(&raw_pkt)?;
                            for pkt in replies {
                                stream.send_message(Bytes::from(pkt)).await?;
                            }
                        }
                        None => break,
                    }
                }
                _ = self.upstream_notify.notified() => {
                    let replies = self.poll_once();
                    for pkt in replies {
                        stream.send_message(Bytes::from(pkt)).await?;
                    }
                }
                _ = tick.tick() => {
                    let replies = self.poll_once();
                    for pkt in replies {
                        stream.send_message(Bytes::from(pkt)).await?;
                    }
                }
            }
        }

        for (_, flow) in self.tcp_flows.drain() {
            self.sockets.remove(flow.handle);
            flow.pump_task.abort();
        }
        Ok(self.metrics)
    }
}

fn retire_tcp_flow(mut flow: ActiveTcpFlow) {
    flow.to_upstream_tx = None;
    drop(flow.from_upstream_rx);
    let mut pump = flow.pump_task;
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            if tokio::time::timeout(Duration::from_secs(1), &mut pump)
                .await
                .is_err()
            {
                pump.abort();
            }
        });
    } else {
        pump.abort();
    }
}

async fn pump_tcp_stream(
    stream: Box<dyn AsyncByteStream>,
    mut to_upstream_rx: mpsc::Receiver<Bytes>,
    from_upstream_tx: mpsc::Sender<Bytes>,
    upstream_notify: Arc<Notify>,
) {
    let (mut rd, mut wr) = tokio::io::split(stream);

    // Handle TCP half-close independently: upstream->guest EOF closes only the
    // upstream read half without aborting an active guest->upstream writer, and
    // guest->upstream FIN shuts down only the upstream write half while continuing
    // to drain upstream->guest responses.
    let write_notify = Arc::clone(&upstream_notify);
    let write_fut = async move {
        while let Some(chunk) = to_upstream_rx.recv().await {
            // Wake the router immediately whenever channel headroom frees up under backpressure.
            write_notify.notify_one();
            if wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
        write_notify.notify_one();
    };

    let read_fut = async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if from_upstream_tx
                        .send(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    upstream_notify.notify_one();
                }
            }
        }
        drop(from_upstream_tx);
        upstream_notify.notify_one();
    };

    tokio::join!(read_fut, write_fut);
}

/// Builds a valid IPv4 + UDP packet with computed IPv4 and UDP checksums.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    if total_len > u16::MAX as usize {
        return None;
    }

    let mut buf = vec![0u8; total_len];
    let checksum_caps = ChecksumCapabilities::default();
    let ipv4_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut ipv4_pkt = Ipv4Packet::new_unchecked(&mut buf[..]);
    ipv4_repr.emit(&mut ipv4_pkt, &checksum_caps);

    let udp_repr = UdpRepr { src_port, dst_port };
    let mut udp_pkt = UdpPacket::new_unchecked(ipv4_pkt.payload_mut());
    udp_repr.emit(
        &mut udp_pkt,
        &IpAddress::Ipv4(src_ip),
        &IpAddress::Ipv4(dst_ip),
        payload.len(),
        |dest| dest.copy_from_slice(payload),
        &checksum_caps,
    );
    Some(buf)
}
