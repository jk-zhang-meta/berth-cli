//! Platform-agnostic Micro-VM orchestrator, [`VmBackend`] seam, [`GuestTransport`],
//! host `smoltcp` userspace router, immutable [`ImageStore`], capability-aware
//! [`WorkflowAssetProjector`], one-way [`SessionMirror`], [`VmManager`], and
//! [`ExecOrchestrator`].

pub mod apple_vz;
pub mod assets;
pub mod backend;
pub mod downloader;
pub mod exec;
pub mod fake_backend;
pub mod firecracker;
pub mod hcs_backend;
pub mod host_session_store;
pub mod image_store;
pub mod manager;
pub mod net_router;
pub mod session_sync;
pub mod transport;

#[cfg(test)]
mod tests;

pub use apple_vz::{
    AppleVzBackend, AppleVzBlockDevice, AppleVzConfig, AppleVzLaunchSpec, build_apple_vz_spec,
};
pub use assets::{
    AssetDiagnostic, AssetDiagnosticKind, AssetProjectionPolicy, AssetProjectionReport,
    WorkflowAssetProjector, is_forbidden_secret_filename, scan_for_secret_pattern,
};
pub use backend::{
    AccountVmSpec, DEFAULT_GUESTD_VSOCK_PORT, DEFAULT_IDLE_SHUTDOWN_TIMEOUT,
    DEFAULT_SHUTDOWN_GRACE, HostVmCapabilities, LayerDiskSpec, MemoryPolicy, RegionalProfile,
    VmBackend, VmError, VmHandle, build_verity_kernel_cmdline, detect_hcs_mode, detect_wsl2,
    detect_wsl2_from_signals, select_host_backend, validate_safe_filename, validate_safe_id,
};
pub use downloader::{
    DownloadOptions, DownloadPublishResult, MAX_MANIFEST_BYTES, current_host_vm_arch,
    download_and_publish_generation, download_and_publish_generation_with_options,
    resolve_release_base_url,
};
pub use exec::{
    CompiledExecInvocation, DEFAULT_EXEC_TIMEOUT, ExecOrchestrator, ExecSessionDriver,
    GuestTransportExecDriver, HOST_CALL_DEPTH_ENV, MAX_HOST_CALL_DEPTH, OrchestratedExecParams,
    RawExecOutput, apply_host_child_depth_env, host_child_env_with_depth, parse_host_call_depth,
    read_host_call_depth_from_env, validate_host_call_depth,
};
pub use fake_backend::{FakeFaultConfig, FakeGuestHook, FakeShutdownRecord, FakeVmBackend};
pub use firecracker::{
    FirecrackerAction, FirecrackerBackend, FirecrackerBalloon, FirecrackerBalloonPatch,
    FirecrackerBootSource, FirecrackerConfig, FirecrackerDrive, FirecrackerMachineConfig,
    FirecrackerVmPlan, FirecrackerVsock, build_firecracker_plan, format_firecracker_http_request,
    parse_firecracker_http_response, read_firecracker_http_response,
};
pub use hcs_backend::{
    DEFAULT_HCS_BOOT_WAIT_TIMEOUT_MS, DEFAULT_HCS_HVSOCKET_SDDL, HCS_AUTH_MAGIC,
    HCS_MIN_SCHEMA_VERSION, HcsBackend, HcsComputeSystemInfo, HcsConfig, HcsControlRequest,
    HcsControlResponse, HcsExecutionMode, HcsLinuxKernelDirectVmSpec, HcsManagedVmMetadata,
    HcsProbeReport, HcsSchemaVersion, HcsScsiVhdxAttachment, MAX_HCS_CONTROL_FRAME_BYTES,
    VhdxAclReport, apply_hcs_vhdx_ro_acls, build_hcs_vm_spec, collect_manifest_vhdx_paths,
    hcs_client_handshake, hcs_client_handshake_async, hcs_server_handshake,
    hcs_server_handshake_async, load_hcs_auth_key, read_hcs_control_frame,
    read_hcs_control_frame_async, resolve_wsl2_windows_profile_mnt, to_windows_path,
    validate_local_pipe_path, windows_path_to_wsl_mnt, write_hcs_control_frame,
    write_hcs_control_frame_async,
};
pub use host_session_store::{
    HostSessionProjection, ProjectedSeedFile, ProjectionApplyOutcome, ProjectionPrepareParams,
};
pub use image_store::{
    ActiveGenerationState, AgentManifestEntry, AgentsLayerArtifact, BaseLayerArtifact,
    DEFAULT_VM_IMAGE_RELEASE_URL, DEFAULT_VM_IMAGE_SIGNING_PUBKEY_PEM, DeclaredArtifact,
    Ed25519PublicKey, GENERATION_SCHEMA_VERSION, GcReport, GenerationManifest, ImageStore,
    KernelArtifact, VerityLayout, default_vm_image_signing_pubkey,
};
pub use manager::{
    ActiveSessionInfo, ManagedVmSnapshot, VmManager, VmManagerConfig, VmSessionLease,
};
pub use net_router::{
    AsyncByteStream, DEFAULT_MTU, DEFAULT_TCP_CONNECT_TIMEOUT, DisabledEgressConnector,
    DisabledWorkstationConnector, DropReason, EgressDecision, EgressPolicy, GUEST_IPV4,
    MAX_PUBLIC_TCP_FLOWS, MAX_UDP_DNS_REPLY_BYTES, MAX_WORKSTATION_TCP_FLOWS, ROUTER_IPV4,
    RouterMetrics, TransportProto, UpstreamEgressConnector, UserspaceNetRouter, WORKSTATION_SSH_IP,
    WORKSTATION_SSH_PORT, WorkstationConnector, build_ipv4_tcp_rst_ack_packet,
    build_ipv4_udp_packet, build_truncated_dns_reply, build_truncated_dns_reply_for_limit,
    classify_forbidden_ipv4, extract_dns_udp_payload_limit, strip_edns_client_subnet,
};
pub use session_sync::{
    ImportSessionReport, MirrorAck, MirrorArtifactKind, MirrorChunk, SessionMirror,
    import_host_session_safe,
};
pub use transport::{
    GatewayRouteGuard, GuestTransport, GuestTransportMetrics, InboxDeliver,
    SessionControlSubscription, StatusSnapshot, control_message_session_id,
    pump_gateway_mux_stream_to_tcp,
};
