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
pub mod unix_vmhost;

#[cfg(test)]
mod tests;

pub use apple_vz::{
    AppleVzBackend, AppleVzBlockDevice, AppleVzConfig, AppleVzLaunchSpec, build_apple_vz_spec,
};
pub use assets::{
    AssetDiagnostic, AssetDiagnosticKind, AssetProjectionPolicy, AssetProjectionReport,
    DISABLE_HOST_HOOKS_ENV, GUEST_CODEX_CONFIG_RELPATH, GUEST_WORKSTATION_SETTINGS_PATH,
    GUEST_WORKSTATION_SETTINGS_RELPATH, MAX_ASSET_TRAVERSAL_DEPTH, PRESERVE_HOST_MODEL_ENV,
    WorkflowAssetProjector, build_sanitized_claude_settings_assets,
    build_sanitized_claude_settings_assets_with_options, build_sanitized_codex_config_toml,
    contains_host_path_leak, host_hooks_enabled_from_env, is_forbidden_secret_filename,
    preserve_host_model_from_env, recompile_sanitized_claude_settings_for_retained_assets,
    rewrite_host_claude_paths, scan_for_secret_pattern, workflow_asset_priority_tier,
};
pub use backend::{
    AccountVmSpec, DEFAULT_GUESTD_VSOCK_PORT, DEFAULT_IDLE_SHUTDOWN_TIMEOUT,
    DEFAULT_SHUTDOWN_GRACE, HostVmCapabilities, LayerDiskSpec, MemoryPolicy, RegionalProfile,
    ShutdownOutcome, VmBackend, VmError, VmHandle, VmHostStrategySnapshot, WarmVmInfo,
    build_verity_kernel_cmdline, detect_hcs_mode, detect_wsl2, detect_wsl2_from_signals,
    select_direct_host_backend, select_host_backend, validate_safe_filename, validate_safe_id,
};
pub use downloader::{
    DownloadOptions, DownloadPublishResult, MAX_MANIFEST_BYTES, current_host_vm_arch,
    download_and_publish_generation, download_and_publish_generation_with_options,
    resolve_release_base_url,
};
pub use exec::{
    CompiledExecInvocation, DEFAULT_EXEC_TIMEOUT, ExecOrchestrator, ExecSessionDriver,
    GuestTransportExecDriver, HOST_CALL_DEPTH_ENV, MAX_HOST_CALL_DEPTH, OrchestratedExecParams,
    RawExecOutput, apply_host_child_depth_env, has_codex_base_url_config_override,
    host_child_env_with_depth, parse_host_call_depth, read_host_call_depth_from_env,
    validate_host_call_depth,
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
    VMHOST_TASK_NAME, VhdxAclReport, VmHostServiceConfig, VmHostServiceInstallReport,
    VmHostServiceStatus, apply_hcs_vhdx_ro_acls, build_hcs_vm_spec, build_hcs_vm_spec_for_mode,
    build_vmhost_scheduled_task_xml, collect_manifest_vhdx_paths,
    disposable_root_vhdx_path_for_home, encode_utf16le_bom, hcs_client_handshake,
    hcs_client_handshake_async, hcs_normalized_spec_digest, hcs_server_handshake,
    hcs_server_handshake_async, install_vmhost_scheduled_task, load_hcs_auth_key,
    query_vmhost_service_status, read_hcs_control_frame, read_hcs_control_frame_async,
    resolve_windows_user_sid, resolve_wsl2_windows_profile_mnt, to_windows_path,
    translate_hcs_warm_inventory, uninstall_vmhost_scheduled_task, validate_local_pipe_path,
    validate_windows_sid, windows_path_to_wsl_mnt, write_hcs_control_frame,
    write_hcs_control_frame_async,
};
pub use host_session_store::{
    HostSessionProjection, NON_PRIORITY_CLAUDE_SAME_SID_MAX_BYTES, ProjectedSeedFile,
    ProjectionApplyOutcome, ProjectionPrepareParams,
};
pub use image_store::{
    ActiveGenerationState, AgentManifestEntry, AgentsLayerArtifact, BaseLayerArtifact,
    DEFAULT_VM_IMAGE_RELEASE_URL, DEFAULT_VM_IMAGE_SIGNING_PUBKEY_PEM, DeclaredArtifact,
    Ed25519PublicKey, GENERATION_SCHEMA_VERSION, GcReport, GenerationManifest, ImageStore,
    KernelArtifact, VerityLayout, default_vm_image_signing_pubkey,
};
pub use manager::{
    ActiveSessionInfo, HomeDiskLock, ManagedVmSnapshot, UnpreservedProjectionMarker, VmManager,
    VmManagerConfig, VmSessionLease, canonical_sidecar_disk_path,
    clear_unpreserved_projection_marker, disposable_root_ext4_path_for_home,
    home_disk_sidecar_paths_match, read_unpreserved_projection_marker,
    read_unpreserved_projection_marker_info, should_persist_unpreserved_marker_for_runtime,
    unpreserved_projection_marker_path, write_unpreserved_projection_marker,
    write_unpreserved_projection_marker_with_runtime,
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
pub use unix_vmhost::{
    DEFAULT_UNIX_MAX_PREWARM_VMS, LINUX_SYSTEMD_UNIT_NAME, MACOS_LAUNCHAGENT_LABEL,
    MAX_UNIX_VMHOST_FRAME_BYTES, UNIX_VMHOST_FEATURES, UNIX_WARM_REGISTRY_SCHEMA_VERSION,
    UnixPersistedWarmVmRecord, UnixVmHostBackend, UnixVmHostDaemonConfig, UnixVmHostPingInfo,
    UnixVmHostRequest, UnixVmHostResponse, UnixVmHostServiceInstallReport, UnixVmHostServiceStatus,
    UnixWarmVmRegistryFile, build_linux_systemd_user_unit, build_macos_launchagent_plist,
    install_unix_vmhost_service, is_home_disk_lock_held, is_session_lock_held_by_other,
    probe_unix_vmhost_socket, query_unix_vmhost_service_status, read_unix_vmhost_frame,
    resolve_unix_vmhost_lock_path, resolve_unix_vmhost_log_path, resolve_unix_vmhost_socket_path,
    resolve_unix_vmhost_warm_registry_path, run_unix_vmhost_daemon, uninstall_unix_vmhost_service,
    unix_account_vm_spec_digest, write_unix_vmhost_frame,
};
