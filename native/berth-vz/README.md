# `berth-vz` — Apple Silicon Virtualization.framework Micro-VM v2 Helper

Swift Package helper invoked by `AppleVzBackend` (`src/vm/apple_vz.rs`) on Apple Silicon macOS (`aarch64-apple-darwin`).

## Architecture & Security Invariants

- **Direct Linux Kernel Boot**: Uses `VZLinuxBootLoader` with uncompressed ARM64 `Image`, optional `initrd_path`, and `kernel_cmdline` (`console=hvc0 quiet root=/dev/vda rootfstype=erofs ro init=/sbin/init`).
- **3-Layer Block Layout (`VZVirtioBlockDeviceConfiguration`)**:
  - `/dev/vda` (`layer1_base`, read-only): Layer 1 immutable EROFS rootfs (`base.erofs`)
  - `/dev/vdb` (`layer2_agents`, read-only): Layer 2 shared EROFS agents (`agents.erofs`)
  - `/dev/vdc` (`layer3_home`, read-write): Layer 3 per-account sparse `home.img`
  - Optional read-only `dm-verity` sidecars (`layer1_base_verity`, `layer2_agents_verity`)
- **Zero Host Filesystem Exposure**: Rejects `virtiofs_enabled == true` fail-closed, never imports or constructs directory-sharing devices, and asserts `directorySharingDevices.isEmpty`.
- **Zero Host NICs**: Rejects `virtio_net_enabled == true` fail-closed, never constructs virtual NICs, and asserts `networkDevices.isEmpty`. All guest egress traverses `tun0` -> `ChannelKind::NetFrame` over vsock -> host `smoltcp`.
- **Virtio-Vsock <-> Host UDS Bridge (`0600`)**: Attaches `VZVirtioSocketDeviceConfiguration` and binds a private `0600` Unix domain socket at `vsock_uds_path` (atomically published after `vm.start` succeeds). Each host connection bridges raw bytes directly to guest `AF_VSOCK` port `vsock_port` (`berth-guestd`), so Rust `AppleVzBackend::open_transport` speaks `berth_protocol::StreamMux` directly without wrapper framing.
- **Dynamic Memory Balloon**: Attaches `VZVirtioTraditionalMemoryBalloonDeviceConfiguration` when `balloon_enabled == true` and supports live `targetVirtualMachineMemorySize` reclamation via optional `--control-sock <PATH>` / `control_uds_path`.
- **Graceful Shutdown & Serial Console**: Handles `SIGTERM` / `SIGINT` via `vm.requestStop()` with bounded timeout escalation to `vm.stop()`, and streams `hvc0` serial output to `--console-log <PATH>` (or optional `console_log_path` in spec JSON, `0600`).

## Build & Sign on Apple Silicon macOS

Requires macOS 13+ on Apple Silicon (`arm64`) with Xcode Command Line Tools (`swift` 5.9+):

```bash
cd native/berth-vz
swift build -c release
codesign --entitlements entitlements.plist --force -s - .build/release/berth-vz
```

Verify host capabilities:

```bash
.build/release/berth-vz --probe
```

## CLI Reference

```bash
# Primary invocation used by Rust AppleVzBackend (src/vm/apple_vz.rs)
berth-vz --vm-spec /path/to/<vm_id>-vz-spec.json

# Equivalent alias with optional console log & live memory balloon control socket
berth-vz --spec /path/to/<vm_id>-vz-spec.json \
  --console-log /path/to/<vm_id>-console.log \
  --control-sock /path/to/<vm_id>-ctl.sock

# Capability probe (JSON to stdout; exit 0 on supported Apple Silicon host)
berth-vz --probe
```

## Contract Verification (Cross-Platform)

Run the contract test suite from Linux or macOS to verify field-for-field JSON parity with `src/vm/apple_vz.rs`, CLI flag parity, balanced Swift syntax, and zero forbidden VirtioFS/VirtioNet symbols:

```bash
python3 native/berth-vz/verify_contract.py
```
