# 3-Layer Immutable Micro-VM Image, Kernel & Signed Generation Pipeline

This directory builds, verifies, signs, publishes, rolls back, and garbage-collects immutable micro-VM image generations for `x86_64` (Firecracker / KVM / Windows HCS direct boot) and `aarch64` (Apple Virtualization.framework / ARM64 KVM / Firecracker).

## 3-Layer Architecture

| Layer | Artifact | Format & Integrity | Purpose |
|---|---|---|---|
| **Kernel** | `kernel-<arch>-<ver>-<sha12>.{vmlinux,Image}` | Uncompressed direct-boot kernel + SHA-256 receipt | Monolithic Linux 6.12+ kernel (`dm-verity`, EROFS LZ4/ZSTD, vsock, Hyper-V / Apple VZ / Firecracker virtio) |
| **Layer 1 (Base)** | `base-<sha12>.erofs` | Debian 13 Trixie slim (`glibc`) EROFS+LZ4 + `dm-verity` Merkle tree | Minimal neutral rootfs (`/sbin/init`, `/usr/bin/sshfs`, `/usr/local/bin/workstation-info`, empty mountpoints) |
| **Layer 2 (Agents)** | `agents-<sha12>.erofs` | EROFS (`lz4` or `zstd`) + `dm-verity` Merkle tree | Shared read-only `/opt/tools` containing verified Linux agent binaries (`claude`, `codex`, `agy`, `grok`) and statusline scripts (`footer_common.py`) |
| **Layer 3 (Runtime)** | Ephemeral tmpfs / per-VM overlay | Mounted at boot | Per-session writable state (`/home/dev`, `/workspace`, `/mnt/workstation`, `/run/sys-state`, `/tmp/inbox`) |

> **Why Debian 13 Trixie (`glibc`) is mandatory for Layer 1:** Official Linux `claude 2.1.355` (326 MB) and `agy 1.6.2` (375 MB) dynamically link `GLIBC_2.26`, so musl-based rootfs images cannot execute them.

> **Guest Neutrality Invariant:** Layer 1 contains zero `berth` filenames, symlinks, or environment hints. Host-compiled `berth-guestd` is installed at `/sbin/init`, `berth-sshfs` at `/usr/bin/sshfs`, and the read-only `/usr/local/bin/workstation-info` helper reads neutral `/run/sys-state/workstation.json`.

## Directory Layout

- `kernel/`: `common.config`, `x86_64.config`, `aarch64.config`, `build-kernel.sh`
- `base-rootfs/`: `packages.list`, `workstation-info.sh`, `build-base-erofs.sh`
- `agents-layer/`: `agents-manifest.toml`, `build-agents-erofs.sh`
- `manifest/`: `generation.py` (schema v1, Ed25519 sign/verify, atomic publish/rollback, live-VM refs, safe GC)
- `tests/`: `test_manifest.py`

## Host Build Prerequisites (Debian / Ubuntu)

```bash
# Kernel build
sudo apt-get install -y build-essential bc flex bison libelf-dev libssl-dev gcc-aarch64-linux-gnu

# Layer 1 & Layer 2 EROFS + dm-verity + Debian rootfs bootstrap
sudo apt-get install -y erofs-utils cryptsetup-bin mmdebstrap qemu-user-static

# Manifest signing & verification (zero external Python packages required)
sudo apt-get install -y openssl python3
```

Check prerequisites per stage without starting a build:

```bash
bash images/kernel/build-kernel.sh --arch x86_64 --check-tools
bash images/base-rootfs/build-base-erofs.sh --arch x86_64 --check-tools
bash images/agents-layer/build-agents-erofs.sh --arch x86_64 --check-tools
```

## Build & Release Workflow

Use a fixed `SOURCE_DATE_EPOCH` for bit-reproducible artifacts. Build outputs should live in an isolated local workspace (e.g. `~/.agent-work/runtime/image-build/`), never inside a synchronized cloud folder.

### 1. Build Kernel

```bash
export SOURCE_DATE_EPOCH=1735689600
OUT=/tmp/image-out/x86_64

bash images/kernel/build-kernel.sh \
  --arch x86_64 \
  --kernel-src /path/to/linux-6.12 \
  --out-dir "$OUT"
```

### 2. Build Layer 1 Base Rootfs EROFS + dm-verity

```bash
bash images/base-rootfs/build-base-erofs.sh \
  --arch x86_64 \
  --init-bin /path/to/berth-guestd \
  --sshfs-bin /path/to/berth-sshfs \
  --out-dir "$OUT"
```

### 3. Build Layer 2 Shared Agents EROFS + dm-verity

```bash
# Default LZ4HC (fast cold-start paging) or --compression zstd for size/latency benchmarking
bash images/agents-layer/build-agents-erofs.sh \
  --arch x86_64 \
  --binaries-dir /path/to/verified-linux-x86_64-agents \
  --statusline-dir /path/to/statusline-scripts \
  --compression lz4 \
  --out-dir "$OUT"
```

To add a 5th or 6th agent binary later, append a single `[[agents]]` block (plus optional `[agents.sha256]` pins) to `images/agents-layer/agents-manifest.toml`. Pass `--require-pins` in release builds to fail closed on any unpinned binary.

### 4. Sign, Verify, Publish, Track Live VMs, Rollback & GC

```bash
# Generate an Ed25519 release keypair (keep signing.priv.pem offline / 0600)
python3 images/manifest/generation.py keygen \
  --priv /secure/keys/release.priv.pem \
  --pub  /secure/keys/release.pub.pem

# Assemble and sign GenerationManifest v1 from the 3 layer receipts
python3 images/manifest/generation.py build \
  --generation-id gen-20261223-001 \
  --arch x86_64 \
  --kernel-receipt "$OUT"/kernel-*.receipt.json \
  --base-receipt   "$OUT"/base-*.receipt.json \
  --agents-receipt "$OUT"/agents-*.receipt.json \
  --priv-key /secure/keys/release.priv.pem \
  --out "$OUT"/manifest.json

# Verify signature + on-disk artifact sizes & SHA-256 digests
python3 images/manifest/generation.py verify \
  --manifest "$OUT"/manifest.json \
  --pub-key /secure/keys/release.pub.pem \
  --artifacts-dir "$OUT"

# Atomically publish generation into a local generation store
STORE=/var/lib/microvm-images
python3 images/manifest/generation.py publish \
  --store "$STORE" \
  --manifest "$OUT"/manifest.json \
  --pub-key /secure/keys/release.pub.pem \
  --artifacts-dir "$OUT"

# Pin a live VM before boot and release on shutdown
python3 images/manifest/generation.py ref-add --store "$STORE" --vm-id vm-01
python3 images/manifest/generation.py ref-remove --store "$STORE" --vm-id vm-01

# Atomic rollback to previous generation (re-verifies Ed25519 signature)
python3 images/manifest/generation.py rollback \
  --store "$STORE" \
  --pub-key /secure/keys/release.pub.pem

# Safe GC: NEVER deletes active, previous-rollback, or live-referenced generations
python3 images/manifest/generation.py gc --store "$STORE" --dry-run
python3 images/manifest/generation.py gc --store "$STORE"
```

## Verification Checks

```bash
for f in images/kernel/*.sh images/base-rootfs/*.sh images/agents-layer/*.sh; do
  bash -n "$f"
done
python3 -m unittest discover -s images/tests -v
```
