#!/usr/bin/env bash
# Reproducible LTS Linux 6.12+ micro-VM kernel build + SHA-256 receipt generator.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ARCH=""
KERNEL_SRC=""
OUT_DIR=""
KERNEL_VERSION="6.12"
BASE_CONFIG="defconfig"
HYPERVISOR="kvm"
JOBS="$(nproc 2>/dev/null || echo 4)"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
CHECK_TOOLS_ONLY=0

usage() {
  cat <<'EOF'
Usage: build-kernel.sh --arch <x86_64|aarch64> --kernel-src <dir> --out-dir <dir> [options]

Options:
  --arch <x86_64|aarch64>       Target guest kernel architecture (required)
  --kernel-src <dir>            Path to Linux 6.12+ source tree (required unless --check-tools)
  --out-dir <dir>               Output directory for kernel binary + receipt (required unless --check-tools)
  --kernel-version <ver>        Kernel version label recorded in receipt (default: 6.12)
  --base-config <target>        Base Kconfig target before fragment merge (default: defconfig; e.g. allnoconfig)
  --hypervisor <kvm|hcs>        Target hypervisor profile (default: kvm; hcs disables virtio-vsock for Hyper-V hv_sock)
  --jobs <n>                    Parallel make jobs (default: nproc)
  --source-date-epoch <epoch>   Reproducible build timestamp (default: $SOURCE_DATE_EPOCH or 1735689600)
  --check-tools                 Validate host build prerequisites and exit
  -h, --help                    Show this help message
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      [[ $# -ge 2 ]] || die "--arch requires a value"
      ARCH="$2"
      shift 2
      ;;
    --kernel-src)
      [[ $# -ge 2 ]] || die "--kernel-src requires a value"
      KERNEL_SRC="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || die "--out-dir requires a value"
      OUT_DIR="$2"
      shift 2
      ;;
    --kernel-version)
      [[ $# -ge 2 ]] || die "--kernel-version requires a value"
      KERNEL_VERSION="$2"
      shift 2
      ;;
    --base-config)
      [[ $# -ge 2 ]] || die "--base-config requires a value"
      BASE_CONFIG="$2"
      shift 2
      ;;
    --hypervisor)
      [[ $# -ge 2 ]] || die "--hypervisor requires a value"
      HYPERVISOR="$2"
      shift 2
      ;;
    --jobs)
      [[ $# -ge 2 ]] || die "--jobs requires a value"
      JOBS="$2"
      shift 2
      ;;
    --source-date-epoch)
      [[ $# -ge 2 ]] || die "--source-date-epoch requires a value"
      SOURCE_DATE_EPOCH="$2"
      shift 2
      ;;
    --check-tools)
      CHECK_TOOLS_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

[[ -n "$ARCH" ]] || die "--arch is required (x86_64 or aarch64)"
case "$ARCH" in
  x86_64)
    KARCH="x86_64"
    ARCH_FRAG="${SCRIPT_DIR}/x86_64.config"
    TARGET_IMAGE="vmlinux"
    ARTIFACT_REL="vmlinux"
    ARTIFACT_EXT="vmlinux"
    CROSS_PREFIX_DEFAULT="x86_64-linux-gnu-"
    ;;
  aarch64)
    KARCH="arm64"
    ARCH_FRAG="${SCRIPT_DIR}/aarch64.config"
    TARGET_IMAGE="Image"
    ARTIFACT_REL="arch/arm64/boot/Image"
    ARTIFACT_EXT="Image"
    CROSS_PREFIX_DEFAULT="aarch64-linux-gnu-"
    ;;
  *)
    die "unsupported --arch '${ARCH}' (expected x86_64 or aarch64)"
    ;;
esac

case "$HYPERVISOR" in
  kvm|hcs) ;;
  *)
    die "unsupported --hypervisor '${HYPERVISOR}' (expected kvm or hcs)"
    ;;
esac

COMMON_FRAG="${SCRIPT_DIR}/common.config"
[[ -f "$COMMON_FRAG" ]] || die "missing common config fragment: ${COMMON_FRAG}"
[[ -f "$ARCH_FRAG" ]] || die "missing arch config fragment: ${ARCH_FRAG}"

HOST_ARCH="$(uname -m)"
CROSS_COMPILE="${CROSS_COMPILE:-}"
if [[ -z "$CROSS_COMPILE" && "$HOST_ARCH" != "$ARCH" ]]; then
  CROSS_COMPILE="$CROSS_PREFIX_DEFAULT"
fi

check_prerequisites() {
  local missing=()
  local req_tools=(make gcc bc flex bison perl sha256sum python3)
  local tool
  for tool in "${req_tools[@]}"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      missing+=("$tool")
    fi
  done

  if [[ -n "$CROSS_COMPILE" ]]; then
    if ! command -v "${CROSS_COMPILE}gcc" >/dev/null 2>&1; then
      missing+=("${CROSS_COMPILE}gcc")
    fi
  fi

  if [[ ${#missing[@]} -gt 0 ]]; then
    printf 'error: missing required kernel build tools: %s\n' "${missing[*]}" >&2
    printf 'hint (Debian/Ubuntu): sudo apt-get install -y build-essential bc flex bison libelf-dev libssl-dev' >&2
    if [[ "$ARCH" == "aarch64" && "$HOST_ARCH" != "aarch64" ]]; then
      printf ' gcc-aarch64-linux-gnu' >&2
    elif [[ "$ARCH" == "x86_64" && "$HOST_ARCH" != "x86_64" ]]; then
      printf ' gcc-x86-64-linux-gnu' >&2
    fi
    printf '\n' >&2
    exit 1
  fi
}

check_prerequisites

if [[ "$CHECK_TOOLS_ONLY" -eq 1 ]]; then
  printf 'ok: kernel build tools present for arch=%s (cross=%s)\n' "$ARCH" "${CROSS_COMPILE:-native}"
  exit 0
fi

[[ -n "$KERNEL_SRC" ]] || die "--kernel-src is required"
[[ -n "$OUT_DIR" ]] || die "--out-dir is required"
[[ -f "${KERNEL_SRC}/Makefile" ]] || die "invalid --kernel-src (Makefile not found): ${KERNEL_SRC}"
[[ -x "${KERNEL_SRC}/scripts/kconfig/merge_config.sh" || -f "${KERNEL_SRC}/scripts/kconfig/merge_config.sh" ]] \
  || die "kernel source missing scripts/kconfig/merge_config.sh: ${KERNEL_SRC}"

mkdir -p "$OUT_DIR"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/microvm-kernel-${ARCH}.XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT

# Enforce reproducible Kbuild environment.
export TZ=UTC
export LC_ALL=C
export SOURCE_DATE_EPOCH
export KBUILD_BUILD_TIMESTAMP
KBUILD_BUILD_TIMESTAMP="$(LC_ALL=C date -u -d "@${SOURCE_DATE_EPOCH}" '+%a %b %d %H:%M:%S UTC %Y')"
export KBUILD_BUILD_USER="builder"
export KBUILD_BUILD_HOST="reproducible"
export KBUILD_BUILD_VERSION="1"

MAKE_ARGS=(
  -C "$KERNEL_SRC"
  "O=${BUILD_DIR}"
  "ARCH=${KARCH}"
  "-j${JOBS}"
)
if [[ -n "$CROSS_COMPILE" ]]; then
  MAKE_ARGS+=("CROSS_COMPILE=${CROSS_COMPILE}")
fi

# Start from base Kconfig target (defconfig by default) and layer common + arch (+ optional hypervisor) fragments.
MERGE_FRAGS=("$COMMON_FRAG" "$ARCH_FRAG")
HCS_OVERRIDE_FRAG=""
if [[ "$HYPERVISOR" == "hcs" ]]; then
  HCS_OVERRIDE_FRAG="${BUILD_DIR}/hcs-override.config"
  cat > "$HCS_OVERRIDE_FRAG" <<'EOF'
# Windows Hyper-V HCS override: disable virtio-vsock so Hyper-V hv_sock does not hit -EBUSY.
# CONFIG_VIRTIO_VSOCKETS is not set
CONFIG_HYPERV_VSOCKETS=y
CONFIG_ZRAM_BACKEND_ZSTD=y
CONFIG_HVC_DRIVER=y
CONFIG_PCI_HYPERV=y
EOF
  MERGE_FRAGS+=("$HCS_OVERRIDE_FRAG")
fi

make "${MAKE_ARGS[@]}" "$BASE_CONFIG"
ARCH="${KARCH}" CROSS_COMPILE="${CROSS_COMPILE}" \
  bash "${KERNEL_SRC}/scripts/kconfig/merge_config.sh" -m -O "${BUILD_DIR}" \
  "${BUILD_DIR}/.config" "${MERGE_FRAGS[@]}"
make "${MAKE_ARGS[@]}" olddefconfig

# Fail closed if any required Kconfig setting was dropped by olddefconfig.
verify_kconfig_fragment() {
  local frag="$1"
  local cfg="${BUILD_DIR}/.config"
  local line key missing=()
  while IFS= read -r line; do
    if [[ "$line" =~ ^(CONFIG_[A-Za-z0-9_]+=y)$ ]]; then
      if [[ "$HYPERVISOR" == "hcs" && "$frag" != "$HCS_OVERRIDE_FRAG" && "$line" == "CONFIG_VIRTIO_VSOCKETS=y" ]]; then
        continue
      fi
      if ! grep -qxF "$line" "$cfg"; then
        missing+=("$line")
      fi
    elif [[ "$line" =~ ^#\ (CONFIG_[A-Za-z0-9_]+)\ is\ not\ set$ ]]; then
      key="${BASH_REMATCH[1]}"
      if grep -qE "^${key}=(y|m)$" "$cfg"; then
        missing+=("expected disabled: ${key}")
      fi
    fi
  done < "$frag"

  if [[ ${#missing[@]} -gt 0 ]]; then
    printf 'error: resolved kernel .config missing required options from %s:\n' "$frag" >&2
    printf '  - %s\n' "${missing[@]}" >&2
    exit 1
  fi
}

verify_kconfig_fragment "$COMMON_FRAG"
verify_kconfig_fragment "$ARCH_FRAG"
if [[ -n "$HCS_OVERRIDE_FRAG" ]]; then
  verify_kconfig_fragment "$HCS_OVERRIDE_FRAG"
fi

make "${MAKE_ARGS[@]}" "$TARGET_IMAGE"

BUILT_PATH="${BUILD_DIR}/${ARTIFACT_REL}"
[[ -f "$BUILT_PATH" ]] || die "expected kernel artifact not produced: ${BUILT_PATH}"

KERNEL_SHA256="$(sha256sum "$BUILT_PATH" | awk '{print $1}')"
CONFIG_SHA256="$(sha256sum "${BUILD_DIR}/.config" | awk '{print $1}')"
SIZE_BYTES="$(stat -c '%s' "$BUILT_PATH")"
SHORT_HASH="${KERNEL_SHA256:0:12}"

OUT_FILENAME="kernel-${ARCH}-${KERNEL_VERSION}-${SHORT_HASH}.${ARTIFACT_EXT}"
OUT_ARTIFACT="${OUT_DIR}/${OUT_FILENAME}"
OUT_CONFIG="${OUT_DIR}/kernel-${ARCH}-${KERNEL_VERSION}-${SHORT_HASH}.config"
OUT_RECEIPT="${OUT_DIR}/kernel-${ARCH}-${KERNEL_VERSION}-${SHORT_HASH}.receipt.json"

install -m 0644 "$BUILT_PATH" "${OUT_ARTIFACT}.tmp"
mv -f "${OUT_ARTIFACT}.tmp" "$OUT_ARTIFACT"
install -m 0644 "${BUILD_DIR}/.config" "${OUT_CONFIG}.tmp"
mv -f "${OUT_CONFIG}.tmp" "$OUT_CONFIG"

python3 - "$OUT_RECEIPT" "$OUT_FILENAME" "$ARCH" "$KERNEL_VERSION" "$KERNEL_SHA256" "$SIZE_BYTES" "$CONFIG_SHA256" "$SOURCE_DATE_EPOCH" <<'PY'
import datetime, json, os, sys
receipt_path, filename, arch, kver, sha256, size_bytes, cfg_sha, epoch_s = sys.argv[1:]
epoch = int(epoch_s)
built_at = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
payload = {
    "artifact_type": "kernel",
    "filename": filename,
    "arch": arch,
    "kernel_version": kver,
    "sha256": sha256,
    "size_bytes": int(size_bytes),
    "config_sha256": cfg_sha,
    "source_date_epoch": epoch,
    "built_at": built_at,
}
tmp = receipt_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2, sort_keys=True)
    fh.write("\n")
os.replace(tmp, receipt_path)
PY

printf 'built kernel: %s (sha256=%s, size=%s bytes)\n' "$OUT_ARTIFACT" "$KERNEL_SHA256" "$SIZE_BYTES"
printf 'receipt:      %s\n' "$OUT_RECEIPT"
