#!/usr/bin/env bash
# Build deterministic Layer 1 Base Rootfs EROFS (Debian 13 Trixie slim + glibc) + dm-verity.
# Host-side build script: guest image itself contains ZERO 'berth' filenames or env hints.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ARCH=""
OUT_DIR=""
INIT_BIN=""
SSHFS_BIN=""
ROOTFS_DIR=""
SUITE="trixie"
MIRROR="https://deb.debian.org/debian"
PACKAGES_FILE="${SCRIPT_DIR}/packages.list"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
FSTYPE="ext4"
EXT4_HEADROOM_MIB=192
SEPARATE_VERITY=0
BUILD_VHDX=0
CHECK_TOOLS_ONLY=0

usage() {
  cat <<'EOF'
Usage: build-base-erofs.sh --arch <x86_64|aarch64> --out-dir <dir> --init-bin <path> --sshfs-bin <path> [options]

Options:
  --arch <x86_64|aarch64>       Target guest architecture (required)
  --out-dir <dir>               Output directory for base-<digest>.<ext4|erofs> + receipt (required unless --check-tools)
  --init-bin <path>             Compiled guest init binary installed at /sbin/init (required unless --check-tools)
  --sshfs-bin <path>            Compiled sshfs binary installed at /usr/bin/sshfs (required unless --check-tools)
  --rootfs-dir <dir>            Optional pre-bootstrapped Debian 13 Trixie rootfs directory (skips mmdebstrap/debootstrap)
  --packages-file <path>        Package list file (default: images/base-rootfs/packages.list)
  --suite <name>                Debian suite (default: trixie)
  --mirror <url>                Debian APT mirror (default: https://deb.debian.org/debian)
  --source-date-epoch <epoch>   Reproducible timestamp (default: $SOURCE_DATE_EPOCH or 1735689600)
  --fstype <ext4|erofs>         Output rootfs filesystem format (default: ext4)
  --separate-verity             Emit external .verity file instead of appending hash tree to .erofs
  --vhdx                        Also package raw EROFS (+ appended verity) as deterministic Fixed MS-VHDX
  --check-tools                 Verify required host tools and exit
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
    --out-dir)
      [[ $# -ge 2 ]] || die "--out-dir requires a value"
      OUT_DIR="$2"
      shift 2
      ;;
    --init-bin)
      [[ $# -ge 2 ]] || die "--init-bin requires a value"
      INIT_BIN="$2"
      shift 2
      ;;
    --sshfs-bin)
      [[ $# -ge 2 ]] || die "--sshfs-bin requires a value"
      SSHFS_BIN="$2"
      shift 2
      ;;
    --rootfs-dir)
      [[ $# -ge 2 ]] || die "--rootfs-dir requires a value"
      ROOTFS_DIR="$2"
      shift 2
      ;;
    --packages-file)
      [[ $# -ge 2 ]] || die "--packages-file requires a value"
      PACKAGES_FILE="$2"
      shift 2
      ;;
    --suite)
      [[ $# -ge 2 ]] || die "--suite requires a value"
      SUITE="$2"
      shift 2
      ;;
    --mirror)
      [[ $# -ge 2 ]] || die "--mirror requires a value"
      MIRROR="$2"
      shift 2
      ;;
    --source-date-epoch)
      [[ $# -ge 2 ]] || die "--source-date-epoch requires a value"
      SOURCE_DATE_EPOCH="$2"
      shift 2
      ;;
    --fstype)
      [[ $# -ge 2 ]] || die "--fstype requires a value (erofs or ext4)"
      FSTYPE="$2"
      shift 2
      ;;
    --ext4-headroom-mib)
      [[ $# -ge 2 ]] || die "--ext4-headroom-mib requires a numeric value"
      EXT4_HEADROOM_MIB="$2"
      shift 2
      ;;
    --separate-verity)
      SEPARATE_VERITY=1
      shift
      ;;
    --vhdx)
      BUILD_VHDX=1
      shift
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
    DEB_ARCH="amd64"
    ELF_MACHINE=62
    ;;
  aarch64)
    DEB_ARCH="arm64"
    ELF_MACHINE=183
    ;;
  *)
    die "unsupported --arch '${ARCH}' (expected x86_64 or aarch64)"
    ;;
esac

BOOTSTRAPPER=""
if command -v mmdebstrap >/dev/null 2>&1; then
  BOOTSTRAPPER="mmdebstrap"
elif command -v debootstrap >/dev/null 2>&1; then
  BOOTSTRAPPER="debootstrap"
fi

case "$FSTYPE" in
  erofs|ext4) ;;
  *) die "unsupported --fstype '${FSTYPE}' (expected erofs or ext4)" ;;
esac

check_prerequisites() {
  local missing=()
  local tool
  local fs_tools=(veritysetup sha256sum python3 truncate localedef)
  if [[ "$FSTYPE" == "ext4" ]]; then
    fs_tools+=(mkfs.ext4 e2fsck)
  else
    fs_tools+=(mkfs.erofs)
  fi
  for tool in "${fs_tools[@]}"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      missing+=("$tool")
    fi
  done

  if [[ -z "$ROOTFS_DIR" && -z "$BOOTSTRAPPER" ]]; then
    missing+=("mmdebstrap|debootstrap")
  fi

  local host_arch
  host_arch="$(uname -m)"
  if [[ -z "$ROOTFS_DIR" && "$host_arch" != "$ARCH" ]]; then
    if [[ "$ARCH" == "aarch64" ]] && ! command -v qemu-aarch64-static >/dev/null 2>&1; then
      missing+=("qemu-aarch64-static")
    elif [[ "$ARCH" == "x86_64" ]] && ! command -v qemu-x86_64-static >/dev/null 2>&1; then
      missing+=("qemu-x86_64-static")
    fi
  fi

  if [[ "$BUILD_VHDX" -eq 1 && ! -f "${SCRIPT_DIR}/../manifest/raw_to_vhdx.py" ]]; then
    die "missing raw_to_vhdx.py packager at ${SCRIPT_DIR}/../manifest/raw_to_vhdx.py"
  fi

  if [[ ${#missing[@]} -gt 0 ]]; then
    printf 'error: missing required Layer 1 build tools: %s\n' "${missing[*]}" >&2
    printf 'hint (Debian/Ubuntu): sudo apt-get install -y erofs-utils cryptsetup-bin mmdebstrap qemu-user-static\n' >&2
    exit 1
  fi
}

check_prerequisites

if [[ "$CHECK_TOOLS_ONLY" -eq 1 ]]; then
  printf 'ok: Layer 1 build tools present for arch=%s (bootstrapper=%s)\n' "$ARCH" "${BOOTSTRAPPER:-prebootstrapped}"
  exit 0
fi

[[ -n "$OUT_DIR" ]] || die "--out-dir is required"
[[ -n "$INIT_BIN" ]] || die "--init-bin is required"
[[ -n "$SSHFS_BIN" ]] || die "--sshfs-bin is required"
[[ -f "$INIT_BIN" ]] || die "--init-bin not found: ${INIT_BIN}"
[[ -f "$SSHFS_BIN" ]] || die "--sshfs-bin not found: ${SSHFS_BIN}"
[[ -f "$PACKAGES_FILE" ]] || die "--packages-file not found: ${PACKAGES_FILE}"
[[ -f "${SCRIPT_DIR}/workstation-info.sh" ]] || die "missing workstation-info.sh in ${SCRIPT_DIR}"

verify_elf_arch() {
  local bin_path="$1"
  local expected_machine="$2"
  python3 - "$bin_path" "$expected_machine" <<'PY'
import struct, sys
path, expected = sys.argv[1], int(sys.argv[2])
with open(path, "rb") as fh:
    hdr = fh.read(20)
if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
    sys.stderr.write(f"error: {path} is not a valid ELF binary\n")
    sys.exit(1)
e_machine = struct.unpack("<H", hdr[18:20])[0]
if e_machine != expected:
    sys.stderr.write(f"error: ELF architecture mismatch for {path}: got e_machine={e_machine}, expected {expected}\n")
    sys.exit(1)
PY
}

verify_elf_arch "$INIT_BIN" "$ELF_MACHINE"
verify_elf_arch "$SSHFS_BIN" "$ELF_MACHINE"

# Read curated Debian packages (ignore blanks and comments).
mapfile -t PACKAGES < <(grep -vE '^[[:space:]]*(#|$)' "$PACKAGES_FILE")
[[ ${#PACKAGES[@]} -gt 0 ]] || die "packages list is empty: ${PACKAGES_FILE}"
PACKAGES_CSV="$(IFS=,; echo "${PACKAGES[*]}")"

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/microvm-base-${ARCH}.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

STAGE_DIR="${WORK_DIR}/rootfs"
mkdir -p "$STAGE_DIR"

export TZ=UTC
export LC_ALL=C
export SOURCE_DATE_EPOCH

if [[ -n "$ROOTFS_DIR" ]]; then
  [[ -d "$ROOTFS_DIR" ]] || die "--rootfs-dir does not exist: ${ROOTFS_DIR}"
  cp -a "${ROOTFS_DIR}/." "$STAGE_DIR/"
else
  if [[ "$BOOTSTRAPPER" == "mmdebstrap" ]]; then
    mmdebstrap \
      --arch="$DEB_ARCH" \
      --variant=minbase \
      --include="$PACKAGES_CSV" \
      --dpkgopt='path-exclude=/usr/share/doc/*' \
      --dpkgopt='path-exclude=/usr/share/man/*' \
      --dpkgopt='path-exclude=/usr/share/info/*' \
      "$SUITE" "$STAGE_DIR" "$MIRROR"
  else
    debootstrap \
      --arch="$DEB_ARCH" \
      --variant=minbase \
      --include="$PACKAGES_CSV" \
      "$SUITE" "$STAGE_DIR" "$MIRROR"
  fi
fi

# Strip volatile APT/log/machine state for reproducible read-only images.
rm -rf \
  "${STAGE_DIR}/var/lib/apt/lists"/* \
  "${STAGE_DIR}/var/cache/apt/archives"/*.deb \
  "${STAGE_DIR}/var/cache/apt/archives/partial"/* \
  "${STAGE_DIR}/var/cache/apt/"*.bin \
  "${STAGE_DIR}/var/log"/* \
  "${STAGE_DIR}/var/cache/ldconfig/aux-cache" \
  "${STAGE_DIR}/tmp"/* \
  "${STAGE_DIR}/run"/* 2>/dev/null || true

mkdir -p "${STAGE_DIR}/etc" "${STAGE_DIR}/sbin" "${STAGE_DIR}/usr/bin" "${STAGE_DIR}/usr/local/bin" "${STAGE_DIR}/etc/profile.d"
: > "${STAGE_DIR}/etc/machine-id"

# Install neutral guest binaries & workstation-info helper (zero product-name leakage).
install -m 0755 "$INIT_BIN" "${STAGE_DIR}/sbin/init"
install -m 0755 "$SSHFS_BIN" "${STAGE_DIR}/usr/bin/sshfs"
install -m 0755 "${SCRIPT_DIR}/workstation-info.sh" "${STAGE_DIR}/usr/local/bin/workstation-info"

# Create neutral empty mountpoints for runtime mounts & Layer 2/3 attachment.
install -d -m 0755 \
  "${STAGE_DIR}/opt/tools" \
  "${STAGE_DIR}/home/dev" \
  "${STAGE_DIR}/workspace" \
  "${STAGE_DIR}/mnt/workstation" \
  "${STAGE_DIR}/run/sys-state"
install -d -m 0700 "${STAGE_DIR}/home/dev/.ssh"
install -d -m 1777 "${STAGE_DIR}/tmp/inbox"

# Neutral hostname, hosts, DNS symlink, workstation SSH client config, PATH profile, and unprivileged 'dev' user entry.
printf 'devbox\n' > "${STAGE_DIR}/etc/hostname"
cat > "${STAGE_DIR}/etc/hosts" <<'EOF'
127.0.0.1 localhost devbox
10.200.0.10 workstation
::1       localhost ip6-localhost ip6-loopback
EOF

ln -sf /run/resolv.conf "${STAGE_DIR}/etc/resolv.conf"

mkdir -p "${STAGE_DIR}/etc/ssh/ssh_config.d"
cat > "${STAGE_DIR}/etc/ssh/ssh_config.d/workstation.conf" <<'EOF'
Host workstation
    HostName 10.200.0.10
    Port 22
    User workstation
    IdentityFile /run/sys-state/workstation_id
    UserKnownHostsFile /run/sys-state/workstation_known_hosts
    StrictHostKeyChecking yes
    IdentitiesOnly yes
    BatchMode yes
EOF
chmod 0644 "${STAGE_DIR}/etc/ssh/ssh_config.d/workstation.conf"

cat > "${STAGE_DIR}/etc/profile.d/tools-path.sh" <<'EOF'
export PATH="/usr/local/bin:/opt/tools/bin:/usr/bin:/bin"
EOF
chmod 0644 "${STAGE_DIR}/etc/profile.d/tools-path.sh"

if [[ -f "${STAGE_DIR}/etc/group" ]] && ! grep -q '^dev:' "${STAGE_DIR}/etc/group"; then
  printf 'dev:x:1000:\n' >> "${STAGE_DIR}/etc/group"
fi
if [[ -f "${STAGE_DIR}/etc/passwd" ]] && ! grep -q '^dev:' "${STAGE_DIR}/etc/passwd"; then
  printf 'dev:x:1000:1000:Developer:/home/dev:/bin/bash\n' >> "${STAGE_DIR}/etc/passwd"
fi

# Compile curated UTF-8 regional locales into glibc locale-archive so guest
# sessions never fall back silently to C.UTF-8.
REGIONAL_LOCALES=(
  "en_US.UTF-8"
  "en_SG.UTF-8"
  "ja_JP.UTF-8"
  "en_AU.UTF-8"
  "en_GB.UTF-8"
  "en_HK.UTF-8"
  "de_DE.UTF-8"
  "fr_FR.UTF-8"
  "ko_KR.UTF-8"
  "zh_TW.UTF-8"
)

LOCALE_I18NPATH=""
if [[ -d "${STAGE_DIR}/usr/share/i18n/locales" && -d "${STAGE_DIR}/usr/share/i18n/charmaps" ]]; then
  LOCALE_I18NPATH="${STAGE_DIR}/usr/share/i18n"
elif [[ -d "/usr/share/i18n/locales" && -d "/usr/share/i18n/charmaps" ]]; then
  LOCALE_I18NPATH="/usr/share/i18n"
else
  die "missing i18n locale definitions in ${STAGE_DIR}/usr/share/i18n or host /usr/share/i18n"
fi

mkdir -p "${STAGE_DIR}/usr/lib/locale"
rm -f "${STAGE_DIR}/usr/lib/locale/locale-archive"
: > "${STAGE_DIR}/etc/locale.gen"
for loc in "${REGIONAL_LOCALES[@]}"; do
  printf '%s UTF-8\n' "$loc" >> "${STAGE_DIR}/etc/locale.gen"
  loc_base="${loc%%.*}"
  I18NPATH="${LOCALE_I18NPATH}" localedef \
    --little-endian \
    --prefix="${STAGE_DIR}" \
    -i "${loc_base}" \
    -f UTF-8 \
    "${loc}"
done
chmod 0644 "${STAGE_DIR}/etc/locale.gen" "${STAGE_DIR}/usr/lib/locale/locale-archive"

# Fail-closed regional data audit: verify compiled glibc locale-archive entries
# (magic 0xde020109) and key /usr/share/zoneinfo files exist in the staged rootfs.
python3 - "$STAGE_DIR" "${REGIONAL_LOCALES[@]}" <<'PY'
import os, struct, sys

stage = sys.argv[1]
required_locales = sys.argv[2:]
archive_path = os.path.join(stage, "usr/lib/locale/locale-archive")

if not os.path.isfile(archive_path):
    sys.stderr.write(f"error: missing compiled locale-archive: {archive_path}\n")
    sys.exit(1)

with open(archive_path, "rb") as fh:
    data = fh.read()

if len(data) < 56:
    sys.stderr.write(f"error: truncated locale-archive ({len(data)} bytes)\n")
    sys.exit(1)

magic, _serial, nh_off, _nh_used, nh_size, str_off, str_used = struct.unpack_from("<7I", data, 0)
if magic != 0xDE020109:
    sys.stderr.write(f"error: invalid locale-archive magic: {hex(magic)} (expected 0xde020109)\n")
    sys.exit(1)

if nh_size == 0 or nh_off + nh_size * 12 > len(data) or str_off + str_used > len(data):
    sys.stderr.write("error: corrupt locale-archive header offsets\n")
    sys.exit(1)

archive_names = set()
str_end = str_off + str_used
for idx in range(nh_size):
    _h, name_off, locrec_off = struct.unpack_from("<3I", data, nh_off + idx * 12)
    if locrec_off == 0 or name_off < str_off or name_off >= str_end:
        continue
    if locrec_off + 64 > len(data):
        sys.stderr.write(
            f"error: corrupt locale-archive record offset {locrec_off} exceeds archive size {len(data)}\n"
        )
        sys.exit(1)
    if not any(data[locrec_off : locrec_off + 64]):
        sys.stderr.write(
            f"error: empty zero-filled locale-archive record at offset {locrec_off}\n"
        )
        sys.exit(1)
    nul = data.find(b"\x00", name_off, str_end)
    if nul == -1:
        nul = str_end
    archive_names.add(data[name_off:nul].decode("utf-8", errors="replace"))

def normalize_glibc(loc: str) -> str:
    base, sep, mod = loc.partition("@")
    if "." in base:
        lang, codeset = base.split(".", 1)
        clean = "".join(ch.lower() for ch in codeset if ch.isalnum())
        base = f"{lang}.{clean}"
    return f"{base}@{mod}" if sep else base

missing_locales = [
    loc for loc in required_locales
    if loc not in archive_names and normalize_glibc(loc) not in archive_names
]
if missing_locales:
    sys.stderr.write(
        f"error: locale-archive missing required locales: {', '.join(missing_locales)} "
        f"(present: {sorted(archive_names)})\n"
    )
    sys.exit(1)

zoneinfo_root = os.path.realpath(os.path.join(stage, "usr/share/zoneinfo"))
required_zones = (
    "UTC",
    "Etc/UTC",
    "Asia/Singapore",
    "America/Los_Angeles",
    "America/Chicago",
    "America/New_York",
    "Asia/Tokyo",
    "Australia/Sydney",
    "Europe/London",
    "Europe/Berlin",
    "Asia/Hong_Kong",
    "Asia/Seoul",
    "Asia/Taipei",
)
missing_zones = []
for tz in required_zones:
    candidate = os.path.join(stage, "usr/share/zoneinfo", tz)
    resolved = os.path.realpath(candidate)
    if not os.path.isfile(candidate) or not (resolved == zoneinfo_root or resolved.startswith(zoneinfo_root + os.sep)):
        missing_zones.append(tz)
if missing_zones:
    sys.stderr.write(f"error: /usr/share/zoneinfo missing required zones: {', '.join(missing_zones)}\n")
    sys.exit(1)
PY

# Fail-closed neutrality audit: guarantee ZERO 'berth' path names or env hints inside guest rootfs.
python3 - "$STAGE_DIR" <<'PY'
import os, re, sys

stage = sys.argv[1]
bad_name = re.compile(r"berth", re.IGNORECASE)
bad_env = re.compile(r"\bberth\b|BERTH_", re.IGNORECASE)
violations = []

for root, dirs, files in os.walk(stage, followlinks=False):
    rel_root = os.path.relpath(root, stage)
    for name in dirs + files:
        if bad_name.search(name):
            violations.append(f"forbidden path name: {os.path.join(rel_root, name)}")
    for name in files:
        full = os.path.join(root, name)
        rel = os.path.relpath(full, stage)
        if os.path.islink(full):
            target = os.readlink(full)
            if bad_name.search(target):
                violations.append(f"forbidden symlink target: {rel} -> {target}")
        elif rel.startswith(("etc/", "usr/local/bin/")):
            try:
                with open(full, "rb") as fh:
                    raw = fh.read(1024 * 1024)
                if b"\x00" not in raw:
                    text = raw.decode("utf-8", errors="ignore")
                    if bad_env.search(text):
                        violations.append(f"forbidden hint in {rel}")
            except OSError:
                pass

if violations:
    sys.stderr.write("error: guest neutrality check failed:\n")
    for item in violations:
        sys.stderr.write(f"  - {item}\n")
    sys.exit(1)
PY

FS_UUID="$(python3 -c 'import sys, uuid; print(uuid.uuid5(uuid.NAMESPACE_URL, f"layer1-base:{sys.argv[1]}:{sys.argv[2]}:{sys.argv[3]}:{sys.argv[4]}"))' "$ARCH" "$SUITE" "$FSTYPE" "$SOURCE_DATE_EPOCH")"

if [[ "$FSTYPE" == "ext4" ]]; then
  TMP_IMG="${WORK_DIR}/base.ext4"
  CONTENT_MIB="$(du -sm "$STAGE_DIR" | awk '{print $1}')"
  FILE_COUNT="$(find "$STAGE_DIR" | wc -l)"
  INODE_COUNT="$(( FILE_COUNT * 2 + 16384 ))"
  [[ "$INODE_COUNT" -ge 32768 ]] || INODE_COUNT=32768
  # Account for journal, inode tables, block metadata, and usable writable headroom.
  INODE_MIB="$(( (INODE_COUNT * 256) / (1024 * 1024) + 16 ))"
  TOTAL_MIB="$(( ((CONTENT_MIB + EXT4_HEADROOM_MIB + INODE_MIB + 64 + 3) / 4) * 4 ))"
  truncate -s "${TOTAL_MIB}M" "$TMP_IMG"
  E2FSPROGS_FAKE_TIME="${SOURCE_DATE_EPOCH}" mkfs.ext4 \
    -q -F \
    -d "$STAGE_DIR" \
    -L rootfs \
    -U "${FS_UUID}" \
    -b 4096 \
    -N "${INODE_COUNT}" \
    -m 1 \
    -E "root_owner=0:0" \
    "$TMP_IMG"
  # Verify clean superblock & zero corruption before verity/SHA-256 hashing.
  e2fsck -fy "$TMP_IMG" >/dev/null || {
    rc=$?
    [[ $rc -le 1 ]] || die "e2fsck failed with code ${rc}"
  }
else
  TMP_IMG="${WORK_DIR}/base.erofs"
  mkfs.erofs \
    -zlz4hc,9 \
    -T "${SOURCE_DATE_EPOCH}" \
    -U "${FS_UUID}" \
    --force-uid=0 \
    --force-gid=0 \
    "$TMP_IMG" "$STAGE_DIR"
fi

# Pad data region to 4096-byte dm-verity block boundary.
RAW_SIZE="$(stat -c '%s' "$TMP_IMG")"
DATA_SIZE="$(( ((RAW_SIZE + 4095) / 4096) * 4096 ))"
DATA_BLOCKS="$(( DATA_SIZE / 4096 ))"
truncate -s "$DATA_SIZE" "$TMP_IMG"

# Deterministic 32-byte salt derived from rootfs data image digest.
VERITY_SALT="$(sha256sum "$TMP_IMG" | awk '{print $1}')"

if [[ "$SEPARATE_VERITY" -eq 1 ]]; then
  TMP_VERITY="${WORK_DIR}/base.${FSTYPE}.verity"
  VERITY_OUT="$(veritysetup format \
    --data-blocks="$DATA_BLOCKS" \
    --data-block-size=4096 \
    --hash-block-size=4096 \
    --hash=sha256 \
    --salt="$VERITY_SALT" \
    "$TMP_IMG" "$TMP_VERITY")"
  HASH_OFFSET=0
else
  VERITY_OUT="$(veritysetup format \
    --data-blocks="$DATA_BLOCKS" \
    --data-block-size=4096 \
    --hash-block-size=4096 \
    --hash=sha256 \
    --salt="$VERITY_SALT" \
    --hash-offset="$DATA_SIZE" \
    "$TMP_IMG" "$TMP_IMG")"
  HASH_OFFSET="$DATA_SIZE"
fi

VERITY_ROOT_HASH="$(printf '%s\n' "$VERITY_OUT" | awk -F':[[:space:]]*' '/^Root hash:/ {print $2; exit}')"
[[ "$VERITY_ROOT_HASH" =~ ^[0-9a-f]{64}$ ]] || die "failed to parse dm-verity root hash"

if [[ "$SEPARATE_VERITY" -eq 1 ]]; then
  veritysetup verify "$TMP_IMG" "$TMP_VERITY" "$VERITY_ROOT_HASH"
else
  veritysetup verify --hash-offset="$HASH_OFFSET" "$TMP_IMG" "$TMP_IMG" "$VERITY_ROOT_HASH"
fi

FINAL_SHA256="$(sha256sum "$TMP_IMG" | awk '{print $1}')"
FINAL_SIZE="$(stat -c '%s' "$TMP_IMG")"
SHORT_HASH="${FINAL_SHA256:0:12}"

OUT_FILENAME="base-${SHORT_HASH}.${FSTYPE}"
OUT_IMAGE="${OUT_DIR}/${OUT_FILENAME}"
OUT_RECEIPT="${OUT_DIR}/base-${SHORT_HASH}.receipt.json"
VERITY_LAYOUT="appended"
VERITY_FILENAME=""
VERITY_SHA256=""
VERITY_SIZE=""
VHDX_FILENAME=""
VHDX_SHA256=""
VHDX_SIZE=""

install -m 0644 "$TMP_IMG" "${OUT_IMAGE}.tmp"
mv -f "${OUT_IMAGE}.tmp" "$OUT_IMAGE"

if [[ "$SEPARATE_VERITY" -eq 1 ]]; then
  VERITY_LAYOUT="separate"
  VERITY_FILENAME="${OUT_FILENAME}.verity"
  VERITY_SHA256="$(sha256sum "$TMP_VERITY" | awk '{print $1}')"
  VERITY_SIZE="$(stat -c '%s' "$TMP_VERITY")"
  install -m 0644 "$TMP_VERITY" "${OUT_DIR}/${VERITY_FILENAME}.tmp"
  mv -f "${OUT_DIR}/${VERITY_FILENAME}.tmp" "${OUT_DIR}/${VERITY_FILENAME}"
fi

if [[ "$BUILD_VHDX" -eq 1 ]]; then
  VHDX_FILENAME="base-${SHORT_HASH}.vhdx"
  VHDX_META="$(python3 "${SCRIPT_DIR}/../manifest/raw_to_vhdx.py" \
    --input "$OUT_IMAGE" \
    --output "${OUT_DIR}/${VHDX_FILENAME}" \
    --verify)"
  VHDX_SHA256="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["vhdx_sha256"])' "$VHDX_META")"
  VHDX_SIZE="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["vhdx_size_bytes"])' "$VHDX_META")"
fi

python3 - "$OUT_RECEIPT" "$OUT_FILENAME" "$ARCH" "$SUITE" "$FSTYPE" "$FINAL_SHA256" "$FINAL_SIZE" \
  "$VERITY_ROOT_HASH" "$VERITY_SALT" "$DATA_BLOCKS" "$HASH_OFFSET" \
  "$VERITY_LAYOUT" "$VERITY_FILENAME" "$VERITY_SHA256" "$VERITY_SIZE" \
  "$VHDX_FILENAME" "$VHDX_SHA256" "$VHDX_SIZE" "$SOURCE_DATE_EPOCH" <<'PY'
import datetime, json, os, sys
(
    receipt_path, filename, arch, suite, fstype, sha256, size_bytes,
    root_hash, salt, data_blocks, hash_offset,
    verity_layout, verity_file, verity_sha256, verity_size,
    vhdx_file, vhdx_sha256, vhdx_size, epoch_s,
) = sys.argv[1:]
epoch = int(epoch_s)
payload = {
    "artifact_type": "base_layer",
    "filename": filename,
    "arch": arch,
    "suite": suite,
    "compression": "none" if fstype == "ext4" else "lz4",
    "sha256": sha256,
    "size_bytes": int(size_bytes),
    "verity_layout": verity_layout,
    "verity_root_hash": root_hash,
    "verity_salt": salt,
    "data_blocks": int(data_blocks),
    "data_block_size": 4096,
    "hash_block_size": 4096,
    "hash_offset_bytes": int(hash_offset),
    "source_date_epoch": epoch,
    "built_at": datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
if fstype == "ext4":
    payload["fs_format"] = "ext4"
if verity_file:
    payload["verity_filename"] = verity_file
    payload["verity_sha256"] = verity_sha256
    payload["verity_size_bytes"] = int(verity_size)
if vhdx_file:
    payload["vhdx_filename"] = vhdx_file
    payload["vhdx_sha256"] = vhdx_sha256
    payload["vhdx_size_bytes"] = int(vhdx_size)
tmp = receipt_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2, sort_keys=True)
    fh.write("\n")
os.replace(tmp, receipt_path)
PY

printf 'built base layer: %s (sha256=%s, verity_root=%s, blocks=%s)\n' \
  "$OUT_IMAGE" "$FINAL_SHA256" "$VERITY_ROOT_HASH" "$DATA_BLOCKS"
printf 'receipt:          %s\n' "$OUT_RECEIPT"
