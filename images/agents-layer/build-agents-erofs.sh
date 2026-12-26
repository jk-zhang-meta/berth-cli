#!/usr/bin/env bash
# Build deterministic Layer 2 Shared Agents EROFS + dm-verity from agents-manifest.toml.
# Supports --compression lz4|zstd for image size vs. cold-start latency benchmarking.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ARCH=""
MANIFEST_PATH="${SCRIPT_DIR}/agents-manifest.toml"
BINARIES_DIR=""
STATUSLINE_DIR=""
OUT_DIR=""
COMPRESSION="lz4"
FSTYPE="erofs"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
REQUIRE_PINS=0
SEPARATE_VERITY=0
BUILD_VHDX=0
CHECK_TOOLS_ONLY=0

usage() {
  cat <<'EOF'
Usage: build-agents-erofs.sh --arch <x86_64|aarch64> --binaries-dir <dir> --out-dir <dir> [options]

Options:
  --arch <x86_64|aarch64>       Target guest architecture (required)
  --binaries-dir <dir>          Directory containing verified Linux agent binaries (<id> or <id>/...) (required unless --check-tools)
  --statusline-dir <dir>        Directory containing footer_common.py and per-agent statusline scripts
  --manifest <path>             Declarative agents catalog (default: images/agents-layer/agents-manifest.toml)
  --out-dir <dir>               Output directory for agents-<digest>.erofs + receipt (required unless --check-tools)
  --compression <lz4|zstd>      EROFS compression codec for benchmarking (default: lz4)
  --source-date-epoch <epoch>   Reproducible timestamp (default: $SOURCE_DATE_EPOCH or 1735689600)
  --require-pins                Fail closed if any agent lacks a non-empty SHA-256 pin in manifest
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
    --manifest)
      [[ $# -ge 2 ]] || die "--manifest requires a value"
      MANIFEST_PATH="$2"
      shift 2
      ;;
    --binaries-dir)
      [[ $# -ge 2 ]] || die "--binaries-dir requires a value"
      BINARIES_DIR="$2"
      shift 2
      ;;
    --statusline-dir)
      [[ $# -ge 2 ]] || die "--statusline-dir requires a value"
      STATUSLINE_DIR="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || die "--out-dir requires a value"
      OUT_DIR="$2"
      shift 2
      ;;
    --compression)
      [[ $# -ge 2 ]] || die "--compression requires a value"
      COMPRESSION="$2"
      shift 2
      ;;
    --fstype)
      [[ $# -ge 2 ]] || die "--fstype requires a value (erofs or ext4)"
      FSTYPE="$2"
      shift 2
      ;;
    --source-date-epoch)
      [[ $# -ge 2 ]] || die "--source-date-epoch requires a value"
      SOURCE_DATE_EPOCH="$2"
      shift 2
      ;;
    --require-pins)
      REQUIRE_PINS=1
      shift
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
  x86_64)  ELF_MACHINE=62 ;;
  aarch64) ELF_MACHINE=183 ;;
  *)       die "unsupported --arch '${ARCH}' (expected x86_64 or aarch64)" ;;
esac

case "$COMPRESSION" in
  lz4)  EROFS_ZOPT="-zlz4hc,9" ;;
  zstd) EROFS_ZOPT="-zzstd,9" ;;
  *)    die "unsupported --compression '${COMPRESSION}' (expected lz4 or zstd)" ;;
esac

case "$FSTYPE" in
  erofs|ext4) ;;
  *) die "unsupported --fstype '${FSTYPE}' (expected erofs or ext4)" ;;
esac

check_prerequisites() {
  local missing=()
  local tool
  local fs_tools=(veritysetup sha256sum python3 truncate)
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

  if [[ "$BUILD_VHDX" -eq 1 && ! -f "${SCRIPT_DIR}/../manifest/raw_to_vhdx.py" ]]; then
    die "missing raw_to_vhdx.py packager at ${SCRIPT_DIR}/../manifest/raw_to_vhdx.py"
  fi

  if [[ ${#missing[@]} -gt 0 ]]; then
    printf 'error: missing required Layer 2 build tools: %s\n' "${missing[*]}" >&2
    printf 'hint (Debian/Ubuntu): sudo apt-get install -y erofs-utils cryptsetup-bin\n' >&2
    exit 1
  fi
}

check_prerequisites

if [[ "$CHECK_TOOLS_ONLY" -eq 1 ]]; then
  printf 'ok: Layer 2 build tools present for arch=%s (compression=%s)\n' "$ARCH" "$COMPRESSION"
  exit 0
fi

[[ -n "$BINARIES_DIR" ]] || die "--binaries-dir is required"
[[ -n "$OUT_DIR" ]] || die "--out-dir is required"
[[ -d "$BINARIES_DIR" ]] || die "--binaries-dir not found: ${BINARIES_DIR}"
[[ -f "$MANIFEST_PATH" ]] || die "--manifest not found: ${MANIFEST_PATH}"
if [[ -n "$STATUSLINE_DIR" && ! -d "$STATUSLINE_DIR" ]]; then
  die "--statusline-dir not found: ${STATUSLINE_DIR}"
fi

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/microvm-agents-${ARCH}.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

STAGE_DIR="${WORK_DIR}/opt-tools"
AGENTS_META_JSON="${WORK_DIR}/agents-resolved.json"
mkdir -p "${STAGE_DIR}/bin" "${STAGE_DIR}/etc" "${STAGE_DIR}/statusline"

export TZ=UTC
export LC_ALL=C
export SOURCE_DATE_EPOCH

# Parse agents-manifest.toml via stdlib tomllib, verify arch & SHA-256 pins, and stage Layer 2 tree.
python3 - "$MANIFEST_PATH" "$ARCH" "$ELF_MACHINE" "$BINARIES_DIR" "$STATUSLINE_DIR" \
  "$STAGE_DIR" "$AGENTS_META_JSON" "$REQUIRE_PINS" <<'PY'
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import sys
import tomllib

(
    manifest_path,
    arch,
    elf_machine_s,
    binaries_dir,
    statusline_dir,
    stage_dir,
    out_meta_json,
    require_pins_s,
) = sys.argv[1:]
elf_machine = int(elf_machine_s)
require_pins = require_pins_s == "1"

with open(manifest_path, "rb") as fh:
    catalog = tomllib.load(fh)

if catalog.get("schema_version") != 1:
    sys.exit(f"error: unsupported agents-manifest schema_version: {catalog.get('schema_version')!r}")

mount_root = catalog.get("mount_root", "/opt/tools").rstrip("/")
if not mount_root.startswith("/"):
    sys.exit(f"error: mount_root must be absolute, got: {mount_root!r}")

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def rel_inside_mount(abs_path: str) -> str:
    prefix = mount_root + "/"
    if not abs_path.startswith(prefix):
        sys.exit(f"error: path {abs_path!r} must reside under mount_root {mount_root!r}")
    rel = abs_path[len(prefix):]
    if not rel or rel.startswith("/") or ".." in rel.split("/"):
        sys.exit(f"error: unsafe relative path derived from {abs_path!r}")
    return rel

def check_elf_arch_if_elf(path: str) -> None:
    with open(path, "rb") as f:
        hdr = f.read(20)
    if len(hdr) >= 20 and hdr[:4] == b"\x7fELF":
        got = struct.unpack("<H", hdr[18:20])[0]
        if got != elf_machine:
            sys.exit(
                f"error: ELF architecture mismatch for {path}: got e_machine={got}, expected {elf_machine} ({arch})"
            )

def copy_file_mode(src: str, dst: str, mode: int) -> None:
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    os.chmod(dst, mode)

# Stage shared statusline common script when --statusline-dir is supplied.
statusline_cfg = catalog.get("statusline") or {}
common_script = statusline_cfg.get("common_script")
if statusline_dir and common_script:
    src_common = os.path.join(statusline_dir, common_script)
    if not os.path.isfile(src_common):
        sys.exit(f"error: missing required statusline common script: {src_common}")
    copy_file_mode(src_common, os.path.join(stage_dir, "statusline", os.path.basename(common_script)), 0o644)

agents_cfg = catalog.get("agents") or []
if not agents_cfg:
    sys.exit("error: agents-manifest.toml declares zero [[agents]] entries")

hex64 = re.compile(r"^[0-9a-f]{64}$")
resolved_agents = []
symlinks = []
seen_ids = set()

for entry in agents_cfg:
    agent_id = entry.get("id", "")
    if not re.match(r"^[a-z0-9][a-z0-9._-]{0,63}$", agent_id):
        sys.exit(f"error: invalid agent id: {agent_id!r}")
    if agent_id in seen_ids:
        sys.exit(f"error: duplicate agent id in manifest: {agent_id!r}")
    seen_ids.add(agent_id)

    arches = entry.get("arches") or []
    if arch not in arches:
        continue

    version = str(entry.get("version") or "unknown")
    binary_path = entry.get("binary_path", "")
    symlink_path = entry.get("symlink_path", "")
    rel_bin = rel_inside_mount(binary_path)

    # Locate binary in --binaries-dir: accept <dir>/<id> or <dir>/<arch>/<id> or <dir>/<id>/<basename>.
    bin_basename = os.path.basename(rel_bin)
    candidates = [
        os.path.join(binaries_dir, agent_id),
        os.path.join(binaries_dir, arch, agent_id),
        os.path.join(binaries_dir, agent_id, bin_basename),
        os.path.join(binaries_dir, bin_basename),
    ]
    src_bin = next((p for p in candidates if os.path.isfile(p)), None)
    if not src_bin:
        sys.exit(f"error: binary for agent '{agent_id}' (arch={arch}) not found under {binaries_dir}")

    check_elf_arch_if_elf(src_bin)
    actual_sha = sha256_file(src_bin)

    pins = entry.get("sha256") or {}
    expected_sha = str(pins.get(arch) or "").strip().lower()
    if expected_sha:
        if not hex64.match(expected_sha):
            sys.exit(f"error: invalid sha256 pin for {agent_id} ({arch}): {expected_sha!r}")
        if actual_sha != expected_sha:
            sys.exit(
                f"error: sha256 mismatch for agent '{agent_id}' ({arch}): "
                f"expected {expected_sha}, got {actual_sha}"
            )
    elif require_pins:
        sys.exit(f"error: --require-pins set but agent '{agent_id}' ({arch}) has no sha256 pin")

    dst_bin = os.path.join(stage_dir, rel_bin)
    copy_file_mode(src_bin, dst_bin, 0o755)

    # Stage optional companion assets (statusline scripts or extra bundled files).
    for asset in entry.get("companion_assets") or []:
        if ".." in asset.split("/") or asset.startswith("/"):
            sys.exit(f"error: unsafe companion asset path for '{agent_id}': {asset!r}")
        dst_asset = os.path.join(stage_dir, asset)
        if asset.startswith("statusline/"):
            if not statusline_dir:
                continue
            src_asset = os.path.join(statusline_dir, asset[len("statusline/"):])
            if not os.path.isfile(src_asset):
                sys.exit(f"error: missing statusline asset for '{agent_id}': {src_asset}")
            mode = 0o755 if os.access(src_asset, os.X_OK) else 0o644
            copy_file_mode(src_asset, dst_asset, mode)
        else:
            src_asset = os.path.join(binaries_dir, agent_id, asset)
            if not os.path.exists(src_asset):
                src_asset = os.path.join(binaries_dir, asset)
            if os.path.isdir(src_asset):
                shutil.copytree(src_asset, dst_asset, dirs_exist_ok=True)
            elif os.path.isfile(src_asset):
                mode = stat.S_IMODE(os.stat(src_asset).st_mode)
                copy_file_mode(src_asset, dst_asset, mode)
            else:
                sys.exit(f"error: missing companion asset for '{agent_id}': {asset}")

    resolved_agents.append({
        "id": agent_id,
        "version": version,
        "sha256": actual_sha,
    })
    if symlink_path:
        symlinks.append({"link": symlink_path, "target": binary_path})

if not resolved_agents:
    sys.exit(f"error: no agents in {manifest_path} match arch={arch}")

symlinks_path = os.path.join(stage_dir, "etc", "symlinks.json")
with open(symlinks_path, "w", encoding="utf-8") as fh:
    json.dump({"symlinks": symlinks}, fh, indent=2, sort_keys=True)
    fh.write("\n")

with open(out_meta_json, "w", encoding="utf-8") as fh:
    json.dump(resolved_agents, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY

FS_UUID="$(python3 -c 'import sys, uuid; print(uuid.uuid5(uuid.NAMESPACE_URL, f"layer2-agents:{sys.argv[1]}:{sys.argv[2]}:{sys.argv[3]}:{sys.argv[4]}"))' "$ARCH" "$FSTYPE" "$COMPRESSION" "$SOURCE_DATE_EPOCH")"

if [[ "$FSTYPE" == "ext4" ]]; then
  TMP_IMG="${WORK_DIR}/agents.ext4"
  CONTENT_MIB="$(du -sm "$STAGE_DIR" | awk '{print $1}')"
  FILE_COUNT="$(find "$STAGE_DIR" | wc -l)"
  INODE_COUNT="$(( FILE_COUNT + 4096 ))"
  [[ "$INODE_COUNT" -ge 16384 ]] || INODE_COUNT=16384
  INODE_MIB="$(( (INODE_COUNT * 256) / (1024 * 1024) + 16 ))"
  TOTAL_MIB="$(( ((CONTENT_MIB + INODE_MIB + 64 + 3) / 4) * 4 ))"
  truncate -s "${TOTAL_MIB}M" "$TMP_IMG"
  E2FSPROGS_FAKE_TIME="${SOURCE_DATE_EPOCH}" mkfs.ext4 \
    -q -F \
    -d "$STAGE_DIR" \
    -L tools \
    -U "${FS_UUID}" \
    -b 4096 \
    -N "${INODE_COUNT}" \
    -m 0 \
    -O ^has_journal \
    -E "root_owner=0:0" \
    "$TMP_IMG"
  e2fsck -fy "$TMP_IMG" >/dev/null || {
    rc=$?
    [[ $rc -le 1 ]] || die "e2fsck failed with code ${rc}"
  }
else
  TMP_IMG="${WORK_DIR}/agents.erofs"
  mkfs.erofs \
    "$EROFS_ZOPT" \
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

VERITY_SALT="$(sha256sum "$TMP_IMG" | awk '{print $1}')"

if [[ "$SEPARATE_VERITY" -eq 1 ]]; then
  TMP_VERITY="${WORK_DIR}/agents.${FSTYPE}.verity"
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

OUT_FILENAME="agents-${SHORT_HASH}.${FSTYPE}"
OUT_IMAGE="${OUT_DIR}/${OUT_FILENAME}"
OUT_RECEIPT="${OUT_DIR}/agents-${SHORT_HASH}.receipt.json"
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
  VHDX_FILENAME="agents-${SHORT_HASH}.vhdx"
  VHDX_META="$(python3 "${SCRIPT_DIR}/../manifest/raw_to_vhdx.py" \
    --input "$OUT_IMAGE" \
    --output "${OUT_DIR}/${VHDX_FILENAME}" \
    --verify)"
  VHDX_SHA256="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["vhdx_sha256"])' "$VHDX_META")"
  VHDX_SIZE="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["vhdx_size_bytes"])' "$VHDX_META")"
fi

python3 - "$OUT_RECEIPT" "$OUT_FILENAME" "$ARCH" "$FSTYPE" "$COMPRESSION" "$FINAL_SHA256" "$FINAL_SIZE" \
  "$VERITY_ROOT_HASH" "$VERITY_SALT" "$DATA_BLOCKS" "$HASH_OFFSET" \
  "$VERITY_LAYOUT" "$VERITY_FILENAME" "$VERITY_SHA256" "$VERITY_SIZE" \
  "$VHDX_FILENAME" "$VHDX_SHA256" "$VHDX_SIZE" \
  "$AGENTS_META_JSON" "$SOURCE_DATE_EPOCH" <<'PY'
import datetime, json, os, sys
(
    receipt_path, filename, arch, fstype, compression, sha256, size_bytes,
    root_hash, salt, data_blocks, hash_offset,
    verity_layout, verity_file, verity_sha256, verity_size,
    vhdx_file, vhdx_sha256, vhdx_size, agents_json_path, epoch_s,
) = sys.argv[1:]
epoch = int(epoch_s)
with open(agents_json_path, "r", encoding="utf-8") as fh:
    agents = json.load(fh)
payload = {
    "artifact_type": "agents_layer",
    "filename": filename,
    "arch": arch,
    "compression": "none" if fstype == "ext4" else compression,
    "sha256": sha256,
    "size_bytes": int(size_bytes),
    "verity_layout": verity_layout,
    "verity_root_hash": root_hash,
    "verity_salt": salt,
    "data_blocks": int(data_blocks),
    "data_block_size": 4096,
    "hash_block_size": 4096,
    "hash_offset_bytes": int(hash_offset),
    "agents": agents,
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

printf 'built agents layer: %s (compression=%s, sha256=%s, verity_root=%s, blocks=%s)\n' \
  "$OUT_IMAGE" "$COMPRESSION" "$FINAL_SHA256" "$VERITY_ROOT_HASH" "$DATA_BLOCKS"
printf 'receipt:            %s\n' "$OUT_RECEIPT"
