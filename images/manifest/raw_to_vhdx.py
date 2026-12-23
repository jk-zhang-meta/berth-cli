#!/usr/bin/env python3
"""Deterministic pure-Python stdlib Fixed MS-VHDX packager for raw EROFS (+ dm-verity) images.

Wraps any raw disk image (e.g., Layer 1 base EROFS or Layer 2 agents EROFS with appended
dm-verity tree) into a bit-reproducible, [MS-VHDX]-compliant Fixed VHDX container suitable
for Windows HCS direct boot — with ZERO external tools or third-party packages.

File layout (all regions 1 MiB aligned per [MS-VHDX]):
  0x000000 .. 0x010000  (64 KiB)  File Type Identifier ("vhdxfile" + UTF-16LE creator)
  0x010000 .. 0x020000  (64 KiB)  Header 1 (4 KiB + CRC-32C, SequenceNumber=1, Version=1 @ +66)
  0x020000 .. 0x030000  (64 KiB)  Header 2 (4 KiB + CRC-32C, SequenceNumber=2, Version=1 @ +66)
  0x030000 .. 0x040000  (64 KiB)  Region Table 1 (64 KiB + CRC-32C: BAT + Metadata)
  0x040000 .. 0x050000  (64 KiB)  Region Table 2 (exact copy of Region Table 1)
  0x050000 .. 0x100000 (704 KiB)  Reserved (zeroed)
  0x100000 .. 0x200000   (1 MiB)  Log Region (zeroed; LogGuid == 0)
  0x200000 .. 0x300000   (1 MiB)  Metadata Region (FileParams, DiskSize, Page83, SectorSizes)
  0x300000 .. +bat_len  (>=1 MiB) BAT Region (1:1 PAYLOAD_BLOCK_FULLY_PRESENT entries)
  payload_offset .. EOF           Contiguous Fixed Payload Blocks (1 MiB aligned)
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import hashlib
import json
import os
import struct
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

MIB = 1024 * 1024
KIB64 = 64 * 1024
HEADER_BYTES = 4096

FILE_TYPE_OFFSET = 0x00_0000
HEADER1_OFFSET = 0x01_0000
HEADER2_OFFSET = 0x02_0000
REGION1_OFFSET = 0x03_0000
REGION2_OFFSET = 0x04_0000
LOG_OFFSET = 0x10_0000
LOG_LENGTH = 1 * MIB
METADATA_OFFSET = 0x20_0000
METADATA_LENGTH = 1 * MIB
BAT_OFFSET = 0x30_0000

VHDX_FILE_SIGNATURE = b"vhdxfile"
VHDX_HEADER_SIGNATURE = b"head"
VHDX_REGION_SIGNATURE = b"regi"
VHDX_METADATA_SIGNATURE = b"metadata"
VHDX_VERSION = 1

DEFAULT_BLOCK_SIZE = 1 * MIB
MIN_BLOCK_SIZE = 1 * MIB
MAX_BLOCK_SIZE = 256 * MIB
LOGICAL_SECTOR_SIZE = 512
PHYSICAL_SECTOR_SIZE = 4096

PAYLOAD_BLOCK_FULLY_PRESENT = 6
SB_BLOCK_NOT_PRESENT = 0

# [MS-VHDX] File Parameters flags
FILE_PARAM_LEAVE_BLOCKS_ALLOCATED = 1 << 0
FILE_PARAM_HAS_PARENT = 1 << 1

# [MS-VHDX] Metadata Table Entry flags
META_FLAG_IS_USER = 1 << 0
META_FLAG_IS_VIRTUAL_DISK = 1 << 1
META_FLAG_IS_REQUIRED = 1 << 2

# [MS-VHDX] Known Region Table GUIDs
REGION_BAT_GUID = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08")
REGION_METADATA_GUID = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E")

# [MS-VHDX] Mandatory Metadata Item GUIDs
META_FILE_PARAMETERS_GUID = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
META_VIRTUAL_DISK_SIZE_GUID = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
META_PAGE83_DATA_GUID = uuid.UUID("BECA12AB-B2E6-4523-93EF-C309E000C746")
META_LOGICAL_SECTOR_SIZE_GUID = uuid.UUID("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
META_PHYSICAL_SECTOR_SIZE_GUID = uuid.UUID("CDA348C7-445D-4471-9CC9-E9885251C556")

CREATOR_STRING = "berth raw_to_vhdx"
IO_CHUNK_SIZE = 1 * MIB


class VhdxFormatError(ValueError):
    """Raised when VHDX parameters or on-disk structures violate [MS-VHDX]."""


def _build_crc32c_table() -> tuple[int, ...]:
    poly = 0x82F63B78  # Reflected Castagnoli CRC-32C polynomial
    table: list[int] = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ poly if (crc & 1) else (crc >> 1)
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE = _build_crc32c_table()


def crc32c(data: bytes | bytearray | memoryview) -> int:
    """Compute IEEE/iSCSI CRC-32C (Castagnoli) checksum."""
    table = _CRC32C_TABLE
    crc = 0xFFFFFFFF
    for byte in data:
        crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def _align_up(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment


def _validate_geometry(
    raw_size: int,
    block_size: int,
    logical_sector_size: int,
    physical_sector_size: int,
) -> tuple[int, int, int, int, int]:
    if raw_size <= 0:
        raise VhdxFormatError(f"input raw image must be non-empty (got {raw_size} bytes)")
    if (
        block_size < MIN_BLOCK_SIZE
        or block_size > MAX_BLOCK_SIZE
        or (block_size & (block_size - 1)) != 0
    ):
        raise VhdxFormatError(
            f"block_size must be a power of 2 in [{MIN_BLOCK_SIZE}, {MAX_BLOCK_SIZE}], got {block_size}"
        )
    if logical_sector_size not in (512, 4096):
        raise VhdxFormatError(f"logical_sector_size must be 512 or 4096, got {logical_sector_size}")
    if physical_sector_size not in (512, 4096) or physical_sector_size < logical_sector_size:
        raise VhdxFormatError(
            f"physical_sector_size must be 512 or 4096 and >= logical_sector_size, got {physical_sector_size}"
        )

    virtual_disk_size = _align_up(raw_size, logical_sector_size)
    chunk_ratio = ((1 << 23) * logical_sector_size) // block_size
    data_blocks_count = (virtual_disk_size + block_size - 1) // block_size
    total_bat_entries = data_blocks_count + (data_blocks_count - 1) // chunk_ratio
    bat_length = max(MIB, _align_up(total_bat_entries * 8, MIB))
    return virtual_disk_size, chunk_ratio, data_blocks_count, total_bat_entries, bat_length


def _build_file_type_id() -> bytes:
    buf = bytearray(KIB64)
    buf[0:8] = VHDX_FILE_SIGNATURE
    creator_bytes = CREATOR_STRING.encode("utf-16-le")[:512]
    buf[8 : 8 + len(creator_bytes)] = creator_bytes
    return bytes(buf)


def _build_header(
    sequence_number: int,
    file_write_guid: uuid.UUID,
    data_write_guid: uuid.UUID,
) -> bytes:
    buf = bytearray(HEADER_BYTES)
    # 0..4 Signature ("head"), 4..8 Checksum (0 during CRC), 8..16 SequenceNumber
    struct.pack_into("<4sIQ", buf, 0, VHDX_HEADER_SIGNATURE, 0, sequence_number)
    # 16..32 FileWriteGuid, 32..48 DataWriteGuid, 48..64 LogGuid (all zero = clean)
    buf[16:32] = file_write_guid.bytes_le
    buf[32:48] = data_write_guid.bytes_le
    # 64..66 LogVersion (0), 66..68 Version (1), 68..72 LogLength, 72..80 LogOffset
    struct.pack_into("<HHIQ", buf, 64, 0, VHDX_VERSION, LOG_LENGTH, LOG_OFFSET)
    checksum = crc32c(buf)
    struct.pack_into("<I", buf, 4, checksum)
    return bytes(buf)


def _build_region_table(bat_offset: int, bat_length: int) -> bytes:
    buf = bytearray(KIB64)
    # 0..4 Signature ("regi"), 4..8 Checksum (0 during CRC), 8..12 EntryCount (2), 12..16 Reserved
    struct.pack_into("<4sIII", buf, 0, VHDX_REGION_SIGNATURE, 0, 2, 0)
    # Entry 0: BAT Region
    struct.pack_into("<16sQII", buf, 16, REGION_BAT_GUID.bytes_le, bat_offset, bat_length, 1)
    # Entry 1: Metadata Region
    struct.pack_into("<16sQII", buf, 48, REGION_METADATA_GUID.bytes_le, METADATA_OFFSET, METADATA_LENGTH, 1)
    checksum = crc32c(buf)
    struct.pack_into("<I", buf, 4, checksum)
    return bytes(buf)


def _build_metadata_region(
    block_size: int,
    virtual_disk_size: int,
    page83_guid: uuid.UUID,
    logical_sector_size: int,
    physical_sector_size: int,
) -> bytes:
    buf = bytearray(METADATA_LENGTH)
    items: list[tuple[uuid.UUID, int, bytes]] = [
        (
            META_FILE_PARAMETERS_GUID,
            META_FLAG_IS_REQUIRED,
            struct.pack("<II", block_size, FILE_PARAM_LEAVE_BLOCKS_ALLOCATED),
        ),
        (
            META_VIRTUAL_DISK_SIZE_GUID,
            META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED,
            struct.pack("<Q", virtual_disk_size),
        ),
        (
            META_PAGE83_DATA_GUID,
            META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED,
            page83_guid.bytes_le,
        ),
        (
            META_LOGICAL_SECTOR_SIZE_GUID,
            META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED,
            struct.pack("<I", logical_sector_size),
        ),
        (
            META_PHYSICAL_SECTOR_SIZE_GUID,
            META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED,
            struct.pack("<I", physical_sector_size),
        ),
    ]

    # Metadata Table Header (32 bytes): Signature (8), Reserved (2), EntryCount (2), Reserved2 (20)
    struct.pack_into("<8sHH", buf, 0, VHDX_METADATA_SIGNATURE, 0, len(items))

    # Metadata item values MUST begin at offset >= 64 KiB within the Metadata Region.
    item_offset = KIB64
    for idx, (item_guid, flags, payload) in enumerate(items):
        struct.pack_into(
            "<16sIIII",
            buf,
            32 + idx * 32,
            item_guid.bytes_le,
            item_offset,
            len(payload),
            flags,
            0,
        )
        buf[item_offset : item_offset + len(payload)] = payload
        item_offset += len(payload)

    return bytes(buf)


def _build_bat_region(
    data_blocks_count: int,
    chunk_ratio: int,
    block_size: int,
    bat_length: int,
    payload_offset: int,
) -> bytes:
    buf = bytearray(bat_length)
    for block_idx in range(data_blocks_count):
        bat_idx = block_idx + (block_idx // chunk_ratio)
        file_offset_mb = (payload_offset + block_idx * block_size) // MIB
        entry = (file_offset_mb << 20) | PAYLOAD_BLOCK_FULLY_PRESENT
        struct.pack_into("<Q", buf, bat_idx * 8, entry)
    return bytes(buf)


def _sha256_file_and_size(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(IO_CHUNK_SIZE), b""):
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


@dataclasses.dataclass(frozen=True)
class VhdxBuildResult:
    vhdx_path: Path
    vhdx_filename: str
    vhdx_sha256: str
    vhdx_size_bytes: int
    raw_sha256: str
    raw_size_bytes: int
    virtual_disk_size: int
    block_size: int
    data_blocks_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "vhdx_filename": self.vhdx_filename,
            "vhdx_sha256": self.vhdx_sha256,
            "vhdx_size_bytes": self.vhdx_size_bytes,
            "raw_sha256": self.raw_sha256,
            "raw_size_bytes": self.raw_size_bytes,
            "virtual_disk_size": self.virtual_disk_size,
            "block_size": self.block_size,
            "data_blocks_count": self.data_blocks_count,
        }


def convert_raw_to_fixed_vhdx(
    src_path: Path | str,
    dst_path: Path | str,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    logical_sector_size: int = LOGICAL_SECTOR_SIZE,
    physical_sector_size: int = PHYSICAL_SECTOR_SIZE,
) -> VhdxBuildResult:
    """Wrap a raw disk image into a deterministic Fixed MS-VHDX file atomically."""
    src = Path(src_path)
    dst = Path(dst_path)
    if not src.is_file():
        raise FileNotFoundError(f"input raw image not found: {src}")

    raw_sha256, raw_size = _sha256_file_and_size(src)
    virtual_disk_size, chunk_ratio, data_blocks_count, _, bat_length = _validate_geometry(
        raw_size, block_size, logical_sector_size, physical_sector_size
    )
    payload_offset = BAT_OFFSET + bat_length

    # Deterministic GUIDs derived from raw content + geometry -> bit-reproducible VHDX.
    seed = f"{raw_sha256}:{virtual_disk_size}:{block_size}:{logical_sector_size}:{physical_sector_size}"
    file_write_guid = uuid.uuid5(uuid.NAMESPACE_URL, f"vhdx:file-write:{seed}")
    data_write_guid = uuid.uuid5(uuid.NAMESPACE_URL, f"vhdx:data-write:{seed}")
    page83_guid = uuid.uuid5(uuid.NAMESPACE_URL, f"vhdx:page83:{seed}")

    header_section = bytearray(MIB)
    header_section[FILE_TYPE_OFFSET : FILE_TYPE_OFFSET + KIB64] = _build_file_type_id()
    header_section[HEADER1_OFFSET : HEADER1_OFFSET + HEADER_BYTES] = _build_header(
        1, file_write_guid, data_write_guid
    )
    header_section[HEADER2_OFFSET : HEADER2_OFFSET + HEADER_BYTES] = _build_header(
        2, file_write_guid, data_write_guid
    )
    region_table = _build_region_table(BAT_OFFSET, bat_length)
    header_section[REGION1_OFFSET : REGION1_OFFSET + KIB64] = region_table
    header_section[REGION2_OFFSET : REGION2_OFFSET + KIB64] = region_table

    log_region = bytes(LOG_LENGTH)
    metadata_region = _build_metadata_region(
        block_size=block_size,
        virtual_disk_size=virtual_disk_size,
        page83_guid=page83_guid,
        logical_sector_size=logical_sector_size,
        physical_sector_size=physical_sector_size,
    )
    bat_region = _build_bat_region(
        data_blocks_count=data_blocks_count,
        chunk_ratio=chunk_ratio,
        block_size=block_size,
        bat_length=bat_length,
        payload_offset=payload_offset,
    )

    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=str(dst.parent))
    tmp_path = Path(tmp_name)
    out_digest = hashlib.sha256()
    written = 0

    def write_chunk(fh: Any, data: bytes | bytearray) -> None:
        nonlocal written
        fh.write(data)
        out_digest.update(data)
        written += len(data)

    try:
        with os.fdopen(fd, "wb") as out_fh:
            write_chunk(out_fh, header_section)
            write_chunk(out_fh, log_region)
            write_chunk(out_fh, metadata_region)
            write_chunk(out_fh, bat_region)

            with src.open("rb") as in_fh:
                copied = 0
                for chunk in iter(lambda: in_fh.read(IO_CHUNK_SIZE), b""):
                    write_chunk(out_fh, chunk)
                    copied += len(chunk)
                if copied != raw_size:
                    raise VhdxFormatError(f"input size changed during packaging: expected {raw_size}, read {copied}")

            total_payload_bytes = data_blocks_count * block_size
            pad_remaining = total_payload_bytes - raw_size
            zero_chunk = bytes(min(IO_CHUNK_SIZE, pad_remaining))
            while pad_remaining > 0:
                step = min(len(zero_chunk), pad_remaining)
                write_chunk(out_fh, zero_chunk[:step])
                pad_remaining -= step

            out_fh.flush()
            os.fsync(out_fh.fileno())

        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, dst)
        dir_fd = os.open(str(dst.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise

    expected_file_size = payload_offset + data_blocks_count * block_size
    if written != expected_file_size:
        raise VhdxFormatError(f"internal VHDX size mismatch: wrote {written}, expected {expected_file_size}")

    return VhdxBuildResult(
        vhdx_path=dst,
        vhdx_filename=dst.name,
        vhdx_sha256=out_digest.hexdigest(),
        vhdx_size_bytes=written,
        raw_sha256=raw_sha256,
        raw_size_bytes=raw_size,
        virtual_disk_size=virtual_disk_size,
        block_size=block_size,
        data_blocks_count=data_blocks_count,
    )


def _verify_header(section: bytes, label: str) -> dict[str, Any]:
    if len(section) != HEADER_BYTES:
        raise VhdxFormatError(f"{label}: expected {HEADER_BYTES} bytes, got {len(section)}")
    sig, stored_crc, seq = struct.unpack_from("<4sIQ", section, 0)
    if sig != VHDX_HEADER_SIGNATURE:
        raise VhdxFormatError(f"{label}: bad signature {sig!r}")
    zeroed = bytearray(section)
    zeroed[4:8] = b"\x00\x00\x00\x00"
    calc_crc = crc32c(zeroed)
    if stored_crc != calc_crc:
        raise VhdxFormatError(f"{label}: CRC-32C mismatch (stored={stored_crc:#010x}, calc={calc_crc:#010x})")
    log_version, version, log_length, log_offset = struct.unpack_from("<HHIQ", section, 64)
    if version != VHDX_VERSION:
        raise VhdxFormatError(f"{label}: unsupported VHDX Version={version} at offset 66 (expected {VHDX_VERSION})")
    if log_version != 0:
        raise VhdxFormatError(f"{label}: unsupported LogVersion={log_version}")
    if log_length % MIB != 0 or log_offset % MIB != 0 or (log_length > 0 and log_offset < MIB):
        raise VhdxFormatError(f"{label}: invalid log geometry offset={log_offset} length={log_length}")
    return {
        "sequence_number": seq,
        "checksum": stored_crc,
        "version": version,
        "log_version": log_version,
        "log_length": log_length,
        "log_offset": log_offset,
        "file_write_guid": str(uuid.UUID(bytes_le=section[16:32])),
        "data_write_guid": str(uuid.UUID(bytes_le=section[32:48])),
        "log_guid": str(uuid.UUID(bytes_le=section[48:64])),
    }


def _verify_region_table(section: bytes, label: str) -> dict[uuid.UUID, tuple[int, int, int]]:
    if len(section) != KIB64:
        raise VhdxFormatError(f"{label}: expected {KIB64} bytes, got {len(section)}")
    sig, stored_crc, entry_count, reserved = struct.unpack_from("<4sIII", section, 0)
    if sig != VHDX_REGION_SIGNATURE:
        raise VhdxFormatError(f"{label}: bad signature {sig!r}")
    if reserved != 0:
        raise VhdxFormatError(f"{label}: non-zero reserved field {reserved}")
    if entry_count == 0 or entry_count > 2047:
        raise VhdxFormatError(f"{label}: invalid entry_count {entry_count}")
    zeroed = bytearray(section)
    zeroed[4:8] = b"\x00\x00\x00\x00"
    calc_crc = crc32c(zeroed)
    if stored_crc != calc_crc:
        raise VhdxFormatError(f"{label}: CRC-32C mismatch (stored={stored_crc:#010x}, calc={calc_crc:#010x})")

    entries: dict[uuid.UUID, tuple[int, int, int]] = {}
    for idx in range(entry_count):
        raw_guid, file_offset, length, required = struct.unpack_from("<16sQII", section, 16 + idx * 32)
        region_guid = uuid.UUID(bytes_le=raw_guid)
        if file_offset % MIB != 0 or length % MIB != 0 or file_offset < MIB or length == 0:
            raise VhdxFormatError(
                f"{label}: region {region_guid} has invalid offset={file_offset} or length={length}"
            )
        entries[region_guid] = (file_offset, length, required)
    return entries


def inspect_and_verify_vhdx(vhdx_path: Path | str) -> dict[str, Any]:
    """Validate [MS-VHDX] headers, CRC-32C checksums, region tables, metadata, and Fixed BAT."""
    path = Path(vhdx_path)
    file_size = path.stat().st_size
    if file_size < 4 * MIB or file_size % MIB != 0:
        raise VhdxFormatError(f"invalid VHDX file size {file_size} (must be >= 4 MiB and 1 MiB aligned)")

    with path.open("rb") as fh:
        header_section = fh.read(MIB)
        if len(header_section) != MIB:
            raise VhdxFormatError("truncated VHDX header section")
        if header_section[0:8] != VHDX_FILE_SIGNATURE:
            raise VhdxFormatError("missing 'vhdxfile' signature at offset 0")

        h1 = _verify_header(header_section[HEADER1_OFFSET : HEADER1_OFFSET + HEADER_BYTES], "header1")
        h2 = _verify_header(header_section[HEADER2_OFFSET : HEADER2_OFFSET + HEADER_BYTES], "header2")
        if h1["sequence_number"] == h2["sequence_number"]:
            raise VhdxFormatError("header1 and header2 have identical SequenceNumber (corrupt per [MS-VHDX])")

        reg1 = _verify_region_table(header_section[REGION1_OFFSET : REGION1_OFFSET + KIB64], "region_table1")
        reg2 = _verify_region_table(header_section[REGION2_OFFSET : REGION2_OFFSET + KIB64], "region_table2")
        if reg1 != reg2:
            raise VhdxFormatError("region_table1 and region_table2 disagree")
        if REGION_BAT_GUID not in reg1 or REGION_METADATA_GUID not in reg1:
            raise VhdxFormatError("region table missing required BAT or Metadata region entry")

        bat_offset, bat_length, bat_req = reg1[REGION_BAT_GUID]
        meta_offset, meta_length, meta_req = reg1[REGION_METADATA_GUID]
        if bat_req != 1 or meta_req != 1:
            raise VhdxFormatError("BAT and Metadata regions must set Required=1")
        if meta_offset + meta_length > file_size or bat_offset + bat_length > file_size:
            raise VhdxFormatError("BAT or Metadata region extends beyond EOF")

        fh.seek(meta_offset)
        meta_buf = fh.read(meta_length)
        sig, reserved, entry_count = struct.unpack_from("<8sHH", meta_buf, 0)
        if sig != VHDX_METADATA_SIGNATURE or reserved != 0 or entry_count == 0 or entry_count > 2047:
            raise VhdxFormatError(f"invalid metadata table header (sig={sig!r}, count={entry_count})")

        meta_items: dict[uuid.UUID, tuple[int, bytes]] = {}
        for idx in range(entry_count):
            raw_guid, item_offset, item_len, flags, res2 = struct.unpack_from("<16sIIII", meta_buf, 32 + idx * 32)
            if res2 != 0:
                raise VhdxFormatError(f"metadata entry {idx} has non-zero reserved2")
            if item_len > 0 and (item_offset < KIB64 or item_offset + item_len > meta_length):
                raise VhdxFormatError(f"metadata entry {idx} out of bounds: offset={item_offset}, len={item_len}")
            meta_items[uuid.UUID(bytes_le=raw_guid)] = (flags, meta_buf[item_offset : item_offset + item_len])

        required_meta = (
            META_FILE_PARAMETERS_GUID,
            META_VIRTUAL_DISK_SIZE_GUID,
            META_PAGE83_DATA_GUID,
            META_LOGICAL_SECTOR_SIZE_GUID,
            META_PHYSICAL_SECTOR_SIZE_GUID,
        )
        for req_guid in required_meta:
            if req_guid not in meta_items:
                raise VhdxFormatError(f"metadata table missing required item {req_guid}")

        block_size, file_param_flags = struct.unpack("<II", meta_items[META_FILE_PARAMETERS_GUID][1])
        has_parent = bool(file_param_flags & FILE_PARAM_HAS_PARENT)
        leave_allocated = bool(file_param_flags & FILE_PARAM_LEAVE_BLOCKS_ALLOCATED)
        if has_parent:
            raise VhdxFormatError("Fixed VHDX must have HasParent=0")
        (virtual_disk_size,) = struct.unpack("<Q", meta_items[META_VIRTUAL_DISK_SIZE_GUID][1])
        page83_guid = uuid.UUID(bytes_le=meta_items[META_PAGE83_DATA_GUID][1])
        (logical_sector_size,) = struct.unpack("<I", meta_items[META_LOGICAL_SECTOR_SIZE_GUID][1])
        (physical_sector_size,) = struct.unpack("<I", meta_items[META_PHYSICAL_SECTOR_SIZE_GUID][1])

        _, chunk_ratio, data_blocks_count, total_bat_entries, min_bat_len = _validate_geometry(
            virtual_disk_size, block_size, logical_sector_size, physical_sector_size
        )
        if bat_length < min_bat_len:
            raise VhdxFormatError(f"BAT length {bat_length} < required {min_bat_len}")

        fh.seek(bat_offset)
        bat_buf = fh.read(total_bat_entries * 8)
        payload_offsets: list[int] = []
        for block_idx in range(data_blocks_count):
            bat_idx = block_idx + (block_idx // chunk_ratio)
            (entry,) = struct.unpack_from("<Q", bat_buf, bat_idx * 8)
            state = entry & 0x7
            reserved_bits = (entry >> 3) & 0x1FFFF
            file_offset_mb = entry >> 20
            if state != PAYLOAD_BLOCK_FULLY_PRESENT:
                raise VhdxFormatError(
                    f"BAT payload entry {block_idx} has state {state} (expected {PAYLOAD_BLOCK_FULLY_PRESENT})"
                )
            if reserved_bits != 0:
                raise VhdxFormatError(f"BAT payload entry {block_idx} has non-zero reserved bits")
            block_file_offset = file_offset_mb * MIB
            if block_file_offset < MIB or block_file_offset + block_size > file_size:
                raise VhdxFormatError(f"BAT payload entry {block_idx} offset {block_file_offset} out of file range")
            payload_offsets.append(block_file_offset)

        for chunk_idx in range((data_blocks_count - 1) // chunk_ratio):
            sb_bat_idx = chunk_idx * (chunk_ratio + 1) + chunk_ratio
            (sb_entry,) = struct.unpack_from("<Q", bat_buf, sb_bat_idx * 8)
            if sb_entry != SB_BLOCK_NOT_PRESENT:
                raise VhdxFormatError(
                    f"Fixed VHDX sector bitmap entry {chunk_idx} must be 0 (SB_BLOCK_NOT_PRESENT), got {sb_entry:#x}"
                )

    return {
        "file_size_bytes": file_size,
        "header1": h1,
        "header2": h2,
        "bat_offset": bat_offset,
        "bat_length": bat_length,
        "metadata_offset": meta_offset,
        "metadata_length": meta_length,
        "block_size": block_size,
        "has_parent": has_parent,
        "leave_blocks_allocated": leave_allocated,
        "virtual_disk_size": virtual_disk_size,
        "page83_guid": str(page83_guid),
        "logical_sector_size": logical_sector_size,
        "physical_sector_size": physical_sector_size,
        "chunk_ratio": chunk_ratio,
        "data_blocks_count": data_blocks_count,
        "payload_offsets": payload_offsets,
    }


def extract_vhdx_payload(vhdx_path: Path | str, dst_path: Path | str | None = None) -> bytes | int:
    """Read back VirtualDiskSize payload bytes by walking the VHDX BAT entries.

    Returns extracted bytes when dst_path is None, or number of bytes written when dst_path is given.
    """
    info = inspect_and_verify_vhdx(vhdx_path)
    virtual_disk_size: int = info["virtual_disk_size"]
    block_size: int = info["block_size"]
    payload_offsets: list[int] = info["payload_offsets"]

    out_chunks: list[bytes] = []
    written = 0
    remaining = virtual_disk_size

    with Path(vhdx_path).open("rb") as in_fh:
        out_fh = Path(dst_path).open("wb") if dst_path is not None else None
        try:
            for block_offset in payload_offsets:
                if remaining <= 0:
                    break
                to_read = min(block_size, remaining)
                in_fh.seek(block_offset)
                left = to_read
                while left > 0:
                    chunk = in_fh.read(min(IO_CHUNK_SIZE, left))
                    if not chunk:
                        raise VhdxFormatError("unexpected EOF reading VHDX payload block")
                    if out_fh is not None:
                        out_fh.write(chunk)
                    else:
                        out_chunks.append(chunk)
                    left -= len(chunk)
                    written += len(chunk)
                    remaining -= len(chunk)
        finally:
            if out_fh is not None:
                out_fh.close()

    if dst_path is not None:
        return written
    return b"".join(out_chunks)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="raw_to_vhdx.py",
        description="Deterministic pure-Python Fixed MS-VHDX packager for raw EROFS images.",
    )
    parser.add_argument("--input", required=True, help="Input raw EROFS (+ optional dm-verity) image")
    parser.add_argument("--output", required=True, help="Output Fixed VHDX file path")
    parser.add_argument(
        "--block-size-mb",
        type=int,
        default=1,
        help="VHDX block size in MiB (power of 2, 1..256; default: 1)",
    )
    parser.add_argument("--verify", action="store_true", help="Re-parse and verify generated VHDX after write")
    args = parser.parse_args(argv)

    try:
        res = convert_raw_to_fixed_vhdx(
            args.input,
            args.output,
            block_size=args.block_size_mb * MIB,
        )
        if args.verify:
            inspect_and_verify_vhdx(res.vhdx_path)
        print(json.dumps({"ok": True, **res.to_dict()}, sort_keys=True))
        return 0
    except (OSError, VhdxFormatError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
