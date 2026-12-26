#!/usr/bin/env python3
"""Unit tests for the 3-layer immutable micro-VM image & signed generation pipeline."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
import uuid
from pathlib import Path

IMAGES_DIR = Path(__file__).resolve().parent.parent
MANIFEST_DIR = IMAGES_DIR / "manifest"
if str(MANIFEST_DIR) not in sys.path:
    sys.path.insert(0, str(MANIFEST_DIR))

import generation as gen  # noqa: E402
import raw_to_vhdx  # noqa: E402


def _flip_hex_bit(hex_digest: str, byte_index: int = 0, bit_mask: int = 0x01) -> str:
    raw = bytearray(bytes.fromhex(hex_digest))
    raw[byte_index] ^= bit_mask
    return raw.hex()


def _make_manifest(generation_id: str = "gen-20261223-0001", arch: str = "x86_64") -> gen.GenerationManifest:
    seed = generation_id.encode("utf-8")
    k_sha = hashlib.sha256(b"kernel:" + seed).hexdigest()
    b_sha = hashlib.sha256(b"base:" + seed).hexdigest()
    b_root = hashlib.sha256(b"base-verity:" + seed).hexdigest()
    b_salt = hashlib.sha256(b"base-salt:" + seed).hexdigest()
    a_sha = hashlib.sha256(b"agents:" + seed).hexdigest()
    a_root = hashlib.sha256(b"agents-verity:" + seed).hexdigest()
    a_salt = hashlib.sha256(b"agents-salt:" + seed).hexdigest()

    return gen.GenerationManifest(
        schema_version=1,
        generation_id=generation_id,
        arch=arch,
        created_at="2026-12-23T08:30:00Z",
        kernel=gen.KernelArtifact(
            filename=f"kernel-{arch}-6.12-{k_sha[:12]}.vmlinux",
            sha256=k_sha,
            size_bytes=16 * 1024 * 1024,
        ),
        base_layer=gen.BaseLayerArtifact(
            filename=f"base-{b_sha[:12]}.erofs",
            sha256=b_sha,
            verity_root_hash=b_root,
            verity_salt=b_salt,
            data_blocks=32768,
            size_bytes=136 * 1024 * 1024,
        ),
        agents_layer=gen.AgentsLayerArtifact(
            filename=f"agents-{a_sha[:12]}.erofs",
            sha256=a_sha,
            verity_root_hash=a_root,
            verity_salt=a_salt,
            data_blocks=196608,
            size_bytes=812 * 1024 * 1024,
            agents=(
                gen.AgentEntry(
                    id="claude",
                    version="2.1.355",
                    sha256=hashlib.sha256(b"claude:" + seed).hexdigest(),
                ),
                gen.AgentEntry(
                    id="codex",
                    version="0.1.0",
                    sha256=hashlib.sha256(b"codex:" + seed).hexdigest(),
                ),
                gen.AgentEntry(
                    id="agy",
                    version="1.6.2",
                    sha256=hashlib.sha256(b"agy:" + seed).hexdigest(),
                ),
                gen.AgentEntry(
                    id="grok",
                    version="0.1.0",
                    sha256=hashlib.sha256(b"grok:" + seed).hexdigest(),
                ),
            ),
        ),
    )


class TestGenerationManifestSigning(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-gen-sign.")
        self.tmp_dir = Path(self._tmp.name)
        self.priv_key = self.tmp_dir / "signing.priv.pem"
        self.pub_key = self.tmp_dir / "signing.pub.pem"
        gen.generate_ed25519_keypair(self.priv_key, self.pub_key, backend="openssl")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_keygen_permissions_and_sign_verify_roundtrip(self) -> None:
        mode = self.priv_key.stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)

        unsigned = _make_manifest("gen-sign-01", "x86_64")
        signed = gen.sign_manifest(unsigned, self.priv_key, backend="openssl")
        self.assertTrue(signed.signature_ed25519_b64)
        self.assertEqual(len(base64.b64decode(signed.signature_ed25519_b64)), 64)

        # Verification succeeds on exact signed manifest and after JSON save/load.
        gen.verify_manifest(signed, self.pub_key, backend="openssl")
        manifest_file = self.tmp_dir / "manifest.json"
        signed.save(manifest_file)
        reloaded = gen.GenerationManifest.load(manifest_file)
        gen.verify_manifest(reloaded, self.pub_key, backend="openssl")

    def test_canonical_json_is_sorted_and_compact(self) -> None:
        m = _make_manifest("gen-canon-01", "aarch64")
        raw = m.canonical_payload_bytes().decode("utf-8")
        self.assertNotIn("signature_ed25519_b64", raw)
        self.assertNotIn(": ", raw)
        self.assertNotIn(", ", raw)
        # Re-parsing and re-serializing with reversed insertion order yields identical bytes.
        parsed = json.loads(raw)
        reversed_dict = {k: parsed[k] for k in reversed(list(parsed.keys()))}
        m2 = gen.GenerationManifest.from_dict(reversed_dict)
        self.assertEqual(m.canonical_payload_bytes(), m2.canonical_payload_bytes())

    def test_tamper_single_bit_in_base_verity_root_hash_fails(self) -> None:
        signed = gen.sign_manifest(_make_manifest("gen-tamper-base"), self.priv_key, backend="openssl")
        flipped_root = _flip_hex_bit(signed.base_layer.verity_root_hash, byte_index=15, bit_mask=0x01)
        self.assertNotEqual(flipped_root, signed.base_layer.verity_root_hash)

        tampered = dataclasses.replace(
            signed,
            base_layer=dataclasses.replace(signed.base_layer, verity_root_hash=flipped_root),
        )
        with self.assertRaises(gen.VerificationError):
            gen.verify_manifest(tampered, self.pub_key, backend="openssl")

    def test_tamper_single_bit_in_agents_verity_root_hash_fails(self) -> None:
        signed = gen.sign_manifest(_make_manifest("gen-tamper-agents"), self.priv_key, backend="openssl")
        flipped_root = _flip_hex_bit(signed.agents_layer.verity_root_hash, byte_index=31, bit_mask=0x80)

        tampered = dataclasses.replace(
            signed,
            agents_layer=dataclasses.replace(signed.agents_layer, verity_root_hash=flipped_root),
        )
        with self.assertRaises(gen.VerificationError):
            gen.verify_manifest(tampered, self.pub_key, backend="openssl")

    def test_tamper_single_bit_in_kernel_digest_fails(self) -> None:
        signed = gen.sign_manifest(_make_manifest("gen-tamper-kernel"), self.priv_key, backend="openssl")
        flipped_sha = _flip_hex_bit(signed.kernel.sha256, byte_index=0, bit_mask=0x01)

        tampered = dataclasses.replace(
            signed,
            kernel=dataclasses.replace(signed.kernel, sha256=flipped_sha),
        )
        with self.assertRaises(gen.VerificationError):
            gen.verify_manifest(tampered, self.pub_key, backend="openssl")

    def test_tamper_single_bit_in_signature_or_wrong_key_fails(self) -> None:
        signed = gen.sign_manifest(_make_manifest("gen-tamper-sig"), self.priv_key, backend="openssl")
        sig_raw = bytearray(base64.b64decode(signed.signature_ed25519_b64))
        sig_raw[0] ^= 0x01
        bad_sig = signed.with_signature(base64.b64encode(bytes(sig_raw)).decode("ascii"))
        with self.assertRaises(gen.VerificationError):
            gen.verify_manifest(bad_sig, self.pub_key, backend="openssl")

        # Wrong public key must also fail.
        other_priv = self.tmp_dir / "other.priv.pem"
        other_pub = self.tmp_dir / "other.pub.pem"
        gen.generate_ed25519_keypair(other_priv, other_pub, backend="openssl")
        with self.assertRaises(gen.VerificationError):
            gen.verify_manifest(signed, other_pub, backend="openssl")

    def test_unsigned_and_schema_violations_rejected(self) -> None:
        unsigned = _make_manifest("gen-unsigned")
        with self.assertRaises(gen.VerificationError):
            gen.verify_manifest(unsigned, self.pub_key, backend="openssl")

        raw = unsigned.to_dict()
        raw["schema_version"] = 2
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(raw)

        raw = unsigned.to_dict()
        raw["arch"] = "riscv64"
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(raw)

        raw = unsigned.to_dict()
        raw["generation_id"] = "../escape"
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(raw)

        raw = unsigned.to_dict()
        raw["kernel"]["filename"] = "../evil.bin"
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(raw)

        raw = unsigned.to_dict()
        raw["base_layer"]["data_blocks"] = True
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(raw)

    def test_build_from_receipts_and_artifact_digest_verification(self) -> None:
        art_dir = self.tmp_dir / "artifacts"
        art_dir.mkdir()
        k_bytes = b"kernel-payload-bytes"
        b_bytes = b"base-erofs-bytes" * 256
        a_bytes = b"agents-erofs-bytes" * 512

        (art_dir / "kernel-x86_64.vmlinux").write_bytes(k_bytes)
        (art_dir / "base-001122334455.erofs").write_bytes(b_bytes)
        (art_dir / "agents-aabbccddeeff.erofs").write_bytes(a_bytes)

        k_rec = self.tmp_dir / "kernel.receipt.json"
        b_rec = self.tmp_dir / "base.receipt.json"
        a_rec = self.tmp_dir / "agents.receipt.json"

        k_rec.write_text(json.dumps({
            "arch": "x86_64",
            "filename": "kernel-x86_64.vmlinux",
            "sha256": hashlib.sha256(k_bytes).hexdigest(),
            "size_bytes": len(k_bytes),
        }), encoding="utf-8")
        b_rec.write_text(json.dumps({
            "arch": "x86_64",
            "filename": "base-001122334455.erofs",
            "sha256": hashlib.sha256(b_bytes).hexdigest(),
            "verity_root_hash": hashlib.sha256(b"root-b").hexdigest(),
            "verity_salt": hashlib.sha256(b"salt-b").hexdigest(),
            "data_blocks": 1,
            "size_bytes": len(b_bytes),
        }), encoding="utf-8")
        a_rec.write_text(json.dumps({
            "arch": "x86_64",
            "filename": "agents-aabbccddeeff.erofs",
            "sha256": hashlib.sha256(a_bytes).hexdigest(),
            "verity_root_hash": hashlib.sha256(b"root-a").hexdigest(),
            "verity_salt": hashlib.sha256(b"salt-a").hexdigest(),
            "data_blocks": 2,
            "size_bytes": len(a_bytes),
            "agents": [{"id": "claude", "version": "2.1.355", "sha256": hashlib.sha256(b"c").hexdigest()}],
        }), encoding="utf-8")

        built = gen.build_manifest_from_receipts("gen-receipt-01", "x86_64", k_rec, b_rec, a_rec)
        signed = gen.sign_manifest(built, self.priv_key, backend="openssl")
        gen.verify_manifest(signed, self.pub_key, backend="openssl")
        gen.verify_artifacts(signed, art_dir)

        # Corrupt 1 byte on disk and ensure artifact verification fails closed.
        corrupted = bytearray(b_bytes)
        corrupted[0] ^= 0xFF
        (art_dir / "base-001122334455.erofs").write_bytes(bytes(corrupted))
        with self.assertRaises(gen.VerificationError):
            gen.verify_artifacts(signed, art_dir)

    def test_separate_verity_and_vhdx_schema_validation(self) -> None:
        base = _make_manifest("gen-schema-extra")
        valid_sha = hashlib.sha256(b"sidecar").hexdigest()

        # verity_layout="separate" requires filename, sha256, and size_bytes.
        for missing_key in ("verity_filename", "verity_sha256", "verity_size_bytes"):
            raw = base.to_dict()
            raw["base_layer"]["verity_layout"] = "separate"
            raw["base_layer"]["verity_filename"] = "base-sidecar.erofs.verity"
            raw["base_layer"]["verity_sha256"] = valid_sha
            raw["base_layer"]["verity_size_bytes"] = 4096
            del raw["base_layer"][missing_key]
            with self.assertRaises(gen.SchemaError, msg=f"should reject missing {missing_key}"):
                gen.GenerationManifest.from_dict(raw)

        # Legacy receipt containing verity_filename without verity_sha256/size must fail closed.
        raw = base.to_dict()
        del raw["base_layer"]["verity_layout"]
        raw["base_layer"]["verity_filename"] = "base-only-name.erofs.verity"
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(raw)

        # verity_layout="appended" must reject stray sidecar fields.
        raw = base.to_dict()
        raw["base_layer"]["verity_layout"] = "appended"
        raw["base_layer"]["verity_filename"] = "base-stray.erofs.verity"
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(raw)

        # Unknown verity_layout must be rejected.
        raw = base.to_dict()
        raw["agents_layer"]["verity_layout"] = "inline"
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(raw)

        # Partial VHDX metadata or non-.vhdx extension must be rejected.
        raw = base.to_dict()
        raw["base_layer"]["vhdx_filename"] = "base-disk.vhdx"
        raw["base_layer"]["vhdx_sha256"] = valid_sha
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(raw)

        raw = base.to_dict()
        raw["base_layer"]["vhdx_filename"] = "base-disk.raw"
        raw["base_layer"]["vhdx_sha256"] = valid_sha
        raw["base_layer"]["vhdx_size_bytes"] = 5 * 1024 * 1024
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(raw)

        # fs_format="ext4" is signed and round-trips; legacy None omits the key.
        self.assertNotIn("fs_format", base.to_dict()["base_layer"])
        ext4_raw = base.to_dict()
        ext4_raw["base_layer"]["fs_format"] = "ext4"
        ext4_raw["agents_layer"]["fs_format"] = "ext4"
        ext4_manifest = gen.GenerationManifest.from_dict(ext4_raw)
        signed_ext4 = gen.sign_manifest(ext4_manifest, self.priv_key, backend="openssl")
        gen.verify_manifest(signed_ext4, self.pub_key, backend="openssl")
        self.assertEqual(signed_ext4.base_layer.fs_format, "ext4")
        self.assertEqual(signed_ext4.agents_layer.fs_format, "ext4")
        self.assertIn(b'"fs_format":"ext4"', signed_ext4.canonical_payload_bytes())

        # Invalid fs_format must be rejected fail-closed.
        bad_fs = base.to_dict()
        bad_fs["base_layer"]["fs_format"] = "squashfs"
        with self.assertRaises(gen.SchemaError):
            gen.GenerationManifest.from_dict(bad_fs)


class TestRawToVhdx(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-raw-vhdx.")
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_crc32c_known_vector(self) -> None:
        self.assertEqual(raw_to_vhdx.crc32c(b"123456789"), 0xE3069283)

    def test_fixed_vhdx_deterministic_spec_compliance_and_roundtrip(self) -> None:
        # Multi-block raw payload (2 MiB + 12 KiB = 3 x 1 MiB VHDX blocks, 4096-aligned like EROFS+verity).
        raw_path = self.tmp_dir / "layer.erofs"
        raw_payload = bytearray()
        for blk in range(515):  # 515 * 4096 = 2,109,440 bytes (> 2 MiB)
            pattern = hashlib.sha256(f"erofs-block-{blk}".encode("ascii")).digest()
            raw_payload.extend(pattern * 128)
        raw_bytes = bytes(raw_payload)
        raw_path.write_bytes(raw_bytes)

        vhdx_a = self.tmp_dir / "layer-a.vhdx"
        vhdx_b = self.tmp_dir / "layer-b.vhdx"
        res_a = raw_to_vhdx.convert_raw_to_fixed_vhdx(raw_path, vhdx_a)
        res_b = raw_to_vhdx.convert_raw_to_fixed_vhdx(raw_path, vhdx_b)

        # Bit-for-bit deterministic output across repeated invocations.
        self.assertEqual(res_a.vhdx_sha256, res_b.vhdx_sha256)
        self.assertEqual(res_a.vhdx_size_bytes, res_b.vhdx_size_bytes)
        self.assertEqual(res_a.virtual_disk_size, len(raw_bytes))
        self.assertEqual(res_a.data_blocks_count, 3)

        blob = vhdx_a.read_bytes()
        # 1. File Type Identifier (64 KiB) at offset 0.
        self.assertEqual(blob[0:8], b"vhdxfile")

        # 2. Both 4 KiB headers at 64 KiB and 128 KiB: Version == 1 at offset 66 + valid CRC-32C.
        for hdr_offset, expected_seq in ((0x10000, 1), (0x20000, 2)):
            hdr = blob[hdr_offset : hdr_offset + 4096]
            self.assertEqual(hdr[0:4], b"head")
            stored_crc = struct.unpack_from("<I", hdr, 4)[0]
            zeroed = bytearray(hdr)
            zeroed[4:8] = b"\x00\x00\x00\x00"
            self.assertEqual(stored_crc, raw_to_vhdx.crc32c(zeroed))
            seq = struct.unpack_from("<Q", hdr, 8)[0]
            self.assertEqual(seq, expected_seq)
            log_ver = struct.unpack_from("<H", hdr, 64)[0]
            version = struct.unpack_from("<H", hdr, 66)[0]
            self.assertEqual(log_ver, 0)
            self.assertEqual(version, 1)

        # 3. Both 64 KiB Region Tables at 192 KiB and 256 KiB with CRC-32C + BAT & Metadata GUIDs.
        for reg_offset in (0x30000, 0x40000):
            reg = blob[reg_offset : reg_offset + 65536]
            self.assertEqual(reg[0:4], b"regi")
            stored_crc = struct.unpack_from("<I", reg, 4)[0]
            zeroed = bytearray(reg)
            zeroed[4:8] = b"\x00\x00\x00\x00"
            self.assertEqual(stored_crc, raw_to_vhdx.crc32c(zeroed))
            entry_count = struct.unpack_from("<I", reg, 8)[0]
            self.assertEqual(entry_count, 2)
            g0 = uuid.UUID(bytes_le=reg[16:32])
            g1 = uuid.UUID(bytes_le=reg[48:64])
            self.assertEqual({g0, g1}, {raw_to_vhdx.REGION_BAT_GUID, raw_to_vhdx.REGION_METADATA_GUID})

        # 4. Full structural inspection & BAT verification.
        info = raw_to_vhdx.inspect_and_verify_vhdx(vhdx_a)
        self.assertFalse(info["has_parent"])
        self.assertTrue(info["leave_blocks_allocated"])
        self.assertEqual(info["block_size"], 1024 * 1024)
        self.assertEqual(info["virtual_disk_size"], len(raw_bytes))
        self.assertEqual(info["logical_sector_size"], 512)
        self.assertEqual(info["physical_sector_size"], 4096)
        self.assertEqual(info["data_blocks_count"], 3)
        self.assertEqual(
            info["payload_offsets"],
            [0x40_0000, 0x50_0000, 0x60_0000],
        )

        # 5. Exact payload roundtrip extraction through the BAT.
        extracted = raw_to_vhdx.extract_vhdx_payload(vhdx_a)
        self.assertEqual(extracted, raw_bytes)

        # 6. Flipping 1 bit in header or region table fails CRC-32C verification.
        bad_hdr = bytearray(blob)
        bad_hdr[0x10000 + 16] ^= 0x01
        bad_hdr_path = self.tmp_dir / "bad-hdr.vhdx"
        bad_hdr_path.write_bytes(bad_hdr)
        with self.assertRaises(raw_to_vhdx.VhdxFormatError):
            raw_to_vhdx.inspect_and_verify_vhdx(bad_hdr_path)

        bad_reg = bytearray(blob)
        bad_reg[0x30000 + 32] ^= 0x01
        bad_reg_path = self.tmp_dir / "bad-reg.vhdx"
        bad_reg_path.write_bytes(bad_reg)
        with self.assertRaises(raw_to_vhdx.VhdxFormatError):
            raw_to_vhdx.inspect_and_verify_vhdx(bad_reg_path)

        # 7. CLI roundtrip check.
        cli_out = self.tmp_dir / "cli.vhdx"
        proc = subprocess.run(
            [
                sys.executable,
                str(MANIFEST_DIR / "raw_to_vhdx.py"),
                "--input",
                str(raw_path),
                "--output",
                str(cli_out),
                "--verify",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        cli_json = json.loads(proc.stdout)
        self.assertTrue(cli_json["ok"])
        self.assertEqual(cli_json["vhdx_sha256"], res_a.vhdx_sha256)

    def test_bat_interleaving_across_chunk_boundary(self) -> None:
        # With 1 MiB block size and 512 B logical sector, ChunkRatio = 4096.
        # 4098 data blocks require 1 interleaved SB entry at index 4096 -> 4099 total BAT entries.
        vsize = 4098 * raw_to_vhdx.MIB
        _, chunk_ratio, data_blocks, total_entries, bat_len = raw_to_vhdx._validate_geometry(
            vsize, raw_to_vhdx.MIB, 512, 4096
        )
        self.assertEqual(chunk_ratio, 4096)
        self.assertEqual(data_blocks, 4098)
        self.assertEqual(total_entries, 4099)
        self.assertEqual(bat_len, raw_to_vhdx.MIB)

        payload_offset = raw_to_vhdx.BAT_OFFSET + bat_len
        bat = raw_to_vhdx._build_bat_region(data_blocks, chunk_ratio, raw_to_vhdx.MIB, bat_len, payload_offset)
        # Entry 4095 -> payload block 4095; entry 4096 -> SB_BLOCK_NOT_PRESENT (0); entry 4097 -> payload block 4096.
        e4095 = struct.unpack_from("<Q", bat, 4095 * 8)[0]
        e4096 = struct.unpack_from("<Q", bat, 4096 * 8)[0]
        e4097 = struct.unpack_from("<Q", bat, 4097 * 8)[0]
        self.assertEqual(e4095 & 0x7, raw_to_vhdx.PAYLOAD_BLOCK_FULLY_PRESENT)
        self.assertEqual(e4096, raw_to_vhdx.SB_BLOCK_NOT_PRESENT)
        self.assertEqual(e4097 & 0x7, raw_to_vhdx.PAYLOAD_BLOCK_FULLY_PRESENT)
        self.assertEqual(e4097 >> 20, (payload_offset + 4096 * raw_to_vhdx.MIB) // raw_to_vhdx.MIB)


class TestGenerationStoreLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-gen-store.")
        self.tmp_dir = Path(self._tmp.name)
        self.store = gen.GenerationStore(self.tmp_dir / "store")
        self.priv_key = self.tmp_dir / "signing.priv.pem"
        self.pub_key = self.tmp_dir / "signing.pub.pem"
        gen.generate_ed25519_keypair(self.priv_key, self.pub_key, backend="openssl")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _signed(self, gen_id: str) -> gen.GenerationManifest:
        return gen.sign_manifest(_make_manifest(gen_id), self.priv_key, backend="openssl")

    def test_atomic_publish_and_rollback(self) -> None:
        g1 = self._signed("gen-001")
        g2 = self._signed("gen-002")

        st1 = self.store.publish(g1, self.pub_key, backend="openssl")
        self.assertEqual(st1.active, "gen-001")
        self.assertIsNone(st1.previous)

        # Rollback with no previous generation fails closed.
        with self.assertRaises(gen.GenerationError):
            self.store.rollback(self.pub_key, backend="openssl")

        # Publishing tampered manifest fails closed without mutating active.json.
        tampered = dataclasses.replace(
            g2,
            kernel=dataclasses.replace(g2.kernel, sha256=_flip_hex_bit(g2.kernel.sha256)),
        )
        with self.assertRaises(gen.VerificationError):
            self.store.publish(tampered, self.pub_key, backend="openssl")
        self.assertEqual(self.store.read_active().active, "gen-001")  # type: ignore[union-attr]
        self.assertEqual(self.store.list_generations(), ["gen-001"])

        # Publish valid gen-002 -> active=gen-002, previous=gen-001.
        st2 = self.store.publish(g2, self.pub_key, backend="openssl")
        self.assertEqual(st2.active, "gen-002")
        self.assertEqual(st2.previous, "gen-001")

        # Atomic rollback restores gen-001 and keeps gen-002 as previous.
        rb = self.store.rollback(self.pub_key, backend="openssl")
        self.assertEqual(rb.active, "gen-001")
        self.assertEqual(rb.previous, "gen-002")
        reloaded = self.store.read_active()
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded.active, "gen-001")  # type: ignore[union-attr]
        self.assertEqual(reloaded.previous, "gen-002")  # type: ignore[union-attr]

    def test_publish_with_artifacts_and_rollback_tamper_detection(self) -> None:
        def stage_artifacts(gen_id: str) -> tuple[gen.GenerationManifest, Path]:
            art_dir = self.tmp_dir / f"art-{gen_id}"
            art_dir.mkdir()
            k_bytes = f"kernel-{gen_id}".encode()
            b_bytes = f"base-{gen_id}".encode() * 64
            a_bytes = f"agents-{gen_id}".encode() * 64
            k_sha = hashlib.sha256(k_bytes).hexdigest()
            b_sha = hashlib.sha256(b_bytes).hexdigest()
            a_sha = hashlib.sha256(a_bytes).hexdigest()
            k_name = f"kernel-x86_64-6.12-{k_sha[:12]}.vmlinux"
            b_name = f"base-{b_sha[:12]}.erofs"
            a_name = f"agents-{a_sha[:12]}.erofs"
            (art_dir / k_name).write_bytes(k_bytes)
            (art_dir / b_name).write_bytes(b_bytes)
            (art_dir / a_name).write_bytes(a_bytes)
            manifest = gen.GenerationManifest(
                schema_version=1,
                generation_id=gen_id,
                arch="x86_64",
                created_at="2026-12-23T08:30:00Z",
                kernel=gen.KernelArtifact(filename=k_name, sha256=k_sha, size_bytes=len(k_bytes)),
                base_layer=gen.BaseLayerArtifact(
                    filename=b_name,
                    sha256=b_sha,
                    verity_root_hash=hashlib.sha256(b"vr-b:" + gen_id.encode()).hexdigest(),
                    verity_salt=hashlib.sha256(b"vs-b:" + gen_id.encode()).hexdigest(),
                    data_blocks=1,
                    size_bytes=len(b_bytes),
                ),
                agents_layer=gen.AgentsLayerArtifact(
                    filename=a_name,
                    sha256=a_sha,
                    verity_root_hash=hashlib.sha256(b"vr-a:" + gen_id.encode()).hexdigest(),
                    verity_salt=hashlib.sha256(b"vs-a:" + gen_id.encode()).hexdigest(),
                    data_blocks=1,
                    size_bytes=len(a_bytes),
                    agents=(gen.AgentEntry(id="claude", version="2.1.355", sha256=k_sha),),
                ),
            )
            return gen.sign_manifest(manifest, self.priv_key, backend="openssl"), art_dir

        m1, d1 = stage_artifacts("gen-art-1")
        m2, d2 = stage_artifacts("gen-art-2")
        self.store.publish(m1, self.pub_key, artifacts_dir=d1, backend="openssl")
        self.store.publish(m2, self.pub_key, artifacts_dir=d2, backend="openssl")
        gen.verify_artifacts(m1, self.store.generation_dir("gen-art-1"))
        gen.verify_artifacts(m2, self.store.generation_dir("gen-art-2"))

        # Tamper 1 bit in stored previous manifest's verity_root_hash; rollback must fail closed!
        stored_path = self.store.manifest_path("gen-art-1")
        raw = json.loads(stored_path.read_text(encoding="utf-8"))
        raw["base_layer"]["verity_root_hash"] = _flip_hex_bit(raw["base_layer"]["verity_root_hash"])
        stored_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")

        with self.assertRaises(gen.VerificationError):
            self.store.rollback(self.pub_key, backend="openssl")
        self.assertEqual(self.store.read_active().active, "gen-art-2")  # type: ignore[union-attr]

    def test_immutable_generation_id_rejects_mutation(self) -> None:
        g1 = self._signed("gen-immutable")
        self.store.publish(g1, self.pub_key, backend="openssl")

        # Same ID with altered content (even freshly signed) must be rejected.
        mutated = gen.sign_manifest(
            dataclasses.replace(g1, created_at="2026-12-24T00:00:00Z", signature_ed25519_b64=""),
            self.priv_key,
            backend="openssl",
        )
        with self.assertRaises(gen.GenerationError):
            self.store.publish(mutated, self.pub_key, backend="openssl")

    def test_gc_protects_active_previous_and_live_vm_refs(self) -> None:
        for gid in ("gen-001", "gen-002", "gen-003", "gen-004"):
            self.store.publish(self._signed(gid), self.pub_key, backend="openssl")
            if gid == "gen-001":
                pinned = self.store.acquire_ref("vm-alpha")
                self.assertEqual(pinned, "gen-001")

        # State now: active=gen-004, previous=gen-003, live ref vm-alpha -> gen-001, unreferenced=gen-002.
        dry = self.store.gc(dry_run=True)
        self.assertEqual(dry.deleted, ("gen-002",))
        self.assertEqual(dry.kept, ("gen-001", "gen-003", "gen-004"))
        self.assertEqual(self.store.list_generations(), ["gen-001", "gen-002", "gen-003", "gen-004"])

        # Real GC deletes ONLY gen-002; gen-001 (live VM), gen-003 (previous), gen-004 (active) survive.
        report = self.store.gc()
        self.assertEqual(report.deleted, ("gen-002",))
        self.assertEqual(report.kept, ("gen-001", "gen-003", "gen-004"))
        self.assertEqual(self.store.list_generations(), ["gen-001", "gen-003", "gen-004"])
        self.assertIn("ref:vm-alpha", report.protected["gen-001"])
        self.assertIn("previous", report.protected["gen-003"])
        self.assertIn("active", report.protected["gen-004"])

        # Release live-VM ref -> next GC cleanly reclaims gen-001 while preserving active & previous.
        self.assertTrue(self.store.release_ref("vm-alpha"))
        self.assertFalse(self.store.release_ref("vm-alpha"))
        report2 = self.store.gc()
        self.assertEqual(report2.deleted, ("gen-001",))
        self.assertEqual(report2.kept, ("gen-003", "gen-004"))
        self.assertEqual(self.store.list_generations(), ["gen-003", "gen-004"])

    def test_gc_fails_closed_on_corrupt_ref_file(self) -> None:
        self.store.publish(self._signed("gen-001"), self.pub_key, backend="openssl")
        self.store.publish(self._signed("gen-002"), self.pub_key, backend="openssl")
        self.store.publish(self._signed("gen-003"), self.pub_key, backend="openssl")

        (self.store.refs_dir / "vm-corrupt.ref").write_text("{not valid json", encoding="utf-8")
        with self.assertRaises(gen.GenerationError):
            self.store.gc()
        # No generation may be deleted when ref state is corrupt.
        self.assertEqual(self.store.list_generations(), ["gen-001", "gen-002", "gen-003"])

    def test_cli_end_to_end(self) -> None:
        cli = [sys.executable, str(MANIFEST_DIR / "generation.py")]
        priv = self.tmp_dir / "cli.priv.pem"
        pub = self.tmp_dir / "cli.pub.pem"
        store_dir = self.tmp_dir / "cli-store"

        r = subprocess.run([*cli, "keygen", "--priv", str(priv), "--pub", str(pub)], check=True, capture_output=True, text=True)
        self.assertTrue(json.loads(r.stdout)["ok"])

        for gid in ("gen-c1", "gen-c2"):
            m_in = self.tmp_dir / f"{gid}.unsigned.json"
            m_signed = self.tmp_dir / f"{gid}.signed.json"
            _make_manifest(gid).save(m_in)
            subprocess.run([*cli, "sign", "--manifest", str(m_in), "--priv-key", str(priv), "--out", str(m_signed)], check=True, capture_output=True)
            subprocess.run([*cli, "verify", "--manifest", str(m_signed), "--pub-key", str(pub)], check=True, capture_output=True)
            subprocess.run([*cli, "publish", "--store", str(store_dir), "--manifest", str(m_signed), "--pub-key", str(pub)], check=True, capture_output=True)

        subprocess.run([*cli, "ref-add", "--store", str(store_dir), "--vm-id", "vm-cli-1", "--generation-id", "gen-c1"], check=True, capture_output=True)
        rb = subprocess.run([*cli, "rollback", "--store", str(store_dir), "--pub-key", str(pub)], check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(rb.stdout)["active"], "gen-c1")
        gc_out = subprocess.run([*cli, "gc", "--store", str(store_dir)], check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(gc_out.stdout)["deleted"], [])

    def _stage_receipt_bundle(
        self,
        gen_id: str,
        *,
        separate_verity: bool = False,
        include_vhdx: bool = False,
    ) -> tuple[gen.GenerationManifest, Path]:
        art_dir = self.tmp_dir / f"bundle-{gen_id}"
        art_dir.mkdir(parents=True, exist_ok=True)
        k_bytes = f"kernel-{gen_id}".encode("utf-8")
        b_bytes = (f"base-{gen_id}".encode("utf-8") * 512)[:4096]
        a_bytes = (f"agents-{gen_id}".encode("utf-8") * 512)[:8192]

        k_sha = hashlib.sha256(k_bytes).hexdigest()
        b_sha = hashlib.sha256(b_bytes).hexdigest()
        a_sha = hashlib.sha256(a_bytes).hexdigest()
        k_name = f"kernel-x86_64-6.12-{k_sha[:12]}.vmlinux"
        b_name = f"base-{b_sha[:12]}.erofs"
        a_name = f"agents-{a_sha[:12]}.erofs"

        (art_dir / k_name).write_bytes(k_bytes)
        (art_dir / b_name).write_bytes(b_bytes)
        (art_dir / a_name).write_bytes(a_bytes)

        k_receipt: dict[str, object] = {
            "arch": "x86_64",
            "filename": k_name,
            "sha256": k_sha,
            "size_bytes": len(k_bytes),
        }
        b_receipt: dict[str, object] = {
            "arch": "x86_64",
            "filename": b_name,
            "sha256": b_sha,
            "verity_layout": "separate" if separate_verity else "appended",
            "verity_root_hash": hashlib.sha256(b"vr-b:" + gen_id.encode()).hexdigest(),
            "verity_salt": hashlib.sha256(b"vs-b:" + gen_id.encode()).hexdigest(),
            "data_blocks": 1,
            "size_bytes": len(b_bytes),
        }
        a_receipt: dict[str, object] = {
            "arch": "x86_64",
            "filename": a_name,
            "sha256": a_sha,
            "verity_layout": "separate" if separate_verity else "appended",
            "verity_root_hash": hashlib.sha256(b"vr-a:" + gen_id.encode()).hexdigest(),
            "verity_salt": hashlib.sha256(b"vs-a:" + gen_id.encode()).hexdigest(),
            "data_blocks": 2,
            "size_bytes": len(a_bytes),
            "agents": [{"id": "claude", "version": "2.1.355", "sha256": k_sha}],
        }

        if separate_verity:
            bv_bytes = f"base-verity-tree-{gen_id}".encode("utf-8") * 128
            av_bytes = f"agents-verity-tree-{gen_id}".encode("utf-8") * 128
            bv_name = f"{b_name}.verity"
            av_name = f"{a_name}.verity"
            (art_dir / bv_name).write_bytes(bv_bytes)
            (art_dir / av_name).write_bytes(av_bytes)
            b_receipt["verity_filename"] = bv_name
            b_receipt["verity_sha256"] = hashlib.sha256(bv_bytes).hexdigest()
            b_receipt["verity_size_bytes"] = len(bv_bytes)
            a_receipt["verity_filename"] = av_name
            a_receipt["verity_sha256"] = hashlib.sha256(av_bytes).hexdigest()
            a_receipt["verity_size_bytes"] = len(av_bytes)

        if include_vhdx:
            b_vhdx_name = f"base-{b_sha[:12]}.vhdx"
            a_vhdx_name = f"agents-{a_sha[:12]}.vhdx"
            b_vhdx = raw_to_vhdx.convert_raw_to_fixed_vhdx(art_dir / b_name, art_dir / b_vhdx_name)
            a_vhdx = raw_to_vhdx.convert_raw_to_fixed_vhdx(art_dir / a_name, art_dir / a_vhdx_name)
            b_receipt["vhdx_filename"] = b_vhdx.vhdx_filename
            b_receipt["vhdx_sha256"] = b_vhdx.vhdx_sha256
            b_receipt["vhdx_size_bytes"] = b_vhdx.vhdx_size_bytes
            a_receipt["vhdx_filename"] = a_vhdx.vhdx_filename
            a_receipt["vhdx_sha256"] = a_vhdx.vhdx_sha256
            a_receipt["vhdx_size_bytes"] = a_vhdx.vhdx_size_bytes

        k_rec_path = self.tmp_dir / f"{gen_id}-kernel.receipt.json"
        b_rec_path = self.tmp_dir / f"{gen_id}-base.receipt.json"
        a_rec_path = self.tmp_dir / f"{gen_id}-agents.receipt.json"
        k_rec_path.write_text(json.dumps(k_receipt), encoding="utf-8")
        b_rec_path.write_text(json.dumps(b_receipt), encoding="utf-8")
        a_rec_path.write_text(json.dumps(a_receipt), encoding="utf-8")

        unsigned = gen.build_manifest_from_receipts(gen_id, "x86_64", k_rec_path, b_rec_path, a_rec_path)
        signed = gen.sign_manifest(unsigned, self.priv_key, backend="openssl")
        return signed, art_dir

    def test_separate_verity_receipt_sign_publish_and_tamper_fails(self) -> None:
        signed, art_dir = self._stage_receipt_bundle("gen-sep-verity", separate_verity=True)
        self.assertEqual(signed.base_layer.verity_layout, "separate")
        self.assertEqual(signed.agents_layer.verity_layout, "separate")
        self.assertIsNotNone(signed.base_layer.verity_filename)
        self.assertIsNotNone(signed.agents_layer.verity_filename)

        self.store.publish(signed, self.pub_key, artifacts_dir=art_dir, backend="openssl")
        gen_dir = self.store.generation_dir("gen-sep-verity")
        base_sidecar = gen_dir / signed.base_layer.verity_filename  # type: ignore[operator]
        agents_sidecar = gen_dir / signed.agents_layer.verity_filename  # type: ignore[operator]
        self.assertTrue(base_sidecar.is_file())
        self.assertTrue(agents_sidecar.is_file())

        # Full generation verification passes before tampering (API + CLI).
        self.store.verify_generation("gen-sep-verity", self.pub_key, backend="openssl")
        gen.verify_generation(gen_dir, self.pub_key, backend="openssl")
        cli = [sys.executable, str(MANIFEST_DIR / "generation.py")]
        vg_ok = subprocess.run(
            [*cli, "verify-generation", "--store", str(self.store.root), "--generation-id", "gen-sep-verity", "--pub-key", str(self.pub_key)],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertTrue(json.loads(vg_ok.stdout)["ok"])

        # Tamper 1 byte in published base verity sidecar -> verify_generation must fail closed!
        orig_base_sidecar = base_sidecar.read_bytes()
        tampered = bytearray(orig_base_sidecar)
        tampered[0] ^= 0x01
        base_sidecar.write_bytes(bytes(tampered))
        with self.assertRaises(gen.VerificationError):
            self.store.verify_generation("gen-sep-verity", self.pub_key, backend="openssl")
        with self.assertRaises(gen.VerificationError):
            gen.verify_generation(gen_dir, self.pub_key, backend="openssl")

        # Restore base sidecar, tamper agents sidecar -> must also fail closed!
        base_sidecar.write_bytes(orig_base_sidecar)
        self.store.verify_generation("gen-sep-verity", self.pub_key, backend="openssl")
        tampered_a = bytearray(agents_sidecar.read_bytes())
        tampered_a[-1] ^= 0x80
        agents_sidecar.write_bytes(bytes(tampered_a))
        with self.assertRaises(gen.VerificationError):
            self.store.verify_generation("gen-sep-verity", self.pub_key, backend="openssl")

    def test_publish_copies_and_verifies_optional_vhdx_artifacts(self) -> None:
        signed, art_dir = self._stage_receipt_bundle("gen-vhdx-01", include_vhdx=True)
        self.assertIsNotNone(signed.base_layer.vhdx_filename)
        self.assertIsNotNone(signed.agents_layer.vhdx_filename)

        self.store.publish(signed, self.pub_key, artifacts_dir=art_dir, backend="openssl")
        gen_dir = self.store.generation_dir("gen-vhdx-01")
        base_vhdx = gen_dir / signed.base_layer.vhdx_filename  # type: ignore[operator]
        agents_vhdx = gen_dir / signed.agents_layer.vhdx_filename  # type: ignore[operator]
        self.assertTrue(base_vhdx.is_file())
        self.assertTrue(agents_vhdx.is_file())

        # Both copied VHDX files pass full MS-VHDX inspection and generation verification.
        raw_to_vhdx.inspect_and_verify_vhdx(base_vhdx)
        raw_to_vhdx.inspect_and_verify_vhdx(agents_vhdx)
        self.store.verify_generation("gen-vhdx-01", self.pub_key, backend="openssl")

        # Tampering 1 byte in published VHDX fails verify_generation!
        corrupt = bytearray(base_vhdx.read_bytes())
        corrupt[0x40_0000] ^= 0x01
        base_vhdx.write_bytes(bytes(corrupt))
        with self.assertRaises(gen.VerificationError):
            self.store.verify_generation("gen-vhdx-01", self.pub_key, backend="openssl")

    def test_acquire_ref_idempotent_same_gen_and_rejects_moving_pin(self) -> None:
        for gid in ("gen-pin-1", "gen-pin-2", "gen-pin-3", "gen-pin-4"):
            self.store.publish(self._signed(gid), self.pub_key, backend="openssl")
            if gid == "gen-pin-1":
                self.assertEqual(self.store.acquire_ref("vm-live"), "gen-pin-1")

        # Idempotent re-acquire for the EXACT same generation succeeds.
        self.assertEqual(self.store.acquire_ref("vm-live", "gen-pin-1"), "gen-pin-1")

        # Attempting to silently move live VM pin to a DIFFERENT generation fails closed with ValueError.
        with self.assertRaises(ValueError):
            self.store.acquire_ref("vm-live", "gen-pin-2")
        # Defaulting to current active (gen-pin-4 != gen-pin-1) must also fail closed!
        with self.assertRaises(ValueError):
            self.store.acquire_ref("vm-live")

        # Pin remained on gen-pin-1 so GC MUST NOT delete gen-pin-1!
        self.assertEqual(self.store.list_refs()["vm-live"], "gen-pin-1")
        gc_rep = self.store.gc()
        self.assertIn("gen-pin-1", gc_rep.kept)
        self.assertNotIn("gen-pin-1", gc_rep.deleted)
        self.assertEqual(gc_rep.deleted, ("gen-pin-2",))

        # After explicit release_ref, re-acquiring for gen-pin-4 succeeds and gen-pin-1 becomes collectable.
        self.assertTrue(self.store.release_ref("vm-live"))
        self.assertEqual(self.store.acquire_ref("vm-live", "gen-pin-4"), "gen-pin-4")
        gc_rep2 = self.store.gc()
        self.assertEqual(gc_rep2.deleted, ("gen-pin-1",))

        # CLI ref-add must also exit non-zero when attempting to move a live pin.
        cli = [sys.executable, str(MANIFEST_DIR / "generation.py")]
        bad_cli = subprocess.run(
            [*cli, "ref-add", "--store", str(self.store.root), "--vm-id", "vm-live", "--generation-id", "gen-pin-3"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad_cli.returncode, 0)
        self.assertEqual(self.store.list_refs()["vm-live"], "gen-pin-4")

    def test_publish_never_activates_incomplete_existing_generation(self) -> None:
        m1, d1 = self._stage_receipt_bundle("gen-inc-1", separate_verity=True, include_vhdx=True)
        m2, d2 = self._stage_receipt_bundle("gen-inc-2", separate_verity=True)
        m3, d3 = self._stage_receipt_bundle("gen-inc-3")

        # Sequence A: metadata-only publish followed immediately by full-artifact publish of SAME generation.
        self.store.publish(m1, self.pub_key, artifacts_dir=None, backend="openssl")
        with self.assertRaises(gen.VerificationError):
            self.store.verify_generation("gen-inc-1", self.pub_key, backend="openssl")

        # Full-artifact publish MUST NOT blindly skip copy; it must populate & verify ALL declared artifacts.
        self.store.publish(m1, self.pub_key, artifacts_dir=d1, backend="openssl")
        self.store.verify_generation("gen-inc-1", self.pub_key, backend="openssl")

        # Sequence B: metadata-only publish of gen-inc-2, then activate complete gen-inc-3.
        self.store.publish(m2, self.pub_key, artifacts_dir=None, backend="openssl")
        self.store.publish(m3, self.pub_key, artifacts_dir=d3, backend="openssl")
        self.assertEqual(self.store.read_active().active, "gen-inc-3")  # type: ignore[union-attr]

        # Trying to reactivate incomplete gen-inc-2 without artifacts_dir MUST fail closed without changing active!
        with self.assertRaises(gen.VerificationError):
            self.store.publish(m2, self.pub_key, artifacts_dir=None, backend="openssl")
        self.assertEqual(self.store.read_active().active, "gen-inc-3")  # type: ignore[union-attr]

        # Supplying artifacts_dir atomically repairs gen-inc-2 (incl. sidecars) and activates only once verified!
        st = self.store.publish(m2, self.pub_key, artifacts_dir=d2, backend="openssl")
        self.assertEqual(st.active, "gen-inc-2")
        self.assertEqual(st.previous, "gen-inc-3")
        self.store.verify_generation("gen-inc-2", self.pub_key, backend="openssl")


class TestImageConfigsAndGuestNeutrality(unittest.TestCase):
    def test_kernel_config_fragments_cover_required_symbols(self) -> None:
        common = (IMAGES_DIR / "kernel" / "common.config").read_text(encoding="utf-8")
        for sym in (
            "CONFIG_BLK_DEV_DM=y",
            "CONFIG_DM_VERITY=y",
            "CONFIG_CRYPTO_SHA256=y",
            "CONFIG_EROFS_FS=y",
            "CONFIG_EROFS_FS_ZIP=y",
            "# CONFIG_EROFS_FS_ZIP_LZMA is not set",
            "CONFIG_EXT4_FS=y",
            "CONFIG_TMPFS=y",
            "CONFIG_DEVTMPFS=y",
            "CONFIG_OVERLAY_FS=y",
            "CONFIG_FUSE_FS=y",
            "CONFIG_TUN=y",
            "CONFIG_INET=y",
            "CONFIG_VSOCKETS=y",
            "CONFIG_UNIX98_PTYS=y",
            "CONFIG_NAMESPACES=y",
            "CONFIG_UTS_NS=y",
            "CONFIG_IPC_NS=y",
            "CONFIG_USER_NS=y",
            "CONFIG_PID_NS=y",
            "CONFIG_NET_NS=y",
            "CONFIG_CGROUPS=y",
            "CONFIG_SECCOMP_FILTER=y",
            "CONFIG_ZRAM=y",
            "CONFIG_ZRAM_BACKEND_LZ4=y",
            "CONFIG_BLK_DEV_LOOP=y",
            "CONFIG_VIRTIO_BLK=y",
            "CONFIG_VIRTIO_VSOCKETS=y",
            "CONFIG_VIRTIO_BALLOON=y",
            "CONFIG_VIRTIO_MMIO=y",
            "CONFIG_VIRTIO_PCI=y",
        ):
            self.assertIn(sym, common, f"missing {sym} in common.config")

        x86 = (IMAGES_DIR / "kernel" / "x86_64.config").read_text(encoding="utf-8")
        for sym in (
            "CONFIG_HYPERV=y",
            "CONFIG_HYPERV_STORAGE=y",
            "CONFIG_HYPERV_VSOCKETS=y",
            "CONFIG_HYPERV_BALLOON=y",
            "CONFIG_SCSI=y",
            "CONFIG_BLK_DEV_SD=y",
            "CONFIG_SERIAL_8250=y",
            "CONFIG_SERIAL_8250_CONSOLE=y",
        ):
            self.assertIn(sym, x86, f"missing {sym} in x86_64.config")

        arm64 = (IMAGES_DIR / "kernel" / "aarch64.config").read_text(encoding="utf-8")
        for sym in (
            "CONFIG_SERIAL_AMBA_PL011=y",
            "CONFIG_RTC_DRV_PL031=y",
            "CONFIG_VIRTIO_BLK=y",
            "CONFIG_VIRTIO_VSOCKETS=y",
            "CONFIG_VIRTIO_BALLOON=y",
            "CONFIG_VIRTIO_MMIO=y",
            "CONFIG_VIRTIO_PCI=y",
        ):
            self.assertIn(sym, arm64, f"missing {sym} in aarch64.config")

    def test_base_packages_list(self) -> None:
        raw = (IMAGES_DIR / "base-rootfs" / "packages.list").read_text(encoding="utf-8")
        pkgs = {
            line.strip()
            for line in raw.splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        expected = {
            "bash",
            "bubblewrap",
            "ca-certificates",
            "coreutils",
            "curl",
            "e2fsprogs",
            "fd-find",
            "git",
            "iproute2",
            "jq",
            "locales",
            "openssh-client",
            "procps",
            "python3",
            "ripgrep",
            "socat",
            "tzdata",
            "util-linux",
        }
        self.assertEqual(pkgs, expected)

    def test_agents_manifest_toml_valid_and_complete(self) -> None:
        catalog = tomllib.loads((IMAGES_DIR / "agents-layer" / "agents-manifest.toml").read_text(encoding="utf-8"))
        self.assertEqual(catalog["schema_version"], 1)
        self.assertEqual(catalog["mount_root"], "/opt/tools")
        self.assertEqual(catalog["statusline"]["common_script"], "footer_common.py")

        by_id = {entry["id"]: entry for entry in catalog["agents"]}
        self.assertEqual(set(by_id.keys()), {"claude", "codex", "agy", "grok"})
        for agent_id, entry in by_id.items():
            self.assertEqual(entry["binary_path"], f"/opt/tools/bin/{agent_id}")
            self.assertEqual(entry["symlink_path"], f"/usr/local/bin/{agent_id}")
            self.assertIn("x86_64", entry["arches"])
            self.assertIn("aarch64", entry["arches"])

    def test_workstation_info_is_neutral_and_functional(self) -> None:
        script = IMAGES_DIR / "base-rootfs" / "workstation-info.sh"
        content = script.read_text(encoding="utf-8")
        # Guest-visible helper must contain zero product/sandbox/VM hints.
        for forbidden in ("berth", "sandbox", "microvm", "hypervisor", "guestd", "hostd"):
            self.assertNotIn(forbidden, content.lower())
        self.assertIsNone(re.search(r"\bvm\b", content, re.IGNORECASE))

        with tempfile.TemporaryDirectory(prefix="test-ws-info.") as tmp:
            state = Path(tmp) / "workstation.json"
            state.write_text(
                json.dumps({
                    "shell": "POSIX",
                    "workspace": "/workspace",
                    "mounts": ["/workspace", "/mnt/workstation"],
                }),
                encoding="utf-8",
            )
            res = subprocess.run(
                ["bash", str(script), "--state-file", str(state)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("shell: POSIX", res.stdout)
            self.assertIn("workspace: /workspace", res.stdout)
            self.assertIn("/mnt/workstation", res.stdout)

            res_field = subprocess.run(
                ["bash", str(script), "--state-file", str(state), "--field", "shell"],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_field.stdout.strip(), "POSIX")

            res_json = subprocess.run(
                ["bash", str(script), "--state-file", str(state), "--json"],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(json.loads(res_json.stdout)["workspace"], "/workspace")

            # v2 schema with real host metadata renders cleanly in summary & --field modes.
            state_v2 = Path(tmp) / "workstation-v2.json"
            state_v2.write_text(
                json.dumps({
                    "schema_version": 2,
                    "enabled": True,
                    "read_only_workspace": False,
                    "mode": "standard",
                    "host_os": "macos",
                    "host_arch": "aarch64",
                    "shell": "/bin/sh",
                    "shell_type": "posix",
                    "workspace": "/workspace",
                    "workspace_path": "/workspace",
                    "mount_root": "/mnt/workstation",
                    "mounts": [{"mount_id": "m1", "mount_point": "/workspace", "export_name": "workspace", "read_only": False}],
                }),
                encoding="utf-8",
            )
            res_v2 = subprocess.run(
                ["bash", str(script), "--state-file", str(state_v2)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("host_os: macos", res_v2.stdout)
            self.assertIn("host_arch: aarch64", res_v2.stdout)
            self.assertIn("mode: standard", res_v2.stdout)
            self.assertIn("shell: /bin/sh", res_v2.stdout)
            self.assertIn("workspace: /workspace", res_v2.stdout)
            self.assertIn("mounts: /workspace", res_v2.stdout)


if __name__ == "__main__":
    unittest.main()
