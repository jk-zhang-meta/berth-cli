#!/usr/bin/env python3
"""Immutable micro-VM Generation Manifest (v1), Ed25519 signing/verification,
atomic publish/rollback, live-VM reference tracking, and safe GC.

Zero external pip dependencies: uses Python stdlib + OpenSSL CLI (`openssl pkeyutl`)
with optional `cryptography` support when available.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import dataclasses
import datetime
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = 1
VALID_ARCHES = frozenset({"x86_64", "aarch64"})
VALID_VERITY_LAYOUTS = frozenset({"appended", "separate"})
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_EVEN_RE = re.compile(r"^(?:[0-9a-f]{2})+$")
ED25519_SIG_LEN = 64


class GenerationError(Exception):
    """Base error for generation manifest and store operations."""


class SchemaError(GenerationError):
    """Raised when a generation manifest violates schema v1 invariants."""


class VerificationError(GenerationError):
    """Raised when Ed25519 signature or artifact digest verification fails."""


def _is_strict_pos_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _require_nonempty_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise SchemaError(f"{field} must be a non-empty string")
    return value


def _require_safe_id(value: Any, field: str) -> str:
    text = _require_nonempty_str(value, field)
    if not SAFE_ID_RE.match(text):
        raise SchemaError(f"{field} contains disallowed characters: {text!r}")
    return text


def _require_safe_filename(value: Any, field: str) -> str:
    text = _require_nonempty_str(value, field)
    if not SAFE_FILENAME_RE.match(text) or "/" in text or "\\" in text or ".." in text:
        raise SchemaError(f"{field} must be a safe basename without path traversal: {text!r}")
    return text


def _require_hex64(value: Any, field: str) -> str:
    text = _require_nonempty_str(value, field)
    if not HEX64_RE.match(text):
        raise SchemaError(f"{field} must be 64 lowercase hex characters: {text!r}")
    return text


def _require_hex_salt(value: Any, field: str) -> str:
    text = _require_nonempty_str(value, field)
    if not HEX_EVEN_RE.match(text):
        raise SchemaError(f"{field} must be non-empty even-length lowercase hex: {text!r}")
    return text


def _require_pos_int(value: Any, field: str) -> int:
    if not _is_strict_pos_int(value):
        raise SchemaError(f"{field} must be a positive integer, got {value!r}")
    return value


def _utc_now_iso() -> str:
    return datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fsync_dir(directory: Path) -> None:
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write_json(path: Path, data: dict[str, Any], mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        _fsync_dir(path.parent)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def _copy_file_verified(
    src: Path,
    dst: Path,
    expected_size: int,
    expected_sha256: str,
    label: str,
    mode: int = 0o644,
) -> None:
    """Stream-copy src into dst via same-dir temp file, verifying size + SHA-256 before replace."""
    if not src.is_file():
        raise VerificationError(f"missing {label} artifact file: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=str(dst.parent))
    tmp_path = Path(tmp_name)
    digest = hashlib.sha256()
    total = 0
    try:
        with src.open("rb") as in_fh, os.fdopen(fd, "wb") as out_fh:
            for chunk in iter(lambda: in_fh.read(1024 * 1024), b""):
                out_fh.write(chunk)
                digest.update(chunk)
                total += len(chunk)
            out_fh.flush()
            os.fsync(out_fh.fileno())
        if total != expected_size:
            raise VerificationError(
                f"{label} size mismatch while staging {dst.name}: expected {expected_size}, got {total}"
            )
        actual_sha = digest.hexdigest()
        if actual_sha != expected_sha256:
            raise VerificationError(
                f"{label} sha256 mismatch while staging {dst.name}: expected {expected_sha256}, got {actual_sha}"
            )
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dst)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


VALID_FS_FORMATS = frozenset({"erofs", "ext4"})


def _validate_layer_extras(
    prefix: str,
    filename: str,
    verity_layout: str,
    verity_filename: str | None,
    verity_sha256: str | None,
    verity_size_bytes: int | None,
    vhdx_filename: str | None,
    vhdx_sha256: str | None,
    vhdx_size_bytes: int | None,
    fs_format: str | None = None,
) -> None:
    if fs_format is not None and (not isinstance(fs_format, str) or fs_format not in VALID_FS_FORMATS):
        raise SchemaError(
            f"{prefix}.fs_format must be one of {sorted(VALID_FS_FORMATS)}, got {fs_format!r}"
        )
    if not isinstance(verity_layout, str) or verity_layout not in VALID_VERITY_LAYOUTS:
        raise SchemaError(
            f"{prefix}.verity_layout must be one of {sorted(VALID_VERITY_LAYOUTS)}, got {verity_layout!r}"
        )
    if verity_layout == "separate":
        v_name = _require_safe_filename(verity_filename, f"{prefix}.verity_filename")
        _require_hex64(verity_sha256, f"{prefix}.verity_sha256")
        _require_pos_int(verity_size_bytes, f"{prefix}.verity_size_bytes")
        if v_name == filename:
            raise SchemaError(f"{prefix}.verity_filename must differ from {prefix}.filename: {v_name!r}")
    else:
        if any(v is not None for v in (verity_filename, verity_sha256, verity_size_bytes)):
            raise SchemaError(
                f"{prefix} with verity_layout='appended' must not specify separate verity sidecar fields"
            )

    vhdx_fields = (vhdx_filename, vhdx_sha256, vhdx_size_bytes)
    if any(v is not None for v in vhdx_fields):
        x_name = _require_safe_filename(vhdx_filename, f"{prefix}.vhdx_filename")
        if not x_name.lower().endswith(".vhdx"):
            raise SchemaError(f"{prefix}.vhdx_filename must end with '.vhdx': {x_name!r}")
        _require_hex64(vhdx_sha256, f"{prefix}.vhdx_sha256")
        _require_pos_int(vhdx_size_bytes, f"{prefix}.vhdx_size_bytes")
        if x_name == filename or (verity_filename is not None and x_name == verity_filename):
            raise SchemaError(f"{prefix}.vhdx_filename collides with another artifact filename: {x_name!r}")


def _extract_layer_extras(data: dict[str, Any]) -> dict[str, Any]:
    verity_filename = data.get("verity_filename")
    verity_sha256 = data.get("verity_sha256")
    verity_size_bytes = data.get("verity_size_bytes")
    raw_layout = data.get("verity_layout")
    if raw_layout is None:
        if any(v is not None for v in (verity_filename, verity_sha256, verity_size_bytes)):
            verity_layout: Any = "separate"
        else:
            verity_layout = "appended"
    else:
        verity_layout = raw_layout
    return {
        "fs_format": data.get("fs_format"),
        "verity_layout": verity_layout,
        "verity_filename": verity_filename,
        "verity_sha256": verity_sha256,
        "verity_size_bytes": verity_size_bytes,
        "vhdx_filename": data.get("vhdx_filename"),
        "vhdx_sha256": data.get("vhdx_sha256"),
        "vhdx_size_bytes": data.get("vhdx_size_bytes"),
    }


def _layer_extras_to_dict(
    verity_layout: str,
    verity_filename: str | None,
    verity_sha256: str | None,
    verity_size_bytes: int | None,
    vhdx_filename: str | None,
    vhdx_sha256: str | None,
    vhdx_size_bytes: int | None,
    fs_format: str | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {"verity_layout": verity_layout}
    if fs_format is not None:
        out["fs_format"] = fs_format
    if verity_layout == "separate":
        out["verity_filename"] = verity_filename
        out["verity_sha256"] = verity_sha256
        out["verity_size_bytes"] = verity_size_bytes
    if vhdx_filename is not None:
        out["vhdx_filename"] = vhdx_filename
        out["vhdx_sha256"] = vhdx_sha256
        out["vhdx_size_bytes"] = vhdx_size_bytes
    return out


@dataclasses.dataclass(frozen=True)
class KernelArtifact:
    filename: str
    sha256: str
    size_bytes: int

    def validate(self) -> None:
        _require_safe_filename(self.filename, "kernel.filename")
        _require_hex64(self.sha256, "kernel.sha256")
        _require_pos_int(self.size_bytes, "kernel.size_bytes")

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "KernelArtifact":
        if not isinstance(data, dict):
            raise SchemaError("kernel must be an object")
        obj = cls(
            filename=data.get("filename"),  # type: ignore[arg-type]
            sha256=data.get("sha256"),  # type: ignore[arg-type]
            size_bytes=data.get("size_bytes"),  # type: ignore[arg-type]
        )
        obj.validate()
        return obj


@dataclasses.dataclass(frozen=True)
class BaseLayerArtifact:
    filename: str
    sha256: str
    verity_root_hash: str
    verity_salt: str
    data_blocks: int
    size_bytes: int
    fs_format: str | None = None
    verity_layout: str = "appended"
    verity_filename: str | None = None
    verity_sha256: str | None = None
    verity_size_bytes: int | None = None
    vhdx_filename: str | None = None
    vhdx_sha256: str | None = None
    vhdx_size_bytes: int | None = None

    def validate(self) -> None:
        _require_safe_filename(self.filename, "base_layer.filename")
        _require_hex64(self.sha256, "base_layer.sha256")
        _require_hex64(self.verity_root_hash, "base_layer.verity_root_hash")
        _require_hex_salt(self.verity_salt, "base_layer.verity_salt")
        _require_pos_int(self.data_blocks, "base_layer.data_blocks")
        _require_pos_int(self.size_bytes, "base_layer.size_bytes")
        _validate_layer_extras(
            "base_layer",
            self.filename,
            self.verity_layout,
            self.verity_filename,
            self.verity_sha256,
            self.verity_size_bytes,
            self.vhdx_filename,
            self.vhdx_sha256,
            self.vhdx_size_bytes,
            fs_format=self.fs_format,
        )

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "filename": self.filename,
            "sha256": self.sha256,
            "verity_root_hash": self.verity_root_hash,
            "verity_salt": self.verity_salt,
            "data_blocks": self.data_blocks,
            "size_bytes": self.size_bytes,
        }
        payload.update(
            _layer_extras_to_dict(
                self.verity_layout,
                self.verity_filename,
                self.verity_sha256,
                self.verity_size_bytes,
                self.vhdx_filename,
                self.vhdx_sha256,
                self.vhdx_size_bytes,
                fs_format=self.fs_format,
            )
        )
        return payload

    @classmethod
    def from_dict(cls, data: Any) -> "BaseLayerArtifact":
        if not isinstance(data, dict):
            raise SchemaError("base_layer must be an object")
        extras = _extract_layer_extras(data)
        obj = cls(
            filename=data.get("filename"),  # type: ignore[arg-type]
            sha256=data.get("sha256"),  # type: ignore[arg-type]
            verity_root_hash=data.get("verity_root_hash"),  # type: ignore[arg-type]
            verity_salt=data.get("verity_salt"),  # type: ignore[arg-type]
            data_blocks=data.get("data_blocks"),  # type: ignore[arg-type]
            size_bytes=data.get("size_bytes"),  # type: ignore[arg-type]
            **extras,
        )
        obj.validate()
        return obj


@dataclasses.dataclass(frozen=True)
class AgentEntry:
    id: str
    version: str
    sha256: str

    def validate(self, idx: int) -> None:
        _require_safe_id(self.id, f"agents_layer.agents[{idx}].id")
        _require_nonempty_str(self.version, f"agents_layer.agents[{idx}].version")
        _require_hex64(self.sha256, f"agents_layer.agents[{idx}].sha256")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "version": self.version,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, data: Any, idx: int) -> "AgentEntry":
        if not isinstance(data, dict):
            raise SchemaError(f"agents_layer.agents[{idx}] must be an object")
        obj = cls(
            id=data.get("id"),  # type: ignore[arg-type]
            version=data.get("version"),  # type: ignore[arg-type]
            sha256=data.get("sha256"),  # type: ignore[arg-type]
        )
        obj.validate(idx)
        return obj


@dataclasses.dataclass(frozen=True)
class AgentsLayerArtifact:
    filename: str
    sha256: str
    verity_root_hash: str
    verity_salt: str
    data_blocks: int
    size_bytes: int
    agents: tuple[AgentEntry, ...]
    fs_format: str | None = None
    verity_layout: str = "appended"
    verity_filename: str | None = None
    verity_sha256: str | None = None
    verity_size_bytes: int | None = None
    vhdx_filename: str | None = None
    vhdx_sha256: str | None = None
    vhdx_size_bytes: int | None = None

    def validate(self) -> None:
        _require_safe_filename(self.filename, "agents_layer.filename")
        _require_hex64(self.sha256, "agents_layer.sha256")
        _require_hex64(self.verity_root_hash, "agents_layer.verity_root_hash")
        _require_hex_salt(self.verity_salt, "agents_layer.verity_salt")
        _require_pos_int(self.data_blocks, "agents_layer.data_blocks")
        _require_pos_int(self.size_bytes, "agents_layer.size_bytes")
        _validate_layer_extras(
            "agents_layer",
            self.filename,
            self.verity_layout,
            self.verity_filename,
            self.verity_sha256,
            self.verity_size_bytes,
            self.vhdx_filename,
            self.vhdx_sha256,
            self.vhdx_size_bytes,
            fs_format=self.fs_format,
        )
        if not isinstance(self.agents, (tuple, list)) or len(self.agents) == 0:
            raise SchemaError("agents_layer.agents must be a non-empty list")
        seen: set[str] = set()
        for idx, entry in enumerate(self.agents):
            entry.validate(idx)
            if entry.id in seen:
                raise SchemaError(f"duplicate agent id in agents_layer.agents: {entry.id!r}")
            seen.add(entry.id)

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "filename": self.filename,
            "sha256": self.sha256,
            "verity_root_hash": self.verity_root_hash,
            "verity_salt": self.verity_salt,
            "data_blocks": self.data_blocks,
            "size_bytes": self.size_bytes,
            "agents": [a.to_dict() for a in self.agents],
        }
        payload.update(
            _layer_extras_to_dict(
                self.verity_layout,
                self.verity_filename,
                self.verity_sha256,
                self.verity_size_bytes,
                self.vhdx_filename,
                self.vhdx_sha256,
                self.vhdx_size_bytes,
                fs_format=self.fs_format,
            )
        )
        return payload

    @classmethod
    def from_dict(cls, data: Any) -> "AgentsLayerArtifact":
        if not isinstance(data, dict):
            raise SchemaError("agents_layer must be an object")
        raw_agents = data.get("agents")
        if not isinstance(raw_agents, list):
            raise SchemaError("agents_layer.agents must be a list")
        agents = tuple(AgentEntry.from_dict(item, idx) for idx, item in enumerate(raw_agents))
        extras = _extract_layer_extras(data)
        obj = cls(
            filename=data.get("filename"),  # type: ignore[arg-type]
            sha256=data.get("sha256"),  # type: ignore[arg-type]
            verity_root_hash=data.get("verity_root_hash"),  # type: ignore[arg-type]
            verity_salt=data.get("verity_salt"),  # type: ignore[arg-type]
            data_blocks=data.get("data_blocks"),  # type: ignore[arg-type]
            size_bytes=data.get("size_bytes"),  # type: ignore[arg-type]
            agents=agents,
            **extras,
        )
        obj.validate()
        return obj


@dataclasses.dataclass(frozen=True)
class GenerationManifest:
    schema_version: int
    generation_id: str
    arch: str
    created_at: str
    kernel: KernelArtifact
    base_layer: BaseLayerArtifact
    agents_layer: AgentsLayerArtifact
    signature_ed25519_b64: str = ""

    def validate(self, require_signature: bool = False) -> None:
        if (
            not isinstance(self.schema_version, int)
            or isinstance(self.schema_version, bool)
            or self.schema_version != SCHEMA_VERSION
        ):
            raise SchemaError(f"unsupported schema_version: {self.schema_version!r} (expected {SCHEMA_VERSION})")
        _require_safe_id(self.generation_id, "generation_id")
        if self.arch not in VALID_ARCHES:
            raise SchemaError(f"unsupported arch: {self.arch!r} (expected one of {sorted(VALID_ARCHES)})")
        _require_nonempty_str(self.created_at, "created_at")
        self.kernel.validate()
        self.base_layer.validate()
        self.agents_layer.validate()
        seen_files: set[str] = set()
        for label, filename, _, _ in self.artifact_entries():
            if filename in seen_files:
                raise SchemaError(f"duplicate artifact filename across generation ({label}): {filename!r}")
            seen_files.add(filename)
        if not isinstance(self.signature_ed25519_b64, str):
            raise SchemaError("signature_ed25519_b64 must be a string")
        if require_signature and not self.signature_ed25519_b64:
            raise VerificationError("manifest is unsigned (empty signature_ed25519_b64)")

    def artifact_entries(self) -> tuple[tuple[str, str, int, str], ...]:
        """Return (label, filename, size_bytes, sha256) for every declared artifact."""
        entries: list[tuple[str, str, int, str]] = [
            ("kernel", self.kernel.filename, self.kernel.size_bytes, self.kernel.sha256),
            ("base_layer", self.base_layer.filename, self.base_layer.size_bytes, self.base_layer.sha256),
        ]
        if self.base_layer.verity_layout == "separate":
            assert self.base_layer.verity_filename is not None
            assert self.base_layer.verity_size_bytes is not None
            assert self.base_layer.verity_sha256 is not None
            entries.append((
                "base_layer.verity",
                self.base_layer.verity_filename,
                self.base_layer.verity_size_bytes,
                self.base_layer.verity_sha256,
            ))
        if self.base_layer.vhdx_filename is not None:
            assert self.base_layer.vhdx_size_bytes is not None
            assert self.base_layer.vhdx_sha256 is not None
            entries.append((
                "base_layer.vhdx",
                self.base_layer.vhdx_filename,
                self.base_layer.vhdx_size_bytes,
                self.base_layer.vhdx_sha256,
            ))
        entries.append(
            ("agents_layer", self.agents_layer.filename, self.agents_layer.size_bytes, self.agents_layer.sha256)
        )
        if self.agents_layer.verity_layout == "separate":
            assert self.agents_layer.verity_filename is not None
            assert self.agents_layer.verity_size_bytes is not None
            assert self.agents_layer.verity_sha256 is not None
            entries.append((
                "agents_layer.verity",
                self.agents_layer.verity_filename,
                self.agents_layer.verity_size_bytes,
                self.agents_layer.verity_sha256,
            ))
        if self.agents_layer.vhdx_filename is not None:
            assert self.agents_layer.vhdx_size_bytes is not None
            assert self.agents_layer.vhdx_sha256 is not None
            entries.append((
                "agents_layer.vhdx",
                self.agents_layer.vhdx_filename,
                self.agents_layer.vhdx_size_bytes,
                self.agents_layer.vhdx_sha256,
            ))
        return tuple(entries)

    def unsigned_dict(self) -> dict[str, Any]:
        self.validate(require_signature=False)
        return {
            "schema_version": self.schema_version,
            "generation_id": self.generation_id,
            "arch": self.arch,
            "created_at": self.created_at,
            "kernel": self.kernel.to_dict(),
            "base_layer": self.base_layer.to_dict(),
            "agents_layer": self.agents_layer.to_dict(),
        }

    def canonical_payload_bytes(self) -> bytes:
        """Canonical JSON bytes covered by Ed25519 signature (sort_keys=True, compact)."""
        return json.dumps(
            self.unsigned_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    def to_dict(self) -> dict[str, Any]:
        payload = self.unsigned_dict()
        payload["signature_ed25519_b64"] = self.signature_ed25519_b64
        return payload

    def to_json(self, indent: int | None = 2) -> str:
        if indent is None:
            return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True, ensure_ascii=False) + "\n"

    @classmethod
    def from_dict(cls, data: Any) -> "GenerationManifest":
        if not isinstance(data, dict):
            raise SchemaError("manifest root must be a JSON object")
        obj = cls(
            schema_version=data.get("schema_version"),  # type: ignore[arg-type]
            generation_id=data.get("generation_id"),  # type: ignore[arg-type]
            arch=data.get("arch"),  # type: ignore[arg-type]
            created_at=data.get("created_at"),  # type: ignore[arg-type]
            kernel=KernelArtifact.from_dict(data.get("kernel")),
            base_layer=BaseLayerArtifact.from_dict(data.get("base_layer")),
            agents_layer=AgentsLayerArtifact.from_dict(data.get("agents_layer")),
            signature_ed25519_b64=data.get("signature_ed25519_b64", ""),
        )
        obj.validate(require_signature=False)
        return obj

    @classmethod
    def load(cls, path: Path | str) -> "GenerationManifest":
        p = Path(path)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SchemaError(f"failed to parse manifest {p}: {exc}") from exc
        return cls.from_dict(data)

    def save(self, path: Path | str) -> None:
        _atomic_write_json(Path(path), self.to_dict())

    def with_signature(self, signature_b64: str) -> "GenerationManifest":
        return dataclasses.replace(self, signature_ed25519_b64=signature_b64)


# --- Ed25519 signing & verification (OpenSSL CLI primary; optional cryptography) ---

def _try_import_cryptography() -> Any | None:
    try:
        from cryptography.hazmat.primitives import serialization  # type: ignore
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        return serialization, Ed25519PrivateKey, Ed25519PublicKey
    except ImportError:
        return None


def _run_openssl(args: list[str]) -> subprocess.CompletedProcess[bytes]:
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise GenerationError("openssl CLI not found in PATH (and python 'cryptography' is not installed)")
    return subprocess.run(
        [openssl_bin, *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def generate_ed25519_keypair(
    private_key_path: Path | str,
    public_key_path: Path | str,
    backend: str = "auto",
) -> None:
    """Generate a PEM-encoded Ed25519 private/public keypair (0600 private key)."""
    priv_path = Path(private_key_path)
    pub_path = Path(public_key_path)
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)

    crypto = _try_import_cryptography() if backend in ("auto", "cryptography") else None
    if backend == "cryptography" and crypto is None:
        raise GenerationError("cryptography backend requested but package is not installed")

    if crypto is not None:
        serialization, Ed25519PrivateKey, _ = crypto
        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_path.write_bytes(priv_pem)
        os.chmod(priv_path, 0o600)
        pub_path.write_bytes(pub_pem)
        os.chmod(pub_path, 0o644)
        return

    with tempfile.TemporaryDirectory(prefix="ed25519-keygen.") as tmp:
        os.chmod(tmp, 0o700)
        tmp_priv = Path(tmp) / "priv.pem"
        tmp_pub = Path(tmp) / "pub.pem"
        r1 = _run_openssl(["genpkey", "-algorithm", "ED25519", "-out", str(tmp_priv)])
        if r1.returncode != 0:
            raise GenerationError(f"openssl genpkey failed: {r1.stderr.decode(errors='replace').strip()}")
        r2 = _run_openssl(["pkey", "-in", str(tmp_priv), "-pubout", "-out", str(tmp_pub)])
        if r2.returncode != 0:
            raise GenerationError(f"openssl pkey -pubout failed: {r2.stderr.decode(errors='replace').strip()}")
        os.chmod(tmp_priv, 0o600)
        shutil.copyfile(tmp_priv, priv_path)
        os.chmod(priv_path, 0o600)
        shutil.copyfile(tmp_pub, pub_path)
        os.chmod(pub_path, 0o644)


def sign_bytes_ed25519(
    payload: bytes,
    private_key_path: Path | str,
    backend: str = "auto",
) -> bytes:
    """Sign raw bytes with an Ed25519 PEM private key, returning the 64-byte signature."""
    priv_path = Path(private_key_path)
    if not priv_path.is_file():
        raise GenerationError(f"private key not found: {priv_path}")

    crypto = _try_import_cryptography() if backend in ("auto", "cryptography") else None
    if backend == "cryptography" and crypto is None:
        raise GenerationError("cryptography backend requested but package is not installed")

    if crypto is not None:
        serialization, Ed25519PrivateKey, _ = crypto
        key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise GenerationError(f"expected Ed25519 private key in {priv_path}")
        sig = key.sign(payload)
        if len(sig) != ED25519_SIG_LEN:
            raise GenerationError(f"unexpected Ed25519 signature length: {len(sig)}")
        return sig

    with tempfile.TemporaryDirectory(prefix="ed25519-sign.") as tmp:
        os.chmod(tmp, 0o700)
        msg_file = Path(tmp) / "msg.bin"
        sig_file = Path(tmp) / "sig.bin"
        msg_file.write_bytes(payload)
        res = _run_openssl([
            "pkeyutl",
            "-sign",
            "-inkey",
            str(priv_path),
            "-rawin",
            "-in",
            str(msg_file),
            "-out",
            str(sig_file),
        ])
        if res.returncode != 0:
            raise GenerationError(f"openssl sign failed: {res.stderr.decode(errors='replace').strip()}")
        sig = sig_file.read_bytes()
        if len(sig) != ED25519_SIG_LEN:
            raise GenerationError(f"unexpected Ed25519 signature length: {len(sig)}")
        return sig


def verify_bytes_ed25519(
    payload: bytes,
    signature: bytes,
    public_key_path: Path | str,
    backend: str = "auto",
) -> bool:
    """Verify a 64-byte Ed25519 signature over payload using a PEM public key."""
    if len(signature) != ED25519_SIG_LEN:
        return False
    pub_path = Path(public_key_path)
    if not pub_path.is_file():
        raise GenerationError(f"public key not found: {pub_path}")

    crypto = _try_import_cryptography() if backend in ("auto", "cryptography") else None
    if backend == "cryptography" and crypto is None:
        raise GenerationError("cryptography backend requested but package is not installed")

    if crypto is not None:
        serialization, _, Ed25519PublicKey = crypto
        try:
            key = serialization.load_pem_public_key(pub_path.read_bytes())
            if not isinstance(key, Ed25519PublicKey):
                return False
            key.verify(signature, payload)
            return True
        except Exception:
            return False

    with tempfile.TemporaryDirectory(prefix="ed25519-verify.") as tmp:
        os.chmod(tmp, 0o700)
        msg_file = Path(tmp) / "msg.bin"
        sig_file = Path(tmp) / "sig.bin"
        msg_file.write_bytes(payload)
        sig_file.write_bytes(signature)
        res = _run_openssl([
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(pub_path),
            "-rawin",
            "-in",
            str(msg_file),
            "-sigfile",
            str(sig_file),
        ])
        return res.returncode == 0


def sign_manifest(
    manifest: GenerationManifest,
    private_key_path: Path | str,
    backend: str = "auto",
) -> GenerationManifest:
    """Return a copy of manifest signed over its canonical JSON payload."""
    sig = sign_bytes_ed25519(manifest.canonical_payload_bytes(), private_key_path, backend=backend)
    return manifest.with_signature(base64.b64encode(sig).decode("ascii"))


def verify_manifest(
    manifest: GenerationManifest,
    public_key_path: Path | str,
    backend: str = "auto",
) -> None:
    """Validate schema and verify Ed25519 signature (raises VerificationError on failure)."""
    manifest.validate(require_signature=True)
    try:
        sig_bytes = base64.b64decode(manifest.signature_ed25519_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise VerificationError(f"invalid base64 signature: {exc}") from exc
    if len(sig_bytes) != ED25519_SIG_LEN:
        raise VerificationError(f"invalid Ed25519 signature length: {len(sig_bytes)} (expected {ED25519_SIG_LEN})")
    if not verify_bytes_ed25519(manifest.canonical_payload_bytes(), sig_bytes, public_key_path, backend=backend):
        raise VerificationError(f"Ed25519 signature verification failed for generation '{manifest.generation_id}'")


def verify_artifacts(manifest: GenerationManifest, artifacts_dir: Path | str) -> None:
    """Verify on-disk artifact sizes and SHA-256 digests match the manifest (incl. sidecars & VHDX)."""
    base_dir = Path(artifacts_dir)
    for label, filename, expected_size, expected_sha in manifest.artifact_entries():
        target = base_dir / filename
        if not target.is_file():
            raise VerificationError(f"missing {label} artifact file: {target}")
        actual_size = target.stat().st_size
        if actual_size != expected_size:
            raise VerificationError(
                f"{label} size mismatch for {filename}: expected {expected_size}, got {actual_size}"
            )
        actual_sha = _sha256_file(target)
        if actual_sha != expected_sha:
            raise VerificationError(
                f"{label} sha256 mismatch for {filename}: expected {expected_sha}, got {actual_sha}"
            )


def verify_generation(
    generation_dir: Path | str,
    public_key_path: Path | str,
    backend: str = "auto",
) -> GenerationManifest:
    """Verify a generation directory's signed manifest AND all declared on-disk artifacts."""
    gen_path = Path(generation_dir)
    manifest = GenerationManifest.load(gen_path / "manifest.json")
    verify_manifest(manifest, public_key_path, backend=backend)
    verify_artifacts(manifest, gen_path)
    return manifest


def build_manifest_from_receipts(
    generation_id: str,
    arch: str,
    kernel_receipt_path: Path | str,
    base_receipt_path: Path | str,
    agents_receipt_path: Path | str,
    created_at: str | None = None,
) -> GenerationManifest:
    """Assemble an unsigned GenerationManifest v1 from the 3 layer build receipts."""
    k_raw = json.loads(Path(kernel_receipt_path).read_text(encoding="utf-8"))
    b_raw = json.loads(Path(base_receipt_path).read_text(encoding="utf-8"))
    a_raw = json.loads(Path(agents_receipt_path).read_text(encoding="utf-8"))

    for label, raw in (("kernel", k_raw), ("base_layer", b_raw), ("agents_layer", a_raw)):
        receipt_arch = raw.get("arch")
        if receipt_arch is not None and receipt_arch != arch:
            raise SchemaError(f"{label} receipt arch={receipt_arch!r} does not match target arch={arch!r}")

    manifest = GenerationManifest(
        schema_version=SCHEMA_VERSION,
        generation_id=generation_id,
        arch=arch,
        created_at=created_at or _utc_now_iso(),
        kernel=KernelArtifact.from_dict(k_raw),
        base_layer=BaseLayerArtifact.from_dict(b_raw),
        agents_layer=AgentsLayerArtifact.from_dict(a_raw),
        signature_ed25519_b64="",
    )
    manifest.validate(require_signature=False)
    return manifest


# --- Atomic generation store, live-VM reference tracking, rollback & safe GC ---

@dataclasses.dataclass(frozen=True)
class ActiveState:
    active: str
    previous: str | None
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "previous": self.previous,
            "updated_at": self.updated_at,
        }


@dataclasses.dataclass(frozen=True)
class GcReport:
    kept: tuple[str, ...]
    deleted: tuple[str, ...]
    protected: dict[str, tuple[str, ...]]


class GenerationStore:
    """Crash-safe generation store managing active.json, refs/<vm-id>.ref, rollback, and GC."""

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)
        self.generations_dir = self.root / "generations"
        self.refs_dir = self.root / "refs"
        self.active_path = self.root / "active.json"
        self.lock_path = self.root / ".lock"

    def _ensure_dirs(self) -> None:
        self.generations_dir.mkdir(parents=True, exist_ok=True)
        self.refs_dir.mkdir(parents=True, exist_ok=True)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        self._ensure_dirs()
        # ponytail: single store-wide flock; sufficient for low-frequency image transitions.
        with self.lock_path.open("a+b") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def read_active(self) -> ActiveState | None:
        if not self.active_path.exists():
            return None
        try:
            raw = json.loads(self.active_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise GenerationError(f"corrupt active.json: {exc}") from exc
        if not isinstance(raw, dict):
            raise GenerationError("active.json must be an object")
        active = _require_safe_id(raw.get("active"), "active.json.active")
        previous_raw = raw.get("previous")
        previous = None if previous_raw is None else _require_safe_id(previous_raw, "active.json.previous")
        updated_at = _require_nonempty_str(raw.get("updated_at"), "active.json.updated_at")
        return ActiveState(active=active, previous=previous, updated_at=updated_at)

    def generation_dir(self, generation_id: str) -> Path:
        _require_safe_id(generation_id, "generation_id")
        return self.generations_dir / generation_id

    def manifest_path(self, generation_id: str) -> Path:
        return self.generation_dir(generation_id) / "manifest.json"

    def list_generations(self) -> list[str]:
        if not self.generations_dir.exists():
            return []
        return sorted(
            entry.name
            for entry in self.generations_dir.iterdir()
            if entry.is_dir() and not entry.name.startswith(".")
        )

    def _read_refs_unlocked(self) -> dict[str, str]:
        """Return {vm_id: generation_id}. Fail closed if any .ref file is unreadable/corrupt."""
        refs: dict[str, str] = {}
        if not self.refs_dir.exists():
            return refs
        for entry in sorted(self.refs_dir.iterdir()):
            if entry.name.startswith("."):
                continue
            if not entry.name.endswith(".ref"):
                continue
            try:
                raw = json.loads(entry.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    raise ValueError("not a JSON object")
                vm_id = _require_safe_id(raw.get("vm_id"), f"{entry.name}.vm_id")
                gen_id = _require_safe_id(raw.get("generation_id"), f"{entry.name}.generation_id")
            except Exception as exc:
                raise GenerationError(
                    f"corrupt live-VM reference file {entry} (refusing unsafe state read): {exc}"
                ) from exc
            refs[vm_id] = gen_id
        return refs

    def list_refs(self) -> dict[str, str]:
        with self._locked():
            return self._read_refs_unlocked()

    def verify_generation(
        self,
        generation_id: str,
        public_key_path: Path | str,
        backend: str = "auto",
    ) -> GenerationManifest:
        """Verify a stored generation's signature and all declared artifacts (incl. sidecars/VHDX)."""
        _require_safe_id(generation_id, "generation_id")
        with self._locked():
            gen_dir = self.generation_dir(generation_id)
            manifest = verify_generation(gen_dir, public_key_path, backend=backend)
            if manifest.generation_id != generation_id:
                raise VerificationError(
                    f"stored manifest generation_id {manifest.generation_id!r} != expected {generation_id!r}"
                )
            return manifest

    def publish(
        self,
        manifest: GenerationManifest,
        public_key_path: Path | str,
        artifacts_dir: Path | str | None = None,
        backend: str = "auto",
    ) -> ActiveState:
        """Verify Ed25519 signature (+ optional artifacts) and atomically activate generation."""
        verify_manifest(manifest, public_key_path, backend=backend)
        if artifacts_dir is not None:
            verify_artifacts(manifest, artifacts_dir)

        with self._locked():
            gen_dir = self.generation_dir(manifest.generation_id)
            if gen_dir.exists():
                existing_manifest_path = gen_dir / "manifest.json"
                if existing_manifest_path.is_file():
                    existing = GenerationManifest.load(existing_manifest_path)
                    if existing.canonical_payload_bytes() != manifest.canonical_payload_bytes():
                        raise GenerationError(
                            f"immutable generation '{manifest.generation_id}' already exists with different content"
                        )
                else:
                    raise GenerationError(
                        f"generation directory '{manifest.generation_id}' already exists without manifest.json"
                    )

                # Never blindly skip artifact checks or activate an incomplete generation directory.
                try:
                    verify_manifest(existing, public_key_path, backend=backend)
                    verify_artifacts(manifest, gen_dir)
                except VerificationError as exc:
                    if artifacts_dir is None:
                        raise VerificationError(
                            f"refusing to activate incomplete generation '{manifest.generation_id}': {exc}"
                        ) from exc
                    src_dir = Path(artifacts_dir)
                    for label, fname, expected_size, expected_sha in manifest.artifact_entries():
                        dst_file = gen_dir / fname
                        needs_copy = True
                        if not dst_file.is_symlink() and dst_file.is_file() and dst_file.stat().st_size == expected_size:
                            if _sha256_file(dst_file) == expected_sha:
                                needs_copy = False
                        if needs_copy:
                            _copy_file_verified(
                                src_dir / fname,
                                dst_file,
                                expected_size,
                                expected_sha,
                                label,
                            )
                    if existing.signature_ed25519_b64 != manifest.signature_ed25519_b64:
                        _atomic_write_json(existing_manifest_path, manifest.to_dict())
                    _fsync_dir(gen_dir)
                    verify_manifest(GenerationManifest.load(existing_manifest_path), public_key_path, backend=backend)
                    verify_artifacts(manifest, gen_dir)
            else:
                stage_dir = self.generations_dir / f".stage-{manifest.generation_id}-{os.getpid()}"
                if stage_dir.exists():
                    shutil.rmtree(stage_dir)
                stage_dir.mkdir(parents=True, exist_ok=True)
                try:
                    if artifacts_dir is not None:
                        src_dir = Path(artifacts_dir)
                        for label, fname, expected_size, expected_sha in manifest.artifact_entries():
                            _copy_file_verified(
                                src_dir / fname,
                                stage_dir / fname,
                                expected_size,
                                expected_sha,
                                label,
                            )
                        verify_artifacts(manifest, stage_dir)
                    _atomic_write_json(stage_dir / "manifest.json", manifest.to_dict())
                    _fsync_dir(stage_dir)
                    os.rename(stage_dir, gen_dir)
                    _fsync_dir(self.generations_dir)
                except Exception:
                    shutil.rmtree(stage_dir, ignore_errors=True)
                    raise

            current = self.read_active()
            if current is None:
                previous = None
            elif current.active == manifest.generation_id:
                previous = current.previous
            else:
                previous = current.active

            new_state = ActiveState(
                active=manifest.generation_id,
                previous=previous,
                updated_at=_utc_now_iso(),
            )
            _atomic_write_json(self.active_path, new_state.to_dict())
            return new_state

    def rollback(
        self,
        public_key_path: Path | str | None = None,
        backend: str = "auto",
    ) -> ActiveState:
        """Atomically roll back active.json to the recorded previous generation."""
        with self._locked():
            current = self.read_active()
            if current is None or current.previous is None:
                raise GenerationError("cannot rollback: no previous generation recorded in active.json")
            target_manifest_path = self.manifest_path(current.previous)
            if not target_manifest_path.is_file():
                raise GenerationError(
                    f"cannot rollback: previous generation '{current.previous}' is missing from store"
                )
            target_manifest = GenerationManifest.load(target_manifest_path)
            if target_manifest.generation_id != current.previous:
                raise VerificationError(
                    f"stored manifest generation_id {target_manifest.generation_id!r} != expected {current.previous!r}"
                )
            if public_key_path is not None:
                verify_manifest(target_manifest, public_key_path, backend=backend)

            new_state = ActiveState(
                active=current.previous,
                previous=current.active,
                updated_at=_utc_now_iso(),
            )
            _atomic_write_json(self.active_path, new_state.to_dict())
            return new_state

    def acquire_ref(self, vm_id: str, generation_id: str | None = None, pid: int | None = None) -> str:
        """Pin a live VM reference (`refs/<vm-id>.ref`) so GC will never reclaim its generation.

        Idempotent ONLY when vm_id already pins the exact same generation_id.
        Raises ValueError (fail-closed) if vm_id already pins a different generation_id
        until explicit release_ref(vm_id).
        """
        _require_safe_id(vm_id, "vm_id")
        with self._locked():
            if generation_id is None:
                current = self.read_active()
                if current is None:
                    raise GenerationError("cannot acquire ref: no active generation published")
                target_gen = current.active
            else:
                target_gen = _require_safe_id(generation_id, "generation_id")

            ref_path = self.refs_dir / f"{vm_id}.ref"
            if ref_path.exists():
                try:
                    existing_raw = json.loads(ref_path.read_text(encoding="utf-8"))
                    if not isinstance(existing_raw, dict):
                        raise ValueError("not a JSON object")
                    existing_vm = _require_safe_id(existing_raw.get("vm_id"), f"{ref_path.name}.vm_id")
                    existing_gen = _require_safe_id(
                        existing_raw.get("generation_id"), f"{ref_path.name}.generation_id"
                    )
                except Exception as exc:
                    raise GenerationError(
                        f"corrupt live-VM reference file {ref_path} (refusing unsafe ref update): {exc}"
                    ) from exc
                if existing_vm != vm_id:
                    raise GenerationError(
                        f"ref file {ref_path} vm_id={existing_vm!r} does not match expected {vm_id!r}"
                    )
                if existing_gen != target_gen:
                    raise ValueError(
                        f"live VM '{vm_id}' already pins generation '{existing_gen}'; "
                        f"refusing to move pin to '{target_gen}' without explicit release_ref('{vm_id}')"
                    )
                if not self.manifest_path(target_gen).is_file():
                    raise GenerationError(f"cannot acquire ref: generation '{target_gen}' does not exist")
                return target_gen

            if not self.manifest_path(target_gen).is_file():
                raise GenerationError(f"cannot acquire ref: generation '{target_gen}' does not exist")

            payload = {
                "vm_id": vm_id,
                "generation_id": target_gen,
                "pid": pid if pid is not None else os.getpid(),
                "acquired_at": _utc_now_iso(),
            }
            _atomic_write_json(ref_path, payload)
            return target_gen

    def release_ref(self, vm_id: str) -> bool:
        """Remove `refs/<vm-id>.ref` once a VM shuts down."""
        _require_safe_id(vm_id, "vm_id")
        with self._locked():
            ref_path = self.refs_dir / f"{vm_id}.ref"
            if not ref_path.exists():
                return False
            ref_path.unlink()
            _fsync_dir(self.refs_dir)
            return True

    def gc(self, dry_run: bool = False) -> GcReport:
        """Delete unreferenced generations; NEVER deletes active, previous, or live-VM-referenced generations."""
        with self._locked():
            protected_reasons: dict[str, list[str]] = {}

            def mark(gen_id: str, reason: str) -> None:
                protected_reasons.setdefault(gen_id, []).append(reason)

            current = self.read_active()
            if current is not None:
                mark(current.active, "active")
                if current.previous is not None:
                    mark(current.previous, "previous")

            refs = self._read_refs_unlocked()
            for vm_id, gen_id in sorted(refs.items()):
                mark(gen_id, f"ref:{vm_id}")

            kept: list[str] = []
            deleted: list[str] = []
            for gen_id in self.list_generations():
                if gen_id in protected_reasons:
                    kept.append(gen_id)
                    continue
                if not dry_run:
                    shutil.rmtree(self.generation_dir(gen_id))
                deleted.append(gen_id)

            if deleted and not dry_run:
                _fsync_dir(self.generations_dir)

            return GcReport(
                kept=tuple(kept),
                deleted=tuple(deleted),
                protected={k: tuple(v) for k, v in sorted(protected_reasons.items())},
            )


# --- CLI entrypoint ---

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="generation.py",
        description="Signed immutable micro-VM generation manifest & lifecycle CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate an Ed25519 signing keypair (PEM)")
    p_kg.add_argument("--priv", required=True, help="Output private key PEM path (0600)")
    p_kg.add_argument("--pub", required=True, help="Output public key PEM path (0644)")

    p_bld = sub.add_parser("build", help="Assemble and sign a generation manifest from layer build receipts")
    p_bld.add_argument("--generation-id", required=True)
    p_bld.add_argument("--arch", required=True, choices=sorted(VALID_ARCHES))
    p_bld.add_argument("--kernel-receipt", required=True)
    p_bld.add_argument("--base-receipt", required=True)
    p_bld.add_argument("--agents-receipt", required=True)
    p_bld.add_argument("--priv-key", help="Optional Ed25519 private key PEM to sign immediately")
    p_bld.add_argument("--created-at", help="Optional deterministic ISO-8601 UTC timestamp")
    p_bld.add_argument("--out", required=True, help="Output manifest JSON path")

    p_sign = sub.add_parser("sign", help="Sign an existing generation manifest with Ed25519")
    p_sign.add_argument("--manifest", required=True)
    p_sign.add_argument("--priv-key", required=True)
    p_sign.add_argument("--out", required=True)

    p_ver = sub.add_parser("verify", help="Verify a signed generation manifest (and optional on-disk artifacts)")
    p_ver.add_argument("--manifest", required=True)
    p_ver.add_argument("--pub-key", required=True)
    p_ver.add_argument("--artifacts-dir", help="Optional directory containing kernel/base/agents image files")

    p_vg = sub.add_parser("verify-generation", help="Verify a published generation in the store (signature + files)")
    p_vg.add_argument("--store", required=True)
    p_vg.add_argument("--generation-id", required=True)
    p_vg.add_argument("--pub-key", required=True)

    p_pub = sub.add_parser("publish", help="Verify and atomically publish a generation into the store")
    p_pub.add_argument("--store", required=True)
    p_pub.add_argument("--manifest", required=True)
    p_pub.add_argument("--pub-key", required=True)
    p_pub.add_argument("--artifacts-dir", help="Optional directory of image files to verify & stage")

    p_rb = sub.add_parser("rollback", help="Atomically roll back active.json to the previous generation")
    p_rb.add_argument("--store", required=True)
    p_rb.add_argument("--pub-key", help="Optional Ed25519 public key PEM to re-verify previous manifest")

    p_ra = sub.add_parser("ref-add", help="Acquire a live-VM generation reference (refs/<vm-id>.ref)")
    p_ra.add_argument("--store", required=True)
    p_ra.add_argument("--vm-id", required=True)
    p_ra.add_argument("--generation-id", help="Generation ID (defaults to current active)")

    p_rr = sub.add_parser("ref-remove", help="Release a live-VM generation reference")
    p_rr.add_argument("--store", required=True)
    p_rr.add_argument("--vm-id", required=True)

    p_gc = sub.add_parser("gc", help="Garbage-collect unreferenced generations")
    p_gc.add_argument("--store", required=True)
    p_gc.add_argument("--dry-run", action="store_true")

    p_st = sub.add_parser("status", help="Show active generation, rollback target, and live-VM refs")
    p_st.add_argument("--store", required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "keygen":
            generate_ed25519_keypair(args.priv, args.pub)
            print(json.dumps({"ok": True, "priv": args.priv, "pub": args.pub}))
            return 0

        if args.command == "build":
            manifest = build_manifest_from_receipts(
                generation_id=args.generation_id,
                arch=args.arch,
                kernel_receipt_path=args.kernel_receipt,
                base_receipt_path=args.base_receipt,
                agents_receipt_path=args.agents_receipt,
                created_at=args.created_at,
            )
            if args.priv_key:
                manifest = sign_manifest(manifest, args.priv_key)
            manifest.save(args.out)
            print(json.dumps({"ok": True, "generation_id": manifest.generation_id, "signed": bool(args.priv_key)}))
            return 0

        if args.command == "sign":
            manifest = GenerationManifest.load(args.manifest)
            signed = sign_manifest(manifest, args.priv_key)
            signed.save(args.out)
            print(json.dumps({"ok": True, "generation_id": signed.generation_id, "out": args.out}))
            return 0

        if args.command == "verify":
            manifest = GenerationManifest.load(args.manifest)
            verify_manifest(manifest, args.pub_key)
            if args.artifacts_dir:
                verify_artifacts(manifest, args.artifacts_dir)
            print(json.dumps({"ok": True, "generation_id": manifest.generation_id, "arch": manifest.arch}))
            return 0

        if args.command == "verify-generation":
            store = GenerationStore(args.store)
            manifest = store.verify_generation(args.generation_id, args.pub_key)
            print(json.dumps({"ok": True, "generation_id": manifest.generation_id, "arch": manifest.arch}))
            return 0

        if args.command == "publish":
            store = GenerationStore(args.store)
            manifest = GenerationManifest.load(args.manifest)
            state = store.publish(manifest, args.pub_key, artifacts_dir=args.artifacts_dir)
            print(json.dumps({"ok": True, **state.to_dict()}))
            return 0

        if args.command == "rollback":
            store = GenerationStore(args.store)
            state = store.rollback(public_key_path=args.pub_key)
            print(json.dumps({"ok": True, **state.to_dict()}))
            return 0

        if args.command == "ref-add":
            store = GenerationStore(args.store)
            gen_id = store.acquire_ref(args.vm_id, generation_id=args.generation_id)
            print(json.dumps({"ok": True, "vm_id": args.vm_id, "generation_id": gen_id}))
            return 0

        if args.command == "ref-remove":
            store = GenerationStore(args.store)
            removed = store.release_ref(args.vm_id)
            print(json.dumps({"ok": True, "vm_id": args.vm_id, "removed": removed}))
            return 0

        if args.command == "gc":
            store = GenerationStore(args.store)
            report = store.gc(dry_run=args.dry_run)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "dry_run": args.dry_run,
                        "kept": list(report.kept),
                        "deleted": list(report.deleted),
                        "protected": {k: list(v) for k, v in report.protected.items()},
                    }
                )
            )
            return 0

        if args.command == "status":
            store = GenerationStore(args.store)
            state = store.read_active()
            print(
                json.dumps(
                    {
                        "ok": True,
                        "active": state.to_dict() if state else None,
                        "generations": store.list_generations(),
                        "refs": store.list_refs(),
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0

    except (GenerationError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
