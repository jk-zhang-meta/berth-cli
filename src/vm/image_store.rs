//! Immutable Micro-VM `ImageStore` matching `images/manifest/generation.py` schema v1.
//!
//! Responsibilities:
//! - Validates `GenerationManifest` v1 (exact compatibility with `generation.py`,
//!   including `verity_layout` (`appended` | `separate`), separate verity sidecars,
//!   and optional `.vhdx` disks).
//! - Verifies canonical sorted-key compact JSON Ed25519 signatures in pure Rust
//!   (via `rustls::crypto::ring`, zero `unsafe`, zero subprocesses).
//! - Verifies on-disk sizes and SHA-256 digests of every declared artifact.
//! - Atomic `publish`, `active.json`, `rollback`, idempotent fail-closed
//!   `acquire_ref` / `release_ref`, and safe `gc` (never deleting active,
//!   previous, or live-VM-pinned generations).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use rustls_pki_types::alg_id;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::vm::backend::{
    VmError, decode_hex_32, encode_hex, sha256_file_hex, validate_safe_filename, validate_safe_id,
};

/// Current generation manifest schema version (matches `images/manifest/generation.py`).
pub const GENERATION_SCHEMA_VERSION: u32 = 1;

/// Default official release base URL hosting signed Micro-VM image generations
/// (`<release_base_url>/<arch>/manifest.json` and declared artifacts).
pub const DEFAULT_VM_IMAGE_RELEASE_URL: &str = "https://berth.itachi.fans/vm-images";

/// Compiled-in official Ed25519 signing public key (SPKI PEM) used to verify
/// downloaded Micro-VM `GenerationManifest` files.
///
/// Overriding the download URL (`--release-url` / `BERTH_VM_IMAGE_URL`) MUST
/// NEVER implicitly disable or replace verification against this key.
pub const DEFAULT_VM_IMAGE_SIGNING_PUBKEY_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAaXu3pPu6WgH7rMQb5i1202gxKr8rxlFfelvJ5J7tqqs=
-----END PUBLIC KEY-----
";

/// Parses the compiled-in [`DEFAULT_VM_IMAGE_SIGNING_PUBKEY_PEM`] into an [`Ed25519PublicKey`].
pub fn default_vm_image_signing_pubkey() -> Result<Ed25519PublicKey, VmError> {
    Ed25519PublicKey::from_spki_pem(DEFAULT_VM_IMAGE_SIGNING_PUBKEY_PEM)
}

/// Exact RFC 8410 ASN.1 SubjectPublicKeyInfo header preceding a 32-byte Ed25519 key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const ED25519_SIG_LEN: usize = 64;
const VALID_ARCHES: &[&str] = &["x86_64", "aarch64"];
const VERIFIED_META_FILENAME: &str = ".verified-meta.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VerifiedArtifactStat {
    filename: String,
    size_bytes: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VerifiedGenerationMeta {
    schema_version: u32,
    generation_id: String,
    artifacts: Vec<VerifiedArtifactStat>,
}

fn stat_regular_artifact(path: &Path, label: &str) -> Result<(u64, i64, u32), VmError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        VmError::VerificationFailed(format!(
            "missing {label} artifact '{}': {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(VmError::VerificationFailed(format!(
            "{label} artifact '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    let mtime = meta.modified().map_err(|e| {
        VmError::VerificationFailed(format!(
            "cannot read mtime for {label} artifact '{}': {e}",
            path.display()
        ))
    })?;
    let (secs, nanos) = match mtime.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            (-(d.as_secs() as i64), d.subsec_nanos())
        }
    };
    Ok((meta.len(), secs, nanos))
}

fn write_verified_meta(gen_dir: &Path, manifest: &GenerationManifest) -> Result<(), VmError> {
    let mut artifacts = Vec::new();
    for art in manifest.declared_artifacts() {
        let (size_bytes, mtime_secs, mtime_nanos) =
            stat_regular_artifact(&gen_dir.join(&art.filename), art.label)?;
        artifacts.push(VerifiedArtifactStat {
            filename: art.filename,
            size_bytes,
            mtime_secs,
            mtime_nanos,
        });
    }
    let payload = VerifiedGenerationMeta {
        schema_version: 1,
        generation_id: manifest.generation_id.clone(),
        artifacts,
    };
    atomic_write_json(&gen_dir.join(VERIFIED_META_FILENAME), &payload)
}

/// Parsed Ed25519 public key (raw 32 bytes) verified in pure Rust via `rustls`'s `ring` provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed25519PublicKey {
    raw: [u8; 32],
}

impl Ed25519PublicKey {
    /// Constructs a public key from raw 32-byte Ed25519 key material.
    pub fn from_raw(raw: [u8; 32]) -> Self {
        Self { raw }
    }

    /// Parses a 64-hex-character Ed25519 public key.
    pub fn from_hex(hex_str: &str) -> Result<Self, VmError> {
        Ok(Self {
            raw: decode_hex_32(hex_str)?,
        })
    }

    /// Parses a PEM-encoded SubjectPublicKeyInfo (`-----BEGIN PUBLIC KEY-----`) Ed25519 key.
    pub fn from_spki_pem(pem: &str) -> Result<Self, VmError> {
        let mut b64 = String::new();
        let mut in_body = false;
        for line in pem.lines() {
            let trimmed = line.trim();
            if trimmed == "-----BEGIN PUBLIC KEY-----" {
                in_body = true;
                continue;
            }
            if trimmed == "-----END PUBLIC KEY-----" {
                break;
            }
            if in_body && !trimmed.is_empty() {
                b64.push_str(trimmed);
            }
        }
        if b64.is_empty() {
            return Err(VmError::VerificationFailed(
                "PEM public key missing PUBLIC KEY block".into(),
            ));
        }
        let der = BASE64.decode(b64.as_bytes()).map_err(|e| {
            VmError::VerificationFailed(format!("invalid public key PEM base64: {e}"))
        })?;
        Self::from_spki_der(&der)
    }

    /// Parses a 44-byte DER SubjectPublicKeyInfo Ed25519 public key.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, VmError> {
        if der.len() != ED25519_SPKI_PREFIX.len() + 32 || !der.starts_with(&ED25519_SPKI_PREFIX) {
            return Err(VmError::VerificationFailed(format!(
                "invalid Ed25519 SPKI DER (len={})",
                der.len()
            )));
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&der[ED25519_SPKI_PREFIX.len()..]);
        Ok(Self { raw })
    }

    /// Loads an Ed25519 public key from a PEM or raw-hex file on disk.
    pub fn load_file(path: &Path) -> Result<Self, VmError> {
        let text = fs::read_to_string(path)?;
        if text.contains("-----BEGIN PUBLIC KEY-----") {
            Self::from_spki_pem(&text)
        } else {
            Self::from_hex(&text)
        }
    }

    /// Encodes this key as a standard PEM SubjectPublicKeyInfo string.
    pub fn to_spki_pem(&self) -> String {
        let mut der = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
        der.extend_from_slice(&ED25519_SPKI_PREFIX);
        der.extend_from_slice(&self.raw);
        let b64 = BASE64.encode(&der);
        format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
    }

    /// Verifies a 64-byte Ed25519 signature over `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), VmError> {
        if signature.len() != ED25519_SIG_LEN {
            return Err(VmError::VerificationFailed(format!(
                "invalid Ed25519 signature length {} (expected {ED25519_SIG_LEN})",
                signature.len()
            )));
        }
        let provider = rustls::crypto::ring::default_provider();
        let alg = provider
            .signature_verification_algorithms
            .all
            .iter()
            .copied()
            .find(|a| a.public_key_alg_id() == alg_id::ED25519)
            .ok_or_else(|| {
                VmError::VerificationFailed(
                    "rustls ring crypto provider missing ED25519 verifier".into(),
                )
            })?;
        alg.verify_signature(&self.raw, message, signature)
            .map_err(|_| {
                VmError::VerificationFailed("Ed25519 signature verification failed".into())
            })
    }
}

/// dm-verity hash tree layout matching `images/manifest/generation.py`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerityLayout {
    #[default]
    Appended,
    Separate,
}

impl VerityLayout {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Appended => "appended",
            Self::Separate => "separate",
        }
    }
}

/// Kernel artifact descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelArtifact {
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
}

impl KernelArtifact {
    pub fn validate(&self) -> Result<(), VmError> {
        validate_safe_filename(&self.filename, "kernel.filename")?;
        validate_hex64(&self.sha256, "kernel.sha256")?;
        require_pos_u64(self.size_bytes, "kernel.size_bytes")?;
        Ok(())
    }
}

/// Layer 1 base rootfs (EROFS or ext4) + dm-verity (+ optional VHDX) descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseLayerArtifact {
    pub filename: String,
    pub sha256: String,
    pub verity_root_hash: String,
    pub verity_salt: String,
    pub data_blocks: u64,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_layout: Option<VerityLayout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhdx_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhdx_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhdx_size_bytes: Option<u64>,
}

impl BaseLayerArtifact {
    /// Returns the signed filesystem format (`"ext4"` or legacy default `"erofs"`).
    pub fn effective_fs_format(&self) -> &str {
        match self.fs_format.as_deref() {
            Some("ext4") => "ext4",
            _ => "erofs",
        }
    }

    /// Resolves effective `verity_layout` matching `generation.py::_extract_layer_extras`.
    pub fn effective_verity_layout(&self) -> VerityLayout {
        if let Some(layout) = self.verity_layout {
            return layout;
        }
        if self.verity_filename.is_some()
            || self.verity_sha256.is_some()
            || self.verity_size_bytes.is_some()
        {
            VerityLayout::Separate
        } else {
            VerityLayout::Appended
        }
    }

    pub fn validate(&self) -> Result<(), VmError> {
        validate_safe_filename(&self.filename, "base_layer.filename")?;
        validate_hex64(&self.sha256, "base_layer.sha256")?;
        validate_hex64(&self.verity_root_hash, "base_layer.verity_root_hash")?;
        validate_hex_salt(&self.verity_salt, "base_layer.verity_salt")?;
        require_pos_u64(self.data_blocks, "base_layer.data_blocks")?;
        require_pos_u64(self.size_bytes, "base_layer.size_bytes")?;
        if let Some(ref fmt) = self.fs_format
            && !matches!(fmt.as_str(), "erofs" | "ext4")
        {
            return Err(VmError::ImageStore(format!(
                "base_layer.fs_format must be 'erofs' or 'ext4', got '{fmt}'"
            )));
        }
        validate_layer_extras(
            "base_layer",
            &self.filename,
            self.effective_verity_layout(),
            self.verity_filename.as_deref(),
            self.verity_sha256.as_deref(),
            self.verity_size_bytes,
            self.vhdx_filename.as_deref(),
            self.vhdx_sha256.as_deref(),
            self.vhdx_size_bytes,
        )
    }

    fn to_canonical_value(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("data_blocks".into(), self.data_blocks.into());
        map.insert("filename".into(), self.filename.clone().into());
        if let Some(ref fmt) = self.fs_format {
            map.insert("fs_format".into(), fmt.clone().into());
        }
        map.insert("sha256".into(), self.sha256.clone().into());
        map.insert("size_bytes".into(), self.size_bytes.into());
        map.insert(
            "verity_layout".into(),
            self.effective_verity_layout().as_str().into(),
        );
        map.insert(
            "verity_root_hash".into(),
            self.verity_root_hash.clone().into(),
        );
        map.insert("verity_salt".into(), self.verity_salt.clone().into());
        if self.effective_verity_layout() == VerityLayout::Separate {
            if let Some(ref f) = self.verity_filename {
                map.insert("verity_filename".into(), f.clone().into());
            }
            if let Some(ref s) = self.verity_sha256 {
                map.insert("verity_sha256".into(), s.clone().into());
            }
            if let Some(sz) = self.verity_size_bytes {
                map.insert("verity_size_bytes".into(), sz.into());
            }
        }
        if let Some(ref f) = self.vhdx_filename {
            map.insert("vhdx_filename".into(), f.clone().into());
            if let Some(ref s) = self.vhdx_sha256 {
                map.insert("vhdx_sha256".into(), s.clone().into());
            }
            if let Some(sz) = self.vhdx_size_bytes {
                map.insert("vhdx_size_bytes".into(), sz.into());
            }
        }
        serde_json::Value::Object(map)
    }
}

/// One installed agent CLI recorded in Layer 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentManifestEntry {
    pub id: String,
    pub version: String,
    pub sha256: String,
}

impl AgentManifestEntry {
    pub fn validate(&self, idx: usize) -> Result<(), VmError> {
        validate_safe_id(&self.id, &format!("agents_layer.agents[{idx}].id"))?;
        if self.version.trim().is_empty() {
            return Err(VmError::ImageStore(format!(
                "agents_layer.agents[{idx}].version must be non-empty"
            )));
        }
        validate_hex64(&self.sha256, &format!("agents_layer.agents[{idx}].sha256"))?;
        Ok(())
    }
}

/// Layer 2 agents bundle (EROFS or ext4) + dm-verity (+ optional VHDX) descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsLayerArtifact {
    pub filename: String,
    pub sha256: String,
    pub verity_root_hash: String,
    pub verity_salt: String,
    pub data_blocks: u64,
    pub size_bytes: u64,
    pub agents: Vec<AgentManifestEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_layout: Option<VerityLayout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhdx_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhdx_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhdx_size_bytes: Option<u64>,
}

impl AgentsLayerArtifact {
    /// Returns the signed filesystem format (`"ext4"` or legacy default `"erofs"`).
    pub fn effective_fs_format(&self) -> &str {
        match self.fs_format.as_deref() {
            Some("ext4") => "ext4",
            _ => "erofs",
        }
    }

    pub fn effective_verity_layout(&self) -> VerityLayout {
        if let Some(layout) = self.verity_layout {
            return layout;
        }
        if self.verity_filename.is_some()
            || self.verity_sha256.is_some()
            || self.verity_size_bytes.is_some()
        {
            VerityLayout::Separate
        } else {
            VerityLayout::Appended
        }
    }

    pub fn validate(&self) -> Result<(), VmError> {
        validate_safe_filename(&self.filename, "agents_layer.filename")?;
        validate_hex64(&self.sha256, "agents_layer.sha256")?;
        validate_hex64(&self.verity_root_hash, "agents_layer.verity_root_hash")?;
        validate_hex_salt(&self.verity_salt, "agents_layer.verity_salt")?;
        require_pos_u64(self.data_blocks, "agents_layer.data_blocks")?;
        require_pos_u64(self.size_bytes, "agents_layer.size_bytes")?;
        if let Some(ref fmt) = self.fs_format
            && !matches!(fmt.as_str(), "erofs" | "ext4")
        {
            return Err(VmError::ImageStore(format!(
                "agents_layer.fs_format must be 'erofs' or 'ext4', got '{fmt}'"
            )));
        }
        validate_layer_extras(
            "agents_layer",
            &self.filename,
            self.effective_verity_layout(),
            self.verity_filename.as_deref(),
            self.verity_sha256.as_deref(),
            self.verity_size_bytes,
            self.vhdx_filename.as_deref(),
            self.vhdx_sha256.as_deref(),
            self.vhdx_size_bytes,
        )?;
        if self.agents.is_empty() {
            return Err(VmError::ImageStore(
                "agents_layer.agents must be non-empty".into(),
            ));
        }
        let mut seen = BTreeSet::new();
        for (idx, entry) in self.agents.iter().enumerate() {
            entry.validate(idx)?;
            if !seen.insert(entry.id.as_str()) {
                return Err(VmError::ImageStore(format!(
                    "duplicate agent id '{}' in agents_layer.agents",
                    entry.id
                )));
            }
        }
        Ok(())
    }

    fn to_canonical_value(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        let agents_arr: Vec<serde_json::Value> = self
            .agents
            .iter()
            .map(|a| {
                let mut m = serde_json::Map::new();
                m.insert("id".into(), a.id.clone().into());
                m.insert("sha256".into(), a.sha256.clone().into());
                m.insert("version".into(), a.version.clone().into());
                serde_json::Value::Object(m)
            })
            .collect();
        map.insert("agents".into(), serde_json::Value::Array(agents_arr));
        map.insert("data_blocks".into(), self.data_blocks.into());
        map.insert("filename".into(), self.filename.clone().into());
        if let Some(ref fmt) = self.fs_format {
            map.insert("fs_format".into(), fmt.clone().into());
        }
        map.insert("sha256".into(), self.sha256.clone().into());
        map.insert("size_bytes".into(), self.size_bytes.into());
        map.insert(
            "verity_layout".into(),
            self.effective_verity_layout().as_str().into(),
        );
        map.insert(
            "verity_root_hash".into(),
            self.verity_root_hash.clone().into(),
        );
        map.insert("verity_salt".into(), self.verity_salt.clone().into());
        if self.effective_verity_layout() == VerityLayout::Separate {
            if let Some(ref f) = self.verity_filename {
                map.insert("verity_filename".into(), f.clone().into());
            }
            if let Some(ref s) = self.verity_sha256 {
                map.insert("verity_sha256".into(), s.clone().into());
            }
            if let Some(sz) = self.verity_size_bytes {
                map.insert("verity_size_bytes".into(), sz.into());
            }
        }
        if let Some(ref f) = self.vhdx_filename {
            map.insert("vhdx_filename".into(), f.clone().into());
            if let Some(ref s) = self.vhdx_sha256 {
                map.insert("vhdx_sha256".into(), s.clone().into());
            }
            if let Some(sz) = self.vhdx_size_bytes {
                map.insert("vhdx_size_bytes".into(), sz.into());
            }
        }
        serde_json::Value::Object(map)
    }
}

/// Complete Micro-VM `GenerationManifest` v1 matching `images/manifest/generation.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationManifest {
    pub schema_version: u32,
    pub generation_id: String,
    pub arch: String,
    pub created_at: String,
    pub kernel: KernelArtifact,
    pub base_layer: BaseLayerArtifact,
    pub agents_layer: AgentsLayerArtifact,
    #[serde(default)]
    pub signature_ed25519_b64: String,
}

/// Declared artifact file tuple `(label, filename, expected_size, expected_sha256)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredArtifact {
    pub label: &'static str,
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
}

impl GenerationManifest {
    /// Parses and validates a `GenerationManifest` v1 from JSON bytes.
    pub fn from_json_str(raw: &str) -> Result<Self, VmError> {
        let manifest: Self = serde_json::from_str(raw)
            .map_err(|e| VmError::ImageStore(format!("parse generation manifest JSON: {e}")))?;
        manifest.validate(false)?;
        Ok(manifest)
    }

    /// Loads and validates a `GenerationManifest` v1 from a file on disk.
    pub fn load_file(path: &Path) -> Result<Self, VmError> {
        let raw = fs::read_to_string(path)
            .map_err(|e| VmError::ImageStore(format!("read manifest {}: {e}", path.display())))?;
        Self::from_json_str(&raw)
    }

    /// Validates all schema v1 invariants (and optionally requires a non-empty signature).
    pub fn validate(&self, require_signature: bool) -> Result<(), VmError> {
        if self.schema_version != GENERATION_SCHEMA_VERSION {
            return Err(VmError::ImageStore(format!(
                "unsupported schema_version {} (expected {GENERATION_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        validate_safe_id(&self.generation_id, "generation_id")?;
        if !VALID_ARCHES.contains(&self.arch.as_str()) {
            return Err(VmError::ImageStore(format!(
                "unsupported arch '{}' (expected one of {VALID_ARCHES:?})",
                self.arch
            )));
        }
        if self.created_at.trim().is_empty() {
            return Err(VmError::ImageStore("created_at must be non-empty".into()));
        }
        self.kernel.validate()?;
        self.base_layer.validate()?;
        self.agents_layer.validate()?;

        let mut seen = BTreeSet::new();
        for artifact in self.declared_artifacts() {
            if !seen.insert(artifact.filename.clone()) {
                return Err(VmError::ImageStore(format!(
                    "duplicate artifact filename across generation ({}): '{}'",
                    artifact.label, artifact.filename
                )));
            }
        }

        if require_signature && self.signature_ed25519_b64.trim().is_empty() {
            return Err(VmError::VerificationFailed(
                "manifest is unsigned (empty signature_ed25519_b64)".into(),
            ));
        }
        Ok(())
    }

    /// Lists every declared artifact file (kernel, base/agents EROFS, separate
    /// verity sidecars, and optional `.vhdx` files).
    pub fn declared_artifacts(&self) -> Vec<DeclaredArtifact> {
        let mut out = vec![
            DeclaredArtifact {
                label: "kernel",
                filename: self.kernel.filename.clone(),
                size_bytes: self.kernel.size_bytes,
                sha256: self.kernel.sha256.clone(),
            },
            DeclaredArtifact {
                label: "base_layer",
                filename: self.base_layer.filename.clone(),
                size_bytes: self.base_layer.size_bytes,
                sha256: self.base_layer.sha256.clone(),
            },
        ];
        if self.base_layer.effective_verity_layout() == VerityLayout::Separate
            && let (Some(f), Some(sz), Some(sha)) = (
                &self.base_layer.verity_filename,
                self.base_layer.verity_size_bytes,
                &self.base_layer.verity_sha256,
            )
        {
            out.push(DeclaredArtifact {
                label: "base_layer.verity",
                filename: f.clone(),
                size_bytes: sz,
                sha256: sha.clone(),
            });
        }
        if let (Some(f), Some(sz), Some(sha)) = (
            &self.base_layer.vhdx_filename,
            self.base_layer.vhdx_size_bytes,
            &self.base_layer.vhdx_sha256,
        ) {
            out.push(DeclaredArtifact {
                label: "base_layer.vhdx",
                filename: f.clone(),
                size_bytes: sz,
                sha256: sha.clone(),
            });
        }
        out.push(DeclaredArtifact {
            label: "agents_layer",
            filename: self.agents_layer.filename.clone(),
            size_bytes: self.agents_layer.size_bytes,
            sha256: self.agents_layer.sha256.clone(),
        });
        if self.agents_layer.effective_verity_layout() == VerityLayout::Separate
            && let (Some(f), Some(sz), Some(sha)) = (
                &self.agents_layer.verity_filename,
                self.agents_layer.verity_size_bytes,
                &self.agents_layer.verity_sha256,
            )
        {
            out.push(DeclaredArtifact {
                label: "agents_layer.verity",
                filename: f.clone(),
                size_bytes: sz,
                sha256: sha.clone(),
            });
        }
        if let (Some(f), Some(sz), Some(sha)) = (
            &self.agents_layer.vhdx_filename,
            self.agents_layer.vhdx_size_bytes,
            &self.agents_layer.vhdx_sha256,
        ) {
            out.push(DeclaredArtifact {
                label: "agents_layer.vhdx",
                filename: f.clone(),
                size_bytes: sz,
                sha256: sha.clone(),
            });
        }
        out
    }

    /// Produces exact canonical sorted-key compact JSON bytes covered by the
    /// Ed25519 signature (byte-for-byte identical to `generation.py::canonical_payload_bytes`).
    pub fn canonical_payload_bytes(&self) -> Result<Vec<u8>, VmError> {
        self.validate(false)?;
        let mut root = serde_json::Map::new();
        root.insert(
            "agents_layer".into(),
            self.agents_layer.to_canonical_value(),
        );
        root.insert("arch".into(), self.arch.clone().into());
        root.insert("base_layer".into(), self.base_layer.to_canonical_value());
        root.insert("created_at".into(), self.created_at.clone().into());
        root.insert("generation_id".into(), self.generation_id.clone().into());

        let mut k = serde_json::Map::new();
        k.insert("filename".into(), self.kernel.filename.clone().into());
        k.insert("sha256".into(), self.kernel.sha256.clone().into());
        k.insert("size_bytes".into(), self.kernel.size_bytes.into());
        root.insert("kernel".into(), serde_json::Value::Object(k));
        root.insert("schema_version".into(), self.schema_version.into());

        let mut out = Vec::new();
        write_canonical_json(&serde_json::Value::Object(root), &mut out);
        Ok(out)
    }

    /// Verifies the manifest's Ed25519 signature against `pubkey`.
    pub fn verify_signature(&self, pubkey: &Ed25519PublicKey) -> Result<(), VmError> {
        self.validate(true)?;
        let sig_bytes = BASE64
            .decode(self.signature_ed25519_b64.trim().as_bytes())
            .map_err(|e| VmError::VerificationFailed(format!("invalid base64 signature: {e}")))?;
        let canonical = self.canonical_payload_bytes()?;
        pubkey.verify(&canonical, &sig_bytes)
    }

    /// Fast non-hashing presence/size check for declared artifacts (used by `bh status`
    /// and dry-run paths to avoid hashing hundreds of MiB on every status check).
    pub fn check_artifacts_present(&self, artifacts_dir: &Path) -> Result<(), VmError> {
        self.validate(false)?;
        for art in self.declared_artifacts() {
            let path = artifacts_dir.join(&art.filename);
            let meta = fs::symlink_metadata(&path).map_err(|_| {
                VmError::VerificationFailed(format!(
                    "missing {} artifact file: {}",
                    art.label,
                    path.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(VmError::VerificationFailed(format!(
                    "{} artifact is not a regular file: {}",
                    art.label,
                    path.display()
                )));
            }
            if meta.len() != art.size_bytes {
                return Err(VmError::VerificationFailed(format!(
                    "{} size mismatch for {}: expected {}, got {}",
                    art.label,
                    art.filename,
                    art.size_bytes,
                    meta.len()
                )));
            }
        }
        Ok(())
    }

    /// Verifies every declared on-disk artifact in `artifacts_dir` matches exact
    /// size and lowercase SHA-256 digest.
    pub fn verify_artifacts(&self, artifacts_dir: &Path) -> Result<(), VmError> {
        self.validate(false)?;
        for art in self.declared_artifacts() {
            let path = artifacts_dir.join(&art.filename);
            let meta = fs::symlink_metadata(&path).map_err(|_| {
                VmError::VerificationFailed(format!(
                    "missing {} artifact file: {}",
                    art.label,
                    path.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(VmError::VerificationFailed(format!(
                    "{} artifact is not a regular file: {}",
                    art.label,
                    path.display()
                )));
            }
            if meta.len() != art.size_bytes {
                return Err(VmError::VerificationFailed(format!(
                    "{} size mismatch for {}: expected {}, got {}",
                    art.label,
                    art.filename,
                    art.size_bytes,
                    meta.len()
                )));
            }
            let (read_bytes, actual_sha) = sha256_file_hex(&path)?;
            if read_bytes != art.size_bytes {
                return Err(VmError::VerificationFailed(format!(
                    "{} size changed while hashing {}: expected {}, got {}",
                    art.label, art.filename, art.size_bytes, read_bytes
                )));
            }
            if actual_sha != art.sha256 {
                return Err(VmError::VerificationFailed(format!(
                    "{} sha256 mismatch for {}: expected {}, got {}",
                    art.label, art.filename, art.sha256, actual_sha
                )));
            }
        }
        Ok(())
    }
}

/// Active/previous generation pointer persisted atomically in `<root>/active.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveGenerationState {
    pub active: String,
    pub previous: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RefFilePayload {
    vm_id: String,
    generation_id: String,
    pid: u32,
    acquired_at: String,
}

/// Report returned by [`ImageStore::gc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcReport {
    pub kept: Vec<String>,
    pub deleted: Vec<String>,
    pub protected: BTreeMap<String, Vec<String>>,
}

/// Crash-safe immutable generation store managing `generations/`, `refs/`, `active.json`,
/// rollback, live-VM pinning, and safe GC.
#[derive(Debug, Clone)]
pub struct ImageStore {
    root: PathBuf,
}

impl ImageStore {
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn generations_dir(&self) -> PathBuf {
        self.root.join("generations")
    }

    pub fn refs_dir(&self) -> PathBuf {
        self.root.join("refs")
    }

    pub fn active_path(&self) -> PathBuf {
        self.root.join("active.json")
    }

    pub fn generation_dir(&self, generation_id: &str) -> Result<PathBuf, VmError> {
        validate_safe_id(generation_id, "generation_id")?;
        Ok(self.generations_dir().join(generation_id))
    }

    pub fn manifest_path(&self, generation_id: &str) -> Result<PathBuf, VmError> {
        Ok(self.generation_dir(generation_id)?.join("manifest.json"))
    }

    fn ensure_dirs(&self) -> Result<(), VmError> {
        fs::create_dir_all(self.generations_dir())?;
        fs::create_dir_all(self.refs_dir())?;
        Ok(())
    }

    fn lock_store(&self) -> Result<File, VmError> {
        self.ensure_dirs()?;
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(self.root.join(".lock"))?;
        lock_file
            .lock()
            .map_err(|e| VmError::ImageStore(format!("acquire ImageStore lock: {e}")))?;
        Ok(lock_file)
    }

    /// Reads `<root>/active.json` if present (fail-closed on corruption).
    pub fn read_active(&self) -> Result<Option<ActiveGenerationState>, VmError> {
        let path = self.active_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)?;
        let state: ActiveGenerationState = serde_json::from_str(&raw)
            .map_err(|e| VmError::ImageStore(format!("corrupt active.json: {e}")))?;
        validate_safe_id(&state.active, "active.json.active")?;
        if let Some(ref prev) = state.previous {
            validate_safe_id(prev, "active.json.previous")?;
        }
        if state.updated_at.trim().is_empty() {
            return Err(VmError::ImageStore(
                "active.json.updated_at is empty".into(),
            ));
        }
        Ok(Some(state))
    }

    /// Lists generation IDs present under `<root>/generations/`.
    pub fn list_generations(&self) -> Result<Vec<String>, VmError> {
        let dir = self.generations_dir();
        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for entry in read_dir {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            if entry.file_type()?.is_dir() {
                out.push(name);
            }
        }
        out.sort();
        Ok(out)
    }

    /// Loads and verifies a stored generation's manifest, optional Ed25519
    /// signature, and all declared on-disk artifacts (including verity sidecars & VHDX).
    pub fn verify_generation(
        &self,
        generation_id: &str,
        pubkey: Option<&Ed25519PublicKey>,
    ) -> Result<GenerationManifest, VmError> {
        let _lock = self.lock_store()?;
        let gen_dir = self.generation_dir(generation_id)?;
        let manifest = GenerationManifest::load_file(&gen_dir.join("manifest.json"))?;
        if manifest.generation_id != generation_id {
            return Err(VmError::VerificationFailed(format!(
                "stored manifest generation_id '{}' != expected '{generation_id}'",
                manifest.generation_id
            )));
        }
        if let Some(pk) = pubkey {
            manifest.verify_signature(pk)?;
        }
        manifest.verify_artifacts(&gen_dir)?;
        Ok(manifest)
    }

    /// Fast generation check (manifest schema + artifact existence/regular-file/size)
    /// without full SHA-256 hashing of multi-hundred-MiB images.
    pub fn check_generation_fast(
        &self,
        generation_id: &str,
    ) -> Result<GenerationManifest, VmError> {
        let gen_dir = self.generation_dir(generation_id)?;
        let manifest = GenerationManifest::load_file(&gen_dir.join("manifest.json"))?;
        if manifest.generation_id != generation_id {
            return Err(VmError::VerificationFailed(format!(
                "stored manifest generation_id '{}' != expected '{generation_id}'",
                manifest.generation_id
            )));
        }
        manifest.check_artifacts_present(&gen_dir)?;
        Ok(manifest)
    }

    /// Launch-time cached verification (< 5 ms on warm generations) that checks:
    /// 1. `manifest.json` schema + optional Ed25519 signature,
    /// 2. Regular-file presence + exact declared byte size for all artifacts,
    /// 3. `.verified-meta.json` `(size_bytes, mtime_secs, mtime_nanos)` match;
    ///    if ANY artifact's mtime/size drifted (e.g. post-publish same-size tamper)
    ///    or `.verified-meta.json` is corrupt, automatically falls back to full
    ///    SHA-256 `verify_artifacts` fail-closed.
    ///
    /// If `.verified-meta.json` is absent (pre-v8.5 already-published generation),
    /// accepts `check_artifacts_present` without multi-GiB 9p re-hashing.
    pub fn verify_generation_cached(
        &self,
        generation_id: &str,
        pubkey: Option<&Ed25519PublicKey>,
    ) -> Result<GenerationManifest, VmError> {
        let gen_dir = self.generation_dir(generation_id)?;
        let manifest = GenerationManifest::load_file(&gen_dir.join("manifest.json"))?;
        if manifest.generation_id != generation_id {
            return Err(VmError::VerificationFailed(format!(
                "stored manifest generation_id '{}' != expected '{generation_id}'",
                manifest.generation_id
            )));
        }
        manifest.validate(pubkey.is_some())?;
        if let Some(pk) = pubkey {
            manifest.verify_signature(pk)?;
        }
        manifest.check_artifacts_present(&gen_dir)?;

        let meta_path = gen_dir.join(VERIFIED_META_FILENAME);
        let cache_valid = match fs::symlink_metadata(&meta_path) {
            Ok(meta_stat) if !meta_stat.file_type().is_symlink() && meta_stat.is_file() => {
                if let Ok(raw) = fs::read(&meta_path)
                    && let Ok(cached) = serde_json::from_slice::<VerifiedGenerationMeta>(&raw)
                    && cached.schema_version == 1
                    && cached.generation_id == generation_id
                {
                    let by_name: BTreeMap<&str, &VerifiedArtifactStat> = cached
                        .artifacts
                        .iter()
                        .map(|a| (a.filename.as_str(), a))
                        .collect();
                    manifest.declared_artifacts().into_iter().all(|art| {
                        by_name.get(art.filename.as_str()).is_some_and(|exp| {
                            stat_regular_artifact(&gen_dir.join(&art.filename), art.label)
                                .ok()
                                .is_some_and(|(sz, secs, nanos)| {
                                    sz == exp.size_bytes
                                        && sz == art.size_bytes
                                        && secs == exp.mtime_secs
                                        && nanos == exp.mtime_nanos
                                })
                        })
                    })
                } else {
                    false
                }
            }
            _ => false,
        };

        if !cache_valid {
            // Cache miss, missing metadata, or drifted artifact stat: perform full
            // SHA-256 verification fail-closed, then persist fresh stat metadata.
            manifest.verify_artifacts(&gen_dir)?;
            let _ = write_verified_meta(&gen_dir, &manifest);
        }

        Ok(manifest)
    }

    /// Verifies and atomically publishes a generation into the store and updates `active.json`.
    ///
    /// - New generations MUST provide `artifacts_dir: Some(...)` so manifest-only
    ///   publishes without verified on-disk image artifacts are rejected fail-closed.
    /// - All staged/stored on-disk artifacts are unconditionally verified before
    ///   activating `active.json`.
    pub fn publish(
        &self,
        manifest: &GenerationManifest,
        artifacts_dir: Option<&Path>,
        pubkey: Option<&Ed25519PublicKey>,
    ) -> Result<ActiveGenerationState, VmError> {
        self.publish_with_policy(manifest, artifacts_dir, pubkey, true)
    }

    /// Atomically verifies and publishes a generation while holding the store lock,
    /// revalidating monotonic `created_at` downgrade protection inside the lock
    /// when `allow_downgrade == false`.
    pub fn publish_with_policy(
        &self,
        manifest: &GenerationManifest,
        artifacts_dir: Option<&Path>,
        pubkey: Option<&Ed25519PublicKey>,
        allow_downgrade: bool,
    ) -> Result<ActiveGenerationState, VmError> {
        manifest.validate(pubkey.is_some())?;
        if let Some(pk) = pubkey {
            manifest.verify_signature(pk)?;
        }
        if let Some(src_dir) = artifacts_dir {
            manifest.verify_artifacts(src_dir)?;
        }

        let _lock = self.lock_store()?;
        if !allow_downgrade && let Some(cur_active) = self.read_active()? {
            let active_manifest_path = self.manifest_path(&cur_active.active).map_err(|e| {
                VmError::VerificationFailed(format!(
                    "rollback protection: cannot resolve active generation '{}' manifest path ({e}); pass --allow-downgrade to override",
                    cur_active.active
                ))
            })?;
            let active_manifest =
                GenerationManifest::load_file(&active_manifest_path).map_err(|e| {
                    VmError::VerificationFailed(format!(
                        "rollback protection: active generation '{}' manifest at '{}' is missing or unreadable ({e}); pass --allow-downgrade to override",
                        cur_active.active,
                        active_manifest_path.display()
                    ))
                })?;
            if cur_active.active != manifest.generation_id
                && is_manifest_created_at_older(&manifest.created_at, &active_manifest.created_at)
            {
                return Err(VmError::VerificationFailed(format!(
                    "rollback protection: refusing concurrent downgrade from active generation '{}' (created_at={}) to older generation '{}' (created_at={})",
                    active_manifest.generation_id,
                    active_manifest.created_at,
                    manifest.generation_id,
                    manifest.created_at
                )));
            }
        }
        let gen_dir = self.generation_dir(&manifest.generation_id)?;
        if gen_dir.exists() {
            let existing_path = gen_dir.join("manifest.json");
            if !existing_path.is_file() {
                return Err(VmError::ImageStore(format!(
                    "generation directory '{}' exists without manifest.json",
                    manifest.generation_id
                )));
            }
            let existing = GenerationManifest::load_file(&existing_path)?;
            if existing.canonical_payload_bytes()? != manifest.canonical_payload_bytes()? {
                return Err(VmError::ImageStore(format!(
                    "immutable generation '{}' already exists with different content",
                    manifest.generation_id
                )));
            }

            let existing_ok = (|| -> Result<(), VmError> {
                if let Some(pk) = pubkey {
                    existing.verify_signature(pk)?;
                }
                manifest.verify_artifacts(&gen_dir)?;
                Ok(())
            })();

            if let Err(err) = existing_ok {
                let Some(src_dir) = artifacts_dir else {
                    return Err(VmError::VerificationFailed(format!(
                        "refusing to activate incomplete generation '{}': {err}",
                        manifest.generation_id
                    )));
                };
                for art in manifest.declared_artifacts() {
                    let dst_file = gen_dir.join(&art.filename);
                    let intact = fs::symlink_metadata(&dst_file).ok().is_some_and(|meta| {
                        !meta.file_type().is_symlink()
                            && meta.is_file()
                            && meta.len() == art.size_bytes
                            && sha256_file_hex(&dst_file)
                                .ok()
                                .is_some_and(|(sz, sha)| sz == art.size_bytes && sha == art.sha256)
                    });
                    if !intact {
                        copy_file_verified(
                            &src_dir.join(&art.filename),
                            &dst_file,
                            art.size_bytes,
                            &art.sha256,
                            art.label,
                        )?;
                    }
                }
                if existing.signature_ed25519_b64 != manifest.signature_ed25519_b64 {
                    atomic_write_json(&existing_path, manifest)?;
                }
                if let Some(pk) = pubkey {
                    GenerationManifest::load_file(&existing_path)?.verify_signature(pk)?;
                }
            }
            // Unconditionally verify all on-disk artifacts before activating active.json.
            manifest.verify_artifacts(&gen_dir)?;
            write_verified_meta(&gen_dir, manifest)?;
        } else {
            let Some(src_dir) = artifacts_dir else {
                return Err(VmError::VerificationFailed(format!(
                    "cannot publish new generation '{}' without artifacts_dir (manifest-only publish forbidden)",
                    manifest.generation_id
                )));
            };
            let stage_dir = self.generations_dir().join(format!(
                ".stage-{}-{}",
                manifest.generation_id,
                std::process::id()
            ));
            if stage_dir.exists() {
                let _ = fs::remove_dir_all(&stage_dir);
            }
            fs::create_dir_all(&stage_dir)?;
            let stage_res = (|| -> Result<(), VmError> {
                for art in manifest.declared_artifacts() {
                    copy_file_verified(
                        &src_dir.join(&art.filename),
                        &stage_dir.join(&art.filename),
                        art.size_bytes,
                        &art.sha256,
                        art.label,
                    )?;
                }
                atomic_write_json(&stage_dir.join("manifest.json"), manifest)?;
                manifest.verify_artifacts(&stage_dir)?;
                fs::rename(&stage_dir, &gen_dir)?;
                Ok(())
            })();
            if let Err(err) = stage_res {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(err);
            }
            // Unconditionally verify published directory before switching active.json.
            manifest.verify_artifacts(&gen_dir)?;
            write_verified_meta(&gen_dir, manifest)?;
        }

        let current = self.read_active()?;
        let previous = match current {
            None => None,
            Some(ref cur) if cur.active == manifest.generation_id => cur.previous.clone(),
            Some(cur) => Some(cur.active),
        };
        let next = ActiveGenerationState {
            active: manifest.generation_id.clone(),
            previous,
            updated_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        };
        atomic_write_json(&self.active_path(), &next)?;
        Ok(next)
    }

    /// Atomically rolls `active.json` back to `previous`, verifying manifest,
    /// optional Ed25519 signature, and ALL on-disk artifacts before switching.
    pub fn rollback(
        &self,
        pubkey: Option<&Ed25519PublicKey>,
    ) -> Result<ActiveGenerationState, VmError> {
        let _lock = self.lock_store()?;
        let current = self.read_active()?.ok_or_else(|| {
            VmError::ImageStore("cannot rollback: active.json does not exist".into())
        })?;
        let target_id = current.previous.as_deref().ok_or_else(|| {
            VmError::ImageStore(
                "cannot rollback: no previous generation recorded in active.json".into(),
            )
        })?;

        let target_dir = self.generation_dir(target_id)?;
        let manifest_path = target_dir.join("manifest.json");
        if !manifest_path.is_file() {
            return Err(VmError::ImageStore(format!(
                "cannot rollback: previous generation '{target_id}' is missing from store"
            )));
        }
        let target_manifest = GenerationManifest::load_file(&manifest_path)?;
        if target_manifest.generation_id != target_id {
            return Err(VmError::VerificationFailed(format!(
                "stored manifest generation_id '{}' != expected '{target_id}'",
                target_manifest.generation_id
            )));
        }
        if let Some(pk) = pubkey {
            target_manifest.verify_signature(pk)?;
        }
        // Fail closed if any artifact in the rollback target is missing, symlinked, or corrupted.
        target_manifest.verify_artifacts(&target_dir)?;

        let next = ActiveGenerationState {
            active: target_id.to_string(),
            previous: Some(current.active),
            updated_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        };
        atomic_write_json(&self.active_path(), &next)?;
        Ok(next)
    }

    /// Pins a live VM reference (`refs/<vm_id>.ref`) so GC can never delete its generation.
    ///
    /// - **Idempotent** ONLY when `vm_id` already pins the exact same `generation_id`.
    /// - **Fail-closed** (`VmError::LockConflict`) if `vm_id` already pins a DIFFERENT
    ///   `generation_id` until explicit [`release_ref`](Self::release_ref).
    pub fn acquire_ref(&self, vm_id: &str, generation_id: Option<&str>) -> Result<String, VmError> {
        validate_safe_id(vm_id, "vm_id")?;
        let _lock = self.lock_store()?;

        let target_gen = match generation_id {
            Some(g) => {
                validate_safe_id(g, "generation_id")?;
                g.to_string()
            }
            None => {
                self.read_active()?
                    .ok_or_else(|| {
                        VmError::ImageStore(
                            "cannot acquire ref: no active generation published".into(),
                        )
                    })?
                    .active
            }
        };

        let ref_path = self.refs_dir().join(format!("{vm_id}.ref"));
        if ref_path.exists() {
            let existing = read_ref_file(&ref_path)?;
            if existing.vm_id != vm_id {
                return Err(VmError::ImageStore(format!(
                    "ref file {} vm_id='{}' does not match expected '{vm_id}'",
                    ref_path.display(),
                    existing.vm_id
                )));
            }
            if existing.generation_id != target_gen {
                return Err(VmError::LockConflict(format!(
                    "live VM '{vm_id}' already pins generation '{}'; refusing to switch pin to '{target_gen}' without explicit release_ref('{vm_id}')",
                    existing.generation_id
                )));
            }
            if !self.manifest_path(&target_gen)?.is_file() {
                return Err(VmError::ImageStore(format!(
                    "cannot acquire ref: generation '{target_gen}' does not exist"
                )));
            }
            return Ok(target_gen);
        }

        if !self.manifest_path(&target_gen)?.is_file() {
            return Err(VmError::ImageStore(format!(
                "cannot acquire ref: generation '{target_gen}' does not exist"
            )));
        }

        let payload = RefFilePayload {
            vm_id: vm_id.to_string(),
            generation_id: target_gen.clone(),
            pid: std::process::id(),
            acquired_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        };
        atomic_write_json(&ref_path, &payload)?;
        Ok(target_gen)
    }

    /// Removes `refs/<vm_id>.ref` after a VM shuts down.
    pub fn release_ref(&self, vm_id: &str) -> Result<bool, VmError> {
        validate_safe_id(vm_id, "vm_id")?;
        let _lock = self.lock_store()?;
        let ref_path = self.refs_dir().join(format!("{vm_id}.ref"));
        if !ref_path.exists() {
            return Ok(false);
        }
        fs::remove_file(&ref_path)?;
        Ok(true)
    }

    /// Lists `{vm_id -> generation_id}` from `refs/*.ref` (fail-closed on any corrupt `.ref`).
    pub fn list_refs(&self) -> Result<BTreeMap<String, String>, VmError> {
        let _lock = self.lock_store()?;
        self.read_refs_unlocked()
    }

    fn read_refs_unlocked(&self) -> Result<BTreeMap<String, String>, VmError> {
        let mut out = BTreeMap::new();
        let dir = self.refs_dir();
        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        let mut entries = Vec::new();
        for entry in read_dir {
            let entry = entry?;
            entries.push(entry.path());
        }
        entries.sort();
        for path in entries {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return Err(VmError::ImageStore(format!(
                    "non-UTF-8 entry in refs directory (refusing unsafe GC state read): {}",
                    path.display()
                )));
            };
            if name.starts_with('.') || !name.ends_with(".ref") {
                continue;
            }
            let payload = read_ref_file(&path)?;
            out.insert(payload.vm_id, payload.generation_id);
        }
        Ok(out)
    }

    /// Garbage-collects unreferenced generations.
    ///
    /// **Safety invariant**: NEVER deletes `active`, `previous`, or any generation
    /// pinned by a live VM ref in `refs/*.ref` (and fails closed if any `.ref` is corrupt).
    pub fn gc(&self, dry_run: bool) -> Result<GcReport, VmError> {
        let _lock = self.lock_store()?;
        let mut protected: BTreeMap<String, Vec<String>> = BTreeMap::new();

        if let Some(current) = self.read_active()? {
            protected
                .entry(current.active)
                .or_default()
                .push("active".to_string());
            if let Some(prev) = current.previous {
                protected
                    .entry(prev)
                    .or_default()
                    .push("previous".to_string());
            }
        }

        let refs = self.read_refs_unlocked()?;
        for (vm_id, gen_id) in refs {
            protected
                .entry(gen_id)
                .or_default()
                .push(format!("ref:{vm_id}"));
        }

        let mut kept = Vec::new();
        let mut deleted = Vec::new();
        for gen_id in self.list_generations()? {
            if protected.contains_key(&gen_id) {
                kept.push(gen_id);
                continue;
            }
            if !dry_run {
                fs::remove_dir_all(self.generation_dir(&gen_id)?)?;
            }
            deleted.push(gen_id);
        }

        Ok(GcReport {
            kept,
            deleted,
            protected,
        })
    }
}

fn read_ref_file(path: &Path) -> Result<RefFilePayload, VmError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        VmError::ImageStore(format!(
            "corrupt live-VM reference file {}: {e}",
            path.display()
        ))
    })?;
    let payload: RefFilePayload = serde_json::from_str(&raw).map_err(|e| {
        VmError::ImageStore(format!(
            "corrupt live-VM reference file {} (refusing unsafe state read): {e}",
            path.display()
        ))
    })?;
    validate_safe_id(&payload.vm_id, "ref.vm_id")?;
    validate_safe_id(&payload.generation_id, "ref.generation_id")?;
    Ok(payload)
}

#[allow(clippy::too_many_arguments)]
fn validate_layer_extras(
    prefix: &str,
    filename: &str,
    verity_layout: VerityLayout,
    verity_filename: Option<&str>,
    verity_sha256: Option<&str>,
    verity_size_bytes: Option<u64>,
    vhdx_filename: Option<&str>,
    vhdx_sha256: Option<&str>,
    vhdx_size_bytes: Option<u64>,
) -> Result<(), VmError> {
    match verity_layout {
        VerityLayout::Separate => {
            let vf = verity_filename.ok_or_else(|| {
                VmError::ImageStore(format!(
                    "{prefix}.verity_filename required for verity_layout='separate'"
                ))
            })?;
            validate_safe_filename(vf, &format!("{prefix}.verity_filename"))?;
            let vsha = verity_sha256.ok_or_else(|| {
                VmError::ImageStore(format!(
                    "{prefix}.verity_sha256 required for verity_layout='separate'"
                ))
            })?;
            validate_hex64(vsha, &format!("{prefix}.verity_sha256"))?;
            let vsz = verity_size_bytes.ok_or_else(|| {
                VmError::ImageStore(format!(
                    "{prefix}.verity_size_bytes required for verity_layout='separate'"
                ))
            })?;
            require_pos_u64(vsz, &format!("{prefix}.verity_size_bytes"))?;
            if vf == filename {
                return Err(VmError::ImageStore(format!(
                    "{prefix}.verity_filename must differ from {prefix}.filename: '{vf}'"
                )));
            }
        }
        VerityLayout::Appended => {
            if verity_filename.is_some() || verity_sha256.is_some() || verity_size_bytes.is_some() {
                return Err(VmError::ImageStore(format!(
                    "{prefix} with verity_layout='appended' must not specify separate verity sidecar fields"
                )));
            }
        }
    }

    if vhdx_filename.is_some() || vhdx_sha256.is_some() || vhdx_size_bytes.is_some() {
        let xf = vhdx_filename
            .ok_or_else(|| VmError::ImageStore(format!("{prefix}.vhdx_filename missing")))?;
        validate_safe_filename(xf, &format!("{prefix}.vhdx_filename"))?;
        if !xf.to_ascii_lowercase().ends_with(".vhdx") {
            return Err(VmError::ImageStore(format!(
                "{prefix}.vhdx_filename must end with '.vhdx': '{xf}'"
            )));
        }
        let xsha = vhdx_sha256
            .ok_or_else(|| VmError::ImageStore(format!("{prefix}.vhdx_sha256 missing")))?;
        validate_hex64(xsha, &format!("{prefix}.vhdx_sha256"))?;
        let xsz = vhdx_size_bytes
            .ok_or_else(|| VmError::ImageStore(format!("{prefix}.vhdx_size_bytes missing")))?;
        require_pos_u64(xsz, &format!("{prefix}.vhdx_size_bytes"))?;
        if xf == filename || verity_filename == Some(xf) {
            return Err(VmError::ImageStore(format!(
                "{prefix}.vhdx_filename collides with another artifact filename: '{xf}'"
            )));
        }
    }
    Ok(())
}

fn validate_hex64(value: &str, field: &str) -> Result<(), VmError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(VmError::ImageStore(format!(
            "{field} must be 64 lowercase hex characters: '{value}'"
        )));
    }
    Ok(())
}

fn validate_hex_salt(value: &str, field: &str) -> Result<(), VmError> {
    if value.is_empty()
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(VmError::ImageStore(format!(
            "{field} must be non-empty even-length lowercase hex: '{value}'"
        )));
    }
    Ok(())
}

fn require_pos_u64(value: u64, field: &str) -> Result<(), VmError> {
    if value == 0 {
        return Err(VmError::ImageStore(format!(
            "{field} must be a positive integer"
        )));
    }
    Ok(())
}

fn copy_file_verified(
    src: &Path,
    dst: &Path,
    expected_size: u64,
    expected_sha256: &str,
    label: &str,
) -> Result<(), VmError> {
    let mut in_file = File::open(src).map_err(|e| {
        VmError::VerificationFailed(format!("missing {label} artifact {}: {e}", src.display()))
    })?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = dst.with_file_name(format!(
        ".{}.{}.tmp",
        dst.file_name().and_then(|n| n.to_str()).unwrap_or("art"),
        uuid::Uuid::new_v4()
    ));
    let copy_res = (|| -> Result<(), VmError> {
        let mut out_file = File::create(&tmp_path)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = in_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out_file.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
            total += n as u64;
        }
        out_file.sync_all()?;
        drop(out_file);

        if total != expected_size {
            return Err(VmError::VerificationFailed(format!(
                "{label} size mismatch while staging: expected {expected_size}, got {total}"
            )));
        }
        let actual_sha = encode_hex(&hasher.finalize());
        if actual_sha != expected_sha256 {
            return Err(VmError::VerificationFailed(format!(
                "{label} sha256 mismatch while staging: expected {expected_sha256}, got {actual_sha}"
            )));
        }
        fs::rename(&tmp_path, dst)?;
        Ok(())
    })();
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn is_manifest_created_at_older(candidate: &str, active: &str) -> bool {
    match (
        chrono::DateTime::parse_from_rfc3339(candidate),
        chrono::DateTime::parse_from_rfc3339(active),
    ) {
        (Ok(c), Ok(a)) => c < a,
        _ => candidate < active,
    }
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), VmError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| VmError::ImageStore(format!("serialize JSON: {e}")))?;
    bytes.push(b'\n');

    let tmp_path = path.with_file_name(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        uuid::Uuid::new_v4()
    ));
    let res = (|| -> Result<(), VmError> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Deterministic recursive canonical JSON writer (`sort_keys=True, separators=(",", ":"),
/// ensure_ascii=False`), immune to Cargo feature unification (`preserve_order`).
fn write_canonical_json(value: &serde_json::Value, out: &mut Vec<u8>) {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        serde_json::Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        serde_json::Value::String(s) => {
            let encoded = serde_json::to_vec(s).expect("string JSON serialization cannot fail");
            out.extend_from_slice(&encoded);
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            let mut sorted: Vec<(&str, &serde_json::Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            sorted.sort_by_key(|(k, _)| *k);
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let k_enc = serde_json::to_vec(k).expect("key JSON serialization cannot fail");
                out.extend_from_slice(&k_enc);
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
    }
}
