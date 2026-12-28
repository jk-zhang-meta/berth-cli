//! Windows Host Compute Service (HCS) dynamic FFI (`ComputeCore.dll`) and
//! pure-Rust HCS Schema v2 `LinuxKernelDirect` specification builder/parser.
//!
//! On Windows, `ComputeCore.dll` is loaded dynamically from `System32` via
//! `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` and resolved via
//! `GetProcAddress`, avoiding link-time import library fragility under MinGW.
//! All pure-Rust schema builders and JSON parsers compile and are unit-tested
//! on both Linux and Windows.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::hvsocket::{hv_service_guid_string, parse_guid};
use crate::pipe_acl::encode_hex;
use crate::vhdx::validate_vhdx_path;

/// Minimum HCS schema version required for `LinuxKernelDirect` + HvSocket `ServiceTable`.
pub const MIN_REQUIRED_SCHEMA: HcsSchemaVersion = HcsSchemaVersion { major: 2, minor: 2 };

/// Default strict SDDL for HvSocket bind/connect (SYSTEM + Builtin Admins only).
pub const DEFAULT_HVSOCKET_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

#[derive(Debug, Error)]
pub enum HcsError {
    #[error("invalid HCS VM configuration: {0}")]
    InvalidConfig(String),

    #[error("failed to parse HCS JSON response: {0}")]
    ParseError(String),

    #[error("HCS is unavailable on this platform ({0})")]
    UnsupportedPlatform(&'static str),

    #[cfg(windows)]
    #[error("failed to load {dll}: Win32 error {code}")]
    LoadLibraryFailed { dll: &'static str, code: u32 },

    #[cfg(windows)]
    #[error("missing required ComputeCore.dll export '{symbol}': Win32 error {code}")]
    MissingExport { symbol: &'static str, code: u32 },

    #[cfg(windows)]
    #[error("HCS API '{api}' failed with HRESULT 0x{hr:08X}{}", details.as_deref().map(|d| format!(": {d}")).unwrap_or_default())]
    HcsCallFailed {
        api: &'static str,
        hr: u32,
        details: Option<String>,
    },
}

/// HCS schema version `{ "Major": 2, "Minor": 2 }`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "PascalCase")]
pub struct HcsSchemaVersion {
    pub major: u32,
    pub minor: u32,
}

impl fmt::Display for HcsSchemaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Top-level HCS Schema v2 compute system JSON document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsComputeSystemSpec {
    pub schema_version: HcsSchemaVersion,
    pub owner: String,
    pub should_terminate_on_last_handle_closed: bool,
    pub virtual_machine: HcsVirtualMachine,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsVirtualMachine {
    pub stop_on_reset: bool,
    pub chipset: HcsChipset,
    pub compute_topology: HcsComputeTopology,
    pub devices: HcsDevices,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsChipset {
    pub linux_kernel_direct: HcsLinuxKernelDirect,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsLinuxKernelDirect {
    pub kernel_file_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_rd_path: Option<String>,
    pub kernel_cmd_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsComputeTopology {
    pub memory: HcsMemory,
    pub processor: HcsProcessor,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsMemory {
    #[serde(rename = "SizeInMB")]
    pub size_in_mb: u64,
    pub allow_overcommit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsProcessor {
    pub count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsDevices {
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub scsi: BTreeMap<String, HcsScsiController>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub com_ports: BTreeMap<String, HcsComPort>,
    pub hv_socket: HcsHvSocket,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsComPort {
    pub named_pipe: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsScsiController {
    pub attachments: BTreeMap<String, HcsScsiAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsScsiAttachment {
    #[serde(rename = "Type")]
    pub attachment_type: String,
    pub path: String,
    pub read_only: bool,
}

/// HCS v2 `VirtualMachine.Devices.HvSocket`.
///
/// Note: Windows HCS assigns the VM's Hyper-V `VmId` (`RuntimeId`, returned by
/// `HcsGetComputeSystemProperties`). `system_id` is optionally serialized if a
/// caller pins an explicit HvSocket `SystemId` GUID.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsHvSocket {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_id: Option<String>,
    pub hv_socket_config: HcsHvSocketConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsHvSocketConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_bind_security_descriptor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_connect_security_descriptor: Option<String>,
    pub service_table: BTreeMap<String, HcsHvSocketServiceConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct HcsHvSocketServiceConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind_security_descriptor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_security_descriptor: Option<String>,
    pub allow_wildcard_binds: bool,
}

/// A single VHDX attachment mapped onto SCSI controller 0 at `lun`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScsiVhdxAttachment {
    pub lun: u8,
    pub path: String,
    pub read_only: bool,
}

/// High-level validated specification for launching a Berth Linux micro-VM on HCS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinuxKernelDirectVmSpec {
    pub owner: String,
    pub schema_version: HcsSchemaVersion,
    pub kernel_file_path: String,
    pub init_rd_path: Option<String>,
    pub kernel_cmd_line: String,
    pub processor_count: u32,
    pub memory_mb: u64,
    pub allow_overcommit: bool,
    /// Ordered Layer 1 / Layer 2 / Layer 3 VHDX attachments on SCSI controller 0.
    pub scsi_attachments: Vec<ScsiVhdxAttachment>,
    /// Optional explicit HvSocket `SystemId` GUID.
    pub hv_socket_system_id: Option<String>,
    /// Explicit Linux `AF_VSOCK` ports published in `HvSocket.HvSocketConfig.ServiceTable`.
    /// Each port is expanded to `<8-hex-port>-facb-11e6-bd58-64006a7986d3` with
    /// `AllowWildcardBinds: false`.
    pub vsock_ports: Vec<u32>,
    /// SDDL applied to HvSocket bind/connect descriptors.
    pub hv_socket_sddl: String,
    /// Optional local Windows Named Pipe (`\\.\pipe\...`) wired to COM1 (`ComPorts["0"]`)
    /// for capturing live Linux kernel serial diagnostics (`console=ttyS0,115200n8`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub com1_named_pipe: Option<String>,
    /// Optional immutable image generation identifier (included in `normalized_spec_digest`
    /// so warm VMs automatically detect generation drift after `berth vm update`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_id: Option<String>,
    /// Optional guest IANA timezone bound to this warm VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Optional guest POSIX locale bound to this warm VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// Optional ISO country code bound to this warm VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    /// Optional guest hostname bound to this warm VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Optional verified golden read-only base `.vhdx` path used by `berth-vmhost`
    /// to materialize/refresh a writable LUN 0 clone (`root-rw.vhdx`) ONLY when
    /// creating, recycling, or pre-warming a VM (never touched on warm reuse).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_template_vhdx: Option<String>,
}

impl LinuxKernelDirectVmSpec {
    /// Build a standard 3-layer SCSI VHDX attachment plan:
    /// - LUN 0: Layer 1 base rootfs (read-only)
    /// - LUN 1: Layer 2 runtime/toolchain layer (read-only by default)
    /// - LUN 2: Layer 3 mutable workspace/overlay disk (read-write)
    pub fn three_layer_scsi(
        layer1_base_ro: impl Into<String>,
        layer2_toolchain_ro: impl Into<String>,
        layer3_workspace_rw: impl Into<String>,
    ) -> Vec<ScsiVhdxAttachment> {
        vec![
            ScsiVhdxAttachment {
                lun: 0,
                path: layer1_base_ro.into(),
                read_only: true,
            },
            ScsiVhdxAttachment {
                lun: 1,
                path: layer2_toolchain_ro.into(),
                read_only: true,
            },
            ScsiVhdxAttachment {
                lun: 2,
                path: layer3_workspace_rw.into(),
                read_only: false,
            },
        ]
    }

    /// Validate all invariants and render the HCS Schema v2 compute system spec.
    pub fn build_hcs_spec(&self) -> Result<HcsComputeSystemSpec, HcsError> {
        if self.schema_version < MIN_REQUIRED_SCHEMA {
            return Err(HcsError::InvalidConfig(format!(
                "schema version {} is below minimum required {}",
                self.schema_version, MIN_REQUIRED_SCHEMA
            )));
        }
        if self.owner.trim().is_empty() {
            return Err(HcsError::InvalidConfig("owner must not be empty".into()));
        }
        if self.kernel_file_path.trim().is_empty() {
            return Err(HcsError::InvalidConfig(
                "kernel_file_path must not be empty".into(),
            ));
        }
        if self.processor_count == 0 || self.processor_count > 256 {
            return Err(HcsError::InvalidConfig(format!(
                "processor_count {} must be in 1..=256",
                self.processor_count
            )));
        }
        if self.memory_mb < 128 {
            return Err(HcsError::InvalidConfig(format!(
                "memory_mb {} must be >= 128 MiB",
                self.memory_mb
            )));
        }
        if self.vsock_ports.is_empty() {
            return Err(HcsError::InvalidConfig(
                "at least one explicit vsock port must be declared in ServiceTable".into(),
            ));
        }
        if self.hv_socket_sddl.trim().is_empty() {
            return Err(HcsError::InvalidConfig(
                "hv_socket_sddl must not be empty".into(),
            ));
        }

        if let Some(ref sys_id) = self.hv_socket_system_id {
            crate::hvsocket::parse_guid(sys_id).map_err(|e| {
                HcsError::InvalidConfig(format!("invalid hv_socket_system_id: {e}"))
            })?;
        }

        if let Some(ref tpl) = self.base_template_vhdx {
            validate_vhdx_path(tpl)
                .map_err(|e| HcsError::InvalidConfig(format!("base_template_vhdx: {e}")))?;
        }

        let mut attachments = BTreeMap::new();
        for disk in &self.scsi_attachments {
            validate_vhdx_path(&disk.path)
                .map_err(|e| HcsError::InvalidConfig(format!("SCSI LUN {}: {e}", disk.lun)))?;
            let key = disk.lun.to_string();
            if attachments.contains_key(&key) {
                return Err(HcsError::InvalidConfig(format!(
                    "duplicate SCSI LUN {}",
                    disk.lun
                )));
            }
            attachments.insert(
                key,
                HcsScsiAttachment {
                    attachment_type: "VirtualDisk".to_string(),
                    path: disk.path.clone(),
                    read_only: disk.read_only,
                },
            );
        }

        let mut scsi = BTreeMap::new();
        if !attachments.is_empty() {
            scsi.insert("0".to_string(), HcsScsiController { attachments });
        }

        let mut service_table = BTreeMap::new();
        for &port in &self.vsock_ports {
            if port == 0 {
                return Err(HcsError::InvalidConfig(
                    "vsock port 0 is reserved and forbidden".into(),
                ));
            }
            let guid = hv_service_guid_string(port);
            if service_table.contains_key(&guid) {
                return Err(HcsError::InvalidConfig(format!(
                    "duplicate vsock port {port} ({guid})"
                )));
            }
            service_table.insert(
                guid,
                HcsHvSocketServiceConfig {
                    bind_security_descriptor: Some(self.hv_socket_sddl.clone()),
                    connect_security_descriptor: Some(self.hv_socket_sddl.clone()),
                    allow_wildcard_binds: false,
                },
            );
        }

        let init_rd_path = self
            .init_rd_path
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let mut com_ports = BTreeMap::new();
        if let Some(com1_pipe) = self.resolve_com1_named_pipe()? {
            com_ports.insert(
                "0".to_string(),
                HcsComPort {
                    named_pipe: com1_pipe,
                },
            );
        }

        Ok(HcsComputeSystemSpec {
            schema_version: self.schema_version,
            owner: self.owner.clone(),
            should_terminate_on_last_handle_closed: true,
            virtual_machine: HcsVirtualMachine {
                stop_on_reset: true,
                chipset: HcsChipset {
                    linux_kernel_direct: HcsLinuxKernelDirect {
                        kernel_file_path: self.kernel_file_path.clone(),
                        init_rd_path,
                        kernel_cmd_line: self.kernel_cmd_line.clone(),
                    },
                },
                compute_topology: HcsComputeTopology {
                    memory: HcsMemory {
                        size_in_mb: self.memory_mb,
                        allow_overcommit: self.allow_overcommit,
                    },
                    processor: HcsProcessor {
                        count: self.processor_count,
                    },
                },
                devices: HcsDevices {
                    scsi,
                    com_ports,
                    hv_socket: HcsHvSocket {
                        system_id: self.hv_socket_system_id.clone(),
                        hv_socket_config: HcsHvSocketConfig {
                            default_bind_security_descriptor: Some(self.hv_socket_sddl.clone()),
                            default_connect_security_descriptor: Some(self.hv_socket_sddl.clone()),
                            service_table,
                        },
                    },
                },
            },
        })
    }

    fn resolve_com1_named_pipe(&self) -> Result<Option<String>, HcsError> {
        let candidate = self
            .com1_named_pipe
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("BERTH_VMHOST_COM1_PIPE")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            });
        if let Some(ref pipe) = candidate {
            crate::pipe_acl::validate_local_pipe_path(pipe)
                .map_err(|e| HcsError::InvalidConfig(format!("invalid com1_named_pipe: {e}")))?;
        }
        Ok(candidate)
    }

    /// Build and serialize the HCS Schema v2 compute system spec to JSON.
    pub fn to_hcs_json(&self) -> Result<String, HcsError> {
        let spec = self.build_hcs_spec()?;
        serde_json::to_string(&spec).map_err(|e| HcsError::ParseError(e.to_string()))
    }

    /// Compute a canonical SHA-256 hex digest over the validated, normalized VM spec
    /// (generation/schema version, owner, kernel/initrd/cmdline, disk paths/LUNs/RO flags,
    /// memory/overcommit, vCPU count, HvSocket SystemId/SDDL, and sorted vsock ports).
    pub fn normalized_spec_digest(&self) -> Result<String, HcsError> {
        // Validate invariants first so invalid specs fail closed.
        let _ = self.build_hcs_spec()?;

        #[derive(Serialize)]
        struct NormalizedDisk {
            lun: u8,
            path: String,
            read_only: bool,
        }

        #[derive(Serialize)]
        struct NormalizedVmSpec {
            generation: &'static str,
            schema_major: u32,
            schema_minor: u32,
            owner: String,
            kernel_file_path: String,
            init_rd_path: Option<String>,
            kernel_cmd_line: String,
            processor_count: u32,
            memory_mb: u64,
            allow_overcommit: bool,
            scsi_attachments: Vec<NormalizedDisk>,
            hv_socket_system_id: Option<String>,
            vsock_ports: Vec<u32>,
            hv_socket_sddl: String,
            com1_named_pipe: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            generation_id: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            timezone: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            locale: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            country_code: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            hostname: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            base_template_vhdx: Option<String>,
        }

        let mut scsi_attachments: Vec<NormalizedDisk> = self
            .scsi_attachments
            .iter()
            .map(|d| NormalizedDisk {
                lun: d.lun,
                path: normalize_windows_path(&d.path),
                read_only: d.read_only,
            })
            .collect();
        scsi_attachments.sort_by_key(|d| d.lun);

        let vsock_ports: Vec<u32> = self
            .vsock_ports
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let hv_socket_system_id = match self.hv_socket_system_id.as_deref() {
            Some(raw) => Some(
                parse_guid(raw)
                    .map_err(|e| {
                        HcsError::InvalidConfig(format!("invalid hv_socket_system_id: {e}"))
                    })?
                    .to_string(),
            ),
            None => None,
        };

        let init_rd_path = self
            .init_rd_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_windows_path);

        let com1_named_pipe = self.resolve_com1_named_pipe()?;

        let normalize_opt_str = |v: &Option<String>| -> Option<String> {
            v.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let base_template_vhdx = self
            .base_template_vhdx
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_windows_path);

        let normalized = NormalizedVmSpec {
            generation: "LinuxKernelDirect",
            schema_major: self.schema_version.major,
            schema_minor: self.schema_version.minor,
            owner: self.owner.trim().to_string(),
            kernel_file_path: normalize_windows_path(&self.kernel_file_path),
            init_rd_path,
            kernel_cmd_line: self.kernel_cmd_line.trim().to_string(),
            processor_count: self.processor_count,
            memory_mb: self.memory_mb,
            allow_overcommit: self.allow_overcommit,
            scsi_attachments,
            hv_socket_system_id,
            vsock_ports,
            hv_socket_sddl: self.hv_socket_sddl.trim().to_string(),
            com1_named_pipe,
            generation_id: normalize_opt_str(&self.generation_id),
            timezone: normalize_opt_str(&self.timezone),
            locale: normalize_opt_str(&self.locale),
            country_code: normalize_opt_str(&self.country_code),
            hostname: normalize_opt_str(&self.hostname),
            base_template_vhdx,
        };

        let bytes =
            serde_json::to_vec(&normalized).map_err(|e| HcsError::ParseError(e.to_string()))?;
        let digest = Sha256::digest(&bytes);
        Ok(encode_hex(&digest))
    }
}

fn normalize_windows_path(path: &str) -> String {
    let trimmed = path.trim();
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    stripped.replace('/', "\\").to_ascii_lowercase()
}

/// Parsed HCS service properties extracted from `HcsGetServiceProperties`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedServiceProperties {
    pub supported_schema_versions: Vec<HcsSchemaVersion>,
    pub max_schema_version: Option<HcsSchemaVersion>,
    pub meets_min_schema_2_2: bool,
    pub linux_kernel_direct_capable: bool,
    pub raw_json: serde_json::Value,
}

/// Structured report emitted by `berth-vmhost --probe-hcs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HcsProbeReport {
    pub platform: String,
    pub vmcompute_service_state: String,
    pub computecore_dll_loaded: bool,
    pub verified_exports: Vec<String>,
    pub supported_schema_versions: Vec<HcsSchemaVersion>,
    pub max_schema_version: Option<HcsSchemaVersion>,
    pub meets_min_schema_2_2: bool,
    pub linux_kernel_direct_capable: bool,
    pub active_compute_systems_count: Option<usize>,
    pub enumerate_error: Option<String>,
    pub raw_service_properties: Option<serde_json::Value>,
    pub error: Option<String>,
}

/// Summary of a compute system returned by `HcsEnumerateComputeSystems` or
/// `HcsGetComputeSystemProperties`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HcsComputeSystemInfo {
    #[serde(rename = "Id", default)]
    pub id: String,
    #[serde(rename = "SystemType", default)]
    pub system_type: String,
    #[serde(rename = "Owner", default)]
    pub owner: String,
    #[serde(rename = "State", default)]
    pub state: String,
    #[serde(rename = "RuntimeId", default)]
    pub runtime_id: Option<String>,
}

/// Parse the JSON document returned by `HcsGetServiceProperties({"PropertyTypes":["Basic"]})`.
///
/// Accepts both the live Windows HCS layout (`{"Properties":[{"SupportedSchemaVersions":[...]}]}`)
/// and `{"BasicInformation":{"SupportedSchemaVersions":[...]}}`, with version entries as either
/// `{"Major":2,"Minor":5}` objects or `"2.5"` strings.
pub fn parse_service_properties_json(raw: &str) -> Result<ParsedServiceProperties, HcsError> {
    let raw_json: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| HcsError::ParseError(e.to_string()))?;

    let mut versions = BTreeSet::new();

    if let Some(props) = raw_json.get("Properties").and_then(|v| v.as_array()) {
        for prop in props {
            collect_schema_versions(prop.get("SupportedSchemaVersions"), &mut versions);
            if let Some(basic) = prop.get("BasicInformation") {
                collect_schema_versions(basic.get("SupportedSchemaVersions"), &mut versions);
            }
        }
    }
    if let Some(basic) = raw_json.get("BasicInformation") {
        collect_schema_versions(basic.get("SupportedSchemaVersions"), &mut versions);
    }
    collect_schema_versions(raw_json.get("SupportedSchemaVersions"), &mut versions);

    let supported_schema_versions: Vec<HcsSchemaVersion> = versions.into_iter().collect();
    let max_schema_version = supported_schema_versions.last().copied();
    let meets_min_schema_2_2 = max_schema_version.is_some_and(|v| v >= MIN_REQUIRED_SCHEMA);

    Ok(ParsedServiceProperties {
        supported_schema_versions,
        max_schema_version,
        meets_min_schema_2_2,
        linux_kernel_direct_capable: meets_min_schema_2_2,
        raw_json,
    })
}

fn collect_schema_versions(val: Option<&serde_json::Value>, out: &mut BTreeSet<HcsSchemaVersion>) {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return;
    };
    for item in arr {
        if let Some(obj) = item.as_object() {
            let major = obj.get("Major").and_then(|v| v.as_u64());
            let minor = obj.get("Minor").and_then(|v| v.as_u64());
            if let (Some(maj), Some(min)) = (major, minor) {
                out.insert(HcsSchemaVersion {
                    major: maj as u32,
                    minor: min as u32,
                });
            }
        } else if let Some(s) = item.as_str() {
            let mut parts = s.split('.');
            if let (Some(maj_s), Some(min_s), None) = (parts.next(), parts.next(), parts.next())
                && let (Ok(major), Ok(minor)) = (maj_s.parse::<u32>(), min_s.parse::<u32>())
            {
                out.insert(HcsSchemaVersion { major, minor });
            }
        }
    }
}

/// Parse JSON returned by `HcsEnumerateComputeSystems`.
pub fn parse_enumerate_compute_systems(raw: &str) -> Result<Vec<HcsComputeSystemInfo>, HcsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    serde_json::from_str(trimmed).map_err(|e| HcsError::ParseError(e.to_string()))
}

/// Strictly parses `HcsEnumerateComputeSystems` JSON for shutdown confirmation:
/// requires an explicit JSON array (`[...]`) where every entry carries a non-blank
/// `Id`, failing closed on empty/`null`/non-array/malformed output.
pub fn parse_enumerate_compute_systems_strict(
    raw: &str,
) -> Result<Vec<HcsComputeSystemInfo>, HcsError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('[') {
        return Err(HcsError::ParseError(format!(
            "expected JSON array from HcsEnumerateComputeSystems, got '{}'",
            trimmed.chars().take(32).collect::<String>()
        )));
    }
    let systems: Vec<HcsComputeSystemInfo> =
        serde_json::from_str(trimmed).map_err(|e| HcsError::ParseError(e.to_string()))?;
    if systems.iter().any(|s| s.id.trim().is_empty()) {
        return Err(HcsError::ParseError(
            "HcsEnumerateComputeSystems entry is missing non-blank Id".into(),
        ));
    }
    Ok(systems)
}

/// Parse JSON returned by `HcsGetComputeSystemProperties`.
pub fn parse_compute_system_properties(raw: &str) -> Result<HcsComputeSystemInfo, HcsError> {
    serde_json::from_str(raw).map_err(|e| HcsError::ParseError(e.to_string()))
}

#[cfg(not(windows))]
pub fn probe_hcs() -> HcsProbeReport {
    HcsProbeReport {
        platform: std::env::consts::OS.to_string(),
        vmcompute_service_state: "Unavailable".to_string(),
        computecore_dll_loaded: false,
        verified_exports: Vec::new(),
        supported_schema_versions: Vec::new(),
        max_schema_version: None,
        meets_min_schema_2_2: false,
        linux_kernel_direct_capable: false,
        active_compute_systems_count: None,
        enumerate_error: None,
        raw_service_properties: None,
        error: Some("Windows HCS (ComputeCore.dll) is only available on Windows".to_string()),
    }
}

#[cfg(windows)]
mod win_imp {
    use super::{
        HcsComputeSystemInfo, HcsError, HcsProbeReport, parse_compute_system_properties,
        parse_enumerate_compute_systems, parse_enumerate_compute_systems_strict,
        parse_service_properties_json,
    };
    use std::ffi::c_void;
    use std::mem::{transmute, zeroed};
    use std::ptr::{null, null_mut};
    use std::sync::Arc;

    type HResult = i32;
    type HcsOperationHandle = *mut c_void;
    type HcsSystemHandle = *mut c_void;

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const GENERIC_ALL: u32 = 0x1000_0000;

    type FnHcsGetServiceProperties =
        unsafe extern "system" fn(property_query: *const u16, result: *mut *mut u16) -> HResult;
    type FnHcsCreateOperation = unsafe extern "system" fn(
        context: *const c_void,
        callback: *const c_void,
    ) -> HcsOperationHandle;
    type FnHcsWaitForOperationResult = unsafe extern "system" fn(
        operation: HcsOperationHandle,
        timeout_ms: u32,
        result_document: *mut *mut u16,
    ) -> HResult;
    type FnHcsCloseOperation = unsafe extern "system" fn(operation: HcsOperationHandle);
    type FnHcsCreateComputeSystem = unsafe extern "system" fn(
        id: *const u16,
        configuration: *const u16,
        operation: HcsOperationHandle,
        security_descriptor: *const c_void,
        compute_system: *mut HcsSystemHandle,
    ) -> HResult;
    type FnHcsStartComputeSystem = unsafe extern "system" fn(
        compute_system: HcsSystemHandle,
        operation: HcsOperationHandle,
        options: *const u16,
    ) -> HResult;
    type FnHcsShutDownComputeSystem = unsafe extern "system" fn(
        compute_system: HcsSystemHandle,
        operation: HcsOperationHandle,
        options: *const u16,
    ) -> HResult;
    type FnHcsTerminateComputeSystem = unsafe extern "system" fn(
        compute_system: HcsSystemHandle,
        operation: HcsOperationHandle,
        options: *const u16,
    ) -> HResult;
    type FnHcsCloseComputeSystem = unsafe extern "system" fn(compute_system: HcsSystemHandle);
    type FnHcsGetComputeSystemProperties = unsafe extern "system" fn(
        compute_system: HcsSystemHandle,
        operation: HcsOperationHandle,
        property_query: *const u16,
    ) -> HResult;
    type FnHcsEnumerateComputeSystems =
        unsafe extern "system" fn(query: *const u16, operation: HcsOperationHandle) -> HResult;
    type FnHcsOpenComputeSystem = unsafe extern "system" fn(
        id: *const u16,
        requested_access: u32,
        compute_system: *mut HcsSystemHandle,
    ) -> HResult;

    #[repr(C)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenSCManagerW(
            machine_name: *const u16,
            database_name: *const u16,
            desired_access: u32,
        ) -> *mut c_void;
        fn OpenServiceW(
            sc_manager: *mut c_void,
            service_name: *const u16,
            desired_access: u32,
        ) -> *mut c_void;
        fn QueryServiceStatus(service: *mut c_void, status: *mut ServiceStatus) -> i32;
        fn CloseServiceHandle(handle: *mut c_void) -> i32;
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// RAII guard for `PWSTR` buffers allocated by `ComputeCore.dll` and freed via `LocalFree`.
    struct LocalWstr(*mut u16);

    impl LocalWstr {
        fn into_option_string(self) -> Option<String> {
            if self.0.is_null() {
                return None;
            }
            // SAFETY: HCS guarantees `*result` is a NUL-terminated UTF-16 string.
            let s = unsafe {
                let mut len = 0usize;
                while *self.0.add(len) != 0 {
                    len += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(self.0, len))
            };
            Some(s)
        }
    }

    impl Drop for LocalWstr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: HCS allocates output strings via LocalAlloc; freed once via LocalFree.
                unsafe {
                    LocalFree(self.0.cast::<c_void>());
                }
            }
        }
    }

    /// Query the Windows `vmcompute` service state via Service Control Manager.
    pub fn query_vmcompute_service_state() -> String {
        // SAFETY: Valid Win32 SCM read-only query handles, both closed before return.
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return format!("Unknown(OpenSCManagerW={})", GetLastError());
            }
            let svc_name = to_wide_nul("vmcompute");
            let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return format!("NotFoundOrDenied(OpenServiceW={err})");
            }
            let mut status: ServiceStatus = zeroed();
            let ok = QueryServiceStatus(svc, &mut status);
            let err = if ok == 0 { GetLastError() } else { 0 };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0 {
                return format!("QueryFailed({err})");
            }
            match status.dw_current_state {
                1 => "Stopped".to_string(),
                2 => "StartPending".to_string(),
                3 => "StopPending".to_string(),
                4 => "Running".to_string(),
                5 => "ContinuePending".to_string(),
                6 => "PausePending".to_string(),
                7 => "Paused".to_string(),
                other => format!("State({other})"),
            }
        }
    }

    /// Dynamically loaded `ComputeCore.dll` HCS v2 function table.
    pub struct ComputeCoreApi {
        module: *mut c_void,
        hcs_get_service_properties: FnHcsGetServiceProperties,
        hcs_create_operation: FnHcsCreateOperation,
        hcs_wait_for_operation_result: FnHcsWaitForOperationResult,
        hcs_close_operation: FnHcsCloseOperation,
        hcs_create_compute_system: FnHcsCreateComputeSystem,
        hcs_start_compute_system: FnHcsStartComputeSystem,
        hcs_shut_down_compute_system: FnHcsShutDownComputeSystem,
        hcs_terminate_compute_system: FnHcsTerminateComputeSystem,
        hcs_close_compute_system: FnHcsCloseComputeSystem,
        hcs_get_compute_system_properties: FnHcsGetComputeSystemProperties,
        hcs_enumerate_compute_systems: FnHcsEnumerateComputeSystems,
        hcs_open_compute_system: FnHcsOpenComputeSystem,
        verified_exports: Vec<String>,
    }

    // SAFETY: `ComputeCore.dll` module handle and resolved function pointers are
    // immutable process-wide addresses valid for the lifetime of `ComputeCoreApi`.
    unsafe impl Send for ComputeCoreApi {}
    unsafe impl Sync for ComputeCoreApi {}

    impl Drop for ComputeCoreApi {
        fn drop(&mut self) {
            if !self.module.is_null() {
                // SAFETY: `self.module` was returned by LoadLibraryExW and is freed once.
                unsafe {
                    FreeLibrary(self.module);
                }
            }
        }
    }

    /// RAII guard for an `HCS_OPERATION` handle.
    struct HcsOperation<'a> {
        api: &'a ComputeCoreApi,
        handle: HcsOperationHandle,
    }

    impl<'a> HcsOperation<'a> {
        fn create(api: &'a ComputeCoreApi) -> Result<Self, HcsError> {
            // SAFETY: Passing NULL context and NULL callback creates a waitable synchronous operation.
            let handle = unsafe { (api.hcs_create_operation)(null(), null()) };
            if handle.is_null() {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsCreateOperation",
                    hr: 0x8007_000E, // E_OUTOFMEMORY
                    details: Some("HcsCreateOperation returned NULL".to_string()),
                });
            }
            Ok(Self { api, handle })
        }

        fn wait(self, api_name: &'static str, timeout_ms: u32) -> Result<Option<String>, HcsError> {
            let mut result_doc: *mut u16 = null_mut();
            // SAFETY: `self.handle` is a valid HCS_OPERATION; `result_doc` is wrapped in LocalWstr.
            let hr = unsafe {
                (self.api.hcs_wait_for_operation_result)(self.handle, timeout_ms, &mut result_doc)
            };
            let doc = LocalWstr(result_doc).into_option_string();
            if hr < 0 {
                return Err(HcsError::HcsCallFailed {
                    api: api_name,
                    hr: hr as u32,
                    details: doc,
                });
            }
            Ok(doc)
        }
    }

    impl Drop for HcsOperation<'_> {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` is closed exactly once before `api` drops.
                unsafe {
                    (self.api.hcs_close_operation)(self.handle);
                }
            }
        }
    }

    /// RAII guard holding an active `HCS_SYSTEM` handle plus `Arc<ComputeCoreApi>` so
    /// `ComputeCore.dll` cannot unload before the handle is closed.
    pub struct HcsComputeSystem {
        api: Arc<ComputeCoreApi>,
        handle: HcsSystemHandle,
    }

    // SAFETY: `HCS_SYSTEM` is an opaque kernel/RPC handle managed by `ComputeCore.dll`.
    unsafe impl Send for HcsComputeSystem {}
    unsafe impl Sync for HcsComputeSystem {}

    impl Drop for HcsComputeSystem {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` is closed exactly once while `self.api` keeps DLL loaded.
                unsafe {
                    (self.api.hcs_close_compute_system)(self.handle);
                }
            }
        }
    }

    impl HcsComputeSystem {
        /// Start the compute system asynchronously and wait for completion.
        pub fn start(&self, timeout_ms: u32) -> Result<(), HcsError> {
            let op = HcsOperation::create(&self.api)?;
            // SAFETY: Valid `HCS_SYSTEM` and `HCS_OPERATION` handles; NULL options.
            let hr = unsafe { (self.api.hcs_start_compute_system)(self.handle, op.handle, null()) };
            if hr < 0 {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsStartComputeSystem",
                    hr: hr as u32,
                    details: None,
                });
            }
            op.wait("HcsStartComputeSystem", timeout_ms)?;
            Ok(())
        }

        /// Query runtime properties (including `RuntimeId` for `AF_HYPERV`).
        pub fn get_properties(&self, timeout_ms: u32) -> Result<HcsComputeSystemInfo, HcsError> {
            let op = HcsOperation::create(&self.api)?;
            // SAFETY: Valid `HCS_SYSTEM` and `HCS_OPERATION` handles; NULL query fetches defaults.
            let hr = unsafe {
                (self.api.hcs_get_compute_system_properties)(self.handle, op.handle, null())
            };
            if hr < 0 {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsGetComputeSystemProperties",
                    hr: hr as u32,
                    details: None,
                });
            }
            let doc = op
                .wait("HcsGetComputeSystemProperties", timeout_ms)?
                .ok_or_else(|| {
                    HcsError::ParseError(
                        "HcsGetComputeSystemProperties returned empty document".into(),
                    )
                })?;
            parse_compute_system_properties(&doc)
        }

        /// Gracefully shut down the compute system via `HcsShutDownComputeSystem`.
        pub fn shutdown(&self, timeout_ms: u32) -> Result<(), HcsError> {
            let op = HcsOperation::create(&self.api)?;
            // SAFETY: Valid `HCS_SYSTEM` and `HCS_OPERATION` handles; NULL options.
            let hr =
                unsafe { (self.api.hcs_shut_down_compute_system)(self.handle, op.handle, null()) };
            if hr < 0 {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsShutDownComputeSystem",
                    hr: hr as u32,
                    details: None,
                });
            }
            op.wait("HcsShutDownComputeSystem", timeout_ms)?;
            Ok(())
        }

        /// Forcefully terminate the compute system via `HcsTerminateComputeSystem`.
        pub fn terminate(&self, timeout_ms: u32) -> Result<(), HcsError> {
            let op = HcsOperation::create(&self.api)?;
            // SAFETY: Valid `HCS_SYSTEM` and `HCS_OPERATION` handles; NULL options.
            let hr =
                unsafe { (self.api.hcs_terminate_compute_system)(self.handle, op.handle, null()) };
            if hr < 0 {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsTerminateComputeSystem",
                    hr: hr as u32,
                    details: None,
                });
            }
            op.wait("HcsTerminateComputeSystem", timeout_ms)?;
            Ok(())
        }
    }

    impl ComputeCoreApi {
        /// Dynamically load `System32\ComputeCore.dll` and resolve all required HCS exports.
        pub fn load() -> Result<Arc<Self>, HcsError> {
            let dll_w = to_wide_nul("ComputeCore.dll");
            // SAFETY: LOAD_LIBRARY_SEARCH_SYSTEM32 prevents DLL search-order hijacking.
            let module =
                unsafe { LoadLibraryExW(dll_w.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
            if module.is_null() {
                return Err(HcsError::LoadLibraryFailed {
                    dll: "ComputeCore.dll",
                    code: unsafe { GetLastError() },
                });
            }

            let mut verified = Vec::with_capacity(12);
            let resolve = |name: &'static str,
                           verified: &mut Vec<String>|
             -> Result<*const c_void, HcsError> {
                let mut cstr = Vec::with_capacity(name.len() + 1);
                cstr.extend_from_slice(name.as_bytes());
                cstr.push(0);
                // SAFETY: `module` is valid and `cstr` is NUL-terminated ASCII.
                let ptr = unsafe { GetProcAddress(module, cstr.as_ptr()) };
                if ptr.is_null() {
                    let code = unsafe { GetLastError() };
                    return Err(HcsError::MissingExport { symbol: name, code });
                }
                verified.push(name.to_string());
                Ok(ptr)
            };

            let loaded = (|| -> Result<Self, HcsError> {
                // SAFETY: Each resolved symbol matches the Windows SDK `computecore.h` prototype
                // verified against live `System32\ComputeCore.dll` exports.
                unsafe {
                    Ok(Self {
                        module,
                        hcs_get_service_properties: transmute::<
                            *const c_void,
                            FnHcsGetServiceProperties,
                        >(resolve(
                            "HcsGetServiceProperties",
                            &mut verified,
                        )?),
                        hcs_create_operation: transmute::<*const c_void, FnHcsCreateOperation>(
                            resolve("HcsCreateOperation", &mut verified)?,
                        ),
                        hcs_wait_for_operation_result: transmute::<
                            *const c_void,
                            FnHcsWaitForOperationResult,
                        >(resolve(
                            "HcsWaitForOperationResult",
                            &mut verified,
                        )?),
                        hcs_close_operation: transmute::<*const c_void, FnHcsCloseOperation>(
                            resolve("HcsCloseOperation", &mut verified)?,
                        ),
                        hcs_create_compute_system: transmute::<
                            *const c_void,
                            FnHcsCreateComputeSystem,
                        >(resolve(
                            "HcsCreateComputeSystem",
                            &mut verified,
                        )?),
                        hcs_start_compute_system: transmute::<*const c_void, FnHcsStartComputeSystem>(
                            resolve("HcsStartComputeSystem", &mut verified)?,
                        ),
                        hcs_shut_down_compute_system: transmute::<
                            *const c_void,
                            FnHcsShutDownComputeSystem,
                        >(resolve(
                            "HcsShutDownComputeSystem",
                            &mut verified,
                        )?),
                        hcs_terminate_compute_system: transmute::<
                            *const c_void,
                            FnHcsTerminateComputeSystem,
                        >(resolve(
                            "HcsTerminateComputeSystem",
                            &mut verified,
                        )?),
                        hcs_close_compute_system: transmute::<*const c_void, FnHcsCloseComputeSystem>(
                            resolve("HcsCloseComputeSystem", &mut verified)?,
                        ),
                        hcs_get_compute_system_properties: transmute::<
                            *const c_void,
                            FnHcsGetComputeSystemProperties,
                        >(resolve(
                            "HcsGetComputeSystemProperties",
                            &mut verified,
                        )?),
                        hcs_enumerate_compute_systems: transmute::<
                            *const c_void,
                            FnHcsEnumerateComputeSystems,
                        >(resolve(
                            "HcsEnumerateComputeSystems",
                            &mut verified,
                        )?),
                        hcs_open_compute_system: transmute::<*const c_void, FnHcsOpenComputeSystem>(
                            resolve("HcsOpenComputeSystem", &mut verified)?,
                        ),
                        verified_exports: verified,
                    })
                }
            })();

            match loaded {
                Ok(api) => Ok(Arc::new(api)),
                Err(err) => {
                    // SAFETY: Free module on partial load failure.
                    unsafe {
                        FreeLibrary(module);
                    }
                    Err(err)
                }
            }
        }

        pub fn verified_exports(&self) -> &[String] {
            &self.verified_exports
        }

        /// Synchronously query HCS service properties (`HcsGetServiceProperties`).
        pub fn get_service_properties(&self, query_json: &str) -> Result<String, HcsError> {
            let query_w = to_wide_nul(query_json);
            let mut result_ptr: *mut u16 = null_mut();
            // SAFETY: `query_w` is NUL-terminated UTF-16; `result_ptr` is freed via LocalWstr.
            let hr =
                unsafe { (self.hcs_get_service_properties)(query_w.as_ptr(), &mut result_ptr) };
            let doc = LocalWstr(result_ptr).into_option_string();
            if hr < 0 {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsGetServiceProperties",
                    hr: hr as u32,
                    details: doc,
                });
            }
            doc.ok_or_else(|| {
                HcsError::ParseError("HcsGetServiceProperties returned NULL result".into())
            })
        }

        /// Enumerate existing HCS compute systems (`HcsEnumerateComputeSystems`).
        pub fn enumerate_compute_systems(
            &self,
            query_json: Option<&str>,
            timeout_ms: u32,
        ) -> Result<Vec<HcsComputeSystemInfo>, HcsError> {
            let op = HcsOperation::create(self)?;
            let query_w = query_json.map(to_wide_nul);
            let query_ptr = query_w.as_ref().map_or(null(), |w| w.as_ptr());
            // SAFETY: `query_ptr` is NULL or valid NUL-terminated UTF-16; `op.handle` is valid.
            let hr = unsafe { (self.hcs_enumerate_compute_systems)(query_ptr, op.handle) };
            if hr < 0 {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsEnumerateComputeSystems",
                    hr: hr as u32,
                    details: None,
                });
            }
            let doc = op
                .wait("HcsEnumerateComputeSystems", timeout_ms)?
                .unwrap_or_default();
            parse_enumerate_compute_systems(&doc)
        }

        /// Enumerate compute systems strictly (requires an explicit JSON array document,
        /// failing closed if HCS returns NULL/empty/non-array output).
        pub fn enumerate_compute_systems_strict(
            &self,
            timeout_ms: u32,
        ) -> Result<Vec<HcsComputeSystemInfo>, HcsError> {
            let op = HcsOperation::create(self)?;
            // SAFETY: NULL query enumerates all compute systems; `op.handle` is valid.
            let hr = unsafe { (self.hcs_enumerate_compute_systems)(null(), op.handle) };
            if hr < 0 {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsEnumerateComputeSystems",
                    hr: hr as u32,
                    details: None,
                });
            }
            let doc = op
                .wait("HcsEnumerateComputeSystems", timeout_ms)?
                .ok_or_else(|| {
                    HcsError::ParseError(
                        "HcsEnumerateComputeSystems returned empty document".into(),
                    )
                })?;
            parse_enumerate_compute_systems_strict(&doc)
        }

        /// Create a new HCS compute system from a Schema v2 JSON document.
        pub fn create_compute_system(
            self: &Arc<Self>,
            id: &str,
            config_json: &str,
            timeout_ms: u32,
        ) -> Result<HcsComputeSystem, HcsError> {
            let op = HcsOperation::create(self)?;
            let id_w = to_wide_nul(id);
            let cfg_w = to_wide_nul(config_json);
            let mut handle: HcsSystemHandle = null_mut();
            // SAFETY: All wide strings and out-pointer remain valid for HcsCreateComputeSystem.
            let hr = unsafe {
                (self.hcs_create_compute_system)(
                    id_w.as_ptr(),
                    cfg_w.as_ptr(),
                    op.handle,
                    null(),
                    &mut handle,
                )
            };
            if hr < 0 {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsCreateComputeSystem",
                    hr: hr as u32,
                    details: None,
                });
            }
            if let Err(err) = op.wait("HcsCreateComputeSystem", timeout_ms) {
                if !handle.is_null() {
                    // SAFETY: Close partially created handle on failure.
                    unsafe {
                        (self.hcs_close_compute_system)(handle);
                    }
                }
                return Err(err);
            }
            if handle.is_null() {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsCreateComputeSystem",
                    hr: 0x8000_4005, // E_FAIL
                    details: Some("HcsCreateComputeSystem succeeded with NULL handle".into()),
                });
            }
            Ok(HcsComputeSystem {
                api: Arc::clone(self),
                handle,
            })
        }

        /// Open an existing HCS compute system handle by ID.
        pub fn open_compute_system(
            self: &Arc<Self>,
            id: &str,
        ) -> Result<HcsComputeSystem, HcsError> {
            let id_w = to_wide_nul(id);
            let mut handle: HcsSystemHandle = null_mut();
            // SAFETY: `id_w` is NUL-terminated UTF-16; `GENERIC_ALL` is required by HCS.
            let hr =
                unsafe { (self.hcs_open_compute_system)(id_w.as_ptr(), GENERIC_ALL, &mut handle) };
            if hr < 0 || handle.is_null() {
                return Err(HcsError::HcsCallFailed {
                    api: "HcsOpenComputeSystem",
                    hr: hr as u32,
                    details: None,
                });
            }
            Ok(HcsComputeSystem {
                api: Arc::clone(self),
                handle,
            })
        }
    }

    /// Execute live Phase 0.1 HCS probe against `System32\ComputeCore.dll` and `vmcompute`.
    pub fn probe_hcs() -> HcsProbeReport {
        let vmcompute_state = query_vmcompute_service_state();
        let api = match ComputeCoreApi::load() {
            Ok(api) => api,
            Err(err) => {
                return HcsProbeReport {
                    platform: "windows".to_string(),
                    vmcompute_service_state: vmcompute_state,
                    computecore_dll_loaded: false,
                    verified_exports: Vec::new(),
                    supported_schema_versions: Vec::new(),
                    max_schema_version: None,
                    meets_min_schema_2_2: false,
                    linux_kernel_direct_capable: false,
                    active_compute_systems_count: None,
                    enumerate_error: None,
                    raw_service_properties: None,
                    error: Some(err.to_string()),
                };
            }
        };

        let verified_exports = api.verified_exports().to_vec();
        let props_res = api
            .get_service_properties(r#"{"PropertyTypes":["Basic"]}"#)
            .and_then(|raw| parse_service_properties_json(&raw));

        let (active_count, enum_err) = match api.enumerate_compute_systems(None, 5_000) {
            Ok(list) => (Some(list.len()), None),
            Err(err) => (None, Some(err.to_string())),
        };

        match props_res {
            Ok(parsed) => {
                let lkd_capable =
                    parsed.linux_kernel_direct_capable && vmcompute_state == "Running";
                HcsProbeReport {
                    platform: "windows".to_string(),
                    vmcompute_service_state: vmcompute_state,
                    computecore_dll_loaded: true,
                    verified_exports,
                    supported_schema_versions: parsed.supported_schema_versions,
                    max_schema_version: parsed.max_schema_version,
                    meets_min_schema_2_2: parsed.meets_min_schema_2_2,
                    linux_kernel_direct_capable: lkd_capable,
                    active_compute_systems_count: active_count,
                    enumerate_error: enum_err,
                    raw_service_properties: Some(parsed.raw_json),
                    error: None,
                }
            }
            Err(err) => HcsProbeReport {
                platform: "windows".to_string(),
                vmcompute_service_state: vmcompute_state,
                computecore_dll_loaded: true,
                verified_exports,
                supported_schema_versions: Vec::new(),
                max_schema_version: None,
                meets_min_schema_2_2: false,
                linux_kernel_direct_capable: false,
                active_compute_systems_count: active_count,
                enumerate_error: enum_err,
                raw_service_properties: None,
                error: Some(err.to_string()),
            },
        }
    }
}

#[cfg(windows)]
pub use win_imp::{ComputeCoreApi, HcsComputeSystem, probe_hcs, query_vmcompute_service_state};

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> LinuxKernelDirectVmSpec {
        LinuxKernelDirectVmSpec {
            owner: "berth-vmhost".to_string(),
            schema_version: HcsSchemaVersion { major: 2, minor: 2 },
            kernel_file_path: r"C:\ProgramData\Berth\images\vmlinux".to_string(),
            init_rd_path: Some(r"C:\ProgramData\Berth\images\initrd.img".to_string()),
            kernel_cmd_line: "console=hvc0 panic=-1 quiet".to_string(),
            processor_count: 4,
            memory_mb: 2048,
            allow_overcommit: true,
            scsi_attachments: LinuxKernelDirectVmSpec::three_layer_scsi(
                r"C:\ProgramData\Berth\images\layer1-base.vhdx",
                r"C:\ProgramData\Berth\images\layer2-tools.vhdx",
                r"C:\Users\alice\AppData\Local\Berth\vms\vm1\layer3-workspace.vhdx",
            ),
            hv_socket_system_id: Some("11223344-5566-7788-99aa-bbccddeeff00".to_string()),
            vsock_ports: vec![5000, 5001],
            hv_socket_sddl: DEFAULT_HVSOCKET_SDDL.to_string(),
            com1_named_pipe: None,
            generation_id: None,
            timezone: None,
            locale: None,
            country_code: None,
            hostname: None,
            base_template_vhdx: None,
        }
    }

    #[test]
    fn builds_valid_hcs_schema_v2_linux_kernel_direct_json() {
        let json_str = sample_spec().to_hcs_json().unwrap();
        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();

        assert_eq!(val["SchemaVersion"]["Major"], 2);
        assert_eq!(val["SchemaVersion"]["Minor"], 2);
        assert_eq!(val["Owner"], "berth-vmhost");
        assert_eq!(val["ShouldTerminateOnLastHandleClosed"], true);

        let lkd = &val["VirtualMachine"]["Chipset"]["LinuxKernelDirect"];
        assert_eq!(
            lkd["KernelFilePath"],
            r"C:\ProgramData\Berth\images\vmlinux"
        );
        assert_eq!(lkd["InitRdPath"], r"C:\ProgramData\Berth\images\initrd.img");
        assert_eq!(lkd["KernelCmdLine"], "console=hvc0 panic=-1 quiet");

        assert_eq!(
            val["VirtualMachine"]["ComputeTopology"]["Processor"]["Count"],
            4
        );
        assert_eq!(
            val["VirtualMachine"]["ComputeTopology"]["Memory"]["SizeInMB"],
            2048
        );
        assert_eq!(
            val["VirtualMachine"]["ComputeTopology"]["Memory"]["AllowOvercommit"],
            true
        );

        let scsi = &val["VirtualMachine"]["Devices"]["Scsi"]["0"]["Attachments"];
        assert_eq!(scsi["0"]["Type"], "VirtualDisk");
        assert_eq!(scsi["0"]["ReadOnly"], true);
        assert_eq!(scsi["1"]["ReadOnly"], true);
        assert_eq!(scsi["2"]["ReadOnly"], false);

        let hv = &val["VirtualMachine"]["Devices"]["HvSocket"];
        assert_eq!(hv["SystemId"], "11223344-5566-7788-99aa-bbccddeeff00");
        let svc_table = &hv["HvSocketConfig"]["ServiceTable"];
        let g5000 = &svc_table["00001388-facb-11e6-bd58-64006a7986d3"];
        let g5001 = &svc_table["00001389-facb-11e6-bd58-64006a7986d3"];
        assert_eq!(g5000["AllowWildcardBinds"], false);
        assert_eq!(g5001["AllowWildcardBinds"], false);
        assert_eq!(g5000["BindSecurityDescriptor"], DEFAULT_HVSOCKET_SDDL);
    }

    #[test]
    fn rejects_invalid_vm_specs_fail_closed() {
        let mut s = sample_spec();
        s.schema_version = HcsSchemaVersion { major: 2, minor: 1 };
        assert!(s.build_hcs_spec().is_err());

        let mut s = sample_spec();
        s.processor_count = 0;
        assert!(s.build_hcs_spec().is_err());

        let mut s = sample_spec();
        s.memory_mb = 64;
        assert!(s.build_hcs_spec().is_err());

        let mut s = sample_spec();
        s.vsock_ports.clear();
        assert!(s.build_hcs_spec().is_err());

        let mut s = sample_spec();
        s.vsock_ports = vec![5000, 5000];
        assert!(s.build_hcs_spec().is_err());

        let mut s = sample_spec();
        s.scsi_attachments[0].path = r"\\evil-smb\share\disk.vhdx".to_string();
        assert!(s.build_hcs_spec().is_err());
    }

    #[test]
    fn parses_live_hcs_properties_array_format() {
        let raw = r#"{
            "Properties": [
                {
                    "SupportedSchemaVersions": [
                        {"Major": 1, "Minor": 0},
                        {"Major": 2, "Minor": 0},
                        {"Major": 2, "Minor": 1},
                        {"Major": 2, "Minor": 2},
                        {"Major": 2, "Minor": 5}
                    ]
                }
            ]
        }"#;
        let parsed = parse_service_properties_json(raw).unwrap();
        assert_eq!(parsed.supported_schema_versions.len(), 5);
        assert_eq!(
            parsed.max_schema_version,
            Some(HcsSchemaVersion { major: 2, minor: 5 })
        );
        assert!(parsed.meets_min_schema_2_2);
        assert!(parsed.linux_kernel_direct_capable);
    }

    #[test]
    fn parses_string_basic_information_format_and_flags_old_schema() {
        let raw = r#"{
            "BasicInformation": {
                "SupportedSchemaVersions": ["1.0", "2.0", "2.1"]
            }
        }"#;
        let parsed = parse_service_properties_json(raw).unwrap();
        assert_eq!(
            parsed.max_schema_version,
            Some(HcsSchemaVersion { major: 2, minor: 1 })
        );
        assert!(!parsed.meets_min_schema_2_2);
        assert!(!parsed.linux_kernel_direct_capable);
    }

    #[test]
    fn parses_compute_system_enumeration_and_properties() {
        let list = parse_enumerate_compute_systems(
            r#"[{"Id":"berth-vm-1","SystemType":"VirtualMachine","Owner":"berth-vmhost","State":"Running","RuntimeId":"11223344-5566-7788-99aa-bbccddeeff00"}]"#,
        )
        .unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "berth-vm-1");
        assert_eq!(
            list[0].runtime_id.as_deref(),
            Some("11223344-5566-7788-99aa-bbccddeeff00")
        );

        assert!(parse_enumerate_compute_systems("null").unwrap().is_empty());
    }

    #[test]
    fn normalized_spec_digest_is_canonical_and_detects_all_material_changes() {
        let base = sample_spec();
        let d_base = base.normalized_spec_digest().unwrap();
        assert_eq!(d_base.len(), 64);

        // Equivalent spec with reordered disks/ports, case/slash/\\?\ differences, and braced GUID.
        let mut equiv = sample_spec();
        equiv.kernel_file_path = r"\\?\c:/programdata/berth/images/VMLINUX".to_string();
        equiv.init_rd_path = Some(r"c:/ProgramData/Berth/Images/INITRD.IMG".to_string());
        equiv.scsi_attachments.reverse();
        equiv.scsi_attachments[0].path = equiv.scsi_attachments[0]
            .path
            .replace('\\', "/")
            .to_ascii_uppercase();
        equiv.vsock_ports.reverse();
        equiv.hv_socket_system_id = Some("{11223344-5566-7788-99AA-BBCCDDEEFF00}".to_string());
        assert_eq!(equiv.normalized_spec_digest().unwrap(), d_base);

        // Changing any material field must change the normalized digest.
        let mut diff_mem = sample_spec();
        diff_mem.memory_mb = 4096;
        assert_ne!(diff_mem.normalized_spec_digest().unwrap(), d_base);

        let mut diff_cpu = sample_spec();
        diff_cpu.processor_count = 2;
        assert_ne!(diff_cpu.normalized_spec_digest().unwrap(), d_base);

        let mut diff_kernel = sample_spec();
        diff_kernel.kernel_file_path = r"C:\ProgramData\Berth\images\vmlinux-new".to_string();
        assert_ne!(diff_kernel.normalized_spec_digest().unwrap(), d_base);

        let mut diff_initrd = sample_spec();
        diff_initrd.init_rd_path = None;
        assert_ne!(diff_initrd.normalized_spec_digest().unwrap(), d_base);

        let mut diff_disk = sample_spec();
        diff_disk.scsi_attachments[2].read_only = true;
        assert_ne!(diff_disk.normalized_spec_digest().unwrap(), d_base);

        let mut diff_schema = sample_spec();
        diff_schema.schema_version = HcsSchemaVersion { major: 2, minor: 5 };
        assert_ne!(diff_schema.normalized_spec_digest().unwrap(), d_base);

        let mut diff_port = sample_spec();
        diff_port.vsock_ports.push(5002);
        assert_ne!(diff_port.normalized_spec_digest().unwrap(), d_base);
    }

    #[test]
    fn com1_named_pipe_serializes_com_ports_and_rejects_remote_smb_pipes() {
        // Default None omits ComPorts from VirtualMachine.Devices.
        let base_json: serde_json::Value =
            serde_json::from_str(&sample_spec().to_hcs_json().unwrap()).unwrap();
        assert!(
            base_json["VirtualMachine"]["Devices"]
                .get("ComPorts")
                .is_none()
        );

        // Local Named Pipe populates VirtualMachine.Devices.ComPorts["0"].NamedPipe.
        let mut with_com1 = sample_spec();
        with_com1.com1_named_pipe = Some(r"\\.\pipe\Berth-COM1-Diag".to_string());
        let com1_json: serde_json::Value =
            serde_json::from_str(&with_com1.to_hcs_json().unwrap()).unwrap();
        assert_eq!(
            com1_json["VirtualMachine"]["Devices"]["ComPorts"]["0"]["NamedPipe"],
            r"\\.\pipe\Berth-COM1-Diag"
        );
        assert_ne!(
            with_com1.normalized_spec_digest().unwrap(),
            sample_spec().normalized_spec_digest().unwrap()
        );

        // Remote SMB pipe path must fail closed!
        let mut bad_com1 = sample_spec();
        bad_com1.com1_named_pipe = Some(r"\\attacker\pipe\stolen".to_string());
        assert!(bad_com1.build_hcs_spec().is_err());

        // Wire JSON backward compatibility: JSON missing com1_named_pipe deserializes cleanly.
        let legacy_json = serde_json::to_string(&sample_spec()).unwrap();
        assert!(!legacy_json.contains("com1_named_pipe"));
        let decoded: LinuxKernelDirectVmSpec = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(decoded.com1_named_pipe, None);

        // Warm-VM metadata drift detection: changing generation_id, timezone, locale,
        // hostname, or base_template_vhdx MUST change normalized_spec_digest().
        let base_digest = sample_spec().normalized_spec_digest().unwrap();
        let mut diff_gen = sample_spec();
        diff_gen.generation_id = Some("gen-20261228-v890".into());
        assert_ne!(diff_gen.normalized_spec_digest().unwrap(), base_digest);

        let mut diff_tz = sample_spec();
        diff_tz.timezone = Some("Asia/Shanghai".into());
        assert_ne!(diff_tz.normalized_spec_digest().unwrap(), base_digest);

        let mut diff_loc = sample_spec();
        diff_loc.locale = Some("zh_CN.UTF-8".into());
        assert_ne!(diff_loc.normalized_spec_digest().unwrap(), base_digest);

        let mut diff_host = sample_spec();
        diff_host.hostname = Some("devbox-cn".into());
        assert_ne!(diff_host.normalized_spec_digest().unwrap(), base_digest);

        let mut diff_tpl = sample_spec();
        diff_tpl.base_template_vhdx = Some(r"C:\ProgramData\Berth\images\base-v2.vhdx".into());
        assert_ne!(diff_tpl.normalized_spec_digest().unwrap(), base_digest);

        let mut bad_tpl = sample_spec();
        bad_tpl.base_template_vhdx = Some(r"\\attacker\share\base.vhdx".into());
        assert!(bad_tpl.build_hcs_spec().is_err());
    }
}
