import Foundation

/// Schema version shared with Rust `AppleVzLaunchSpec` (`src/vm/apple_vz.rs`).
public let kBerthVzSchemaVersion: UInt32 = 2
public let kBerthVzHelperVersion: String = "2.0.0"

/// Maximum UTF-8 byte length for a Darwin `sockaddr_un.sun_path` (excluding NUL).
public let kMaxDarwinUnixSocketPathBytes: Int = 103

/// Block device attachment matching Rust `AppleVzBlockDevice` (`src/vm/apple_vz.rs`).
public struct AppleVzBlockDevice: Codable, Equatable, Sendable {
    public let tag: String
    public let path: String
    public let readOnly: Bool

    public enum CodingKeys: String, CodingKey {
        case tag = "tag"
        case path = "path"
        case readOnly = "read_only"
    }
}

/// Complete Micro-VM launch specification matching Rust `AppleVzLaunchSpec`
/// (`src/vm/apple_vz.rs`) field-for-field.
///
/// Security invariants (enforced fail-closed):
/// - `virtiofs_enabled` MUST be `false` (zero host directory exposure).
/// - `virtio_net_enabled` MUST be `false` (zero host network interfaces).
/// - 3-layer block layout: `layer1_base` (RO), `layer2_agents` (RO), `layer3_home` (RW),
///   plus optional separate `dm-verity` sidecars (`layer1_base_verity`, `layer2_agents_verity`, RO).
public struct AppleVzLaunchSpec: Codable, Equatable, Sendable {
    public let schemaVersion: UInt32
    public let vmId: String
    public let generationId: String
    public let kernelPath: String
    public let initrdPath: String?
    public let kernelCmdline: String
    public let vcpuCount: UInt32
    public let memoryMib: UInt64
    public let balloonEnabled: Bool
    public let blockDevices: [AppleVzBlockDevice]
    public let vsockPort: UInt32
    public let vsockUdsPath: String
    public let controlUdsPath: String
    public let virtiofsEnabled: Bool
    public let virtioNetEnabled: Bool

    // Optional additive fields (omitted by current Rust serializer; honored if supplied).
    public let consoleLogPath: String?
    public let targetMemoryMib: UInt64?

    public enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case vmId = "vm_id"
        case generationId = "generation_id"
        case kernelPath = "kernel_path"
        case initrdPath = "initrd_path"
        case kernelCmdline = "kernel_cmdline"
        case vcpuCount = "vcpu_count"
        case memoryMib = "memory_mib"
        case balloonEnabled = "balloon_enabled"
        case blockDevices = "block_devices"
        case vsockPort = "vsock_port"
        case vsockUdsPath = "vsock_uds_path"
        case controlUdsPath = "control_uds_path"
        case virtiofsEnabled = "virtiofs_enabled"
        case virtioNetEnabled = "virtio_net_enabled"
        case consoleLogPath = "console_log_path"
        case targetMemoryMib = "target_memory_mib"
    }
}

/// JSON output emitted by `berth-vz --probe`.
public struct ProbeReport: Codable, Equatable, Sendable {
    public let backend: String
    public let helper: String
    public let helperVersion: String
    public let schemaVersion: UInt32
    public let supported: Bool
    public let arch: String
    public let os: String
    public let macosVersion: String
    public let minCpuCount: Int
    public let maxCpuCount: Int
    public let minMemoryMib: UInt64
    public let maxMemoryMib: UInt64
    public let balloonSupported: Bool
    public let vsockSupported: Bool
    public let virtiofsEnabled: Bool
    public let virtioNetEnabled: Bool

    public enum CodingKeys: String, CodingKey {
        case backend = "backend"
        case helper = "helper"
        case helperVersion = "helper_version"
        case schemaVersion = "schema_version"
        case supported = "supported"
        case arch = "arch"
        case os = "os"
        case macosVersion = "macos_version"
        case minCpuCount = "min_cpu_count"
        case maxCpuCount = "max_cpu_count"
        case minMemoryMib = "min_memory_mib"
        case maxMemoryMib = "max_memory_mib"
        case balloonSupported = "balloon_supported"
        case vsockSupported = "vsock_supported"
        case virtiofsEnabled = "virtiofs_enabled"
        case virtioNetEnabled = "virtio_net_enabled"
    }
}

public enum VmSpecError: Error, CustomStringConvertible {
    case unreadableSpec(path: String, underlying: String)
    case invalidJSON(path: String, underlying: String)
    case unsupportedSchemaVersion(UInt32)
    case forbiddenDevice(String)
    case invalidField(String)
    case missingFile(field: String, path: String)

    public var description: String {
        switch self {
        case .unreadableSpec(let path, let underlying):
            return "failed to read spec file '\(path)': \(underlying)"
        case .invalidJSON(let path, let underlying):
            return "failed to decode spec JSON '\(path)': \(underlying)"
        case .unsupportedSchemaVersion(let got):
            return "unsupported schema_version \(got) (expected \(kBerthVzSchemaVersion))"
        case .forbiddenDevice(let detail):
            return "fail-closed security invariant violated: \(detail)"
        case .invalidField(let detail):
            return "invalid launch specification: \(detail)"
        case .missingFile(let field, let path):
            return "required \(field) file does not exist: '\(path)'"
        }
    }
}

extension AppleVzLaunchSpec {
    public static func load(fromFile path: String) throws -> AppleVzLaunchSpec {
        let data: Data
        do {
            data = try Data(contentsOf: URL(fileURLWithPath: path))
        } catch {
            throw VmSpecError.unreadableSpec(path: path, underlying: error.localizedDescription)
        }
        do {
            return try JSONDecoder().decode(AppleVzLaunchSpec.self, from: data)
        } catch {
            throw VmSpecError.invalidJSON(path: path, underlying: error.localizedDescription)
        }
    }

    /// Validates all schema, security, 3-layer disk, and filesystem invariants fail-closed.
    public func validate(checkFilesExist: Bool = true) throws {
        guard schemaVersion == kBerthVzSchemaVersion else {
            throw VmSpecError.unsupportedSchemaVersion(schemaVersion)
        }

        // Security invariants: host directory sharing and host NICs are unconditionally forbidden.
        guard virtiofsEnabled == false else {
            throw VmSpecError.forbiddenDevice(
                "virtiofs_enabled must be false; host filesystem sharing is unconditionally disabled"
            )
        }
        guard virtioNetEnabled == false else {
            throw VmSpecError.forbiddenDevice(
                "virtio_net_enabled must be false; host network interfaces are unconditionally disabled"
            )
        }

        try Self.validateSafeId(vmId, field: "vm_id")
        try Self.validateSafeId(generationId, field: "generation_id")

        guard !kernelPath.isEmpty else {
            throw VmSpecError.invalidField("kernel_path must not be empty")
        }
        if checkFilesExist && !FileManager.default.fileExists(atPath: kernelPath) {
            throw VmSpecError.missingFile(field: "kernel_path", path: kernelPath)
        }

        if let initrd = initrdPath {
            guard !initrd.isEmpty else {
                throw VmSpecError.invalidField("initrd_path must not be empty when present")
            }
            if checkFilesExist && !FileManager.default.fileExists(atPath: initrd) {
                throw VmSpecError.missingFile(field: "initrd_path", path: initrd)
            }
        }

        guard !kernelCmdline.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VmSpecError.invalidField("kernel_cmdline must not be empty")
        }

        guard vcpuCount >= 1 && vcpuCount <= 256 else {
            throw VmSpecError.invalidField("vcpu_count \(vcpuCount) must be within 1...256")
        }

        guard memoryMib >= 128 else {
            throw VmSpecError.invalidField("memory_mib \(memoryMib) must be >= 128 MiB")
        }
        let (_, overflow) = memoryMib.multipliedReportingOverflow(by: 1024 * 1024)
        guard !overflow else {
            throw VmSpecError.invalidField("memory_mib \(memoryMib) overflows byte representation")
        }

        if let targetMib = targetMemoryMib {
            guard targetMib >= 128 && targetMib <= memoryMib else {
                throw VmSpecError.invalidField(
                    "target_memory_mib \(targetMib) must be within 128...\(memoryMib)"
                )
            }
        }

        guard vsockPort > 0 else {
            throw VmSpecError.invalidField("vsock_port must be non-zero")
        }

        guard !vsockUdsPath.isEmpty else {
            throw VmSpecError.invalidField("vsock_uds_path must not be empty")
        }
        guard vsockUdsPath.utf8.count <= kMaxDarwinUnixSocketPathBytes else {
            throw VmSpecError.invalidField(
                "vsock_uds_path exceeds Darwin sun_path limit (\(kMaxDarwinUnixSocketPathBytes) bytes): '\(vsockUdsPath)'"
            )
        }

        guard !controlUdsPath.isEmpty else {
            throw VmSpecError.invalidField("control_uds_path must not be empty")
        }
        guard controlUdsPath.utf8.count <= kMaxDarwinUnixSocketPathBytes else {
            throw VmSpecError.invalidField(
                "control_uds_path exceeds Darwin sun_path limit (\(kMaxDarwinUnixSocketPathBytes) bytes): '\(controlUdsPath)'"
            )
        }
        guard controlUdsPath != vsockUdsPath else {
            throw VmSpecError.invalidField(
                "control_uds_path must be distinct from vsock_uds_path"
            )
        }

        try validateBlockDevices(checkFilesExist: checkFilesExist)
    }

    private func validateBlockDevices(checkFilesExist: Bool) throws {
        guard blockDevices.count >= 3 else {
            throw VmSpecError.invalidField(
                "block_devices must contain at least 3 layers (layer1_base, layer2_agents, layer3_home); got \(blockDevices.count)"
            )
        }

        var seenTags = Set<String>()
        var byTag: [String: AppleVzBlockDevice] = [:]

        for dev in blockDevices {
            try Self.validateSafeId(dev.tag, field: "block_devices[].tag")
            guard seenTags.insert(dev.tag).inserted else {
                throw VmSpecError.invalidField("duplicate block device tag '\(dev.tag)'")
            }
            guard !dev.path.isEmpty else {
                throw VmSpecError.invalidField("block device '\(dev.tag)' path must not be empty")
            }
            if checkFilesExist && !FileManager.default.fileExists(atPath: dev.path) {
                throw VmSpecError.missingFile(field: "block_devices[\(dev.tag)]", path: dev.path)
            }
            byTag[dev.tag] = dev
        }

        guard let base = byTag["layer1_base"] else {
            throw VmSpecError.invalidField("missing required block device 'layer1_base'")
        }
        // A read-only base layer is mandatory whenever dm-verity is attached; disposable
        // per-VM ext4 root clones (without a verity sidecar) may attach writable.
        if byTag["layer1_base_verity"] != nil && !base.readOnly {
            throw VmSpecError.forbiddenDevice("block device 'layer1_base' must be read_only=true when dm-verity is attached")
        }

        guard let agents = byTag["layer2_agents"] else {
            throw VmSpecError.invalidField("missing required block device 'layer2_agents'")
        }
        guard agents.readOnly else {
            throw VmSpecError.forbiddenDevice("block device 'layer2_agents' must be read_only=true")
        }

        guard let home = byTag["layer3_home"] else {
            throw VmSpecError.invalidField("missing required block device 'layer3_home'")
        }
        guard !home.readOnly else {
            throw VmSpecError.invalidField("block device 'layer3_home' must be read_only=false (writable)")
        }

        // Enforce read-only invariant on any optional dm-verity sidecars.
        for verityTag in ["layer1_base_verity", "layer2_agents_verity"] {
            if let sidecar = byTag[verityTag], !sidecar.readOnly {
                throw VmSpecError.forbiddenDevice(
                    "dm-verity sidecar '\(verityTag)' must be read_only=true"
                )
            }
        }
        for dev in blockDevices where dev.tag.hasSuffix("_verity") && !dev.readOnly {
            throw VmSpecError.forbiddenDevice(
                "dm-verity sidecar '\(dev.tag)' must be read_only=true"
            )
        }
    }

    /// Mirrors Rust `validate_safe_id`: `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` without `..`.
    public static func validateSafeId(_ value: String, field: String) throws {
        let bytes = Array(value.utf8)
        guard !bytes.isEmpty && bytes.count <= 128 else {
            throw VmSpecError.invalidField("\(field) must be 1...128 ASCII characters")
        }
        guard isAsciiAlnum(bytes[0]) else {
            throw VmSpecError.invalidField("\(field) must begin with an ASCII alphanumeric character: '\(value)'")
        }
        for b in bytes {
            let allowed = isAsciiAlnum(b) || b == 0x2e || b == 0x5f || b == 0x2d // '.', '_', '-'
            if !allowed {
                throw VmSpecError.invalidField("\(field) contains disallowed characters: '\(value)'")
            }
        }
        if value.contains("..") {
            throw VmSpecError.invalidField("\(field) must not contain '..': '\(value)'")
        }
    }

    private static func isAsciiAlnum(_ b: UInt8) -> Bool {
        (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)
    }
}
