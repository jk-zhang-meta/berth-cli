import Darwin
import Dispatch
import Foundation
import Virtualization

// MARK: - CLI Parsing

private struct CliError: Error, CustomStringConvertible {
    let message: String
    var description: String { message }
}

private enum CliAction {
    case probe
    case run(
        specPath: String,
        consoleLogOverride: String?,
        controlSockOverride: String?,
        shutdownGraceSecs: TimeInterval
    )
    case help
    case version
}

private func printUsage() {
    let usage = """
    berth-vz \(kBerthVzHelperVersion) — Apple Silicon Virtualization.framework Micro-VM v2 helper

    USAGE:
      berth-vz --vm-spec <PATH> [OPTIONS]
      berth-vz --spec <PATH> [OPTIONS]
      berth-vz --probe

    OPTIONS:
      --vm-spec <PATH>             Path to AppleVzLaunchSpec JSON (schema_version=\(kBerthVzSchemaVersion))
      --spec <PATH>                Alias for --vm-spec <PATH>
      --probe                      Probe Apple Silicon Virtualization.framework support as JSON
      --console-log <PATH>         Write guest serial console (hvc0) output to PATH (0600)
      --control-sock <PATH>        Bind optional 0600 UDS for live memory balloon target updates
      --shutdown-grace-secs <SEC>  Graceful requestStop() wait before forced stop() (default: 8)
      -V, --version                Print helper version
      -h, --help                   Show this help text
    """
    print(usage)
}

private func parseCliArguments(_ argv: [String]) -> Result<CliAction, CliError> {
    var probe = false
    var specPath: String?
    var consoleLogOverride: String?
    var controlSockOverride: String?
    var shutdownGraceSecs: TimeInterval = 8.0

    var idx = 1
    while idx < argv.count {
        let arg = argv[idx]
        switch arg {
        case "--probe":
            probe = true
        case "--vm-spec", "--spec":
            guard idx + 1 < argv.count else {
                return .failure(CliError(message: "\(arg) requires a file path argument"))
            }
            idx += 1
            specPath = argv[idx]
        case "--console-log":
            guard idx + 1 < argv.count else {
                return .failure(CliError(message: "--console-log requires a file path argument"))
            }
            idx += 1
            consoleLogOverride = argv[idx]
        case "--control-sock":
            guard idx + 1 < argv.count, !argv[idx + 1].isEmpty else {
                return .failure(CliError(message: "--control-sock requires a non-empty socket path argument"))
            }
            idx += 1
            controlSockOverride = argv[idx]
        case "--shutdown-grace-secs":
            guard idx + 1 < argv.count else {
                return .failure(CliError(message: "--shutdown-grace-secs requires a numeric seconds argument"))
            }
            idx += 1
            guard let secs = Double(argv[idx]), secs >= 0.5 && secs <= 300.0 else {
                return .failure(CliError(message: "--shutdown-grace-secs must be a number in 0.5...300"))
            }
            shutdownGraceSecs = secs
        case "--help", "-h":
            return .success(.help)
        case "--version", "-V":
            return .success(.version)
        default:
            return .failure(CliError(message: "unknown argument: '\(arg)'"))
        }
        idx += 1
    }

    if probe {
        return .success(.probe)
    }
    guard let path = specPath, !path.isEmpty else {
        return .failure(CliError(message: "either --vm-spec <PATH> (or --spec <PATH>) or --probe is required"))
    }
    return .success(
        .run(
            specPath: path,
            consoleLogOverride: consoleLogOverride,
            controlSockOverride: controlSockOverride,
            shutdownGraceSecs: shutdownGraceSecs
        )
    )
}

// MARK: - Host Capability Probe

private func runProbe() -> Int32 {
    #if arch(arm64)
    let isAppleSilicon = true
    let archName = "arm64"
    #elseif arch(x86_64)
    let isAppleSilicon = false
    let archName = "x86_64"
    #else
    let isAppleSilicon = false
    let archName = "unknown"
    #endif

    let osVer = ProcessInfo.processInfo.operatingSystemVersion
    let macosVersion = "\(osVer.majorVersion).\(osVer.minorVersion).\(osVer.patchVersion)"
    let vzSupported = VZVirtualMachine.isSupported
    let supported = isAppleSilicon && vzSupported

    let report = ProbeReport(
        backend: "apple-vz",
        helper: "berth-vz",
        helperVersion: kBerthVzHelperVersion,
        schemaVersion: kBerthVzSchemaVersion,
        supported: supported,
        arch: archName,
        os: "macos",
        macosVersion: macosVersion,
        minCpuCount: VZVirtualMachineConfiguration.minimumAllowedCPUCount,
        maxCpuCount: VZVirtualMachineConfiguration.maximumAllowedCPUCount,
        minMemoryMib: VZVirtualMachineConfiguration.minimumAllowedMemorySize / (1024 * 1024),
        maxMemoryMib: VZVirtualMachineConfiguration.maximumAllowedMemorySize / (1024 * 1024),
        balloonSupported: true,
        vsockSupported: true,
        virtiofsEnabled: false,
        virtioNetEnabled: false
    )

    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    if let data = try? encoder.encode(report), let json = String(data: data, encoding: .utf8) {
        print(json)
    }
    return supported ? 0 : 1
}

// MARK: - Serial Console Drain / Logger

private final class SerialConsoleLogger {
    let inputPipe = Pipe()
    let outputPipe = Pipe()
    private let logPath: String?
    private let lock = NSLock()
    private var logHandle: FileHandle?

    init(logPath: String?) {
        self.logPath = logPath
    }

    func makeAttachment() -> VZFileHandleSerialPortAttachment {
        VZFileHandleSerialPortAttachment(
            fileHandleForReading: inputPipe.fileHandleForReading,
            fileHandleForWriting: outputPipe.fileHandleForWriting
        )
    }

    func start() {
        var openedHandle: FileHandle?
        if let path = logPath, !path.isEmpty {
            let parent = URL(fileURLWithPath: path).deletingLastPathComponent().path
            if !parent.isEmpty {
                try? FileManager.default.createDirectory(
                    atPath: parent,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            }
            if !FileManager.default.fileExists(atPath: path) {
                _ = FileManager.default.createFile(
                    atPath: path,
                    contents: nil,
                    attributes: [.posixPermissions: 0o600]
                )
            } else {
                _ = Darwin.chmod(path, mode_t(0o600))
            }
            if let handle = FileHandle(forWritingAtPath: path) {
                _ = try? handle.seekToEnd()
                openedHandle = handle
            } else {
                fputs("berth-vz: warning: unable to open console log '\(path)'\n", stderr)
            }
        }

        lock.lock()
        logHandle = openedHandle
        lock.unlock()

        let readHandle = outputPipe.fileHandleForReading
        DispatchQueue.global(qos: .utility).async { [weak self] in
            while true {
                guard let chunk = try? readHandle.read(upToCount: 4096), !chunk.isEmpty else {
                    break
                }
                self?.writeChunk(chunk)
            }
            self?.close()
        }
    }

    private func writeChunk(_ data: Data) {
        lock.lock()
        let handle = logHandle
        lock.unlock()
        if let h = handle {
            try? h.write(contentsOf: data)
        }
    }

    func close() {
        lock.lock()
        let handle = logHandle
        logHandle = nil
        lock.unlock()
        try? handle?.synchronize()
        try? handle?.close()
    }
}

// MARK: - VM Lifecycle Controller

private final class VmLifecycleDelegate: NSObject, VZVirtualMachineDelegate {
    var onGuestDidStop: (() -> Void)?
    var onDidStopWithError: ((Error) -> Void)?

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        onGuestDidStop?()
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        onDidStopWithError?(error)
    }
}

private final class VmRuntime {
    private let spec: AppleVzLaunchSpec
    private let vm: VZVirtualMachine
    private let vmQueue: DispatchQueue
    private let lifecycleDelegate: VmLifecycleDelegate
    private let consoleLogger: SerialConsoleLogger
    private let controlSockPath: String?
    private let shutdownGraceSecs: TimeInterval
    private let configuredMemoryBytes: UInt64

    private var vsockBridge: VsockBridge?
    private var memoryControl: MemoryControlServer?
    private var termSignalSource: DispatchSourceSignal?
    private var intSignalSource: DispatchSourceSignal?

    private let exitLock = NSLock()
    private var shutdownInitiated = false
    private var hasExited = false
    private var forcedExitCode: Int32?

    init(
        spec: AppleVzLaunchSpec,
        vm: VZVirtualMachine,
        vmQueue: DispatchQueue,
        lifecycleDelegate: VmLifecycleDelegate,
        consoleLogger: SerialConsoleLogger,
        controlSockPath: String?,
        shutdownGraceSecs: TimeInterval,
        configuredMemoryBytes: UInt64
    ) {
        self.spec = spec
        self.vm = vm
        self.vmQueue = vmQueue
        self.lifecycleDelegate = lifecycleDelegate
        self.consoleLogger = consoleLogger
        self.controlSockPath = controlSockPath
        self.shutdownGraceSecs = shutdownGraceSecs
        self.configuredMemoryBytes = configuredMemoryBytes
    }

    func start() {
        lifecycleDelegate.onGuestDidStop = { [weak self] in
            self?.cleanupAndExit(0)
        }
        lifecycleDelegate.onDidStopWithError = { [weak self] error in
            fputs("berth-vz: VM stopped with error: \(error.localizedDescription)\n", stderr)
            self?.cleanupAndExit(1)
        }

        installSignalHandlers()
        consoleLogger.start()

        vmQueue.async { [weak self] in
            guard let self = self else { return }
            guard let socketDevice = self.vm.socketDevices.first as? VZVirtioSocketDevice else {
                fputs("berth-vz: FATAL VZVirtioSocketDevice missing from started VM\n", stderr)
                self.cleanupAndExit(1)
                return
            }

            let bridge = VsockBridge(
                udsPath: self.spec.vsockUdsPath,
                vsockPort: self.spec.vsockPort,
                vmQueue: self.vmQueue,
                socketDevice: socketDevice
            )
            self.vsockBridge = bridge

            self.vm.start { [weak self] result in
                guard let self = self else { return }
                switch result {
                case .failure(let error):
                    fputs("berth-vz: failed to start VM: \(error.localizedDescription)\n", stderr)
                    self.cleanupAndExit(1)

                case .success:
                    if self.spec.balloonEnabled,
                       let targetMib = self.spec.targetMemoryMib,
                       let balloon = self.vm.memoryBalloonDevices.first as? VZVirtioTraditionalMemoryBalloonDevice {
                        let minBytes = VZVirtualMachineConfiguration.minimumAllowedMemorySize
                        let targetBytes = min(
                            max(targetMib * 1024 * 1024, minBytes),
                            self.configuredMemoryBytes
                        )
                        balloon.targetVirtualMachineMemorySize = targetBytes
                    }

                    if let ctlPath = self.controlSockPath, !ctlPath.isEmpty {
                        let ctl = MemoryControlServer(
                            udsPath: ctlPath,
                            vm: self.vm,
                            vmQueue: self.vmQueue,
                            configuredMemoryBytes: self.configuredMemoryBytes,
                            balloonEnabled: self.spec.balloonEnabled
                        )
                        do {
                            try ctl.start()
                            self.memoryControl = ctl
                        } catch {
                            fputs("berth-vz: failed to bind control socket '\(ctlPath)': \(error)\n", stderr)
                            self.forceStopAndExit(1)
                            return
                        }
                    }

                    // Publish the 0600 host vsock UDS ONLY after vm.start succeeds so
                    // AppleVzBackend::ensure_vm knows the guest kernel is running.
                    do {
                        try bridge.start()
                    } catch {
                        fputs("berth-vz: failed to bind vsock UDS '\(self.spec.vsockUdsPath)': \(error)\n", stderr)
                        self.forceStopAndExit(1)
                    }
                }
            }
        }
    }

    private func installSignalHandlers() {
        signal(SIGPIPE, SIG_IGN)

        signal(SIGTERM, SIG_IGN)
        let termSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: vmQueue)
        termSrc.setEventHandler { [weak self] in
            self?.beginGracefulShutdown(signalName: "SIGTERM", fallbackExitCode: 143)
        }
        termSrc.resume()
        termSignalSource = termSrc

        signal(SIGINT, SIG_IGN)
        let intSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: vmQueue)
        intSrc.setEventHandler { [weak self] in
            self?.beginGracefulShutdown(signalName: "SIGINT", fallbackExitCode: 130)
        }
        intSrc.resume()
        intSignalSource = intSrc
    }

    /// Graceful `requestStop()` with bounded timeout escalation to `stop()`.
    /// Must execute on `vmQueue`.
    private func beginGracefulShutdown(signalName: String, fallbackExitCode: Int32) {
        exitLock.lock()
        if hasExited || shutdownInitiated {
            exitLock.unlock()
            return
        }
        shutdownInitiated = true
        exitLock.unlock()

        switch vm.state {
        case .stopped:
            cleanupAndExit(0)
            return
        case .error:
            cleanupAndExit(1)
            return
        case .running, .paused, .starting, .pausing, .resuming, .stopping:
            break
        @unknown default:
            break
        }

        if vm.canRequestStop {
            do {
                try vm.requestStop()
                vmQueue.asyncAfter(deadline: .now() + shutdownGraceSecs) { [weak self] in
                    guard let self = self, !self.isExited() else { return }
                    fputs(
                        "berth-vz: \(signalName) graceful requestStop() timed out after \(self.shutdownGraceSecs)s; escalating to stop()\n",
                        stderr
                    )
                    self.forceStopAndExit(fallbackExitCode)
                }
                return
            } catch {
                fputs(
                    "berth-vz: \(signalName) requestStop() failed (\(error.localizedDescription)); escalating to stop()\n",
                    stderr
                )
            }
        }

        forceStopAndExit(fallbackExitCode)
    }

    /// Must execute on `vmQueue`.
    private func forceStopAndExit(_ exitCode: Int32) {
        exitLock.lock()
        if hasExited {
            exitLock.unlock()
            return
        }
        shutdownInitiated = true
        if forcedExitCode == nil {
            forcedExitCode = exitCode
        }
        let effectiveExitCode = forcedExitCode ?? exitCode
        exitLock.unlock()

        if vm.canStop {
            // Hard watchdog in case hypervisor stop() callback itself never fires.
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 2.0) { [weak self] in
                self?.cleanupAndExit(effectiveExitCode)
            }
            vm.stop { [weak self] error in
                if let err = error {
                    fputs("berth-vz: forced stop() error: \(err.localizedDescription)\n", stderr)
                }
                self?.cleanupAndExit(effectiveExitCode)
            }
        } else {
            cleanupAndExit(effectiveExitCode)
        }
    }

    private func isExited() -> Bool {
        exitLock.lock()
        let v = hasExited
        exitLock.unlock()
        return v
    }

    private func cleanupAndExit(_ code: Int32) {
        exitLock.lock()
        if hasExited {
            exitLock.unlock()
            return
        }
        hasExited = true
        let finalCode = forcedExitCode ?? code
        exitLock.unlock()

        vsockBridge?.stop()
        memoryControl?.stop()
        consoleLogger.close()
        exit(finalCode)
    }
}

// MARK: - Configuration Builder

private func buildVmConfiguration(
    spec: AppleVzLaunchSpec,
    consoleLogger: SerialConsoleLogger
) throws -> (VZVirtualMachineConfiguration, UInt64) {
    let minCpu = VZVirtualMachineConfiguration.minimumAllowedCPUCount
    let maxCpu = VZVirtualMachineConfiguration.maximumAllowedCPUCount
    let requestedCpu = Int(spec.vcpuCount)
    guard requestedCpu >= minCpu && requestedCpu <= maxCpu else {
        throw VmSpecError.invalidField(
            "vcpu_count \(requestedCpu) outside host Virtualization.framework bounds [\(minCpu), \(maxCpu)]"
        )
    }

    let minMem = VZVirtualMachineConfiguration.minimumAllowedMemorySize
    let maxMem = VZVirtualMachineConfiguration.maximumAllowedMemorySize
    let (requestedMemBytes, overflow) = spec.memoryMib.multipliedReportingOverflow(by: 1024 * 1024)
    guard !overflow, requestedMemBytes >= minMem && requestedMemBytes <= maxMem else {
        throw VmSpecError.invalidField(
            "memory_mib \(spec.memoryMib) outside host Virtualization.framework bounds [\(minMem / (1024 * 1024)), \(maxMem / (1024 * 1024))] MiB"
        )
    }

    let cfg = VZVirtualMachineConfiguration()
    cfg.cpuCount = requestedCpu
    cfg.memorySize = requestedMemBytes
    cfg.platform = VZGenericPlatformConfiguration()
    cfg.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]

    // Direct Linux kernel boot (uncompressed ARM64 Image + optional initrd).
    let bootLoader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: spec.kernelPath))
    if let initrdPath = spec.initrdPath {
        bootLoader.initialRamdiskURL = URL(fileURLWithPath: initrdPath)
    }
    bootLoader.commandLine = spec.kernelCmdline
    cfg.bootLoader = bootLoader

    // 3-layer block layout (+ optional RO dm-verity sidecars) in exact spec order:
    // /dev/vda = layer1_base (RO), /dev/vdb = layer2_agents (RO), /dev/vdc = layer3_home (RW).
    var storageDevices: [VZStorageDeviceConfiguration] = []
    storageDevices.reserveCapacity(spec.blockDevices.count)
    for dev in spec.blockDevices {
        let attachment = try VZDiskImageStorageDeviceAttachment(
            url: URL(fileURLWithPath: dev.path),
            readOnly: dev.readOnly
        )
        let blockCfg = VZVirtioBlockDeviceConfiguration(attachment: attachment)
        let candidateId = String(dev.tag.prefix(20))
        if !candidateId.isEmpty,
           (try? VZVirtioBlockDeviceConfiguration.validateBlockDeviceIdentifier(candidateId)) != nil {
            blockCfg.blockDeviceIdentifier = candidateId
        }
        storageDevices.append(blockCfg)
    }
    cfg.storageDevices = storageDevices

    // Dynamic memory reclamation via virtio traditional memory balloon.
    if spec.balloonEnabled {
        cfg.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]
    } else {
        cfg.memoryBalloonDevices = []
    }

    // Host <-> Guest multiplexed byte transport via virtio-vsock.
    cfg.socketDevices = [VZVirtioSocketDeviceConfiguration()]

    // Serial console (hvc0) attached to host logger pipe.
    let serialCfg = VZVirtioConsoleDeviceSerialPortConfiguration()
    serialCfg.attachment = consoleLogger.makeAttachment()
    cfg.serialPorts = [serialCfg]

    // FAIL-CLOSED SECURITY INVARIANT: ZERO host directory shares, ZERO host NICs.
    cfg.directorySharingDevices = []
    cfg.networkDevices = []

    guard !spec.virtiofsEnabled && cfg.directorySharingDevices.isEmpty else {
        throw VmSpecError.forbiddenDevice(
            "directorySharingDevices must remain strictly empty"
        )
    }
    guard !spec.virtioNetEnabled && cfg.networkDevices.isEmpty else {
        throw VmSpecError.forbiddenDevice(
            "networkDevices must remain strictly empty"
        )
    }

    try cfg.validate()
    return (cfg, requestedMemBytes)
}

// MARK: - Entrypoint

private var retainedRuntime: VmRuntime?

switch parseCliArguments(CommandLine.arguments) {
case .failure(let error):
    fputs("berth-vz: \(error)\n", stderr)
    exit(2)

case .success(.help):
    printUsage()
    exit(0)

case .success(.version):
    print("berth-vz \(kBerthVzHelperVersion) (schema_version=\(kBerthVzSchemaVersion))")
    exit(0)

case .success(.probe):
    exit(runProbe())

case .success(.run(let specPath, let consoleLogOverride, let controlSockOverride, let shutdownGraceSecs)):
    #if !arch(arm64)
    _ = (specPath, consoleLogOverride, controlSockOverride, shutdownGraceSecs)
    fputs("berth-vz: requires Apple Silicon macOS (aarch64-apple-darwin)\n", stderr)
    exit(1)
    #else
    guard VZVirtualMachine.isSupported else {
        fputs("berth-vz: Apple Virtualization.framework is not supported on this host\n", stderr)
        exit(1)
    }

    let spec: AppleVzLaunchSpec
    do {
        spec = try AppleVzLaunchSpec.load(fromFile: specPath)
        try spec.validate(checkFilesExist: true)
    } catch {
        fputs("berth-vz: \(error)\n", stderr)
        exit(1)
    }

    let effectiveConsoleLog = consoleLogOverride ?? spec.consoleLogPath
    let effectiveControlSock = controlSockOverride ?? spec.controlUdsPath
    if effectiveControlSock == spec.vsockUdsPath {
        fputs("berth-vz: --control-sock must be distinct from vsock_uds_path\n", stderr)
        exit(1)
    }
    let consoleLogger = SerialConsoleLogger(logPath: effectiveConsoleLog)

    let cfg: VZVirtualMachineConfiguration
    let configuredMemoryBytes: UInt64
    do {
        (cfg, configuredMemoryBytes) = try buildVmConfiguration(
            spec: spec,
            consoleLogger: consoleLogger
        )
    } catch {
        fputs("berth-vz: VM configuration failed: \(error)\n", stderr)
        exit(1)
    }

    let vmQueue = DispatchQueue(label: "dev.berth.vz.vm", qos: .userInitiated)
    let vm = VZVirtualMachine(configuration: cfg, queue: vmQueue)
    let lifecycle = VmLifecycleDelegate()
    vmQueue.sync {
        vm.delegate = lifecycle
    }

    let runtime = VmRuntime(
        spec: spec,
        vm: vm,
        vmQueue: vmQueue,
        lifecycleDelegate: lifecycle,
        consoleLogger: consoleLogger,
        controlSockPath: effectiveControlSock,
        shutdownGraceSecs: shutdownGraceSecs,
        configuredMemoryBytes: configuredMemoryBytes
    )
    retainedRuntime = runtime
    runtime.start()

    dispatchMain()
    #endif
}
