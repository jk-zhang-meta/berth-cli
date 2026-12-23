import Darwin
import Dispatch
import Foundation
import Virtualization

public enum VsockBridgeError: Error, CustomStringConvertible {
    case socketPathTooLong(path: String, maxLen: Int)
    case existingNonSocketPath(path: String)
    case syscallFailed(op: String, path: String, errnoCode: Int32)

    public var description: String {
        switch self {
        case .socketPathTooLong(let path, let maxLen):
            return "Unix socket path exceeds \(maxLen) bytes: '\(path)'"
        case .existingNonSocketPath(let path):
            return "refusing to overwrite existing non-socket path: '\(path)'"
        case .syscallFailed(let op, let path, let code):
            let msg = String(cString: strerror(code))
            return "\(op) failed for '\(path)': \(msg) (errno=\(code))"
        }
    }
}

/// Shared POSIX helpers for private `0600` Unix domain sockets on Darwin.
enum UnixSocketSupport {
    private static let umaskLock = NSLock()

    /// Creates, binds, restricts to `0600`, and starts listening on a private UDS.
    ///
    /// When a sibling temporary path fits within Darwin's 104-byte `sun_path`,
    /// binds + `chmod 0600` + `listen` on the temp path and atomically `rename`s
    /// it into place so `AppleVzBackend::ensure_vm` never observes a bound-but-not-yet-listening
    /// or overly permissive socket inode.
    static func bindListeningSocket0600(at path: String, backlog: Int32 = 64) throws -> Int32 {
        let url = URL(fileURLWithPath: path)
        let parentDir = url.deletingLastPathComponent().path
        if !parentDir.isEmpty {
            try FileManager.default.createDirectory(
                atPath: parentDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }

        // Refuse to unlink anything other than a stale Unix domain socket.
        var existingStat = Darwin.stat()
        if Darwin.lstat(path, &existingStat) == 0 {
            if (existingStat.st_mode & S_IFMT) == S_IFSOCK {
                _ = Darwin.unlink(path)
            } else {
                throw VsockBridgeError.existingNonSocketPath(path: path)
            }
        }

        let probeAddr = sockaddr_un()
        let maxSunPath = MemoryLayout.size(ofValue: probeAddr.sun_path)
        let finalBytes = Array(path.utf8CString)
        guard finalBytes.count <= maxSunPath else {
            throw VsockBridgeError.socketPathTooLong(path: path, maxLen: maxSunPath - 1)
        }

        let tmpCandidate = url
            .deletingLastPathComponent()
            .appendingPathComponent(".\(url.lastPathComponent).\(getpid()).tmp")
            .path
        let useAtomicRename = tmpCandidate.utf8CString.count <= maxSunPath
        let bindPath = useAtomicRename ? tmpCandidate : path

        if useAtomicRename {
            _ = Darwin.unlink(bindPath)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw VsockBridgeError.syscallFailed(op: "socket", path: path, errnoCode: errno)
        }

        configureFd(fd)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bindBytes = Array(bindPath.utf8CString)
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            for idx in 0..<bindBytes.count {
                rawBuf[idx] = UInt8(bitPattern: bindBytes[idx])
            }
        }

        // Enforce 0600 from inode creation via scoped umask(0177) + explicit chmod(0600).
        umaskLock.lock()
        let prevUmask = Darwin.umask(mode_t(0o177))
        let bindRc: Int32 = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.bind(fd, saPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        let bindErrno = errno
        _ = Darwin.umask(prevUmask)
        umaskLock.unlock()

        guard bindRc == 0 else {
            Darwin.close(fd)
            if useAtomicRename { _ = Darwin.unlink(bindPath) }
            throw VsockBridgeError.syscallFailed(op: "bind", path: bindPath, errnoCode: bindErrno)
        }

        guard Darwin.chmod(bindPath, mode_t(0o600)) == 0 else {
            let err = errno
            Darwin.close(fd)
            _ = Darwin.unlink(bindPath)
            throw VsockBridgeError.syscallFailed(op: "chmod(0600)", path: bindPath, errnoCode: err)
        }

        guard Darwin.listen(fd, backlog) == 0 else {
            let err = errno
            Darwin.close(fd)
            _ = Darwin.unlink(bindPath)
            throw VsockBridgeError.syscallFailed(op: "listen", path: bindPath, errnoCode: err)
        }

        if useAtomicRename {
            guard Darwin.rename(bindPath, path) == 0 else {
                let err = errno
                Darwin.close(fd)
                _ = Darwin.unlink(bindPath)
                throw VsockBridgeError.syscallFailed(op: "rename", path: path, errnoCode: err)
            }
        }

        return fd
    }

    static func configureFd(_ fd: Int32) {
        _ = Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC)
        var one: Int32 = 1
        _ = Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &one,
            socklen_t(MemoryLayout<Int32>.size)
        )
    }

    static func isPeerDisconnected(_ fd: Int32) -> Bool {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let rc = Darwin.poll(&pfd, 1, 0)
        if rc < 0 {
            return errno != EINTR
        }
        if (pfd.revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
            // Check whether readable buffered bytes remain before declaring disconnect.
            var peekByte: UInt8 = 0
            let peeked = Darwin.recv(fd, &peekByte, 1, MSG_PEEK | MSG_DONTWAIT)
            return peeked == 0 || (peeked < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
        }
        return false
    }

    static func waitForFd(_ fd: Int32, events: Int16, timeoutMs: Int32 = 500) -> Int32 {
        var pfd = pollfd(fd: fd, events: events, revents: 0)
        while true {
            let rc = Darwin.poll(&pfd, 1, timeoutMs)
            if rc < 0 && errno == EINTR { continue }
            return rc
        }
    }

    static func writeAll(
        fd: Int32,
        buffer: [UInt8],
        count: Int,
        isStopped: () -> Bool
    ) -> Bool {
        return buffer.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return true }
            var offset = 0
            while offset < count {
                if isStopped() { return false }
                let written = Darwin.write(fd, base.advanced(by: offset), count - offset)
                if written > 0 {
                    offset += written
                } else if written < 0 {
                    let err = errno
                    if err == EINTR { continue }
                    if err == EAGAIN || err == EWOULDBLOCK {
                        _ = waitForFd(fd, events: Int16(POLLOUT))
                        continue
                    }
                    return false
                } else {
                    return false
                }
            }
            return true
        }
    }
}

/// Retains a single bridged host-UDS <-> guest-AF_VSOCK byte stream so ARC never
/// drops `VZVirtioSocketConnection` while its `fileDescriptor` is actively pumped.
private final class ActiveBridgeSession: Hashable {
    let id: UInt64
    let clientFd: Int32
    let vsockConn: VZVirtioSocketConnection
    private let lock = NSLock()
    private var clientClosed = false
    private var vsockClosed = false

    init(id: UInt64, clientFd: Int32, vsockConn: VZVirtioSocketConnection) {
        self.id = id
        self.clientFd = clientFd
        self.vsockConn = vsockConn
    }

    static func == (lhs: ActiveBridgeSession, rhs: ActiveBridgeSession) -> Bool {
        lhs.id == rhs.id
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }

    /// Wakes blocked read/write threads during VM shutdown without racing fd reuse.
    func abortIO() {
        lock.lock()
        let cClosed = clientClosed
        let vClosed = vsockClosed
        lock.unlock()

        if !cClosed {
            _ = Darwin.shutdown(clientFd, SHUT_RDWR)
        }
        if !vClosed {
            _ = Darwin.shutdown(vsockConn.fileDescriptor, SHUT_RDWR)
        }
    }

    func closeAll() {
        lock.lock()
        let closeClient = !clientClosed
        clientClosed = true
        let closeVsock = !vsockClosed
        vsockClosed = true
        lock.unlock()

        if closeVsock {
            vsockConn.close()
        }
        if closeClient {
            Darwin.close(clientFd)
        }
    }
}

/// Thread-safe rendezvous between a bounded `connectGuestWithRetry` wait and
/// `VZVirtioSocketDevice.connect(toPort:)` completion on `vmQueue`.
/// If the caller times out before the completion fires, any late
/// `VZVirtioSocketConnection` is immediately closed instead of leaked.
private final class PendingConnectAttempt {
    private let lock = NSLock()
    private var timedOut = false
    private var result: Result<VZVirtioSocketConnection, Error>?
    private let sem = DispatchSemaphore(value: 0)

    func isTimedOut() -> Bool {
        lock.lock()
        let v = timedOut
        lock.unlock()
        return v
    }

    func complete(_ res: Result<VZVirtioSocketConnection, Error>) {
        var lateConnToClose: VZVirtioSocketConnection?
        lock.lock()
        if timedOut {
            if case .success(let conn) = res {
                lateConnToClose = conn
            }
        } else {
            result = res
        }
        lock.unlock()

        if let conn = lateConnToClose {
            conn.close()
        } else {
            sem.signal()
        }
    }

    func cancelWithoutResult() {
        sem.signal()
    }

    func wait(timeout: DispatchTime) -> Result<VZVirtioSocketConnection, Error>? {
        let waitRes = sem.wait(timeout: timeout)
        lock.lock()
        if waitRes == .timedOut {
            timedOut = true
            let raced = result
            result = nil
            lock.unlock()
            if case .success(let conn) = raced {
                conn.close()
            }
            return nil
        }
        let out = result
        result = nil
        lock.unlock()
        return out
    }
}

/// Thread-safe bounded wait box for `vmQueue` balloon queries/updates.
private final class PendingBalloonResult {
    private let lock = NSLock()
    private var value: UInt64?
    private let sem = DispatchSemaphore(value: 0)

    func complete(_ val: UInt64?) {
        lock.lock()
        value = val
        lock.unlock()
        sem.signal()
    }

    func wait(timeout: DispatchTime) -> UInt64? {
        guard sem.wait(timeout: timeout) == .success else {
            return nil
        }
        lock.lock()
        let out = value
        lock.unlock()
        return out
    }
}

/// Bridges a private `0600` host Unix domain socket directly to a guest `AF_VSOCK`
/// port via `VZVirtioSocketDevice.connect(toPort:)` with zero protocol framing
/// overhead, allowing Rust `AppleVzBackend::open_transport` to run
/// `berth_protocol::StreamMux::new_client` directly over the host UDS.
public final class VsockBridge {
    private let udsPath: String
    private let vsockPort: UInt32
    private let vmQueue: DispatchQueue
    private let socketDevice: VZVirtioSocketDevice
    private let connectRetryWindowSec: TimeInterval

    private let stateLock = NSLock()
    private var listenFd: Int32 = -1
    private var stopped: Bool = false
    private var nextSessionId: UInt64 = 1
    private var activeSessions: Set<ActiveBridgeSession> = []

    private let acceptQueue = DispatchQueue(label: "dev.berth.vz.vsock.accept", qos: .userInitiated)

    public init(
        udsPath: String,
        vsockPort: UInt32,
        vmQueue: DispatchQueue,
        socketDevice: VZVirtioSocketDevice,
        connectRetryWindowSec: TimeInterval = 15.0
    ) {
        self.udsPath = udsPath
        self.vsockPort = vsockPort
        self.vmQueue = vmQueue
        self.socketDevice = socketDevice
        self.connectRetryWindowSec = connectRetryWindowSec
    }

    public func start() throws {
        let fd = try UnixSocketSupport.bindListeningSocket0600(at: udsPath)
        stateLock.lock()
        listenFd = fd
        stopped = false
        stateLock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFd: fd)
        }
    }

    public func stop() {
        stateLock.lock()
        if stopped {
            stateLock.unlock()
            return
        }
        stopped = true
        let fd = listenFd
        listenFd = -1
        let sessions = activeSessions
        stateLock.unlock()

        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        _ = Darwin.unlink(udsPath)

        for session in sessions {
            session.abortIO()
        }
    }

    private func isStopped() -> Bool {
        stateLock.lock()
        let s = stopped
        stateLock.unlock()
        return s
    }

    private func acceptLoop(listenFd: Int32) {
        while !isStopped() {
            let clientFd = Darwin.accept(listenFd, nil, nil)
            if clientFd < 0 {
                let err = errno
                if err == EINTR { continue }
                if isStopped() || err == EBADF || err == EINVAL { break }
                Thread.sleep(forTimeInterval: 0.02)
                continue
            }

            UnixSocketSupport.configureFd(clientFd)
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handleClient(clientFd: clientFd)
            }
        }
    }

    /// Connects to the guest `AF_VSOCK` listener on `vmQueue`, retrying briefly
    /// while Linux PID 1 (`berth-guestd`) finishes early boot and binds `vsockPort`.
    private func connectGuestWithRetry(clientFd: Int32) -> VZVirtioSocketConnection? {
        let deadline = Date().addingTimeInterval(connectRetryWindowSec)
        var backoffSec: TimeInterval = 0.025
        var lastError: String = "unknown error"

        while !isStopped() {
            if UnixSocketSupport.isPeerDisconnected(clientFd) {
                return nil
            }

            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                fputs(
                    "berth-vz: failed to connect to guest AF_VSOCK port \(vsockPort): \(lastError)\n",
                    stderr
                )
                return nil
            }

            let attempt = PendingConnectAttempt()
            vmQueue.async { [weak self] in
                guard let self = self, !self.isStopped(), !attempt.isTimedOut() else {
                    attempt.cancelWithoutResult()
                    return
                }
                self.socketDevice.connect(toPort: self.vsockPort) { result in
                    attempt.complete(result)
                }
            }

            if let result = attempt.wait(timeout: .now() + remaining) {
                switch result {
                case .success(let conn):
                    return conn
                case .failure(let err):
                    lastError = err.localizedDescription
                }
            } else if attempt.isTimedOut() {
                lastError = "timed out after \(connectRetryWindowSec)s waiting for guest AF_VSOCK connect"
            }

            let remainingAfterAttempt = deadline.timeIntervalSinceNow
            if remainingAfterAttempt <= 0 || isStopped() {
                fputs(
                    "berth-vz: failed to connect to guest AF_VSOCK port \(vsockPort): \(lastError)\n",
                    stderr
                )
                return nil
            }

            Thread.sleep(forTimeInterval: min(backoffSec, remainingAfterAttempt))
            backoffSec = min(backoffSec * 1.5, 0.2)
        }
        return nil
    }

    private func handleClient(clientFd: Int32) {
        guard let vsockConn = connectGuestWithRetry(clientFd: clientFd) else {
            Darwin.close(clientFd)
            return
        }

        let vsockFd = vsockConn.fileDescriptor
        UnixSocketSupport.configureFd(vsockFd)

        stateLock.lock()
        if stopped {
            stateLock.unlock()
            vsockConn.close()
            Darwin.close(clientFd)
            return
        }
        let sid = nextSessionId
        nextSessionId += 1
        let session = ActiveBridgeSession(id: sid, clientFd: clientFd, vsockConn: vsockConn)
        activeSessions.insert(session)
        stateLock.unlock()

        defer {
            session.closeAll()
            stateLock.lock()
            activeSessions.remove(session)
            stateLock.unlock()
        }

        let group = DispatchGroup()

        // Host UDS -> Guest AF_VSOCK
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            defer {
                _ = Darwin.shutdown(vsockFd, SHUT_WR)
                group.leave()
            }
            self?.pump(from: clientFd, to: vsockFd)
        }

        // Guest AF_VSOCK -> Host UDS
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            defer {
                _ = Darwin.shutdown(clientFd, SHUT_WR)
                group.leave()
            }
            self?.pump(from: vsockFd, to: clientFd)
        }

        group.wait()
    }

    private func pump(from srcFd: Int32, to dstFd: Int32) {
        var buf = [UInt8](repeating: 0, count: 65536)
        while !isStopped() {
            let n = Darwin.read(srcFd, &buf, buf.count)
            if n > 0 {
                if !UnixSocketSupport.writeAll(fd: dstFd, buffer: buf, count: n, isStopped: isStopped) {
                    return
                }
            } else if n == 0 {
                return
            } else {
                let err = errno
                if err == EINTR { continue }
                if err == EAGAIN || err == EWOULDBLOCK {
                    _ = UnixSocketSupport.waitForFd(srcFd, events: Int16(POLLIN))
                    continue
                }
                return
            }
        }
    }
}

/// Optional `0600` control socket exposing dynamic `VZVirtioTraditionalMemoryBalloonDevice`
/// target RAM updates (`configure_memory`) and live balloon telemetry.
public final class MemoryControlServer {
    private struct Request: Decodable {
        let op: String?
        let targetMemoryMib: UInt64?
        let reclaimTargetMib: UInt64?

        enum CodingKeys: String, CodingKey {
            case op = "op"
            case targetMemoryMib = "target_memory_mib"
            case reclaimTargetMib = "reclaim_target_mib"
        }
    }

    private struct Response: Encodable {
        let ok: Bool
        let targetMemoryBytes: UInt64?
        let configuredMemoryBytes: UInt64?
        let balloonEnabled: Bool
        let error: String?

        enum CodingKeys: String, CodingKey {
            case ok = "ok"
            case targetMemoryBytes = "target_memory_bytes"
            case configuredMemoryBytes = "configured_memory_bytes"
            case balloonEnabled = "balloon_enabled"
            case error = "error"
        }
    }

    private let udsPath: String
    private let vm: VZVirtualMachine
    private let vmQueue: DispatchQueue
    private let configuredMemoryBytes: UInt64
    private let balloonEnabled: Bool

    private let stateLock = NSLock()
    private var listenFd: Int32 = -1
    private var stopped: Bool = false

    private let acceptQueue = DispatchQueue(label: "dev.berth.vz.ctl.accept", qos: .utility)

    public init(
        udsPath: String,
        vm: VZVirtualMachine,
        vmQueue: DispatchQueue,
        configuredMemoryBytes: UInt64,
        balloonEnabled: Bool
    ) {
        self.udsPath = udsPath
        self.vm = vm
        self.vmQueue = vmQueue
        self.configuredMemoryBytes = configuredMemoryBytes
        self.balloonEnabled = balloonEnabled
    }

    public func start() throws {
        let fd = try UnixSocketSupport.bindListeningSocket0600(at: udsPath, backlog: 16)
        stateLock.lock()
        listenFd = fd
        stopped = false
        stateLock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFd: fd)
        }
    }

    public func stop() {
        stateLock.lock()
        if stopped {
            stateLock.unlock()
            return
        }
        stopped = true
        let fd = listenFd
        listenFd = -1
        stateLock.unlock()

        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        _ = Darwin.unlink(udsPath)
    }

    private func isStopped() -> Bool {
        stateLock.lock()
        let s = stopped
        stateLock.unlock()
        return s
    }

    private func acceptLoop(listenFd: Int32) {
        while !isStopped() {
            let clientFd = Darwin.accept(listenFd, nil, nil)
            if clientFd < 0 {
                let err = errno
                if err == EINTR { continue }
                if isStopped() || err == EBADF || err == EINVAL { break }
                continue
            }
            UnixSocketSupport.configureFd(clientFd)
            DispatchQueue.global(qos: .utility).async { [weak self] in
                self?.serveControlClient(fd: clientFd)
            }
        }
    }

    private func serveControlClient(fd: Int32) {
        defer { Darwin.close(fd) }
        var lineData = Data()
        var chunk = [UInt8](repeating: 0, count: 1024)
        let maxReqBytes = 16 * 1024
        let readDeadline = Date().addingTimeInterval(5.0)

        while lineData.count < maxReqBytes && !isStopped() {
            let remainingMs = Int32(min(500.0, max(0.0, readDeadline.timeIntervalSinceNow * 1000.0)))
            if remainingMs <= 0 {
                break
            }
            let ready = UnixSocketSupport.waitForFd(fd, events: Int16(POLLIN), timeoutMs: remainingMs)
            if ready == 0 {
                continue
            }
            if ready < 0 {
                break
            }
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n > 0 {
                lineData.append(contentsOf: chunk[0..<n])
                if let nlIndex = lineData.firstIndex(of: 0x0a) {
                    lineData = lineData.prefix(upTo: nlIndex)
                    break
                }
            } else if n < 0 && errno == EINTR {
                continue
            } else {
                break
            }
        }

        let response = processControlRequest(lineData)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        if var payload = try? encoder.encode(response) {
            payload.append(0x0a)
            _ = UnixSocketSupport.writeAll(
                fd: fd,
                buffer: Array(payload),
                count: payload.count,
                isStopped: isStopped
            )
        }
    }

    private func processControlRequest(_ raw: Data) -> Response {
        guard let req = try? JSONDecoder().decode(Request.self, from: raw) else {
            return Response(
                ok: false,
                targetMemoryBytes: nil,
                configuredMemoryBytes: configuredMemoryBytes,
                balloonEnabled: balloonEnabled,
                error: "invalid JSON request"
            )
        }

        let op = req.op ?? "configure_memory"
        if op == "status" {
            let currentTarget = readBalloonTargetBytes()
            return Response(
                ok: true,
                targetMemoryBytes: currentTarget ?? configuredMemoryBytes,
                configuredMemoryBytes: configuredMemoryBytes,
                balloonEnabled: balloonEnabled,
                error: nil
            )
        }

        guard op == "configure_memory" || op == "set_target_memory" || op == "reclaim" else {
            return Response(
                ok: false,
                targetMemoryBytes: nil,
                configuredMemoryBytes: configuredMemoryBytes,
                balloonEnabled: balloonEnabled,
                error: "unsupported control op '\(op)'"
            )
        }

        guard balloonEnabled else {
            return Response(
                ok: false,
                targetMemoryBytes: nil,
                configuredMemoryBytes: configuredMemoryBytes,
                balloonEnabled: false,
                error: "memory balloon device is disabled for this VM"
            )
        }

        let minAllowed = VZVirtualMachineConfiguration.minimumAllowedMemorySize
        let desiredBytes: UInt64
        if let targetMib = req.targetMemoryMib {
            let (bytes, overflow) = targetMib.multipliedReportingOverflow(by: 1024 * 1024)
            guard !overflow else {
                return Response(
                    ok: false,
                    targetMemoryBytes: nil,
                    configuredMemoryBytes: configuredMemoryBytes,
                    balloonEnabled: true,
                    error: "target_memory_mib overflows UInt64"
                )
            }
            desiredBytes = bytes
        } else if let reclaimMib = req.reclaimTargetMib {
            let (reclaimBytes, overflow) = reclaimMib.multipliedReportingOverflow(by: 1024 * 1024)
            guard !overflow, reclaimBytes < configuredMemoryBytes else {
                return Response(
                    ok: false,
                    targetMemoryBytes: nil,
                    configuredMemoryBytes: configuredMemoryBytes,
                    balloonEnabled: true,
                    error: "reclaim_target_mib must be strictly less than configured memory"
                )
            }
            desiredBytes = configuredMemoryBytes - reclaimBytes
        } else {
            return Response(
                ok: false,
                targetMemoryBytes: nil,
                configuredMemoryBytes: configuredMemoryBytes,
                balloonEnabled: true,
                error: "either target_memory_mib or reclaim_target_mib is required"
            )
        }

        guard desiredBytes >= minAllowed && desiredBytes <= configuredMemoryBytes else {
            return Response(
                ok: false,
                targetMemoryBytes: nil,
                configuredMemoryBytes: configuredMemoryBytes,
                balloonEnabled: true,
                error: "target memory \(desiredBytes) bytes outside [\(minAllowed), \(configuredMemoryBytes)]"
            )
        }

        let applied = applyBalloonTargetBytes(desiredBytes)
        return Response(
            ok: applied != nil,
            targetMemoryBytes: applied,
            configuredMemoryBytes: configuredMemoryBytes,
            balloonEnabled: true,
            error: applied == nil ? "VZVirtioTraditionalMemoryBalloonDevice not attached" : nil
        )
    }

    private func readBalloonTargetBytes() -> UInt64? {
        let pending = PendingBalloonResult()
        vmQueue.async { [weak self] in
            var out: UInt64?
            if let balloon = self?.vm.memoryBalloonDevices.first as? VZVirtioTraditionalMemoryBalloonDevice {
                out = balloon.targetVirtualMachineMemorySize
            }
            pending.complete(out)
        }
        return pending.wait(timeout: .now() + 5.0)
    }

    private func applyBalloonTargetBytes(_ bytes: UInt64) -> UInt64? {
        let pending = PendingBalloonResult()
        vmQueue.async { [weak self] in
            var out: UInt64?
            if let balloon = self?.vm.memoryBalloonDevices.first as? VZVirtioTraditionalMemoryBalloonDevice {
                balloon.targetVirtualMachineMemorySize = bytes
                out = balloon.targetVirtualMachineMemorySize
            }
            pending.complete(out)
        }
        return pending.wait(timeout: .now() + 5.0)
    }
}
