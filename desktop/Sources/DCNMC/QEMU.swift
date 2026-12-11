import Darwin
import DesktopCore
import Foundation

/// Private, POSIX Unix-socket transport. The provider sends fixed QMP commands.
private final class QMPConnection {
    private let socket: Int32
    private var buffer = Data()
    private var sequence = 0

    init(_ path: String) throws {
        var address = sockaddr_un()
        let bytes = path.utf8CString
        guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else {
            throw HostError("The QEMU control socket path is too long.")
        }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { target in
            for (index, value) in bytes.enumerated() { target[index] = UInt8(bitPattern: value) }
        }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw HostError("Could not create the QEMU control socket.") }
        var timeout = timeval(tv_sec: 2, tv_usec: 0)
        var enabled: Int32 = 1
        for option in [SO_RCVTIMEO, SO_SNDTIMEO] {
            setsockopt(fd, SOL_SOCKET, option, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
        }
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout.size(ofValue: enabled)))
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connected == 0 else {
            let reason = POSIXErrorCode(rawValue: errno) ?? .EIO
            Darwin.close(fd)
            throw POSIXError(reason)
        }
        socket = fd
        if try read()["QMP"] == nil { throw HostError("QEMU did not send its management greeting.") }
        _ = try command("qmp_capabilities")
    }

    deinit { Darwin.close(socket) }

    func command(_ name: String, arguments: [String: String]? = nil) throws -> Any {
        sequence += 1
        var message: [String: Any] = ["execute": name, "id": sequence]
        if let arguments { message["arguments"] = arguments }
        var data = try JSONSerialization.data(withJSONObject: message)
        data.append(10)
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let written = Darwin.send(socket, bytes.baseAddress! + offset, bytes.count - offset, 0)
                if written < 0 && errno == EINTR { continue }
                guard written > 0 else { throw HostError("QEMU stopped reading control requests.") }
                offset += written
            }
        }
        for _ in 0..<32 {
            let reply = try read()
            if reply["event"] != nil { continue }
            guard reply["id"] as? Int == sequence else { break }
            if let error = reply["error"] as? [String: Any], let detail = error["desc"] as? String {
                throw HostError("QEMU rejected \(name). \(detail.prefix(240))")
            }
            if let result = reply["return"] { return result }
            break
        }
        throw HostError("QEMU returned an unexpected control response.")
    }

    private func read() throws -> [String: Any] {
        var bytes = [UInt8](repeating: 0, count: 4096)
        let deadline = ContinuousClock.now + .seconds(3)
        while buffer.count < 65_536 && ContinuousClock.now < deadline {
            if let newline = buffer.firstIndex(of: 10) {
                let data = Data(buffer[..<newline])
                buffer.removeSubrange(...newline)
                guard let reply = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    throw HostError("QEMU returned an invalid control response.")
                }
                return reply
            }
            let count = Darwin.recv(socket, &bytes, bytes.count, 0)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { break }
            buffer.append(contentsOf: bytes.prefix(count))
        }
        throw HostError("The QEMU control response timed out or exceeded its size limit.")
    }
}

struct QEMUAppliance {
    private let directory: URL
    private let name: String
    private let executable: URL
    private let firmware: URL
    private let state: URL

    init(directory: URL, runtime: URL) throws {
        self.directory = directory.resolvingSymlinksInPath()
        let config = try readQEMUApplianceReceipt(self.directory)
        // Copying a manifest must not authorize control of its original instance.
        let fingerprint = self.directory.path.utf8.reduce(UInt64(14695981039346656037)) {
            ($0 ^ UInt64($1)) &* 1099511628211
        }
        name = "dcnmc-\(config.id.uuidString.lowercased())-\(String(fingerprint, radix: 16))"
        executable = runtime.appendingPathComponent("bin/qemu-system-aarch64")
        firmware = runtime.appendingPathComponent("share/qemu/edk2-aarch64-code.fd")
        guard FileManager.default.isExecutableFile(atPath: executable.path),
              FileManager.default.isReadableFile(atPath: firmware.path) else {
            throw HostError("The QEMU runtime or ARM64 firmware is missing from this build.")
        }
        let base = URL(fileURLWithPath: "/private/tmp/dcnmc-qemu-\(getuid())", isDirectory: true)
        try Self.privateDirectory(base)
        state = base.appendingPathComponent(String(config.id.uuidString.prefix(13)) + "-" + String(fingerprint, radix: 16))
        try Self.privateDirectory(state)
    }

    private static func privateDirectory(_ path: URL) throws {
        if mkdir(path.path, 0o700) != 0 && errno != EEXIST {
            throw HostError("Could not create the private QEMU control directory.")
        }
        var info = stat()
        guard lstat(path.path, &info) == 0, info.st_uid == getuid(),
              info.st_mode & S_IFMT == S_IFDIR, info.st_mode & 0o077 == 0 else {
            throw HostError("The QEMU control directory is not private to this Mac account.")
        }
    }

    private static func file(_ directory: URL, _ name: String) throws -> URL {
        let url = directory.appendingPathComponent(name)
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true else {
            throw HostError("Expected a regular QEMU appliance file named \(name).")
        }
        return url
    }

    private var control: URL { state.appendingPathComponent("qmp") }
    private var pidFile: URL { state.appendingPathComponent("pid") }
    var lanSocket: URL { state.appendingPathComponent("lan") }

    /// Serialize start/stop across independent desktop processes.
    private func lock() throws -> Int32 {
        let fd = Darwin.open(state.appendingPathComponent("lock").path,
                             O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw HostError("Could not open the QEMU appliance lock.") }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            Darwin.close(fd)
            throw HostError("Another window is changing the QEMU appliance state.")
        }
        return fd
    }

    private func ownedConnection() throws -> QMPConnection {
        let connection = try QMPConnection(control.path)
        guard let identity = try connection.command("query-name") as? [String: Any],
              identity["name"] as? String == name else {
            throw HostError("The QEMU control socket belongs to a different appliance.")
        }
        return connection
    }

    private func vmPID() throws -> Int32? {
        guard FileManager.default.fileExists(atPath: pidFile.path) else { return nil }
        let data = try Data(contentsOf: Self.file(state, "pid"))
        guard data.count <= 32, let pid = Int32(String(decoding: data, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)), pid > 1 else {
            throw HostError("The recorded QEMU process identifier is invalid.")
        }
        return pid
    }

    private func processExists(_ pid: Int32?) -> Bool {
        guard let pid else { return false }
        return kill(pid, 0) == 0 || errno != ESRCH
    }

    func start() async throws {
        let fd = try lock()
        defer { Darwin.close(fd) }
        do {
            _ = try ownedConnection()
            return
        } catch let error as POSIXError where error.code == .ENOENT || error.code == .ECONNREFUSED {
            // The endpoint is absent or left over without an accepting process.
        }
        guard try !processExists(vmPID()) else {
            throw HostError("A process still owns the recorded QEMU PID. Check the appliance before retrying.")
        }
        // A leftover socket is removed only after the recorded process is gone.
        for endpoint in [control, lanSocket] {
            var info = stat()
            if lstat(endpoint.path, &info) == 0 {
                guard info.st_mode & S_IFMT == S_IFSOCK, unlink(endpoint.path) == 0 else {
                    throw HostError("The QEMU socket path is occupied by an unexpected file.")
                }
            }
        }
        let disk = try Self.file(directory, "gateway.qcow2")
        let vars = try Self.file(directory, "vars.fd")
        let seed = try Self.file(directory, "seed.iso")
        let console = state.appendingPathComponent("console.log")
        // QEMU's comma-separated option format uses doubled commas to escape a path.
        func path(_ url: URL) -> String { url.path.replacingOccurrences(of: ",", with: ",,") }
        let args = [
            "-name", name, "-machine", "virt,accel=hvf", "-cpu", "host", "-smp", "2", "-m", "2048",
            "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "none",
            "-L", firmware.deletingLastPathComponent().path,
            "-daemonize", "-pidfile", pidFile.path, "-qmp", "unix:\(control.path),server=on,wait=off",
            "-drive", "if=pflash,format=raw,readonly=on,file=\(path(firmware))",
            "-drive", "if=pflash,format=raw,file=\(path(vars))",
            "-drive", "if=none,format=qcow2,id=root,file=\(path(disk))",
            "-device", "virtio-blk-pci,drive=root",
            "-drive", "if=none,format=raw,readonly=on,id=seed,file=\(path(seed))",
            "-device", "virtio-blk-pci,drive=seed",
            "-device", "virtio-serial-pci", "-device", "virtconsole,chardev=console",
            "-chardev", "file,id=console,path=\(console.path)",
            "-netdev", "user,id=wan,hostfwd=tcp:127.0.0.1:0-10.0.2.15:4040",
            "-device", "virtio-net-pci,netdev=wan,mac=02:dc:4e:00:00:01,romfile=",
            "-netdev", "stream,id=lan,server=on,addr.type=unix,addr.path=\(lanSocket.path)",
            "-device", "virtio-net-pci,netdev=lan,mac=02:dc:4e:00:00:02,romfile="
        ]
        _ = try await CommandRunner.run(executable.path, args, timeout: 20).checked("QEMU could not start the appliance")
        _ = try ownedConnection()
    }

    func dashboard() async throws -> URL? {
        // Avoid blocking the UI on a stale socket after sleep.
        try await Task.detached {
            var info = stat()
            if lstat(control.path, &info) != 0 && errno == ENOENT { return nil }
            let connection = try ownedConnection()
            guard let status = try connection.command("query-status") as? [String: Any],
                  status["running"] as? Bool == true else {
                throw HostError("QEMU is present, but the guest is not running.")
            }
            guard let forwards = try connection.command("human-monitor-command",
                    arguments: ["command-line": "info usernet"]) as? String,
                  let port = qemuManagementPort(forwards) else {
                throw HostError("QEMU did not report one private management forwarding port.")
            }
            return URL(string: "http://127.0.0.1:\(port)")
        }.value
    }

    func stop() async throws {
        try await Task.detached {
            let fd = try lock()
            defer { Darwin.close(fd) }
            let pid = try vmPID()
            if !processExists(pid) {
                // Refuse to consider an answering, differently owned socket stopped.
                if let _ = try? QMPConnection(control.path) {
                    throw HostError("QEMU is answering without a matching process record.")
                }
                return
            }
            let connection = try ownedConnection()
            _ = try connection.command("system_powerdown")
            let deadline = ContinuousClock.now + .seconds(30)
            while processExists(pid) && ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(250))
            }
            guard !processExists(pid) else {
                throw HostError("Ubuntu did not complete shutdown. The QEMU appliance is still running.")
            }
        }.value
    }
}
