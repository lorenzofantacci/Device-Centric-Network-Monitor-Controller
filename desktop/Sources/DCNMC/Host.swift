import AppKit
import Darwin
import DesktopCore
import Foundation
import Network
import os

struct HostError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

struct ManagementUnreachable: LocalizedError {
    let address: String
    var errorDescription: String? { "Gateway SSH is unreachable at \(address)." }
}

struct LocalNetworkPermissionRequired: LocalizedError {
    let errorDescription: String? = "Allow DCNMC in System Settings → Privacy & Security → Local Network, then retry."
}

struct CommandResult {
    let status: Int32
    let output: Data
    let error: Data

    var text: String { String(decoding: output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) }
    var detail: String { String(String(decoding: error, as: UTF8.self).prefix(400)).trimmingCharacters(in: .whitespacesAndNewlines) }

    func checked(_ context: String) throws -> Self {
        guard status == 0 else { throw HostError(detail.isEmpty ? "\(context) (exit \(status))." : "\(context). \(detail)") }
        return self
    }
}

enum CommandRunner {
    static func run(_ executable: String, _ arguments: [String], input: Data? = nil, timeout: Double = 12) async throws -> CommandResult {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                continuation.resume(with: Result { try execute(executable, arguments, input: input, timeout: timeout) })
            }
        }
    }

    private static func execute(_ executable: String, _ arguments: [String], input: Data?, timeout: Double) throws -> CommandResult {
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent("dcnmc-command-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            defer { try? FileManager.default.removeItem(at: directory) }
            func file(_ name: String, _ data: Data = Data()) throws -> URL {
                let url = directory.appendingPathComponent(name)
                try data.write(to: url)
                return url
            }
            let stdout = try file("out"), stderr = try file("err")
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = arguments
            process.standardOutput = try FileHandle(forWritingTo: stdout)
            process.standardError = try FileHandle(forWritingTo: stderr)
            process.standardInput = try FileHandle(forReadingFrom: file("in", input ?? Data()))
            let finished = DispatchSemaphore(value: 0)
            process.terminationHandler = { _ in finished.signal() }
            try process.run()
            if finished.wait(timeout: .now() + timeout) == .timedOut {
                if process.isRunning { process.terminate() }
                if finished.wait(timeout: .now() + 0.5) == .timedOut, process.isRunning {
                    Darwin.kill(process.processIdentifier, SIGKILL)
                    process.waitUntilExit()
                }
                throw HostError("\(URL(fileURLWithPath: executable).lastPathComponent) exceeded \(Int(timeout)) seconds.")
            }
            return CommandResult(status: process.terminationStatus,
                                 output: try FileHandle(forReadingFrom: stdout).read(upToCount: 1_048_576) ?? Data(),
                                 error: try FileHandle(forReadingFrom: stderr).read(upToCount: 4_096) ?? Data())
    }
}

struct Preferences {
    private let store = UserDefaults.standard
    var qemuDirectory: String { get { store.string(forKey: "qemuDirectory") ?? "" } nonmutating set { store.set(newValue, forKey: "qemuDirectory") } }
    var qemuStopped: Bool { get { store.bool(forKey: "qemuStopped") } nonmutating set { store.set(newValue, forKey: "qemuStopped") } }
    var vmPath: String { get { store.string(forKey: "gatewayVM") ?? "" } nonmutating set { store.set(newValue, forKey: "gatewayVM") } }
    var alias: String { get { store.string(forKey: "sshAlias") ?? "" } nonmutating set { store.set(newValue, forKey: "sshAlias") } }
    var accessPointAddress: String { get { store.string(forKey: "routerIP") ?? "" } nonmutating set { store.set(newValue, forKey: "routerIP") } }
    var accessPointMAC: String { get { store.string(forKey: "routerMAC") ?? "" } nonmutating set { store.set(newValue, forKey: "routerMAC") } }
    var wifiClientIP: String { get { store.string(forKey: "wifiClientIP") ?? "" } nonmutating set { store.set(newValue, forKey: "wifiClientIP") } }
    var ssid: String { get { store.string(forKey: "routerSSID") ?? "" } nonmutating set { store.set(newValue, forKey: "routerSSID") } }
    var bridge: Bool { get { store.bool(forKey: "routerBridge") } nonmutating set { store.set(newValue, forKey: "routerBridge") } }
    var autoStart: Bool { get { store.object(forKey: "autoStart") as? Bool ?? true } nonmutating set { store.set(newValue, forKey: "autoStart") } }
    var background: Bool { get { store.object(forKey: "backgroundStatus") as? Bool ?? true } nonmutating set { store.set(newValue, forKey: "backgroundStatus") } }
}

var isStandaloneLabBuild: Bool { Bundle.main.bundleIdentifier == "org.dcnmc.desktop.qemu-standalone" }
var isQEMULabBuild: Bool { isStandaloneLabBuild || Bundle.main.bundleIdentifier == "org.dcnmc.desktop.qemu-lab" }

func desktopSupportDirectory() -> URL {
    let app = isStandaloneLabBuild ? "DCNMC Standalone Lab" : isQEMULabBuild ? "DCNMC QEMU Lab" : "DCNMC"
    return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/" + app)
}

struct Adapter: Codable {
    let name: String
    let present: Bool
    let carrier: Bool
    let mac: String
    let address: String
    let usbID: String?
    let usbName: String?
    let serial: String?

    var identity: EthernetIdentity? {
        guard let usbID, !mac.isEmpty else { return nil }
        return EthernetIdentity(usbID: usbID, serial: serial ?? "", mac: mac, label: usbName ?? name)
    }
}

struct AccessPoint: Codable {
    let ip: String
    let name: String
    let http: String?
    let mac: String?
    let expectedMAC: String
    let source: String
    let identityConflict: Bool
    let ethernetSeen: Bool?
    let neighbourState: String?
    var reachable: Bool {
        !identityConflict && mac?.isEmpty == false && (http.flatMap(Int.init).map { (200..<500).contains($0) } ?? false)
    }
}

struct WiFiClient: Codable {
    let ip: String
    let mac: String?
    let deviceID: Int?
    let bidirectional: Bool
}

struct ServiceHealth: Codable {
    struct Classifier: Codable { let backend: String; let version: String?; let healthy: Bool }
    struct Subsystem: Codable { let healthy: Bool; let error: String?; let pending: Int?; let dropped: Int? }
    struct Socket: Codable { let dropped_packets: Int; let offered_packets: Int; let opened_at: Double }
    let ok: Bool
    let capture_state: String?
    let capture_error: String?
    let capture_socket: Socket?
    let classification: Classifier?
    let history: Subsystem?
    let analytics: Subsystem?
    let enforcement_synchronized: Bool?
    let enforcement_error: String?
    let dhcp_active_leases: Int?
    let device_count: Int?
    let active_flow_count: Int?
}

struct Guest: Decodable {
    let hostname: String
    let port: Int
    let macs: Set<String>
    let addresses: Set<String>
    let wan: Adapter
    let lan: Adapter
    let usbAdapters: [Adapter]
    let upstream: String
    let ap: AccessPoint?
    let wifi: WiFiClient?
    let natPackets: Int?
    let flags: [String: Bool]
    let activeLeases: Int
    let health: ServiceHealth?
}

struct HostUSB {
    let identity: String
    let serial: String
    let name: String

    var ethernetIdentity: EthernetIdentity {
        EthernetIdentity(usbID: identity, serial: serial, mac: "", label: name)
    }
}

protocol VMManaging {
    func candidates() -> [VMCandidate]
    func running() async throws -> Set<String>
    func start(_ vm: VMCandidate) async throws
}

struct Fusion: VMManaging {
    let application: URL
    var executable: String { application.appendingPathComponent("Contents/Library/vmrun").path }

    func configuration(_ path: String) -> VMCandidate? {
        let url = URL(fileURLWithPath: path).resolvingSymlinksInPath()
        guard url.pathExtension == "vmx", let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
              values.isRegularFile == true, (values.fileSize ?? Int.max) <= 1_000_000,
              let content = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        var settings: [String: String] = [:]
        for line in content.split(whereSeparator: \.isNewline) {
            let fields = line.split(separator: "=", maxSplits: 1)
            if fields.count == 2 {
                settings[fields[0].trimmingCharacters(in: .whitespaces).lowercased()] =
                    fields[1].trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\""))
            }
        }
        let macs = settings.filter { key, _ in
            key.range(of: #"^ethernet[0-9]+\.(generatedaddress|address)$"#, options: .regularExpression) != nil
        }.values.map { $0.lowercased() }
        return VMCandidate(path: url.path, name: settings["displayname"] ?? url.deletingPathExtension().lastPathComponent, macs: Set(macs))
    }

    func candidates() -> [VMCandidate] {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let roots = ["Virtual Machines.localized", "Documents/Virtual Machines.localized", "Virtual Machines"]
        return roots.flatMap { root -> [VMCandidate] in
            let url = home.appendingPathComponent(root)
            let bundles = (try? FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: nil)) ?? []
            return bundles.filter { $0.pathExtension == "vmwarevm" }.flatMap { bundle in
                let files = (try? FileManager.default.contentsOfDirectory(at: bundle, includingPropertiesForKeys: nil)) ?? []
                return files.filter { $0.pathExtension == "vmx" }.compactMap { configuration($0.path) }
            }
        }
    }

    func running() async throws -> Set<String> {
        let result = try await CommandRunner.run(executable, ["-T", "fusion", "list"]).checked("Could not query VMware Fusion")
        return Set(result.text.split(whereSeparator: \.isNewline).filter { $0.hasPrefix("/") }.map {
            URL(fileURLWithPath: String($0)).resolvingSymlinksInPath().path
        })
    }

    func start(_ vm: VMCandidate) async throws {
        if try await running().contains(vm.path) { return }
        // Start with the console window attached: a headless gateway start
        // leaves no window for Fusion's USB attach controls, which was the
        // root cause of the manual USB reattachment requirement.
        _ = try await CommandRunner.run(executable, ["-T", "fusion", "start", vm.path, "gui"], timeout: 30)
            .checked("Fusion could not start or resume the gateway")
    }

    func guestAddresses(_ paths: Set<String>) async -> [String: String] {
        await withTaskGroup(of: (String, String?).self) { tasks in
            for path in paths.prefix(12) {
                tasks.addTask {
                    let address = try? await CommandRunner.run(executable, ["-T", "fusion", "getGuestIPAddress", path], timeout: 3)
                        .checked("VMware Tools address unavailable").text
                    return (path, address.flatMap { validIPv4($0) ? $0 : nil })
                }
            }
            var addresses: [String: String] = [:]
            for await (path, address) in tasks { addresses[path] = address }
            return addresses
        }
    }

    func suspended(_ vm: VMCandidate) -> Bool {
        let folder = URL(fileURLWithPath: vm.path).deletingLastPathComponent()
        let files = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []
        return files.contains { $0.pathExtension == "vmss" }
    }
}

protocol HostIntegrating {
    func usbDevices() async -> [HostUSB]
    func fusion() -> Fusion?
}

struct MacHost: HostIntegrating {
    func fusion() -> Fusion? {
        let choices = [NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.vmware.fusion"),
                       URL(fileURLWithPath: "/Applications/VMware Fusion.app")]
        return choices.compactMap { $0 }.map(Fusion.init(application:))
            .first { FileManager.default.isExecutableFile(atPath: $0.executable) }
    }

    func usbDevices() async -> [HostUSB] {
        guard let result = try? await CommandRunner.run("/usr/sbin/ioreg", ["-a", "-p", "IOUSB", "-l"]),
              let rows = (try? PropertyListSerialization.propertyList(from: result.output, format: nil)) as? [[String: Any]]
        else { return [] }

        func devices(_ rows: [[String: Any]]) -> [HostUSB] {
            rows.flatMap { row in
                var found = devices(row["IORegistryEntryChildren"] as? [[String: Any]] ?? [])
                if let vendor = row["idVendor"] as? Int, let product = row["idProduct"] as? Int {
                    found.append(HostUSB(identity: String(format: "%04x:%04x", vendor, product),
                                         serial: row["USB Serial Number"] as? String ?? "",
                                         name: row["USB Product Name"] as? String ?? "USB device"))
                }
                return found
            }
        }
        return devices(rows)
    }
}

final class SSHGateway {
    let alias: String
    let probe: Data
    let logger = Logger(subsystem: "org.dcnmc.desktop", category: "ssh")
    private let ssh = "/usr/bin/ssh"
    private let common = strictSSHOptions
    private(set) var master: String?
    private(set) var ownedDirectory: URL?
    private var dashboardPort: Int?
    private var dashboardForward: String?
    private var accessForward: String?
    private let http = URLSession(configuration: .ephemeral, delegate: NoHTTPRedirect(), delegateQueue: nil)

    init(alias: String, probe: Data) throws {
        guard validAlias(alias) else { throw HostError("Enter a valid SSH alias in Settings.") }
        self.alias = alias
        self.probe = probe
    }

    func readGuest(accessPoint: String, mac: String, client: String) async throws -> Guest {
        let isMAC = mac.range(of: #"\A[0-9a-f]{2}(?::[0-9a-f]{2}){5}\z"#, options: .regularExpression) != nil
        let ap = [validIPv4(accessPoint) ? accessPoint : "-", isMAC ? mac : "-", validIPv4(client) ? client : "-"]
        guard let master else { throw HostError("No verified DCNMC SSH session.") }
        let result = try await CommandRunner.run(ssh, common + ["-S", master, "-o", "ClearAllForwardings=yes",
                                                               alias, "/usr/bin/python3", "-"] + ap, input: probe, timeout: 14)
            .checked("The gateway SSH or diagnostics check failed")
        do { return try JSONDecoder().decode(Guest.self, from: result.output) }
        catch { throw HostError("SSH connected, but the gateway did not return readable diagnostics.") }
    }

    private func waitForNetworkAccess(requestPermission: Bool) async throws {
        let settings = try await CommandRunner.run(ssh, common + ["-G", alias], timeout: 4)
            .checked("Could not read the selected SSH profile").text
        var fields: [String: String] = [:]
        for line in settings.split(whereSeparator: \.isNewline) {
            let pair = line.split(separator: " ", maxSplits: 1).map(String.init)
            if pair.count == 2 { fields[pair[0]] = pair[1] }
        }
        // OpenSSH handles jump hosts itself. A direct probe would test the wrong route.
        guard [nil, "none"].contains(fields["proxyjump"]), [nil, "none"].contains(fields["proxycommand"]),
              let hostname = fields["hostname"], let number = fields["port"].flatMap(UInt16.init),
              let port = NWEndpoint.Port(rawValue: number) else { return }
        if requestPermission, validIPv4(hostname) {
            // Connecting a UDP socket without sending data is Apple's recommended way to trigger the dialog.
            let descriptor = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            if descriptor >= 0 {
                defer { Darwin.close(descriptor) }
                var address = sockaddr_in()
                address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                address.sin_family = sa_family_t(AF_INET)
                address.sin_port = in_port_t(9).bigEndian
                if inet_pton(AF_INET, hostname, &address.sin_addr) == 1 {
                    _ = withUnsafePointer(to: &address) { pointer in
                        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            Darwin.connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
            }
        }
        let pending = NWConnection(host: NWEndpoint.Host(hostname), port: port, using: .tcp)
        let queue = DispatchQueue(label: "org.dcnmc.desktop.ssh-readiness")
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            var completed = false
            let finish: (Result<Void, Error>) -> Void = { result in
                guard !completed else { return }
                completed = true
                pending.stateUpdateHandler = nil
                pending.cancel()
                continuation.resume(with: result)
            }
            pending.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(.success(()))
                case .failed: finish(.failure(ManagementUnreachable(address: hostname)))
                default: break
                }
            }
            pending.start(queue: queue)
            queue.asyncAfter(deadline: .now() + (requestPermission ? 25 : 5)) {
                let denied = pending.currentPath?.unsatisfiedReason == .localNetworkDenied
                if denied { finish(.failure(LocalNetworkPermissionRequired())) }
                else { finish(.failure(ManagementUnreachable(address: hostname))) }
            }
        }
    }

    private func control(_ operation: String, _ socket: String, _ arguments: [String] = []) async throws -> CommandResult {
        try await CommandRunner.run(ssh, ["-F", "/dev/null", "-S", socket, "-O", operation] + arguments + [alias], timeout: 4)
    }

    private func liveMaster(_ socket: String) async -> Bool {
        (try? await control("check", socket).status) == 0
    }

    func prepare(requestPermission: Bool, authenticating: () -> Void) async throws {
        if let master, await liveMaster(master) { return }
        await disconnect()
        try await waitForNetworkAccess(requestPermission: requestPermission)
        authenticating()
        // A short path is needed for a Unix control socket even with a long macOS TMPDIR.
        let short = URL(fileURLWithPath: "/tmp").appendingPathComponent("dcnmc-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: short, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let socket = short.appendingPathComponent("ssh").path
        do {
            _ = try await CommandRunner.run(ssh, ownedSSHArguments(alias: alias, socket: socket))
                .checked("SSH authentication or host key verification failed")
            guard await liveMaster(socket) else { throw HostError("SSH did not create the app's control socket.") }
        } catch {
            try? FileManager.default.removeItem(at: short)
            throw error
        }
        master = socket
        ownedDirectory = short
        logger.info("Created DCNMC's host-key-verified SSH session")
    }

    private func forward(_ destination: String, _ socket: String) async throws -> (Int, String) {
        for port in 18930..<18940 {
            let rule = "127.0.0.1:\(port):\(destination)"
            if (try await control("forward", socket, ["-o", "ExitOnForwardFailure=yes", "-L", rule])).status == 0 {
                return (port, rule)
            }
        }
        throw HostError("Could not open a loopback forward. Check SSH forwarding permissions and local port conflicts.")
    }

    func dashboard(for guest: Guest) async throws -> URL {
        guard (1...65535).contains(guest.port), guest.health != nil else {
            throw HostError("DCNMC is not responding on its configured guest loopback listener.")
        }
        guard let socket = master else { throw HostError("The verified SSH session ended.") }
        let destination = "127.0.0.1:\(guest.port)"
        if dashboardForward?.hasSuffix(":" + destination) != true {
            if let rule = dashboardForward { _ = try? await control("cancel", socket, ["-L", rule]) }
            dashboardPort = nil
            dashboardForward = nil
            (dashboardPort, dashboardForward) = try await forward(destination, socket)
        }
        guard let port = dashboardPort, let url = URL(string: "http://127.0.0.1:\(port)"),
              let endpoint = URL(string: "/healthz", relativeTo: url) else { throw HostError("The local tunnel has no verified address.") }
        var request = URLRequest(url: endpoint, timeoutInterval: 3)
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, response) = try await http.data(for: request)
        guard let status = (response as? HTTPURLResponse)?.statusCode, [200, 503].contains(status),
              let health = try? JSONDecoder().decode(ServiceHealth.self, from: data),
              health.capture_socket?.opened_at == guest.health?.capture_socket?.opened_at,
              health.classification?.backend == guest.health?.classification?.backend else {
            throw HostError("The local tunnel did not match the SSH-verified gateway service.")
        }
        return url
    }

    func openRouter(_ ap: AccessPoint) async throws -> URL {
        guard ap.reachable, validIPv4(ap.ip) else { throw HostError("Verify the management address on the gateway LAN first.") }
        await closeRouter()
        guard let socket = master else { throw HostError("Reconnect to the gateway before opening router administration.") }
        let (port, rule) = try await forward("\(ap.ip):80", socket)
        accessForward = rule
        return URL(string: "http://127.0.0.1:\(port)")!
    }

    func closeRouter() async {
        if let rule = accessForward, let socket = master {
            _ = try? await control("cancel", socket, ["-L", rule])
        }
        accessForward = nil
    }

    func action(_ action: GatewayAction) async throws {
        guard let master, await liveMaster(master) else { throw HostError("Reconnect to the verified gateway before issuing a command.") }
        _ = try await CommandRunner.run(ssh, common + ["-S", master, "-o", "ClearAllForwardings=yes", alias] + action.command,
                                        timeout: 25).checked("Ubuntu did not confirm the requested operation")
    }

    func disconnect() async {
        await closeRouter()
        if let socket = master, let directory = ownedDirectory {
            _ = try? await control("exit", socket)
            try? FileManager.default.removeItem(at: directory)
        }
        master = nil
        ownedDirectory = nil
        dashboardPort = nil
        dashboardForward = nil
    }
}

final class NoHTTPRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
