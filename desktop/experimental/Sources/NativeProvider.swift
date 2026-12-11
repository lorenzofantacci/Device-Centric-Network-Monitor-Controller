import Darwin
import Foundation
import Virtualization

enum NativeLabError: LocalizedError {
    case invalid(String)
    var errorDescription: String? {
        switch self { case .invalid(let reason): return reason }
    }
}

@MainActor
protocol GatewayVirtualizationProvider: AnyObject {
    var running: Bool { get }
    func start() async throws
    func stop() async throws
    func managementConnection() async throws -> VZVirtioSocketConnection
}

@MainActor
final class NativeProvider: GatewayVirtualizationProvider {
    let directory: URL
    private let useClient: Bool
    private var gateway: VZVirtualMachine?
    private var client: VZVirtualMachine?
    private var attachments: [FileHandle] = []
    private var lock: Int32 = -1
    var running: Bool { gateway?.state == .running }
    var hasMachines: Bool { lock >= 0 }

    init(directory: URL, useClient: Bool = true) {
        self.directory = directory
        self.useClient = useClient
    }

    private func path(_ name: String) -> URL { directory.appendingPathComponent(name) }

    private func verifiedFile(_ url: URL) throws -> URL {
        let props = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard props.isRegularFile == true, props.isSymbolicLink != true else {
            throw NativeLabError.invalid("Expected a regular lab image: \(url.lastPathComponent)")
        }
        return url
    }

    func configuration(kind: String, devices: [VZVirtioNetworkDeviceConfiguration]) throws -> VZVirtualMachineConfiguration {
        let efi = VZEFIBootLoader()
        let variables = path("\(kind).nvram")
        efi.variableStore = FileManager.default.fileExists(atPath: variables.path)
            ? VZEFIVariableStore(url: try verifiedFile(variables))
            : try VZEFIVariableStore(creatingVariableStoreAt: variables)
        let config = VZVirtualMachineConfiguration()
        config.bootLoader = efi
        config.cpuCount = 1
        config.memorySize = (kind == "gateway" ? 2048 : 1024) * 1024 * 1024
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        let disk = try VZDiskImageStorageDeviceAttachment(url: verifiedFile(path("\(kind).raw")), readOnly: false)
        let seed = try VZDiskImageStorageDeviceAttachment(url: verifiedFile(path("\(kind)-seed.iso")), readOnly: true)
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk),
                                 VZVirtioBlockDeviceConfiguration(attachment: seed)]
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        config.networkDevices = devices
        let output = path("\(kind).log")
        if !FileManager.default.fileExists(atPath: output.path) {
            guard FileManager.default.createFile(atPath: output.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                throw NativeLabError.invalid("Could not create the VM serial log.")
            }
        }
        let log = try FileHandle(forWritingTo: verifiedFile(output))
        try log.seekToEnd()
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
        serial.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: nil, fileHandleForWriting: log)
        config.serialPorts = [serial]
        return config
    }

    private func connectPeers() throws -> [FileHandle] {
        var sockets: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &sockets) == 0 else {
            throw NativeLabError.invalid("Could not create the isolated Ethernet pair.")
        }
        let handles = sockets.map { FileHandle(fileDescriptor: $0, closeOnDealloc: true) }
        for descriptor in sockets {
            var sendBuffer: Int32 = 128 * 1024
            var receiveBuffer: Int32 = sendBuffer * 4
            guard setsockopt(descriptor, SOL_SOCKET, SO_SNDBUF, &sendBuffer, socklen_t(MemoryLayout<Int32>.size)) == 0,
                  setsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &receiveBuffer, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
                throw NativeLabError.invalid("Could not size the isolated Ethernet buffers.")
            }
        }
        return handles
    }

    private func nic(_ mac: String, _ attachment: VZNetworkDeviceAttachment) -> VZVirtioNetworkDeviceConfiguration {
        let device = VZVirtioNetworkDeviceConfiguration()
        device.macAddress = VZMACAddress(string: mac)!
        device.attachment = attachment
        return device
    }

    func validatePhysicalBridge() throws -> String {
        let interfaces = VZBridgedNetworkInterface.networkInterfaces
        guard let sample = interfaces.first else { return "No host interfaces reported by Virtualization." }
        let config = try configuration(kind: "gateway", devices: [
            nic("02:dc:4e:00:00:01", VZBridgedNetworkDeviceAttachment(interface: sample))
        ])
        do {
            try config.validate()
            return "Bridge configuration validated for \(sample.identifier); no VM was started."
        } catch {
            return "Bridge configuration rejected without starting a VM: \(error.localizedDescription)"
        }
    }

    private func claim() throws {
        guard lock < 0 else { throw NativeLabError.invalid("This provider already owns the lab.") }
        let fd = Darwin.open(path("provider.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw NativeLabError.invalid("Cannot open the lab lock.") }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            Darwin.close(fd)
            throw NativeLabError.invalid("Another process already owns this appliance.")
        }
        lock = fd
    }

    func start() async throws {
        guard VZVirtualMachine.isSupported else {
            throw NativeLabError.invalid("Virtualization is unavailable on this host.")
        }
        try claim()
        do {
            attachments = try connectPeers()
            let gatewayConfiguration = try configuration(kind: "gateway", devices: [
                nic("02:dc:4e:00:00:01", VZNATNetworkDeviceAttachment()),
                nic("02:dc:4e:00:00:02", VZFileHandleNetworkDeviceAttachment(fileHandle: attachments[0])),
            ])
            try gatewayConfiguration.validate()
            let gateway = VZVirtualMachine(configuration: gatewayConfiguration)
            self.gateway = gateway
            if useClient {
                let clientConfiguration = try configuration(kind: "client", devices: [
                    nic("02:dc:4e:00:00:03", VZFileHandleNetworkDeviceAttachment(fileHandle: attachments[1])),
                ])
                try clientConfiguration.validate()
                client = VZVirtualMachine(configuration: clientConfiguration)
            }
            try await gateway.start()
            try await client?.start()
        } catch {
            try? await stop()
            throw error
        }
    }

    func managementConnection() async throws -> VZVirtioSocketConnection {
        guard let socket = gateway?.socketDevices.first as? VZVirtioSocketDevice, running else {
            throw NativeLabError.invalid("The gateway VM is offline.")
        }
        return try await withCheckedThrowingContinuation { continuation in
            var waiting = true
            socket.connect(toPort: 4040) { result in
                guard waiting else { return }
                waiting = false
                continuation.resume(with: result)
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                guard waiting else { return }
                waiting = false
                continuation.resume(throwing: NativeLabError.invalid("The guest management port is not ready."))
            }
        }
    }

    func stop() async throws {
        for machine in [client, gateway].compactMap({ $0 }) {
            if machine.canRequestStop { try machine.requestStop() }
        }
        for _ in 0..<80 {
            if [gateway, client].compactMap({ $0 }).allSatisfy({ $0.state == .stopped || $0.state == .error }) {
                gateway = nil
                client = nil
                attachments.removeAll()
                if lock >= 0 { Darwin.close(lock); lock = -1 }
                return
            }
            try await Task.sleep(for: .milliseconds(250))
        }
        throw NativeLabError.invalid("Linux has not confirmed shutdown; the appliance remains open.")
    }
}
