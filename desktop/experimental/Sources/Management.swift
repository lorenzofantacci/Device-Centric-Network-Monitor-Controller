import Darwin
import Foundation
import Virtualization

private func writeBytes(_ descriptor: Int32, bytes: UnsafeRawBufferPointer) throws {
    var written = 0
    while written < bytes.count {
        let count = Darwin.send(descriptor, bytes.baseAddress! + written, bytes.count - written, 0)
        if count < 0 && errno == EINTR { continue }
        guard count > 0 else { throw NativeLabError.invalid("Management connection closed while sending.") }
        written += count
    }
}

private func setSocketTimeout(_ descriptor: Int32) {
    var timeout = timeval(tv_sec: 5, tv_usec: 0)
    var one: Int32 = 1
    _ = setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    _ = setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    _ = setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
}

@MainActor
func readManagement(_ provider: NativeProvider, path: String) async throws -> (String, Data) {
    let connection = try await provider.managementConnection()
    return try await Task.detached(priority: .utility) {
        let fd = connection.fileDescriptor
        setSocketTimeout(fd)
        let request = Data("GET \(path) HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".utf8)
        try request.withUnsafeBytes { try writeBytes(fd, bytes: $0) }
        var response = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while response.count < 1_048_576 {
            let count = Darwin.recv(fd, &buffer, buffer.count, 0)
            if count == 0 { break }
            guard count > 0 else { throw NativeLabError.invalid("The guest dashboard did not respond over vsock.") }
            response.append(contentsOf: buffer.prefix(count))
        }
        guard let split = response.range(of: Data("\r\n\r\n".utf8)),
              let firstLine = String(decoding: response[..<split.lowerBound], as: UTF8.self).components(separatedBy: "\r\n").first else {
            throw NativeLabError.invalid("The guest did not return an HTTP response.")
        }
        return (firstLine, response[split.upperBound...])
    }.value
}

@MainActor
final class DashboardListener {
    private let provider: NativeProvider
    private var source: DispatchSourceRead?
    private var accepted = 0
    private var generation = 0
    private var running = false

    init(provider: NativeProvider) { self.provider = provider }

    func start() throws -> URL {
        guard !running else { throw NativeLabError.invalid("The dashboard listener is already open.") }
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { throw NativeLabError.invalid("Could not create the dashboard socket.") }
        do {
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = 0
            address.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)
            let length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let bound = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, length) }
            }
            guard bound == 0, listen(fd, 16) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
                throw NativeLabError.invalid("Could not listen on IPv4 loopback.")
            }
            var addressLength = length
            guard withUnsafeMutablePointer(to: &address, { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &addressLength) }
            }) == 0 else { throw NativeLabError.invalid("Could not determine the dashboard port.") }
            let port = UInt16(bigEndian: address.sin_port)
            let event = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
            event.setEventHandler { [weak self] in self?.acceptConnection(fd) }
            event.setCancelHandler { Darwin.close(fd) }
            event.activate()
            source = event
            running = true
            return URL(string: "http://127.0.0.1:\(port)")!
        } catch {
            Darwin.close(fd)
            throw error
        }
    }

    private func acceptConnection(_ listener: Int32) {
        let fd = Darwin.accept(listener, nil, nil)
        guard fd >= 0 else { return }
        guard running, accepted < 16 else { Darwin.close(fd); return }
        accepted += 1
        let identifier = generation
        Task {
            defer { accepted -= 1 }
            do {
                let peer = try await provider.managementConnection()
                guard running, generation == identifier else { Darwin.close(fd); return }
                await Task.detached(priority: .utility) {
                    Self.forward(fd, peer)
                }.value
            } catch { Darwin.close(fd) }
        }
    }

    nonisolated private static func forward(_ client: Int32, _ peer: VZVirtioSocketConnection) {
        defer { Darwin.close(client) }
        let guest = peer.fileDescriptor
        _ = fcntl(client, F_SETFL, 0)
        setSocketTimeout(client)
        setSocketTimeout(guest)
        var sockets = [pollfd(fd: client, events: Int16(POLLIN), revents: 0),
                       pollfd(fd: guest, events: Int16(POLLIN), revents: 0)]
        var buffer = [UInt8](repeating: 0, count: 65536)
        while poll(&sockets, nfds_t(sockets.count), 15_000) > 0 {
            for index in sockets.indices where sockets[index].revents != 0 {
                let length = Darwin.recv(sockets[index].fd, &buffer, buffer.count, 0)
                if length <= 0 { return }
                do {
                    try buffer.withUnsafeBytes {
                        try writeBytes(sockets[1 - index].fd, bytes: UnsafeRawBufferPointer(rebasing: $0[..<length]))
                    }
                } catch { return }
            }
        }
    }

    func stop() {
        running = false
        generation += 1
        source?.cancel()
        source = nil
    }
}
