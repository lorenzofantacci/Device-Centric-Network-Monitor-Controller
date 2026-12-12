import Foundation

public struct VMCandidate: Equatable {
    public let path: String
    public let name: String
    public let macs: Set<String>

    public init(path: String, name: String, macs: Set<String>) {
        self.path = path
        self.name = name
        self.macs = macs
    }
}

public func selectGateway(_ candidates: [VMCandidate], guestMACs: Set<String>, guestIPs: Set<String> = [],
                          reportedIPs: [String: String] = [:]) -> VMCandidate? {
    var paths = Set<String>()
    let matched = candidates.filter { !$0.macs.isDisjoint(with: guestMACs) && paths.insert($0.path).inserted }
    if matched.count == 1 { return matched[0] }
    let corroborated = matched.filter { reportedIPs[$0.path].map(guestIPs.contains) ?? false }
    return corroborated.count == 1 ? corroborated[0] : nil
}

public func validAlias(_ alias: String) -> Bool {
    alias.range(of: #"^[A-Za-z0-9][A-Za-z0-9._-]{0,126}\z"#, options: .regularExpression) != nil
}

public func validIPv4(_ address: String) -> Bool {
    let octets = address.split(separator: ".", omittingEmptySubsequences: false)
    let parsed = octets.compactMap { part -> UInt8? in
        guard let number = UInt8(part), String(number) == part else { return nil }
        return number
    }
    return parsed.count == 4 && octets.count == 4
        && parsed[0] > 0 && parsed[0] < 224 && parsed[0] != 127
}

public func sameOrigin(_ url: URL, _ origin: URL) -> Bool {
    url.scheme == origin.scheme && url.host == origin.host && url.port == origin.port
        && url.user == nil && url.password == nil
}

public func reusableMaster(_ command: String, alias: String, local: Int, remote: Int? = nil) -> String? {
    let args = command.split(whereSeparator: \.isWhitespace)
    guard args.first == "ssh" || args.first == "/usr/bin/ssh", args.last == Substring(alias),
          args.contains("-M"), args.contains("StrictHostKeyChecking=yes"),
          !args.contains("StrictHostKeyChecking=no"), !args.contains("StrictHostKeyChecking=accept-new"),
          let forward = args.firstIndex(of: "-L"), forward + 1 < args.count,
          let flag = args.firstIndex(of: "-S"), flag + 1 < args.count else { return nil }
    let mapping = args[forward + 1].split(separator: ":")
    guard mapping.count == 4, mapping[0] == "127.0.0.1", mapping[1] == String(local),
          mapping[2] == "127.0.0.1", let target = UInt16(mapping[3]), target > 0,
          remote.map({ $0 == Int(target) }) ?? true else { return nil }
    let path = String(args[flag + 1])
    return path.hasPrefix("/") && path.utf8.count < 104 ? path : nil
}

public enum GatewayAction: String, CaseIterable, Identifiable {
    case start, stop, restart, shutdown
    public var id: String { rawValue }

    public var command: [String] {
        switch self {
        case .start: return ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start", "dcnmc.service"]
        case .stop: return ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "stop", "dcnmc.service"]
        case .restart: return ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "restart", "dcnmc.service"]
        case .shutdown: return ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "poweroff", "--no-block"]
        }
    }
}

public let strictSSHOptions = [
    "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
    "-o", "ConnectTimeout=4", "-o", "NumberOfPasswordPrompts=0", "-o", "ForwardAgent=no",
    "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no", "-o", "RequestTTY=no",
]

public func ownedSSHArguments(alias: String, socket: String) -> [String] {
    strictSSHOptions + [
        "-M", "-S", socket, "-fNT",
        "-o", "ClearAllForwardings=yes", "-o", "ExitOnForwardFailure=yes",
        "-o", "ControlPersist=120", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
        alias,
    ]
}

public enum VMPower { case unselected, running, stopped, suspended }

public enum GatewayLaunch: Equatable { case discover, keepRunning, start, resume, wait }

public func gatewayLaunch(power: VMPower, requested: Bool, autoStart: Bool, manual: Bool, suppressed: Bool) -> GatewayLaunch {
    switch power {
    case .unselected: return .discover
    case .running: return .keepRunning
    case .stopped, .suspended:
        guard requested && (autoStart || manual) && !suppressed else { return .wait }
        return power == .suspended ? .resume : .start
    }
}

public struct GatewayRefreshRequest {
    public private(set) var manually: Bool
    public private(set) var manualBoot: Bool
    public private(set) var automaticBoot: Bool
    public private(set) var inspectUSB: Bool
    public private(set) var requestPermission: Bool

    public init(manually: Bool = false, boot: Bool = false, inspectUSB: Bool = true, requestPermission: Bool = false) {
        self.manually = manually
        manualBoot = manually && boot
        automaticBoot = !manually && boot
        self.inspectUSB = inspectUSB
        self.requestPermission = requestPermission
    }

    public func shouldBoot(autoStart: Bool, suppressed: Bool) -> Bool {
        !suppressed && (manualBoot || (automaticBoot && autoStart))
    }

    fileprivate mutating func merge(_ newer: Self) {
        manually = manually || newer.manually
        manualBoot = manualBoot || newer.manualBoot
        automaticBoot = automaticBoot || newer.automaticBoot
        inspectUSB = inspectUSB || newer.inspectUSB
        requestPermission = requestPermission || newer.requestPermission
    }
}

public struct PendingGatewayRefresh {
    private var request: GatewayRefreshRequest?
    public var hasWork: Bool { request != nil }

    public init() {}

    public mutating func enqueue(_ incoming: GatewayRefreshRequest) {
        // The timer can poll again normally. Only preserve intent that might
        // not be repeated after the current asynchronous operation.
        guard incoming.manually || incoming.automaticBoot || incoming.requestPermission else { return }
        if request == nil {
            request = incoming
        } else {
            request?.merge(incoming)
        }
    }

    public mutating func take() -> GatewayRefreshRequest? {
        defer { cancel() }
        return request
    }

    public mutating func cancel() { request = nil }
}

public struct EthernetIdentity: Codable, Equatable {
    public let usbID: String
    public let serial: String
    public let mac: String
    public let label: String

    public init(usbID: String, serial: String, mac: String, label: String) {
        self.usbID = usbID
        self.serial = serial
        self.mac = mac
        self.label = label
    }

    public func matches(_ observed: EthernetIdentity) -> Bool {
        guard usbID == observed.usbID else { return false }
        if !serial.isEmpty { return serial == observed.serial }
        return !mac.isEmpty && mac == observed.mac
    }
}

public enum AttachmentState: String, Equatable {
    case linked = "Attached · Ethernet linked"
    case noCarrier = "Attached · no Ethernet carrier"
    case wrongRole = "Attached · role mismatch"
    case hostOnly = "Detected on Mac · not attached"
    case notDetected = "Adapter not verified"
    case unverified = "Guest attachment not verified"
}

public func attachmentState(expected: EthernetIdentity?, inRole: EthernetIdentity?, guest: [EthernetIdentity],
                            mac: [EthernetIdentity], carrier: Bool, freshGuest: Bool) -> AttachmentState {
    guard freshGuest else { return .unverified }
    guard let expected else {
        return inRole == nil ? .unverified : carrier ? .linked : .noCarrier
    }
    if let inRole, expected.matches(inRole) { return carrier ? .linked : .noCarrier }
    if inRole != nil || guest.contains(where: expected.matches) { return .wrongRole }
    if mac.contains(where: expected.matches) { return .hostOnly }
    return .notDetected
}

public enum ConnectionSummary: String {
    case infrastructureIssue = "Gateway checks need attention"
    case clientUnverified = "Gateway online · Wi-Fi unverified"
    case accessPointUnreachable = "Wi-Fi verified · AP management unavailable"
    case verified = "Network verified"
}

public func connectionSummary(wan: Bool, lan: Bool, dhcp: Bool, dns: Bool, capture: Bool,
                              ap: Bool, wifi: Bool) -> ConnectionSummary {
    guard wan && lan && dhcp && dns && capture else { return .infrastructureIssue }
    guard wifi else { return .clientUnverified }
    return ap ? .verified : .accessPointUnreachable
}

public struct PersistentConnectionFailure: Codable, Equatable {
    public private(set) var firstSeen: Date?
    public private(set) var lastSeen: Date?

    public init() {}

    public var persistent: Bool {
        guard let firstSeen, let lastSeen else { return false }
        return lastSeen.timeIntervalSince(firstSeen) >= 30
    }

    public mutating func observe(healthy: Bool?, at time: Date) {
        guard let healthy else { return }
        if healthy {
            firstSeen = nil
            lastSeen = nil
        } else {
            if firstSeen == nil || firstSeen! > time { firstSeen = time }
            lastSeen = time
        }
    }
}

public enum DesktopGatewayBackend: Equatable { case fusion, qemuSetup, qemu }

public func desktopGatewayBackend(labOnly: Bool, selectedQEMU: Bool) -> DesktopGatewayBackend {
    if selectedQEMU { return .qemu }
    return labOnly ? .qemuSetup : .fusion
}

public func qemuManagementPort(_ table: String) -> Int? {
    var management: Int?
    for line in table.split(whereSeparator: \.isNewline) {
        let fields = line.split(whereSeparator: \.isWhitespace)
        guard fields.count == 8, fields[0] == "TCP[HOST_FORWARD]", fields[5] == "4040" else { continue }
        guard management == nil, fields[2] == "127.0.0.1", fields[4] == "10.0.2.15",
              let port = Int(fields[3]), (1...65535).contains(port) else { return nil }
        management = port
    }
    return management
}
