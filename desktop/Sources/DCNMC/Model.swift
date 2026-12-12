import AppKit
import DesktopCore
import SwiftUI
import os

enum EthernetRole: String, CaseIterable, Identifiable {
    case wan = "WAN", lan = "LAN"
    var id: String { rawValue }
    var cable: String { self == .wan ? "upstream Ethernet outlet" : "access point’s Ethernet port" }
}

enum Page: String, CaseIterable, Identifiable {
    case network = "Network", traffic = "Traffic", findings = "Findings", policies = "Policies"
    case connections = "Connections", accessPoint = "Access Point", system = "System", settings = "Settings"
    var id: String { rawValue }
    var icon: String {
        switch self {
        case .network: return "point.3.connected.trianglepath.dotted"
        case .traffic: return "chart.xyaxis.line"
        case .findings: return "scope"
        case .policies: return "slider.horizontal.3"
        case .connections: return "cable.connector"
        case .accessPoint: return "wifi"
        case .system: return "waveform.path.ecg"
        case .settings: return "gearshape"
        }
    }
}

struct Finding: Identifiable {
    let id: String
    let title: String
    let evidence: String
    let next: String
    let page: Page
}

@MainActor
final class DesktopModel: ObservableObject {
    @Published var page: Page = .network
    @Published private(set) var stage = "Starting DCNMC"
    @Published private(set) var error: String?
    @Published private(set) var permissionRequired = false
    @Published private(set) var guest: Guest?
    @Published private(set) var verifiedAt: Date?
    @Published private(set) var vm: VMCandidate?
    @Published private(set) var fusionPresent = false
    @Published private(set) var power = "Unverified"
    @Published private(set) var dashboard: URL?
    @Published private(set) var router: URL?
    @Published private(set) var usb: [HostUSB] = []
    @Published private(set) var liveGuestEvidence = false
    @Published private(set) var connectivityFailures: [String: PersistentConnectionFailure] = [:]
    @Published private(set) var wifiProof: WiFiProof?
    @Published private(set) var busy = false
    @Published private(set) var paused = false
    @Published private(set) var qemuHealth: ServiceHealth?
    @Published private(set) var qemuDirectory: String
    @Published private(set) var dismissed: Set<String> = []
    @Published private(set) var reviewed: Set<String> = []
    @Published var showDeviceFindings = false
    @Published var showGatewayHealth = false
    @Published var displayReviewed = false

    let preferences = Preferences()
    private let host = MacHost()
    private let log = Logger(subsystem: "org.dcnmc.desktop", category: "connection")
    private var connection: SSHGateway?
    private var preventBoot = false
    private var pendingRefresh = PendingGatewayRefresh()
    private let support = desktopSupportDirectory()
    private var snapshotPath: URL { support.appendingPathComponent("last-check.json") }
    private var adaptersPath: URL { support.appendingPathComponent("gateway-adapters.json") }
    private var failuresPath: URL { support.appendingPathComponent("network-findings.json") }
    private var wifiPath: URL { support.appendingPathComponent("wifi-verification.json") }

    struct Cached: Codable { let checked: Date; let hostname: String; let status: String }
    struct SavedAdapters: Codable { let vm: String; var roles: [String: EthernetIdentity] }
    struct WiFiProof: Codable { let mac: String; let ip: String; let deviceID: Int; let checked: Date }
    private(set) var previous: Cached?
    private var savedAdapters: SavedAdapters?

    init() {
        qemuDirectory = preferences.qemuDirectory
        if isQEMULabBuild { return }
        if let bytes = try? Data(contentsOf: snapshotPath) {
            previous = try? JSONDecoder().decode(Cached.self, from: bytes)
        }
        if let bytes = try? Data(contentsOf: adaptersPath) {
            savedAdapters = try? JSONDecoder().decode(SavedAdapters.self, from: bytes)
        }
        if let bytes = try? Data(contentsOf: failuresPath) {
            connectivityFailures = (try? JSONDecoder().decode([String: PersistentConnectionFailure].self, from: bytes)) ?? [:]
        }
        if let bytes = try? Data(contentsOf: wifiPath) {
            wifiProof = try? JSONDecoder().decode(WiFiProof.self, from: bytes)
        }
    }

    var statusColor: Color {
        if error != nil { return Palette.warn }
        if paused || dashboard == nil { return Palette.secondary }
        if usingQEMU { return qemuHealth?.ok == true ? Palette.mint : Palette.warn }
        return summary == .verified ? Palette.mint : Palette.warn
    }

    var backend: DesktopGatewayBackend {
        desktopGatewayBackend(labOnly: isQEMULabBuild, selectedQEMU: !qemuDirectory.isEmpty)
    }
    var usingQEMU: Bool { backend == .qemu }

    var wifiVerified: Bool {
        guard liveGuestEvidence, let wifiProof, let wifi = guest?.wifi else { return false }
        return wifiProof.mac == wifi.mac && wifiProof.ip == wifi.ip && wifiProof.deviceID == wifi.deviceID
            && Date().timeIntervalSince(wifiProof.checked) < 3600
    }

    var canConfirmWiFi: Bool {
        guard liveGuestEvidence, let date = verifiedAt, Date().timeIntervalSince(date) < 25,
              let client = guest?.wifi, let natPackets = guest?.natPackets else { return false }
        return client.bidirectional && client.deviceID != nil && client.mac != nil && natPackets > 0
    }

    var summary: ConnectionSummary {
        guard let guest else { return .infrastructureIssue }
        return connectionSummary(wan: guest.flags["https"] == true && guest.flags["forwarding"] == true
                                 && guest.flags["wanMasquerade"] == true && adapterState(.wan) == .linked,
                                 lan: adapterState(.lan) == .linked && !guest.lan.address.isEmpty,
                                 dhcp: guest.flags["dhcp"] == true, dns: guest.flags["dns"] == true,
                                 capture: guest.health?.ok == true && guest.health?.capture_state == "healthy",
                                 ap: guest.ap?.reachable == true, wifi: wifiVerified)
    }

    func checkWiFi(_ ip: String) async {
        guard validIPv4(ip), !busy else { return }
        preferences.wifiClientIP = ip
        await refresh(manually: true)
    }

    func confirmWiFi() {
        guard canConfirmWiFi, let wifi = guest?.wifi, let mac = wifi.mac, let id = wifi.deviceID else { return }
        let proof = WiFiProof(mac: mac, ip: wifi.ip, deviceID: id, checked: Date())
        wifiProof = proof
        store(proof, at: wifiPath)
        update(summary.rawValue)
    }

    func discoverAlias() -> String? {
        let url = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh/config")
        guard let source = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        let aliases = source.split(whereSeparator: \.isNewline).flatMap { line -> [String] in
            let words = line.split(whereSeparator: \.isWhitespace)
            guard words.first?.lowercased() == "host" else { return [] }
            return words.dropFirst().map(String.init).filter { validAlias($0) && $0.lowercased().contains("gateway") }
        }
        let unique = Set(aliases)
        return unique.count == 1 ? unique.first : nil
    }

    func update(_ title: String) {
        if stage != title { log.info("\(title, privacy: .public)") }
        stage = title
    }

    func refresh(manually: Bool = false, boot: Bool = false, inspectUSB: Bool = true, requestPermission: Bool = false) async {
        await refresh(GatewayRefreshRequest(manually: manually, boot: boot, inspectUSB: inspectUSB, requestPermission: requestPermission))
    }

    private func finishOperation() {
        busy = false
        guard pendingRefresh.hasWork else { return }
        Task {
            guard !busy, let next = pendingRefresh.take() else { return }
            await refresh(next)
        }
    }

    private func refresh(_ request: GatewayRefreshRequest) async {
        guard !paused || request.manually else { return }
        guard !busy else { pendingRefresh.enqueue(request); return }
        if request.manually { paused = false }
        if request.manualBoot { preventBoot = false }
        guard !permissionRequired || request.manually else { return }
        let boot = request.shouldBoot(autoStart: preferences.autoStart, suppressed: preventBoot)
        busy = true
        defer { finishOperation() }
        if backend == .qemuSetup {
            if let template = qemuTemplate {
                if boot || request.manually { await provisionQEMU(template: template) }
                return
            }
            update("Choose an isolated QEMU appliance in Settings")
            return
        }
        if usingQEMU {
            if request.manualBoot { preferences.qemuStopped = false }
            await refreshQEMU(start: boot && !preferences.qemuStopped)
            return
        }
        var newGuestEvidence = false
        if dashboard == nil { update("Checking VMware Fusion") }
        do {
            guard let fusion = host.fusion() else {
                fusionPresent = false
                throw HostError("VMware Fusion was not found. Install or locate Fusion, then retry.")
            }
            fusionPresent = true
            if request.inspectUSB {
                if dashboard == nil { update("Identifying Ethernet hardware on this Mac") }
                usb = await host.usbDevices()
            }
            let running = try await fusion.running()
            let selected = preferences.vmPath.isEmpty ? nil : fusion.configuration(preferences.vmPath)
            if !preferences.vmPath.isEmpty && selected == nil {
                throw HostError("The selected VM configuration is missing. Choose the existing gateway in Settings.")
            }
            if let selected {
                vm = selected
                let observed: VMPower = running.contains(selected.path) ? .running : fusion.suspended(selected) ? .suspended : .stopped
                power = observed == .running ? "Running" : observed == .suspended ? "Suspended" : "Powered off"
                switch gatewayLaunch(power: observed, requested: request.manualBoot || request.automaticBoot,
                                     autoStart: preferences.autoStart, manual: request.manualBoot, suppressed: preventBoot) {
                case .start, .resume:
                    update(observed == .suspended ? "Resuming the gateway in the background" : "Starting the gateway in the background")
                    try await fusion.start(selected)
                    power = "Starting"
                case .wait:
                    throw HostError("The gateway is \(power.lowercased()). Use Start or reconnect to bring it online.")
                case .keepRunning, .discover: break
                }
            } else if running.isEmpty {
                throw HostError("Choose your existing gateway VM in Settings before DCNMC can start it.")
            }
            guard let alias = preferences.alias.isEmpty ? discoverAlias() : preferences.alias as String? else {
                throw HostError("Choose the gateway’s SSH alias in Settings.")
            }
            if connection?.alias != alias {
                guard let script = Bundle.main.url(forResource: "gateway-probe", withExtension: "py")
                    ?? Bundle.module.url(forResource: "gateway-probe", withExtension: "py") else {
                    throw HostError("The gateway diagnostics resource is missing from this build.")
                }
                await connection?.disconnect()
                connection = try SSHGateway(alias: alias, probe: Data(contentsOf: script))
            }
            guard let connection else { throw HostError("The management connection is unavailable.") }
            let report = try await readGuest(connection, attempts: power == "Starting" ? 6 : 1, requestPermission: request.requestPermission)
            let known = fusion.candidates()
            let candidates = known + running.subtracting(known.map(\.path)).compactMap(fusion.configuration)
            var expected = selected ?? selectGateway(candidates, guestMACs: report.macs)
            if expected == nil {
                let matches = Set(candidates.filter { !$0.macs.isDisjoint(with: report.macs) }.map(\.path))
                let vmAddresses = await fusion.guestAddresses(running.intersection(matches))
                expected = selectGateway(candidates, guestMACs: report.macs, guestIPs: report.addresses, reportedIPs: vmAddresses)
            }
            guard let expected, !expected.macs.isDisjoint(with: report.macs) else {
                throw HostError("The SSH guest did not match one gateway VM. Verify the VM and SSH alias in Settings.")
            }
            vm = expected
            power = "Running"
            preferences.vmPath = expected.path
            preferences.alias = alias
            guest = report
            verifiedAt = Date()
            newGuestEvidence = true
            liveGuestEvidence = true
            permissionRequired = false
            rememberAdapters(report, vm: expected)
            if let ap = report.ap, preferences.accessPointMAC.isEmpty, !ap.expectedMAC.isEmpty,
               ap.ethernetSeen == true || (ap.reachable && ap.mac == ap.expectedMAC) {
                preferences.accessPointMAC = ap.expectedMAC
            }
            observeConnectivity(report)
            if dashboard == nil { update("Checking the gateway service and opening the local tunnel") }
            guard report.flags["service"] == true else {
                throw HostError("The gateway is online. DCNMC monitoring is stopped; use Start Monitoring in System.")
            }
            dashboard = try await connection.dashboard(for: report)
            error = nil
            update(summary.rawValue)
            cache(report)
        } catch {
            dashboard = nil
            liveGuestEvidence = newGuestEvidence
            permissionRequired = error is LocalNetworkPermissionRequired
            if router != nil {
                router = nil
                await connection?.closeRouter()
            }
            if error is ManagementUnreachable && power == "Running" {
                self.error = "\(error.localizedDescription) Fusion lists the VM as running. Check the virtual management NIC and Ubuntu's address in the console. The USB roles and DHCP cannot be verified until the guest responds."
            } else {
                self.error = error.localizedDescription
            }
            update(permissionRequired ? "Waiting for Local Network permission" : "Connection needs attention")
            log.error("\(error.localizedDescription, privacy: .private)")
        }
    }

    var qemuTemplate: URL? {
        guard let directory = Bundle.main.resourceURL?.appendingPathComponent("QEMU-Appliance"),
              FileManager.default.fileExists(atPath: directory.appendingPathComponent("template.json").path) else { return nil }
        return directory
    }

    private func qemuRuntime() throws -> URL {
        let runtime = Bundle.main.resourceURL?.appendingPathComponent("QEMU")
        let developer = (isStandaloneLabBuild ? nil : ProcessInfo.processInfo.environment["DCNMC_QEMU_RUNTIME"]).map {
            URL(fileURLWithPath: $0, isDirectory: true)
        }
        guard let runtime = developer ?? runtime else { throw HostError("This build has no QEMU runtime.") }
        return runtime
    }

    private func qemu() throws -> QEMUAppliance {
        let runtime = try qemuRuntime()
        return try QEMUAppliance(directory: URL(fileURLWithPath: qemuDirectory, isDirectory: true), runtime: runtime)
    }

    private func provisionQEMU(template: URL) async {
        do {
            update("Verifying the bundled QEMU runtime")
            let runtime = try qemuRuntime()
            let qemu = runtime.appendingPathComponent("bin/qemu-system-aarch64").path
            let imageTool = runtime.appendingPathComponent("bin/qemu-img").path
            let capabilities = try await CommandRunner.run(qemu, ["-accel", "help"])
                .checked("The bundled QEMU runtime could not start").text
            guard capabilities.split(whereSeparator: \.isWhitespace).contains("hvf") else {
                throw HostError("The bundled runtime does not support Apple hardware acceleration.")
            }
            update("Verifying and installing the Linux appliance")
            let destination = support.appendingPathComponent("Appliance", isDirectory: true)
            try await installQEMUAppliance(from: template, at: destination) { disk in
                let details = try await CommandRunner.run(imageTool, ["info", "--output=json", disk.path])
                    .checked("The bundled Linux disk could not be inspected")
                guard let info = try JSONSerialization.jsonObject(with: details.output) as? [String: Any],
                      info["format"] as? String == "qcow2", info["backing-filename"] == nil else {
                    throw HostError("The Linux template must be a standalone QCOW2 disk.")
                }
                _ = try await CommandRunner.run(imageTool, ["check", "-q", disk.path], timeout: 45)
                    .checked("The bundled Linux disk failed its consistency check")
                _ = try await CommandRunner.run(imageTool, ["resize", disk.path, "6G"])
                    .checked("Could not allocate the persistent Linux disk")
            }
            preferences.qemuDirectory = destination.path
            qemuDirectory = destination.path
            await refreshQEMU(start: true)
        } catch {
            self.error = error.localizedDescription
            update("QEMU appliance setup needs attention")
        }
    }

    func chooseQEMU() async {
        guard !busy else { return }
        let panel = NSOpenPanel()
        panel.title = "Choose a prepared isolated QEMU appliance"
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        await changeBackend(to: url.path)
    }

    func changeBackend(to directory: String) async {
        guard !busy, !usingQEMU || power == "Powered off" else { return }
        await disconnect()
        preferences.qemuDirectory = directory
        preferences.qemuStopped = false
        qemuDirectory = directory
        qemuHealth = nil
        guest = nil
        vm = nil
        permissionRequired = false
        power = "Unverified"
        await refresh(manually: true, boot: !directory.isEmpty)
    }

    private func refreshQEMU(start: Bool) async {
        do {
            let appliance = try qemu()
            if start {
                update("Starting the isolated QEMU gateway")
                try await appliance.start()
            }
            guard let origin = try await appliance.dashboard() else {
                power = "Powered off"
                dashboard = nil
                qemuHealth = nil
                error = nil
                update("QEMU appliance stopped")
                return
            }
            power = "Running"
            let session = URLSession(configuration: .ephemeral)
            defer { session.finishTasksAndInvalidate() }
            var request = URLRequest(url: origin.appendingPathComponent("healthz"))
            request.timeoutInterval = 2
            if dashboard == nil { update("Waiting for the QEMU gateway service") }
            for attempt in 0..<(start ? 15 : 1) {
                do {
                    let (bytes, response) = try await session.data(for: request)
                    guard let http = response as? HTTPURLResponse, http.url == request.url,
                          [200, 503].contains(http.statusCode), bytes.count <= 65_536 else {
                        throw HostError("The QEMU gateway did not return its health report.")
                    }
                    qemuHealth = try JSONDecoder().decode(ServiceHealth.self, from: bytes)
                    dashboard = origin
                    verifiedAt = Date()
                    error = nil
                    update(qemuHealth?.ok == true ? "QEMU lab online" : "QEMU lab monitoring degraded")
                    return
                } catch {
                    guard start, attempt < 14 else { throw error }
                    try await Task.sleep(for: .seconds(1))
                }
            }
        } catch {
            dashboard = nil
            qemuHealth = nil
            self.error = error.localizedDescription
            update("QEMU gateway needs attention")
        }
    }

    func stopQEMU() async {
        guard usingQEMU, !busy else { return }
        busy = true
        defer { finishOperation() }
        pendingRefresh.cancel()
        preventBoot = true
        update("Waiting for Ubuntu to shut down")
        do {
            try await qemu().stop()
            dashboard = nil
            qemuHealth = nil
            power = "Powered off"
            paused = true
            preferences.qemuStopped = true
            error = nil
            update("QEMU appliance stopped")
        } catch {
            self.error = error.localizedDescription
            update("QEMU shutdown needs attention")
        }
    }

    private func readGuest(_ connection: SSHGateway, attempts: Int, requestPermission: Bool) async throws -> Guest {
        for attempt in 0..<attempts {
            if dashboard == nil { update(requestPermission ? "Checking for macOS Local Network permission" : "Checking gateway SSH reachability") }
            do {
                try await connection.prepare(requestPermission: requestPermission && attempt == 0) {
                    update("Authenticating SSH and verifying the host key")
                }
                if dashboard == nil { update("Reading Ubuntu Ethernet, Internet and service status") }
                return try await connection.readGuest(accessPoint: preferences.accessPointAddress,
                                                      mac: preferences.accessPointMAC, client: preferences.wifiClientIP)
            }
            catch is LocalNetworkPermissionRequired { throw LocalNetworkPermissionRequired() }
            catch {
                await connection.disconnect()
                if attempt + 1 == attempts { throw error }
                try await Task.sleep(for: .seconds(2))
            }
        }
        throw HostError("Guest readiness timed out.")
    }

    func openPrivacySettings() {
        let pane = URL(string: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_LocalNetwork")!
        if !NSWorkspace.shared.open(pane) {
            NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/System Settings.app"))
        }
    }

    private func rememberAdapters(_ report: Guest, vm: VMCandidate) {
        guard let wan = report.wan.identity, let lan = report.lan.identity,
              report.flags["wanMasquerade"] == true, !wan.matches(lan),
              report.wan.carrier, report.lan.carrier else { return }
        var saved = savedAdapters?.vm == vm.path ? savedAdapters! : SavedAdapters(vm: vm.path, roles: [:])
        guard saved.roles.isEmpty else { return }
        saved.roles = [EthernetRole.wan.rawValue: wan, EthernetRole.lan.rawValue: lan]
        savedAdapters = saved
        store(saved, at: adaptersPath)
    }

    func adapter(_ role: EthernetRole) -> Adapter? { role == .wan ? guest?.wan : guest?.lan }

    func expectedAdapter(_ role: EthernetRole) -> EthernetIdentity? {
        let path = vm?.path ?? preferences.vmPath
        if savedAdapters?.vm == path, let saved = savedAdapters?.roles[role.rawValue] { return saved }
        return liveGuestEvidence ? adapter(role)?.identity : nil
    }

    func adapterState(_ role: EthernetRole) -> AttachmentState {
        attachmentState(expected: expectedAdapter(role), inRole: adapter(role)?.identity,
                        guest: guest?.usbAdapters.compactMap(\.identity) ?? [], mac: usb.map(\.ethernetIdentity),
                        carrier: adapter(role)?.carrier == true, freshGuest: liveGuestEvidence)
    }

    private func cache(_ report: Guest) {
        let record = Cached(checked: Date(), hostname: report.hostname, status: stage)
        previous = record
        store(record, at: snapshotPath)
    }

    private func observeConnectivity(_ guest: Guest) {
        let now = Date()
        let management = guest.lan.carrier && !guest.lan.address.isEmpty ? guest.ap.map(\.reachable) : nil
        let states: [String: Bool?] = ["ap-management": management, "lan-dhcp": guest.flags["dhcp"],
                                      "lan-forwarding": guest.flags["natReadable"] == true ?
                                          (guest.flags["forwarding"] == true && guest.flags["wanMasquerade"] == true) : nil]
        for (key, healthy) in states {
            connectivityFailures[key, default: PersistentConnectionFailure()].observe(healthy: healthy, at: now)
        }
        store(connectivityFailures, at: failuresPath)
    }

    private func store<T: Encodable>(_ record: T, at path: URL) {
        try? FileManager.default.createDirectory(at: support, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        if let bytes = try? JSONEncoder().encode(record) { try? bytes.write(to: path, options: .atomic) }
    }

    func disconnect() async {
        paused = true
        pendingRefresh.cancel()
        while busy { try? await Task.sleep(for: .milliseconds(150)) }
        busy = true
        defer { finishOperation() }
        dashboard = nil
        liveGuestEvidence = false
        router = nil
        await connection?.disconnect()
        error = nil
        update("Interface disconnected")
    }

    func closeRouter() async {
        router = nil
        await connection?.closeRouter()
    }

    func openRouter() async {
        guard !busy, !paused, dashboard != nil, let guest, let target = guest.ap, let connection else { return }
        busy = true
        defer { finishOperation() }
        do {
            router = try await connection.openRouter(target)
        } catch { self.error = error.localizedDescription }
    }

    func operate(_ action: GatewayAction) async {
        guard !busy, !paused, power == "Running", let connection,
              let vm, let guest, !vm.macs.isDisjoint(with: guest.macs),
              let checked = verifiedAt, Date().timeIntervalSince(checked) < 45 else {
            error = "Refresh and confirm the gateway is reachable before attempting this operation."
            return
        }
        busy = true
        do {
            if action == .shutdown {
                preventBoot = true
                pendingRefresh.cancel()
            }
            try await connection.action(action)
            if action == .shutdown {
                await connection.disconnect()
                router = nil
                dashboard = nil
                power = "Shutting down"
                update("Gateway shutdown requested")
            }
            finishOperation()
            if action != .shutdown {
                if action == .restart { try? await Task.sleep(for: .seconds(2)) }
                await refresh(inspectUSB: false)
            }
        } catch {
            finishOperation()
            self.error = error.localizedDescription
        }
    }

    func console() {
        guard let vm, let fusion = host.fusion() else { return }
        if power != "Running" { error = "Start the gateway before opening its console."; return }
        NSWorkspace.shared.open([URL(fileURLWithPath: vm.path)], withApplicationAt: fusion.application, configuration: NSWorkspace.OpenConfiguration())
    }

    func chooseVM() {
        let panel = NSOpenPanel()
        panel.title = "Choose the existing gateway’s VMX file"
        panel.treatsFilePackagesAsDirectories = true
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Virtual Machines.localized")
        if panel.runModal() == .OK, let url = panel.url,
           let fusion = host.fusion(), let vm = fusion.configuration(url.path) {
            preferences.vmPath = vm.path
            self.vm = vm
        }
    }

    var findings: [Finding] {
        var rows: [Finding] = []
        func add(_ id: String, _ title: String, _ evidence: String, _ next: String, _ page: Page) {
            rows.append(Finding(id: id, title: title, evidence: evidence, next: next, page: page))
        }
        if let error { add("connection", "Gateway connection needs attention", error, "Review the management connection and retry.", .connections) }
        for (id, title) in [("ap-management", "Access point management is unreachable"),
                            ("lan-dhcp", "Ubuntu DHCP is unavailable"),
                            ("lan-forwarding", "LAN forwarding policy is incomplete")] {
            guard let finding = connectivityFailures[id], finding.persistent,
                  let first = finding.firstSeen, let last = finding.lastSeen else { continue }
            let interval = "First observed \(first.formatted()) · last observed \(last.formatted())."
            let detail = id == "ap-management" && wifiVerified ? " The Wi-Fi client check passed independently." : ""
            add(id, title, interval + detail, "Open Connections to see the latest probe and its recovery action.", .connections)
        }
        guard !paused, let guest, let verifiedAt, Date().timeIntervalSince(verifiedAt) < 45 else { return rows }
        for (role, adapter) in [("WAN",guest.wan), ("LAN", guest.lan)] where !adapter.present || !adapter.carrier {
            add(role, "\(role) link is unavailable", adapter.present ? "\(adapter.name) has no Ethernet carrier." : "Ubuntu could not identify the \(role) role.", "Check the USB attachment, Ethernet cable and configured role.", .connections)
        }
        if guest.flags["portal"] == true && guest.flags["https"] != true {
            add("portal", "Upstream captive portal", guest.flags["ask4Portal"] == true ? "The HTTP probe redirected to an ASK4 domain." : "The HTTP probe redirected and the secure probe failed.", "Use the provider’s normal wired registration workflow.", .connections)
        } else if guest.flags["https"] != true {
            add("internet", "Gateway HTTPS probe failed", "The expected HTTPS response was not received.", "Check WAN link, upstream DNS and authorization.", .connections)
        }
        if guest.flags["dns"] != true { add("dns", "LAN DNS probe failed", "No answer from the gateway LAN resolver.", "Check dnsmasq and the LAN interface.", .connections) }
        if guest.flags["dhcp"] != true { add("dhcp", "DHCP service is unavailable", "dnsmasq.service is inactive or unverified.", "Review the Ubuntu DHCP service.", .connections) }
        if let health = guest.health {
            if let state = health.capture_state, state != "healthy" {
                add("capture", "Capture is \(state)", health.capture_error ?? "The monitoring service reported \(state).", "Check the LAN and the reliability recorder in System.", .system)
            }
            if let socket = health.capture_socket, socket.dropped_packets > 0 {
                add("loss", "Capture socket dropped frames", "\(socket.dropped_packets) of \(socket.offered_packets) frames admitted since \(Date(timeIntervalSince1970: socket.opened_at).formatted()).", "Inspect recorder intervals before estimating accounting error.", .system)
            }
            if health.history?.healthy == false || health.analytics?.healthy == false {
                add("storage", "Persistence is degraded", health.history?.error ?? health.analytics?.error ?? "Storage reported an unhealthy state.", "Inspect database status and space before restarting.", .system)
            }
            if health.enforcement_synchronized == false {
                add("enforcement", "Enforcement is unconfirmed", health.enforcement_error ?? "The applied kernel state differs or is unknown.", "Review desired and kernel policy status.", .policies)
            }
        }
        return rows
    }

    func review(_ finding: Finding, dismiss: Bool) {
        if dismiss { dismissed.insert(finding.id) }
        else { reviewed.insert(finding.id) }
    }

}
