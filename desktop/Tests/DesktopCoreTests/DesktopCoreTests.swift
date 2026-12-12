import Foundation
import DesktopCore

enum DesktopCoreTests {
    static func testWakeAndReconnectCoalesceWithoutGrantingAutomaticBoot() {
        var pending = PendingGatewayRefresh()
        pending.enqueue(GatewayRefreshRequest(boot: true))
        pending.enqueue(GatewayRefreshRequest(manually: true, requestPermission: true))
        guard let combined = pending.take() else { preconditionFailure("Refresh was lost") }
        expect(combined.manually)
        expect(combined.requestPermission)
        expectFalse(combined.shouldBoot(autoStart: false, suppressed: false))
        expect(combined.shouldBoot(autoStart: true, suppressed: false))
        expectFalse(combined.shouldBoot(autoStart: true, suppressed: true))
        expectNil(pending.take())

        pending.enqueue(GatewayRefreshRequest(manually: true, boot: true))
        expect(pending.take()?.shouldBoot(autoStart: false, suppressed: false) == true)
        pending.enqueue(GatewayRefreshRequest(boot: true))
        pending.cancel()
        expectNil(pending.take())
        pending.enqueue(GatewayRefreshRequest())
        expectNil(pending.take())
    }
    static func testManagedProvisioningPublishesOnlyAVerifiedCompleteAppliance() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let template = root.appendingPathComponent("template")
        let destination = root.appendingPathComponent("appliance")
        try FileManager.default.createDirectory(at: template, withIntermediateDirectories: true)
        let filenames = ["gateway.qcow2", "vars.fd", "seed.iso"]
        for name in filenames { try Data("abc".utf8).write(to: template.appendingPathComponent(name)) }
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        let files = Dictionary(uniqueKeysWithValues: filenames.map { ($0, ["size": 3, "sha256": hash] as [String: Any]) })
        let manifest = try JSONSerialization.data(withJSONObject: ["schema": 1, "release": "test-1", "files": files])
        try manifest.write(to: template.appendingPathComponent("template.json"))
        do {
            try await installQEMUAppliance(from: template, at: destination) { _ in throw CocoaError(.fileWriteUnknown) }
            preconditionFailure("A failed disk preparation published an appliance")
        } catch {}
        expectFalse(FileManager.default.fileExists(atPath: destination.path))
        try Data("bad".utf8).write(to: template.appendingPathComponent("seed.iso"))
        do {
            try await installQEMUAppliance(from: template, at: destination) { _ in preconditionFailure("Invalid seed reached disk preparation") }
            preconditionFailure("A corrupt seed was accepted")
        } catch {}
        expectFalse(FileManager.default.fileExists(atPath: destination.path))
        try Data("abc".utf8).write(to: template.appendingPathComponent("seed.iso"))
        try await installQEMUAppliance(from: template, at: destination) { disk in try Data("disk".utf8).write(to: disk) }
        let receipt = try readQEMUApplianceReceipt(destination)
        expectEqual(receipt.release, "test-1")
        try await installQEMUAppliance(from: template, at: destination) { _ in preconditionFailure("Existing disk was replaced") }
        let retained = try readQEMUApplianceReceipt(destination)
        expectEqual(receipt, retained)
        let disk = try Data(contentsOf: destination.appendingPathComponent("gateway.qcow2"))
        expectEqual(disk, Data("disk".utf8))
    }
    static func testIsolatedBuildDoesNotFallBackToFusion() {
        expectEqual(desktopGatewayBackend(labOnly: true, selectedQEMU: false), .qemuSetup)
        expectEqual(desktopGatewayBackend(labOnly: false, selectedQEMU: false), .fusion)
        expectEqual(desktopGatewayBackend(labOnly: false, selectedQEMU: true), .qemu)
    }
    static func testQEMUForwardMustBeUniqueAndLoopbackBound() {
        let forward = "TCP[HOST_FORWARD] 11 127.0.0.1 56582 10.0.2.15 4040 0 0"
        let unrelated = "TCP[ESTABLISHED] 13 10.0.2.15 60000 192.0.2.1 443 0 0"
        expectEqual(qemuManagementPort(forward + "\r\n" + unrelated), 56582)
        expectNil(qemuManagementPort(forward.replacingOccurrences(of: "127.0.0.1", with: "0.0.0.0")))
        expectNil(qemuManagementPort(forward.replacingOccurrences(of: "10.0.2.15", with: "10.0.2.16")))
        expectNil(qemuManagementPort(forward + "\r\n" + forward))
        expectNil(qemuManagementPort(forward + "\n" + forward.replacingOccurrences(of: "127.0.0.1", with: "0.0.0.0")))
        expectNil(qemuManagementPort(forward.replacingOccurrences(of: "56582", with: "65536")))
    }
    static func testWANAloneCannotMakeConnectionsReady() {
        expectEqual(connectionSummary(wan: true, lan: true, dhcp: true, dns: true, capture: true, ap: false, wifi: false), .clientUnverified)
        expectEqual(connectionSummary(wan: true, lan: true, dhcp: true, dns: true, capture: true, ap: false, wifi: true), .accessPointUnreachable)
        expectEqual(connectionSummary(wan: true, lan: true, dhcp: true, dns: true, capture: true, ap: true, wifi: true), .verified)
        expectEqual(connectionSummary(wan: true, lan: false, dhcp: true, dns: true, capture: true, ap: true, wifi: true), .infrastructureIssue)
    }

    static func testPersistentFindingRequiresObservationAndAffirmativeRecovery() {
        let start = Date(timeIntervalSince1970: 100)
        var condition = PersistentConnectionFailure()
        condition.observe(healthy: false, at: start)
        condition.observe(healthy: nil, at: start.addingTimeInterval(60))
        expectFalse(condition.persistent)
        condition.observe(healthy: false, at: start.addingTimeInterval(61))
        expect(condition.persistent)
        condition.observe(healthy: nil, at: start.addingTimeInterval(120))
        expect(condition.persistent)
        condition.observe(healthy: true, at: start.addingTimeInterval(121))
        expectFalse(condition.persistent)
        expectEqual(condition.firstSeen, nil)
    }
    static func testOwnedSSHStartsFreshAndUsesOnlyPrivateControlSocket() {
        let socket = "/tmp/dcnmc-private/ssh"
        let args = ownedSSHArguments(alias: "nmc-gateway", socket: socket)
        expectEqual(args.last, "nmc-gateway")
        expect(args.contains("StrictHostKeyChecking=yes"))
        expect(args.contains("ClearAllForwardings=yes"))
        expect(args.contains("ExitOnForwardFailure=yes"))
        expectEqual(args.firstIndex(of: "-S").map { args[$0 + 1] }, socket)
        expectFalse(args.contains("-L"))
        expectFalse(args.contains("-J"))
    }

    static func testBackgroundLaunchOnlyStartsSelectedOfflineGateway() {
        expectEqual(gatewayLaunch(power: .running, requested: true, autoStart: true, manual: false, suppressed: false), .keepRunning)
        expectEqual(gatewayLaunch(power: .unselected, requested: true, autoStart: true, manual: false, suppressed: false), .discover)
        expectEqual(gatewayLaunch(power: .stopped, requested: true, autoStart: true, manual: false, suppressed: false), .start)
        expectEqual(gatewayLaunch(power: .suspended, requested: true, autoStart: true, manual: false, suppressed: false), .resume)
        expectEqual(gatewayLaunch(power: .stopped, requested: false, autoStart: true, manual: false, suppressed: false), .wait)
        expectEqual(gatewayLaunch(power: .suspended, requested: true, autoStart: false, manual: false, suppressed: false), .wait)
        expectEqual(gatewayLaunch(power: .stopped, requested: true, autoStart: true, manual: false, suppressed: true), .wait)
        expectEqual(gatewayLaunch(power: .stopped, requested: true, autoStart: false, manual: true, suppressed: false), .start)
    }

    static func testAdapterRequiresFreshSerialAndRoleEvidence() {
        let expected = EthernetIdentity(usbID: "0bda:8153", serial: "wan-serial", mac: "00:11:22:33:44:55", label: "WAN model")
        let other = EthernetIdentity(usbID: "0bda:8153", serial: "another-device", mac: "00:11:22:33:44:66", label: "WAN model")
        expectEqual(attachmentState(expected: expected, inRole: expected, guest: [expected], mac: [], carrier: true, freshGuest: true), .linked)
        expectEqual(attachmentState(expected: expected, inRole: expected, guest: [expected], mac: [], carrier: false, freshGuest: true), .noCarrier)
        expectEqual(attachmentState(expected: expected, inRole: other, guest: [expected, other], mac: [], carrier: true, freshGuest: true), .wrongRole)
        expectEqual(attachmentState(expected: expected, inRole: nil, guest: [], mac: [expected], carrier: false, freshGuest: true), .hostOnly)
        expectEqual(attachmentState(expected: expected, inRole: nil, guest: [], mac: [other], carrier: false, freshGuest: true), .notDetected)
        expectEqual(attachmentState(expected: expected, inRole: expected, guest: [expected], mac: [], carrier: true, freshGuest: false), .unverified)
    }
    static func testDiscoveryRequiresOneVMWithObservedGuestMAC() {
        let lab = VMCandidate(path: "/lab.vmx", name: "Client A", macs: ["00:11:22:33:44:55"])
        let gateway = VMCandidate(path: "/gateway.vmx", name: "Gateway", macs: ["00:11:22:33:44:56"])
        expectEqual(selectGateway([lab, gateway], guestMACs: ["00:11:22:33:44:56"]), gateway)
        expectNil(selectGateway([lab, gateway], guestMACs: []))
        expectNil(selectGateway([lab, gateway], guestMACs: lab.macs.union(gateway.macs)))
    }

    static func testTunnelReuseRequiresOpenSSHStrictVerificationAndExactEndpoint() {
        let command = "ssh -o StrictHostKeyChecking=yes -M -S /tmp/gw.sock -fNT -L 127.0.0.1:18080:127.0.0.1:8080 nmc-gateway"
        expectEqual(reusableMaster(command, alias: "nmc-gateway", local: 18080, remote: 8080), "/tmp/gw.sock")
        expectNil(reusableMaster(command.replacingOccurrences(of: "=yes", with: "=no"), alias: "nmc-gateway", local: 18080, remote: 8080))
        expectNil(reusableMaster(command, alias: "other", local: 18080, remote: 8080))
        expectNil(reusableMaster(command, alias: "nmc-gateway", local: 18080, remote: 8888))
        expectNil(reusableMaster("bash -c " + command, alias: "nmc-gateway", local: 18080, remote: 8080))
    }

    static func testClonedVirtualMACIsDisambiguatedByVMwareGuestAddress() {
        let shared: Set<String> = ["00:0c:29:4f:81:0d"]
        let gateway = VMCandidate(path: "/gateway.vmx", name: "gateway", macs: shared)
        let clone = VMCandidate(path: "/client.vmx", name: "client", macs: shared)
        let reports = [gateway.path: "172.16.0.19", clone.path: "10.0.10.12"]
        expectEqual(selectGateway([clone, gateway], guestMACs: shared,
                                  guestIPs: ["172.16.0.19", "10.0.10.1"], reportedIPs: reports), gateway)
        expectNil(selectGateway([clone, gateway], guestMACs: shared,
                               guestIPs: ["172.16.0.19", "10.0.10.12"], reportedIPs: reports))
    }

    static func testValidateAddressAndConstrainNavigationToExactOrigin() {
        expectFalse(validAlias("-oProxyCommand=evil"))
        expectFalse(validAlias("gateway && exit"))
        expect(validAlias("nmc-gateway"))
        expectFalse(validIPv4("10.0.10.122:80"))
        expectFalse(validIPv4("10.0.10.999"))
        expectFalse(validIPv4("127.0.0.1"))
        expect(validIPv4("10.0.10.122"))
        let origin = URL(string: "http://127.0.0.1:18080")!
        expect(sameOrigin(URL(string: "http://127.0.0.1:18080/devices/7")!, origin))
        expectFalse(sameOrigin(URL(string: "http://127.0.0.1:18081/")!, origin))
        expectFalse(sameOrigin(URL(string: "http://127.0.0.1@elsewhere:18080/")!, origin))
        expectFalse(sameOrigin(URL(string: "file:///tmp/test")!, origin))
    }
}

func expect(_ condition: @autoclosure () -> Bool, line: UInt = #line) {
    precondition(condition(), "Assertion failed at line \(line)")
}
func expectFalse(_ value: Bool, line: UInt = #line) { expect(!value, line: line) }
func expectNil<T>(_ value: T?, line: UInt = #line) { expect(value == nil, line: line) }
func expectEqual<T: Equatable>(_ lhs: T, _ rhs: T, line: UInt = #line) { expect(lhs == rhs, line: line) }

DesktopCoreTests.testDiscoveryRequiresOneVMWithObservedGuestMAC()
DesktopCoreTests.testTunnelReuseRequiresOpenSSHStrictVerificationAndExactEndpoint()
DesktopCoreTests.testClonedVirtualMACIsDisambiguatedByVMwareGuestAddress()
DesktopCoreTests.testValidateAddressAndConstrainNavigationToExactOrigin()
DesktopCoreTests.testOwnedSSHStartsFreshAndUsesOnlyPrivateControlSocket()
DesktopCoreTests.testBackgroundLaunchOnlyStartsSelectedOfflineGateway()
DesktopCoreTests.testWakeAndReconnectCoalesceWithoutGrantingAutomaticBoot()
DesktopCoreTests.testAdapterRequiresFreshSerialAndRoleEvidence()
DesktopCoreTests.testWANAloneCannotMakeConnectionsReady()
DesktopCoreTests.testPersistentFindingRequiresObservationAndAffirmativeRecovery()
DesktopCoreTests.testQEMUForwardMustBeUniqueAndLoopbackBound()
DesktopCoreTests.testIsolatedBuildDoesNotFallBackToFusion()
try await DesktopCoreTests.testManagedProvisioningPublishesOnlyAVerifiedCompleteAppliance()
print("13 desktop core tests passed.")
