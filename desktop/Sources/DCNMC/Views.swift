import AppKit
import DesktopCore
import SwiftUI
import WebKit

enum Palette {
    static let background = Color(red: 0.058, green: 0.064, blue: 0.084)
    static let sidebar = Color(red: 0.077, green: 0.083, blue: 0.111)
    static let panel = Color(red: 0.089, green: 0.097, blue: 0.133)
    static let edge = Color(red: 0.170, green: 0.183, blue: 0.244)
    static let accent = Color(red: 0.74, green: 0.73, blue: 0.99)
    static let mint = Color(red: 0.51, green: 0.88, blue: 0.75)
    static let warn = Color(red: 0.96, green: 0.75, blue: 0.51)
    static let secondary = Color(red: 0.66, green: 0.70, blue: 0.81)
}

struct Workspace: View {
    @ObservedObject var model: DesktopModel
    @State private var proposedAction: GatewayAction?
    @State private var showConfirmation = false
    @State private var setup = false
    @State private var settingsAlias = ""
    @State private var settingsAP = ""
    @State private var settingsSSID = ""
    @State private var settingsBridge = false
    @State private var background = true
    @State private var boot = true
    @State private var preferencesNotice = ""
    @State private var wifiIP = ""

    var body: some View {
        HStack(spacing: 0) {
            sidebar
            Divider().overlay(Palette.edge)
            VStack(spacing: 0) {
                toolbar
                Divider().overlay(Palette.edge)
                main.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .background(Palette.background)
        .foregroundStyle(Color.white)
        .preferredColorScheme(.dark)
        .tint(Palette.accent)
        .alert(proposedAction?.title ?? "Gateway action", isPresented: $showConfirmation) {
            Button("Cancel", role: .cancel) {}
            if let action = proposedAction {
                Button(action.title, role: action == .start ? nil : .destructive) {
                    Task { await model.operate(action) }
                }
            }
        } message: { Text(proposedAction?.impact ?? "") }
        .sheet(isPresented: $setup) { setupSheet }
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .font(.system(size: 17, weight: .medium)).foregroundStyle(Palette.accent)
                    .frame(width: 33, height: 33)
                    .background(Palette.accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 9))
                Text("DCNMC").font(.system(size: 17, weight: .semibold))
            }
            .padding(.leading, 7).padding(.bottom, 16)
            ForEach(Page.allCases) { page in
                Button {
                    if model.page == .accessPoint && page != .accessPoint { Task { await model.closeRouter() } }
                    model.page = page
                } label: {
                    Label(page.rawValue, systemImage: page.icon)
                        .labelStyle(.titleAndIcon)
                        .font(.system(size: 13, weight: model.page == page ? .semibold : .medium))
                        .foregroundStyle(model.page == page ? Color.white : Palette.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 9).padding(.vertical, 9)
                        .background(model.page == page ? Palette.accent.opacity(0.14) : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(model.page == page ? .isSelected : [])
            }
            Spacer()
            Text(model.vm?.name ?? "Gateway setup")
                .font(.system(size: 12, weight: .semibold))
            Text(model.power).font(.system(size: 11)).foregroundStyle(Palette.secondary)
        }
        .padding(13)
        .frame(width: 166)
        .frame(maxHeight: .infinity)
        .background(Palette.sidebar)
    }

    private var toolbar: some View {
        HStack {
            Text(model.page.rawValue).font(.system(size: 13, weight: .semibold))
            Spacer()
            if model.busy && model.dashboard == nil { ProgressView().controlSize(.small).padding(.trailing, 5) }
            Circle().fill(model.statusColor).frame(width: 7, height: 7)
            Text(model.stage).font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.secondary)
        }
        .padding(.horizontal, 17).frame(height: 44)
        .background(Palette.sidebar)
    }

    @ViewBuilder
    private var main: some View {
        switch model.page {
        case .network: gateway("/")
        case .traffic: gateway("/traffic")
        case .policies: gateway("/operator")
        case .findings:
            if model.usingQEMU { gateway("/security") } else { findings }
        case .connections: native {
            if model.backend != .fusion { qemuStatus } else { connections }
        }
        case .accessPoint:
            if model.usingQEMU { native { qemuStatus } } else { accessPoint }
        case .system:
            if model.usingQEMU { gateway("/system") }
            else if model.showGatewayHealth && model.dashboard != nil {
                VStack(spacing: 0) {
                    subnav("Gateway diagnostics", back: { model.showGatewayHealth = false })
                    gateway("/system")
                }
            } else { native { system } }
        case .settings: native { settings }
        }
    }

    private var qemuStatus: some View {
        VStack(alignment: .leading, spacing: 16) {
            header("QEMU gateway lab", "This appliance uses a virtual LAN and the Mac’s upstream connection.")
            card("Appliance", icon: "cpu") {
                row("Power", model.power)
                row("Dashboard", model.dashboard == nil ? "Unavailable" : "Connected over local forwarding")
                if model.backend == .qemuSetup, model.qemuTemplate != nil {
                    Text("DCNMC installs the bundled Linux appliance in this Mac account’s application data.")
                }
                row("Capture", model.qemuHealth?.capture_state ?? "Unverified")
                if let error = model.error { Text(error).foregroundStyle(Palette.warn) }
                HStack {
                    retryButton
                    Button("Shut down gateway") { Task { await model.stopQEMU() } }
                        .disabled(model.busy || model.power != "Running")
                }
            }
        }
    }

    private func subnav(_ title: String, back: @escaping () -> Void) -> some View {
        HStack {
            Button(action: back) { Label("Back", systemImage: "chevron.left") }
            Text(title).font(.headline)
            Spacer()
        }.padding(.horizontal, 18).padding(.vertical, 10).background(Palette.panel)
    }

    @ViewBuilder
    private func gateway(_ path: String) -> some View {
        if let origin = model.dashboard {
            RestrictedWeb(origin: origin, path: path, router: false).id(origin)
        } else {
            native {
                header("Gateway dashboard", model.error ?? "Waiting for a verified management connection.")
                if let previous = model.previous {
                    row("Last available check", "\(previous.status) · \(previous.checked.formatted())")
                }
                HStack {
                    Button("View connections") { model.page = .connections }.buttonStyle(.borderedProminent)
                    if !model.permissionRequired { retryButton }
                }
                if model.permissionRequired { permissionCard }
            }
        }
    }

    private func native<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18, content: content)
                .frame(maxWidth: 940, alignment: .leading)
                .padding(28)
                .frame(maxWidth: .infinity, alignment: .top)
        }
        .background(Palette.background)
    }

    private func header(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.system(size: 28, weight: .semibold, design: .default))
            Text(detail).font(.subheadline).foregroundStyle(Palette.secondary).fixedSize(horizontal: false, vertical: true)
        }.padding(.bottom, 3)
    }

    private func card<Content: View>(_ title: String, icon: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(title, systemImage: icon).font(.system(size: 14, weight: .semibold)).foregroundStyle(Palette.accent)
            content()
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.panel, in: RoundedRectangle(cornerRadius: 11))
        .overlay(RoundedRectangle(cornerRadius: 11).strokeBorder(Palette.edge, lineWidth: 1))
    }

    private func row(_ name: String, _ value: String, ok: Bool? = nil) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            if let ok { Circle().fill(ok ? Palette.mint : Palette.warn).frame(width: 6, height: 6) }
            Text(name).foregroundStyle(Palette.secondary)
            Spacer(minLength: 12)
            Text(value).multilineTextAlignment(.trailing).textSelection(.enabled)
        }
        .font(.system(size: 12))
        .frame(maxWidth: .infinity)
    }

    private var retryButton: some View {
        Button {
            Task { await model.refresh(manually: true, boot: true) }
        } label: { Label("Start or reconnect", systemImage: "arrow.clockwise") }
        .disabled(model.busy)
    }

    private var permissionCard: some View {
        card("Local Network permission", icon: "lock.shield") {
            Text("macOS controls access to the gateway VM. Choose Allow if asked, then DCNMC can open its own verified SSH connection.")
            HStack {
                Button("Request Local Network access") {
                    Task { await model.refresh(manually: true, requestPermission: true) }
                }.buttonStyle(.borderedProminent).disabled(model.busy)
                Button("Open Local Network Settings") { model.openPrivacySettings() }
                Button("Retry connection") { Task { await model.refresh(manually: true) } }.disabled(model.busy)
            }
        }
    }

    private var connections: some View {
        VStack(alignment: .leading, spacing: 16) {
            header("Physical connections", "Trace the connection from the upstream Ethernet port to devices on Wi-Fi.")
            HStack(alignment: .top, spacing: 6) {
                topology("Internet", "globe", model.liveGuestEvidence ? model.guest?.flags["https"] : nil)
                Image(systemName: "chevron.right").foregroundStyle(Palette.secondary).padding(.top, 14)
                topology("WAN", "cable.connector", model.liveGuestEvidence ? model.guest?.wan.carrier : nil)
                Image(systemName: "chevron.right").foregroundStyle(Palette.secondary).padding(.top, 14)
                topology("Ubuntu", "server.rack", model.power == "Running")
                Image(systemName: "chevron.right").foregroundStyle(Palette.secondary).padding(.top, 14)
                topology("LAN", "cable.connector", model.liveGuestEvidence ? model.guest?.lan.carrier : nil)
                Image(systemName: "chevron.right").foregroundStyle(Palette.secondary).padding(.top, 14)
                topology("Access point", "wifi", model.liveGuestEvidence ? model.guest?.ap?.reachable : nil)
                Image(systemName: "chevron.right").foregroundStyle(Palette.secondary).padding(.top, 14)
                topology("Devices", "iphone.and.arrow.forward", model.wifiVerified ? true : nil)
            }
            HStack {
                Button("Connection setup") { setup = true }.buttonStyle(.borderedProminent)
                retryButton
                Spacer()
                Button("Open gateway console") { model.console() }.disabled(model.power != "Running")
            }
            Text("When closing the Fusion gateway console, choose Run in Background to keep connected devices online.")
                .font(.caption).foregroundStyle(Palette.secondary)
            if let error = model.error { Label(error, systemImage: "exclamationmark.circle").foregroundStyle(Palette.warn) }
            if model.permissionRequired { permissionCard }
            if !model.liveGuestEvidence, let checked = model.verifiedAt ?? model.previous?.checked {
                Text("Last verified \(checked.formatted()). Current Ubuntu and attachment status unavailable.")
                    .font(.caption).foregroundStyle(Palette.secondary)
            }
            HStack(alignment: .top, spacing: 12) {
                adapter(.wan)
                adapter(.lan)
            }
            if let guest = model.guest {
                if let checked = model.verifiedAt { Text("Guest evidence checked \(checked.formatted(date: .omitted, time: .standard))").foregroundStyle(Palette.secondary).font(.caption) }
                card(model.liveGuestEvidence ? "Connectivity checks" : "Last observed connectivity", icon: "waveform.path") {
                    row("Upstream router", guest.upstream.isEmpty ? "No default IPv4 route" : guest.upstream)
                    row("Gateway Internet", guest.flags["https"] == true ? "Verified · HTTPS 204" : "Probe failed", ok: guest.flags["https"])
                    row("Wired authorization", guest.flags["https"] == true ? "Upstream permits probe traffic" :
                        guest.flags["ask4Portal"] == true ? "ASK4 sign-in required" :
                        guest.flags["portal"] == true ? "Possible captive portal" : "Unverified")
                    row("Ubuntu DHCP", guest.flags["dhcp"] == true ? "Running · \(guest.activeLeases) unexpired leases" : "Inactive or unverified", ok: guest.flags["dhcp"])
                    row("LAN DNS", guest.flags["dns"] == true ? "Resolved example.com" : "Probe failed", ok: guest.flags["dns"])
                    row("IPv4 forwarding", guest.flags["forwarding"] == true ? "Enabled" : "Disabled or unverified", ok: guest.flags["forwarding"])
                    row("NAT", guest.flags["wanMasquerade"] == true ? "WAN masquerade rule found" : "WAN masquerade unverified", ok: guest.flags["wanMasquerade"])
                    row("Internet forwarding evidence", guest.natPackets.map { $0 > 0 ? "\($0) WAN masquerade counter hits" : "No hits since the current rule was loaded" } ?? "No counter available")
                    row("Capture", guest.health?.capture_state?.capitalized ?? "Unverified", ok: guest.health?.capture_state.map { $0 == "healthy" })
                    row("Access point discovery", guest.ap.map { "\($0.ip) · \($0.source)" } ?? "No candidate found")
                    row("Access point management", guest.ap.map { $0.reachable ? "Verified · HTTP \($0.http ?? "—")" : $0.identityConflict ? "Address belongs to another MAC" : "HTTP unanswered" } ?? "Unverified",
                        ok: guest.ap?.reachable)
                    if let ap = guest.ap, !ap.reachable {
                        Button("Review access point") { model.page = .accessPoint }
                    }
                    Link("ASK4 wired registration", destination: URL(string: "https://support.ask4.com/hc/en-gb/articles/29085416273693-Adding-a-wired-device")!)
                        .font(.system(size: 12))
                }
                if model.liveGuestEvidence { wifiVerification }
            }
        }
    }

    private var wifiVerification: some View {
        card("Wi-Fi client check", icon: "wifi") {
            if let proof = model.wifiProof {
                row(model.wifiVerified ? "Verified Wi-Fi client" : "Previous Wi-Fi check",
                    "\(proof.ip) · DCNMC device \(proof.deviceID) · \(proof.checked.formatted(date: .omitted, time: .shortened))")
            }
            Text("Join \(model.preferences.ssid.isEmpty ? "the access point’s Wi-Fi" : model.preferences.ssid) on a client. Open an HTTPS site and enter the IPv4 address shown in that client’s Wi-Fi details.")
                .font(.subheadline).foregroundStyle(Palette.secondary)
            HStack {
                TextField("Client Wi-Fi IPv4 address", text: $wifiIP).frame(maxWidth: 240)
                Button("Check client") { Task { await model.checkWiFi(wifiIP) } }.disabled(!validIPv4(wifiIP) || model.busy)
                Button("Confirm HTTPS worked on this client") { model.confirmWiFi() }
                    .disabled(!model.canConfirmWiFi || model.guest?.wifi?.ip != wifiIP || model.busy)
            }
            if let wifi = model.guest?.wifi, wifi.ip == wifiIP {
                row("DHCP lease", wifi.mac ?? "No matching unexpired lease")
                row("Separate DCNMC identity", wifi.deviceID.map { "Device \($0)" } ?? "No matching IP and MAC")
                row("Current client traffic", wifi.bidirectional ? "Upload and download observed" : "Waiting for traffic in both directions")
            }
        }.onAppear { if wifiIP.isEmpty { wifiIP = model.preferences.wifiClientIP } }
    }

    private func topology(_ title: String, _ symbol: String, _ healthy: Bool?) -> some View {
        VStack(spacing: 7) {
            Image(systemName: symbol).font(.system(size: 17, weight: .medium))
                .foregroundStyle(healthy == true ? Palette.mint : healthy == false ? Palette.warn : Palette.secondary)
                .frame(width: 45, height: 45)
                .background(Palette.panel, in: Circle())
                .overlay(Circle().strokeBorder(Palette.edge))
            Text(title).font(.system(size: 11, weight: .medium)).lineLimit(1)
        }.frame(maxWidth: .infinity)
    }

    private func adapter(_ role: EthernetRole) -> some View {
        let adapter = model.adapter(role)
        let expected = model.expectedAdapter(role)
        let state = model.adapterState(role)
        let hostMatch = model.usb.contains { expected?.matches($0.ethernetIdentity) == true }
        return card(role == .wan ? "WAN · Upstream" : "LAN · Clients", icon: "cable.connector") {
            Text(expected?.label ?? "Adapter unverified")
                .font(.system(size: 14, weight: .medium))
            Label(state.rawValue, systemImage: state == .linked ? "checkmark.circle" : "exclamationmark.circle")
                .font(.subheadline).foregroundStyle(state == .linked ? Palette.mint : Palette.warn)
            row("Cable destination", role.cable)
            row("macOS USB registry", hostMatch ? "Matching hardware" : "No matching host entry")
            if let adapter, model.liveGuestEvidence, adapter.present {
                row("Ubuntu interface", adapter.name)
                row("IPv4", adapter.address.isEmpty ? "Unassigned" : adapter.address)
            }
            if let expected {
                row("USB vendor / product", expected.usbID)
                if !expected.serial.isEmpty { row("USB serial", expected.serial) }
            }
            if state != .linked { Text(attachmentGuidance(role, state)).font(.caption).foregroundStyle(Palette.secondary) }
        }
    }

    private func attachmentGuidance(_ role: EthernetRole, _ state: AttachmentState) -> String {
        switch state {
        case .linked: return "The guest reports this adapter with Ethernet carrier."
        case .noCarrier: return "Check the Ethernet cable between this adapter and the \(role.cable)."
        case .wrongRole: return "The USB identity and Ubuntu role disagree. Check which adapter is connected to the \(role.cable) and review the guest route or LAN setting."
        case .hostOnly: return "In the gateway console, use Virtual Machine → USB & Bluetooth to connect this adapter, then check again."
        case .notDetected: return "Plug the USB adapter into the Mac and check Fusion’s USB & Bluetooth menu. Ubuntu has no match for the saved hardware."
        case .unverified: return "Connect to the gateway to verify USB assignment and Ethernet carrier."
        }
    }

    @ViewBuilder
    private var accessPoint: some View {
        if let router = model.router {
            VStack(spacing: 0) {
                subnav("Isolated router administration", back: { Task { await model.closeRouter() } })
                RestrictedWeb(origin: router, path: "/", router: true).id(router)
            }
        } else {
            native {
                header("Access point", "Wi-Fi hardware and management on the gateway LAN.")
                if let ap = model.guest?.ap {
                    card(ap.name, icon: "wifi") {
                        row("Management address", ap.ip)
                        row("Address source", ap.source)
                        if !ap.expectedMAC.isEmpty { row("Expected MAC", ap.expectedMAC) }
                        row("Ethernet evidence", ap.ethernetSeen == true ? "Frame seen from expected MAC" : "No matching frame recorded in this check")
                        row("IPv4 neighbour", ap.identityConflict ? "Different MAC at this address" : ap.neighbourState.flatMap { $0.isEmpty ? nil : $0 } ?? "Unverified")
                        row("Router HTTP", ap.reachable ? "Reachable · HTTP \(ap.http ?? "—")" : "Unreachable", ok: ap.reachable)
                        row("SSID", model.preferences.ssid.isEmpty ? "Verify in router administration" : "\(model.preferences.ssid) · saved")
                        row("Operating mode", model.preferences.bridge ? "Bridge · operator confirmed" : "Unverified")
                        row("DHCP evidence", model.guest?.flags["dhcp"] == true ? "Ubuntu dnsmasq is active" : "Unverified")
                        row("Wi-Fi client check", model.wifiVerified ? "Operator confirmed HTTPS with a matching live identity" : "Independent check pending")
                        if !ap.reachable {
                            Text(ap.identityConflict ? "Verify the access point’s identity before opening administration." :
                                "Wi-Fi forwarding can still work when the router login is unreachable. Check the client path in Connections before restarting the access point.")
                                .foregroundStyle(Palette.secondary).font(.subheadline)
                            Button("Recheck access point") { Task { await model.refresh(manually: true) } }.disabled(model.busy)
                        }
                        Button("Open router administration") { Task { await model.openRouter() } }
                            .buttonStyle(.borderedProminent).disabled(!ap.reachable || model.busy || model.dashboard == nil)
                    }
                    Text("Use the router’s wireless settings to change its SSID. Applying changes may disconnect Wi-Fi clients.")
                        .foregroundStyle(Palette.secondary)
                } else {
                    Text("No management address verified on the LAN. Enter the router’s IPv4 address in Settings.")
                        .foregroundStyle(Palette.secondary)
                }
                Button("Access point settings") { model.page = .settings }
            }
        }
    }

    @ViewBuilder
    private var findings: some View {
        if model.showDeviceFindings && model.dashboard != nil {
            VStack(spacing: 0) {
                subnav("Device observations", back: { model.showDeviceFindings = false })
                gateway("/security")
            }
        } else {
            native {
                header("Findings", "Investigate observations from gateway diagnostics and the device detection engine.")
                HStack {
                    Button("Device observations") { model.showDeviceFindings = true }
                        .buttonStyle(.borderedProminent).disabled(model.dashboard == nil)
                    Spacer()
                    Toggle("Show dismissed", isOn: $model.displayReviewed)
                }
                let open = model.findings.filter { model.displayReviewed || !model.dismissed.contains($0.id) }
                if open.isEmpty {
                    Text(model.verifiedAt == nil ? "No verified gateway diagnostics are available." : "No open findings from the latest connection check.")
                        .foregroundStyle(Palette.secondary)
                }
                ForEach(open) { finding in
                    card(finding.title, icon: "exclamationmark.circle") {
                        Text(finding.evidence).font(.subheadline)
                        Text(finding.next).font(.subheadline).foregroundStyle(Palette.secondary)
                        HStack {
                            Button("Investigate") { model.page = finding.page }
                            Button(model.reviewed.contains(finding.id) ? "Acknowledged" : "Acknowledge") { model.review(finding, dismiss: false) }
                                .disabled(model.reviewed.contains(finding.id))
                            Button(model.dismissed.contains(finding.id) ? "Dismissed" : "Dismiss") { model.review(finding, dismiss: true) }
                                .disabled(model.dismissed.contains(finding.id))
                        }
                    }
                }
            }
        }
    }

    private var system: some View {
        VStack(alignment: .leading, spacing: 16) {
            header("Gateway health", "Ubuntu keeps routing when you close or quit DCNMC.")
            card("Verified services", icon: "waveform.path.ecg") {
                if let guest = model.guest {
                    row("Capture", guest.health?.capture_state?.capitalized ?? "Unverified")
                    if let socket = guest.health?.capture_socket {
                        row("Socket drops", "\(socket.dropped_packets) / \(socket.offered_packets) admitted")
                    }
                    if let classifier = guest.health?.classification {
                        row("Classifier", "\(classifier.backend) \(classifier.version ?? "")", ok: classifier.healthy)
                    }
                    if let history = guest.health?.history {
                        row("Flow storage", "\(history.pending ?? 0) pending · \(history.dropped ?? 0) dropped writes", ok: history.healthy)
                    }
                    row("Kernel policy", guest.health?.enforcement_synchronized == true ? "Synchronized" : "Unverified",
                        ok: guest.health?.enforcement_synchronized)
                    row("Reliability recorder", guest.flags["recording"] == true ? "Running" : "Inactive or unverified",
                        ok: guest.flags["recording"])
                    if let verifiedAt = model.verifiedAt { row("Last guest check", verifiedAt.formatted()) }
                } else { Text("Waiting for guest diagnostics.").foregroundStyle(Palette.secondary) }
                Button("Detailed health and loss history") { model.showGatewayHealth = true }.disabled(model.dashboard == nil)
            }
            card("Lifecycle controls", icon: "power") {
                HStack {
                    retryButton
                    Button("Disconnect interface") { Task { await model.disconnect() } }
                        .disabled(model.busy || model.paused)
                }
                HStack {
                    ForEach(GatewayAction.allCases) { action in
                        Button(action.title, role: action == .shutdown ? .destructive : nil) {
                            proposedAction = action
                            showConfirmation = true
                        }
                        .disabled(model.busy || model.paused || model.verifiedAt == nil || model.power != "Running")
                    }
                }
            }
        }
    }

    private var settings: some View {
        VStack(alignment: .leading, spacing: 16) {
            header("Desktop settings", "Choose the gateway and manage desktop startup.")
            card("Virtualisation", icon: "cpu") {
                row("Provider", model.backend == .fusion ? "VMware Fusion" : "QEMU lab")
                if model.usingQEMU {
                    Text(model.qemuDirectory).textSelection(.enabled).font(.caption)
                    if !isQEMULabBuild {
                        Button("Use VMware gateway") { Task { await model.changeBackend(to: "") } }
                            .disabled(model.busy || model.power != "Powered off")
                    }
                } else if model.qemuTemplate != nil {
                    Button("Set up the bundled appliance") { Task { await model.refresh(manually: true, boot: true) } }
                        .disabled(model.busy)
                } else {
                    Button("Open isolated QEMU appliance…") { Task { await model.chooseQEMU() } }
                        .disabled(model.busy)
                }
            }
            card("Gateway", icon: "server.rack") {
                row("Selected VM", model.vm?.name ?? "Discover from the running SSH guest")
                Button("Choose existing VM…") { model.chooseVM() }.disabled(model.busy)
                TextField("SSH alias", text: $settingsAlias)
                Text("Use an existing OpenSSH profile with a verified host key. SSH keys and passwords stay outside DCNMC.")
                    .foregroundStyle(Palette.secondary).font(.caption)
                Toggle("Start or resume the selected gateway when DCNMC launches", isOn: $boot)
                Toggle("Keep desktop status checks running after the window closes", isOn: $background)
            }
            card("Access point", icon: "wifi") {
                TextField("Management IPv4 address (optional)", text: $settingsAP)
                TextField("Current SSID (optional)", text: $settingsSSID)
                Toggle("I verified this access point is in bridge mode", isOn: $settingsBridge)
            }
            Button("Save preferences") {
                guard (settingsAlias.isEmpty || validAlias(settingsAlias)), (settingsAP.isEmpty || validIPv4(settingsAP)) else {
                    preferencesNotice = "Enter a valid SSH alias and an IPv4 address, or leave them blank for discovery."
                    return
                }
                model.preferences.alias = settingsAlias
                if model.preferences.accessPointAddress != settingsAP { model.preferences.accessPointMAC = "" }
                model.preferences.accessPointAddress = settingsAP
                model.preferences.ssid = String(settingsSSID.prefix(64))
                model.preferences.bridge = settingsBridge
                model.preferences.autoStart = boot
                model.preferences.background = background
                preferencesNotice = "Preferences saved."
                Task { await model.refresh(manually: true) }
            }
            .buttonStyle(.borderedProminent).disabled(model.busy)
            if !preferencesNotice.isEmpty { Text(preferencesNotice).font(.caption).foregroundStyle(Palette.secondary) }
        }.onAppear {
            settingsAlias = model.preferences.alias
            settingsAP = model.preferences.accessPointAddress
            settingsSSID = model.preferences.ssid
            settingsBridge = model.preferences.bridge
            background = model.preferences.background
            boot = model.preferences.autoStart
        }
    }

    private var setupSheet: some View {
        VStack(alignment: .leading, spacing: 17) {
            header("Connect the gateway", "Work from the upstream wall port toward the Wi-Fi devices.")
            ForEach(EthernetRole.allCases) { role in
                card("\(role.rawValue) · \(model.expectedAdapter(role)?.label ?? "Ethernet adapter")", icon: role == .wan ? "1.circle" : "2.circle") {
                    let state = model.adapterState(role)
                    Text("Connect the Ethernet cable to the \(role.cable).")
                    row("Adapter", state.rawValue, ok: state == .linked)
                    Text(attachmentGuidance(role, state)).font(.subheadline).foregroundStyle(Palette.secondary)
                }
            }
            card("Wi-Fi access point", icon: "3.circle") {
                Text("Use access point or bridge mode so Ubuntu supplies DHCP and sees each client before upstream NAT.")
                row("Management", model.guest?.ap?.reachable == true ? "Reachable from Ubuntu" : "Unverified", ok: model.guest?.ap?.reachable)
            }
            HStack {
                Button("Open gateway console") { model.console() }.disabled(model.power != "Running")
                    .help("Open the gateway console, then use Virtual Machine → USB & Bluetooth.")
                Button("Verify Ethernet attachment") { Task { await model.refresh(manually: true) } }.disabled(model.busy)
                Spacer()
                Button("Done") { setup = false }.buttonStyle(.borderedProminent)
            }
        }.padding(24).frame(width: 550)
    }
}

extension GatewayAction {
    var title: String {
        switch self {
        case .start: return "Start Monitoring"
        case .stop: return "Stop Monitoring"
        case .restart: return "Restart Monitoring"
        case .shutdown: return "Shut Down Gateway"
        }
    }
    var impact: String {
        switch self {
        case .start: return "Ubuntu will start capture and reconcile saved enforcement policies."
        case .stop: return "Capture and the dashboard will stop. Monitoring-owned restrictions and shaping may be interrupted."
        case .restart: return "Capture and the dashboard will reconnect. Monitoring-owned enforcement may briefly be interrupted."
        case .shutdown: return "Devices using this gateway will lose Internet access, DHCP and DNS until Ubuntu starts again."
        }
    }
}
