import AppKit
import SwiftUI
import Virtualization

@MainActor
final class LabModel: ObservableObject {
    @Published var message = "Choose a prepared experimental appliance."
    @Published var busy = false
    @Published var origin: URL?
    @Published var directory: URL?
    private var provider: NativeProvider?
    private var listener: DashboardListener?
    var ownsAppliance: Bool { provider?.hasMachines == true }

    func choose() {
        let panel = NSOpenPanel()
        panel.title = "Choose an isolated DCNMC lab directory"
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        if panel.runModal() == .OK { directory = panel.url }
    }

    func showLogs() {
        guard let directory else { return }
        NSWorkspace.shared.activateFileViewerSelecting([directory])
    }

    func start() async {
        guard let directory, !busy, !ownsAppliance else { return }
        busy = true
        defer { busy = false }
        let candidate = NativeProvider(directory: directory)
        provider = candidate
        message = "Starting the Apple Virtualization gateway and its isolated client."
        do {
            try await candidate.start()
            message = "Waiting for Ubuntu provisioning and the virtio-socket dashboard. First boot installs packages."
            for _ in 0..<150 {
                if let (line, body) = try? await readManagement(candidate, path: "/healthz"),
                   line.contains(" 200 ") || line.contains(" 503 "),
                   let response = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                   let healthy = response["ok"] as? Bool {
                    let server = DashboardListener(provider: candidate)
                    origin = try server.start()
                    listener = server
                    message = healthy ? "Native lab online" : "Native lab reporting degraded health"
                    return
                }
                guard candidate.running else { throw NativeLabError.invalid("Ubuntu stopped while starting.") }
                try await Task.sleep(for: .seconds(2))
            }
            message = "Ubuntu has not reported a healthy dashboard. Review gateway.log in the lab folder."
        } catch { message = error.localizedDescription }
    }

    func stop() async -> Bool {
        guard !busy else { return false }
        busy = true
        defer { busy = false }
        listener?.stop()
        origin = nil
        message = "Requesting a graceful shutdown in both guests."
        do {
            try await provider?.stop()
            provider = nil
            listener = nil
            message = "Appliance stopped. The lab disks are ready to reopen."
            return true
        } catch {
            message = error.localizedDescription
            return false
        }
    }
}

struct LabWindow: View {
    @ObservedObject var model: LabModel

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Label("DCNMC Native Lab", systemImage: "point.3.connected.trianglepath.dotted").font(.headline)
                if model.origin != nil {
                    Text(model.message).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Choose Appliance…", action: model.choose).disabled(model.busy || model.ownsAppliance)
                Button("Start") { Task { await model.start() } }
                    .disabled(model.directory == nil || model.busy || model.ownsAppliance)
                Button("Show Logs", action: model.showLogs).disabled(model.directory == nil)
                Button("Stop") { Task { _ = await model.stop() } }.disabled(model.busy || !model.ownsAppliance)
            }.padding(15).background(Color(red: 0.08, green: 0.09, blue: 0.12))
            if let origin = model.origin {
                RestrictedWeb(origin: origin, path: "/", router: false).id(origin)
            } else {
                VStack(alignment: .leading, spacing: 12) {
                    if model.busy { ProgressView().controlSize(.small) }
                    Text(model.message).font(.headline)
                    if let directory = model.directory {
                        Text(directory.path).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    Text("Virtual WAN through macOS NAT · direct virtual Ethernet to the test client")
                        .foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading).padding(24)
            }
        }.background(Color(red: 0.055, green: 0.061, blue: 0.08)).foregroundStyle(.white)
        .preferredColorScheme(.dark)
    }
}

@MainActor
final class LabDelegate: NSObject, NSApplicationDelegate {
    let model = LabModel()
    var window: NSWindow?

    init(directory: URL?) {
        model.directory = directory
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1220, height: 780),
                              styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = "DCNMC Native Lab"
        window.contentView = NSHostingView(rootView: LabWindow(model: model))
        window.setContentSize(NSSize(width: 1220, height: 780))
        window.isReleasedWhenClosed = false
        window.center()
        self.window = window
        let menu = NSMenu()
        let item = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(NSMenuItem(title: "Show Lab", action: #selector(show), keyEquivalent: "0"))
        appMenu.items[0].target = self
        appMenu.addItem(.separator())
        appMenu.addItem(NSMenuItem(title: "Quit DCNMC Native Lab", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        item.submenu = appMenu
        menu.addItem(item)
        NSApp.mainMenu = menu
        show()
    }

    @objc func show() {
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        show()
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if model.busy { return .terminateCancel }
        if !model.ownsAppliance { return .terminateNow }
        Task { sender.reply(toApplicationShouldTerminate: await model.stop()) }
        return .terminateLater
    }
}

@main
struct NativeLab {
    @MainActor
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.first == "--capabilities" {
            print("Virtualization supported: \(VZVirtualMachine.isSupported)")
            print("Runtime USB passthrough class: \(NSClassFromString("VZUSBPassthroughDeviceConfiguration") != nil)")
            print("Reported bridge interfaces: \(VZBridgedNetworkInterface.networkInterfaces.map(\.identifier).joined(separator: ", "))")
            if args.count == 2 {
                do { print(try NativeProvider(directory: URL(fileURLWithPath: args[1])).validatePhysicalBridge()) }
                catch { print(error.localizedDescription); exit(1) }
            }
            return
        }
        if args.count == 2 && ["--verify", "--acceptance", "--probe"].contains(args[0]) {
            let provisionOnly = args[0] == "--probe"
            let provider = NativeProvider(directory: URL(fileURLWithPath: args[1], isDirectory: true),
                                          useClient: !provisionOnly)
            do {
                try await provider.start()
                print(provisionOnly ? "Apple Virtualization started the isolated gateway."
                      : "Apple Virtualization started the experimental gateway and LAN client.")
                fflush(stdout)
                var completed = false
                for _ in 0..<150 {
                    let log = try? String(contentsOf: provider.directory.appendingPathComponent("gateway.log"), encoding: .utf8)
                    if log?.contains("NATIVE LAB provisioning failed") == true {
                        throw NativeLabError.invalid("Ubuntu provisioning failed. See gateway.log.")
                    }
                    if args[0] == "--probe",
                       let (line, body) = try? await readManagement(provider, path: "/healthz") {
                        print("Host-only vsock /healthz: \(line) \(String(decoding: body, as: UTF8.self))")
                        completed = true
                        break
                    }
                    if let (line, health) = try? await readManagement(provider, path: "/healthz"),
                       line.contains(" 200 "), let status = try? JSONSerialization.jsonObject(with: health) as? [String: Any],
                       let (liveLine, body) = try? await readManagement(provider, path: "/api/live"),
                       liveLine.contains(" 200 "), let live = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                       let rows = live["devices"] as? [[String: Any]],
                       let client = rows.first(where: { ($0["ip"] as? String) == "172.28.50.16" }),
                       (client["mac"] as? String) == "02:dc:4e:00:00:03",
                       (client["upload_bytes"] as? Int ?? 0) > 0,
                       (client["download_bytes"] as? Int ?? 0) > 0 {
                        print("vsock /healthz: \(line)")
                        for label in ["capture_state", "dhcp_active_leases", "classification", "history", "enforcement_synchronized"] {
                            print("\(label): \(status[label] ?? "unavailable")")
                        }
                        print("Isolated client attributed with captured bytes in both directions: \(client)")
                        completed = true
                        break
                    }
                    guard provider.running else { break }
                    try await Task.sleep(for: .seconds(2))
                }
                if completed && args[0] == "--acceptance" {
                    let server = DashboardListener(provider: provider)
                    let origin = try server.start()
                    print("Isolated dashboard for acceptance: \(origin.absoluteString)")
                    fflush(stdout)
                    try await Task.sleep(for: .seconds(180))
                    server.stop()
                }
                try await provider.stop()
                print("All started Ubuntu guests confirmed shutdown.")
                if !completed { throw NativeLabError.invalid("Timed out waiting for the complete appliance. Inspect both serial logs.") }
            } catch {
                try? await provider.stop()
                print(error.localizedDescription)
                exit(1)
            }
            return
        }
        let directory = args.count == 2 && args[0] == "--open-lab"
            ? URL(fileURLWithPath: args[1], isDirectory: true) : nil
        let delegate = LabDelegate(directory: directory)
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        app.delegate = delegate
        app.run()
    }
}
