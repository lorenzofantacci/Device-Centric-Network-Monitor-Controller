import AppKit
import Darwin
import SwiftUI

@MainActor
final class DesktopApp: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let model = DesktopModel()
    private var window: NSWindow?
    private var status: NSStatusItem?
    private var timer: Timer?
    private var lock: Int32 = -1

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard claimInstance() else {
            NSRunningApplication.runningApplications(withBundleIdentifier: Bundle.main.bundleIdentifier ?? "org.dcnmc.desktop")
                .first { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }?.activate()
            NSApp.terminate(nil)
            return
        }
        installMenus()
        showWorkspace()
        Task { await model.refresh(boot: true) }
        timer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.window?.isVisible == true || self.model.preferences.background else { return }
                await self.model.refresh()
            }
        }
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(resumeChecks),
                                                           name: NSWorkspace.didWakeNotification, object: nil)
    }

    private func claimInstance() -> Bool {
        let directory = desktopSupportDirectory()
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            lock = Darwin.open(directory.appendingPathComponent("desktop.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
            return lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0
        } catch { return false }
    }

    private func item(_ title: String, _ selector: Selector, key: String = "") -> NSMenuItem {
        let item = NSMenuItem(title: title, action: selector, keyEquivalent: key)
        item.target = self
        return item
    }

    private func menu(_ title: String, _ items: [NSMenuItem], _ bar: NSMenu) -> NSMenu {
        let menu = NSMenu(title: title)
        items.forEach(menu.addItem)
        let root = NSMenuItem()
        root.title = title
        root.submenu = menu
        bar.addItem(root)
        return menu
    }

    private func installMenus() {
        let bar = NSMenu()
        _ = menu("DCNMC", [
            item("About DCNMC", #selector(about)),
            item("Settings…", #selector(settings), key: ","),
            .separator(),
            item("Quit DCNMC", #selector(quit), key: "q")
        ], bar)
        _ = menu("View", [
            item("Show DCNMC", #selector(showWorkspace), key: "0"),
            item("Start or Reconnect Gateway", #selector(reconnect), key: "r"),
            item("Disconnect Interface", #selector(disconnect))
        ], bar)
        _ = menu("Edit", [
            NSMenuItem(title: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x"),
            NSMenuItem(title: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c"),
            NSMenuItem(title: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v"),
            NSMenuItem(title: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        ], bar)
        let windowMenu = menu("Window", [
            NSMenuItem(title: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"),
            NSMenuItem(title: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        ], bar)
        NSApp.mainMenu = bar
        NSApp.windowsMenu = windowMenu
        let statusMenu = NSMenu()
        statusMenu.delegate = self
        statusMenu.addItem(item("Gateway status", #selector(system)))
        statusMenu.addItem(item("Show DCNMC", #selector(showWorkspace)))
        statusMenu.addItem(item("Start or reconnect", #selector(reconnect)))
        statusMenu.addItem(item("Disconnect interface", #selector(disconnect)))
        statusMenu.addItem(.separator())
        statusMenu.addItem(item("Quit DCNMC", #selector(quit)))
        status = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        let image = NSImage(systemSymbolName: "point.3.connected.trianglepath.dotted", accessibilityDescription: "DCNMC gateway status")
        image?.isTemplate = true
        status?.button?.image = image
        status?.button?.toolTip = "DCNMC Gateway"
        status?.menu = statusMenu
    }

    @objc private func showWorkspace() {
        if window == nil {
            let view = NSHostingView(rootView: Workspace(model: model))
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1280, height: 810),
                                  styleMask: [.titled, .closable, .miniaturizable, .resizable],
                                  backing: .buffered, defer: false)
            window.title = "DCNMC"
            window.titleVisibility = .visible
            window.contentMinSize = NSSize(width: 845, height: 575)
            window.contentViewController = NSViewController()
            window.contentViewController?.view = view
            window.isReleasedWhenClosed = false
            window.delegate = self
            window.setContentSize(NSSize(width: 1280, height: 810))
            window.center()
            window.setFrameAutosaveName("DCNMC Workspace")
            self.window = window
        }
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate()
    }

    @objc private func resumeChecks() {
        guard window?.isVisible == true || model.preferences.background else { return }
        Task { await model.refresh(boot: true) }
    }
    @objc private func about() { NSApp.orderFrontStandardAboutPanel(nil) }
    @objc private func settings() { model.page = .settings; showWorkspace() }
    @objc private func system() { model.page = .system; showWorkspace() }
    @objc private func quit() { NSApp.terminate(nil) }
    @objc private func reconnect() { Task { await model.refresh(manually: true, boot: true) } }
    @objc private func disconnect() { Task { await model.disconnect() } }

    func windowWillClose(_ notification: Notification) {
        Task { await model.closeRouter() }
        if !model.preferences.background {
            Task { await model.disconnect() }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showWorkspace()
        if model.paused && !model.preferences.background { Task { await model.refresh(manually: true) } }
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard lock >= 0 else { return .terminateNow }
        timer?.invalidate()
        Task {
            await model.disconnect()
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}

extension DesktopApp: NSMenuDelegate {
    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.items.first?.title = model.stage
    }
}

let application = NSApplication.shared
let delegate = MainActor.assumeIsolated { DesktopApp() }
application.setActivationPolicy(.regular)
application.delegate = delegate
application.run()
