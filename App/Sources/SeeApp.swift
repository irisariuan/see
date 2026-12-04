import SwiftUI
import AppKit
import SeeUI

@main
struct SeeApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        Settings {
            SettingsView().environment(AppModel.shared)
        }
        .commands { SeeCommands() }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationWillFinishLaunching(_ notification: Notification) {
        // Tooltips (`.help`, token hovers in the pseudocode) show after ~1 s by default; that is
        // too slow for an inspection tool. Registered, so `defaults write` still overrides it.
        UserDefaults.standard.register(defaults: ["NSInitialToolTipDelay": 250])
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        AppDiagnostics.start()  // local diagnostics: launch time, hangs, warnings, crash reports
        _ = AppModel.shared  // start the workspace and the MCP attach listener
        PluginsModel.shared.start()  // load plugins, register their tools, ask to trust new ones
        // Make sure the document class is linked (referenced from Info.plist by name).
        _ = SeeDocument.self
        scheduleSnapshotIfRequested()
        UIScript.startIfRequested()
        // Paths on the command line (`See /bin/ls`) open as documents; flags such as
        // -NSDocumentRevisionsDebugMode YES are skipped together with their values.
        var paths: [String] = []
        var args = ProcessInfo.processInfo.arguments.dropFirst().makeIterator()
        while let a = args.next() {
            if a.hasPrefix("-") { _ = args.next(); continue }
            if FileManager.default.fileExists(atPath: a) { paths.append(a) }
        }
        for p in paths {
            NSDocumentController.shared.openDocument(withContentsOf: URL(fileURLWithPath: p), display: true) { _, _, error in
                if let error { NSApp.presentError(error) }
            }
        }
        if paths.isEmpty {
            DispatchQueue.main.async {
                if NSDocumentController.shared.documents.isEmpty { NSDocumentController.shared.openDocument(nil) }
            }
        }
    }

    /// Developer hook: SEE_SNAPSHOT=/path.png renders the front document window to a PNG after
    /// SEE_SNAPSHOT_DELAY seconds (default 6) without needing Screen Recording permission.
    private func scheduleSnapshotIfRequested() {
        let env = ProcessInfo.processInfo.environment
        guard let path = env["SEE_SNAPSHOT"] else { return }
        let delay = Double(env["SEE_SNAPSHOT_DELAY"] ?? "") ?? 6
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
            guard let window = NSApp.windows.first(where: { $0.isVisible && $0.contentView != nil && !($0.title.isEmpty) }),
                  let view = window.contentView?.superview ?? window.contentView,
                  let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
            view.cacheDisplay(in: view.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
        }
    }

    func applicationShouldOpenUntitledFile(_ sender: NSApplication) -> Bool { false }

    /// Clicking the Dock icon with every window closed shows the start page.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        let hasWindow = sender.windows.contains { $0.isVisible && !($0 is NSPanel) }
        if !hasWindow { StartWindowController.shared.present() }
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        AppModel.shared.stopMCP()
        AppModel.shared.prepareForTermination()
        AppDiagnostics.end()
    }
}
