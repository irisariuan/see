import SwiftUI
import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeDebugger

/// Where the Debugger tool starts a session: a local launch, a gdb-remote stub, or an LLDB
/// platform. Recent remote targets are remembered in UserDefaults.
enum DebugTargetKind: String, CaseIterable, Identifiable, Codable {
    case local, gdbRemote = "gdb-remote", platform
    var id: String { rawValue }
    var title: String {
        switch self {
        case .local: "Local"
        case .gdbRemote: "GDB Remote"
        case .platform: "Platform"
        }
    }
}

struct DebugTargetSettings: Codable, Equatable, Hashable {
    var kind: DebugTargetKind = .local
    var url = ""
    var platform = "remote-linux"
    var arch = ""
    /// Platform mode: pid to attach to (empty = launch the document's binary on the remote).
    var pid = ""
    /// Runtime − static for firmware without a loader, hex or decimal (empty = 0).
    var slide = ""

    var label: String {
        switch kind {
        case .local: "Local"
        case .gdbRemote: "gdb-remote \(url)" + (arch.isEmpty ? "" : " (\(arch))")
        case .platform: "\(platform) \(url)" + (pid.isEmpty ? "" : " pid \(pid)")
        }
    }

    func remoteOptions(path: String) -> RemoteOptions {
        let s = slide.trimmingCharacters(in: .whitespaces)
        let slideValue: Int64? = s.isEmpty ? nil : (s.lowercased().hasPrefix("0x") ? UInt64(s.dropFirst(2), radix: 16).map { Int64(bitPattern: $0) } : Int64(s))
        return RemoteOptions(mode: kind == .platform ? .platform : .gdbRemote, url: url,
                             platform: kind == .platform ? platform : nil, path: path,
                             arch: arch.isEmpty ? nil : arch, slide: slideValue, pid: Int(pid))
    }
}

/// Recent remote targets (most recent first, at most 8).
enum RecentDebugTargets {
    static let key = "debugger.recentTargets"
    static let limit = 8

    static func load(_ defaults: UserDefaults = .standard) -> [DebugTargetSettings] {
        guard let d = defaults.data(forKey: key) else { return [] }
        return (try? JSONDecoder().decode([DebugTargetSettings].self, from: d)) ?? []
    }

    static func remember(_ t: DebugTargetSettings, _ defaults: UserDefaults = .standard) {
        guard t.kind != .local, !t.url.isEmpty else { return }
        var all = load(defaults).filter { $0 != t }
        all.insert(t, at: 0)
        if let d = try? JSONEncoder().encode(Array(all.prefix(limit))) { defaults.set(d, forKey: key) }
    }
}

struct DebugTargetPicker: View {
    @Binding var settings: DebugTargetSettings
    @State private var recents = RecentDebugTargets.load()

    var body: some View {
        ToolbarRow {
            Picker("Target", selection: $settings.kind) {
                ForEach(DebugTargetKind.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize() // a fixed 240 pt overflowed past the window's left padding
            if settings.kind != .local {
                TextField("host:port", text: $settings.url).frame(width: 150)
                    .help("gdbserver, qemu -g, OpenOCD (:3333), J-Link (:2331), debugserver or lldb-server address")
                if settings.kind == .platform {
                    TextField("Platform", text: $settings.platform).frame(width: 110)
                        .help("LLDB platform: remote-linux, remote-ios, remote-macosx, remote-android")
                    TextField("PID", text: $settings.pid).frame(width: 60)
                        .help("Remote pid to attach to; empty launches this binary on the remote")
                }
                TextField("Arch/triple", text: $settings.arch).frame(width: 100)
                    .help("Hint for bare-metal stubs, e.g. armv7m or aarch64-unknown-none")
                TextField("Slide", text: $settings.slide).frame(width: 70)
                    .help("Runtime − static address for firmware without a loader (default 0)")
                Menu("Recent") {
                    if recents.isEmpty { Text("No recent targets") }
                    ForEach(recents, id: \.self) { r in
                        Button(r.label) { settings = r }
                    }
                }
                .frame(width: 80)
                .onAppear { recents = RecentDebugTargets.load() }
            }
            Spacer(minLength: 0)
        }
    }
}

extension Notification.Name {
    /// Posted with the DocumentModel as object after a core file was queued for it.
    static let seeOpenCoreFile = Notification.Name("SeeOpenCoreFile")
}

/// File → Open Core File… hands the chosen core to the document's Debugger tool.
@MainActor
enum PendingCoreFiles {
    private static var pending: [ObjectIdentifier: URL] = [:]

    static func take(for model: DocumentModel) -> URL? {
        pending.removeValue(forKey: ObjectIdentifier(model))
    }

    static func choose(for model: DocumentModel) {
        let panel = NSOpenPanel()
        panel.title = "Open Core File"
        panel.message = "Choose a Mach-O core, ELF core or Windows minidump of \(model.session.program.url.lastPathComponent)"
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        pending[ObjectIdentifier(model)] = url
        ToolWindows.showInDocument(.debugger, for: model)
        NotificationCenter.default.post(name: .seeOpenCoreFile, object: model)
    }
}
