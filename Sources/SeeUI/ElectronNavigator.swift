import AppKit
import SwiftUI
import SeeCore
import SeeLoaders

/// Window for an Electron app or ASAR archive (docs/electron.md): the app's file tree on the
/// left; a JS/JSON/text file opens as plain text, a native addon (.node) opens as a binary in
/// its own document window, and with nothing selected the security summary is shown.
@MainActor @Observable
final class ElectronNavigatorModel {
    struct Node: Identifiable, Hashable {
        var id: String
        var name: String
        var children: [Node]?
    }

    enum Content {
        case summary
        case text(String, truncated: Bool)
        case native(ElectronApp.NativeAddon)
        case data(size: Int, format: String?)
        case error(String)
    }

    let app: ElectronApp
    let tree: [Node]
    var report: ElectronApp.Report?
    var selection: String? { didSet { load() } }
    var content: Content = .summary
    private var addons: [String: ElectronApp.NativeAddon] = [:]

    static let textExtensions: Set<String> = ["js", "cjs", "mjs", "ts", "jsx", "tsx", "json", "map", "html", "htm", "css", "txt", "md", "xml",
                                              "svg", "yml", "yaml", "sh", "plist", "lock", "d.ts"]
    static let maxText = 4 << 20

    init(app: ElectronApp) {
        self.app = app
        tree = Self.buildTree(app.filePaths())
        let app = app
        Task.detached(priority: .userInitiated) {
            let r = app.report()
            await MainActor.run { [weak self] in
                self?.report = r
                self?.addons = Dictionary(r.nativeAddons.map { ($0.path, $0) }, uniquingKeysWith: { a, _ in a })
                if self?.selection != nil { self?.load() }
            }
        }
    }

    static func buildTree(_ paths: [String]) -> [Node] {
        final class Dir { var dirs: [String: Dir] = [:]; var files: [String] = [] }
        let root = Dir()
        for p in paths {
            let parts = p.split(separator: "/").map(String.init)
            var d = root
            for part in parts.dropLast() {
                if let next = d.dirs[part] { d = next } else { let n = Dir(); d.dirs[part] = n; d = n }
            }
            d.files.append(p)
        }
        func nodes(_ d: Dir, _ prefix: String) -> [Node] {
            let dirs = d.dirs.keys.sorted().map { name -> Node in
                let path = prefix.isEmpty ? name : prefix + "/" + name
                return Node(id: path + "/", name: name, children: nodes(d.dirs[name]!, path))
            }
            let files = d.files.sorted().map { Node(id: $0, name: ($0 as NSString).lastPathComponent, children: nil) }
            return dirs + files
        }
        return nodes(root, "")
    }

    func load() {
        guard let path = selection, !path.hasSuffix("/") else { content = .summary; return }
        if let addon = addons[path] { content = .native(addon); return }
        do {
            let bytes = try app.readFile(path)
            let ext = (path as NSString).pathExtension.lowercased()
            let looksText = !bytes.prefix(8192).contains(0)
            if Self.textExtensions.contains(ext) || (looksText && String(validating: bytes.prefix(8192).dropLast(4), as: UTF8.self) != nil) {
                let shown = bytes.prefix(Self.maxText)
                content = .text(String(decoding: shown, as: UTF8.self), truncated: bytes.count > shown.count)
            } else {
                let format = bytes.prefix(4096).withUnsafeBytes { Loader.detectFormat($0) }
                if ["mach-o", "elf", "pe"].contains(format ?? "") {
                    content = .native(ElectronApp.NativeAddon(path: path, format: format, size: bytes.count, unpacked: false, diskPath: nil))
                } else {
                    content = .data(size: bytes.count, format: format)
                }
            }
        } catch {
            content = .error(error.message)
        }
    }

    /// Opens a native file as a binary document: its disk path when unpacked, else a copy.
    func openAsBinary(_ addon: ElectronApp.NativeAddon) {
        var url: URL
        if let disk = addon.diskPath, FileManager.default.fileExists(atPath: disk) {
            url = URL(fileURLWithPath: disk)
        } else {
            do {
                let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-electron/\(UUID().uuidString)")
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                url = dir.appendingPathComponent((addon.path as NSString).lastPathComponent)
                try Data(try app.readFile(addon.path)).write(to: url)
            } catch {
                Self.alert(L("Could not extract the addon"), (error as? SeeError)?.message ?? error.localizedDescription)
                return
            }
        }
        NSDocumentController.shared.openDocument(withContentsOf: url, display: true) { _, _, error in
            if let error { Task { @MainActor in NSApp.presentError(error) } }
        }
    }

    /// The bundle's main executable (opens as a binary).
    var mainExecutable: URL? {
        app.layout == .macBundle ? Bundle(url: app.root)?.executableURL : nil
    }

    func openMainExecutable() {
        guard let exe = mainExecutable else { return }
        NSDocumentController.shared.openDocument(withContentsOf: exe, display: true) { _, _, error in
            if let error { Task { @MainActor in NSApp.presentError(error) } }
        }
    }

    func openFrameworkBinary() {
        guard let fw = app.frameworkBinary else { return }
        NSDocumentController.shared.openDocument(withContentsOf: fw, display: true) { _, _, error in
            if let error { Task { @MainActor in NSApp.presentError(error) } }
        }
    }

    static func alert(_ title: String, _ text: String) {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        a.runModal()
    }
}

struct ElectronNavigatorView: View {
    @State var model: ElectronNavigatorModel

    var body: some View {
        NavigationSplitView {
            List(model.tree, children: \.children, selection: $model.selection) { node in
                Label {
                    Text(verbatim: node.name)
                } icon: {
                    Image(systemName: icon(node))
                }
                .tag(node.id)
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 220, ideal: 300, max: 520)
        } detail: {
            detail
                .frame(minWidth: 400, maxWidth: .infinity, maxHeight: .infinity)
        }
        .toolbar {
            ToolbarItemGroup {
                Button("Summary") { model.selection = nil }
                    .help("Show the Electron security summary")
                if model.mainExecutable != nil {
                    Button("Open Main Executable") { model.openMainExecutable() }
                }
                if model.app.frameworkBinary != nil {
                    Button("Open Electron Binary") { model.openFrameworkBinary() }
                        .help("Open the binary that carries the fuse wire")
                }
            }
        }
    }

    func icon(_ node: ElectronNavigatorModel.Node) -> String {
        if node.children != nil { return "folder" }
        switch (node.name as NSString).pathExtension.lowercased() {
        case "js", "cjs", "mjs", "ts": return "curlybraces"
        case "json": return "doc.text"
        case "node", "dylib", "so", "dll", "exe": return "cpu"
        case "html", "htm", "css": return "globe"
        case "png", "jpg", "jpeg", "gif", "svg", "icns", "ico": return "photo"
        default: return "doc"
        }
    }

    @ViewBuilder var detail: some View {
        switch model.content {
        case .summary:
            ElectronSummaryView(app: model.app, report: model.report)
        case .text(let s, let truncated):
            VStack(spacing: 0) {
                if truncated {
                    Text("Showing the first 4 MB of the file.")
                        .font(.caption).foregroundStyle(.secondary).padding(4)
                }
                PlainTextView(text: s)
            }
        case .native(let addon):
            VStack(spacing: 12) {
                Image(systemName: "cpu").font(.system(size: 40)).foregroundStyle(.secondary)
                Text(verbatim: addon.path).font(.headline).textSelection(.enabled)
                Text("Native code (\(addon.format ?? "?")), \(addon.size) bytes").foregroundStyle(.secondary)
                Button("Open as Binary") { model.openAsBinary(addon) }
                    .keyboardShortcut(.defaultAction)
            }
            .padding()
        case .data(let size, let format):
            ContentUnavailableView {
                Label("Binary Data", systemImage: "doc")
            } description: {
                Text("\(size) bytes\(format.map { " (\($0))" } ?? "")")
            }
        case .error(let message):
            ContentUnavailableView {
                Label("Cannot Read File", systemImage: "exclamationmark.triangle")
            } description: {
                Text(verbatim: message)
            }
        }
    }
}

/// Versions, fuses, ASAR integrity, preloads, webPreferences and findings.
struct ElectronSummaryView: View {
    let app: ElectronApp
    let report: ElectronApp.Report?

    var body: some View {
        if let r = report {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text(verbatim: r.package?.productName ?? r.package?.name ?? app.root.lastPathComponent).font(.title2.bold())
                    Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                        row("Electron", r.versions.electron)
                        row("Chromium", r.versions.chromium)
                        row("Node.js", r.versions.node)
                        row("Main entry", r.mainEntry)
                        row("Files", String(r.fileCount))
                        if let i = r.integrity {
                            row("ASAR integrity", i.matches.map { $0 ? L("matches Info.plist") : L("MISMATCH") } ?? L("no record"))
                        }
                    }
                    if let f = r.fuses {
                        GroupBox("Fuses") {
                            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 2) {
                                ForEach(f.fuses, id: \.index) { fuse in
                                    GridRow {
                                        Text(verbatim: fuse.name).font(.body.monospaced())
                                        Text(verbatim: fuse.state.rawValue).foregroundStyle(fuse.state == .enabled ? .orange : .secondary)
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    if !r.scan.preloads.isEmpty || !r.scan.webPreferences.isEmpty {
                        GroupBox("webPreferences") {
                            VStack(alignment: .leading, spacing: 2) {
                                ForEach(Array(r.scan.preloads.prefix(50).enumerated()), id: \.offset) { _, p in
                                    Text(verbatim: "preload: \(p.expression)  — \(p.location.file):\(p.location.line)").font(.callout.monospaced())
                                }
                                ForEach(Array(r.scan.webPreferences.prefix(100).enumerated()), id: \.offset) { _, p in
                                    Text(verbatim: "\(p.key): \(p.value)  — \(p.location.file):\(p.location.line)").font(.callout.monospaced())
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    GroupBox("Findings") {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(Array(r.findings.enumerated()), id: \.offset) { _, f in
                                HStack(alignment: .firstTextBaseline) {
                                    Text(verbatim: f.severity.rawValue.uppercased())
                                        .font(.caption.bold()).foregroundStyle(color(f.severity)).frame(width: 60, alignment: .leading)
                                    VStack(alignment: .leading) {
                                        Text(verbatim: f.message)
                                        if let l = f.location { Text(verbatim: "\(l.file):\(l.line)").font(.caption).foregroundStyle(.secondary) }
                                    }
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .textSelection(.enabled)
                .padding()
            }
        } else {
            ProgressView("Inspecting Electron app…")
        }
    }

    func row(_ title: LocalizedStringKey, _ value: String?) -> some View {
        GridRow {
            Text(title).foregroundStyle(.secondary)
            Text(verbatim: value ?? "—")
        }
    }

    func color(_ s: ElectronApp.Finding.Severity) -> Color {
        switch s {
        case .high: .red
        case .medium: .orange
        case .low: .yellow
        case .info: .secondary
        }
    }
}

/// Read-only monospaced text (large files stay fast in NSTextView).
struct PlainTextView: NSViewRepresentable {
    let text: String

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView()
        let tv = scroll.documentView as! NSTextView
        tv.isEditable = false
        tv.isRichText = false
        tv.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        tv.textContainerInset = NSSize(width: 6, height: 6)
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let tv = scroll.documentView as? NSTextView, tv.string != text else { return }
        tv.string = text
        tv.scrollToBeginningOfDocument(nil)
    }
}

extension SeeDocument {
    /// An Electron .app bundle (it holds Electron Framework.framework).
    nonisolated static func isElectronBundle(_ url: URL) -> Bool {
        url.pathExtension == "app"
            && FileManager.default.fileExists(atPath: url.appendingPathComponent("Contents/Frameworks/Electron Framework.framework").path)
    }

    static func electronWindow(_ app: ElectronApp, title: String) -> NSWindowController {
        let host = NSHostingController(rootView: ElectronNavigatorView(model: ElectronNavigatorModel(app: app)))
        let window = NSWindow(contentViewController: host)
        window.setContentSize(NSSize(width: 1200, height: 800))
        window.styleMask.insert(.fullSizeContentView)
        window.toolbarStyle = .unified
        window.title = title
        window.subtitle = app.asar != nil ? L("Electron app — app.asar") : L("Electron app")
        window.tabbingMode = .preferred
        let wc = NSWindowController(window: window)
        wc.shouldCloseDocument = true
        return wc
    }
}
