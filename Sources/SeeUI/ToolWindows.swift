import SwiftUI
import AppKit

/// Tools available in the document workspace and in separate windows. Swift types live in the
/// navigator's Swift segment (⌥⌘S), not here.
enum SeeTool: String, CaseIterable, Identifiable, Codable {
    case typeEditor, debugInfo, memoryMap
    case debugger, emulator, patches, signatures, similarity, diff, versionTracking, scanners, script, plugins
    var id: String { rawValue }

    var title: String {
        switch self {
        case .typeEditor: "Type Editor"
        case .debugInfo: "Debug Info"
        case .memoryMap: "Memory Map"
        case .debugger: "Debugger"
        case .emulator: "Emulator"
        case .patches: "Patches"
        case .signatures: "Signatures"
        case .similarity: "Similarity"
        case .diff: "Compare Binaries"
        case .versionTracking: "Version Tracking"
        case .scanners: "Scanners"
        case .script: "Script Console"
        case .plugins: "Plugins"
        }
    }

    var symbol: String {
        switch self {
        case .typeEditor: "square.stack.3d.up"
        case .debugInfo: "doc.text.magnifyingglass"
        case .memoryMap: "memorychip"
        case .debugger: "ant"
        case .emulator: "cpu"
        case .patches: "bandage"
        case .signatures: "signature"
        case .similarity: "square.on.square.squareshape.controlhandles"
        case .diff: "arrow.left.arrow.right.square"
        case .versionTracking: "arrow.triangle.branch"
        case .scanners: "barcode.viewfinder"
        case .script: "chevron.left.forwardslash.chevron.right"
        case .plugins: "puzzlepiece.extension"
        }
    }

    /// ⌥⌘ + key.
    var key: KeyEquivalent {
        switch self {
        case .typeEditor: "t"
        case .debugInfo: "u"
        case .memoryMap: "l"
        case .debugger: "y"
        case .emulator: "e"
        case .patches: "p"
        case .signatures: "g"
        case .similarity: "m"
        case .diff: "b"
        case .versionTracking: "v"
        case .scanners: "x"
        case .script: "j"
        case .plugins: "k"
        }
    }

    var defaultSize: NSSize {
        switch self {
        case .diff, .similarity, .memoryMap: NSSize(width: 1100, height: 720)
        case .versionTracking: NSSize(width: 1280, height: 820)
        case .script: NSSize(width: 760, height: 620)
        default: NSSize(width: 820, height: 640)
        }
    }

    @ViewBuilder func view(_ model: DocumentModel) -> some View {
        switch self {
        case .typeEditor: TypeEditorView(model: model)
        case .debugInfo: DebugInfoView(model: model)
        case .memoryMap: MemoryMapView(model: model)
        case .debugger: DebuggerView(model: model)
        case .emulator: EmulatorView(model: model)
        case .patches: PatchView(model: model)
        case .signatures: SignaturesView(model: model)
        case .similarity: SimilarityView(model: model)
        case .diff: DiffView(model: model)
        case .versionTracking: VersionTrackingView(model: model)
        case .scanners: ScannersView(model: model)
        case .script: ScriptConsoleView(model: model)
        case .plugins: PluginPanelsView(model: model)
        }
    }
}

/// Opens one window per (document, tool) and brings an existing one forward. Tool windows
/// belong to their document, so they close with it and share its cursor and undo stack.
@MainActor
enum ToolWindows {
    private static var windows: [String: NSWindowController] = [:]

    private static func document(for model: DocumentModel) -> NSDocument? {
        NSDocumentController.shared.documents.first { ($0 as? SeeDocument)?.model === model }
    }

    /// Shows `tool` as a pane: the one already showing it in the active window, else one in
    /// the main window.
    static func showInDocument(_ tool: SeeTool, for model: DocumentModel) {
        let active = model.activeLayout
        if active !== model.layout, let leaf = active.leaf(showing: tool) {
            withAnimation(.snappy) { active.focused = leaf }
            return
        }
        withAnimation(.snappy) { model.layout.showTool(tool) }
        model.activeLayout = model.layout
        document(for: model)?.windowControllers.first(where: \.shouldCloseDocument)?.window?.makeKeyAndOrderFront(nil)
    }

    @discardableResult
    static func show(_ tool: SeeTool, for model: DocumentModel) -> NSWindow? {
        let key = "\(ObjectIdentifier(model).hashValue)-\(tool.rawValue)"
        if let wc = windows[key], let w = wc.window {
            w.makeKeyAndOrderFront(nil)
            return w
        }
        let root = ToolWindowRoot(tool: tool, model: model)
        let host = NSHostingController(rootView: root.environment(AppModel.shared))
        // No scene bridging: the tool views have no toolbar, and bridging left an empty band.
        host.sceneBridgingOptions = []
        let window = NSWindow(contentViewController: host)
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable]
        window.title = tool.title
        window.tabbingMode = .preferred
        window.tabbingIdentifier = "see.tools"
        window.isReleasedWhenClosed = false
        window.setContentSize(tool.defaultSize)
        window.setFrameAutosaveName("SeeTool.\(tool.rawValue)")
        let wc = ToolWindowController(window: window)
        wc.tool = tool
        // Attach to the owning NSDocument so the window closes with it.
        document(for: model)?.addWindowController(wc)
        windows[key] = wc
        NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: window, queue: .main) { _ in
            MainActor.assumeIsolated { windows[key] = nil }
        }
        wc.showWindow(nil)
        return window
    }
}

/// Keeps the tool's name in the title once the window joins its document (NSDocument would
/// otherwise retitle it with the document name).
private final class ToolWindowController: NSWindowController {
    var tool: SeeTool = .debugger
    override func windowTitle(forDocumentDisplayName displayName: String) -> String { "\(tool.title) — \(displayName)" }
}

private struct ToolWindowRoot: View {
    var tool: SeeTool
    var model: DocumentModel
    @Environment(\.appearsActive) private var appearsActive

    var body: some View {
        tool.view(model)
            .frame(minWidth: 480, minHeight: 320)
            .focusedSceneValue(\.documentModel, model)
            .onChange(of: appearsActive, initial: true) { _, active in
                if active { AppModel.shared.activeDocument = model }
            }
    }
}

extension ToolWindows {
    /// Debug: SEE_TOOL_SNAPSHOT=<dir> opens every tool window for the first document and
    /// writes <dir>/<tool>.png for each (no Screen Recording permission needed).
    static func snapshotIfRequested(_ model: DocumentModel) {
        guard let dir = ProcessInfo.processInfo.environment["SEE_TOOL_SNAPSHOT"] else { return }
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(4))
            for tool in SeeTool.allCases {
                let shown = show(tool, for: model)
                try? await Task.sleep(for: .seconds(2))
                guard let w = shown,
                      let view = w.contentView?.superview ?? w.contentView,
                      let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { continue }
                view.cacheDisplay(in: view.bounds, to: rep)
                try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appending(path: "\(tool.rawValue).png"))
                FileHandle.standardError.write(Data("TOOLSNAP \(tool.rawValue)\n".utf8))
            }
        }
    }
}
