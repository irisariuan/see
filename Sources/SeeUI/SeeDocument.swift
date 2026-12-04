public import AppKit
public import SwiftUI
import SeeTools
import SeeCore
import SeeLoaders
import SeeJS
import Synchronization

/// NSDocument bridge: gives See direct file-URL access (for mmap) while hosting a SwiftUI
/// window. Annotations persist continuously, so documents are never "dirty".
@objc(SeeDocument)
public final class SeeDocument: NSDocument {
    var model: DocumentModel?
    private nonisolated let openedSession = Mutex<Session?>(nil)
    /// WebAssembly modules have no SLEIGH processor: the window shows the native listing instead.
    private nonisolated let wasmListing = Mutex<String?>(nil)
    /// Electron apps and ASAR archives open in the Electron navigator (ElectronNavigator.swift).
    private nonisolated let electronApp = Mutex<ElectronApp?>(nil)
    /// JavaScript files open in a JavaScript window (docs/javascript.md).
    private nonisolated let jsProject = Mutex<JSProject?>(nil)
    /// Load options chosen in the language picker for the next open of a URL.
    private nonisolated static let pendingOptions = Mutex<[URL: LoadOptions]>([:])

    nonisolated static func setPendingOptions(_ o: LoadOptions, for url: URL) {
        pendingOptions.withLock { $0[url.standardizedFileURL] = o }
    }

    // NSDocumentController creates the document on its opening queue when concurrent reads are enabled.
    nonisolated override public init() { super.init() }

    nonisolated override public class var autosavesInPlace: Bool { false }
    nonisolated override public class var readableTypes: [String] { ["dev.see.project", "public.data", "public.executable", "com.apple.mach-o-binary", "public.unix-executable"] }
    nonisolated override public class func canConcurrentlyReadDocuments(ofType typeName: String) -> Bool { true }
    override public var isDocumentEdited: Bool { false }

    nonisolated override public func read(from url: URL, ofType typeName: String) throws {
        let isProject = url.pathExtension.lowercased() == "seeproj"
        var target = url
        // An Electron .app opens the Electron navigator (its main executable is one click away).
        if Self.isElectronBundle(url) {
            let app = try OpenPrompt.wrap { () throws(SeeError) in try ElectronApp(url: url) }
            electronApp.withLock { $0 = app }
            return
        }
        // Opening an .app opens its main executable.
        if url.pathExtension == "app", let exe = Bundle(url: url)?.executableURL { target = exe }
        if JavaScriptWindows.handles(url) {
            let p = JSProject.open(try DirectoryFileProvider(path: url.path))
            jsProject.withLock { $0 = p }
            return
        }
        var options = Self.pendingOptions.withLock { $0.removeValue(forKey: url.standardizedFileURL) }
        if !isProject, options == nil {
            // Containers, firmware and unknown files ask for a member or a processor first.
            switch try OpenPrompt.options(for: target) {
            case .wasm(let text)?:
                wasmListing.withLock { $0 = text }
                return
            case .electron(let app)?:
                electronApp.withLock { $0 = app }
                return
            case .load(let o)?: options = o
            case .needsLanguage?:
                // Raw code: offer the language picker instead of failing.
                throw NSError(domain: "See", code: 3, userInfo: [
                    NSLocalizedDescriptionKey: "“\(url.lastPathComponent)” is not a recognised binary format.",
                    NSLocalizedRecoverySuggestionErrorKey: "Open it as raw code by choosing its processor language.",
                    NSLocalizedRecoveryOptionsErrorKey: ["Choose Language…", "Cancel"],
                    NSRecoveryAttempterErrorKey: LanguageRecoveryAttempter(url: target),
                ])
            case nil: break
            }
        }
        do {
            let session: Session
            if isProject {
                // A project file: its binary, annotations and undo/redo history. Edits keep saving into it.
                session = try AppModel.documentWorkspace.openProject(at: url.path, analyze: !AnalysisPreferences.askOnOpen, analysisQoS: .utility)
            } else {
                session = try AppModel.documentWorkspace.open(path: target.path, options: options ?? LoadOptions(),
                                                              analyze: !AnalysisPreferences.askOnOpen, analysisQoS: .utility)
            }
            openedSession.withLock { $0 = session }
        } catch let error as SeeError {
            throw NSError(domain: "See", code: 1, userInfo: [NSLocalizedDescriptionKey: error.message,
                                                             NSLocalizedRecoverySuggestionErrorKey: error.remediation ?? ""])
        }
    }

    nonisolated override public func data(ofType typeName: String) throws -> Data {
        throw NSError(domain: "See", code: 2, userInfo: [NSLocalizedDescriptionKey: "Binaries are read-only; annotations are saved automatically."])
    }

    override public func makeWindowControllers() {
        if let p = jsProject.withLock({ $0 }) {
            let wc = JavaScriptWindows.controller(p, title: fileURL?.lastPathComponent ?? "JavaScript")
            wc.shouldCloseDocument = true
            addWindowController(wc)
            return
        }
        if let text = wasmListing.withLock({ $0 }) {
            addWindowController(Self.wasmWindow(text, title: fileURL?.lastPathComponent ?? "WebAssembly"))
            return
        }
        if let app = electronApp.withLock({ $0 }) {
            addWindowController(Self.electronWindow(app, title: fileURL?.lastPathComponent ?? "Electron"))
            return
        }
        if model == nil, let session = openedSession.withLock({ $0 }) {
            model = DocumentModel(session: session)
        }
        guard let model else { return }
        // Debug (tool snapshots): open only the tool windows.
        if ProcessInfo.processInfo.environment["SEE_TOOL_SNAPSHOT"] != nil {
            ToolWindows.snapshotIfRequested(model)
            return
        }
        let host = NSHostingController(rootView: DocumentRootView(model: model).environment(AppModel.shared))
        host.sceneBridgingOptions = [.toolbars, .title]
        let window = NSWindow(contentViewController: host)
        window.setContentSize(NSSize(width: 1440, height: 900))
        window.styleMask.insert(.fullSizeContentView)
        window.toolbarStyle = .unified
        window.title = fileURL?.lastPathComponent ?? "See"
        window.subtitle = model.formatBadge
        window.tabbingMode = .preferred
        window.setFrameAutosaveName("SeeDocumentWindow")
        let wc = NSWindowController(window: window)
        wc.shouldCloseDocument = true
        addWindowController(wc)
        model.openPaneWindow = { [weak self] layout, frame in self?.openPaneWindow(layout, frame: frame) }
    }

    static func wasmWindow(_ text: String, title: String) -> NSWindowController {
        let scroll = NSTextView.scrollableTextView()
        let tv = scroll.documentView as! NSTextView
        tv.isEditable = false
        tv.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        tv.string = text.isEmpty ? "(no function bodies)" : text
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1000, height: 760), styleMask: [.titled, .closable, .resizable, .miniaturizable],
                              backing: .buffered, defer: false)
        window.contentView = scroll
        window.title = title
        window.subtitle = "WebAssembly — native listing"
        let wc = NSWindowController(window: window)
        wc.shouldCloseDocument = true
        return wc
    }

    /// Extracted pane windows share the document model; they close with the document.
    /// `frame` (screen coordinates) places the window, e.g. under a pane being torn off.
    @discardableResult
    func openPaneWindow(_ layout: PaneLayout, frame: NSRect? = nil) -> NSWindow? {
        guard let model else { return nil }
        var window: NSWindow?
        let root = PaneWindowRoot(model: model, layout: layout) { window?.performClose(nil) }
        let host = NSHostingController(rootView: root.environment(AppModel.shared))
        let w = NSWindow(contentViewController: host)
        window = w
        w.styleMask.insert(.fullSizeContentView)
        w.titlebarAppearsTransparent = true
        // The pane's handle sits beside the traffic lights in this row (see `WindowButtonsProbe`);
        // the title still names the window's tab and its Window-menu entry.
        w.titleVisibility = .hidden
        w.title = "\(fileURL?.lastPathComponent ?? "See") — \(layout.root.leaf(layout.focused)?.tool?.title ?? layout.focusedKind.title)"
        w.tabbingMode = .preferred
        w.isReleasedWhenClosed = false
        w.setContentSize(NSSize(width: 900, height: 680))
        if let frame { w.setFrame(frame, display: false) }
        else if let key = NSApp.keyWindow { w.setFrameTopLeftPoint(NSPoint(x: key.frame.minX + 48, y: key.frame.maxY - 48)) }
        let wc = NSWindowController(window: w)
        addWindowController(wc)
        wc.showWindow(nil)
        return w
    }

    override public func close() {
        // Closing flushes the project database: do it off the main actor, after the edits
        // this window queued (so the last ones are saved too).
        if let id = openedSession.withLock({ $0?.id }) {
            let edits = model?.edits
            model?.decompileJob.cancel()
            Task(priority: .utility) {
                await edits?.drain()
                await EngineAsync.close(AppModel.documentWorkspace, id: id)
            }
        }
        super.close()
    }
}
