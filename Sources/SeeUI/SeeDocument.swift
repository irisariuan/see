public import AppKit
public import SwiftUI
import SeeTools
import SeeCore
import SeeLoaders
import Synchronization

/// NSDocument bridge: gives See direct file-URL access (for mmap) while hosting a SwiftUI
/// window. Annotations persist continuously, so documents are never "dirty".
@objc(SeeDocument)
public final class SeeDocument: NSDocument {
    var model: DocumentModel?
    private nonisolated let openedSession = Mutex<Session?>(nil)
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
        // Opening an .app opens its main executable.
        if url.pathExtension == "app", let exe = Bundle(url: url)?.executableURL { target = exe }
        let options = Self.pendingOptions.withLock { $0.removeValue(forKey: url.standardizedFileURL) }
        if !isProject, options == nil, Loader.needsLanguage(target) {
            // Raw code: offer the language picker instead of failing.
            throw NSError(domain: "See", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "“\(url.lastPathComponent)” is not a Mach-O, ELF or PE file.",
                NSLocalizedRecoverySuggestionErrorKey: "Open it as raw code by choosing its processor language.",
                NSLocalizedRecoveryOptionsErrorKey: ["Choose Language…", "Cancel"],
                NSRecoveryAttempterErrorKey: LanguageRecoveryAttempter(url: target),
            ])
        }
        do throws(SeeError) {
            let session: Session
            if isProject {
                // A project file: its binary, annotations and undo/redo history. Edits keep saving into it.
                session = try AppModel.documentWorkspace.openProject(at: url.path, analysisQoS: .utility)
            } else {
                session = try AppModel.documentWorkspace.open(path: target.path, options: options ?? LoadOptions(), analysisQoS: .utility)
            }
            openedSession.withLock { $0 = session }
        } catch {
            throw NSError(domain: "See", code: 1, userInfo: [NSLocalizedDescriptionKey: error.message,
                                                             NSLocalizedRecoverySuggestionErrorKey: error.remediation ?? ""])
        }
    }

    nonisolated override public func data(ofType typeName: String) throws -> Data {
        throw NSError(domain: "See", code: 2, userInfo: [NSLocalizedDescriptionKey: "Binaries are read-only; annotations are saved automatically."])
    }

    override public func makeWindowControllers() {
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
        model.openPaneWindow = { [weak self] layout in self?.openPaneWindow(layout) }
    }

    /// Extracted pane windows share the document model; they close with the document.
    func openPaneWindow(_ layout: PaneLayout) {
        guard let model else { return }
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
        w.title = "\(fileURL?.lastPathComponent ?? "See") — \(layout.focusedKind.title)"
        w.tabbingMode = .preferred
        w.isReleasedWhenClosed = false
        w.setContentSize(NSSize(width: 900, height: 680))
        if let key = NSApp.keyWindow { w.setFrameTopLeftPoint(NSPoint(x: key.frame.minX + 48, y: key.frame.maxY - 48)) }
        let wc = NSWindowController(window: w)
        addWindowController(wc)
        wc.showWindow(nil)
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
