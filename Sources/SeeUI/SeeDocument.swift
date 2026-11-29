public import AppKit
public import SwiftUI
import SeeTools
import SeeCore

/// NSDocument bridge: gives See direct file-URL access (for mmap) while hosting a SwiftUI
/// window. Annotations persist continuously, so documents are never "dirty".
@objc(SeeDocument)
public final class SeeDocument: NSDocument {
    var model: DocumentModel?

    nonisolated override public class var autosavesInPlace: Bool { false }
    nonisolated override public class var readableTypes: [String] { ["public.data", "public.executable", "com.apple.mach-o-binary", "public.unix-executable"] }
    nonisolated override public class func canConcurrentlyReadDocuments(ofType typeName: String) -> Bool { false }
    override public var isDocumentEdited: Bool { false }

    nonisolated override public func read(from url: URL, ofType typeName: String) throws {
        do throws(SeeError) {
            var target = url
            // Opening an .app opens its main executable.
            if url.pathExtension == "app", let exe = Bundle(url: url)?.executableURL { target = exe }
            let workspace = MainActor.assumeIsolated { AppModel.shared.workspace }
            let session = try workspace.open(path: target.path)
            // Documents are read on the main thread (canConcurrentlyReadDocuments == false).
            MainActor.assumeIsolated { self.model = DocumentModel(session: session) }
        } catch {
            throw NSError(domain: "See", code: 1, userInfo: [NSLocalizedDescriptionKey: error.message,
                                                             NSLocalizedRecoverySuggestionErrorKey: error.remediation ?? ""])
        }
    }

    nonisolated override public func data(ofType typeName: String) throws -> Data {
        throw NSError(domain: "See", code: 2, userInfo: [NSLocalizedDescriptionKey: "Binaries are read-only; annotations are saved automatically."])
    }

    override public func makeWindowControllers() {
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
        window.subtitle = "\(model.session.image.architecture.rawValue) · \(model.session.image.fileType)"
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
        if let id = model?.session.id { try? AppModel.shared.workspace.close(id) }
        super.close()
    }
}
