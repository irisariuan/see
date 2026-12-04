import SwiftUI
import AppKit

/// Browser-style tearing off and docking of panes, driven by their traffic lights.
///
/// Pulling a pane past its window's edge tears it off at once into a real window that follows
/// the pointer (a lone pane in an extracted window just moves its window). Over the edge band
/// of a pane in another window of the same document the dragged window fades out and the spot
/// it would dock into lights up; releasing there docks it, releasing anywhere else leaves the
/// window where it is.
///
/// Every pane tree registers its window and its panes' frames here (SwiftUI global
/// coordinates, i.e. the hosting view's, top-left origin) so a screen point can be mapped to a
/// pane in any window.
@MainActor @Observable
final class PaneWindowDrag {
    static let shared = PaneWindowDrag()

    /// The pane in another window a drop would land on, for its highlight.
    struct Target: Equatable {
        var layout: UUID
        var pane: UUID
        var zone: PaneDropZone
    }
    var target: Target?
    /// Title and symbol of the pane being dragged, shown in every landing preview.
    var dragged: (title: String, symbol: String)?

    /// How far past its window's frame the pointer must go before a pane tears off, like a tab
    /// pulled out of the tab strip.
    static let tearOffMargin: CGFloat = 18

    /// Where, in a torn-off pane window, the pointer holds it: over its traffic lights, which
    /// sit beside the window's own (see `PaneHandleInset`).
    static let grabPoint = CGSize(width: 116, height: 18)

    /// A window being dragged by a pane's traffic lights.
    private struct Session {
        var window: NSWindow
        var layout: PaneLayout
        var model: DocumentModel
        /// Pointer position inside the window, from its top-left.
        var grab: CGSize
    }

    @ObservationIgnored private var session: Session?
    @ObservationIgnored private var monitor: Any?
    var isDraggingWindow: Bool { session != nil }

    /// Clears the in-window drag state (not a running window drag).
    func endDrag() {
        guard session == nil else { return }
        target = nil
        dragged = nil
    }

    /// Whether a pane of `layout` dragged in `window` has been pulled out far enough to tear
    /// off: out of the panes' area (into the toolbar, sidebar or past the window's edge), or
    /// over another window of the app.
    func shouldTearOff(at screen: NSPoint, from window: NSWindow, layout: PaneLayout) -> Bool {
        if !window.frame.insetBy(dx: -Self.tearOffMargin, dy: -Self.tearOffMargin).contains(screen) { return true }
        // Off the panes (over the sidebar, inspector, toolbar or banner) counts as out.
        let rects = entries[layout.id].map(paneRects) ?? []
        if let first = rects.first?.rect {
            let area = rects.reduce(first) { $0.union($1.rect) }.insetBy(dx: -Self.tearOffMargin, dy: -Self.tearOffMargin)
            if !area.contains(screen) { return true }
        }
        let top = windowNumber(at: screen, skipping: [])
        return top != window.windowNumber && NSApp.windows.contains { $0.isVisible && $0.windowNumber == top && $0.sheetParent == nil }
    }

    /// The frame of a window torn off at `screen` for a pane of `size`.
    static func tornOffFrame(at screen: NSPoint, paneSize: CGSize) -> NSRect {
        let size = NSSize(width: max(paneSize.width, 420), height: max(paneSize.height, 300))
        return NSRect(x: screen.x - grabPoint.width, y: screen.y + grabPoint.height - size.height, width: size.width, height: size.height)
    }

    /// Start moving `window` (holding a single pane of `layout`) with the pointer until the
    /// mouse button comes up. Events still reach the window; this only watches them.
    func beginWindowDrag(_ window: NSWindow, layout: PaneLayout, model: DocumentModel, at screen: NSPoint) {
        guard session == nil else { return }
        session = Session(window: window, layout: layout, model: model,
                          grab: CGSize(width: screen.x - window.frame.minX, height: window.frame.maxY - screen.y))
        window.makeKeyAndOrderFront(nil)
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDragged, .leftMouseUp]) { [weak self] event in
            MainActor.assumeIsolated { self?.track(event) }
            return event
        }
    }

    private func track(_ event: NSEvent) {
        guard let s = session else { return }
        let p = NSEvent.mouseLocation
        s.window.setFrameTopLeftPoint(NSPoint(x: p.x - s.grab.width, y: p.y + s.grab.height))
        let dock = dockTarget(at: p, for: s)
        let t = dock.flatMap { d in d.entry.layout.map { Target(layout: $0.id, pane: d.pane, zone: d.zone) } }
        if t != target {
            target = t
            // Over a dock spot the window gets out of the way, as a tab does over a tab strip.
            NSAnimationContext.runAnimationGroup { $0.duration = 0.12; s.window.animator().alphaValue = t == nil ? 1 : 0 }
        }
        if event.type == .leftMouseUp { finish(dock) }
    }

    private func finish(_ dock: (entry: Entry, pane: UUID, zone: PaneDropZone)?) {
        guard let s = session else { return }
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        session = nil
        target = nil
        dragged = nil
        guard let dock, let destination = dock.entry.layout, let axis = dock.zone.axis,
              let pane = s.layout.root.leaves.first,
              destination.insert(pane, beside: dock.pane, axis: axis, before: dock.zone == .top || dock.zone == .leading)
        else {
            s.window.alphaValue = 1
            return
        }
        // The torn-off window held only this pane: it goes.
        if !s.layout.close(pane.id) {
            (entries[s.layout.id]?.closeWindow ?? { s.window.close() })()
        }
        s.model.activeLayout = destination
        dock.entry.window?.makeKeyAndOrderFront(nil)
    }

    /// The pane edge of another window of the same document under `screen`. Only the outer band
    /// of a pane docks (the middle leaves the window floating over it), the way only a tab strip
    /// takes a dragged tab.
    private func dockTarget(at screen: NSPoint, for s: Session) -> (entry: Entry, pane: UUID, zone: PaneDropZone)? {
        let number = windowNumber(at: screen, skipping: [s.window.windowNumber])
        guard let entry = entries.values.first(where: { $0.layout != nil && $0.window?.windowNumber == number }),
              let destination = entry.layout, destination !== s.layout, entry.model === s.model,
              let (pane, r) = paneRects(entry).first(where: { $0.rect.contains(screen) }),
              destination.canSplit(pane) else { return nil }
        // Pane coordinates, top-left origin, as `PaneDropZone` expects.
        let p = CGPoint(x: screen.x - r.minX, y: r.maxY - screen.y)
        guard let zone = PaneDropZone.dockEdge(at: p, in: CGRect(origin: .zero, size: r.size)) else { return nil }
        return (entry, pane, zone)
    }

    /// The frontmost window at `screen`, looking through the windows in `skipping`.
    private func windowNumber(at screen: NSPoint, skipping: Set<Int>) -> Int {
        var number = NSWindow.windowNumber(at: screen, belowWindowWithWindowNumber: 0)
        var guardCount = 0
        while skipping.contains(number), number != 0, guardCount < 16 {
            number = NSWindow.windowNumber(at: screen, belowWindowWithWindowNumber: number)
            guardCount += 1
        }
        return number
    }

    struct Entry {
        weak var layout: PaneLayout?
        weak var model: DocumentModel?
        weak var window: NSWindow?
        /// An AppKit view filling each pane, asked for its screen rect when needed (SwiftUI's
        /// `.global` space is per hosting view, and the main window nests several).
        var anchors: [UUID: WeakView] = [:]
        var closeWindow: () -> Void = {}
    }

    struct WeakView { weak var view: NSView? }

    @ObservationIgnored private var entries: [UUID: Entry] = [:]

    func register(_ layout: PaneLayout, model: DocumentModel, window: NSWindow?, closeWindow: @escaping () -> Void) {
        // Drop trees that are gone; keep ones whose panes registered before their window did.
        entries = entries.filter { $0.value.layout != nil || $0.value.anchors.values.contains { $0.view != nil } }
        var e = entries[layout.id] ?? Entry()
        e.layout = layout; e.model = model; e.window = window; e.closeWindow = closeWindow
        entries[layout.id] = e
    }

    func setAnchor(_ view: NSView?, of pane: UUID, in layout: UUID) {
        // May arrive before the tree registers its window.
        entries[layout, default: Entry()].anchors[pane] = view.map { WeakView(view: $0) }
    }

    /// The entry's panes in screen coordinates (bottom-left origin), in tree order.
    private func paneRects(_ e: Entry) -> [(pane: UUID, rect: NSRect)] {
        guard let layout = e.layout else { return [] }
        return layout.root.leaves.compactMap { leaf in
            guard let v = e.anchors[leaf.id]?.view, let w = v.window, w === e.window else { return nil }
            return (leaf.id, w.convertToScreen(v.convert(v.bounds, to: nil)))
        }
    }

    func window(of layout: PaneLayout) -> NSWindow? { entries[layout.id]?.window }

    /// Each registered window's panes in screen coordinates with a top-left origin (Quartz
    /// display space), for UI scripts.
    func paneScreenRects() -> [String] {
        let screenHeight = NSScreen.screens.first?.frame.maxY ?? 0
        return entries.values.compactMap { e -> String? in
            guard let layout = e.layout, let window = e.window, window.isVisible else { return nil }
            let rects = paneRects(e).compactMap { pane, r -> String? in
                guard let leaf = layout.root.leaf(pane) else { return nil }
                return "\(leaf.tool?.rawValue ?? leaf.kind.rawValue)@\(Int(r.minX)),\(Int(screenHeight - r.maxY)),\(Int(r.width))x\(Int(r.height))"
            }
            return "window \(window.windowNumber) '\(window.title)': " + rects.joined(separator: " ")
        }
    }
}

extension PaneDropZone {
    /// The edge a window dragged over `frame` would dock on, or nil in the middle, which only
    /// the outer band (a quarter of the pane each way, at most 140 pt) takes.
    static func dockEdge(at point: CGPoint, in frame: CGRect) -> PaneDropZone? {
        let bandX = min(frame.width * 0.25, 140), bandY = min(frame.height * 0.25, 140)
        let edges: [(PaneDropZone, CGFloat, CGFloat)] = [
            (.leading, point.x - frame.minX, bandX), (.trailing, frame.maxX - point.x, bandX),
            (.top, point.y - frame.minY, bandY), (.bottom, frame.maxY - point.y, bandY),
        ]
        return edges.filter { $0.1 >= 0 && $0.1 < $0.2 }.min { $0.1 / $0.2 < $1.1 / $1.2 }?.0
    }
}

/// An empty AppKit view filling a pane, registered as that pane's anchor for screen hit tests.
struct PaneAnchor: NSViewRepresentable {
    var pane: UUID
    var layout: UUID

    func makeNSView(context: Context) -> AnchorView { AnchorView() }

    func updateNSView(_ nsView: AnchorView, context: Context) {
        nsView.ids = (pane, layout)
    }

    /// Registers itself whenever it is in a window, so the view on screen is always the one
    /// recorded, whatever order SwiftUI builds and tears down views in.
    final class AnchorView: NSView {
        var ids: (pane: UUID, layout: UUID)? { didSet { register() } }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            register()
        }

        private func register() {
            guard let ids, window != nil else { return }
            PaneWindowDrag.shared.setAnchor(self, of: ids.pane, in: ids.layout)
        }

        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }
}

/// Hands the hosting window to `onWindow` once the view is in one.
struct WindowReader: NSViewRepresentable {
    var onWindow: (NSWindow?) -> Void

    func makeNSView(context: Context) -> ReaderView {
        let v = ReaderView()
        v.onWindow = onWindow
        return v
    }

    func updateNSView(_ nsView: ReaderView, context: Context) { nsView.onWindow = onWindow }

    final class ReaderView: NSView {
        var onWindow: (NSWindow?) -> Void = { _ in }
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            // Leaving a window is not reported: SwiftUI swaps readers on rebuilds, and the old
            // one leaving after the new one arrived would wipe the window.
            if let window { onWindow(window) }
        }
        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }
}

/// What a drop would produce: an accent outline with the dragged pane's name, filling the pane
/// zone it would take.
struct PaneLandingPreview: View {
    var title: String
    var symbol: String

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 4, style: .continuous)
        shape
            .fill(Color.accentColor.opacity(0.14))
            .overlay(shape.strokeBorder(Color.accentColor, lineWidth: 2))
            .overlay {
                if !title.isEmpty {
                    Label(title, systemImage: symbol)
                        .font(.callout.weight(.semibold))
                        .foregroundStyle(Color.accentColor)
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(.regularMaterial, in: Capsule())
                        .fixedSize()
                }
            }
    }
}
