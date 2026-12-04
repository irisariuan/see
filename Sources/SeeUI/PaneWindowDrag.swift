import SwiftUI
import AppKit

/// Lets a pane dragged by its traffic lights leave its window: dropped on another window of the
/// same document it joins that window's tree, dropped anywhere else it opens in a new window.
///
/// Every pane tree registers its window and its panes' frames here (SwiftUI global
/// coordinates, i.e. the hosting view's, top-left origin) so a drop point on screen can be
/// mapped to a pane in any window.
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

    /// Size of a pane window opened by a drop (matches `SeeDocument.openPaneWindow`).
    static let newWindowSize = NSSize(width: 900, height: 680)

    /// Top-left of the window a drop at `screen` opens, so the grab point stays under the pointer.
    static func newWindowTopLeft(_ screen: NSPoint) -> NSPoint { NSPoint(x: screen.x - 40, y: screen.y + 14) }

    @ObservationIgnored private var ghost: NSPanel?

    /// A translucent outline of the window a drop would open (`frame` in screen coordinates).
    func showGhost(_ frame: NSRect, movingWindow: Bool = false) {
        let panel = ghost ?? makeGhost()
        ghost = panel
        if let dragged {
            (panel.contentView as? NSHostingView<PaneLandingPreview>)?.rootView = PaneLandingPreview(title: dragged.title, symbol: dragged.symbol, isWindow: true, movesWindow: movingWindow)
        }
        panel.setFrame(frame, display: true)
        if !panel.isVisible {
            panel.alphaValue = 0
            panel.orderFront(nil)
            NSAnimationContext.runAnimationGroup { $0.duration = 0.12; panel.animator().alphaValue = 1 }
        }
    }

    func hideGhost() {
        guard let panel = ghost, panel.isVisible else { return }
        NSAnimationContext.runAnimationGroup({ $0.duration = 0.1; panel.animator().alphaValue = 0 }) {
            MainActor.assumeIsolated { if panel.alphaValue == 0 { panel.orderOut(nil) } }
        }
    }

    func endDrag() {
        target = nil
        dragged = nil
        hideGhost()
    }

    private func makeGhost() -> NSPanel {
        let panel = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: true)
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = false
        panel.ignoresMouseEvents = true
        panel.level = .floating
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .transient, .ignoresCycle]
        panel.contentView = NSHostingView(rootView: PaneLandingPreview(title: "", symbol: "macwindow", isWindow: true))
        return panel
    }

    struct Entry {
        weak var layout: PaneLayout?
        weak var model: DocumentModel?
        weak var window: NSWindow?
        var frames: [UUID: CGRect] = [:]
        var closeWindow: () -> Void = {}
    }

    enum Drop {
        /// Over the source window itself: the in-window reorder applies.
        case local
        /// Over a pane of another window of the same document.
        case pane(Entry, UUID, PaneDropZone)
        /// Away from every window of the app: a new window, top-left near this screen point.
        case newWindow(NSPoint)
        /// Somewhere a pane can't go (another document, a sheet, a tool window).
        case none
    }

    @ObservationIgnored private var entries: [UUID: Entry] = [:]

    func register(_ layout: PaneLayout, model: DocumentModel, window: NSWindow?, closeWindow: @escaping () -> Void) {
        entries = entries.filter { $0.value.layout != nil }
        var e = entries[layout.id] ?? Entry()
        e.layout = layout; e.model = model; e.window = window; e.closeWindow = closeWindow
        entries[layout.id] = e
    }

    func setFrame(_ frame: CGRect?, of pane: UUID, in layout: UUID) {
        entries[layout]?.frames[pane] = frame
    }

    func window(of layout: PaneLayout) -> NSWindow? { entries[layout.id]?.window }

    /// Where a pane of `layout` dropped at `screen` would go.
    func resolve(_ screen: NSPoint, from layout: PaneLayout, model: DocumentModel) -> Drop {
        var number = NSWindow.windowNumber(at: screen, belowWindowWithWindowNumber: 0)
        // Look through the ghost outline, which sits under the pointer.
        if let ghost, ghost.isVisible, number == ghost.windowNumber {
            number = NSWindow.windowNumber(at: screen, belowWindowWithWindowNumber: ghost.windowNumber)
        }
        if let entry = entries.values.first(where: { $0.layout != nil && $0.window?.windowNumber == number }),
           let destination = entry.layout, let window = entry.window {
            if destination === layout { return .local }
            guard entry.model === model, let host = window.contentView else { return .none }
            let local = host.convert(window.convertPoint(fromScreen: screen), from: nil)
            let p = CGPoint(x: local.x, y: host.isFlipped ? local.y : host.bounds.height - local.y)
            guard let (pane, frame) = entry.frames.first(where: { destination.root.leaf($0.key) != nil && $0.value.contains(p) })
            else { return .none }
            return .pane(entry, pane, PaneDropZone.at(p, in: frame))
        }
        if NSApp.windows.contains(where: { $0.isVisible && $0.windowNumber == number }) { return .none }
        return .newWindow(screen)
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
            onWindow(window)
        }
        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }
}

/// What a drop would produce: an accent outline with the dragged pane's name, filling the pane
/// zone it would take, or (`isWindow`) the whole outline of the window it would open.
struct PaneLandingPreview: View {
    var title: String
    var symbol: String
    var isWindow = false
    /// The window being previewed is the pane's own, moving (not a new one).
    var movesWindow = false

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: isWindow ? 12 : 4, style: .continuous)
        shape
            .fill(Color.accentColor.opacity(isWindow ? 0.12 : 0.14))
            .overlay(shape.strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: isWindow ? [8, 5] : [])))
            .overlay {
                if !title.isEmpty {
                    Label(isWindow ? "\(title) — \(movesWindow ? "Move Window" : "New Window")" : title,
                          systemImage: isWindow ? (movesWindow ? "macwindow" : "macwindow.badge.plus") : symbol)
                        .font(.callout.weight(.semibold))
                        .foregroundStyle(Color.accentColor)
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(.regularMaterial, in: Capsule())
                        .fixedSize()
                }
            }
            .padding(isWindow ? 2 : 0)
    }
}
