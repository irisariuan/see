import SwiftUI
import AppKit

/// Pan and zoom state of a `ZoomableCanvas`: content point `p` (at scale 1) is drawn at
/// viewport point `p * scale - offset`. Pure math, so anchoring is unit-tested.
nonisolated struct CanvasTransform: Equatable, Sendable {
    static let minScale: CGFloat = 0.2
    static let maxScale: CGFloat = 3
    /// How far content may be pushed past the viewport edge.
    static let slack: CGFloat = 40

    var scale: CGFloat = 1
    var offset: CGPoint = .zero

    /// Content point (scale 1) under a viewport point.
    func contentPoint(at view: CGPoint) -> CGPoint {
        CGPoint(x: (offset.x + view.x) / scale, y: (offset.y + view.y) / scale)
    }

    /// Zoom to `newScale` keeping whatever is under `anchor` (a viewport point) in place.
    mutating func zoom(to newScale: CGFloat, anchor: CGPoint) {
        let s = min(Self.maxScale, max(Self.minScale, newScale))
        let p = contentPoint(at: anchor)
        scale = s
        offset = CGPoint(x: p.x * s - anchor.x, y: p.y * s - anchor.y)
    }

    /// Keep some content visible: content smaller than the viewport may sit anywhere in it,
    /// larger content may scroll to its edges plus `slack`.
    mutating func clamp(content: CGSize, viewport: CGSize, topInset: CGFloat = 0) {
        func range(_ c: CGFloat, _ v: CGFloat, lead: CGFloat) -> ClosedRange<CGFloat> {
            let lo = min(0, c - v) - lead, hi = max(0, c - v) + Self.slack
            return lo...max(lo, hi)
        }
        let rx = range(content.width * scale, viewport.width, lead: Self.slack)
        let ry = range(content.height * scale, viewport.height, lead: Self.slack + topInset)
        offset = CGPoint(x: min(rx.upperBound, max(rx.lowerBound, offset.x)),
                         y: min(ry.upperBound, max(ry.lowerBound, offset.y)))
    }

    /// Initial placement: centred horizontally; vertically centred or at the top.
    static func initial(content: CGSize, viewport: CGSize, centreVertically: Bool, topInset: CGFloat) -> CanvasTransform {
        let x = (content.width - viewport.width) / 2
        let y = centreVertically ? (content.height - viewport.height + topInset) / 2 - topInset : -(topInset + 12)
        var t = CanvasTransform(scale: 1, offset: CGPoint(x: x, y: y))
        t.clamp(content: content, viewport: viewport, topInset: topInset)
        return t
    }
}

/// A pan-and-zoom surface shared by the control-flow graph and the call graph.
///
/// Content is drawn at the current scale (never magnified as a bitmap, which blurs), and
/// trackpad/wheel input comes from AppKit events rather than SwiftUI gestures: SwiftUI's
/// ScrollView cannot hold the point under a pinch in place, and MagnifyGesture cancels drags.
/// - Two-finger scroll or the wheel pans; pinch, or ⌘/⌃ + wheel, zooms around the pointer.
/// - Dragging empty space pans; the zoom buttons zoom around the viewport centre.
struct ZoomableCanvas<Content: View>: View {
    /// Content size at scale 1.
    var contentSize: CGSize
    /// Placement resets when this changes (a new function or graph).
    var resetKey: AnyHashable
    var centreVertically = false
    /// Viewport space covered by controls along the top edge.
    var topInset: CGFloat = 0
    /// When set, a minimap of these node rectangles is drawn in the bottom-left corner.
    var overview: CanvasOverview? = nil
    /// Draws the content at the given scale, sized `contentSize * scale`.
    @ViewBuilder var content: (CGFloat) -> Content

    @State private var t = CanvasTransform()
    @State private var viewport: CGSize = .zero
    @State private var placedFor: AnyHashable?
    @State private var dragStart: CGPoint?

    var body: some View {
        GeometryReader { geo in
            ZStack(alignment: .topLeading) {
                // AppKit scroll/magnify events over the whole canvas (it takes no clicks itself).
                CanvasEventView(
                    onScroll: { dx, dy in pan(dx: dx, dy: dy) },
                    onMagnify: { factor, at in zoom(by: factor, at: at) })
                // Drag-to-pan on empty space; the content above keeps its own clicks.
                Color.clear
                    .contentShape(Rectangle())
                    .gesture(DragGesture(minimumDistance: 2)
                        .onChanged { v in
                            if dragStart == nil { dragStart = t.offset }
                            guard let s = dragStart else { return }
                            t.offset = CGPoint(x: s.x - v.translation.width, y: s.y - v.translation.height)
                            t.clamp(content: contentSize, viewport: viewport, topInset: topInset)
                        }
                        .onEnded { _ in dragStart = nil })
                content(t.scale)
                    .frame(width: contentSize.width * t.scale, height: contentSize.height * t.scale, alignment: .topLeading)
                    .offset(x: -t.offset.x, y: -t.offset.y)
            }
            .frame(width: geo.size.width, height: geo.size.height, alignment: .topLeading)
            .clipped()
            .onAppear { viewport = geo.size; place() }
            .onChange(of: geo.size) { _, s in
                viewport = s
                if placedFor != resetKey { place() } else { t.clamp(content: contentSize, viewport: s, topInset: topInset) }
            }
            .onChange(of: resetKey) { place() }
        }
        .overlay(alignment: .bottomTrailing) { zoomControls }
        .overlay(alignment: .bottomLeading) {
            if let overview { CanvasOverviewMap(overview: overview, content: contentSize, viewport: viewport, transform: $t, topInset: topInset) }
        }
    }

    private func place() {
        guard viewport.width > 0 else { return }
        t = .initial(content: contentSize, viewport: viewport, centreVertically: centreVertically, topInset: topInset)
        placedFor = resetKey
    }

    private func pan(dx: CGFloat, dy: CGFloat) {
        t.offset.x -= dx
        t.offset.y -= dy
        t.clamp(content: contentSize, viewport: viewport, topInset: topInset)
    }

    private func zoom(by factor: CGFloat, at anchor: CGPoint) {
        t.zoom(to: t.scale * factor, anchor: anchor)
        t.clamp(content: contentSize, viewport: viewport, topInset: topInset)
    }

    private func zoomAroundCentre(to scale: CGFloat) {
        t.zoom(to: scale, anchor: CGPoint(x: viewport.width / 2, y: viewport.height / 2))
        t.clamp(content: contentSize, viewport: viewport, topInset: topInset)
    }

    private var zoomControls: some View {
        GlassEffectContainer(spacing: 6) {
            HStack(spacing: 6) {
                Button("Zoom Out", systemImage: "minus.magnifyingglass") { zoomAroundCentre(to: t.scale / 1.25) }
                Button("Actual Size", systemImage: "1.magnifyingglass") { zoomAroundCentre(to: 1) }
                Button("Zoom In", systemImage: "plus.magnifyingglass") { zoomAroundCentre(to: t.scale * 1.25) }
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.glass)
        }
        .padding(12)
    }
}

/// Node rectangles (content coordinates, scale 1) for a canvas minimap.
struct CanvasOverview: Equatable {
    var rects: [CGRect]
    /// Drawn in the accent colour (selection, highlighted paths).
    var highlighted: [CGRect] = []
}

/// The whole graph shrunk into a corner box with the visible area outlined. Clicking or
/// dragging in it moves the view there.
private struct CanvasOverviewMap: View {
    var overview: CanvasOverview
    var content: CGSize
    var viewport: CGSize
    @Binding var transform: CanvasTransform
    var topInset: CGFloat

    static let maxSize = CGSize(width: 200, height: 150)

    var body: some View {
        let k = min(Self.maxSize.width / max(1, content.width), Self.maxSize.height / max(1, content.height))
        let size = CGSize(width: max(40, content.width * k), height: max(30, content.height * k))
        let visible = CGRect(x: transform.offset.x / transform.scale, y: transform.offset.y / transform.scale,
                             width: viewport.width / transform.scale, height: viewport.height / transform.scale)
        Canvas { ctx, _ in
            ctx.scaleBy(x: k, y: k)
            for r in overview.rects { ctx.fill(Path(r), with: .color(.secondary.opacity(0.55))) }
            for r in overview.highlighted { ctx.fill(Path(r), with: .color(.accentColor)) }
            ctx.stroke(Path(visible), with: .color(.accentColor), lineWidth: 1.5 / k)
        }
        .frame(width: size.width, height: size.height)
        .contentShape(Rectangle())
        .gesture(DragGesture(minimumDistance: 0).onChanged { v in
            let p = CGPoint(x: v.location.x / k, y: v.location.y / k)
            transform.offset = CGPoint(x: p.x * transform.scale - viewport.width / 2, y: p.y * transform.scale - viewport.height / 2)
            transform.clamp(content: content, viewport: viewport, topInset: topInset)
        })
        .padding(8)
        .glassEffect(.regular, in: .rect(cornerRadius: 12))
        .padding(12)
        .help("Graph overview: click or drag to move the view (M toggles)")
    }
}

/// Receives scroll-wheel and magnify events over its frame through a local event monitor, so
/// the SwiftUI content above it keeps its own clicks. Points are in the view's top-left space.
private struct CanvasEventView: NSViewRepresentable {
    var onScroll: (CGFloat, CGFloat) -> Void
    var onMagnify: (CGFloat, CGPoint) -> Void

    func makeNSView(context: Context) -> EventView { EventView() }
    func updateNSView(_ v: EventView, context: Context) {
        v.onScroll = onScroll
        v.onMagnify = onMagnify
    }

    final class EventView: NSView {
        var onScroll: ((CGFloat, CGFloat) -> Void)?
        var onMagnify: ((CGFloat, CGPoint) -> Void)?
        private var monitor: Any?

        override var isFlipped: Bool { true }
        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let monitor { NSEvent.removeMonitor(monitor); self.monitor = nil }
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: [.scrollWheel, .magnify]) { [weak self] e in
                guard let self, self.handle(e) else { return e }
                return nil
            }
        }

        override func removeFromSuperview() {
            if let monitor { NSEvent.removeMonitor(monitor); self.monitor = nil }
            super.removeFromSuperview()
        }

        /// True when the event was over this view and has been consumed.
        private func handle(_ e: NSEvent) -> Bool {
            guard e.window === window, !isHiddenOrHasHiddenAncestor else { return false }
            let p = convert(e.locationInWindow, from: nil)
            guard bounds.contains(p), visibleRect.contains(p) else { return false }
            switch e.type {
            case .magnify:
                onMagnify?(1 + e.magnification, p)
            case .scrollWheel:
                let line: CGFloat = e.hasPreciseScrollingDeltas ? 1 : 10
                if e.modifierFlags.contains(.command) || e.modifierFlags.contains(.control) {
                    let dy = e.scrollingDeltaY * line
                    onMagnify?(exp(dy * 0.01), p)
                } else {
                    onScroll?(e.scrollingDeltaX * line, e.scrollingDeltaY * line)
                }
            default:
                return false
            }
            return true
        }
    }
}
