import SwiftUI
import AppKit
import Observation

/// Pan and zoom state of a `ZoomableCanvas`: content point `p` (at scale 1) is drawn at
/// viewport point `p * scale - offset`. Pure math, so anchoring is unit-tested.
nonisolated struct CanvasTransform: Equatable, Sendable {
    static let minScale: CGFloat = 0.05
    static let maxScale: CGFloat = 3
    /// How far content may be pushed past the viewport edge.
    static let slack: CGFloat = 40

    var scale: CGFloat = 1
    var offset: CGPoint = .zero

    /// Content point (scale 1) under a viewport point.
    func contentPoint(at view: CGPoint) -> CGPoint {
        CGPoint(x: (offset.x + view.x) / scale, y: (offset.y + view.y) / scale)
    }

    /// The content rectangle (scale 1) the viewport shows.
    func visibleRect(viewport: CGSize) -> CGRect {
        CGRect(x: offset.x / scale, y: offset.y / scale, width: viewport.width / scale, height: viewport.height / scale)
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

    /// The scale that shows all of `content` in the viewport below `topInset`, with a margin.
    static func fitScale(content: CGSize, viewport: CGSize, topInset: CGFloat) -> CGFloat {
        let w = max(1, viewport.width - 2 * slack), h = max(1, viewport.height - topInset - 2 * slack)
        let s = min(w / max(1, content.width), h / max(1, content.height))
        return min(maxScale, max(minScale, s))
    }

    /// All of `content` at `fitScale`, centred in the viewport below `topInset`.
    static func fit(content: CGSize, viewport: CGSize, topInset: CGFloat) -> CanvasTransform {
        let s = fitScale(content: content, viewport: viewport, topInset: topInset)
        var t = CanvasTransform(scale: s, offset: CGPoint(
            x: (content.width * s - viewport.width) / 2,
            y: (content.height * s - (viewport.height - topInset)) / 2 - topInset))
        t.clamp(content: content, viewport: viewport, topInset: topInset)
        return t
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

/// What a `ZoomableCanvas` asks its content to draw: the scale, and the part of the content
/// (scale-1 coordinates) worth drawing. Content outside `window` is off screen and must not
/// be built: big graphs stay as cheap as the few nodes in view.
///
/// `window` is the visible area grown by a margin. It is kept while the visible area stays
/// inside it, so panning moves the already-built content and asks for new content only when
/// the margin runs out.
nonisolated struct CanvasViewport: Equatable, Sendable {
    var scale: CGFloat
    var window: CGRect

    /// Below this scale node text is too small to read: graphs draw plain boxes instead.
    static let detailScale: CGFloat = 0.45
    /// …unless this few nodes are in view, which stays cheap at any scale.
    static let maxDetailedNodes = 120

    init(scale: CGFloat, window: CGRect) {
        self.scale = scale
        self.window = window
    }

    /// The window for a transform: the visible rectangle grown by a quarter of the viewport on
    /// every side.
    init(_ t: CanvasTransform, viewport: CGSize) {
        let visible = t.visibleRect(viewport: viewport)
        let m = max(visible.width, visible.height) / 4
        self.init(scale: t.scale, window: visible.insetBy(dx: -m, dy: -m).integral)
    }

    /// Whether this viewport still serves `t`: same scale, and the visible area is inside the
    /// window. Pans stay on one viewport until they leave its margin.
    func covers(_ t: CanvasTransform, viewport: CGSize) -> Bool {
        t.scale == scale && window.contains(t.visibleRect(viewport: viewport))
    }

    /// True when `r` (scale 1) is in the window.
    func shows(_ r: CGRect) -> Bool { window.intersects(r) }

    /// True when a curve with these points (its control polygon bounds it) may cross the window.
    func shows(_ points: CGPoint...) -> Bool {
        var minX = CGFloat.infinity, minY = CGFloat.infinity, maxX = -CGFloat.infinity, maxY = -CGFloat.infinity
        for p in points { minX = min(minX, p.x); minY = min(minY, p.y); maxX = max(maxX, p.x); maxY = max(maxY, p.y) }
        // Pad for stroke width, arrowheads and labels.
        return window.intersects(CGRect(x: minX - 40, y: minY - 20, width: maxX - minX + 80, height: maxY - minY + 40))
    }

    /// `r` (scale 1) at the drawn scale.
    func scaled(_ r: CGRect) -> CGRect {
        CGRect(x: r.minX * scale, y: r.minY * scale, width: r.width * scale, height: r.height * scale)
    }

    /// Whether to draw full node views (text, menus) for `visibleCount` nodes in the window, or
    /// plain boxes.
    func detailed(visibleCount: Int) -> Bool { scale >= Self.detailScale || visibleCount <= Self.maxDetailedNodes }
}

/// The canvas's live pan/zoom state. Observed per property: the content reads only
/// `viewport`, so a pan that stays inside the window re-renders nothing but the offset.
@MainActor @Observable final class CanvasState {
    private(set) var scale: CGFloat = 1
    private(set) var offset: CGPoint = .zero
    private(set) var viewport = CanvasViewport(scale: 1, window: .zero)
    @ObservationIgnored private(set) var size: CGSize = .zero
    @ObservationIgnored var content: CGSize = .zero
    @ObservationIgnored var topInset: CGFloat = 0

    var transform: CanvasTransform {
        get { CanvasTransform(scale: scale, offset: offset) }
        set {
            var t = newValue
            t.clamp(content: content, viewport: size, topInset: topInset)
            if scale != t.scale { scale = t.scale }
            if offset != t.offset { offset = t.offset }
            if !viewport.covers(t, viewport: size) { viewport = CanvasViewport(t, viewport: size) }
        }
    }

    func resize(_ s: CGSize) {
        size = s
        transform = transform
    }
}

/// A pan-and-zoom surface shared by every graph pane (control-flow graph, call graph,
/// proximity browser).
///
/// Content is drawn at the current scale (never magnified as a bitmap, which blurs), and
/// trackpad/wheel input comes from AppKit events rather than SwiftUI gestures: SwiftUI's
/// ScrollView cannot hold the point under a pinch in place, and MagnifyGesture cancels drags.
/// - Two-finger scroll or the wheel pans; pinch, or ⌘/⌃ + wheel, zooms around the pointer.
/// - Dragging empty space pans; the zoom button's slider zooms around the viewport centre and
///   snaps to Fit and 100%.
///
/// Big graphs: the content closure gets a `CanvasViewport` and builds only what is in its
/// window (`CanvasEdges` and `CanvasBoxes` help). Panning moves the built content without
/// calling the closure until the window changes; zooming calls it once per step.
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
    /// Draws the content in the viewport's window at its scale, positioned in a frame of
    /// `contentSize * scale`.
    @ViewBuilder var content: (CanvasViewport) -> Content

    @State private var state = CanvasState()
    @State private var placedFor: AnyHashable?
    @State private var dragStart: CGPoint?

    var body: some View {
        let state = state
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
                            if dragStart == nil { dragStart = state.offset }
                            guard let s = dragStart else { return }
                            state.transform.offset = CGPoint(x: s.x - v.translation.width, y: s.y - v.translation.height)
                        }
                        .onEnded { _ in dragStart = nil })
                // Reading only `viewport` here keeps pans inside the window from rebuilding content.
                let vp = state.viewport
                CanvasPanLayer(state: state, size: CGSize(width: contentSize.width * vp.scale, height: contentSize.height * vp.scale),
                               content: content(vp))
            }
            .frame(width: geo.size.width, height: geo.size.height, alignment: .topLeading)
            .clipped()
            .onAppear { configure(); state.resize(geo.size); place() }
            .onChange(of: geo.size) { _, s in
                configure()
                state.resize(s)
                if placedFor != resetKey { place() }
            }
            .onChange(of: resetKey) { configure(); place() }
            .onChange(of: contentSize) { configure(); state.transform = state.transform }
        }
        .overlay(alignment: .bottomTrailing) { zoomControls }
        .overlay(alignment: .bottomLeading) {
            if let overview { CanvasOverviewMap(overview: overview, content: contentSize, state: state) }
        }
    }

    private func configure() {
        state.content = contentSize
        state.topInset = topInset
    }

    private func place() {
        guard state.size.width > 0 else { return }
        state.transform = .initial(content: contentSize, viewport: state.size, centreVertically: centreVertically, topInset: topInset)
        placedFor = resetKey
    }

    private func pan(dx: CGFloat, dy: CGFloat) {
        var t = state.transform
        t.offset.x -= dx
        t.offset.y -= dy
        state.transform = t
    }

    private func zoom(by factor: CGFloat, at anchor: CGPoint) {
        var t = state.transform
        t.zoom(to: t.scale * factor, anchor: anchor)
        state.transform = t
    }

    private func zoomAroundCentre(to scale: CGFloat) {
        var t = state.transform
        t.zoom(to: scale, anchor: CGPoint(x: state.size.width / 2, y: state.size.height / 2))
        state.transform = t
    }

    private var zoomControls: some View {
        CanvasZoomButton(state: state, fitScale: fitScale, onFit: fit, onZoom: zoomAroundCentre)
            .padding(12)
    }

    private var fitScale: CGFloat {
        CanvasTransform.fitScale(content: contentSize, viewport: state.size, topInset: topInset)
    }

    private func fit() {
        guard state.size.width > 0 else { return }
        state.transform = .fit(content: contentSize, viewport: state.size, topInset: topInset)
    }
}

/// One glass button showing the zoom level; it opens a slider that snaps to Fit and 100%.
private struct CanvasZoomButton: View {
    let state: CanvasState
    var fitScale: CGFloat
    var onFit: () -> Void
    var onZoom: (CGFloat) -> Void
    @State private var open = false

    var body: some View {
        Button { open.toggle() } label: {
            HStack(spacing: 4) {
                Image(systemName: "magnifyingglass")
                Text(Self.percent(state.scale)).monospacedDigit()
            }
        }
        .buttonStyle(.glass)
        .help("Zoom (pinch or ⌘-scroll also zoom)")
        .popover(isPresented: $open, arrowEdge: .top) {
            CanvasZoomPopover(state: state, fitScale: fitScale, onFit: onFit, onZoom: onZoom)
        }
    }

    static func percent(_ s: CGFloat) -> String { "\(Int((s * 100).rounded()))%" }
}

/// The zoom popover: a slider over log₂(scale) with Fit and 100% as marked steps it snaps to.
private struct CanvasZoomPopover: View {
    let state: CanvasState
    var fitScale: CGFloat
    var onFit: () -> Void
    var onZoom: (CGFloat) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Zoom").font(.headline)
                Spacer()
                Text(CanvasZoomButton.percent(state.scale)).monospacedDigit().foregroundStyle(.secondary)
            }
            CanvasZoomSlider(value: log2(Double(state.scale)), fit: log2(Double(fitScale))) { v in
                switch CanvasZoomSnap.snap(v, fit: log2(Double(fitScale))) {
                case .fit: onFit()
                case .actual: onZoom(1)
                case .free(let x): onZoom(CGFloat(exp2(x)))
                }
            }
            .frame(width: 240)
        }
        .padding(14)
    }
}

/// A slider track with tick marks and labels at the Fit and 100% steps. Dragging or clicking
/// anywhere sets the value (the caller snaps it); clicking a label goes to that step.
private struct CanvasZoomSlider: View {
    var value: Double
    var fit: Double
    var onChange: (Double) -> Void

    private static let lo = log2(Double(CanvasTransform.minScale)), hi = log2(Double(CanvasTransform.maxScale))
    private static let thumb: CGFloat = 16

    private struct Mark: Identifiable { var id: String { label }; var value: Double; var label: String }

    /// Fit and 100%, merged into one mark when they are too close to label apart.
    private func marks(width: CGFloat) -> [Mark] {
        let f = min(Self.hi, max(Self.lo, fit))
        if abs(x(f, width) - x(0, width)) < 44 { return [Mark(value: 0, label: "100% · Fit")] }
        return [Mark(value: f, label: "Fit"), Mark(value: 0, label: "100%")]
    }

    private func x(_ v: Double, _ width: CGFloat) -> CGFloat {
        let t = (min(Self.hi, max(Self.lo, v)) - Self.lo) / (Self.hi - Self.lo)
        return Self.thumb / 2 + CGFloat(t) * (width - Self.thumb)
    }

    private func value(at px: CGFloat, _ width: CGFloat) -> Double {
        let t = Double((px - Self.thumb / 2) / max(1, width - Self.thumb))
        return Self.lo + min(1, max(0, t)) * (Self.hi - Self.lo)
    }

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width, marks = marks(width: w)
            ZStack(alignment: .topLeading) {
                Capsule().fill(.quaternary)
                    .frame(width: w - Self.thumb, height: 4)
                    .offset(x: Self.thumb / 2, y: Self.thumb / 2 - 2)
                Capsule().fill(Color.accentColor)
                    .frame(width: max(0, x(value, w) - Self.thumb / 2), height: 4)
                    .offset(x: Self.thumb / 2, y: Self.thumb / 2 - 2)
                ForEach(marks) { m in
                    Capsule().fill(.secondary)
                        .frame(width: 2, height: 10)
                        .offset(x: x(m.value, w) - 1, y: Self.thumb / 2 - 5)
                    Text(m.label)
                        .font(.caption2).foregroundStyle(.secondary)
                        .fixedSize()
                        .frame(width: 80)
                        .offset(x: x(m.value, w) - 40, y: Self.thumb + 4)
                        .onTapGesture { onChange(m.value) }
                }
                Circle()
                    .fill(.white)
                    .shadow(color: .black.opacity(0.3), radius: 1.5, y: 0.5)
                    .frame(width: Self.thumb, height: Self.thumb)
                    .offset(x: x(value, w) - Self.thumb / 2)
                    .allowsHitTesting(false)
            }
            .frame(width: w, height: Self.thumb, alignment: .topLeading)
            .contentShape(Rectangle())
            .gesture(DragGesture(minimumDistance: 0).onChanged { g in onChange(value(at: g.location.x, w)) })
        }
        .frame(height: Self.thumb + 20, alignment: .top)
        .accessibilityElement()
        .accessibilityLabel("Zoom")
        .accessibilityValue(CanvasZoomButton.percent(CGFloat(exp2(value))))
        .accessibilityAdjustableAction { dir in
            onChange(value + (dir == .increment ? 0.25 : -0.25))
        }
    }
}

/// Where a zoom-slider value (log₂ scale) lands: on the fit mark, on 100%, or where it is.
nonisolated enum CanvasZoomSnap: Equatable {
    case fit, actual, free(Double)
    /// Snap distance in log₂ units (about ±13%, a few points of slider travel).
    static let radius = 0.18

    static func snap(_ v: Double, fit: Double) -> CanvasZoomSnap {
        let dFit = abs(v - fit), dOne = abs(v)
        if dOne <= radius, dOne <= dFit { return .actual }
        if dFit <= radius { return .fit }
        return .free(v)
    }
}

/// Moves the built content by the pan offset. The only view that reads `offset`, so a pan
/// re-evaluates this body and nothing inside `content`.
private struct CanvasPanLayer<Content: View>: View {
    let state: CanvasState
    let size: CGSize
    let content: Content

    var body: some View {
        content
            .frame(width: size.width, height: size.height, alignment: .topLeading)
            .offset(x: -state.offset.x, y: -state.offset.y)
    }
}

/// Graph edges as cubic curves with arrowheads, drawn in one `Canvas` covering only the
/// viewport's window (a canvas the size of a huge graph would be a huge layer). Edges outside
/// the window are skipped. Edges in `GraphScene.RGB.accent` take the system accent colour.
struct CanvasEdges: View {
    var viewport: CanvasViewport
    var edges: [GraphScene.Edge]
    /// Multiplies every edge colour's alpha.
    var opacity: Double = 0.9
    var dash: [CGFloat] = [6, 4]

    var body: some View {
        let w = viewport.window, s = viewport.scale
        Canvas(rendersAsynchronously: false) { ctx, _ in
            ctx.scaleBy(x: s, y: s)
            ctx.translateBy(x: -w.minX, y: -w.minY)
            for e in edges where viewport.shows(e.start, e.c1, e.c2, e.end) {
                var path = Path()
                path.move(to: e.start)
                path.addCurve(to: e.end, control1: e.c1, control2: e.c2)
                let base = e.color == .accent ? Color.accentColor : Color(red: e.color.r, green: e.color.g, blue: e.color.b)
                let color = base.opacity(e.color.a * opacity)
                ctx.stroke(path, with: .color(color), style: StrokeStyle(lineWidth: e.width, dash: e.dashed ? dash : []))
                let len = max(0.001, hypot(e.arrowDirection.dx, e.arrowDirection.dy))
                let ux = e.arrowDirection.dx / len, uy = e.arrowDirection.dy / len
                let foot = CGPoint(x: e.end.x - ux * 8, y: e.end.y - uy * 8)
                var arrow = Path()
                arrow.move(to: e.end)
                arrow.addLine(to: CGPoint(x: foot.x - uy * 4, y: foot.y + ux * 4))
                arrow.addLine(to: CGPoint(x: foot.x + uy * 4, y: foot.y - ux * 4))
                arrow.closeSubpath()
                ctx.fill(arrow, with: .color(color))
                if let label = e.label, s >= CanvasViewport.detailScale {
                    let m = CGPoint(x: (e.start.x + 3 * e.c1.x + 3 * e.c2.x + e.end.x) / 8 + 4, y: (e.start.y + 3 * e.c1.y + 3 * e.c2.y + e.end.y) / 8)
                    ctx.draw(Text(label).font(.system(size: 9, weight: .semibold)).foregroundStyle(color), at: m, anchor: .leading)
                }
            }
        }
        .frame(width: w.width * s, height: w.height * s)
        .offset(x: w.minX * s, y: w.minY * s)
        .allowsHitTesting(false)
    }
}

/// A node drawn as a plain box: the low-detail form of a graph zoomed out.
struct CanvasBox<ID: Hashable> {
    var id: ID
    var frame: CGRect
    var fill: Color = Color(nsColor: .controlBackgroundColor)
    var stroke: Color = Color(nsColor: .separatorColor)
    var lineWidth: CGFloat = 1
    var dashed = false
}

/// Zoomed-out graph nodes: every box in the window drawn in one `Canvas` (no view per node),
/// clicks resolved to a node by position. `onClick` runs inside the click, so
/// `NSApp.currentEvent` still tells single from double clicks.
struct CanvasBoxes<ID: Hashable>: View {
    var viewport: CanvasViewport
    var boxes: [CanvasBox<ID>]
    var onClick: (ID) -> Void

    var body: some View {
        let w = viewport.window, s = viewport.scale
        Canvas(rendersAsynchronously: false) { ctx, _ in
            ctx.scaleBy(x: s, y: s)
            ctx.translateBy(x: -w.minX, y: -w.minY)
            for b in boxes {
                let shape = Path(roundedRect: b.frame, cornerRadius: 8)
                ctx.fill(shape, with: .color(b.fill))
                ctx.stroke(shape, with: .color(b.stroke), style: StrokeStyle(lineWidth: b.lineWidth, dash: b.dashed ? [4, 3] : []))
            }
        }
        .frame(width: w.width * s, height: w.height * s)
        .contentShape(Rectangle())
        .onTapGesture(coordinateSpace: .local) { p in
            let q = CGPoint(x: w.minX + p.x / s, y: w.minY + p.y / s)
            if let hit = boxes.last(where: { $0.frame.contains(q) }) { onClick(hit.id) }
        }
        .offset(x: w.minX * s, y: w.minY * s)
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
    var state: CanvasState

    static let maxSize = CGSize(width: 200, height: 150)

    var body: some View {
        let k = min(Self.maxSize.width / max(1, content.width), Self.maxSize.height / max(1, content.height))
        let size = CGSize(width: max(40, content.width * k), height: max(30, content.height * k))
        ZStack(alignment: .topLeading) {
            // The nodes never change while panning: keep them apart from the moving outline.
            CanvasOverviewNodes(overview: overview, k: k)
            CanvasOverviewOutline(state: state, k: k)
        }
        .frame(width: size.width, height: size.height)
        .contentShape(Rectangle())
        .gesture(DragGesture(minimumDistance: 0).onChanged { v in
            let p = CGPoint(x: v.location.x / k, y: v.location.y / k)
            var t = state.transform
            t.offset = CGPoint(x: p.x * t.scale - state.size.width / 2, y: p.y * t.scale - state.size.height / 2)
            state.transform = t
        })
        .padding(8)
        .glassEffect(.regular, in: .rect(cornerRadius: 12))
        .padding(12)
        .help("Graph overview: click or drag to move the view (M toggles)")
    }
}

private struct CanvasOverviewNodes: View, Equatable {
    var overview: CanvasOverview
    var k: CGFloat

    var body: some View {
        Canvas { ctx, _ in
            ctx.scaleBy(x: k, y: k)
            var plain = Path(), lit = Path()
            for r in overview.rects { plain.addRect(r) }
            for r in overview.highlighted { lit.addRect(r) }
            ctx.fill(plain, with: .color(.secondary.opacity(0.55)))
            ctx.fill(lit, with: .color(.accentColor))
        }
    }
}

private struct CanvasOverviewOutline: View {
    var state: CanvasState
    var k: CGFloat

    var body: some View {
        let visible = state.transform.visibleRect(viewport: state.size)
        Canvas { ctx, _ in
            ctx.scaleBy(x: k, y: k)
            ctx.stroke(Path(visible), with: .color(.accentColor), lineWidth: 1.5 / k)
        }
        .allowsHitTesting(false)
    }
}

/// Receives scroll-wheel and magnify events over its frame through a local event monitor, so
/// the SwiftUI content above it keeps its own clicks. Points are in the view's top-left space.
struct CanvasEventView: NSViewRepresentable {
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
