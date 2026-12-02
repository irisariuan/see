import SwiftUI
import SeeCore
import SeeAnalysis

/// Callers (left) and callees (right) of one function. Follows the current function unless
/// unpinned; a click navigates the other panes without recentring, a double-click recentres.
struct CallGraphView: View {
    @Bindable var model: DocumentModel
    @AppStorage("callGraph.depth") private var depth = 1
    @AppStorage("callGraph.showImports") private var showImports = true
    @AppStorage("callGraph.follow") private var follow = true
    @State private var centre: Address?
    @State private var graph: CallGraph?
    @State private var layout: CallGraphLayout?
    /// Deepest call level that exists around the centre function: the slider's maximum.
    @State private var maxDepth = 1
    /// Extra neighbours requested by clicking "+N more" nodes (reset when the graph changes).
    @State private var extra: [CallGraph.NodeID: Int] = [:]
    /// How many more each click on a "+N more" node shows.
    static let moreStep = 20
    @State private var zoom: CGFloat = 1
    /// Scale while a pinch is in progress (nil otherwise), and the graph point held under the
    /// fingers with where it sits in the viewport.
    @State private var liveZoom: CGFloat?
    @State private var pinchAnchor: (graph: CGPoint, view: CGPoint)?
    @State private var scroll = ScrollPosition()
    @State private var scrollOffset: CGPoint = .zero
    @State private var viewportSize: CGSize = .zero
    /// A single click navigates; this keeps that navigation from recentring the graph.
    @State private var clickedFunction: Address?

    private struct BuildKey: Hashable { var centre: Address; var depth: Int; var extra: [CallGraph.NodeID: Int]; var imports: Bool; var revision: Int; var functions: Int }

    var body: some View {
        Group {
            if let centre {
                if let graph, let layout, graph.root == centre {
                    ScrollView([.horizontal, .vertical]) {
                        // Drawn at the zoomed size (not scaleEffect, which magnifies a bitmap and blurs).
                        canvas(graph, layout, scale: liveZoom ?? zoom)
                    }
                    .contentMargins(.top, 44, for: .scrollContent)  // clear of the controls bar
                    .defaultScrollAnchor(.center)
                    .scrollPosition($scroll)
                    .onScrollGeometryChange(for: ScrollGeometry.self, of: { $0 }) { _, g in
                        scrollOffset = g.contentOffset
                        viewportSize = g.containerSize
                    }
                    .gesture(MagnifyGesture()
                        .onChanged { v in
                            if pinchAnchor == nil { pinchAnchor = anchor(at: v.startLocation, scale: zoom) }
                            let s = Self.clampZoom(zoom * v.magnification)
                            liveZoom = s
                            keepAnchor(at: s)
                        }
                        .onEnded { v in
                            let s = Self.clampZoom(zoom * v.magnification)
                            zoom = s
                            liveZoom = nil
                            keepAnchor(at: s)
                            pinchAnchor = nil
                        })
                    .overlay(alignment: .bottomTrailing) { zoomControls }
                } else {
                    ProgressView("Building call graph…")
                }
            } else {
                ContentUnavailableView("No Call Graph", systemImage: "arrow.triangle.branch", description: Text("Select an address inside a function."))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .overlay(alignment: .top) { controls }
        .task(id: centre.map { BuildKey(centre: $0, depth: depth, extra: extra, imports: showImports, revision: model.annotationRevision, functions: model.functionsRevision) }) {
            await rebuild()
        }
        .onAppear { if centre == nil { centre = model.currentFunctionAddress } }
        .onChange(of: centre) { extra = [:] }
        .onChange(of: depth) { extra = [:] }
        .onChange(of: showImports) { extra = [:] }
        .onChange(of: model.currentFunctionAddress) { _, new in
            if let new, new == clickedFunction { clickedFunction = nil; return }
            clickedFunction = nil
            if follow, let new { centre = new }
        }
    }

    private var controls: some View {
        GlassEffectContainer(spacing: 8) {
            HStack(spacing: 8) {
                Text("Depth").font(.callout).foregroundStyle(.secondary)
                Slider(value: Binding(get: { Double(min(depth, maxDepth)) }, set: { depth = Int($0.rounded()) }),
                       in: 1...Double(max(2, maxDepth)), step: 1)
                    .labelsHidden()
                    .frame(width: 110)
                    .disabled(maxDepth < 2)
                    .help("Call depth on each side (up to \(maxDepth), the deepest level here)")
                Text("\(min(depth, maxDepth))/\(maxDepth)").font(.callout).monospacedDigit()
                Button(showImports ? "Hide Imports" : "Show Imports", systemImage: showImports ? "shippingbox.fill" : "shippingbox") {
                    showImports.toggle()
                }
                .buttonStyle(.glass)
                .help(showImports ? "Hide import stubs" : "Show import stubs")
                Button(follow ? "Stop Following" : "Follow Cursor", systemImage: follow ? "location.fill" : "location") {
                    follow.toggle()
                    if follow, let f = model.currentFunctionAddress { centre = f }
                }
                .buttonStyle(.glass)
                .help(follow ? "Following the function at the cursor (click to pin this graph)" : "Pinned (click to follow the cursor)")
                if let graph, graph.truncated {
                    Text("Limited to \(graph.functionCount) functions").font(.caption).foregroundStyle(.secondary)
                }
            }
            .labelStyle(.iconOnly)
            .padding(.horizontal, 10).padding(.vertical, 6)
            .glassEffect(.regular, in: .capsule)
        }
        .padding(10)
    }

    private var zoomControls: some View {
        GlassEffectContainer(spacing: 6) {
            HStack(spacing: 6) {
                Button("Zoom Out", systemImage: "minus.magnifyingglass") { zoomAroundCentre(zoom / 1.25) }
                Button("Actual Size", systemImage: "1.magnifyingglass") { zoomAroundCentre(1) }
                Button("Zoom In", systemImage: "plus.magnifyingglass") { zoomAroundCentre(zoom * 1.25) }
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.glass)
        }
        .padding(12)
    }

    static func clampZoom(_ z: CGFloat) -> CGFloat { max(0.2, min(3, z)) }

    /// The graph point under `view` (a viewport location) at `scale`.
    private func anchor(at view: CGPoint, scale: CGFloat) -> (graph: CGPoint, view: CGPoint) {
        (CGPoint(x: (scrollOffset.x + view.x) / scale, y: (scrollOffset.y + view.y) / scale), view)
    }

    /// Scroll so the pinch anchor stays under the same viewport point at `scale`. Deferred a
    /// turn so the scroll view has the new content size and does not clamp to the old one.
    private func keepAnchor(at scale: CGFloat) {
        guard let a = pinchAnchor else { return }
        let target = CGPoint(x: a.graph.x * scale - a.view.x, y: a.graph.y * scale - a.view.y)
        Task { @MainActor in scroll.scrollTo(point: target) }
    }

    /// Zoom buttons keep the middle of the viewport in place.
    private func zoomAroundCentre(_ newZoom: CGFloat) {
        pinchAnchor = anchor(at: CGPoint(x: viewportSize.width / 2, y: viewportSize.height / 2), scale: zoom)
        zoom = Self.clampZoom(newZoom)
        keepAnchor(at: zoom)
        pinchAnchor = nil
    }

    private func rebuild() async {
        guard let root = centre else { return }
        let p = model.program
        let wanted = max(1, depth), imports = showImports, extra = extra
        let cw = ("M" as NSString).size(withAttributes: [.font: Theme.nsCodeFont]).width
        let (g, l, deepest) = await Background.run("callGraph") {
            let source = CallGraph.source(p)
            let deepest = CallGraph.reachableDepth(root: root, showImports: imports, source: source)
            let g = CallGraph.build(root: root, depth: min(wanted, deepest), extra: extra, showImports: imports, source: source)
            return (g, CallGraphLayout.build(g, charWidth: cw), deepest)
        }
        guard !Task.isCancelled, centre == root else { return }
        maxDepth = deepest
        graph = g
        layout = l
    }

    private func canvas(_ g: CallGraph, _ l: CallGraphLayout, scale s: CGFloat) -> some View {
        let size = CGSize(width: l.size.width * s, height: l.size.height * s)
        return ZStack(alignment: .topLeading) {
            Canvas { ctx, _ in
                ctx.scaleBy(x: s, y: s)
                for e in g.edges {
                    guard let a = l.frames[e.from], let b = l.frames[e.to] else { continue }
                    let forward = a.maxX <= b.minX
                    var path = Path()
                    let start: CGPoint, end: CGPoint
                    if forward {
                        start = CGPoint(x: a.maxX, y: a.midY); end = CGPoint(x: b.minX, y: b.midY)
                        let dx = max(24, (end.x - start.x) / 2)
                        path.move(to: start)
                        path.addCurve(to: end, control1: CGPoint(x: start.x + dx, y: start.y), control2: CGPoint(x: end.x - dx, y: end.y))
                    } else {
                        // Caller drawn right of its callee (a callee that calls back, or same column):
                        // loop over the top.
                        start = CGPoint(x: a.midX, y: a.minY); end = CGPoint(x: b.midX, y: b.minY)
                        let top = min(a.minY, b.minY) - 28
                        path.move(to: start)
                        path.addCurve(to: end, control1: CGPoint(x: start.x, y: top), control2: CGPoint(x: end.x, y: top))
                    }
                    let isMore: Bool = if case .more = e.to { true } else if case .more = e.from { true } else { false }
                    let color: Color = !forward ? .orange : (isMore ? .secondary : .accentColor)
                    ctx.stroke(path, with: .color(color.opacity(0.7)),
                               style: StrokeStyle(lineWidth: 1.4, dash: isMore ? [4, 3] : []))
                    var arrow = Path()
                    if forward {
                        arrow.move(to: end)
                        arrow.addLine(to: CGPoint(x: end.x - 8, y: end.y - 4))
                        arrow.addLine(to: CGPoint(x: end.x - 8, y: end.y + 4))
                    } else {
                        arrow.move(to: end)
                        arrow.addLine(to: CGPoint(x: end.x - 4, y: end.y - 8))
                        arrow.addLine(to: CGPoint(x: end.x + 4, y: end.y - 8))
                    }
                    arrow.closeSubpath()
                    ctx.fill(arrow, with: .color(color))
                }
            }
            .frame(width: size.width, height: size.height)
            ForEach(g.nodes) { n in
                if let f = l.frames[n.id] {
                    nodeView(n, root: g.root, frame: CGRect(x: f.minX * s, y: f.minY * s, width: f.width * s, height: f.height * s), scale: s)
                }
            }
        }
        .frame(width: size.width, height: size.height, alignment: .topLeading)
    }

    @ViewBuilder
    private func nodeView(_ n: CallGraph.Node, root: Address, frame f: CGRect, scale s: CGFloat) -> some View {
        let isRoot = n.address == root
        let isCurrent = n.address != nil && n.address == model.currentFunctionAddress
        let shape = RoundedRectangle(cornerRadius: 8 * s)
        let code = Theme.nsCodeFont
        let small = NSFont.smallSystemFontSize * s
        let label = HStack(spacing: 5 * s) {
            if n.isImport { Image(systemName: "shippingbox").font(.system(size: small)) }
            Text(n.name).font(n.isMore ? .system(size: small) : Font(code.withSize(code.pointSize * s)))
                .lineLimit(1).truncationMode(.middle)
        }
        .foregroundStyle(n.isMore || n.isImport ? Color.secondary : (isRoot ? Color.accentColor : Color.primary))
        .padding(.horizontal, 10 * s)
        .frame(width: f.width, height: f.height)
        .background(shape.fill(n.isMore ? Color.clear
                               : n.isImport ? Color(nsColor: .windowBackgroundColor) : Color(nsColor: .controlBackgroundColor)))
        .overlay(shape.strokeBorder(isCurrent ? Color.accentColor : Color(nsColor: .separatorColor),
                                    style: StrokeStyle(lineWidth: (isCurrent || isRoot ? 2 : 1) * s, dash: n.isMore || n.isImport ? [4 * s, 3 * s] : [])))
        .contentShape(Rectangle())
        .help(n.address.map { "\(n.name)\n\($0.hex)" } ?? "Click to show \(min(Self.moreStep, n.hiddenCount)) more")

        if let a = n.address {
            label
                .peekOnForceClick(model: model, address: a)
                .offset(x: f.minX, y: f.minY)
                // One gesture with a click count (see GraphView): two tap gestures would delay single clicks.
                .onTapGesture {
                    if ForceClick.justFired { return }
                    if NSApp.currentEvent?.clickCount ?? 1 >= 2 {
                        clickedFunction = nil
                        centre = a
                        if model.currentFunctionAddress != a { clickedFunction = a; model.go(to: a) }
                    } else if model.currentFunctionAddress != a {
                        clickedFunction = a
                        model.go(to: a)
                    }
                }
                .contextMenu {
                    Button("Recentre Here") { centre = a }
                    Button("Go to \(n.name)") { clickedFunction = a; model.go(to: a) }
                }
        } else {
            label
                .offset(x: f.minX, y: f.minY)
                .onTapGesture { extra[n.id, default: 0] += Self.moreStep }
                .pointerStyle(.link)
        }
    }
}

extension DocumentModel {
    /// Navigate → Show Call Graph: focus a call graph pane, or split one off the focused pane.
    func showCallGraph() {
        let l = activeLayout
        if let pane = l.root.leaves.first(where: { $0.kind == .callGraph }) { l.focused = pane.id }
        else { l.split(l.focused, axis: .horizontal, kind: .callGraph) }
    }
}
