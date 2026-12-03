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
    @AppStorage("graph.showOverview") private var showOverview = false
    @State private var centre: Address?
    @State private var graph: CallGraph?
    @State private var layout: CallGraphLayout?
    /// Edges of `layout` as drawn (built with the layout, not per frame).
    @State private var scene: GraphScene?
    /// Deepest call level that exists around the centre function: the slider's maximum.
    @State private var maxDepth = 1
    /// Extra neighbours requested by clicking "+N more" nodes (reset when the graph changes).
    @State private var extra: [CallGraph.NodeID: Int] = [:]
    /// How many more each click on a "+N more" node shows.
    static let moreStep = 20
    /// A single click navigates; this keeps that navigation from recentring the graph.
    @State private var clickedFunction: Address?
    /// The node under the pointer: its call chain stays lit, the rest dims.
    @State private var hovered: GraphChain.Target?

    private struct BuildKey: Hashable { var centre: Address; var depth: Int; var extra: [CallGraph.NodeID: Int]; var imports: Bool; var revision: Int; var functions: Int }

    var body: some View {
        Group {
            if let centre {
                if let graph, let layout, graph.root == centre {
                    ZoomableCanvas(contentSize: layout.size, resetKey: graph.root, centreVertically: true, topInset: 44,
                                   overview: showOverview ? CanvasOverview(rects: Array(layout.frames.values)) : nil,
                                   onHover: edgeHover($hovered, scene: scene)) { viewport in
                        canvas(graph, layout, viewport)
                    }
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
                DepthControl(depth: $depth, range: 1...max(1, maxDepth),
                             help: "Call depth on each side (up to \(maxDepth), the deepest level here)")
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
        let s = l.scene(g)
        graph = g
        layout = l
        scene = s
        model.graphExports[.callGraph] = GraphExportSnapshot(name: "calls of " + (g.node(.function(g.root))?.name ?? g.root.hex),
                                                             graph: g.exportGraph(), scene: s)
    }

    /// The part of the graph in the viewport's window; plain boxes when zoomed out over many nodes.
    private func canvas(_ g: CallGraph, _ l: CallGraphLayout, _ vp: CanvasViewport) -> some View {
        let visible = g.nodes.compactMap { n in l.frames[n.id].flatMap { vp.shows($0) ? (n, $0) : nil } }
        let chain = hovered.map { GraphChain($0, scene: scene) }
        return ZStack(alignment: .topLeading) {
            CanvasEdges(viewport: vp, edges: scene?.edges ?? [], opacity: 0.7, dash: [4, 3], chain: chain)
            if vp.detailed(visibleCount: visible.count) {
                ForEach(visible, id: \.0.id) { n, f in
                    nodeView(n, root: g.root, frame: vp.scaled(f), scale: vp.scale)
                        .opacity(GraphChain.opacity(chain, GraphChain.key(n.id)))
                }
            } else {
                CanvasBoxes(viewport: vp, boxes: visible.map { n, f in
                    let isRoot = n.address == g.root, isCurrent = n.address != nil && n.address == model.currentFunctionAddress
                    return CanvasBox(id: n.id, frame: f,
                                     fill: n.isMore ? .clear : n.isImport ? Color(nsColor: .windowBackgroundColor) : Color(nsColor: .controlBackgroundColor),
                                     stroke: isCurrent || isRoot ? .accentColor : Color(nsColor: .separatorColor),
                                     lineWidth: isCurrent || isRoot ? 2 : 1, dashed: n.isMore || n.isImport)
                }) { id in
                    if let n = g.node(id) { tap(n) }
                }
            }
        }
    }

    private func tap(_ n: CallGraph.Node) {
        guard let a = n.address else { extra[n.id, default: 0] += Self.moreStep; return }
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
        .chainHover($hovered, key: GraphChain.key(n.id))
        .help(n.address.map { "\(n.name)\n\($0.hex)" } ?? "Click to show \(min(Self.moreStep, n.hiddenCount)) more")

        if let a = n.address {
            label
                .peekOnForceClick(model: model, address: a)
                .offset(x: f.minX, y: f.minY)
                // One gesture with a click count (see GraphView): two tap gestures would delay single clicks.
                .onTapGesture { tap(n) }
                .contextMenu {
                    Button("Recentre Here") { centre = a }
                    Button("Go to \(n.name)") { clickedFunction = a; model.go(to: a) }
                }
        } else {
            label
                .offset(x: f.minX, y: f.minY)
                .onTapGesture { tap(n) }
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
