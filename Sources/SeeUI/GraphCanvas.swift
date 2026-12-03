import SwiftUI

/// A node of a `GraphCanvas`: its `GraphChain.key` and laid-out frame (scale 1).
nonisolated struct GraphCanvasNode: Sendable {
    var key: Int
    var frame: CGRect
}

/// What a graph's node view needs from the canvas: whether it is a hidden stub, and the
/// menu items every graph node shares (hide / show, reset layout).
struct GraphNodeContext {
    var key: Int
    var isHidden: Bool
    var toggleHidden: () -> Void
    var resetLayout: () -> Void
    var hasArrangement: Bool

    /// Shared context-menu items; node views put these in their own `.contextMenu`.
    @ViewBuilder var menuItems: some View {
        Divider()
        Button(isHidden ? "Show Chain After This" : "Hide Chain After This", action: toggleHidden)
        if hasArrangement { Button("Reset Graph Layout", action: resetLayout) }
    }
}

/// The graph surface every graph pane uses (control-flow graph, call graph, proximity
/// browser), on top of `ZoomableCanvas`. Shared behaviour:
/// - Hovering a node or a link, or selecting a node, keeps its chain (what leads to it and
///   what it leads to) lit and dims the rest; clicking empty space clears the selection.
/// - Nodes drag to new places; links follow.
/// - A node or link hides from its context menu: the node shows as a dotted box, the link as
///   a dotted line, and the chain after it (further from `origin`) folds away behind a "+N"
///   badge that unfolds it.
/// - Links leaving or entering a node at one point spread across its side.
///
/// The graph view supplies its base layout (`nodes`), a scene builder for any set of node
/// frames, and the node views (sized to the frame they are given; the canvas places them).
struct GraphCanvas<NodeContent: View>: View {
    var contentSize: CGSize
    /// Placement, selection and arrangement reset per value (a new function or root).
    var resetKey: AnyHashable
    var centreVertically = false
    var topInset: CGFloat = 0
    var showOverview = false
    /// Nodes drawn highlighted in the minimap.
    var overviewHighlight: Set<Int> = []
    var nodes: [GraphCanvasNode]
    /// Where folding measures "after" from: the graph's root or entry.
    var origin: Int
    /// Links followed forward only (control flow) or both ways (calls, references).
    var directed: Bool
    /// Changes whenever `makeScene` would draw differently for the same frames.
    var sceneKey: AnyHashable
    var edgeOpacity: Double = 0.9
    var edgeDash: [CGFloat] = [6, 4]
    /// Draws the graph's links for node frames looked up by key (nil: node not shown).
    var makeScene: (_ frame: (Int) -> CGRect?) -> GraphScene
    /// A node zoomed out (no view).
    var box: (Int, CGRect) -> CanvasBox<Int>
    var onTap: (Int) -> Void
    /// The scene as drawn (for export).
    var onScene: (GraphScene) -> Void = { _ in }
    var underlay: ((CanvasViewport) -> AnyView)? = nil
    /// Drawn above the nodes, with the drawn (moved) node frames by key.
    var overlay: ((CanvasViewport, _ frames: [Int: CGRect]) -> AnyView)? = nil
    /// A node's view, sized to the given (scaled) frame.
    @ViewBuilder var node: (_ key: Int, _ frame: CGRect, _ scale: CGFloat, _ context: GraphNodeContext) -> NodeContent

    @State private var arrangements: [AnyHashable: GraphArrangement] = [:]
    @State private var selected: Int?
    @State private var hovered: GraphChain.Target?
    /// The link under the pointer when a context menu opens over empty space.
    @State private var menuLink: GraphLinkKey?
    @State private var drawn = Drawn()
    @State private var links: (key: AnyHashable, links: [(Int, Int)])?

    private struct Drawn {
        var scene = GraphScene(size: .zero)
        var frames: [Int: CGRect] = [:]
        var fold = GraphFold(GraphArrangement(), origin: 0, links: [], directed: true)
    }

    private var arrangement: Binding<GraphArrangement> {
        Binding(get: { arrangements[resetKey] ?? GraphArrangement() },
                set: { arrangements[resetKey] = $0 })
    }

    private struct RedrawKey: Hashable {
        var scene: AnyHashable
        var reset: AnyHashable
        var arrangement: GraphArrangement
        var nodes: Int
        static func == (a: Self, b: Self) -> Bool { a.scene == b.scene && a.reset == b.reset && a.arrangement == b.arrangement && a.nodes == b.nodes }
        func hash(into h: inout Hasher) { h.combine(scene); h.combine(reset); h.combine(nodes) }
    }

    var body: some View {
        let a = arrangement.wrappedValue
        ZoomableCanvas(contentSize: a.contentSize(base: contentSize, frames: drawn.frames.values),
                       resetKey: resetKey, centreVertically: centreVertically, topInset: topInset,
                       overview: showOverview ? CanvasOverview(rects: Array(drawn.frames.values),
                                                               highlighted: overviewHighlight.compactMap { drawn.frames[$0] }) : nil,
                       onHover: hoverEmptySpace,
                       onBackgroundTap: { selected = nil },
                       backgroundMenu: { AnyView(linkMenu) }) { vp in
            content(vp, a)
        }
        .onAppear(perform: redraw)
        .onChange(of: RedrawKey(scene: sceneKey, reset: resetKey, arrangement: a, nodes: nodes.count)) { redraw() }
        .onChange(of: resetKey) { selected = nil; hovered = nil }
    }

    // MARK: Drawing

    private func redraw() {
        let a = arrangement.wrappedValue
        let base = Dictionary(nodes.map { ($0.key, $0.frame) }, uniquingKeysWith: { x, _ in x })
        if a.hidesAnything, links?.key != sceneKey {
            links = (sceneKey, makeScene { base[$0] }.edges.map { ($0.fromKey, $0.toKey) })
        }
        let fold = GraphFold(a, origin: origin, links: links?.links ?? [], directed: directed)
        var frames: [Int: CGRect] = [:]
        for n in nodes where fold.shows(n.key) { frames[n.key] = a.frame(n.key, n.frame) }
        var scene = makeScene { frames[$0] }
        scene.applyFold(fold, a)
        scene.spreadPorts(frames: frames)
        scene.size = a.contentSize(base: scene.size, frames: frames.values)
        drawn = Drawn(scene: scene, frames: frames, fold: fold)
        onScene(scene)
    }

    private func content(_ vp: CanvasViewport, _ a: GraphArrangement) -> some View {
        let d = drawn
        let visible = nodes.compactMap { n in d.frames[n.key].flatMap { vp.shows($0) ? (n.key, $0) : nil } }
        let chain = (hovered ?? selected.map { .node($0) }).map { GraphChain($0, scene: d.scene) }
        return ZStack(alignment: .topLeading) {
            if let underlay { underlay(vp) }
            CanvasEdges(viewport: vp, edges: d.scene.edges, opacity: edgeOpacity, dash: edgeDash, chain: chain)
            if vp.detailed(visibleCount: visible.count) {
                ForEach(visible, id: \.0) { key, f in
                    nodeView(key, frame: vp.scaled(f), scale: vp.scale, chain: chain, fold: d.fold, arrangement: a)
                }
            } else {
                CanvasBoxes(viewport: vp, boxes: visible.map { key, f in
                    var b = box(key, f)
                    if d.fold.isStub(key) { b.dashed = true; b.fill = .clear }
                    if let chain, !chain.contains(key) { b.fill = b.fill.opacity(0.3); b.stroke = b.stroke.opacity(0.3) }
                    return b
                }) { key in
                    selected = key
                    onTap(key)
                }
            }
            if a.hidesAnything {
                GraphLinkUnfoldButtons(viewport: vp, edges: d.scene.edges, arrangement: a, fold: d.fold) { link in
                    arrangement.wrappedValue.hiddenLinks.remove(link)
                }
            }
            if let overlay { overlay(vp, d.frames) }
        }
    }

    private func nodeView(_ key: Int, frame f: CGRect, scale s: CGFloat, chain: GraphChain?, fold: GraphFold, arrangement a: GraphArrangement) -> some View {
        let hidden = a.hiddenNodes.contains(key)
        let ctx = GraphNodeContext(key: key, isHidden: hidden,
                                   toggleHidden: { arrangement.wrappedValue.toggle(node: key) },
                                   resetLayout: { arrangement.wrappedValue = GraphArrangement() },
                                   hasArrangement: !a.isEmpty)
        return node(key, f, s, ctx)
            .frame(width: f.width, height: f.height, alignment: .topLeading)
            .graphStub(fold.isStub(key), folded: hidden ? fold.folded[.node(key)] ?? 0 : 0, scale: s, cornerRadius: 8 * s) {
                if hidden { arrangement.wrappedValue.hiddenNodes.remove(key) }
                else { unhideLinks(into: key) }
            }
            .opacity(GraphChain.opacity(chain, key))
            .onHover { inside in
                if inside { hovered = .node(key) } else if hovered == .node(key) { hovered = nil }
            }
            .simultaneousGesture(TapGesture().onEnded { selected = key })
            .graphNodeDrag(arrangement, key: key, scale: s)
            .offset(x: f.minX, y: f.minY)
    }

    /// A stub reached over hidden links (not hidden itself): unfolding it shows those links.
    private func unhideLinks(into key: Int) {
        arrangement.wrappedValue.hiddenLinks = arrangement.wrappedValue.hiddenLinks.filter { $0.from != key && $0.to != key }
    }

    // MARK: Links under the pointer

    private func hoverEmptySpace(_ p: CGPoint?, _ scale: CGFloat) {
        let hit = p.flatMap { GraphChain.edge(at: $0, in: drawn.scene.edges, tolerance: 5 / max(scale, 0.05)) }
        if let hit {
            if hovered != hit { hovered = hit }
            if case .edge(let a, let b) = hit { menuLink = GraphLinkKey(a, b) }
        } else {
            if case .edge? = hovered { hovered = nil }
            if p != nil { menuLink = nil }
        }
    }

    @ViewBuilder private var linkMenu: some View {
        if let l = menuLink {
            let hidden = arrangement.wrappedValue.hides(link: l.from, l.to)
            Button(hidden ? "Show Link and Chain After" : "Hide Link and Chain After") {
                arrangement.wrappedValue.toggle(link: l.from, l.to)
            }
        }
        if !arrangement.wrappedValue.isEmpty {
            Button("Reset Graph Layout") { arrangement.wrappedValue = GraphArrangement() }
        }
    }
}
