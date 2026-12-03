import SwiftUI
import SeeCore
import SeeAnalysis
import SeeTools

/// Column layout for a proximity graph: one column per reference distance (referrers left,
/// referents right), nodes stacked by kind then name and centred vertically.
nonisolated struct ProximityLayout: Sendable {
    var frames: [Address: CGRect]
    var size: CGSize

    static let nodeHeight: CGFloat = 30
    static let detailHeight: CGFloat = 46
    static let rowGap: CGFloat = 12
    static let columnGap: CGFloat = 80
    static let margin: CGFloat = 28

    static func width(_ n: ProximityGraph.Node, charWidth: CGFloat) -> CGFloat {
        let chars = max(n.name.count, (n.detail?.count ?? 0) + 2)
        return min(340, max(110, CGFloat(chars) * charWidth + 64))
    }

    static func build(_ g: ProximityGraph, charWidth: CGFloat) -> ProximityLayout {
        let columns = Dictionary(grouping: g.nodes.values, by: \.column)
        guard let minCol = columns.keys.min(), let maxCol = columns.keys.max() else { return ProximityLayout(frames: [:], size: .zero) }
        let order: [ProximityGraph.NodeKind: Int] = [.function: 0, .code: 1, .importStub: 2, .data: 3, .string: 4]
        func height(_ n: ProximityGraph.Node) -> CGFloat { n.detail == nil ? nodeHeight : detailHeight }
        func colHeight(_ ns: [ProximityGraph.Node]) -> CGFloat { ns.reduce(0) { $0 + height($1) + rowGap } - rowGap }
        let tallest = columns.values.map(colHeight).max() ?? nodeHeight
        var frames: [Address: CGRect] = [:]
        var x = margin
        for c in minCol...maxCol {
            let ns = (columns[c] ?? []).sorted { (order[$0.kind] ?? 9, $0.name, $0.id) < (order[$1.kind] ?? 9, $1.name, $1.id) }
            let cw = ns.map { width($0, charWidth: charWidth) }.max() ?? 0
            var y = margin + (tallest - colHeight(ns)) / 2
            for n in ns {
                let w = width(n, charWidth: charWidth)
                frames[n.id] = CGRect(x: x + (cw - w) / 2, y: y, width: w, height: height(n))
                y += height(n) + rowGap
            }
            if cw > 0 { x += cw + columnGap }
        }
        return ProximityLayout(frames: frames, size: CGSize(width: x - columnGap + margin, height: tallest + margin * 2))
    }

    /// Edge curve: left-to-right when the referrer is left of the referent, otherwise a loop
    /// over the top.
    static func curve(_ a: CGRect, _ b: CGRect) -> (CGPoint, CGPoint, CGPoint, CGPoint, CGVector) {
        if a.maxX <= b.minX {
            let s = CGPoint(x: a.maxX, y: a.midY), e = CGPoint(x: b.minX, y: b.midY)
            let dx = max(24, (e.x - s.x) / 2)
            return (s, CGPoint(x: s.x + dx, y: s.y), CGPoint(x: e.x - dx, y: e.y), e, CGVector(dx: 1, dy: 0))
        }
        let s = CGPoint(x: a.midX, y: a.minY), e = CGPoint(x: b.midX, y: b.minY)
        let top = min(a.minY, b.minY) - 30
        return (s, CGPoint(x: s.x, y: top), CGPoint(x: e.x, y: top), e, CGVector(dx: 0, dy: 1))
    }

    static func color(_ k: XRefKind) -> GraphScene.RGB {
        switch k {
        case .call: .accent
        case .jump: GraphScene.RGB(0.55, 0.35, 0.85)
        case .read: .taken
        case .write: .fallthrough_
        case .addressOf, .pointer: .back
        }
    }

    func scene(_ g: ProximityGraph) -> GraphScene {
        var s = GraphScene(size: size)
        let onPath = Set(zip(g.path, g.path.dropFirst()).map { GraphEdge($0, $1) })
        for e in g.edges.sorted(by: { ($0.from, $0.to) < ($1.from, $1.to) }) {
            guard let a = frames[e.from], let b = frames[e.to] else { continue }
            let (p0, c1, c2, p3, dir) = Self.curve(a, b)
            let path = onPath.contains(GraphEdge(e.from, e.to))
            s.edges.append(GraphScene.Edge(start: p0, c1: c1, c2: c2, end: p3, color: path ? GraphScene.RGB(.yellow) : Self.color(e.kind),
                                           width: path ? 3 : 1.4, dashed: !e.kind.isCode, arrowDirection: dir,
                                           label: e.kind.isCode ? nil : e.kind.rawValue,
                                           fromKey: GraphChain.key(e.from), toKey: GraphChain.key(e.to)))
        }
        let pathNodes = Set(g.path)
        for n in g.sortedNodes {
            guard let f = frames[n.id] else { continue }
            var box = GraphScene.Box(frame: f, lines: [n.name] + (n.detail.map { ["\"\($0)\""] } ?? []), titled: n.id == g.root)
            if n.kind == .importStub { box.dashed = true }
            if n.id == g.root { box.stroke = .accent; box.strokeWidth = 2 }
            if pathNodes.contains(n.id) { box.fill = GraphScene.RGB(.yellow, alpha: 0.3) }
            s.boxes.append(box)
        }
        s.padding = 8
        return s
    }
}

/// IDA-style proximity browser: the selected address (function, global, string…) in the
/// middle, what references it on the left and what it references on the right. Each node
/// expands either way; paths between two nodes are found over all references.
struct ProximityView: View {
    @Bindable var model: DocumentModel
    @AppStorage("proximity.follow") private var follow = true
    @AppStorage("proximity.depth") private var depth = 1
    @AppStorage("graph.showOverview") private var showOverview = false
    @State private var root: Address?
    @State private var graph: ProximityGraph?
    @State private var layout: ProximityLayout?
    /// `layout` as drawn (built with the layout, not per frame).
    @State private var scene: GraphScene?
    @State private var pathStart: Address?
    @State private var pathQuery = ""
    @State private var message: String?
    /// A click navigates; this keeps that navigation from re-rooting the graph.
    @State private var clicked: Address?
    @FocusState private var focused: Bool
    /// The node under the pointer: its reference chain stays lit, the rest dims.
    @State private var hovered: GraphChain.Target?

    private struct BuildKey: Hashable { var root: Address; var depth: Int; var functions: Int }

    var body: some View {
        Group {
            if root != nil {
                if let graph, let layout {
                    ZoomableCanvas(contentSize: layout.size, resetKey: graph.root, centreVertically: true, topInset: 44,
                                   overview: showOverview ? CanvasOverview(rects: Array(layout.frames.values),
                                                                           highlighted: graph.path.compactMap { layout.frames[$0] }) : nil,
                                   onHover: edgeHover($hovered, scene: scene)) { viewport in
                        canvas(graph, layout, viewport)
                    }
                } else {
                    ProgressView("Collecting references…")
                }
            } else {
                ContentUnavailableView("No Proximity Graph", systemImage: DetailMode.proximity.symbol,
                                       description: Text("Select a function, global or string."))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .overlay(alignment: .top) { controls }
        .focusable()
        .focusEffectDisabled()
        .focused($focused)
        .onKeyPress(characters: CharacterSet(charactersIn: "mM")) { _ in showOverview.toggle(); return .handled }
        .task(id: root.map { BuildKey(root: $0, depth: depth, functions: model.functionsRevision) }) { await rebuild() }
        .onAppear { if root == nil { root = model.selection.map(entity) } }
        .onChange(of: model.selection) { _, new in
            guard let new else { return }
            let e = entity(new)
            if e == clicked { clicked = nil; return }
            clicked = nil
            if follow, e != root { root = e }
        }
        .onReceive(NotificationCenter.default.publisher(for: .seeShowProximity)) { note in
            guard note.object as AnyObject? === model, let a = note.userInfo?["address"] as? Address else { return }
            root = entity(a)
        }
        .onChange(of: model.annotationRevision) { relabel() }
    }

    private func entity(_ a: Address) -> Address {
        model.program.function(containing: a)?.address ?? model.program.function(at: a)?.address ?? a
    }

    private var controls: some View {
        GlassEffectContainer(spacing: 8) {
            HStack(spacing: 8) {
                DepthControl(depth: $depth, range: 1...3, help: "Reference depth around the centre")
                TextField("Path to…", text: $pathQuery)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 150)
                    .onSubmit { findPath(to: pathQuery) }
                    .help("Find the shortest reference chain from the centre to an address or symbol")
                Button(follow ? "Stop Following" : "Follow Cursor", systemImage: follow ? "location.fill" : "location") {
                    follow.toggle()
                    if follow, let s = model.selection { root = entity(s) }
                }
                .buttonStyle(.glass)
                .help(follow ? "Following the cursor (click to pin this graph)" : "Pinned (click to follow the cursor)")
                Button("Reset", systemImage: "arrow.counterclockwise") { Task { await rebuild() } }
                    .buttonStyle(.glass)
                    .help("Rebuild from the centre, dropping expansions")
                if let message { Text(message).font(.caption).foregroundStyle(.secondary).lineLimit(1) }
            }
            .labelStyle(.iconOnly)
            .padding(.horizontal, 10).padding(.vertical, 6)
            .glassEffect(.regular, in: .capsule)
        }
        .padding(10)
    }

    // MARK: Building

    private func rebuild() async {
        guard let r = root else { return }
        let p = model.program, d = depth
        let g = await Background.run("proximity") { ProximityGraph(root: r, depth: d, source: ProximityGraph.source(p)) }
        guard !Task.isCancelled, root == r else { return }
        message = nil
        set(g)
    }

    private func set(_ g: ProximityGraph) {
        let cw = ("M" as NSString).size(withAttributes: [.font: Theme.nsCodeFont]).width
        let l = ProximityLayout.build(g, charWidth: cw)
        let s = l.scene(g)
        graph = g
        layout = l
        scene = s
        model.graphExports[.proximity] = GraphExportSnapshot(name: "proximity of " + (g.nodes[g.root]?.name ?? g.root.hex),
                                                             graph: GraphExporter.proximity(g, name: g.nodes[g.root]?.name ?? g.root.hex),
                                                             scene: s)
    }

    /// Run a mutation off the main actor (sources read the program).
    private func mutate(_ name: StaticString = "proximityEdit", _ body: @escaping @Sendable (inout ProximityGraph, ProximityGraph.Source) -> Void) {
        guard let start = graph else { return }
        let p = model.program
        Task {
            let out = await Background.run(name) { () -> ProximityGraph in
                var g = start
                body(&g, ProximityGraph.source(p))
                return g
            }
            guard graph?.root == out.root else { return }
            set(out)
        }
    }

    /// Names changed: refresh labels in place (rebuilding would drop expansions).
    private func relabel() {
        guard graph != nil else { return }
        mutate("proximityRelabel") { g, s in g.refreshLabels(source: s) }
    }

    private func findPath(to text: String) {
        let t = text.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty, let from = graph?.root else { return }
        guard let target = model.program.resolve(t) else { message = "Unknown address or symbol '\(t)'"; return }
        findPath(from: from, to: target)
    }

    private func findPath(from a: Address, to b: Address) {
        guard let start = graph else { return }
        let p = model.program
        Task {
            let (out, path) = await Background.run("proximityPath") { () -> (ProximityGraph, [Address]?) in
                var g = start
                let path = g.addPath(from: a, to: b, source: ProximityGraph.source(p))
                return (g, path)
            }
            guard graph?.root == out.root else { return }
            if let path {
                message = "Path: \(path.count - 1) step\(path.count == 2 ? "" : "s")"
                set(out)
            } else {
                message = "No reference path within 10 steps"
            }
        }
    }

    // MARK: Drawing

    /// The part of the graph in the viewport's window; plain boxes when zoomed out over many nodes.
    private func canvas(_ g: ProximityGraph, _ l: ProximityLayout, _ vp: CanvasViewport) -> some View {
        let visible = g.sortedNodes.compactMap { n in l.frames[n.id].flatMap { vp.shows($0) ? (n, $0) : nil } }
        let chain = hovered.map { GraphChain($0, scene: scene) }
        return ZStack(alignment: .topLeading) {
            CanvasEdges(viewport: vp, edges: scene?.edges ?? [], opacity: 0.75, dash: [4, 3], chain: chain)
            if vp.detailed(visibleCount: visible.count) {
                ForEach(visible, id: \.0.id) { n, f in
                    nodeView(n, g, frame: vp.scaled(f), scale: vp.scale)
                        .opacity(GraphChain.opacity(chain, GraphChain.key(n.id)))
                }
            } else {
                let path = Set(g.path)
                CanvasBoxes(viewport: vp, boxes: visible.map { n, f in
                    CanvasBox(id: n.id, frame: f,
                              fill: path.contains(n.id) ? Color.yellow.opacity(0.35) : Color(nsColor: .controlBackgroundColor),
                              stroke: n.id == g.root ? .accentColor : Color(nsColor: .separatorColor),
                              lineWidth: n.id == g.root ? 2 : 1, dashed: n.kind == .importStub)
                }) { id in tap(id) }
            }
        }
    }

    private func tap(_ id: Address) {
        if ForceClick.justFired { return }
        focused = true
        if NSApp.currentEvent?.clickCount ?? 1 >= 2 {
            root = id
        } else {
            clicked = id
            model.go(to: id)
        }
    }

    private func symbol(_ k: ProximityGraph.NodeKind) -> String {
        switch k {
        case .function: "f.cursive"
        case .importStub: "shippingbox"
        case .string: "textformat.abc"
        case .data: "cylinder"
        case .code: "chevron.left.forwardslash.chevron.right"
        }
    }

    @ViewBuilder
    private func nodeView(_ n: ProximityGraph.Node, _ g: ProximityGraph, frame f: CGRect, scale s: CGFloat) -> some View {
        let isRoot = n.id == g.root
        let onPath = g.path.contains(n.id)
        let shape = RoundedRectangle(cornerRadius: 8 * s)
        let code = Theme.nsCodeFont
        let small = NSFont.smallSystemFontSize * s
        VStack(alignment: .leading, spacing: 2 * s) {
            HStack(spacing: 5 * s) {
                Image(systemName: symbol(n.kind)).font(.system(size: small)).foregroundStyle(.secondary)
                Text(n.name).font(Font(code.withSize(code.pointSize * s))).lineLimit(1).truncationMode(.middle)
                    .foregroundStyle(isRoot ? Color.accentColor : .primary)
            }
            if let d = n.detail {
                Text("\"\(d)\"").font(.system(size: small)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
            }
        }
        .padding(.horizontal, 22 * s)
        .frame(width: f.width, height: f.height, alignment: .leading)
        .background(shape.fill(onPath ? Color.yellow.opacity(0.25) : Color(nsColor: .controlBackgroundColor)))
        .overlay(shape.strokeBorder(isRoot ? Color.accentColor : Color(nsColor: .separatorColor),
                                    style: StrokeStyle(lineWidth: (isRoot ? 2 : 1) * s, dash: n.kind == .importStub ? [4 * s, 3 * s] : [])))
        .overlay(alignment: .leading) { if n.hasIncoming { expander(n, .incoming, scale: s) } }
        .overlay(alignment: .trailing) { if n.hasOutgoing { expander(n, .outgoing, scale: s) } }
        .contentShape(Rectangle())
        .chainHover($hovered, key: GraphChain.key(n.id))
        .help("\(n.name)\n\(n.id.hex)" + (n.detail.map { "\n\"\($0)\"" } ?? ""))
        .peekOnForceClick(model: model, address: n.id)
        .contextMenu { menu(n, g) }
        .offset(x: f.minX, y: f.minY)
        .onTapGesture { tap(n.id) }
    }

    /// The small chevron on a node's side: expands that side, or collapses it when expanded.
    private func expander(_ n: ProximityGraph.Node, _ d: ProximityGraph.Direction, scale s: CGFloat) -> some View {
        let expanded = graph?.isExpanded(n.id, d) == true
        let hidden = d == .incoming ? n.hiddenIncoming : n.hiddenOutgoing
        let name = d == .incoming ? (expanded ? "chevron.right" : "chevron.left") : (expanded ? "chevron.left" : "chevron.right")
        return Button {
            let id = n.id
            if expanded && hidden == 0 { mutate { g, _ in g.collapse(id, d) } }
            else { mutate { g, src in g.expand(id, d, limit: ProximityGraph.defaultLimit + (hidden > 0 ? 100 : 0), source: src) } }
        } label: {
            Image(systemName: name).font(.system(size: 9 * s, weight: .bold))
                .frame(width: 16 * s, height: 22 * s)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .foregroundStyle(hidden > 0 ? Color.orange : .secondary)
        .help(d == .incoming ? (expanded ? (hidden > 0 ? "Show \(hidden) more referrers" : "Hide referrers") : "Show what references this")
                             : (expanded ? (hidden > 0 ? "Show \(hidden) more references" : "Hide references") : "Show what this references"))
    }

    @ViewBuilder
    private func menu(_ n: ProximityGraph.Node, _ g: ProximityGraph) -> some View {
        let id = n.id
        if n.hasIncoming { Button("Expand Referrers") { mutate { g, s in g.expand(id, .incoming, source: s) } } }
        if n.hasOutgoing { Button("Expand References") { mutate { g, s in g.expand(id, .outgoing, source: s) } } }
        if g.isExpanded(id, .incoming) { Button("Collapse Referrers") { mutate { g, _ in g.collapse(id, .incoming) } } }
        if g.isExpanded(id, .outgoing) { Button("Collapse References") { mutate { g, _ in g.collapse(id, .outgoing) } } }
        Divider()
        Button("Recentre Here") { root = id }
        Button("Go to \(n.name)") { clicked = id; model.go(to: id) }
        Divider()
        Button("Find Path From Here") { pathStart = id; message = "Now choose Find Path To Here on another node" }
        if let start = pathStart, start != id {
            Button("Find Path To Here") { findPath(from: start, to: id); pathStart = nil }
        }
        if !g.path.isEmpty { Button("Clear Path") { mutate { g, _ in g.path = [] } } }
        if id != g.root {
            Divider()
            Button("Remove from Graph") { mutate { g, _ in g.remove(id) } }
        }
    }
}

extension Notification.Name {
    static let seeShowProximity = Notification.Name("dev.see.showProximity")
}

extension DocumentModel {
    /// Navigate → Show Proximity Browser: centre a proximity pane on `address`, splitting one
    /// off the focused pane when none is open.
    func showProximity(of address: Address? = nil) {
        guard let a = address ?? selection else { return }
        let l = activeLayout
        if let pane = l.root.leaves.first(where: { $0.kind == .proximity }) {
            l.focused = pane.id
            NotificationCenter.default.post(name: .seeShowProximity, object: self, userInfo: ["address": a])
        } else {
            if selection != a { go(to: a) }
            l.split(l.focused, axis: .horizontal, kind: .proximity)
        }
    }
}
