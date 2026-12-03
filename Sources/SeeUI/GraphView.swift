import SwiftUI
import SeeCore
import SeeSleigh
import SeeAnalysis
import SeeTools

/// Layered control-flow graph (Sugiyama-style: back-edge removal, longest-path layering,
/// barycentre ordering). Layout runs off the main actor; drawing uses Canvas for edges and
/// lightweight block views. User groups collapse into one titled node before layout.
nonisolated struct GraphLayout: Sendable {
    struct Node: Sendable, Identifiable {
        var id: Address
        var lines: [String]
        var frame: CGRect
        var isEntry: Bool
        /// Set when this node is a collapsed group.
        var group: BlockGroup?
        var color: BlockColor?
    }
    struct Edge: Sendable {
        enum Kind: Sendable { case taken, fallthroughEdge, unconditional, back, exception }
        var from: Address
        var to: Address
        var kind: Kind
    }
    /// An expanded group: a titled frame around its blocks.
    struct GroupFrame: Sendable, Identifiable {
        var id: Address
        var title: String
        var rect: CGRect
        var color: BlockColor?
    }
    var nodes: [Node]
    var edges: [Edge]
    var size: CGSize
    var groupFrames: [GroupFrame] = []
    /// The laid-out graph (collapsed groups merged): drives path highlighting.
    var analysis: CFGAnalysis
    /// `analysis` plus the exception edges, for path highlighting (nil when there are none).
    var pathAnalysis: CFGAnalysis?
    var annotations = FunctionGraphAnnotations()
    var function: Address = 0
    var name = ""

    nonisolated static func build(_ f: FunctionInfo, program p: Program, charWidth: CGFloat, lineHeight: CGFloat,
                                  annotations: FunctionGraphAnnotations? = nil) -> GraphLayout {
        let ann = annotations ?? GraphAnnotationStore.forProgram(p).annotations(function: f.address)
        // Node text.
        let maxLines = 40
        var text: [Address: [String]] = [:]
        _ = try? p.engines.withEngine { e in
            for b in f.blocks {
                var lines: [String] = []
                if b.start == f.address { lines.append((p.name(at: b.start) ?? b.start.hex) + ":") }
                else if let n = p.symbol(at: b.start)?.displayName { lines.append(n + ":") }
                for a in b.instructionAddresses.prefix(maxLines) {
                    guard let i = e.decode(at: a, text: true, pcode: false) else { continue }
                    var l = "\(a.paddedHex(digits: 9))  \(i.mnemonic.padding(toLength: 8, withPad: " ", startingAt: 0)) \(i.operands)"
                    if let t = i.target, let n = p.name(at: t) { l += "  ; \(n)" }
                    lines.append(l)
                }
                if b.instructionCount > maxLines { lines.append("… \(b.instructionCount - maxLines) more") }
                text[b.start] = lines
            }
        }
        var g = layout(function: f, text: text, annotations: ann, charWidth: charWidth, lineHeight: lineHeight,
                       exceptionEdges: p.exceptionEdges(of: f).map { GraphEdge($0.from, $0.to) })
        g.name = p.name(at: f.address) ?? f.address.hex
        return g
    }

    /// Lays out `f`'s blocks (with `annotations`' collapsed groups merged) from precomputed
    /// block text. Pure: no engine or program access.
    nonisolated static func layout(function f: FunctionInfo, text blockText: [Address: [String]], annotations ann: FunctionGraphAnnotations,
                                   charWidth: CGFloat, lineHeight: CGFloat, exceptionEdges: [GraphEdge] = []) -> GraphLayout {
        let full = CFGAnalysis(f)
        let g = full.collapsing(ann)
        // Exception edges (try block → landing pad) place handlers below their try blocks; they
        // are drawn dashed and stay out of the CFG analysis (paths, loops).
        let shown = Set(g.nodes)
        let ehEdges = exceptionEdges.filter { shown.contains($0.from) && shown.contains($0.to) && $0.from != $0.to }
        var succ = g.successors
        for e in ehEdges where !(succ[e.from] ?? []).contains(e.to) { succ[e.from, default: []].append(e.to) }
        let back = g.backEdges
        var text = blockText
        var groupOf: [Address: BlockGroup] = [:]
        for grp in ann.groups where grp.collapsed && g.nodes.contains(grp.id) {
            groupOf[grp.id] = grp
            text[grp.id] = [grp.title, "\(grp.blocks.count) blocks · \(grp.id.hex)", "double-click to expand"]
        }

        // Topological order of the DAG (back edges removed), entry first.
        var order: [Address] = []
        var state: [Address: Bool] = [:]
        func visit(_ root: Address) {
            var stack: [(Address, Int)] = [(root, 0)]
            state[root] = false
            while !stack.isEmpty {
                let (n, i) = stack[stack.count - 1]
                let s = (succ[n] ?? []).filter { !back.contains(GraphEdge(n, $0)) }
                if i < s.count {
                    stack[stack.count - 1].1 += 1
                    if state[s[i]] == nil { state[s[i]] = false; stack.append((s[i], 0)) }
                } else {
                    state[n] = true
                    order.append(n)
                    stack.removeLast()
                }
            }
        }
        visit(g.entry)
        for n in g.nodes where state[n] == nil { visit(n) }
        let topo = order.reversed()

        // Longest-path layering on the DAG.
        var layer: [Address: Int] = [:]
        for n in topo {
            let l = layer[n] ?? 0
            layer[n] = l
            for m in succ[n] ?? [] where !back.contains(GraphEdge(n, m)) { layer[m] = max(layer[m] ?? 0, l + 1) }
        }
        let maxLayer = layer.values.max() ?? 0
        var layers = [[Address]](repeating: [], count: maxLayer + 1)
        for n in topo { layers[layer[n] ?? 0].append(n) }

        // Barycentre ordering (two downward sweeps).
        var preds: [Address: [Address]] = [:]
        for (n, ms) in succ { for m in ms where !back.contains(GraphEdge(n, m)) { preds[m, default: []].append(n) } }
        for _ in 0..<2 {
            for i in 1..<max(1, layers.count) {
                let pos = Dictionary(uniqueKeysWithValues: layers[i - 1].enumerated().map { ($1, Double($0)) })
                layers[i].sort { a, b in
                    let pa = (preds[a] ?? []).compactMap { pos[$0] }, pb = (preds[b] ?? []).compactMap { pos[$0] }
                    let ba = pa.isEmpty ? 1e9 : pa.reduce(0, +) / Double(pa.count)
                    let bb = pb.isEmpty ? 1e9 : pb.reduce(0, +) / Double(pb.count)
                    return ba == bb ? a < b : ba < bb
                }
            }
        }

        let hGap: CGFloat = 40, vGap: CGFloat = 56, pad: CGFloat = 10
        var nodes: [Address: Node] = [:]
        var y: CGFloat = 20
        var layerWidths: [CGFloat] = []
        var sizes: [Address: CGSize] = [:]
        for n in g.nodes {
            let lines = text[n] ?? []
            let w = min(560, CGFloat(lines.map(\.count).max() ?? 10) * charWidth + pad * 2)
            sizes[n] = CGSize(width: max(140, w), height: CGFloat(max(1, lines.count)) * lineHeight + pad * 2)
        }
        for l in layers { layerWidths.append(l.reduce(0) { $0 + (sizes[$1]?.width ?? 0) } + hGap * CGFloat(max(0, l.count - 1))) }
        let totalWidth = (layerWidths.max() ?? 400) + 40
        for (i, l) in layers.enumerated() {
            var x = (totalWidth - layerWidths[i]) / 2
            let h = l.map { sizes[$0]?.height ?? 0 }.max() ?? 0
            for n in l {
                let s = sizes[n] ?? .zero
                nodes[n] = Node(id: n, lines: text[n] ?? [], frame: CGRect(x: x, y: y, width: s.width, height: s.height),
                                isEntry: n == g.entry, group: groupOf[n], color: ann.colors[n])
                x += s.width + hGap
            }
            y += h + vGap
        }
        let original = Dictionary(f.blocks.map { ($0.start, $0) }, uniquingKeysWith: { a, _ in a })
        var edges: [Edge] = []
        let ehSet = Set(ehEdges)
        for n in g.nodes {
            let ss = (succ[n] ?? []).filter { !ehSet.contains(GraphEdge(n, $0)) || (g.successors[n] ?? []).contains($0) }
            let isCond = original[n]?.successors.count == 2 && ss.count == 2 && groupOf[n] == nil
            for (k, m) in ss.enumerated() {
                let kind: Edge.Kind = back.contains(GraphEdge(n, m)) ? .back : (isCond ? (k == 0 ? .taken : .fallthroughEdge) : .unconditional)
                edges.append(Edge(from: n, to: m, kind: kind))
            }
        }
        for e in ehEdges where !(g.successors[e.from] ?? []).contains(e.to) { edges.append(Edge(from: e.from, to: e.to, kind: .exception)) }
        // Expanded groups: a frame around their blocks.
        var frames: [GroupFrame] = []
        for grp in ann.groups where !grp.collapsed {
            let rects = grp.blocks.compactMap { nodes[$0]?.frame }
            guard let first = rects.first else { continue }
            let u = rects.dropFirst().reduce(first) { $0.union($1) }
            frames.append(GroupFrame(id: grp.id, title: grp.title, rect: u.insetBy(dx: -14, dy: -14).offsetBy(dx: 0, dy: -8)
                                        .insetBy(dx: 0, dy: -4), color: ann.colors[grp.id]))
        }
        var out = GraphLayout(nodes: nodes.values.sorted { $0.id < $1.id }, edges: edges, size: CGSize(width: totalWidth + 20, height: y + 20),
                              groupFrames: frames, analysis: g, annotations: ann, function: f.address)
        // Path highlighting follows exception edges too (a try block reaches its handlers).
        if !ehEdges.isEmpty { out.pathAnalysis = CFGAnalysis(entry: g.entry, successors: succ) }
        return out
    }

    func node(_ id: Address) -> Node? { nodes.first { $0.id == id } }

    /// Cubic curve of an edge between two node frames (layout scale).
    /// `lane`: back edges going round the same blocks get lanes further out, so they stay apart.
    nonisolated static func curve(_ a: CGRect, _ b: CGRect, back: Bool, lane: Int = 0) -> (CGPoint, CGPoint, CGPoint, CGPoint) {
        let start = CGPoint(x: a.midX, y: a.maxY), end = CGPoint(x: b.midX, y: b.minY)
        if back {
            let side = max(a.maxX, b.maxX) + 30 + CGFloat(lane) * 14
            return (start, CGPoint(x: side, y: start.y + 40), CGPoint(x: side, y: end.y - 40), end)
        }
        let dy = max(30, (end.y - start.y) / 2)
        return (start, CGPoint(x: start.x, y: start.y + dy), CGPoint(x: end.x, y: end.y - dy), end)
    }

    /// The drawn picture: edges coloured by kind (loop edges dashed, orange, labelled), highlighted
    /// path edges emphasised and the rest dimmed, blocks tinted with their colour tags.
    func scene(highlight: Set<GraphEdge>? = nil, charWidth: CGFloat = 7, lineHeight: CGFloat = 15) -> GraphScene {
        let frames = Dictionary(uniqueKeysWithValues: nodes.map { ($0.id, $0.frame) })
        var s = GraphScene(size: size, fontSize: max(8, lineHeight - 4), lineHeight: lineHeight)
        s.frames = groupFrames.map { GraphScene.Frame(rect: $0.rect, title: $0.title, tint: GraphScene.RGB($0.color ?? .blue)) }
        // Shorter loops take the inner lanes.
        let backEdges = edges.filter { $0.kind == .back }.compactMap { e -> (GraphEdge, CGFloat)? in
            guard let a = frames[e.from], let b = frames[e.to] else { return nil }
            return (GraphEdge(e.from, e.to), abs(a.maxY - b.minY))
        }
        let lanes = Dictionary(backEdges.sorted { ($0.1, $0.0.from, $0.0.to) < ($1.1, $1.0.from, $1.0.to) }.enumerated().map { ($1.0, $0) },
                               uniquingKeysWith: { a, _ in a })
        for e in edges {
            guard let a = frames[e.from], let b = frames[e.to] else { continue }
            let (p0, c1, c2, p3) = Self.curve(a, b, back: e.kind == .back, lane: lanes[GraphEdge(e.from, e.to)] ?? 0)
            var color: GraphScene.RGB = switch e.kind {
            case .taken: .taken
            case .fallthroughEdge: .fallthrough_
            case .unconditional: .unconditional
            case .back: .back
            case .exception: .exception
            }
            var width: CGFloat = e.kind == .back ? 2 : 1.5
            if let highlight {
                if highlight.contains(GraphEdge(e.from, e.to)) { width = 3 } else { color.a = 0.18 }
            }
            s.edges.append(GraphScene.Edge(start: p0, c1: c1, c2: c2, end: p3, color: color, width: width,
                                           dashed: e.kind == .back || e.kind == .exception, arrowDirection: CGVector(dx: p3.x - c2.x, dy: p3.y - c2.y),
                                           label: e.kind == .back ? "loop" : (e.kind == .exception ? "exception" : nil),
                                           fromKey: GraphChain.key(e.from), toKey: GraphChain.key(e.to)))
        }
        for n in nodes {
            var box = GraphScene.Box(frame: n.frame, lines: n.lines, titled: n.lines.first?.hasSuffix(":") == true || n.group != nil)
            if let c = n.color { box.fill = GraphScene.RGB(c, alpha: 0.28); box.stroke = GraphScene.RGB(c) }
            if n.group != nil { box.strokeWidth = 2; box.stroke = .accent }
            s.boxes.append(box)
        }
        return s
    }

    /// DOT/GML form of what is shown.
    func exportGraph() -> ExportGraph {
        let nodes = nodes.map { n in
            ExportGraph.Node(id: n.id.hex, label: n.lines.isEmpty ? [n.id.hex] : n.lines,
                             kind: n.group != nil ? "group" : (n.isEntry ? "entry" : "block"), address: n.id, color: n.color?.hexString)
        }
        let edges = edges.map { e -> ExportGraph.Edge in
            let kind: String = switch e.kind {
            case .taken: "taken"; case .fallthroughEdge: "fallthrough"; case .unconditional: "unconditional"; case .back: "back"; case .exception: "exception"
            }
            return ExportGraph.Edge(from: e.from.hex, to: e.to.hex, kind: kind)
        }
        return ExportGraph(name: name, nodes: nodes, edges: edges)
    }
}

/// Which paths are highlighted from/to a block.
enum PathHighlight: Hashable {
    case from(Address), to(Address)
    var block: Address { switch self { case .from(let a), .to(let a): a } }
}

struct GraphView: View {
    @Bindable var model: DocumentModel
    @State private var layout: GraphLayout?
    @State private var layoutFor: Address?
    /// Blocks picked with ⌘- or ⇧-click (for grouping and colouring).
    @State private var picked: Set<Address> = []
    @State private var highlight: PathHighlight?
    /// The nodes the path highlight keeps lit (nil: no highlight).
    @State private var litNodes: Set<Address>?
    @State private var naming: NamingRequest?
    @State private var groupTitle = ""
    @AppStorage("graph.showOverview") private var showOverview = false
    @FocusState private var focused: Bool
    /// Bumped whenever the layout or the path highlight changes: the canvas redraws its links.
    @State private var revision = 0

    private enum NamingRequest: Identifiable {
        case group(blocks: Set<Address>), rename(Address)
        var id: String { switch self { case .group(let b): "g\(b.sorted())"; case .rename(let a): "r\(a)" } }
    }

    /// Re-lay out when the function or the code font changes.
    private struct LayoutKey: Hashable { var function: Address; var appearance: Int }

    var body: some View {
        Group {
            if let f = model.observedFunction, f.kind == .normal {
                if let layout, layoutFor == f.address {
                    canvas(layout)
                    .overlay(alignment: .topLeading) { statusBar(layout) }
                } else {
                    ProgressView("Laying out \(f.blocks.count) blocks…")
                        .task(id: LayoutKey(function: f.address, appearance: CodeAppearance.shared.revision)) { await computeLayout(f) }
                }
            } else {
                ContentUnavailableView("No Graph", systemImage: "point.3.connected.trianglepath.dotted", description: Text("Select an address inside a function."))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .focusable()
        .focusEffectDisabled()
        .focused($focused)
        .onKeyPress(.space) { model.mode = .listing; return .handled }
        .onKeyPress(characters: CharacterSet(charactersIn: "mM")) { _ in showOverview.toggle(); return .handled }
        .onKeyPress(.escape) {
            guard highlight != nil || !picked.isEmpty else { return .ignored }
            highlight = nil; picked = []; return .handled
        }
        .onChange(of: model.annotationRevision) { layoutFor = nil }
        .onChange(of: model.currentFunctionAddress) { picked = []; highlight = nil }
        .onChange(of: highlight) { refreshScene() }
        .alert(naming.map { if case .rename = $0 { "Rename Group" } else { "Group Blocks" } } ?? "",
               isPresented: Binding(get: { naming != nil }, set: { if !$0 { naming = nil } })) {
            TextField("Title", text: $groupTitle)
            Button("OK") { commitNaming() }
            Button("Cancel", role: .cancel) { naming = nil }
        } message: {
            if case .group(let b) = naming { Text("Collapse \(b.count) blocks into one node. Undo with ⌘Z.") }
        }
    }

    private func computeLayout(_ f: FunctionInfo) async {
        let p = model.program
        let font = Theme.nsCodeFont
        let cw = ("M" as NSString).size(withAttributes: [.font: font]).width
        let lh = ceil(font.ascender - font.descender + font.leading + 2)
        // `.task(id:)` cancels this when the function changes; a stale layout is dropped.
        let result = await EngineAsync.graphLayout(f, program: p, charWidth: cw, lineHeight: lh)
        guard !Task.isCancelled, model.currentFunctionAddress == f.address else { return }
        layout = result
        layoutFor = f.address
        let ids = Set(result.nodes.map(\.id))
        picked = picked.filter { ids.contains($0) }
        refreshScene()
    }

    private var highlightEdges: Set<GraphEdge>? {
        guard let layout, let highlight else { return nil }
        let rep = layout.annotations.representative(of: highlight.block)
        switch highlight {
        case .from: return (layout.pathAnalysis ?? layout.analysis).pathEdges(from: rep)
        case .to: return (layout.pathAnalysis ?? layout.analysis).pathEdges(to: rep)
        }
    }

    /// Recompute the lit nodes and have the canvas redraw (it publishes the scene for export).
    private func refreshScene() {
        revision += 1
        guard let layout else { litNodes = nil; return }
        let edges = highlightEdges
        litNodes = edges.map { e in
            var lit = Set(e.flatMap { [$0.from, $0.to] })
            if let h = highlight { lit.insert(layout.annotations.representative(of: h.block)) }
            return lit
        }
    }

    private func publish(_ s: GraphScene) {
        guard let layout else { return }
        model.graphExports[.graph] = GraphExportSnapshot(name: layout.name, graph: layout.exportGraph(), scene: s)
    }

    @ViewBuilder
    private func statusBar(_ g: GraphLayout) -> some View {
        if highlight != nil || picked.count > 1 {
        HStack(spacing: 8) {
            if let highlight {
                Label(highlight.isFrom ? "Paths from \(highlight.block.hex)" : "Paths to \(highlight.block.hex)", systemImage: "point.topleft.down.to.point.bottomright.curvepath")
                Button("Clear", systemImage: "xmark.circle.fill") { self.highlight = nil }.labelStyle(.iconOnly).buttonStyle(.plain)
            }
            if picked.count > 1 {
                Text("\(picked.count) blocks selected")
                Button("Group…") { requestGroup(picked) }.buttonStyle(.glass)
            }
        }
        .font(.callout)
        .padding(.horizontal, 10).padding(.vertical, 6)
        .glassEffect(.regular, in: .capsule)
        .padding(10)
        }
    }

    // MARK: Editing

    private var store: GraphAnnotationStore { GraphAnnotationStore.forProgram(model.program) }

    private func edit(_ body: @escaping @Sendable (inout FunctionGraphAnnotations) -> Void) {
        guard let f = layout?.function else { return }
        let s = store
        model.edits.async("graphAnnotations") { s.update(function: f, body) }
    }

    private func requestGroup(_ blocks: Set<Address>) {
        groupTitle = "Group"
        naming = .group(blocks: blocks)
    }

    private func commitNaming() {
        let title = groupTitle
        switch naming {
        case .group(let blocks):
            // Members of collapsed groups in the selection bring their whole group along.
            let ann = layout?.annotations ?? .init()
            var members = Set<Address>()
            for b in blocks { members.formUnion(ann.groups.first { $0.collapsed && $0.id == b }?.blocks ?? [b]) }
            let all = members
            edit { $0.addGroup(title: title, blocks: all) }
            picked = []
        case .rename(let id):
            edit { $0.rename(id, to: title) }
        case nil: break
        }
        naming = nil
    }

    /// The blocks a menu command on `n` applies to: the picked set when `n` is in it.
    private func targets(_ n: Address) -> Set<Address> { picked.contains(n) ? picked : [n] }

    @ViewBuilder
    private func menu(for n: GraphLayout.Node, in g: GraphLayout) -> some View {
        let group = n.group ?? g.annotations.group(containing: n.id)
        Button(targets(n.id).count > 1 ? "Group \(targets(n.id).count) Blocks…" : "Group Block…") { requestGroup(targets(n.id)) }
        if let group {
            if group.collapsed {
                Button("Expand Group") { let id = group.id; edit { $0.setCollapsed(id, false) } }
            } else {
                Button("Collapse Group") { let id = group.id; edit { $0.setCollapsed(id, true) } }
            }
            Button("Rename Group…") { groupTitle = group.title; naming = .rename(group.id) }
            Button("Ungroup") { let id = group.id; edit { $0.removeGroup(id) } }
        }
        Menu("Color") {
            ForEach(BlockColor.allCases, id: \.self) { c in
                Button { let t = targets(n.id); edit { a in for b in t { a.colors[b] = c } } } label: {
                    Label(c.rawValue.capitalized, systemImage: "circle.fill")
                }
                .tint(Color(red: c.rgb.r, green: c.rgb.g, blue: c.rgb.b))
            }
            Divider()
            Button("None") { let t = targets(n.id); edit { a in for b in t { a.colors[b] = nil } } }
        }
        Divider()
        Button("Highlight Paths From Here") { highlight = .from(n.id) }
        Button("Highlight Paths To Here") { highlight = .to(n.id) }
        if highlight != nil { Button("Clear Path Highlight") { highlight = nil } }
        Divider()
        Button("Show in Proximity Browser") { model.showProximity(of: n.id) }
    }

    // MARK: Drawing

    /// The graph on the shared canvas (hover/selection chains, dragging, hiding, folding), with
    /// expanded groups' frames under the blocks and the cursor's block ringed above them. Blocks
    /// are drawn at the viewport's scale, so text stays sharp at any zoom.
    private func canvas(_ g: GraphLayout) -> some View {
        let byKey = Dictionary(g.nodes.map { (GraphChain.key($0.id), $0) }, uniquingKeysWith: { a, _ in a })
        let font = Theme.nsCodeFont
        let lh = ceil(font.ascender - font.descender + font.leading + 2)
        let edges = highlightEdges
        let lit = (litNodes ?? []).union(picked)
        return GraphCanvas(
            contentSize: g.size, resetKey: g.function, showOverview: showOverview,
            overviewHighlight: Set(lit.map { GraphChain.key($0) }),
            nodes: g.nodes.map { GraphCanvasNode(key: GraphChain.key($0.id), frame: $0.frame) },
            origin: GraphChain.key(g.analysis.entry), directed: true, sceneKey: revision,
            makeScene: { frame in
                var moved = g
                moved.nodes = g.nodes.compactMap { n in frame(GraphChain.key(n.id)).map { var m = n; m.frame = $0; return m } }
                return moved.scene(highlight: edges, lineHeight: lh)
            },
            box: { key, f in
                guard let n = byKey[key] else { return CanvasBox(id: key, frame: f) }
                let b = box(n)
                return CanvasBox(id: key, frame: f, fill: b.fill, stroke: b.stroke, lineWidth: b.lineWidth, dashed: b.dashed)
            },
            onTap: { key in if let n = byKey[key] { click(n) } },
            onScene: publish,
            underlay: { vp in AnyView(groupFrames(g, vp)) },
            overlay: { vp, frames in AnyView(GraphSelectionRing(model: model, viewport: vp, layout: g, frames: frames)) }) { key, f, s, ctx in
            if let n = byKey[key] {
                let code = Theme.nsCodeFont
                nodeView(n, in: g, frame: f, scale: s, font: Font(code.withSize(code.pointSize * s)), context: ctx)
            }
        }
    }

    private func groupFrames(_ g: GraphLayout, _ vp: CanvasViewport) -> some View {
        let s = vp.scale
        return ForEach(g.groupFrames.filter { vp.shows($0.rect) }) { fr in
            let tint = fr.color.map { Color(red: $0.rgb.r, green: $0.rgb.g, blue: $0.rgb.b) } ?? .accentColor
            let r = vp.scaled(fr.rect)
            RoundedRectangle(cornerRadius: 12 * s)
                .fill(tint.opacity(0.08))
                .strokeBorder(tint.opacity(0.7), style: StrokeStyle(lineWidth: max(0.5, s), dash: [5 * s, 3 * s]))
                .overlay(alignment: .topLeading) {
                    Text(fr.title).font(.system(size: 11 * s, weight: .semibold)).foregroundStyle(tint)
                        .padding(.horizontal, 8 * s).padding(.vertical, 3 * s)
                }
                .frame(width: r.width, height: r.height)
                .offset(x: r.minX, y: r.minY)
                .contextMenu {
                    Button("Collapse Group") { let id = fr.id; edit { $0.setCollapsed(id, true) } }
                    Button("Ungroup") { let id = fr.id; edit { $0.removeGroup(id) } }
                }
        }
    }

    private func isDimmed(_ id: Address) -> Bool { litNodes.map { !$0.contains(id) } ?? false }

    /// A block zoomed out: its tint and outline, no text.
    private func box(_ n: GraphLayout.Node) -> CanvasBox<Address> {
        let tint = n.color.map { Color(red: $0.rgb.r, green: $0.rgb.g, blue: $0.rgb.b) }
        let dim = isDimmed(n.id) ? 0.45 : 1
        var b = CanvasBox(id: n.id, frame: n.frame)
        if let tint { b.fill = tint.opacity(0.4 * dim); b.stroke = tint.opacity(dim) }
        else { b.fill = Color(nsColor: .controlBackgroundColor).opacity(dim); b.stroke = Color(nsColor: .separatorColor).opacity(dim) }
        if n.group != nil { b.stroke = .accentColor; b.lineWidth = 2; b.dashed = true }
        if picked.contains(n.id) { b.stroke = .accentColor; b.lineWidth = 2.5 }
        return b
    }

    private func nodeView(_ n: GraphLayout.Node, in g: GraphLayout, frame: CGRect, scale s: CGFloat, font: Font, context ctx: GraphNodeContext) -> some View {
        let shape = RoundedRectangle(cornerRadius: 8 * s)
        let tint = n.color.map { Color(red: $0.rgb.r, green: $0.rgb.g, blue: $0.rgb.b) }
        return VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(n.lines.enumerated()), id: \.offset) { i, l in
                Text(l).font(n.group != nil && i == 0 ? font.bold() : font)
                    .foregroundStyle((i == 0 && (l.hasSuffix(":") || n.group != nil)) ? Color.accentColor : (n.group != nil ? .secondary : .primary))
                    .lineLimit(1)
            }
        }
        .padding(10 * s)
        .frame(width: frame.width, height: frame.height, alignment: .topLeading)
        .background(shape.fill(Color(nsColor: .controlBackgroundColor)))
        .background(shape.fill(tint?.opacity(0.28) ?? .clear))
        .overlay(shape.strokeBorder(n.group != nil ? Color.accentColor : (tint ?? Color(nsColor: .separatorColor)),
                                    style: StrokeStyle(lineWidth: max(0.5, (n.group != nil ? 2 : 1) * s), dash: n.group != nil ? [6 * s, 3 * s] : [])))
        .overlay {
            if picked.contains(n.id) {
                shape.strokeBorder(Color.accentColor.opacity(0.8), style: StrokeStyle(lineWidth: 2.5 * s, dash: [4 * s, 2 * s]))
            }
        }
        .opacity(isDimmed(n.id) ? 0.45 : 1)
        .contentShape(Rectangle())
        .peekOnForceClick(model: model, address: n.id)
        .contextMenu {
            menu(for: n, in: g)
            ctx.menuItems
        }
        // One gesture, not `onTapGesture` + `onTapGesture(count: 2)`: the pair makes SwiftUI
        // hold every single click for the double-click interval before it fires.
        .onTapGesture { click(n) }
    }

    private func click(_ n: GraphLayout.Node) {
        if ForceClick.justFired { return }
        focused = true
        let flags = NSApp.currentEvent?.modifierFlags ?? []
        if flags.contains(.command) || flags.contains(.shift) {
            if picked.isEmpty, let sel = model.selection, let cur = layout?.nodes.first(where: { blockContains($0, sel) }) { picked.insert(cur.id) }
            if picked.contains(n.id) { picked.remove(n.id) } else { picked.insert(n.id) }
            return
        }
        picked = []
        if NSApp.currentEvent?.clickCount ?? 1 >= 2 {
            if let grp = n.group { let id = grp.id; edit { $0.setCollapsed(id, false) }; return }
            model.mode = .listing
            model.go(to: n.id)
        } else {
            model.go(to: n.id, origin: .history)
        }
    }

    private func blockContains(_ n: GraphLayout.Node, _ a: Address) -> Bool {
        guard let blocks = model.observedFunction?.blocks else { return false }
        let members = n.group?.blocks ?? [n.id]
        return blocks.contains { members.contains($0.start) && $0.start <= a && a < $0.end }
    }
}

extension PathHighlight {
    var isFrom: Bool { if case .from = self { true } else { false } }
}

/// The selected block's outline, on top of the nodes. Only this view reads `model.selection`, so
/// moving the caret inside the function redraws one rectangle instead of rebuilding every node.
private struct GraphSelectionRing: View {
    var model: DocumentModel
    var viewport: CanvasViewport
    var layout: GraphLayout
    /// Drawn (moved) block frames by `GraphChain.key`.
    var frames: [Int: CGRect]

    var body: some View {
        let blocks = model.observedFunction?.blocks ?? []
        if let sel = model.selection,
           let block = blocks.first(where: { $0.start <= sel && sel < $0.end }),
           let node = layout.node(layout.annotations.representative(of: block.start)),
           let drawn = frames[GraphChain.key(node.id)] {
            let frame = viewport.scaled(drawn)
            RoundedRectangle(cornerRadius: 8 * viewport.scale).strokeBorder(Color.accentColor, lineWidth: 2 * viewport.scale)
                .frame(width: frame.width, height: frame.height)
                .offset(x: frame.minX, y: frame.minY)
                .allowsHitTesting(false)
        }
    }
}
