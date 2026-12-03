import SwiftUI

/// A link between two graph nodes, by `GraphChain.key`.
nonisolated struct GraphLinkKey: Hashable, Sendable {
    var from: Int
    var to: Int
    init(_ from: Int, _ to: Int) { self.from = from; self.to = to }
}

/// What the user changed about a graph's arrangement: nodes dragged to new places, and nodes
/// or links hidden. Keys are `GraphChain.key`s, so it survives rebuilding the same graph.
nonisolated struct GraphArrangement: Equatable, Sendable {
    /// How far each dragged node moved from its laid-out place (scale 1).
    var offsets: [Int: CGSize] = [:]
    /// Hidden nodes: drawn as a dotted box, everything only reachable through them folded away.
    var hiddenNodes: Set<Int> = []
    /// Hidden links: drawn dotted, the chain beyond them folded away.
    var hiddenLinks: Set<GraphLinkKey> = []

    var isEmpty: Bool { offsets.isEmpty && hiddenNodes.isEmpty && hiddenLinks.isEmpty }
    var hidesAnything: Bool { !hiddenNodes.isEmpty || !hiddenLinks.isEmpty }

    /// A node's frame after the user moved it.
    func frame(_ key: Int, _ r: CGRect) -> CGRect {
        guard let d = offsets[key] else { return r }
        return r.offsetBy(dx: d.width, dy: d.height)
    }

    func hides(link a: Int, _ b: Int) -> Bool { hiddenLinks.contains(GraphLinkKey(a, b)) }

    /// Hide or show a link.
    mutating func toggle(link a: Int, _ b: Int) {
        let k = GraphLinkKey(a, b)
        if hiddenLinks.remove(k) == nil { hiddenLinks.insert(k) }
    }

    mutating func toggle(node k: Int) {
        if hiddenNodes.remove(k) == nil { hiddenNodes.insert(k) }
    }

    /// The size the content needs once nodes have moved: the laid-out size, grown to hold every
    /// moved frame plus a margin.
    func contentSize(base: CGSize, frames: some Sequence<CGRect>) -> CGSize {
        guard !offsets.isEmpty else { return base }
        var w = base.width, h = base.height
        for f in frames { w = max(w, f.maxX + 24); h = max(h, f.maxY + 24) }
        return CGSize(width: w, height: h)
    }
}

/// Which nodes and links show once hidden ones are folded. Walks from the origin (the graph's
/// root or entry block): a hidden node, or the node beyond a hidden link, is reached but not
/// walked through, so it shows as a dotted stub; nodes only reachable past it fold away ("the
/// chain after": further from the origin).
///
/// `directed`: follow links forward only (control flow); otherwise both ways (call and
/// reference graphs, whose callers sit on one side of the root and callees on the other).
nonisolated struct GraphFold: Sendable {
    /// Nodes walked through normally.
    private(set) var full: Set<Int> = []
    /// Hidden nodes, and nodes reached only over hidden links: drawn dotted, not walked through.
    private(set) var stubs: Set<Int> = []
    /// Nodes folded away (reachable from the origin only past something hidden).
    private(set) var gone: Set<Int> = []
    /// How many nodes each hidden node or link folds away.
    private(set) var folded: [GraphChain.Target: Int] = [:]
    /// Walk distance of each reached node from the origin.
    private var distance: [Int: Int] = [:]
    private let directed: Bool

    init(_ arrangement: GraphArrangement, origin: Int, links: [(Int, Int)], directed: Bool) {
        self.directed = directed
        guard arrangement.hidesAnything else { return }
        let base = Self.walk(origin: origin, links: links, directed: directed, hiddenNodes: [], hiddenLinks: [])
        let all = base.full.union(base.stubs)
        let cut = Self.walk(origin: origin, links: links, directed: directed,
                            hiddenNodes: arrangement.hiddenNodes, hiddenLinks: arrangement.hiddenLinks)
        full = cut.full
        stubs = cut.stubs
        distance = cut.distance
        gone = all.subtracting(full).subtracting(stubs)
        for h in arrangement.hiddenNodes {
            let w = Self.walk(origin: origin, links: links, directed: directed, hiddenNodes: [h], hiddenLinks: [])
            folded[.node(h)] = all.subtracting(w.full).subtracting(w.stubs).count
        }
        for l in arrangement.hiddenLinks {
            let w = Self.walk(origin: origin, links: links, directed: directed, hiddenNodes: [], hiddenLinks: [l])
            folded[.edge(l.from, l.to)] = all.subtracting(w.full).subtracting(w.stubs).count
        }
    }

    /// True when `key` is drawn (as itself or as a dotted stub).
    func shows(_ key: Int) -> Bool { !gone.contains(key) }

    /// True when `key` is drawn as a dotted stub.
    func isStub(_ key: Int) -> Bool { stubs.contains(key) }

    /// Whether a link is drawn: both ends shown, and it does not lead on from a stub (a stub
    /// keeps only the links that reach it from the origin's side).
    func shows(link a: Int, _ b: Int) -> Bool {
        guard shows(a), shows(b) else { return false }
        let sa = stubs.contains(a), sb = stubs.contains(b)
        if !sa && !sb { return true }
        if sa && sb { return false }
        if directed { return sb }  // full → stub only
        let (stub, other) = sa ? (a, b) : (b, a)
        return (distance[other] ?? .max) < (distance[stub] ?? .max)
    }

    private static func walk(origin: Int, links: [(Int, Int)], directed: Bool,
                             hiddenNodes: Set<Int>, hiddenLinks: Set<GraphLinkKey>)
        -> (full: Set<Int>, stubs: Set<Int>, distance: [Int: Int]) {
        var next: [Int: [(Int, GraphLinkKey)]] = [:]
        for (a, b) in links {
            next[a, default: []].append((b, GraphLinkKey(a, b)))
            if !directed { next[b, default: []].append((a, GraphLinkKey(a, b))) }
        }
        var full: Set<Int> = [], stubs: Set<Int> = [], distance: [Int: Int] = [origin: 0]
        if hiddenNodes.contains(origin) { return ([], [origin], distance) }
        full.insert(origin)
        var frontier = [origin], d = 0
        while !frontier.isEmpty {
            d += 1
            var later: [Int] = []
            for x in frontier {
                for (y, link) in next[x] ?? [] where !full.contains(y) {
                    if hiddenNodes.contains(y) || hiddenLinks.contains(link) {
                        if stubs.insert(y).inserted { distance[y] = d }
                    } else {
                        full.insert(y)
                        // Reached normally after all: no longer a stub (unless hidden itself).
                        stubs.remove(y)
                        distance[y] = min(distance[y] ?? .max, d)
                        later.append(y)
                    }
                }
            }
            frontier = later
        }
        return (full, stubs, distance)
    }
}

extension GraphScene {
    /// Spread links that leave or enter a node at the same point across that side of the node,
    /// ordered by where their other end is, so parallel links stay apart instead of drawing on
    /// top of each other. `frames` are the node frames by `GraphChain.key`.
    nonisolated mutating func spreadPorts(frames: [Int: CGRect]) {
        enum Side { case top, bottom, left, right }
        struct Port { var edge: Int; var isStart: Bool; var order: CGFloat }
        func side(_ p: CGPoint, _ r: CGRect) -> Side? {
            if abs(p.y - r.maxY) < 0.5, p.x > r.minX, p.x < r.maxX { return .bottom }
            if abs(p.y - r.minY) < 0.5, p.x > r.minX, p.x < r.maxX { return .top }
            if abs(p.x - r.maxX) < 0.5 { return .right }
            if abs(p.x - r.minX) < 0.5 { return .left }
            return nil
        }
        struct GroupKey: Hashable { var node: Int; var side: Int; var at: Int }
        var groups: [GroupKey: [Port]] = [:]
        for (i, e) in edges.enumerated() where e.fromKey != 0 {
            if let r = frames[e.fromKey], let s = side(e.start, r) {
                let horizontal = s == .top || s == .bottom
                let k = GroupKey(node: e.fromKey, side: [Side.top, .bottom, .left, .right].firstIndex(of: s)!,
                                 at: Int((horizontal ? e.start.x : e.start.y).rounded()))
                groups[k, default: []].append(Port(edge: i, isStart: true, order: horizontal ? e.end.x : e.end.y))
            }
            if let r = frames[e.toKey], let s = side(e.end, r) {
                let horizontal = s == .top || s == .bottom
                let k = GroupKey(node: e.toKey, side: [Side.top, .bottom, .left, .right].firstIndex(of: s)!,
                                 at: Int((horizontal ? e.end.x : e.end.y).rounded()))
                groups[k, default: []].append(Port(edge: i, isStart: false, order: horizontal ? e.start.x : e.start.y))
            }
        }
        for (k, ports) in groups where ports.count > 1 {
            guard let r = frames[k.node] else { continue }
            let horizontal = k.side < 2
            let length = (horizontal ? r.width : r.height) - 12
            let spacing = min(horizontal ? 14 : 7, length / CGFloat(ports.count - 1))
            let sorted = ports.sorted { ($0.order, $0.edge) < ($1.order, $1.edge) }
            for (j, p) in sorted.enumerated() {
                let delta = (CGFloat(j) - CGFloat(sorted.count - 1) / 2) * spacing
                let dv = horizontal ? CGVector(dx: delta, dy: 0) : CGVector(dx: 0, dy: delta)
                if p.isStart {
                    edges[p.edge].start.x += dv.dx; edges[p.edge].start.y += dv.dy
                    edges[p.edge].c1.x += dv.dx; edges[p.edge].c1.y += dv.dy
                } else {
                    edges[p.edge].end.x += dv.dx; edges[p.edge].end.y += dv.dy
                    edges[p.edge].c2.x += dv.dx; edges[p.edge].c2.y += dv.dy
                }
            }
        }
    }

    /// Hidden links drawn dotted and faint; links that are not shown dropped.
    nonisolated mutating func applyFold(_ fold: GraphFold, _ arrangement: GraphArrangement) {
        edges = edges.filter { $0.fromKey == 0 || fold.shows(link: $0.fromKey, $0.toKey) }
        for i in edges.indices where arrangement.hides(link: edges[i].fromKey, edges[i].toKey) {
            edges[i].dashed = true
            edges[i].color.a *= 0.6
            edges[i].label = nil
        }
    }
}

/// The unfold buttons of hidden links, at each dotted link's midpoint.
struct GraphLinkUnfoldButtons: View {
    var viewport: CanvasViewport
    var edges: [GraphScene.Edge]
    var arrangement: GraphArrangement
    var fold: GraphFold
    var onUnfold: (GraphLinkKey) -> Void

    var body: some View {
        let s = viewport.scale
        ForEach(Array(edges.enumerated().filter { arrangement.hides(link: $0.element.fromKey, $0.element.toKey) }), id: \.offset) { _, e in
            let m = CGPoint(x: (e.start.x + 3 * e.c1.x + 3 * e.c2.x + e.end.x) / 8, y: (e.start.y + 3 * e.c1.y + 3 * e.c2.y + e.end.y) / 8)
            let n = fold.folded[.edge(e.fromKey, e.toKey)] ?? 0
            GraphUnfoldBadge(count: n, scale: s) { onUnfold(GraphLinkKey(e.fromKey, e.toKey)) }
                .position(x: m.x * s, y: m.y * s)
        }
    }
}

/// "+N ⌄": the indicator on a hidden node or link; clicking it shows what was folded.
struct GraphUnfoldBadge: View {
    var count: Int
    var scale: CGFloat
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 2 * scale) {
                if count > 0 { Text("+\(count)").monospacedDigit() }
                Image(systemName: "chevron.down.2")
            }
            .font(.system(size: max(7, 9 * scale), weight: .semibold))
            .padding(.horizontal, 5 * scale).padding(.vertical, 2 * scale)
            .background(Capsule().fill(Color(nsColor: .controlBackgroundColor)))
            .overlay(Capsule().strokeBorder(Color.secondary.opacity(0.6), style: StrokeStyle(lineWidth: 1, dash: [2, 2])))
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .foregroundStyle(.secondary)
        .help(count > 0 ? "Show \(count) hidden node\(count == 1 ? "" : "s")" : "Unhide")
    }
}

/// Drag-to-move for a graph node: updates the arrangement's offset for `key` as the pointer
/// moves (global coordinates, so the node moving under the pointer does not feed back).
struct GraphNodeDrag: ViewModifier {
    @Binding var arrangement: GraphArrangement
    var key: Int
    var scale: CGFloat
    @State private var start: CGSize?

    func body(content: Content) -> some View {
        content.gesture(DragGesture(minimumDistance: 4, coordinateSpace: .global)
            .onChanged { v in
                let base = start ?? arrangement.offsets[key] ?? .zero
                if start == nil { start = base }
                arrangement.offsets[key] = CGSize(width: base.width + v.translation.width / scale,
                                                  height: base.height + v.translation.height / scale)
            }
            .onEnded { _ in start = nil })
    }
}

extension View {
    func graphNodeDrag(_ arrangement: Binding<GraphArrangement>, key: Int, scale: CGFloat) -> some View {
        modifier(GraphNodeDrag(arrangement: arrangement, key: key, scale: scale))
    }

    /// A hidden node: dotted outline, faded content and its unfold badge.
    @ViewBuilder
    func graphStub(_ isStub: Bool, folded: Int, scale: CGFloat, cornerRadius: CGFloat, onUnfold: @escaping () -> Void) -> some View {
        if isStub {
            self.opacity(0.45)
                .overlay(RoundedRectangle(cornerRadius: cornerRadius)
                    .strokeBorder(Color.secondary, style: StrokeStyle(lineWidth: max(0.5, 1.2 * scale), dash: [4 * scale, 3 * scale])))
                .overlay(alignment: .bottom) {
                    GraphUnfoldBadge(count: folded, scale: scale, action: onUnfold).offset(y: 9 * scale)
                }
        } else {
            self
        }
    }
}

/// Orders the nodes of column layouts (call graph, proximity) to cut link crossings: each
/// column, walking outward from the root's column 0, is sorted by the mean position of its
/// neighbours in the column next to it on the root's side. Nodes with no such neighbour keep
/// their place after those that have one, in their given order.
nonisolated enum GraphColumns {
    static func order<ID: Hashable>(_ columns: [Int: [ID]], links: [(ID, ID)]) -> [Int: [ID]] {
        var near: [ID: [ID]] = [:]
        for (a, b) in links where a != b {
            near[a, default: []].append(b)
            near[b, default: []].append(a)
        }
        var out = columns
        guard let lo = columns.keys.min(), let hi = columns.keys.max() else { return out }
        func sort(_ c: Int, by inner: Int) {
            guard let ns = out[c], let ref = out[inner] else { return }
            let pos = Dictionary(ref.enumerated().map { ($1, Double($0)) }, uniquingKeysWith: { a, _ in a })
            let given = Dictionary(ns.enumerated().map { ($1, $0) }, uniquingKeysWith: { a, _ in a })
            func centre(_ n: ID) -> Double {
                let ps = (near[n] ?? []).compactMap { pos[$0] }
                return ps.isEmpty ? .infinity : ps.reduce(0, +) / Double(ps.count)
            }
            let keyed = ns.map { ($0, centre($0), given[$0] ?? 0) }
            out[c] = keyed.sorted { ($0.1, $0.2) < ($1.1, $1.2) }.map(\.0)
        }
        if hi >= 1 { for c in 1...hi { sort(c, by: c - 1) } }
        if lo <= -1 { for c in stride(from: -1, through: lo, by: -1) { sort(c, by: c + 1) } }
        return out
    }
}
