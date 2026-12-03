import SwiftUI

/// The chain through a hovered graph node or edge: everything that reaches it (`up`) and
/// everything it reaches (`down`), following edges in their direction. Graph views dim the
/// rest so the flow stands out. Nodes are identified by `key(_:)` of their ids.
nonisolated struct GraphChain: Equatable, Sendable {
    /// What the pointer is over: a node, or an edge (its end nodes).
    enum Target: Hashable, Sendable {
        case node(Int)
        case edge(Int, Int)
    }

    private(set) var up: Set<Int> = []
    private(set) var down: Set<Int> = []
    /// The hovered edge, lit though it joins `up` to `down`.
    private var through: Target?

    /// A node id as a chain key (also stored on `GraphScene.Edge`).
    static func key(_ id: some Hashable) -> Int {
        let k = id.hashValue
        return k == 0 ? 1 : k
    }

    init(_ target: Target, edges: [(Int, Int)]) {
        var forward: [Int: [Int]] = [:], backward: [Int: [Int]] = [:]
        for (a, b) in edges {
            forward[a, default: []].append(b)
            backward[b, default: []].append(a)
        }
        func walk(from start: Int, _ next: [Int: [Int]]) -> Set<Int> {
            var seen: Set<Int> = [start], stack = [start]
            while let x = stack.popLast() {
                for y in next[x] ?? [] where seen.insert(y).inserted { stack.append(y) }
            }
            return seen
        }
        switch target {
        case .node(let n):
            up = walk(from: n, backward)
            down = walk(from: n, forward)
        case .edge(let a, let b):
            up = walk(from: a, backward)
            down = walk(from: b, forward)
            through = target
        }
    }

    /// The node's (or edge's) chain over a scene's edges.
    init(_ target: Target, scene: GraphScene?) {
        self.init(target, edges: (scene?.edges ?? []).map { ($0.fromKey, $0.toKey) })
    }

    init(_ node: Int, edges: [(Int, Int)]) { self.init(.node(node), edges: edges) }

    func contains(_ node: Int) -> Bool { up.contains(node) || down.contains(node) }

    /// An edge on a path into or out of the hovered node or edge.
    func contains(edge a: Int, _ b: Int) -> Bool {
        through == .edge(a, b) || (up.contains(a) && up.contains(b)) || (down.contains(a) && down.contains(b))
    }

    /// Opacity for a node: dimmed when a chain is shown and the node is not in it.
    static func opacity(_ chain: GraphChain?, _ node: Int) -> Double {
        guard let chain else { return 1 }
        return chain.contains(node) ? 1 : 0.3
    }

    /// The edge under `p` (content coordinates, scale 1), within `tolerance`: its curve is
    /// sampled as a polyline. The nearest one wins.
    static func edge(at p: CGPoint, in edges: [GraphScene.Edge], tolerance: CGFloat) -> Target? {
        var best: (Target, CGFloat)?
        for e in edges where e.fromKey != 0 {
            let minX = min(e.start.x, e.c1.x, e.c2.x, e.end.x) - tolerance, maxX = max(e.start.x, e.c1.x, e.c2.x, e.end.x) + tolerance
            let minY = min(e.start.y, e.c1.y, e.c2.y, e.end.y) - tolerance, maxY = max(e.start.y, e.c1.y, e.c2.y, e.end.y) + tolerance
            guard (minX...maxX).contains(p.x), (minY...maxY).contains(p.y) else { continue }
            var prev = e.start
            for i in 1...24 {
                let t = CGFloat(i) / 24, u = 1 - t
                let q = CGPoint(x: u * u * u * e.start.x + 3 * u * u * t * e.c1.x + 3 * u * t * t * e.c2.x + t * t * t * e.end.x,
                                y: u * u * u * e.start.y + 3 * u * u * t * e.c1.y + 3 * u * t * t * e.c2.y + t * t * t * e.end.y)
                let d = distance(p, prev, q)
                if d <= tolerance, d < (best?.1 ?? .infinity) { best = (.edge(e.fromKey, e.toKey), d) }
                prev = q
            }
        }
        return best?.0
    }

    private static func distance(_ p: CGPoint, _ a: CGPoint, _ b: CGPoint) -> CGFloat {
        let dx = b.x - a.x, dy = b.y - a.y
        let len2 = dx * dx + dy * dy
        let t = len2 == 0 ? 0 : max(0, min(1, ((p.x - a.x) * dx + (p.y - a.y) * dy) / len2))
        return hypot(p.x - (a.x + t * dx), p.y - (a.y + t * dy))
    }
}

extension View {
    /// Tracks which node the pointer is over, for `GraphChain` highlighting.
    func chainHover(_ hovered: Binding<GraphChain.Target?>, key: Int) -> some View {
        onHover { inside in
            if inside { hovered.wrappedValue = .node(key) }
            else if hovered.wrappedValue == .node(key) { hovered.wrappedValue = nil }
        }
    }
}

/// The edge-hover handler graph views pass to `ZoomableCanvas`: the pointer over empty canvas
/// lights the chain of the edge under it, or clears an edge highlight.
@MainActor func edgeHover(_ hovered: Binding<GraphChain.Target?>, scene: GraphScene?) -> (CGPoint?, CGFloat) -> Void {
    { p, scale in
        let hit = p.flatMap { GraphChain.edge(at: $0, in: scene?.edges ?? [], tolerance: 5 / max(scale, 0.05)) }
        if let hit { if hovered.wrappedValue != hit { hovered.wrappedValue = hit } }
        else if case .edge? = hovered.wrappedValue { hovered.wrappedValue = nil }
    }
}
