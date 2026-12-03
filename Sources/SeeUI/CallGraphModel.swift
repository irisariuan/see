import Foundation
import SeeCore
import SeeAnalysis

/// Callers/callees neighbourhood of one function, bounded by depth and node count. Callers sit
/// in negative columns (left of the root), callees in positive ones. Pure data: the builder
/// takes closures so tests can feed it a synthetic call graph.
nonisolated struct CallGraph: Sendable, Equatable {
    enum Side: Sendable, Equatable { case root, caller, callee }

    enum NodeID: Sendable, Hashable {
        case function(Address)
        /// Neighbours of `parent` left out on `side` (the "+N more" node).
        case more(parent: Address, side: Side)
    }

    struct Node: Sendable, Equatable, Identifiable {
        var id: NodeID
        var name: String
        var column: Int
        var isImport = false
        /// For a "+N more" node, how many neighbours it stands for.
        var hiddenCount = 0
        var address: Address? { if case .function(let a) = id { a } else { nil } }
        var isMore: Bool { if case .more = id { true } else { false } }
    }

    /// Always caller → callee.
    struct Edge: Sendable, Hashable {
        var from: NodeID
        var to: NodeID
    }

    struct Source: Sendable {
        var callees: @Sendable (Address) -> [Address]
        var callers: @Sendable (Address) -> [Address]
        var isImport: @Sendable (Address) -> Bool
        var name: @Sendable (Address) -> String
    }

    var root: Address
    var nodes: [Node]
    var edges: [Edge]
    /// The node budget ran out before every function in range was added.
    var truncated: Bool

    var functionCount: Int { nodes.count { !$0.isMore } }
    func node(_ id: NodeID) -> Node? { nodes.first { $0.id == id } }

    /// Breadth-first from `root`, callers then callees, `depth` levels each way. Each function
    /// appears once, in the column where it was first reached; later sightings only add edges.
    /// A parent adds at most `maxPerParent` new neighbours, and the graph at most `maxNodes`
    /// functions (root included); what's left over becomes one "+N more" node per parent.
    /// `extra` lets a parent add more beyond both caps, keyed by its "+N more" node: clicking
    /// that node raises its allowance.
    nonisolated static func build(root: Address, depth: Int, maxNodes: Int = 60, maxPerParent: Int = 12,
                                  extra: [NodeID: Int] = [:], showImports: Bool, source: Source) -> CallGraph {
        let depth = max(0, depth)
        var nodes: [Node] = [Node(id: .function(root), name: source.name(root), column: 0, isImport: source.isImport(root))]
        var index: [Address: Int] = [root: 0]
        var edges: [Edge] = []
        var edgeSet: Set<Edge> = []
        var truncated = false
        var functions = 1
        var extraAdded = 0  // functions added through `extra`; they do not count against maxNodes
        func addEdge(_ e: Edge) { if e.from != e.to, edgeSet.insert(e).inserted { edges.append(e) } }

        for side in [Side.caller, .callee] where depth > 0 {
            var frontier = [root]
            for level in 1...depth {
                var next: [Address] = []
                for parent in frontier {
                    // Import stubs are leaves: their "callees" are the dynamic linker's business.
                    if side == .callee, source.isImport(parent) { continue }
                    var neighbours = side == .callee ? source.callees(parent) : source.callers(parent)
                    if !showImports { neighbours.removeAll { $0 != root && source.isImport($0) } }
                    var seen = Set<Address>()
                    neighbours.removeAll { !seen.insert($0).inserted }
                    var added = 0, hidden = 0, extraUsed = 0
                    let allowance = extra[.more(parent: parent, side: side)] ?? 0
                    for n in neighbours where n != parent {
                        if index[n] == nil {
                            let withinCaps = added < maxPerParent && functions - extraAdded < maxNodes
                            guard withinCaps || extraUsed < allowance else {
                                hidden += 1
                                if functions - extraAdded >= maxNodes { truncated = true }
                                continue
                            }
                            if !withinCaps { extraUsed += 1; extraAdded += 1 }
                            functions += 1
                            index[n] = nodes.count
                            nodes.append(Node(id: .function(n), name: source.name(n),
                                              column: side == .callee ? level : -level, isImport: source.isImport(n)))
                            next.append(n)
                            added += 1
                        }
                        addEdge(side == .callee ? Edge(from: .function(parent), to: .function(n))
                                                : Edge(from: .function(n), to: .function(parent)))
                    }
                    if hidden > 0 {
                        let id = NodeID.more(parent: parent, side: side)
                        let col = (nodes[index[parent]!].column) + (side == .callee ? 1 : -1)
                        nodes.append(Node(id: id, name: "+\(hidden) more", column: col, hiddenCount: hidden))
                        addEdge(side == .callee ? Edge(from: .function(parent), to: id) : Edge(from: id, to: .function(parent)))
                    }
                }
                frontier = next
                if frontier.isEmpty { break }
            }
        }
        return CallGraph(root: root, nodes: nodes, edges: edges, truncated: truncated)
    }

    /// The deepest level `build` can reach from `root` (caller or callee side, whichever is
    /// deeper), ignoring node caps: at this depth and beyond the graph stops growing. At least 1.
    /// Follows `build`'s rules: callers first, each function counted once, imports are leaves.
    nonisolated static func reachableDepth(root: Address, showImports: Bool, source: Source, limit: Int = 256) -> Int {
        var seen: Set<Address> = [root]
        var deepest = 1
        for side in [Side.caller, .callee] {
            var frontier = [root]
            var level = 0
            while !frontier.isEmpty, level < limit {
                level += 1
                var next: [Address] = []
                for parent in frontier {
                    if side == .callee, source.isImport(parent) { continue }
                    for n in side == .callee ? source.callees(parent) : source.callers(parent) where n != parent {
                        if !showImports, n != root, source.isImport(n) { continue }
                        if seen.insert(n).inserted { next.append(n) }
                    }
                }
                if !next.isEmpty { deepest = max(deepest, level) }
                frontier = next
            }
        }
        return deepest
    }

    /// A source reading `program`'s analysis.
    nonisolated static func source(_ p: Program) -> Source {
        Source(callees: { p.function(at: $0)?.callees ?? [] },
               callers: { p.callers(of: $0) },
               isImport: { p.function(at: $0)?.kind == .importStub },
               name: { a in p.name(at: a) ?? p.function(at: a)?.importName ?? a.hex })
    }
}

/// Column layout: one column per call depth, nodes stacked in discovery order and centred
/// vertically on the root.
nonisolated struct CallGraphLayout: Sendable {
    var frames: [CallGraph.NodeID: CGRect]
    var size: CGSize

    static let nodeHeight: CGFloat = 30
    static let rowGap: CGFloat = 12
    static let columnGap: CGFloat = 70
    static let margin: CGFloat = 24

    nonisolated static func build(_ g: CallGraph, charWidth: CGFloat) -> CallGraphLayout {
        let columns = Dictionary(grouping: g.nodes, by: \.column)
        guard let minCol = columns.keys.min(), let maxCol = columns.keys.max() else { return CallGraphLayout(frames: [:], size: .zero) }
        func width(_ n: CallGraph.Node) -> CGFloat { min(320, max(90, CGFloat(n.name.count) * charWidth + 28)) }
        var colWidth: [Int: CGFloat] = [:]
        for (c, ns) in columns { colWidth[c] = ns.map(width).max() ?? 90 }
        let tallest = columns.values.map { CGFloat($0.count) * (nodeHeight + rowGap) - rowGap }.max() ?? nodeHeight
        var frames: [CallGraph.NodeID: CGRect] = [:]
        var x = margin
        let byID = Dictionary(g.nodes.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        let ordered = GraphColumns.order(columns.mapValues { $0.map(\.id) }, links: g.edges.map { ($0.from, $0.to) })
        for c in minCol...maxCol {
            let ns = (ordered[c] ?? []).compactMap { byID[$0] }
            let cw = colWidth[c] ?? 0
            let h = CGFloat(ns.count) * (nodeHeight + rowGap) - rowGap
            var y = margin + (tallest - h) / 2
            for n in ns {
                let w = width(n)
                frames[n.id] = CGRect(x: x + (cw - w) / 2, y: y, width: w, height: nodeHeight)
                y += nodeHeight + rowGap
            }
            if cw > 0 { x += cw + columnGap }
        }
        return CallGraphLayout(frames: frames, size: CGSize(width: x - columnGap + margin, height: tallest + margin * 2))
    }
}
