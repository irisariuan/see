public import SeeCore
public import SeeAnalysis
import Foundation

// MARK: Directed graph algorithms over block/function addresses

/// A directed edge between two addresses.
public struct GraphEdge: Sendable, Hashable, Codable {
    public var from: Address
    public var to: Address
    public init(_ from: Address, _ to: Address) { self.from = from; self.to = to }
}

/// Control-flow facts the graph view and exporters share: loop back-edges, reachability for
/// path highlighting, and the graph with user groups collapsed. Pure: built from successor
/// lists, so tests can feed it synthetic CFGs.
public struct CFGAnalysis: Sendable {
    public let entry: Address
    /// Block starts in address order.
    public let nodes: [Address]
    /// Successors per block, restricted to blocks of the function, in original order.
    public let successors: [Address: [Address]]
    public let predecessors: [Address: [Address]]
    /// Retreating edges of a depth-first walk from the entry (successor order): the edges that
    /// close a loop. Removing them leaves a DAG, which is what the layered layout lays out.
    public let backEdges: Set<GraphEdge>

    public init(entry: Address, successors raw: [Address: [Address]]) {
        let ids = Set(raw.keys).union([entry])
        var succ: [Address: [Address]] = [:]
        var pred: [Address: [Address]] = [:]
        for n in ids {
            var seen = Set<Address>()
            let s = (raw[n] ?? []).filter { ids.contains($0) && seen.insert($0).inserted }
            succ[n] = s
            for m in s { pred[m, default: []].append(n) }
        }
        for k in pred.keys { pred[k]!.sort() }
        self.entry = entry
        nodes = ids.sorted()
        successors = succ
        predecessors = pred

        // Iterative DFS (deep CFGs would overflow a recursive one).
        var state: [Address: UInt8] = [:]  // 1 = on stack, 2 = done
        var back = Set<GraphEdge>()
        var roots = [entry] + nodes.filter { $0 != entry }
        roots.reverse()
        while let r = roots.popLast() {
            guard state[r] == nil else { continue }
            var stack: [(Address, Int)] = [(r, 0)]
            state[r] = 1
            while !stack.isEmpty {
                let (n, i) = stack[stack.count - 1]
                let s = succ[n] ?? []
                if i < s.count {
                    stack[stack.count - 1].1 += 1
                    let m = s[i]
                    if state[m] == 1 { back.insert(GraphEdge(n, m)) }
                    else if state[m] == nil { state[m] = 1; stack.append((m, 0)) }
                } else {
                    state[n] = 2
                    stack.removeLast()
                }
            }
        }
        backEdges = back
    }

    public init(_ f: FunctionInfo) {
        var succ: [Address: [Address]] = [:]
        for b in f.blocks { succ[b.start] = b.successors }
        self.init(entry: f.address, successors: succ)
    }

    public var edges: [GraphEdge] { nodes.flatMap { n in (successors[n] ?? []).map { GraphEdge(n, $0) } } }

    /// Blocks reachable from `start` (inclusive).
    public func reachable(from start: Address) -> Set<Address> { walk(start, successors) }
    /// Blocks from which `end` is reachable (inclusive).
    public func reaching(_ end: Address) -> Set<Address> { walk(end, predecessors) }

    private func walk(_ start: Address, _ next: [Address: [Address]]) -> Set<Address> {
        var seen: Set<Address> = [start]
        var work = [start]
        while let n = work.popLast() { for m in next[n] ?? [] where seen.insert(m).inserted { work.append(m) } }
        return seen
    }

    /// Edges on some path leaving `block` (both ends reachable from it).
    public func pathEdges(from block: Address) -> Set<GraphEdge> {
        let r = reachable(from: block)
        return Set(edges.filter { r.contains($0.from) })
    }

    /// Edges on some path into `block` (both ends reach it).
    public func pathEdges(to block: Address) -> Set<GraphEdge> {
        let r = reaching(block)
        return Set(edges.filter { r.contains($0.to) })
    }

    /// Edges on some path from `a` to `b`.
    public func pathEdges(from a: Address, to b: Address) -> Set<GraphEdge> {
        let fwd = reachable(from: a), bwd = reaching(b)
        return Set(edges.filter { fwd.contains($0.from) && bwd.contains($0.to) })
    }

    /// The graph with each collapsed group merged into one node (its id). Edges inside a group
    /// disappear; parallel edges merge. Expanded groups change nothing.
    public func collapsing(_ annotations: FunctionGraphAnnotations) -> CFGAnalysis {
        guard annotations.groups.contains(where: \.collapsed) else { return self }
        var succ: [Address: [Address]] = [:]
        for n in nodes {
            let rn = annotations.representative(of: n)
            var list = succ[rn] ?? []
            for m in successors[n] ?? [] {
                let rm = annotations.representative(of: m)
                if rm != rn, !list.contains(rm) { list.append(rm) }
            }
            succ[rn] = list
        }
        return CFGAnalysis(entry: annotations.representative(of: entry), successors: succ)
    }
}

/// Breadth-first shortest paths (shared by `call_path` and the proximity browser).
public enum GraphSearch {
    /// Shortest chain `from` … `to` following `neighbours`, at most `maxDepth` edges. Nil when
    /// there is none. `[from]` when they are equal.
    public static func shortestPath(from: Address, to: Address, maxDepth: Int,
                                    neighbours: (Address) -> [Address]) -> [Address]? {
        if from == to { return [from] }
        var parent: [Address: Address] = [from: from]
        var frontier = [from]
        var depth = 0
        while !frontier.isEmpty, depth < maxDepth {
            depth += 1
            var next: [Address] = []
            for n in frontier {
                for m in neighbours(n) where parent[m] == nil {
                    parent[m] = n
                    if m == to {
                        var path = [to]
                        while let last = path.last, last != from, let p = parent[last] { path.append(p) }
                        return path.reversed()
                    }
                    next.append(m)
                }
            }
            frontier = next
        }
        return nil
    }
}

// MARK: Proximity browser

/// The neighbourhood of any address (function, global, string, code label): what references it
/// and what it references, code and data alike. Starts with the root's direct neighbours; each
/// node can then be expanded either way, or collapsed again. Referrers sit in negative columns,
/// referents in positive ones. Pure data: the source closures make it testable.
public struct ProximityGraph: Sendable, Equatable {
    public enum NodeKind: String, Sendable, Codable { case function, importStub = "import", string, data, code }
    public enum Direction: String, Sendable, Codable, CaseIterable { case incoming, outgoing }

    public struct Node: Sendable, Equatable, Identifiable {
        public var id: Address
        public var kind: NodeKind
        public var name: String
        /// A string literal's text, shortened.
        public var detail: String?
        public var column: Int
        /// Neighbours that exist but were left out by the per-expansion cap.
        public var hiddenIncoming = 0
        public var hiddenOutgoing = 0
        /// Whether anything references this node / it references anything: a side with
        /// nothing has nothing to expand.
        public var hasIncoming = true
        public var hasOutgoing = true
    }

    /// `from` references `to`.
    public struct Edge: Sendable, Hashable {
        public var from: Address
        public var to: Address
        public var kind: XRefKind
        public init(from: Address, to: Address, kind: XRefKind) { self.from = from; self.to = to; self.kind = kind }
    }

    public struct Source: Sendable {
        /// Entities referencing an entity (with the reference kind).
        public var incoming: @Sendable (Address) -> [(Address, XRefKind)]
        /// Entities an entity references.
        public var outgoing: @Sendable (Address) -> [(Address, XRefKind)]
        public var describe: @Sendable (Address) -> (kind: NodeKind, name: String, detail: String?)
        /// The entity an address belongs to (an instruction → its function).
        public var entity: @Sendable (Address) -> Address

        public init(incoming: @escaping @Sendable (Address) -> [(Address, XRefKind)],
                    outgoing: @escaping @Sendable (Address) -> [(Address, XRefKind)],
                    describe: @escaping @Sendable (Address) -> (kind: NodeKind, name: String, detail: String?),
                    entity: @escaping @Sendable (Address) -> Address = { $0 }) {
            self.incoming = incoming; self.outgoing = outgoing; self.describe = describe; self.entity = entity
        }
    }

    public private(set) var root: Address
    public private(set) var nodes: [Address: Node] = [:]
    public private(set) var edges: Set<Edge> = []
    public private(set) var expanded: Set<GraphEdge> = []  // (node, 0 = incoming / 1 = outgoing)
    /// Nodes on the last path found (highlighted by the UI).
    public var path: [Address] = []

    public static let defaultLimit = 40

    public static func == (a: ProximityGraph, b: ProximityGraph) -> Bool {
        a.root == b.root && a.nodes == b.nodes && a.edges == b.edges && a.expanded == b.expanded && a.path == b.path
    }

    /// The root's neighbourhood, `depth` levels each way.
    public init(root raw: Address, depth: Int = 1, limit: Int = ProximityGraph.defaultLimit, source: Source) {
        let r = source.entity(raw)
        root = r
        add(r, column: 0, source: source)
        var frontier: [Address] = [r]
        for _ in 0..<max(0, depth) {
            var next: [Address] = []
            for n in frontier {
                for d in Direction.allCases {
                    let before = Set(nodes.keys)
                    expand(n, d, limit: limit, source: source)
                    next += nodes.keys.filter { !before.contains($0) }
                }
            }
            frontier = next
        }
    }

    public var sortedNodes: [Node] { nodes.values.sorted { ($0.column, $0.id) < ($1.column, $1.id) } }

    public func isExpanded(_ a: Address, _ d: Direction) -> Bool { expanded.contains(GraphEdge(a, d == .incoming ? 0 : 1)) }

    private mutating func add(_ a: Address, column: Int, source: Source) {
        guard nodes[a] == nil else { return }
        let d = source.describe(a)
        var n = Node(id: a, kind: d.kind, name: d.name, detail: d.detail, column: column)
        n.hasIncoming = source.incoming(a).contains { $0.0 != a }
        n.hasOutgoing = source.outgoing(a).contains { $0.0 != a }
        nodes[a] = n
    }

    /// Add `a`'s referrers (incoming) or referents (outgoing), at most `limit` new nodes.
    /// Edges to nodes already shown are always added. Returns the number of new nodes.
    @discardableResult
    public mutating func expand(_ a: Address, _ d: Direction, limit: Int = ProximityGraph.defaultLimit, source: Source) -> Int {
        guard let n = nodes[a] else { return 0 }
        expanded.insert(GraphEdge(a, d == .incoming ? 0 : 1))
        var seen = Set<Address>()
        let neighbours = (d == .incoming ? source.incoming(a) : source.outgoing(a)).filter { $0.0 != a }
        var added = 0, hidden = 0
        for (m, kind) in neighbours {
            if nodes[m] == nil {
                guard !seen.contains(m) else { continue }
                guard added < limit else { hidden += 1; seen.insert(m); continue }
                add(m, column: n.column + (d == .incoming ? -1 : 1), source: source)
                added += 1
            }
            seen.insert(m)
            edges.insert(d == .incoming ? Edge(from: m, to: a, kind: kind) : Edge(from: a, to: m, kind: kind))
        }
        if d == .incoming { nodes[a]?.hiddenIncoming = hidden } else { nodes[a]?.hiddenOutgoing = hidden }
        return added
    }

    /// Undo an expansion: drop the neighbours on that side that nothing else keeps (no other
    /// edges, not the root, not on the path), and their own now-dangling subtrees.
    public mutating func collapse(_ a: Address, _ d: Direction) {
        expanded.remove(GraphEdge(a, d == .incoming ? 0 : 1))
        if d == .incoming { nodes[a]?.hiddenIncoming = 0 } else { nodes[a]?.hiddenOutgoing = 0 }
        let side = edges.filter { d == .incoming ? $0.to == a : $0.from == a }.map { d == .incoming ? $0.from : $0.to }
        for m in side { removeIfOnlyReachedThrough(m, via: a) }
    }

    private mutating func removeIfOnlyReachedThrough(_ m: Address, via a: Address) {
        guard m != root, !path.contains(m), nodes[m] != nil else { return }
        let other = edges.filter { ($0.from == m || $0.to == m) && $0.from != a && $0.to != a }
        // Keep nodes that connect to anything other than their own expanded subtree.
        let ownSubtree = other.allSatisfy { e in
            let o = e.from == m ? e.to : e.from
            return isExpanded(m, e.from == m ? .outgoing : .incoming) && o != root && !path.contains(o)
        }
        guard other.isEmpty || ownSubtree else { return }
        remove(m)
        for e in other {
            let o = e.from == m ? e.to : e.from
            if nodes[o] != nil, !edges.contains(where: { $0.from == o || $0.to == o }) { removeIfOnlyReachedThrough(o, via: m) }
        }
    }

    /// Re-describe every node (names change after renames); structure is kept.
    public mutating func refreshLabels(source: Source) {
        for id in Array(nodes.keys) {
            let d = source.describe(id)
            nodes[id]?.kind = d.kind
            nodes[id]?.name = d.name
            nodes[id]?.detail = d.detail
        }
    }

    /// Remove one node (never the root) and its edges.
    public mutating func remove(_ a: Address) {
        guard a != root else { return }
        nodes[a] = nil
        edges = edges.filter { $0.from != a && $0.to != a }
        expanded = expanded.filter { $0.from != a }
        path.removeAll { $0 == a }
    }

    /// Find the shortest reference chain between two addresses (either direction) and add it
    /// to the graph. Returns the path (entities, in reference order), or nil.
    @discardableResult
    public mutating func addPath(from rawA: Address, to rawB: Address, maxDepth: Int = 10, source: Source) -> [Address]? {
        let a = source.entity(rawA), b = source.entity(rawB)
        let out = { (n: Address) in source.outgoing(n).map(\.0) }
        guard let p = GraphSearch.shortestPath(from: a, to: b, maxDepth: maxDepth, neighbours: out)
                ?? GraphSearch.shortestPath(from: b, to: a, maxDepth: maxDepth, neighbours: out) else { return nil }
        // Place new nodes next to the first node already shown on the path.
        let anchor = p.firstIndex { nodes[$0] != nil } ?? 0
        let base = nodes[p[anchor]]?.column ?? 0
        for (i, n) in p.enumerated() { add(n, column: base + (i - anchor), source: source) }
        for (x, y) in zip(p, p.dropFirst()) {
            let kind = source.outgoing(x).first { $0.0 == y }?.1 ?? .call
            edges.insert(Edge(from: x, to: y, kind: kind))
        }
        path = p
        return p
    }

    /// A source reading `program`'s cross-references. Instructions and blocks fold into their
    /// function; data and strings stay themselves.
    public static func source(_ p: Program) -> Source {
        @Sendable func entity(_ a: Address) -> Address { p.function(containing: a)?.address ?? p.function(at: a)?.address ?? a }
        @Sendable func dedupe(_ list: [(Address, XRefKind)]) -> [(Address, XRefKind)] {
            var seen = Set<Address>()
            return list.filter { seen.insert($0.0).inserted }
        }
        return Source(
            incoming: { e in
                let refs = p.xrefs(to: e)
                return dedupe(refs.map { (entity($0.from), $0.kind) }.filter { $0.0 != e })
            },
            outgoing: { e in
                let refs = p.function(at: e).map { p.xrefs(fromFunction: $0) } ?? p.xrefs(from: e)
                let mapped = refs.sorted { $0.from < $1.from }.compactMap { r -> (Address, XRefKind)? in
                    // Jumps inside the function are control flow, not references.
                    if r.kind == .jump, p.function(containing: r.to)?.address == e { return nil }
                    let t = r.kind.isCode ? entity(r.to) : r.to
                    return t == e ? nil : (t, r.kind)
                }
                return dedupe(mapped)
            },
            describe: { a in
                if let f = p.function(at: a) {
                    return (f.kind == .importStub ? .importStub : .function, p.name(at: a) ?? f.importName ?? a.hex, nil)
                }
                if let s = p.string(at: a) {
                    let v = s.value.count > 48 ? String(s.value.prefix(47)) + "…" : s.value
                    return (.string, p.name(at: a) ?? "str_\(String(a, radix: 16))", v)
                }
                if p.function(containing: a) != nil { return (.code, p.label(for: a), nil) }
                return (.data, p.label(for: a), nil)
            },
            entity: entity)
    }
}

// MARK: Exportable graphs (DOT, GML, JSON)

public enum GraphFormat: String, Sendable, CaseIterable, Codable {
    case dot, gml, json
    public var fileExtension: String { rawValue == "dot" ? "gv" : rawValue }
}

/// A plain, labelled directed graph that every graph view and the `graph_export` tool turn into
/// DOT or GML.
public struct ExportGraph: Sendable, Equatable {
    public struct Node: Sendable, Equatable {
        public var id: String
        /// One or more lines (block disassembly, a function name…).
        public var label: [String]
        public var kind: String
        public var address: Address?
        /// "#rrggbb" fill.
        public var color: String?
        public init(id: String, label: [String], kind: String, address: Address? = nil, color: String? = nil) {
            self.id = id; self.label = label; self.kind = kind; self.address = address; self.color = color
        }
    }
    public struct Edge: Sendable, Equatable {
        public var from: String
        public var to: String
        /// cfg: taken, fallthrough, unconditional, back; call graph: call; proximity: xref kind.
        public var kind: String
        public init(from: String, to: String, kind: String) { self.from = from; self.to = to; self.kind = kind }
    }

    public var name: String
    public var nodes: [Node]
    public var edges: [Edge]

    public init(name: String, nodes: [Node], edges: [Edge]) { self.name = name; self.nodes = nodes; self.edges = edges }

    public func render(_ f: GraphFormat) -> String {
        switch f {
        case .dot: dot()
        case .gml: gml()
        case .json: json().jsonString(pretty: true)
        }
    }

    // MARK: DOT

    public func dot() -> String {
        func q(_ s: String) -> String {
            "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                .replacingOccurrences(of: "\n", with: "\\n") + "\""
        }
        // Left-justified multi-line labels: each line ends in \l.
        func label(_ lines: [String]) -> String {
            "\"" + lines.map { $0.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\\l" }.joined() + "\""
        }
        var out = "digraph \(q(name)) {\n"
        out += "  node [shape=box, fontname=\"Menlo\", fontsize=10];\n"
        out += "  edge [fontname=\"Menlo\", fontsize=9];\n"
        for n in nodes {
            var attrs = ["label=\(n.label.count > 1 ? label(n.label) : q(n.label.first ?? n.id))"]
            if let c = n.color { attrs.append("style=filled"); attrs.append("fillcolor=\(q(c))") }
            if n.kind == "import" || n.kind == "more" { attrs.append("style=dashed") }
            if n.kind == "group" { attrs.append("shape=box3d") }
            if n.kind == "string" { attrs.append("shape=note") }
            if n.kind == "data" { attrs.append("shape=cylinder") }
            out += "  \(q(n.id)) [\(attrs.joined(separator: ", "))];\n"
        }
        for e in edges {
            var attrs: [String] = []
            switch e.kind {
            case "taken": attrs.append("color=\"#2e9e44\"")
            case "fallthrough": attrs.append("color=\"#d23c3c\"")
            case "unconditional": attrs.append("color=\"#3a6fd8\"")
            case "back": attrs += ["color=\"#e8871e\"", "style=bold", "label=\"loop\""]
            case "call", "jump": break
            default: attrs += ["style=dashed", "label=\(q(e.kind))"]
            }
            out += "  \(q(e.from)) -> \(q(e.to))" + (attrs.isEmpty ? "" : " [\(attrs.joined(separator: ", "))]") + ";\n"
        }
        return out + "}\n"
    }

    // MARK: GML

    public func gml() -> String {
        // GML strings are ISO-8859-1 with `&…;` entities; quotes must be escaped.
        func s(_ v: String) -> String {
            var o = "\""
            for u in v.unicodeScalars {
                switch u {
                case "&": o += "&amp;"
                case "\"": o += "&quot;"
                case _ where u.value < 0x20 || u.value > 0x7e: o += "&#\(u.value);"
                default: o.unicodeScalars.append(u)
                }
            }
            return o + "\""
        }
        let index = Dictionary(uniqueKeysWithValues: nodes.enumerated().map { ($1.id, $0) })
        var out = "graph [\n  directed 1\n  label \(s(name))\n"
        for (i, n) in nodes.enumerated() {
            out += "  node [\n    id \(i)\n    label \(s(n.label.joined(separator: "\n")))\n    kind \(s(n.kind))\n"
            if let a = n.address { out += "    address \(s(a.hex))\n" }
            if let c = n.color { out += "    graphics [ fill \(s(c)) ]\n" }
            out += "  ]\n"
        }
        for e in edges {
            guard let a = index[e.from], let b = index[e.to] else { continue }
            out += "  edge [\n    source \(a)\n    target \(b)\n    label \(s(e.kind))\n  ]\n"
        }
        return out + "]\n"
    }

    // MARK: JSON

    public func json() -> JSONValue {
        let ns: [JSONValue] = nodes.map { n in
            var o: [String: JSONValue] = ["id": .string(n.id), "label": .array(n.label.map { .string($0) }), "kind": .string(n.kind)]
            if let a = n.address { o["address"] = .string(a.hex) }
            if let c = n.color { o["color"] = .string(c) }
            return .object(o)
        }
        let es: [JSONValue] = edges.map { ["from": .string($0.from), "to": .string($0.to), "kind": .string($0.kind)] }
        return ["name": .string(name), "nodes": .array(ns), "edges": .array(es)]
    }
}

// MARK: Builders

public enum GraphExporter {
    /// Disassembly lines of each block (at most `maxLines` per block).
    public static func blockText(_ f: FunctionInfo, program p: Program, maxLines: Int = 40) -> [Address: [String]] {
        var text: [Address: [String]] = [:]
        _ = try? p.engines.withEngine { e in
            for b in f.blocks {
                var lines: [String] = []
                for a in b.instructionAddresses.prefix(maxLines) {
                    guard let i = e.decode(at: a, text: true, pcode: false) else { continue }
                    var l = "\(a.hex)  \(i.mnemonic) \(i.operands)"
                    if let t = i.target, let n = p.name(at: t) { l += "  ; \(n)" }
                    lines.append(l)
                }
                if b.instructionCount > maxLines { lines.append("… \(b.instructionCount - maxLines) more") }
                text[b.start] = lines
            }
        }
        return text
    }

    /// A function's CFG with the user's groups (collapsed ones as one node) and colour tags.
    public static func cfg(_ f: FunctionInfo, program p: Program, annotations ann: FunctionGraphAnnotations,
                           includeCode: Bool = true, maxLines: Int = 40) -> ExportGraph {
        let full = CFGAnalysis(f)
        let g = full.collapsing(ann)
        let text = includeCode ? blockText(f, program: p, maxLines: maxLines) : [:]
        let blocks = Dictionary(f.blocks.map { ($0.start, $0) }, uniquingKeysWith: { a, _ in a })
        var nodes: [ExportGraph.Node] = []
        for n in g.nodes {
            if let grp = ann.group(containing: n), grp.collapsed, grp.id == n {
                nodes.append(.init(id: n.hex, label: [grp.title, "\(grp.blocks.count) blocks · \(n.hex)"], kind: "group", address: n,
                                   color: ann.colors[n]?.hexString))
            } else {
                var label = [(n == f.address ? (p.name(at: n) ?? n.hex) : (p.symbol(at: n)?.displayName ?? n.hex)) + ":"]
                label += text[n] ?? []
                if let grp = ann.group(containing: n) { label[0] += "  [\(grp.title)]" }
                nodes.append(.init(id: n.hex, label: label, kind: n == f.address ? "entry" : "block", address: n, color: ann.colors[n]?.hexString))
            }
        }
        var edges: [ExportGraph.Edge] = []
        for n in g.nodes {
            let ss = g.successors[n] ?? []
            // Branch kinds come from the original block when it is not merged.
            let cond = blocks[n]?.successors.count == 2 && ss.count == 2
            for (k, m) in ss.enumerated() {
                let kind = g.backEdges.contains(GraphEdge(n, m)) ? "back" : (cond ? (k == 0 ? "taken" : "fallthrough") : "unconditional")
                edges.append(.init(from: n.hex, to: m.hex, kind: kind))
            }
        }
        // Exception edges: blocks inside a try region → the handler block (docs/exceptions.md).
        let shown = Set(g.nodes)
        for e in p.exceptionEdges(of: f) where shown.contains(e.from) && shown.contains(e.to) {
            edges.append(.init(from: e.from.hex, to: e.to.hex, kind: "exception"))
        }
        return ExportGraph(name: p.name(at: f.address) ?? f.address.hex, nodes: nodes, edges: edges)
    }

    public enum CallDirection: String, Sendable, CaseIterable { case both, callers, callees }

    /// Callers and/or callees of a function to `depth` levels.
    public static func callGraph(root: Address, program p: Program, depth: Int, direction: CallDirection = .both,
                                 maxNodes: Int = 500) -> (graph: ExportGraph, truncated: Bool) {
        var seen: Set<Address> = [root]
        var edges = Set<GraphEdge>()
        var truncated = false
        let sides: [Bool] = switch direction { case .both: [false, true]; case .callers: [false]; case .callees: [true] }
        for down in sides {
            var frontier = [root]
            for _ in 0..<depth where !truncated {
                var next: [Address] = []
                for n in frontier {
                    if down, p.function(at: n)?.kind == .importStub { continue }
                    for m in down ? (p.function(at: n)?.callees ?? []) : p.callers(of: n) where m != n {
                        if !seen.contains(m) {
                            guard seen.count < maxNodes else { truncated = true; continue }
                            seen.insert(m); next.append(m)
                        }
                        edges.insert(down ? GraphEdge(n, m) : GraphEdge(m, n))
                    }
                }
                frontier = next
            }
        }
        let nodes = seen.sorted().map { a -> ExportGraph.Node in
            let f = p.function(at: a)
            return .init(id: a.hex, label: [p.name(at: a) ?? f?.importName ?? a.hex], kind: f?.kind == .importStub ? "import" : (a == root ? "root" : "function"), address: a)
        }
        let es = edges.sorted { ($0.from, $0.to) < ($1.from, $1.to) }.map { ExportGraph.Edge(from: $0.from.hex, to: $0.to.hex, kind: "call") }
        return (ExportGraph(name: "calls of " + (p.name(at: root) ?? root.hex), nodes: nodes, edges: es), truncated)
    }

    public static func proximity(_ g: ProximityGraph, name: String) -> ExportGraph {
        let onPath = Set(g.path)
        let nodes = g.sortedNodes.map { n -> ExportGraph.Node in
            var label = [n.name]
            if let d = n.detail { label.append("\"\(d)\"") }
            return .init(id: n.id.hex, label: label, kind: n.id == g.root ? "root" : n.kind.rawValue, address: n.id,
                         color: onPath.contains(n.id) ? BlockColor.yellow.hexString : nil)
        }
        let edges = g.edges.sorted { ($0.from, $0.to, $0.kind.rawValue) < ($1.from, $1.to, $1.kind.rawValue) }
            .map { ExportGraph.Edge(from: $0.from.hex, to: $0.to.hex, kind: $0.kind.rawValue) }
        return ExportGraph(name: name, nodes: nodes, edges: edges)
    }
}
