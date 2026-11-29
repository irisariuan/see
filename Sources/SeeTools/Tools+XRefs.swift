import SeeCore
import SeeAnalysis
import Foundation

enum XRefTools {
    struct XRefDTO: Encodable {
        var from: String; var to: String; var kind: String
        var fromFunction: String?; var fromLabel: String; var toLabel: String
        init(_ r: XRef, _ p: Program) {
            from = r.from.hex; to = r.to.hex; kind = r.kind.rawValue
            fromFunction = p.function(containing: r.from).flatMap { p.name(at: $0.address) }
            fromLabel = p.label(for: r.from); toLabel = p.label(for: r.to)
        }
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "xrefs_to", title: "References to",
            description: "All references to an address or symbol (calls, jumps, reads, writes, address-of), with the referencing function.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address,
                                        "kind": Schema.enumeration("Filter by reference kind.", XRefKind.allCases.map(\.rawValue)),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let a = try args.address(in: s)
            let (off, lim) = try args.page()
            var refs = p.xrefs(to: a)
            // Calls into an import stub also count as references to the import's pointer slot users.
            if let k = args.optionalString("kind") { refs = refs.filter { $0.kind.rawValue == k } }
            let items = refs.map { XRefDTO($0, p) }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "xrefs", extra: ["target": .string(p.label(for: a))])
            return ToolOutput(v, summary: "\(items.count) references to \(p.label(for: a))", nextCursor: next)
        },
        ToolSpec(
            name: "xrefs_from", title: "References from",
            description: "References made by an instruction, or by every instruction of a function when address is a function start.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address,
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let a = try args.address(in: s)
            let (off, lim) = try args.page()
            let refs = p.function(at: a).map { p.xrefs(fromFunction: $0) } ?? p.xrefs(from: a)
            let items = refs.sorted { $0.from < $1.from }.map { XRefDTO($0, p) }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "xrefs")
            return ToolOutput(v, summary: "\(items.count) references from \(p.label(for: a))", nextCursor: next)
        },
        ToolSpec(
            name: "callers", title: "Callers",
            description: "Functions that call (or tail-jump to) a function.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let a = try args.address(in: s)
            let list: [JSONValue] = p.callers(of: a).map { ["address": .string($0.hex), "name": .string(p.name(at: $0) ?? $0.hex)] }
            return ToolOutput(["callers": .array(list)], summary: "\(list.count) callers of \(p.label(for: a))")
        },
        ToolSpec(
            name: "callees", title: "Callees",
            description: "Functions directly called by a function (including import stubs).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let a = try args.address(in: s)
            guard let f = p.function(at: a) ?? p.function(containing: a) else { throw .notFound("no function contains \(a.hex)") }
            let list: [JSONValue] = f.callees.map { ["address": .string($0.hex), "name": .string(p.name(at: $0) ?? $0.hex),
                                                     "is_import": .bool(p.function(at: $0)?.kind == .importStub)] }
            return ToolOutput(["callees": .array(list)], summary: "\(list.count) callees of \(p.label(for: f.address))")
        },
        ToolSpec(
            name: "call_graph", title: "Call graph",
            description: "Call graph around a function to a bounded depth, as nodes and edges. direction=callees walks down, callers walks up.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address,
                                        "direction": Schema.enumeration("Walk direction.", ["callees", "callers"]),
                                        "depth": Schema.integer("Maximum depth.", min: 1, max: 6, default: 2),
                                        "max_nodes": Schema.integer("Node cap.", min: 1, max: 2000, default: 200)], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let root = try args.address(in: s)
            let down = (args.optionalString("direction") ?? "callees") == "callees"
            let depth = try args.int("depth", default: 2, min: 1, max: 6)
            let maxNodes = try args.int("max_nodes", default: 200, min: 1, max: 2000)
            var seen: Set<Address> = [root]
            var edges: [JSONValue] = []
            var frontier = [root]
            var truncated = false
            for _ in 0..<depth {
                var next: [Address] = []
                for n in frontier {
                    let neigh = down ? (p.function(at: n)?.callees ?? []) : p.callers(of: n)
                    for m in neigh {
                        edges.append(["from": .string((down ? n : m).hex), "to": .string((down ? m : n).hex)])
                        if seen.insert(m).inserted { next.append(m) }
                        if seen.count >= maxNodes { truncated = true; break }
                    }
                    if truncated { break }
                }
                frontier = next
                if truncated { break }
            }
            let nodes: [JSONValue] = seen.sorted().map { ["address": .string($0.hex), "name": .string(p.name(at: $0) ?? $0.hex)] }
            return ToolOutput(["nodes": .array(nodes), "edges": .array(edges), "truncated": .bool(truncated)],
                              summary: "\(nodes.count) nodes, \(edges.count) edges")
        },
        ToolSpec(
            name: "call_path", title: "Call path",
            description: "Shortest call chain from one function to another (breadth-first over the call graph).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "from": Schema.address, "to": Schema.address,
                                        "max_depth": Schema.integer("Search depth.", min: 1, max: 20, default: 10)], required: ["binary_id", "from", "to"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let from = try args.address("from", in: s), to = try args.address("to", in: s)
            let maxDepth = try args.int("max_depth", default: 10, min: 1, max: 20)
            var parent: [Address: Address] = [from: from]
            var frontier = [from]
            var found = from == to
            var depth = 0
            while !found, !frontier.isEmpty, depth < maxDepth {
                depth += 1
                var next: [Address] = []
                for n in frontier {
                    for m in p.function(at: n)?.callees ?? [] where parent[m] == nil {
                        parent[m] = n
                        if m == to { found = true; break }
                        next.append(m)
                    }
                    if found { break }
                }
                frontier = next
            }
            guard found else { throw .notFound("no call path from \(p.label(for: from)) to \(p.label(for: to)) within depth \(maxDepth)") }
            var path = [to]
            while let last = path.last, last != from, let pa = parent[last] { path.append(pa) }
            let list: [JSONValue] = path.reversed().map { ["address": .string($0.hex), "name": .string(p.name(at: $0) ?? $0.hex)] }
            return ToolOutput(["path": .array(list)], summary: list.compactMap { $0["name"]?.stringValue }.joined(separator: " → "))
        },
    ]
}
