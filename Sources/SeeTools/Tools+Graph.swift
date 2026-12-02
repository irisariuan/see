import SeeCore
import SeeAnalysis
import Foundation

enum GraphTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "graph_export", title: "Export graph",
            description: """
            Export a graph as DOT (Graphviz), GML or JSON. kind=cfg: the function's basic blocks with the user's \
            groups (collapsed groups are one node) and colour tags, loop back-edges marked. kind=call_graph: callers \
            and/or callees to `depth`. kind=proximity: everything that references `root` and everything it references \
            (code and data xrefs) to `depth` levels; with `to`, the shortest reference chain between root and `to` is \
            added and highlighted. Pass output_path to write a file instead of returning the text.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "kind": Schema.enumeration("Which graph.", ["cfg", "call_graph", "proximity"]),
                "root": Schema.string("Function (cfg, call_graph) or any address/symbol (proximity). Hex address or name."),
                "depth": Schema.integer("Levels around the root (call_graph, proximity).", min: 1, max: 6, default: 1),
                "format": Schema.enumeration("Output format.", GraphFormat.allCases.map(\.rawValue)),
                "direction": Schema.enumeration("call_graph only.", GraphExporter.CallDirection.allCases.map(\.rawValue)),
                "to": Schema.string("proximity only: find and add a path from root to this address/symbol."),
                "include_code": Schema.boolean("cfg only: put each block's disassembly in its label.", default: true),
                "max_nodes": Schema.integer("Node cap (call_graph).", min: 1, max: 5000, default: 500),
                "output_path": Schema.string("Write the graph to this file and return only its summary."),
            ], required: ["binary_id", "kind", "root"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let root = try args.address("root", in: s)
            let kind = try args.string("kind")
            let depth = try args.int("depth", default: 1, min: 1, max: 6)
            let formatName = args.optionalString("format") ?? "dot"
            guard let format = GraphFormat(rawValue: formatName) else {
                throw .invalidArgument(field: "format", message: "expected one of \(GraphFormat.allCases.map(\.rawValue).joined(separator: ", "))")
            }
            var truncated = false
            var extra: [String: JSONValue] = [:]
            let graph: ExportGraph
            switch kind {
            case "cfg":
                guard let f = p.function(at: root) ?? p.function(containing: root) else { throw .notFound("no function contains \(root.hex)") }
                let ann = GraphAnnotationStore.forProgram(p).annotations(function: f.address)
                graph = GraphExporter.cfg(f, program: p, annotations: ann, includeCode: args.bool("include_code", default: true))
                extra["groups"] = .int(Int64(ann.groups.count))
            case "call_graph":
                let dirName = args.optionalString("direction") ?? "both"
                guard let dir = GraphExporter.CallDirection(rawValue: dirName) else {
                    throw .invalidArgument(field: "direction", message: "expected both, callers or callees")
                }
                let f = p.function(at: root) ?? p.function(containing: root)
                let r = GraphExporter.callGraph(root: f?.address ?? root, program: p, depth: depth, direction: dir,
                                                maxNodes: try args.int("max_nodes", default: 500, min: 1, max: 5000))
                graph = r.graph
                truncated = r.truncated
            case "proximity":
                let source = ProximityGraph.source(p)
                var g = ProximityGraph(root: root, depth: depth, source: source)
                if let to = try args.optionalAddress("to", in: s) {
                    guard let path = g.addPath(from: root, to: to, source: source) else {
                        throw .notFound("no reference path between \(p.label(for: root)) and \(p.label(for: to)) within 10 steps")
                    }
                    extra["path"] = .array(path.map { .string($0.hex) })
                }
                truncated = g.nodes.values.contains { $0.hiddenIncoming + $0.hiddenOutgoing > 0 }
                graph = GraphExporter.proximity(g, name: "proximity of " + p.label(for: g.root))
            default:
                throw .invalidArgument(field: "kind", message: "expected cfg, call_graph or proximity")
            }
            let text = graph.render(format)
            var out: [String: JSONValue] = ["kind": .string(kind), "format": .string(format.rawValue),
                                            "nodes": .int(Int64(graph.nodes.count)), "edges": .int(Int64(graph.edges.count)),
                                            "truncated": .bool(truncated)]
            out.merge(extra) { a, _ in a }
            let summary = "\(kind) graph of \(p.label(for: root)): \(graph.nodes.count) nodes, \(graph.edges.count) edges (\(format.rawValue))"
            if let path = args.optionalString("output_path") {
                let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
                do { try Data(text.utf8).write(to: url, options: .atomic) }
                catch { throw .io("cannot write \(url.path): \(error.localizedDescription)") }
                out["output_path"] = .string(url.path)
                return ToolOutput(.object(out), summary: summary + " → \(url.lastPathComponent)")
            }
            out["text"] = .string(text)
            return ToolOutput(.object(out), summary: summary)
        },
    ]
}
