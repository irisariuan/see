import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeTools
@testable import SeeUI

/// Graph views: CFG groups and colours (model, undo, persistence), CFG analysis, the proximity
/// browser model, DOT/GML/SVG/PDF exporters and the `graph_export` tool.
@Suite(.serialized) struct GraphUXTests {
    // A loop with a diamond inside:
    //   1 → 2;  2 → 3 | 4;  3 → 5;  4 → 5;  5 → 2 (back) | 6
    private let loop: [Address: [Address]] = [1: [2], 2: [3, 4], 3: [5], 4: [5], 5: [2, 6], 6: []]

    private func function(_ succ: [Address: [Address]], entry: Address = 1) -> FunctionInfo {
        let blocks = succ.keys.sorted().map { BasicBlock(start: $0, lengths: [1], successors: succ[$0] ?? []) }
        return FunctionInfo(address: entry, kind: .normal, blocks: blocks, callees: [], isNoReturn: false, hasIndirectJumps: false, importName: nil)
    }

    // MARK: Grouping model

    @Test func groupsMoveBlocksAndCollapse() {
        var a = FunctionGraphAnnotations()
        let empty = a.addGroup(title: "none", blocks: [])
        #expect(!empty)
        let added = a.addGroup(title: " body ", blocks: [4, 3])
        #expect(added)
        #expect(a.groups.count == 1 && a.groups[0].id == 3 && a.groups[0].title == "body" && a.groups[0].blocks == [3, 4])
        #expect(a.representative(of: 4) == 3 && a.representative(of: 5) == 5)
        // A block joins a new group and leaves its old one; an emptied group disappears.
        a.addGroup(title: "tail", blocks: [4, 5])
        #expect(a.group(containing: 4)?.title == "tail")
        #expect(a.group(containing: 3)?.blocks == [3])
        a.addGroup(title: "x", blocks: [3])
        #expect(a.groups.map(\.title) == ["x", "tail"])
        // Expanded groups do not merge nodes.
        a.setCollapsed(4, false)
        #expect(a.representative(of: 5) == 5)
        a.rename(4, to: "renamed")
        #expect(a.group(containing: 5)?.title == "renamed")
        a.removeGroup(4)
        #expect(a.group(containing: 5) == nil)
        #expect(!a.isEmpty)  // group "x" remains
    }

    // MARK: CFG analysis

    @Test func backEdgesAndPaths() {
        let g = CFGAnalysis(entry: 1, successors: loop)
        #expect(g.backEdges == [GraphEdge(5, 2)])
        #expect(g.reachable(from: 3) == [3, 5, 2, 4, 6])
        #expect(g.reaching(4) == [4, 2, 1, 5, 3])
        #expect(g.pathEdges(from: 6).isEmpty)
        #expect(g.pathEdges(to: 1).isEmpty)
        #expect(g.pathEdges(from: 1, to: 3).contains(GraphEdge(2, 3)))
        #expect(!g.pathEdges(from: 4, to: 3).contains(GraphEdge(5, 6)))
        // Successors outside the function are dropped; duplicates merge.
        let h = CFGAnalysis(entry: 1, successors: [1: [2, 2, 99], 2: []])
        #expect(h.successors[1] == [2])
    }

    @Test func deepChainDoesNotOverflow() {
        var succ: [Address: [Address]] = [:]
        for i in 0..<50_000 { succ[Address(i)] = [Address(i + 1)] }
        succ[50_000] = [0]
        let g = CFGAnalysis(entry: 0, successors: succ)
        #expect(g.backEdges == [GraphEdge(50_000, 0)])
    }

    @Test func collapsingMergesGroupNodes() {
        var a = FunctionGraphAnnotations()
        a.addGroup(title: "diamond", blocks: [3, 4, 5])
        let g = CFGAnalysis(entry: 1, successors: loop).collapsing(a)
        #expect(g.nodes == [1, 2, 3, 6])
        #expect(g.successors[2] == [3])
        #expect(Set(g.successors[3] ?? []) == [2, 6])
        #expect(g.backEdges == [GraphEdge(3, 2)])
        // Collapsing the entry's group renames the entry.
        var e = FunctionGraphAnnotations()
        e.addGroup(title: "head", blocks: [1, 2])
        #expect(CFGAnalysis(entry: 1, successors: loop).collapsing(e).entry == 1)
        // Layout follows: one node for the group, text replaced by the title.
        let layout = GraphLayout.layout(function: function(loop), text: [:], annotations: a, charWidth: 7, lineHeight: 15)
        #expect(layout.nodes.count == 4)
        #expect(layout.node(3)?.group?.title == "diamond")
        #expect(layout.edges.contains { $0.from == 3 && $0.to == 2 && $0.kind == .back })
        a.setCollapsed(3, false)
        let open = GraphLayout.layout(function: function(loop), text: [:], annotations: a, charWidth: 7, lineHeight: 15)
        #expect(open.nodes.count == 6)
        #expect(open.groupFrames.count == 1)
        #expect(open.groupFrames[0].rect.contains(open.node(4)!.frame))
    }

    // MARK: Undo and persistence

    @Test func annotationsAreUndoableAndPersist() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-graph-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let f = Address(0x1_0000_4000)
        do {
            let ws = Workspace(projectsDirectory: dir)
            let s = try ws.open(path: "/bin/ls", analyze: false)
            let store = GraphAnnotationStore.forProgram(s.program)
            store.update(function: f) { $0.addGroup(title: "setup", blocks: [f, f + 8]) }
            store.update(function: f) { $0.colors[f + 8] = .red }
            #expect(store.annotations(function: f).colors[f + 8] == .red)
            s.program.undo()
            #expect(store.annotations(function: f).colors.isEmpty)
            #expect(store.annotations(function: f).groups.count == 1)
            s.program.redo()
            #expect(store.annotations(function: f).colors[f + 8] == .red)
            store.update(function: f) { $0.setCollapsed(f, false) }
            try ws.close(s.id)
        }
        let ws = Workspace(projectsDirectory: dir)
        let s = try ws.open(path: "/bin/ls", analyze: false)
        let store = GraphAnnotationStore.forProgram(s.program)
        let a = store.annotations(function: f)
        #expect(a.groups == [BlockGroup(title: "setup", blocks: [f, f + 8], collapsed: false)])
        #expect(a.colors == [f + 8: .red])
        // The restored history undoes graph edits too.
        s.program.undo()
        #expect(store.annotations(function: f).groups.first?.collapsed == true)
        s.program.undo(); s.program.undo()
        #expect(store.annotations(function: f).isEmpty)
        try ws.close(s.id)
    }

    @Test func annotationJSONRoundTrips() {
        var a = FunctionGraphAnnotations()
        a.addGroup(title: "g \"q\"", blocks: [0x10, 0x20])
        a.colors[0x20] = .purple
        let json = GraphAnnotationStore.encode([0x10: a])
        #expect(json.contains("\"0x10\""))
        #expect(GraphAnnotationStore.decode(json) == [0x10: a])
        #expect(GraphAnnotationStore.decode("not json").isEmpty)
    }

    // MARK: Proximity

    /// Synthetic program: functions 1…4, a string 0x100 read by 2 and 3, a global 0x200 written by 4.
    private func proximitySource() -> ProximityGraph.Source {
        let out: [Address: [(Address, XRefKind)]] = [1: [(2, .call), (3, .call)], 2: [(0x100, .read), (4, .call)],
                                                     3: [(0x100, .read)], 4: [(0x200, .write)]]
        var inc: [Address: [(Address, XRefKind)]] = [:]
        for (a, list) in out.sorted(by: { $0.key < $1.key }) { for (b, k) in list { inc[b, default: []].append((a, k)) } }
        let incoming = inc
        return ProximityGraph.Source(
            incoming: { incoming[$0] ?? [] }, outgoing: { out[$0] ?? [] },
            describe: { a in a == 0x100 ? (.string, "s_hello", "hello") : a == 0x200 ? (.data, "g_flag", nil) : (.function, "f\(a)", nil) },
            entity: { $0 >= 0x1000 ? $0 >> 12 : $0 })  // "instructions" 0x2000… fold into function 2…
    }

    @Test func proximityExpandsBothWaysAndCollapses() {
        let src = proximitySource()
        var g = ProximityGraph(root: 0x100, source: src)
        #expect(Set(g.nodes.keys) == [0x100, 2, 3])
        #expect(g.nodes[2]?.column == -1 && g.nodes[0x100]?.detail == "hello")
        #expect(g.edges.contains(.init(from: 2, to: 0x100, kind: .read)))
        let n = g.expand(2, .incoming, source: src)
        #expect(n == 1)
        #expect(g.nodes[1]?.column == -2)
        // 1 → 3 is added as an edge between nodes already shown.
        g.expand(1, .outgoing, source: src)
        #expect(g.edges.contains(.init(from: 1, to: 3, kind: .call)))
        g.expand(2, .outgoing, source: src)
        #expect(g.nodes[4]?.column == 0)
        g.collapse(2, .outgoing)
        #expect(g.nodes[4] == nil && g.nodes[0x100] != nil)  // the root stays
        g.collapse(2, .incoming)
        #expect(g.nodes[1] == nil, "1 only hung off 2's expansion and its own")
        // The root entity comes from an instruction address.
        #expect(ProximityGraph(root: 0x2004, depth: 0, source: src).root == 2)
        // Caps record the hidden count.
        let capped = ProximityGraph(root: 1, depth: 1, limit: 1, source: src)
        #expect(capped.nodes[1]?.hiddenOutgoing == 1)
    }

    @Test func proximityKnowsWhichSidesHaveNeighbours() {
        let g = ProximityGraph(root: 2, depth: 1, source: proximitySource())
        // 1 is called by nothing; the string and the global reference nothing.
        #expect(g.nodes[1]?.hasIncoming == false && g.nodes[1]?.hasOutgoing == true)
        #expect(g.nodes[0x100]?.hasIncoming == true && g.nodes[0x100]?.hasOutgoing == false)
        #expect(g.nodes[2]?.hasIncoming == true && g.nodes[2]?.hasOutgoing == true)
    }

    @Test func proximityPathsUseCallPathSearch() {
        let src = proximitySource()
        var g = ProximityGraph(root: 1, depth: 0, source: src)
        let p = g.addPath(from: 1, to: 0x200, source: src)
        #expect(p == [1, 2, 4, 0x200])
        #expect(g.nodes[0x200]?.column == 3)
        #expect(g.edges.contains(.init(from: 4, to: 0x200, kind: .write)))
        // Reverse direction is found too.
        var h = ProximityGraph(root: 0x200, depth: 0, source: src)
        let back = h.addPath(from: 0x200, to: 1, source: src)
        #expect(back == [1, 2, 4, 0x200])
        let none = h.addPath(from: 0x100, to: 0x200, source: src)
        #expect(none == nil)
        #expect(GraphSearch.shortestPath(from: 5, to: 5, maxDepth: 1) { _ in [] } == [5])
    }

    // MARK: Exporters

    private var sample: ExportGraph {
        ExportGraph(name: "f \"x\"", nodes: [
            .init(id: "0x1", label: ["main:", "0x1  mov x0, \"a\\b\""], kind: "entry", address: 1, color: "#ff0000"),
            .init(id: "0x2", label: ["é & <b>"], kind: "block", address: 2),
        ], edges: [.init(from: "0x1", to: "0x2", kind: "taken"), .init(from: "0x2", to: "0x1", kind: "back")])
    }

    @Test func dotExport() {
        let d = sample.dot()
        #expect(d.hasPrefix("digraph \"f \\\"x\\\"\" {"))
        #expect(d.contains("\"0x1\" [label=\"main:\\l0x1  mov x0, \\\"a\\\\b\\\"\\l\", style=filled, fillcolor=\"#ff0000\"];"))
        #expect(d.contains("\"0x1\" -> \"0x2\" [color=\"#2e9e44\"];"))
        #expect(d.contains("\"0x2\" -> \"0x1\" [color=\"#e8871e\", style=bold, label=\"loop\"];"))
        #expect(d.hasSuffix("}\n"))
    }

    @Test func gmlExport() {
        let g = sample.gml()
        #expect(g.hasPrefix("graph [\n  directed 1\n"))
        #expect(g.contains("label \"&#233; &amp; <b>\""))
        #expect(g.contains("&quot;a\\b&quot;"))
        #expect(g.contains("    source 0\n    target 1\n    label \"taken\""))
        #expect(g.contains("graphics [ fill \"#ff0000\" ]"))
        #expect(g.components(separatedBy: "node [").count == 3)
        let j = sample.json()
        #expect(j["nodes"]?.arrayValue?.count == 2 && j["edges"]?.arrayValue?.first?["kind"] == "taken")
    }

    @Test func imageExports() {
        var a = FunctionGraphAnnotations()
        a.colors[3] = .green
        let layout = GraphLayout.layout(function: function(loop), text: [3: ["x < y && \"q\""]], annotations: a, charWidth: 7, lineHeight: 15)
        let scene = layout.scene(highlight: CFGAnalysis(entry: 1, successors: loop).pathEdges(from: 5))
        #expect(scene.boxes.count == 6 && scene.edges.count == 7)
        #expect(scene.edges.filter(\.dashed).count == 1 && scene.edges.contains { $0.label == "loop" })
        #expect(scene.edges.contains { $0.color.a < 1 }, "edges off the highlighted paths are dimmed")
        let svg = scene.svg()
        #expect(svg.hasPrefix("<?xml"))
        #expect(svg.contains("x &lt; y &amp;&amp; &quot;q&quot;"))
        #expect(svg.contains(BlockColor.green.hexString))
        #expect(svg.hasSuffix("</svg>\n"))
        let pdf = scene.pdf()
        #expect(pdf.count > 500)
        #expect(String(decoding: pdf.prefix(5), as: UTF8.self) == "%PDF-")
        // The CFG graph form keeps kinds and colours.
        let eg = layout.exportGraph()
        #expect(eg.edges.contains { $0.kind == "back" } && eg.nodes.contains { $0.color == BlockColor.green.hexString })
    }

    // MARK: Tool

    @Test func graphExportTool() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-graph-tool-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await r.call("open_binary", arguments: ["path": "/bin/ls", "wait_seconds": 60])
        let id = JSONValue.string(try #require(open.structured["binary_id"]?.stringValue))

        let cfg = try await r.call("graph_export", arguments: ["binary_id": id, "kind": "cfg", "root": "main", "format": "dot"])
        #expect(cfg.structured["text"]?.stringValue?.hasPrefix("digraph") == true)
        #expect((cfg.structured["nodes"]?.intValue ?? 0) > 1)

        let calls = try await r.call("graph_export", arguments: ["binary_id": id, "kind": "call_graph", "root": "main", "depth": 2,
                                                              "direction": "callees", "format": "gml"])
        #expect(calls.structured["text"]?.stringValue?.hasPrefix("graph [") == true)

        let out = dir.appendingPathComponent("prox.json").path
        let prox = try await r.call("graph_export", arguments: ["binary_id": id, "kind": "proximity", "root": "main",
                                                             "format": "json", "output_path": .string(out)])
        #expect(prox.structured["text"] == nil)
        let written = try JSONValue.parse(String(contentsOfFile: out, encoding: .utf8))
        #expect((written["nodes"]?.arrayValue?.count ?? 0) > 1)

        await #expect(throws: SeeError.self) {
            _ = try await r.call("graph_export", arguments: ["binary_id": id, "kind": "tree", "root": "main"])
        }
        // call_path still works on the shared search.
        let callees = try await r.call("callees", arguments: ["binary_id": id, "address": "main"])
        if let first = callees.structured["callees"]?.arrayValue?.first?["address"] {
            let path = try await r.call("call_path", arguments: ["binary_id": id, "from": "main", "to": first])
            #expect(path.structured["path"]?.arrayValue?.count == 2)
        }
    }
}
