import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeTools

/// What a graph pane last drew: its DOT/GML graph and its picture.
struct GraphExportSnapshot: Sendable {
    var name: String
    var graph: ExportGraph
    var scene: GraphScene
}

/// File ▸ Export Graph… formats.
enum GraphExportFormat: String, CaseIterable, Identifiable {
    case dot, gml, json, svg, pdf
    var id: String { rawValue }
    var title: String {
        switch self {
        case .dot: "DOT (Graphviz)"; case .gml: "GML"; case .json: "JSON"
        case .svg: "SVG Image"; case .pdf: "PDF Image"
        }
    }
    var fileExtension: String { self == .dot ? "gv" : rawValue }
    var contentType: UTType {
        switch self {
        case .svg: .svg
        case .pdf: .pdf
        case .json: .json
        default: UTType(filenameExtension: fileExtension) ?? .plainText
        }
    }

    func data(_ s: GraphExportSnapshot) -> Data {
        switch self {
        case .dot: Data(s.graph.render(.dot).utf8)
        case .gml: Data(s.graph.render(.gml).utf8)
        case .json: Data(s.graph.render(.json).utf8)
        case .svg: Data(s.scene.svg().utf8)
        case .pdf: s.scene.pdf()
        }
    }
}

extension CallGraphLayout {
    /// The call graph as drawn (for SVG/PDF export).
    func scene(_ g: CallGraph) -> GraphScene {
        var s = GraphScene(size: size)
        s.padding = 8
        for e in g.edges {
            guard let a = frames[e.from], let b = frames[e.to] else { continue }
            let isMore: Bool = if case .more = e.to { true } else if case .more = e.from { true } else { false }
            if a.maxX <= b.minX {
                let p0 = CGPoint(x: a.maxX, y: a.midY), p3 = CGPoint(x: b.minX, y: b.midY)
                let dx = max(24, (p3.x - p0.x) / 2)
                s.edges.append(.init(start: p0, c1: CGPoint(x: p0.x + dx, y: p0.y), c2: CGPoint(x: p3.x - dx, y: p3.y), end: p3,
                                     color: isMore ? .secondary : .accent, width: 1.4, dashed: isMore, arrowDirection: CGVector(dx: 1, dy: 0),
                                     fromKey: GraphChain.key(e.from), toKey: GraphChain.key(e.to)))
            } else {
                let p0 = CGPoint(x: a.midX, y: a.minY), p3 = CGPoint(x: b.midX, y: b.minY)
                let top = min(a.minY, b.minY) - 28
                s.edges.append(.init(start: p0, c1: CGPoint(x: p0.x, y: top), c2: CGPoint(x: p3.x, y: top), end: p3,
                                     color: .back, width: 1.4, arrowDirection: CGVector(dx: 0, dy: 1),
                                     fromKey: GraphChain.key(e.from), toKey: GraphChain.key(e.to)))
            }
        }
        for n in g.nodes {
            guard let f = frames[n.id] else { continue }
            var box = GraphScene.Box(frame: f, lines: [n.name], titled: n.address == g.root)
            box.dashed = n.isMore || n.isImport
            if n.address == g.root { box.stroke = .accent; box.strokeWidth = 2 }
            s.boxes.append(box)
        }
        return s
    }
}

extension CallGraph {
    func exportGraph() -> ExportGraph {
        func id(_ n: NodeID) -> String {
            switch n {
            case .function(let a): a.hex
            case .more(let p, let side): "more_\(p.hex)_\(side == .caller ? "callers" : "callees")"
            }
        }
        let nodes = nodes.map { n in
            ExportGraph.Node(id: id(n.id), label: [n.name], kind: n.isMore ? "more" : (n.isImport ? "import" : (n.address == root ? "root" : "function")),
                             address: n.address)
        }
        return ExportGraph(name: "calls of " + (node(.function(root))?.name ?? root.hex), nodes: nodes,
                           edges: edges.map { ExportGraph.Edge(from: id($0.from), to: id($0.to), kind: "call") })
    }
}

extension DocumentModel {
    /// The graph File ▸ Export Graph… writes: the focused pane's when it is a graph, else the
    /// most relevant one on screen.
    var exportableGraph: GraphExportSnapshot? {
        let shown = Set(activeLayout.root.leaves.map(\.kind))
        for kind in [mode, .graph, .callGraph, .proximity] where shown.contains(kind) {
            if let s = graphExports[kind] { return s }
        }
        return nil
    }

    /// File ▸ Export Graph…: DOT, GML or JSON of the graph, or an SVG/PDF image of the view.
    func exportGraph() {
        guard let snapshot = exportableGraph else {
            presentError("No Graph to Export", "Open a Graph, Call Graph or Proximity pane first.")
            return
        }
        let panel = NSSavePanel()
        panel.canCreateDirectories = true
        panel.message = "Export \(snapshot.name): \(snapshot.graph.nodes.count) nodes, \(snapshot.graph.edges.count) edges."
        let popup = NSPopUpButton(frame: .zero, pullsDown: false)
        let saved = GraphExportFormat(rawValue: UserDefaults.standard.string(forKey: "graph.exportFormat") ?? "") ?? .dot
        for f in GraphExportFormat.allCases { popup.addItem(withTitle: f.title) }
        popup.selectItem(at: GraphExportFormat.allCases.firstIndex(of: saved) ?? 0)
        let label = NSTextField(labelWithString: "Format:")
        let stack = NSStackView(views: [label, popup])
        stack.edgeInsets = NSEdgeInsets(top: 8, left: 8, bottom: 8, right: 8)
        panel.accessoryView = stack
        let base = snapshot.name.replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: ":", with: "_")
        func apply(_ f: GraphExportFormat) {
            panel.allowedContentTypes = [f.contentType]
            panel.nameFieldStringValue = (base.isEmpty ? "graph" : base) + "." + f.fileExtension
        }
        apply(saved)
        let target = PopupTarget { i in apply(GraphExportFormat.allCases[i]) }
        popup.target = target
        popup.action = #selector(PopupTarget.changed(_:))
        guard panel.runModal() == .OK, let url = panel.url else { return }
        _ = target
        let format = GraphExportFormat.allCases[max(0, popup.indexOfSelectedItem)]
        UserDefaults.standard.set(format.rawValue, forKey: "graph.exportFormat")
        do {
            try format.data(snapshot).write(to: url, options: .atomic)
            log("Exported \(snapshot.name) as \(format.title) to \(url.lastPathComponent)")
        } catch {
            presentError("Could Not Export Graph", error.localizedDescription)
        }
    }
}

private final class PopupTarget: NSObject {
    let onChange: (Int) -> Void
    init(_ onChange: @escaping (Int) -> Void) { self.onChange = onChange }
    @objc func changed(_ sender: NSPopUpButton) { onChange(sender.indexOfSelectedItem) }
}
