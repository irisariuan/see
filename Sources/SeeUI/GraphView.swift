import SwiftUI
import SeeCore
import SeeSleigh
import SeeAnalysis

/// Layered control-flow graph (Sugiyama-style: back-edge removal, longest-path layering,
/// barycentre ordering). Layout runs off the main actor; drawing uses Canvas for edges and
/// lightweight block views.
struct GraphLayout: Sendable {
    struct Node: Sendable, Identifiable {
        var id: Address
        var lines: [String]
        var frame: CGRect
        var isEntry: Bool
    }
    struct Edge: Sendable {
        enum Kind: Sendable { case taken, fallthroughEdge, unconditional, back }
        var from: Address
        var to: Address
        var kind: Kind
    }
    var nodes: [Node]
    var edges: [Edge]
    var size: CGSize

    nonisolated static func build(_ f: FunctionInfo, program p: Program, charWidth: CGFloat, lineHeight: CGFloat) -> GraphLayout {
        let blocks = f.blocks.sorted { $0.start < $1.start }
        let ids = Set(blocks.map(\.start))
        var succ: [Address: [Address]] = [:]
        for b in blocks { succ[b.start] = b.successors.filter { ids.contains($0) } }

        // DFS to classify back edges.
        var state: [Address: Int] = [:] // 1 = on stack, 2 = done
        var back = Set<[Address]>()
        var order: [Address] = []
        func dfs(_ n: Address) {
            state[n] = 1
            for m in succ[n] ?? [] {
                if state[m] == 1 { back.insert([n, m]) } else if state[m] == nil { dfs(m) }
            }
            state[n] = 2
            order.append(n)
        }
        dfs(f.address)
        for b in blocks where state[b.start] == nil { dfs(b.start) }
        let topo = order.reversed()

        // Longest-path layering on the DAG.
        var layer: [Address: Int] = [:]
        for n in topo {
            let l = layer[n] ?? 0
            layer[n] = l
            for m in succ[n] ?? [] where !back.contains([n, m]) { layer[m] = max(layer[m] ?? 0, l + 1) }
        }
        let maxLayer = layer.values.max() ?? 0
        var layers = [[Address]](repeating: [], count: maxLayer + 1)
        for n in topo { layers[layer[n] ?? 0].append(n) }

        // Barycentre ordering (two downward sweeps).
        var preds: [Address: [Address]] = [:]
        for (n, ms) in succ { for m in ms where !back.contains([n, m]) { preds[m, default: []].append(n) } }
        for _ in 0..<2 {
            for i in 1..<max(1, layers.count) {
                let pos = Dictionary(uniqueKeysWithValues: layers[i - 1].enumerated().map { ($1, Double($0)) })
                layers[i].sort { a, b in
                    let pa = (preds[a] ?? []).compactMap { pos[$0] }, pb = (preds[b] ?? []).compactMap { pos[$0] }
                    let ba = pa.isEmpty ? 1e9 : pa.reduce(0, +) / Double(pa.count)
                    let bb = pb.isEmpty ? 1e9 : pb.reduce(0, +) / Double(pb.count)
                    return ba < bb
                }
            }
        }

        // Node text and sizes.
        let maxLines = 40
        var text: [Address: [String]] = [:]
        _ = try? p.engines.withEngine { e in
            for b in blocks {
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
        let hGap: CGFloat = 40, vGap: CGFloat = 56, pad: CGFloat = 10
        var nodes: [Address: Node] = [:]
        var y: CGFloat = 20
        var layerWidths: [CGFloat] = []
        var sizes: [Address: CGSize] = [:]
        for n in ids {
            let lines = text[n] ?? []
            let w = min(560, CGFloat(lines.map(\.count).max() ?? 10) * charWidth + pad * 2)
            sizes[n] = CGSize(width: max(140, w), height: CGFloat(lines.count) * lineHeight + pad * 2)
        }
        for l in layers { layerWidths.append(l.reduce(0) { $0 + (sizes[$1]?.width ?? 0) } + hGap * CGFloat(max(0, l.count - 1))) }
        let totalWidth = (layerWidths.max() ?? 400) + 40
        for (i, l) in layers.enumerated() {
            var x = (totalWidth - layerWidths[i]) / 2
            let h = l.map { sizes[$0]?.height ?? 0 }.max() ?? 0
            for n in l {
                let s = sizes[n] ?? .zero
                nodes[n] = Node(id: n, lines: text[n] ?? [], frame: CGRect(x: x, y: y, width: s.width, height: s.height), isEntry: n == f.address)
                x += s.width + hGap
            }
            y += h + vGap
        }
        var edges: [Edge] = []
        for b in blocks {
            let ss = succ[b.start] ?? []
            let isCond = b.successors.count == 2
            for (k, m) in ss.enumerated() {
                let kind: Edge.Kind = back.contains([b.start, m]) ? .back : (isCond ? (k == 0 ? .taken : .fallthroughEdge) : .unconditional)
                edges.append(Edge(from: b.start, to: m, kind: kind))
            }
        }
        return GraphLayout(nodes: Array(nodes.values), edges: edges, size: CGSize(width: totalWidth, height: y + 20))
    }
}

struct GraphView: View {
    @Bindable var model: DocumentModel
    @State private var layout: GraphLayout?
    @State private var layoutFor: Address?
    @State private var zoom: CGFloat = 1
    @GestureState private var pinch: CGFloat = 1

    /// Re-lay out when the function or the code font changes.
    private struct LayoutKey: Hashable { var function: Address; var appearance: Int }

    var body: some View {
        Group {
            if let f = model.observedFunction, f.kind == .normal {
                if let layout, layoutFor == f.address {
                    ScrollView([.horizontal, .vertical]) {
                        canvas(layout).scaleEffect(zoom * pinch, anchor: .topLeading)
                            .frame(width: layout.size.width * zoom * pinch, height: layout.size.height * zoom * pinch, alignment: .topLeading)
                    }
                    .gesture(MagnifyGesture().updating($pinch) { v, s, _ in s = v.magnification }.onEnded { zoom = max(0.2, min(3, zoom * $0.magnification)) })
                    .overlay(alignment: .bottomTrailing) { zoomControls }
                } else {
                    ProgressView("Laying out \(f.blocks.count) blocks…")
                        .task(id: LayoutKey(function: f.address, appearance: CodeAppearance.shared.revision)) { await computeLayout(f) }
                }
            } else {
                ContentUnavailableView("No Graph", systemImage: "point.3.connected.trianglepath.dotted", description: Text("Select an address inside a function."))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onChange(of: model.annotationRevision) { layoutFor = nil }
    }

    private var zoomControls: some View {
        GlassEffectContainer(spacing: 6) {
            HStack(spacing: 6) {
                Button("Zoom Out", systemImage: "minus.magnifyingglass") { zoom = max(0.2, zoom / 1.25) }
                Button("Actual Size", systemImage: "1.magnifyingglass") { zoom = 1 }
                Button("Zoom In", systemImage: "plus.magnifyingglass") { zoom = min(3, zoom * 1.25) }
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.glass)
        }
        .padding(12)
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
    }

    private func canvas(_ g: GraphLayout) -> some View {
        let frames = Dictionary(uniqueKeysWithValues: g.nodes.map { ($0.id, $0.frame) })
        return ZStack(alignment: .topLeading) {
            Canvas { ctx, _ in
                for e in g.edges {
                    guard let a = frames[e.from], let b = frames[e.to] else { continue }
                    var path = Path()
                    let start = CGPoint(x: a.midX, y: a.maxY)
                    let end = CGPoint(x: b.midX, y: b.minY)
                    path.move(to: start)
                    if e.kind == .back {
                        let side = max(a.maxX, b.maxX) + 30
                        path.addCurve(to: end, control1: CGPoint(x: side, y: start.y + 40), control2: CGPoint(x: side, y: end.y - 40))
                    } else {
                        let dy = max(30, (end.y - start.y) / 2)
                        path.addCurve(to: end, control1: CGPoint(x: start.x, y: start.y + dy), control2: CGPoint(x: end.x, y: end.y - dy))
                    }
                    let color: Color = switch e.kind {
                    case .taken: .green
                    case .fallthroughEdge: .red
                    case .unconditional: .blue
                    case .back: .orange
                    }
                    ctx.stroke(path, with: .color(color.opacity(0.85)), lineWidth: 1.5)
                    var arrow = Path()
                    arrow.move(to: end)
                    arrow.addLine(to: CGPoint(x: end.x - 4, y: end.y - 8))
                    arrow.addLine(to: CGPoint(x: end.x + 4, y: end.y - 8))
                    arrow.closeSubpath()
                    ctx.fill(arrow, with: .color(color))
                }
            }
            .frame(width: g.size.width, height: g.size.height)
            ForEach(g.nodes) { n in
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(n.lines.enumerated()), id: \.offset) { i, l in
                        Text(l).font(Theme.codeFont).foregroundStyle(i == 0 && l.hasSuffix(":") ? Color.accentColor : .primary)
                            .lineLimit(1)
                    }
                }
                .padding(10)
                .frame(width: n.frame.width, height: n.frame.height, alignment: .topLeading)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color(nsColor: .controlBackgroundColor)))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color(nsColor: .separatorColor), lineWidth: 1))
                .contentShape(Rectangle())  // before `.offset`: after it, the hit area stays at the origin
                .peekOnForceClick(model: model, address: n.id)
                .offset(x: n.frame.minX, y: n.frame.minY)
                // One gesture, not `onTapGesture` + `onTapGesture(count: 2)`: the pair makes SwiftUI
                // hold every single click for the double-click interval before it fires.
                .onTapGesture {
                    if ForceClick.justFired { return }
                    if NSApp.currentEvent?.clickCount ?? 1 >= 2 {
                        model.mode = .listing
                        model.go(to: n.id)
                    } else {
                        model.go(to: n.id, origin: .history)
                    }
                }
            }
            GraphSelectionRing(model: model, frames: frames)
        }
        .frame(width: g.size.width, height: g.size.height, alignment: .topLeading)
    }
}

/// The selected block's outline, on top of the nodes. Only this view reads `model.selection`, so
/// moving the caret inside the function redraws one rectangle instead of rebuilding every node.
private struct GraphSelectionRing: View {
    var model: DocumentModel
    var frames: [Address: CGRect]

    var body: some View {
        let blocks = model.observedFunction?.blocks ?? []
        if let sel = model.selection,
           let frame = blocks.first(where: { $0.start <= sel && sel < $0.end && frames[$0.start] != nil }).flatMap({ frames[$0.start] }) {
            RoundedRectangle(cornerRadius: 8).strokeBorder(Color.accentColor, lineWidth: 2)
                .frame(width: frame.width, height: frame.height)
                .offset(x: frame.minX, y: frame.minY)
                .allowsHitTesting(false)
        }
    }
}
