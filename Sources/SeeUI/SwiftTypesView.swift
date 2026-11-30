import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTools

/// Swift type navigator: a filterable tree of the image's Swift types (from the `__swift5_*`
/// reflection metadata) with fields / cases, vtable methods and conformances as children.
/// Selecting a row with an address navigates the document there.
///
/// Parsing the metadata and building the filtered tree run off the main actor (debounced while
/// typing, latest wins); the view only shows the last finished tree.
struct SwiftTypesView: View {
    let model: DocumentModel

    @State private var filter = ""
    @State private var kind: SwiftContextKind?
    @State private var meta: SwiftMetadata?
    @State private var tree: Tree?
    @State private var selection: Node.ID?
    @State private var currentTypeMessage: String?
    @State private var job = LatestTask()

    init(model: DocumentModel) { self.model = model }

    nonisolated struct Node: Identifiable, Hashable, Sendable {
        var id: String
        var title: String
        var detail: String
        var symbol: String
        var address: Address?
        var children: [Node]?
    }

    /// A built tree plus an id → address index for selection.
    nonisolated struct Tree: Sendable {
        var nodes: [Node]
        var addresses: [String: Address]
    }

    private struct TreeRequest: Equatable {
        var loaded: Bool
        var filter: String
        var kind: SwiftContextKind?
        var revision: Int
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                TextField("Filter types", text: $filter).textFieldStyle(.roundedBorder)
                Picker("Kind", selection: $kind) {
                    Text("All").tag(SwiftContextKind?.none)
                    ForEach([SwiftContextKind.class, .struct, .enum, .protocol], id: \.self) { k in
                        Text(k.rawValue.capitalized).tag(SwiftContextKind?.some(k))
                    }
                }
                .labelsHidden()
                .frame(width: 110)
                Button("Find Current Type", systemImage: "scope") { findCurrentType() }
                    .disabled(meta == nil || model.selection == nil)
            }
            .padding(8)
            if let currentTypeMessage {
                Text(currentTypeMessage).font(.caption).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 8).padding(.bottom, 6)
            }
            Divider()
            if let meta, meta.types.isEmpty {
                ContentUnavailableView("No Swift Metadata", systemImage: "swift", description: Text("This image has no __swift5_types section."))
            } else if let tree {
                List(tree.nodes, children: \.children, selection: $selection) { node in
                    Label {
                        HStack {
                            Text(node.title).lineLimit(1)
                            Spacer()
                            Text(node.detail).foregroundStyle(.secondary).lineLimit(1).font(.caption.monospaced())
                        }
                    } icon: { Image(systemName: node.symbol) }
                }
                .onChange(of: selection) { _, id in
                    guard let id, let a = tree.addresses[id] else { return }
                    model.go(to: a)
                }
            } else {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .task {
            meta = await EngineAsync.swiftMetadata(model.program.image)
        }
        .onChange(of: TreeRequest(loaded: meta != nil, filter: filter, kind: kind, revision: model.annotationRevision), initial: true) { old, new in
            guard let meta else { return }
            let program = model.program
            let q = new.filter.lowercased()
            let kind = new.kind
            let typing = old.loaded && old.filter != new.filter
            job.start(debounce: typing ? .milliseconds(150) : nil, priority: .userInitiated) { isCurrent in
                let built = await Background.run("swiftTypeTree") { Self.buildTree(meta, program: program, query: q, kind: kind) }
                guard isCurrent() else { return }
                tree = built
            }
        }
    }

    private func findCurrentType() {
        guard let meta, let address = model.selection else { return }
        let function = model.currentFunction?.address ?? address
        guard let type = meta.types.first(where: {
            $0.address == address || $0.vtable.contains { $0.implementation == function } ||
                $0.overrides.contains { $0.implementation == function } ||
                $0.protocolRequirements.contains { $0.defaultImplementation == function }
        }) else {
            currentTypeMessage = "No Swift type is linked to the current location."
            return
        }
        currentTypeMessage = nil
        kind = nil
        filter = type.fullName
    }

    nonisolated private static func buildTree(_ meta: SwiftMetadata, program: Program, query q: String, kind: SwiftContextKind?) -> Tree {
        var addresses: [String: Address] = [:]
        func node(_ n: Node) -> Node {
            if let a = n.address { addresses[n.id] = a }
            return n
        }
        let nodes = meta.types
            .filter { (kind == nil || $0.kind == kind) && (q.isEmpty || $0.fullName.lowercased().contains(q)) }
            .prefix(2000)
            .map { t in
                var children: [Node] = []
                let id = t.address.hex
                if t.kind == .enum {
                    children += t.enumCases.map { node(Node(id: id + ".case." + $0.name, title: "case " + $0.name, detail: $0.payloadType ?? "", symbol: "list.bullet", address: nil, children: nil)) }
                } else if t.kind != .protocol {
                    children += t.fields.map { node(Node(id: id + ".field." + $0.name, title: ($0.isVar ? "var " : "let ") + $0.name, detail: $0.typeName, symbol: "square.stack", address: nil, children: nil)) }
                }
                children += t.vtable.map { m in
                    let name = m.implementation.flatMap { program.name(at: $0) } ?? m.label
                    return node(Node(id: id + ".vt.\(m.index)", title: name, detail: m.kind.rawValue, symbol: "function", address: m.implementation, children: nil))
                }
                children += t.overrides.enumerated().map { i, o in
                    node(Node(id: id + ".ov.\(i)", title: o.label, detail: "override", symbol: "arrow.uturn.up", address: o.implementation, children: nil))
                }
                children += t.protocolRequirements.map { r in
                    node(Node(id: id + ".req.\(r.index)", title: r.label, detail: r.kind.rawValue, symbol: "checklist", address: r.defaultImplementation, children: nil))
                }
                children += meta.conformances(of: t).map { c in
                    node(Node(id: id + ".conf." + c.address.hex, title: ": " + c.protocolName, detail: "witness table", symbol: "link", address: c.witnessTable, children: nil))
                }
                let symbol = switch t.kind {
                case .class: "c.square"
                case .struct: "s.square"
                case .enum: "e.square"
                default: "p.square"
                }
                return node(Node(id: id, title: t.displayName, detail: t.superclass ?? t.kind.rawValue, symbol: symbol, address: t.address,
                                 children: children.isEmpty ? nil : children))
            }
        return Tree(nodes: Array(nodes), addresses: addresses)
    }
}
