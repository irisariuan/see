import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTools

/// Swift type navigator: a filterable tree of the image's Swift types (from the `__swift5_*`
/// reflection metadata) with fields / cases, vtable methods and conformances as children.
/// Selecting a row with an address navigates the document there.
struct SwiftTypesView: View {
    let model: DocumentModel

    @State private var filter = ""
    @State private var kind: SwiftContextKind?
    @State private var meta: SwiftMetadata?
    @State private var selection: Node.ID?
    @State private var currentTypeMessage: String?

    init(model: DocumentModel) { self.model = model }

    struct Node: Identifiable, Hashable {
        var id: String
        var title: String
        var detail: String
        var symbol: String
        var address: Address?
        var children: [Node]?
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
            if let meta {
                if meta.types.isEmpty {
                    ContentUnavailableView("No Swift Metadata", systemImage: "swift", description: Text("This image has no __swift5_types section."))
                } else {
                    List(nodes(meta), children: \.children, selection: $selection) { node in
                        Label {
                            HStack {
                                Text(node.title).lineLimit(1)
                                Spacer()
                                Text(node.detail).foregroundStyle(.secondary).lineLimit(1).font(.caption.monospaced())
                            }
                        } icon: { Image(systemName: node.symbol) }
                    }
                    .onChange(of: selection) { _, id in
                        guard let id, let a = find(id, in: nodes(meta))?.address else { return }
                        model.go(to: a)
                    }
                }
            } else {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .task {
            let image = model.program.image
            meta = await Task.detached { image.swift }.value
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

    private func find(_ id: Node.ID, in nodes: [Node]) -> Node? {
        for n in nodes {
            if n.id == id { return n }
            if let c = n.children, let hit = find(id, in: c) { return hit }
        }
        return nil
    }

    private func nodes(_ meta: SwiftMetadata) -> [Node] {
        let q = filter.lowercased()
        let program = model.program
        return meta.types
            .filter { (kind == nil || $0.kind == kind) && (q.isEmpty || $0.fullName.lowercased().contains(q)) }
            .prefix(2000)
            .map { t in
                var children: [Node] = []
                let id = t.address.hex
                if t.kind == .enum {
                    children += t.enumCases.map { Node(id: id + ".case." + $0.name, title: "case " + $0.name, detail: $0.payloadType ?? "", symbol: "list.bullet", address: nil, children: nil) }
                } else if t.kind != .protocol {
                    children += t.fields.map { Node(id: id + ".field." + $0.name, title: ($0.isVar ? "var " : "let ") + $0.name, detail: $0.typeName, symbol: "square.stack", address: nil, children: nil) }
                }
                children += t.vtable.map { m in
                    let name = m.implementation.flatMap { program.name(at: $0) } ?? m.label
                    return Node(id: id + ".vt.\(m.index)", title: name, detail: m.kind.rawValue, symbol: "function", address: m.implementation, children: nil)
                }
                children += t.overrides.enumerated().map { i, o in
                    Node(id: id + ".ov.\(i)", title: o.label, detail: "override", symbol: "arrow.uturn.up", address: o.implementation, children: nil)
                }
                children += t.protocolRequirements.map { r in
                    Node(id: id + ".req.\(r.index)", title: r.label, detail: r.kind.rawValue, symbol: "checklist", address: r.defaultImplementation, children: nil)
                }
                children += meta.conformances(of: t).map { c in
                    Node(id: id + ".conf." + c.address.hex, title: ": " + c.protocolName, detail: "witness table", symbol: "link", address: c.witnessTable, children: nil)
                }
                let symbol = switch t.kind {
                case .class: "c.square"
                case .struct: "s.square"
                case .enum: "e.square"
                default: "p.square"
                }
                return Node(id: id, title: t.displayName, detail: t.superclass ?? t.kind.rawValue, symbol: symbol, address: t.address,
                            children: children.isEmpty ? nil : children)
            }
    }
}
