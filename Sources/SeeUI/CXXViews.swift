import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis

// MARK: - Navigator: C++

/// C++ classes recovered from RTTI as an inheritance tree: each class lists its derived classes,
/// its vtables (slots navigate to the virtual functions) and the methods attributed to it by
/// symbol. Filtering shows matching classes as a flat, expanded list.
struct CXXNavigatorList: View {
    var model: DocumentModel
    var query: String
    @State private var tree: OutlineTree?
    @State private var built: Request?

    private struct Request: Equatable {
        var query: String
        /// Slot and method titles come from program names, so renames rebuild.
        var revision: Int
    }

    var body: some View {
        let request = Request(query: query, revision: model.functionsRevision << 32 | model.annotationRevision)
        Group {
            if let tree {
                LazyOutlineView(tree: tree, onSelect: { model.go(to: $0) }, menu: { RowMenu.menu(model: model, address: $0) })
            } else {
                Color.clear
            }
        }
        .overlay {
            if built != request && (tree?.roots.isEmpty ?? true) { ProgressView().controlSize(.small) }
            else if tree?.roots.isEmpty ?? true {
                if query.isEmpty {
                    ContentUnavailableView("No C++ Classes", systemImage: "curlybraces",
                                           description: Text("No Itanium typeinfo or MSVC RTTI was found in this image."))
                } else { ContentUnavailableView.search(text: query) }
            }
        }
        .task(id: request) {
            if !query.isEmpty { try? await Task.sleep(for: .milliseconds(120)) }
            guard !Task.isCancelled else { return }
            let program = model.program
            let names = model.m6.displayNames
            let q = query
            let result = await Background.run("cxxTree") { () -> OutlineTree in
                CXXNavigator.tree(CXXMetadata.of(program.image), query: q) { program.name(at: $0).map(names.pretty) }
            }
            guard !Task.isCancelled else { return }
            tree = result
            built = request
        }
    }
}

enum CXXNavigator {
    nonisolated static func tree(_ meta: CXXMetadata, query q: String, name: (Address) -> String?) -> OutlineTree {
        func hit(_ s: String) -> Bool { s.range(of: q, options: .caseInsensitive) != nil }
        let local = Set(meta.classes.map(\.name))
        var children: [String: [CXXClass]] = [:]
        for c in meta.classes { for b in c.bases where local.contains(b.name) { children[b.name, default: []].append(c) } }

        func node(_ c: CXXClass, path: String, depth: Int, withSubclasses: Bool) -> OutlineNode {
            let id = path + "/" + c.name
            var kids: [OutlineNode] = []
            if withSubclasses, depth < 32 {
                kids += (children[c.name] ?? []).map { node($0, path: id, depth: depth + 1, withSubclasses: true) }
            }
            for (vi, v) in c.vtables.enumerated() {
                let title: String = switch v.kind {
                case .primary: "vtable"
                case .secondary: "vtable at +\(v.subobjectOffset)" + (v.baseName.map { " (\($0))" } ?? "")
                case .construction: "construction vtable" + (v.baseName.map { " (\($0))" } ?? "")
                }
                let slots = v.slots.map { s in
                    OutlineNode(id: id + ".v\(vi).s\(s.index)",
                                title: s.target.flatMap(name) ?? s.importName ?? s.target?.hex ?? "?",
                                detail: "[\(s.index)]" + (s.isPure ? " pure" : ""), symbol: "function", address: s.target)
                }
                kids.append(OutlineNode(id: id + ".v\(vi)", title: title, detail: "\(v.slots.count) slots",
                                        symbol: "tablecells", address: v.addressPoint, children: slots))
            }
            let methods = c.methods.filter { $0.vtableIndex == nil }
            if !methods.isEmpty {
                kids.append(OutlineNode(id: id + ".m", title: "Methods", detail: "\(methods.count)", symbol: "list.bullet",
                                        children: methods.map { m in
                                            OutlineNode(id: id + ".m" + m.address.hex, title: name(m.address) ?? m.name,
                                                        detail: m.structorKind.map(CXXNames.structorDescription) ?? "",
                                                        symbol: m.structorKind != nil ? "hammer" : "m.square", address: m.address)
                                        }))
            }
            let detail = c.bases.isEmpty ? "" : ": " + c.bases.map { ($0.isVirtual ? "virtual " : "") + $0.name }.joined(separator: ", ")
            return OutlineNode(id: id, title: c.name, detail: detail, symbol: "c.square",
                               address: c.primaryVTable?.addressPoint ?? c.typeInfo, children: kids)
        }

        if !q.isEmpty {
            let matches = meta.classes.filter { hit($0.name) || $0.methods.contains { hit($0.name) } }
            return OutlineTree(roots: matches.map { node($0, path: "q", depth: 0, withSubclasses: false) }, expandDepth: 1)
        }
        let roots = meta.classes.filter { c in !c.bases.contains { local.contains($0.name) } }
        return OutlineTree(roots: roots.map { node($0, path: "", depth: 0, withSubclasses: true) }, expandDepth: 0)
    }
}

// MARK: - Inspector: C++

/// The C++ roles of the selected address: owning class and vtable slot of a virtual function,
/// structor kind, vtable/slot, typeinfo or MSVC RTTI descriptor.
struct CXXInspectorSection: View {
    var model: DocumentModel
    var address: Address
    @State private var roles: (address: Address, roles: [CXXAddressRole])?

    var body: some View {
        Group {
            if let r = roles, r.address == address, !r.roles.isEmpty {
                Section("C++") {
                    ForEach(Array(r.roles.enumerated()), id: \.offset) { _, role in
                        LabeledContent {
                            Text(role.detail).textSelection(.enabled)
                        } label: {
                            Button(role.className) { model.revealCXXClass(role.className) }
                                .buttonStyle(.link)
                                .help("Reveal \(role.className) in the C++ navigator")
                        }
                        if let vt = role.vtable, role.kind != .vtable {
                            LabeledContent("Vtable") {
                                Button(vt.hex) { model.go(to: vt) }.buttonStyle(.link).font(.callout.monospaced())
                            }
                        }
                    }
                }
            }
        }
        .task(id: address) {
            let image = model.program.image
            let a = address
            let found = await Background.run("cxxRoles") { () -> [CXXAddressRole] in
                CXXMetadata.of(image).roles(at: a, pointerSize: image.architecture.pointerSize)
            }
            guard !Task.isCancelled else { return }
            roles = (a, found)
        }
    }
}

extension DocumentModel {
    func revealCXXClass(_ name: String) {
        tab = .cpp
        filter = name
    }
}
