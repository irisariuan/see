import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTypes
import Synchronization

/// .NET navigator: namespaces → types → methods and fields. Selecting a method goes to its body,
/// which the listing shows as CIL (`ManagedListing`).
struct DotNetNavigatorList: View {
    var model: DocumentModel
    var query: String
    @State private var tree: OutlineTree?
    @State private var built: String?

    var body: some View {
        Group {
            if let tree {
                LazyOutlineView(tree: tree, onSelect: { model.go(to: $0) }, menu: { RowMenu.menu(model: model, address: $0) })
            } else {
                Color.clear
            }
        }
        .overlay {
            if built != query && (tree?.roots.isEmpty ?? true) { ProgressView().controlSize(.small) }
            else if tree?.roots.isEmpty ?? true {
                if query.isEmpty {
                    ContentUnavailableView(".NET Metadata", systemImage: "number",
                                           description: Text(model.program.image.clrError ?? "This image has no CLI header; it is not a .NET assembly."))
                } else { ContentUnavailableView.search(text: query) }
            }
        }
        .task(id: query) {
            if !query.isEmpty { try? await Task.sleep(for: .milliseconds(120)) }
            guard !Task.isCancelled else { return }
            let image = model.program.image
            let q = query
            let result = await Background.run("dotnetTree") { DotNetNavigator.tree(image, query: q) }
            guard !Task.isCancelled else { return }
            tree = result
            built = q
        }
    }
}

enum DotNetNavigator {
    nonisolated static func tree(_ image: LoadedImage, query q: String) -> OutlineTree {
        guard let md = image.clr else { return OutlineTree(roots: []) }
        func hit(_ s: String) -> Bool { q.isEmpty || s.range(of: q, options: .caseInsensitive) != nil }
        var byNamespace: [String: [OutlineNode]] = [:]
        for t in md.typeDefs {
            let methods = t.methods.compactMap { md.method($0) }
            let typeHit = hit(t.fullName)
            var kids: [OutlineNode] = methods.filter { typeHit || hit(md.methodName($0)) }.map { m in
                let detail = m.pinvoke.map { "→ \($0)" } ?? (m.isNative ? "native" : m.rva == 0 ? (m.isAbstract ? "abstract" : "") : "")
                return OutlineNode(id: "m\(m.row)", title: "\(m.name)\(m.signature.parameterList) : \(m.signature.returnType)",
                                   detail: detail, symbol: m.isStatic ? "s.square" : "m.square", address: image.managedAddress(m))
            }
            if typeHit {
                kids += t.fields.compactMap { md.field($0) }.map { f in
                    OutlineNode(id: "f\(f.row)", title: f.name, detail: f.type, symbol: "list.bullet.indent")
                }
            }
            guard typeHit || !kids.isEmpty else { continue }
            let symbol = switch t.kind { case "interface": "i.square"; case "struct": "s.circle"; case "enum": "e.square"; case "delegate": "d.square"; default: "c.square" }
            let title = t.enclosing == nil ? t.name : String(t.fullName.split(separator: ".").last ?? Substring(t.name))
            byNamespace[t.namespace.isEmpty && t.enclosing != nil ? (md.typeDef(t.enclosing!).map { rootNamespace(md, $0) } ?? "") : t.namespace, default: []]
                .append(OutlineNode(id: "t\(t.row)", title: title, detail: t.extends.map { ": " + $0 } ?? "", symbol: symbol, children: kids))
        }
        let roots = byNamespace.keys.sorted().map { ns in
            OutlineNode(id: "ns:" + ns, title: ns.isEmpty ? "(global)" : ns, symbol: "folder", children: byNamespace[ns]!)
        }
        return OutlineTree(roots: roots, expandDepth: q.isEmpty ? 0 : 2)
    }

    nonisolated static func rootNamespace(_ md: CLIMetadata, _ t: CLIMetadata.TypeDef) -> String {
        var cur = t
        for _ in 0..<32 { guard let e = cur.enclosing, let o = md.typeDef(e) else { break }; cur = o }
        return cur.namespace
    }
}

/// CIL bodies of a .NET image as listing item lines: a `.method` line at the body header, one
/// line per instruction (IL offset label, mnemonic, resolved operand) and the exception clauses.
enum ManagedListing {
    /// The last image's lines: the listing index is rebuilt after every edit, and decoding every
    /// method of a large assembly each time would dominate that rebuild.
    private nonisolated final class Cache: @unchecked Sendable {
        weak var image: LoadedImage?
        var items: [(range: Range<Address>, lines: [DataLine])] = []
    }
    private nonisolated static let cache = Mutex(Cache())

    nonisolated static func cached(_ image: LoadedImage) -> [(range: Range<Address>, lines: [DataLine])] {
        if let hit = cache.withLock({ $0.image === image ? $0.items : nil }) { return hit }
        let items = Self.items(image)
        cache.withLock { c in
            let fresh = Cache()
            fresh.image = image
            fresh.items = items
            c = fresh
        }
        return items
    }

    nonisolated static func items(_ image: LoadedImage) -> [(range: Range<Address>, lines: [DataLine])] {
        guard let md = image.clr else { return [] }
        var out: [(range: Range<Address>, lines: [DataLine])] = []
        for m in md.methods where m.isIL {
            guard let body = image.cilBody(m) else { continue }
            let start = body.headerAddress
            var lines: [DataLine] = []
            var info = "\(m.signature.returnType)  maxstack \(body.maxStack)"
            if body.localsToken != 0 { info += ", locals " + md.tokenName(body.localsToken).replacingOccurrences(of: "locals(", with: "(") }
            lines.append(DataLine(address: start, size: Int(body.codeAddress - start), depth: 0, label: nil,
                                  directive: ".method", value: info, target: nil, isHeader: false, item: start))
            for i in CILDisassembler.decode(body).prefix(DataItems.maxLines) {
                var target: Address?
                if let t = i.token {
                    if t >> 24 == 0x06, let callee = md.method(Int(t & 0xffffff)) { target = image.managedAddress(callee) }
                }
                lines.append(DataLine(address: i.address, size: i.length, depth: 1, label: i.label, directive: i.mnemonic,
                                      value: CILDisassembler.operandText(i, metadata: md, method: m), target: target, isHeader: false, item: start))
            }
            let codeEnd = body.codeAddress + UInt64(body.code.count)
            if body.endAddress > codeEnd {
                for c in body.clauses {
                    let what = c.kind == "catch" ? "catch \(md.tokenName(c.catchToken))" : c.kind
                    lines.append(DataLine(address: codeEnd, size: Int(body.endAddress - codeEnd), depth: 1, label: nil, directive: ".try",
                                          value: String(format: "IL_%04x-IL_%04x %@ handler IL_%04x-IL_%04x", c.tryStart, c.tryEnd, what, c.handlerStart, c.handlerEnd),
                                          target: nil, isHeader: false, item: start))
                }
            }
            out.append((start..<max(body.endAddress, codeEnd), lines))
        }
        return out.sorted { $0.range.lowerBound < $1.range.lowerBound }
    }

    /// Defined data items plus managed bodies, sorted, managed bodies dropped where they overlap
    /// a user-defined item.
    nonisolated static func merged(_ items: [(range: Range<Address>, lines: [DataLine])], image: LoadedImage) -> [(range: Range<Address>, lines: [DataLine])] {
        let managed = cached(image)
        guard !managed.isEmpty else { return items }
        let kept = managed.filter { m in !items.contains { $0.range.overlaps(m.range) } }
        return (items + kept).sorted { $0.range.lowerBound < $1.range.lowerBound }
    }
}
