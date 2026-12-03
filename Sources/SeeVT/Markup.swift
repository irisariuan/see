public import SeeCore
public import SeeAnalysis
import SeeDiff
import SeeTypes
import Foundation

/// Builds the markup items of a match (what the source has that could be carried over) and
/// turns selected items into destination edits.
enum Markup {
    /// Source annotations grouped by the function that contains them (computed once per session).
    struct SourceIndex: Sendable {
        var byFunction: [Address: [Address]] = [:]

        init(_ s: Program) {
            var addrs = Set<Address>()
            addrs.formUnion(s.comments().keys)
            addrs.formUnion(s.inlineComments().keys)
            addrs.formUnion(s.bookmarks().map(\.address))
            addrs.formUnion(s.userNames().keys)
            for a in addrs {
                if let f = s.function(containing: a) { byFunction[f.address, default: []].append(a) }
            }
            for k in byFunction.keys { byFunction[k]?.sort() }
        }
    }

    /// Maps source addresses inside a matched function to destination addresses: by offset
    /// when the functions are identical, otherwise through the instruction diff (equal and
    /// changed instructions).
    static func addressMap(_ s: Program, _ fa: FunctionInfo, _ d: Program, _ fb: FunctionInfo, identical: Bool) -> (Address) -> Address? {
        if identical {
            let size = fa.blocks.reduce(UInt64(0)) { max($0, $1.end - fa.address) }
            return { a in a >= fa.address && a < fa.address + max(size, 1) ? fb.address + (a - fa.address) : nil }
        }
        var map: [Address: Address] = [fa.address: fb.address]
        for op in FunctionDiffer.diff(s, fa, d, fb).operations where op.kind == .equal || op.kind == .change {
            if let x = op.addressA, let y = op.addressB { map[x] = y }
        }
        return { map[$0] }
    }

    static func itemID(_ kind: VTMarkupKind, _ a: Address, _ key: String = "") -> String {
        key.isEmpty ? "\(kind.rawValue):\(a.hex)" : "\(kind.rawValue):\(a.hex):\(key)"
    }

    static func bookmarkText(_ b: BookmarkEntry) -> String {
        b.tags.isEmpty ? b.note : "\(b.note) [\(b.tags.joined(separator: ", "))]"
    }

    /// Status of a value against the destination's current one. `destination` is the user
    /// value (nil when none); `display` is what the destination shows when it has no user value.
    static func status(_ source: String, _ destination: String?, applied: Bool) -> VTMarkupStatus {
        guard let destination, !destination.isEmpty else { return .new }
        if destination == source { return applied ? .applied : .same }
        return .conflict
    }

    // MARK: Items

    static func items(for m: VTMatch, source s: Program, destination d: Program, index: SourceIndex) -> [VTMarkupItem] {
        let applied = Set(m.applied)
        var out: [VTMarkupItem] = []
        func add(_ kind: VTMarkupKind, _ a: Address, _ b: Address?, key: String = "", destinationKey: String? = nil,
                 _ sv: String, _ dv: String?, status st: VTMarkupStatus? = nil) {
            let id = itemID(kind, a, key)
            let resolved = b == nil ? VTMarkupStatus.unmapped : (st ?? status(sv, dv, applied: applied.contains(id)))
            out.append(VTMarkupItem(id: id, matchID: m.id, kind: kind, sourceAddress: a, destinationAddress: b, key: key,
                                    destinationKey: destinationKey == key ? nil : destinationKey,
                                    sourceValue: sv, destinationValue: dv, status: resolved))
        }
        let sa = TypeArchive.forProgram(s), da = TypeArchive.forProgram(d)
        var typeRoots = Set<String>()

        /// Annotations at one address pair (comments, bookmarks, labels).
        func annotations(_ a: Address, _ b: Address?, label: Bool) {
            if let c = s.comment(at: a) { add(.comment, a, b, c, b.flatMap { d.comment(at: $0) }) }
            if let c = s.inlineComment(at: a) { add(.inlineComment, a, b, c, b.flatMap { d.inlineComment(at: $0) }) }
            if let bm = s.bookmark(at: a) {
                let dv = b.flatMap { d.bookmark(at: $0) }
                add(.bookmark, a, b, bookmarkText(bm), dv.map(bookmarkText))
            }
            if label, let n = s.userNames()[a] { add(.label, a, b, n, b.flatMap { d.userNames()[$0] }) }
        }

        switch m.kind {
        case .function:
            guard let fa = s.function(at: m.source), let fb = d.function(at: m.destination) else { return [] }
            // Name: a user or symbol-table name of the source.
            if let n = s.symbol(at: fa.address), Correlators.meaningful(n), n.source != .importStub {
                let dn = d.symbol(at: fb.address)
                let dv: String? = dn.flatMap { Correlators.meaningful($0) ? $0.name : nil }
                add(.functionName, fa.address, fb.address, n.name, dv)
            }
            if let proto = sa.signature(at: fa.address) {
                typeRoots.formUnion(proto.referencedNames)
                let dv = da.signature(at: fb.address)
                let name = s.symbol(at: fa.address)?.name ?? "f"
                add(.signature, fa.address, fb.address, CRender.prototype(proto, name: name, resolver: sa),
                    dv.map { CRender.prototype($0, name: name, resolver: da) },
                    status: dv == nil ? .new : (dv == proto ? (applied.contains(itemID(.signature, fa.address)) ? .applied : .same) : .conflict))
            }
            let identical = m.similarity >= 1
            var cachedMap: ((Address) -> Address?)?
            func map() -> (Address) -> Address? {
                if let cachedMap { return cachedMap }
                let f = addressMap(s, fa, d, fb, identical: identical)
                cachedMap = f
                return f
            }
            let localNames = s.localNames(function: fa.address), localTypes = sa.localTypes(function: fa.address)
            // Locals are keyed by storage: when the code changed, the destination variable is
            // found by parameter index or by its mapped defining instruction.
            let storage: [String: String] = identical || (localNames.isEmpty && localTypes.isEmpty) ? [:]
                : LocalStorage.resolve(Set(localNames.keys).union(localTypes.keys), source: s, fa, destination: d, fb, map: map())
            for (orig, name) in localNames.sorted(by: { $0.key < $1.key }) {
                let dk = storage[orig] ?? orig
                add(.localName, fa.address, fb.address, key: orig, destinationKey: dk, name, d.localNames(function: fb.address)[dk])
            }
            for (v, t) in localTypes.sorted(by: { $0.key < $1.key }) {
                typeRoots.formUnion(t.referencedNames)
                let dk = storage[v] ?? v
                let dt = da.localTypes(function: fb.address)[dk]
                add(.localType, fa.address, fb.address, key: v, destinationKey: dk, sa.describe(t), dt.map { da.describe($0) },
                    status: dt == nil ? .new : (dt == t ? (applied.contains(itemID(.localType, fa.address, v)) ? .applied : .same) : .conflict))
            }
            let annotated = index.byFunction[fa.address] ?? []
            if !annotated.isEmpty {
                let f = map()
                for a in annotated { annotations(a, f(a), label: a != fa.address) }
            }
        case .data:
            annotations(m.source, m.destination, label: true)
            if let g = sa.globalType(at: m.source) {
                typeRoots.formUnion(g.type.referencedNames)
                let dg = da.globalType(at: m.destination)
                add(.dataType, m.source, m.destination, sa.describe(g.type), dg.map { da.describe($0.type) },
                    status: dg == nil ? .new : (dg == g ? (applied.contains(itemID(.dataType, m.source)) ? .applied : .same) : .conflict))
            }
        }
        // Types the transferred signature/locals/globals refer to.
        for name in sa.closure(of: typeRoots).sorted() {
            guard let def = sa.userTypes().first(where: { $0.name == name }) else { continue }
            let dd = da.definition(named: name)
            add(.structType, m.source, m.destination, key: name, sa.cDeclaration(of: name) ?? name, dd.map { _ in da.cDeclaration(of: name) ?? name },
                status: dd == nil ? .new : (dd == def ? (applied.contains(itemID(.structType, m.source, name)) ? .applied : .same) : .conflict))
        }
        return out
    }

    // MARK: Edits

    /// Destination edits for `items` (type operations first, so signatures find their types).
    static func edits(for items: [VTMarkupItem], source s: Program, destination d: Program) -> [Edit] {
        let sa = TypeArchive.forProgram(s)
        var typeOps: [TypeArchiveOp] = []
        var definedTypes = Set<String>()
        var edits: [Edit] = []
        for it in items {
            guard let b = it.destinationAddress else { continue }
            let a = it.sourceAddress
            switch it.kind {
            case .functionName, .label:
                edits.append(.rename(b, it.sourceValue))
            case .comment:
                edits.append(.comment(b, s.comment(at: a)))
            case .inlineComment:
                edits.append(.inlineComment(b, s.inlineComment(at: a)))
            case .bookmark:
                edits.append(.bookmark(b, s.bookmark(at: a)))
            case .localName:
                edits.append(.renameLocal(function: b, original: it.destinationKey ?? it.key, name: it.sourceValue))
            case .signature:
                if let p = sa.signature(at: a) { typeOps.append(.setSignature(b, p)) }
            case .localType:
                if let t = sa.localTypes(function: a)[it.key] { typeOps.append(.setLocal(function: b, variable: it.destinationKey ?? it.key, t)) }
            case .dataType:
                if let g = sa.globalType(at: a) { typeOps.append(.setGlobal(b, g)) }
            case .structType:
                if definedTypes.insert(it.key).inserted, let def = sa.definition(named: it.key) {
                    typeOps.insert(.setType(name: it.key, def), at: 0)
                }
            }
        }
        if !typeOps.isEmpty, let payload = try? JSONEncoder().encode(typeOps) {
            edits.insert(.external(domain: TypeArchive.editDomain, address: items.first?.destinationAddress ?? 0, payload: payload), at: 0)
        }
        return edits
    }
}
