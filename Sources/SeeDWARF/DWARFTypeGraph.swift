// The parsed DWARF types as a self-contained graph with stable IDs. Meant to be consumed by
// a type system (SeeTypes) without either module knowing the other: nodes reference each
// other only through `DWARFTypeID`.

public enum DWARFTypeKind: String, Sendable, Codable, CaseIterable {
    case base, pointer, reference, rvalueReference, const, volatile, restrict, atomic, typedef
    case structure, `class`, union, enumeration, array, subroutine, pointerToMember, unspecified
    /// Other qualifier-like wrappers (e.g. Apple's ptrauth type, D immutable).
    case qualifier
}

/// A field of a struct/class/union (or a base-class subobject).
public struct DWARFMember: Sendable, Codable, Hashable {
    public var name: String?
    public var type: DWARFTypeID?
    /// Byte offset of the field (or of the storage unit that holds a bitfield).
    public var byteOffset: UInt64?
    /// For bitfields: width in bits.
    public var bitSize: UInt64?
    /// For bitfields: offset in bits from the start of the containing struct (DWARF 4+
    /// `data_bit_offset`; DWARF 2/3 `bit_offset` is converted, little-endian).
    public var bitOffset: UInt64?
    /// Inheritance entry (a base class subobject) rather than a field.
    public var isBaseClass: Bool
    /// Static data member (no storage in the object).
    public var isStatic: Bool
    public var isArtificial: Bool

    public var isBitfield: Bool { bitSize != nil }
}

public struct DWARFEnumerator: Sendable, Codable, Hashable {
    public var name: String
    /// Value; unsigned values above Int64.max are stored by bit pattern.
    public var value: Int64
}

/// One array dimension. `count` is nil for flexible/unknown-bound arrays.
public struct DWARFArrayDimension: Sendable, Codable, Hashable {
    public var count: UInt64?
    public var lowerBound: Int64
}

/// One node of the type graph.
public struct DWARFType: Sendable, Codable, Hashable {
    public var id: DWARFTypeID
    public var kind: DWARFTypeKind
    public var name: String?
    /// Name qualified by enclosing namespaces/classes (C++), when different from `name`.
    public var qualifiedName: String?
    /// Mangled name (Swift and some C++ types carry one).
    public var linkageName: String?
    public var byteSize: UInt64?
    /// Base types: DWARF encoding name ("signed", "unsigned", "float", "boolean", "signed_char", ...).
    public var encoding: String?
    /// Pointee / qualified / typedef'd / element / enum underlying / return type. nil = void.
    public var target: DWARFTypeID?
    public var members: [DWARFMember]
    public var enumerators: [DWARFEnumerator]
    public var dimensions: [DWARFArrayDimension]
    /// Subroutine parameter types (nil entries = unknown).
    public var parameters: [DWARFTypeID?]
    public var isVariadic: Bool
    /// Forward declaration only (no layout).
    public var isDeclaration: Bool
    /// C++ `enum class`.
    public var isScopedEnum: Bool
    public var declFile: String?
    public var declLine: Int?
    /// Pointer-to-member: the containing class.
    public var containingType: DWARFTypeID?
    public var unitOffset: UInt64

    public var isAggregate: Bool { kind == .structure || kind == .class || kind == .union }
}

/// All types of one debug-info file.
///
/// - IDs are `DWARFTypeID`s (DIE offsets), stable for a given file.
/// - `void` is represented as a nil `DWARFTypeID?` (DWARF has no void DIE).
/// - Each compile unit repeats the C types it uses; `canonical(_:)` maps every node to one
///   representative per (kind, qualified name, size) and maps forward declarations to a
///   definition when one exists anywhere in the file.
/// - Cross-unit references (DW_FORM_ref_addr) and type-unit signatures (DW_FORM_ref_sig8)
///   are already resolved to IDs.
public final class DWARFTypeGraph: Sendable {
    public let types: [DWARFTypeID: DWARFType]
    /// All IDs in section order.
    public let ids: [DWARFTypeID]
    private let canonicalMap: [DWARFTypeID: DWARFTypeID]
    private let byName: [String: [DWARFTypeID]]

    init(types list: [DWARFType]) {
        var t: [DWARFTypeID: DWARFType] = [:]
        t.reserveCapacity(list.count)
        for x in list { t[x.id] = x }
        types = t
        ids = list.map(\.id).sorted()
        var names: [String: [DWARFTypeID]] = [:]
        var firstDefinition: [String: DWARFTypeID] = [:]
        var firstAny: [String: DWARFTypeID] = [:]
        var canon: [DWARFTypeID: DWARFTypeID] = [:]
        for id in ids {
            guard let x = t[id] else { continue }
            if let n = x.qualifiedName ?? x.name {
                names[n, default: []].append(id)
                let key = "\(x.kind.rawValue)|\(n)|\(x.byteSize.map(String.init) ?? "-")|\(x.members.count)|\(x.enumerators.count)"
                if x.isDeclaration {
                    continue
                }
                if let c = firstAny[key] { canon[id] = c } else { firstAny[key] = id }
                let defKey = "\(x.kind.rawValue)|\(n)"
                if firstDefinition[defKey] == nil { firstDefinition[defKey] = id }
            }
        }
        // Declarations map to a definition of the same kind and name.
        for id in ids {
            guard let x = t[id], x.isDeclaration, let n = x.qualifiedName ?? x.name else { continue }
            if let d = firstDefinition["\(x.kind.rawValue)|\(n)"] { canon[id] = canon[d] ?? d }
        }
        canonicalMap = canon
        byName = names
    }

    public var count: Int { types.count }

    public subscript(_ id: DWARFTypeID) -> DWARFType? { types[id] }

    /// The representative node for `id` (itself when it is already canonical).
    public func canonical(_ id: DWARFTypeID) -> DWARFTypeID { canonicalMap[id] ?? id }

    /// Whether `id` is its own representative.
    public func isCanonical(_ id: DWARFTypeID) -> Bool { canonicalMap[id] == nil }

    /// IDs of every node named `name` (qualified or plain), in section order.
    public func lookup(name: String) -> [DWARFTypeID] { byName[name] ?? [] }

    /// A definition (not a forward declaration) named `name`, preferring aggregates.
    public func definition(named name: String) -> DWARFType? {
        let c = lookup(name: name).compactMap { types[$0] }.filter { !$0.isDeclaration }
        return c.first(where: \.isAggregate) ?? c.first
    }

    /// Follows typedefs and cv-qualifiers to the underlying type.
    public func stripped(_ id: DWARFTypeID?) -> DWARFTypeID? {
        var cur = id
        var steps = 0
        while let c = cur, let t = types[c], steps < 32 {
            switch t.kind {
            case .typedef, .const, .volatile, .restrict, .atomic, .qualifier: cur = t.target
            default: return c
            }
            steps += 1
        }
        return cur
    }

    /// Size in bytes, following typedefs/qualifiers and computing arrays. nil when unknown.
    public func size(of id: DWARFTypeID?, pointerSize: UInt64 = 8) -> UInt64? {
        size(of: id, pointerSize: pointerSize, depth: 0)
    }

    private func size(of id: DWARFTypeID?, pointerSize: UInt64, depth: Int) -> UInt64? {
        guard depth < 32, let id, let t = types[id] else { return nil }
        if let s = t.byteSize { return s }
        switch t.kind {
        case .pointer, .reference, .rvalueReference: return pointerSize
        case .typedef, .const, .volatile, .restrict, .atomic, .qualifier: return size(of: t.target, pointerSize: pointerSize, depth: depth + 1)
        case .array:
            guard let e = size(of: t.target, pointerSize: pointerSize, depth: depth + 1) else { return nil }
            var n: UInt64 = 1
            for d in t.dimensions { guard let c = d.count else { return nil }; n &*= c }
            return e &* n
        default: return nil
        }
    }

    /// C-like spelling of a type ("const char *", "int [4]", "struct point", "int (*)(int, char)").
    public func name(of id: DWARFTypeID?) -> String { render(id, inner: "", depth: 0) }

    /// C-like declaration of `name` with type `id` ("int (*callback)(int)", "char buf[16]").
    public func declaration(of id: DWARFTypeID?, named name: String) -> String {
        render(id, inner: name, depth: 0)
    }

    private func tagName(_ t: DWARFType) -> String {
        let n = t.qualifiedName ?? t.name
        switch t.kind {
        case .structure: return "struct " + (n ?? "<anonymous>")
        case .class: return "class " + (n ?? "<anonymous>")
        case .union: return "union " + (n ?? "<anonymous>")
        case .enumeration: return "enum " + (n ?? "<anonymous>")
        default: return n ?? "<unnamed>"
        }
    }

    /// Declarator-style rendering: `inner` is the part that binds tighter (name, "*", ...).
    private func render(_ id: DWARFTypeID?, inner: String, depth: Int) -> String {
        func join(_ base: String, _ inner: String) -> String { inner.isEmpty ? base : base + " " + inner }
        guard depth < 24 else { return join("…", inner) }
        guard let id else { return join("void", inner) }
        guard let t = types[id] else { return join("<type \(id)>", inner) }
        switch t.kind {
        case .base, .typedef, .unspecified, .structure, .class, .union, .enumeration:
            return join(t.kind == .base || t.kind == .typedef || t.kind == .unspecified ? (t.qualifiedName ?? t.name ?? "<unnamed>") : tagName(t), inner)
        case .pointer, .reference, .rvalueReference, .pointerToMember:
            let sym = t.kind == .pointer ? "*" : t.kind == .reference ? "&" : t.kind == .rvalueReference ? "&&"
                : ((t.containingType.map { types[$0].map { $0.qualifiedName ?? $0.name ?? "?" } ?? "?" } ?? "?") + "::*")
            let target = t.target.flatMap { types[$0] }
            let needsParens = target?.kind == .array || target?.kind == .subroutine
            let ni = needsParens ? "(" + sym + inner + ")" : sym + inner
            return render(t.target, inner: ni, depth: depth + 1)
        case .const, .volatile, .restrict, .atomic, .qualifier:
            let q: String
            switch t.kind {
            case .const: q = "const"
            case .volatile: q = "volatile"
            case .restrict: q = "restrict"
            case .atomic: q = "_Atomic"
            default: q = t.name ?? ""
            }
            let target = t.target.flatMap { types[$0] }
            if let k = target?.kind, [.pointer, .reference, .rvalueReference].contains(k) {
                // Qualifier on the pointer itself: "char *const p".
                return render(t.target, inner: q.isEmpty ? inner : q + (inner.isEmpty ? "" : " " + inner), depth: depth + 1)
            }
            let base = render(t.target, inner: "", depth: depth + 1)
            return join(q.isEmpty ? base : q + " " + base, inner)
        case .array:
            let dims = t.dimensions.isEmpty ? "[]" : t.dimensions.map { $0.count.map { "[\($0)]" } ?? "[]" }.joined()
            return render(t.target, inner: inner + dims, depth: depth + 1)
        case .subroutine:
            var ps = t.parameters.map { render($0, inner: "", depth: depth + 1) }
            if t.isVariadic { ps.append("...") }
            if ps.isEmpty { ps = ["void"] }
            return render(t.target, inner: inner + "(" + ps.joined(separator: ", ") + ")", depth: depth + 1)
        }
    }

    /// A human-readable layout dump of a struct/class/union/enum (other kinds: one line).
    ///
    ///     struct point {  // size 0x18
    ///       /* 0x00      */ int x;
    ///       /* 0x04:0  3 */ unsigned int flags : 3;
    ///     };
    public func layout(of id: DWARFTypeID) -> String {
        guard let t = types[id] else { return "<unknown type \(id)>" }
        switch t.kind {
        case .structure, .class, .union:
            var lines = ["\(tagName(t)) {  // " + (t.isDeclaration ? "declaration only" : "size " + (t.byteSize.map { "0x" + String($0, radix: 16) } ?? "?"))
                         + (t.declFile.map { ", \($0)" + (t.declLine.map { ":\($0)" } ?? "") } ?? "")]
            for m in t.members {
                var pos: String
                if let bo = m.bitOffset, m.bitSize != nil {
                    pos = String(format: "0x%02llx:%-2llu", bo / 8, bo % 8)
                } else if let o = m.byteOffset {
                    pos = String(format: "0x%02llx   ", o)
                } else {
                    pos = "        "
                }
                if m.isStatic { pos = "static  " }
                let decl: String
                if m.isBaseClass {
                    decl = ": " + name(of: m.type) + " (base)"
                } else {
                    decl = declaration(of: m.type, named: m.name ?? "") + (m.bitSize.map { " : \($0)" } ?? "")
                }
                let size = m.bitSize == nil ? (self.size(of: m.type).map { " // 0x" + String($0, radix: 16) } ?? "") : ""
                lines.append("  /* \(pos) */ \(decl);\(size)")
            }
            lines.append("};")
            return lines.joined(separator: "\n")
        case .enumeration:
            var lines = ["\(tagName(t))" + (t.target.map { " : " + name(of: $0) } ?? "") + " {  // size " + (t.byteSize.map(String.init) ?? "?")]
            for e in t.enumerators { lines.append("  \(e.name) = \(e.value),") }
            lines.append("};")
            return lines.joined(separator: "\n")
        case .typedef:
            return "typedef " + declaration(of: t.target, named: t.qualifiedName ?? t.name ?? "<unnamed>") + ";"
        default:
            return name(of: id) + (size(of: id).map { "  // size \($0)" } ?? "")
        }
    }
}
