// Engine-neutral type model. Nothing here depends on a decompiler: SeeTypes translates these
// values into Ghidra's TypeFactory (EngineSync.swift) and into C text (CRender below).

/// C type qualifiers. The decompiler engine receives none of them (Ghidra has no qualified
/// datatypes); See keeps them in the archive and renders them in pseudocode declarations
/// (`QualifierRendering.swift`).
public struct TypeQualifiers: OptionSet, Sendable, Hashable, Codable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public static let const = TypeQualifiers(rawValue: 1)
    public static let volatile = TypeQualifiers(rawValue: 2)
    /// C99 `restrict` (meaningful on pointers: the pointee is reached only through this pointer).
    public static let restrict = TypeQualifiers(rawValue: 4)

    /// `const volatile restrict` order, as C prints them.
    public var cText: String {
        var parts: [String] = []
        if contains(.const) { parts.append("const") }
        if contains(.volatile) { parts.append("volatile") }
        if contains(.restrict) { parts.append("restrict") }
        return parts.joined(separator: " ")
    }
}

/// A reference to a type, as used by members, parameters, globals and variables.
public indirect enum TypeRef: Sendable, Hashable, Codable {
    case void
    case bool
    /// A 1-byte character (prints as `char`).
    case char
    case int(size: Int, signed: Bool)
    case float(size: Int)
    /// Unknown bytes (Ghidra's `undefined`/`undefinedN`).
    case undefined(size: Int)
    case pointer(TypeRef)
    case array(TypeRef, count: Int)
    /// A named type in the archive (structure, union, enum, typedef or function type).
    case named(String)
    case function(FunctionPrototype)
    /// A `const`/`volatile` qualified type. Build it with `qualified(_:)`, which keeps the
    /// representation canonical: never empty or nested, never around an array (C qualifies the
    /// elements) or a function. Archives written before qualifiers existed simply have none.
    case qualified(TypeRef, TypeQualifiers)

    /// Names of archive types this reference mentions directly (not through definitions).
    public var referencedNames: Set<String> {
        switch self {
        case .named(let n): [n]
        case .pointer(let t), .array(let t, _), .qualified(let t, _): t.referencedNames
        case .function(let f): f.referencedNames
        default: []
        }
    }

    public var isPointer: Bool { if case .pointer = unqualified { true } else { false } }

    /// This type with `q` added (canonical form, see `.qualified`).
    public func qualified(_ q: TypeQualifiers) -> TypeRef {
        guard !q.isEmpty else { return self }
        switch self {
        case .qualified(let t, let q0): return .qualified(t, q0.union(q))
        case .array(let e, let n): return .array(e.qualified(q), count: n)
        case .function: return self
        default: return .qualified(self, q)
        }
    }

    /// Top-level qualifiers.
    public var qualifiers: TypeQualifiers { if case .qualified(_, let q) = self { q } else { [] } }

    /// Without top-level qualifiers.
    public var unqualified: TypeRef { if case .qualified(let t, _) = self { t } else { self } }

    /// Without any qualifiers, at every level (what the decompiler engine receives).
    public var strippingQualifiers: TypeRef {
        switch self {
        case .qualified(let t, _): return t.strippingQualifiers
        case .pointer(let t): return .pointer(t.strippingQualifiers)
        case .array(let t, let n): return .array(t.strippingQualifiers, count: n)
        case .function(var f):
            f.returnType = f.returnType.strippingQualifiers
            f.parameters = f.parameters.map { var p = $0; p.type = p.type.strippingQualifiers; return p }
            return .function(f)
        default: return self
        }
    }
}

/// A function prototype: return type, parameters, variadic flag and calling convention.
public struct FunctionPrototype: Sendable, Hashable, Codable {
    public struct Parameter: Sendable, Hashable, Codable {
        public var name: String?
        public var type: TypeRef
        public init(name: String? = nil, type: TypeRef) {
            self.name = name
            self.type = type
        }
    }
    public var returnType: TypeRef
    public var parameters: [Parameter]
    public var variadic: Bool
    /// Calling convention (Ghidra prototype model name, e.g. "__cdecl"); nil uses the default.
    public var callingConvention: String?
    /// Function name, when the prototype came from a declaration.
    public var name: String?

    public init(returnType: TypeRef, parameters: [Parameter] = [], variadic: Bool = false,
                callingConvention: String? = nil, name: String? = nil) {
        self.returnType = returnType
        self.parameters = parameters
        self.variadic = variadic
        self.callingConvention = callingConvention
        self.name = name
    }

    public var referencedNames: Set<String> {
        parameters.reduce(returnType.referencedNames) { $0.union($1.type.referencedNames) }
    }
}

/// One member of a structure or union.
public struct Member: Sendable, Hashable, Codable {
    public var name: String
    /// Byte offset (unions: 0). For bitfields, the offset of the storage unit.
    public var offset: Int
    public var type: TypeRef
    /// Bitfields: first bit (from the least significant bit of the storage unit) and width.
    public var bitOffset: Int?
    public var bitSize: Int?
    public var comment: String?

    public init(name: String, offset: Int, type: TypeRef, bitOffset: Int? = nil, bitSize: Int? = nil, comment: String? = nil) {
        self.name = name
        self.offset = offset
        self.type = type
        self.bitOffset = bitOffset
        self.bitSize = bitSize
        self.comment = comment
    }

    public var isBitfield: Bool { (bitSize ?? 0) > 0 }
}

/// Layout of a structure or union. Members are sorted by offset; gaps are undefined bytes.
public struct StructLayout: Sendable, Hashable, Codable {
    public var size: Int
    public var alignment: Int
    public var members: [Member]
    /// Declared with `__attribute__((packed))` (no padding was inserted).
    public var packed: Bool

    public init(size: Int, alignment: Int, members: [Member], packed: Bool = false) {
        self.size = size
        self.alignment = alignment
        self.members = members
        self.packed = packed
    }

    /// A forward declaration (`struct foo;`) with no known layout.
    public var isOpaque: Bool { members.isEmpty && size == 0 }
}

public struct EnumLayout: Sendable, Hashable, Codable {
    public struct Value: Sendable, Hashable, Codable {
        public var name: String
        public var value: Int64
        public init(name: String, value: Int64) {
            self.name = name
            self.value = value
        }
    }
    public var size: Int
    public var signed: Bool
    public var values: [Value]
    public init(size: Int, signed: Bool, values: [Value]) {
        self.size = size
        self.signed = signed
        self.values = values
    }
}

/// A named type in an archive.
public struct TypeDefinition: Sendable, Hashable, Codable, Identifiable {
    public enum Body: Sendable, Hashable, Codable {
        case structure(StructLayout)
        case union(StructLayout)
        case enumeration(EnumLayout)
        case typedef(TypeRef)
        case function(FunctionPrototype)
    }
    public enum Origin: String, Sendable, Hashable, Codable {
        /// Defined by a user or agent (C declarations, the type editor).
        case user
        /// From the curated Darwin/libc library.
        case builtin
        /// Proposed by struct recovery.
        case recovered
        /// Imported from debug information.
        case debugInfo = "debug_info"
        /// From a type library (`.seetil`, TypeLibraryFile.swift).
        case library
    }
    public enum Kind: String, Sendable, Codable, CaseIterable {
        case `struct`, union, `enum`, typedef, function
    }

    public var name: String
    public var body: Body
    public var origin: Origin
    public var comment: String?
    public var id: String { name }

    public init(name: String, body: Body, origin: Origin = .user, comment: String? = nil) {
        self.name = name
        self.body = body
        self.origin = origin
        self.comment = comment
    }

    public var kind: Kind {
        switch body {
        case .structure: .struct
        case .union: .union
        case .enumeration: .enum
        case .typedef: .typedef
        case .function: .function
        }
    }

    public var layout: StructLayout? {
        switch body {
        case .structure(let l), .union(let l): l
        default: nil
        }
    }

    /// Archive types this definition refers to (members, typedef target, prototype).
    public var referencedNames: Set<String> {
        switch body {
        case .structure(let l), .union(let l): l.members.reduce(into: Set<String>()) { $0.formUnion($1.type.referencedNames) }
        case .enumeration: []
        case .typedef(let t): t.referencedNames
        case .function(let f): f.referencedNames
        }
    }
}

/// A typed global variable.
public struct GlobalVariableType: Sendable, Hashable, Codable {
    public var type: TypeRef
    /// Name to give the global (nil keeps the program's name for the address).
    public var name: String?
    public init(type: TypeRef, name: String? = nil) {
        self.type = type
        self.name = name
    }
}

/// Sizes of C base types for a target (Darwin: LP64 on 64-bit, ILP32 on 32-bit).
public struct DataModel: Sendable, Hashable, Codable {
    public var pointerSize: Int
    public var longSize: Int
    public var wcharSize: Int
    public var enumSize: Int
    /// Layout of `__builtin_va_list` (nil: a `char *`, as on Darwin arm64, Windows and i386).
    public var vaList: VaListABI?

    public init(pointerSize: Int, longSize: Int? = nil, wcharSize: Int = 4, enumSize: Int = 4, vaList: VaListABI? = nil) {
        self.pointerSize = pointerSize
        self.longSize = longSize ?? pointerSize
        self.wcharSize = wcharSize
        self.enumSize = enumSize
        self.vaList = vaList
    }

    public static let lp64 = DataModel(pointerSize: 8)
    public static let ilp32 = DataModel(pointerSize: 4)

    /// The data model of a target: LLP64 with 2-byte `wchar_t` on Windows, LP64/ILP32
    /// elsewhere, and the target's `va_list` ABI.
    public static func forTarget(architecture: String, os: TargetOS) -> DataModel {
        let arch = architecture.lowercased()
        let is64 = ["arm64", "arm64e", "aarch64", "x86_64", "x86-64", "amd64", "x64", "ppc64", "riscv64", "mips64"].contains(arch)
        let ptr = is64 ? 8 : 4
        let isX64 = ["x86_64", "x86-64", "amd64", "x64"].contains(arch)
        let isA64 = ["arm64", "arm64e", "aarch64"].contains(arch)
        let isA32 = arch.hasPrefix("arm") && !isA64
        switch os {
        case .windows:
            return DataModel(pointerSize: ptr, longSize: 4, wcharSize: 2)
        case .darwin:
            return DataModel(pointerSize: ptr, vaList: isX64 ? .sysvX86_64 : nil)
        case .linux, .other:
            let va: VaListABI? = isX64 ? .sysvX86_64 : isA64 ? .aapcs64 : isA32 ? .aapcs32 : nil
            return DataModel(pointerSize: ptr, vaList: va)
        }
    }
}

/// Operating system families with different C ABIs.
public enum TargetOS: String, Sendable, Hashable, Codable {
    case darwin, linux, windows, other
}

/// How a target lays out `__builtin_va_list`.
public enum VaListABI: String, Sendable, Hashable, Codable {
    /// System V x86-64: `struct __va_list_tag[1]` (24 bytes: gp_offset, fp_offset,
    /// overflow_arg_area, reg_save_area); decays to a pointer as a parameter.
    case sysvX86_64 = "sysv_x86_64"
    /// AAPCS64 (Linux arm64): `struct __va_list` by value (32 bytes: __stack, __gr_top,
    /// __vr_top, __gr_offs, __vr_offs).
    case aapcs64
    /// AAPCS (32-bit ARM Linux): `struct __va_list { void *__ap; }`.
    case aapcs32

    /// The record behind the list (the parser defines it on demand).
    public var recordName: String {
        switch self {
        case .sysvX86_64: "__va_list_tag"
        case .aapcs64, .aapcs32: "__va_list"
        }
    }

    /// The type `__builtin_va_list` stands for.
    public var type: TypeRef {
        switch self {
        case .sysvX86_64: .array(.named(recordName), count: 1)
        case .aapcs64, .aapcs32: .named(recordName)
        }
    }
}

/// Resolves type names to definitions (the archive, the parser's scratch scope, ...).
public protocol TypeResolver {
    var dataModel: DataModel { get }
    func definition(named name: String) -> TypeDefinition?
}

public enum TypeLayoutError: Error, Sendable, Equatable, CustomStringConvertible {
    case unknownType(String)
    case incompleteType(String)
    case recursive(String)

    public var description: String {
        switch self {
        case .unknownType(let n): "unknown type '\(n)'"
        case .incompleteType(let n): "'\(n)' is an incomplete (forward-declared) type"
        case .recursive(let n): "'\(n)' contains itself"
        }
    }
}

// MARK: Sizes and alignment

extension TypeResolver {
    public func size(of t: TypeRef) throws(TypeLayoutError) -> Int {
        try sizeAndAlignment(of: t, visiting: []).size
    }

    public func alignment(of t: TypeRef) throws(TypeLayoutError) -> Int {
        try sizeAndAlignment(of: t, visiting: []).alignment
    }

    /// Size, or nil when it cannot be computed (unknown or incomplete type).
    public func sizeIfKnown(_ t: TypeRef) -> Int? { try? size(of: t) }

    func sizeAndAlignment(of t: TypeRef, visiting: Set<String>) throws(TypeLayoutError) -> (size: Int, alignment: Int) {
        let dm = dataModel
        switch t {
        case .void: return (1, 1)
        case .bool, .char: return (1, 1)
        case .int(let s, _): return (s, max(1, min(s, 16)))
        case .float(let s): return (s, s >= 10 ? 16 : max(1, s))
        case .undefined(let s): return (s, 1)
        case .pointer: return (dm.pointerSize, dm.pointerSize)
        case .array(let e, let n):
            let (s, a) = try sizeAndAlignment(of: e, visiting: visiting)
            return (s * max(0, n), a)
        case .function: return (1, 1)
        case .qualified(let inner, _): return try sizeAndAlignment(of: inner, visiting: visiting)
        case .named(let n):
            guard !visiting.contains(n) else { throw .recursive(n) }
            guard let d = definition(named: n) else { throw .unknownType(n) }
            switch d.body {
            case .structure(let l), .union(let l):
                if l.isOpaque { throw .incompleteType(n) }
                return (l.size, max(1, l.alignment))
            case .enumeration(let e): return (e.size, e.size)
            case .typedef(let target): return try sizeAndAlignment(of: target, visiting: visiting.union([n]))
            case .function: return (1, 1)
            }
        }
    }

    /// Follow typedefs to the underlying reference (top-level qualifiers are dropped).
    public func resolveTypedefs(_ t: TypeRef) -> TypeRef {
        var cur = t.unqualified
        var seen = Set<String>()
        while case .named(let n) = cur, let d = definition(named: n), case .typedef(let target) = d.body, seen.insert(n).inserted {
            cur = target.unqualified
        }
        return cur
    }

    /// Lay out members in declaration order with natural alignment (bitfields packed into
    /// storage units of their declared type, as Darwin's ABIs do). Offsets on input are ignored.
    /// `maxFieldAlignment` caps member alignment (`#pragma pack(n)`).
    public func layoutStruct(_ members: [Member], packed: Bool, alignment forced: Int? = nil, maxFieldAlignment: Int? = nil) throws(TypeLayoutError) -> StructLayout {
        var out: [Member] = []
        var offset = 0          // next free byte
        var bitCursor = 0       // next free bit, absolute (for bitfield runs)
        var inBits = false
        var align = 1
        for var m in members {
            let (s, a0) = try sizeAndAlignment(of: m.type, visiting: [])
            let a = packed ? 1 : min(a0, max(1, maxFieldAlignment ?? a0))
            if let width = m.bitSize {
                let unitBits = max(8, s * 8)
                if !inBits { bitCursor = offset * 8; inBits = true }
                if width == 0 {
                    // Zero width: close the current unit.
                    bitCursor = (bitCursor + unitBits - 1) / unitBits * unitBits
                    offset = bitCursor / 8
                    continue
                }
                var unitStart = packed ? bitCursor / 8 * 8 : bitCursor / unitBits * unitBits
                if !packed, bitCursor + width > unitStart + unitBits { unitStart += unitBits; bitCursor = unitStart }
                m.offset = unitStart / 8
                m.bitOffset = bitCursor - unitStart
                bitCursor += width
                offset = (bitCursor + 7) / 8
                align = max(align, a)
                out.append(m)
                continue
            }
            inBits = false
            if a > 1, offset % a != 0 { offset += a - offset % a }
            m.offset = offset
            m.bitOffset = nil
            offset += s
            align = max(align, a)
            out.append(m)
        }
        if let forced, forced > 0 { align = max(packed ? 1 : align, forced) }
        let size = align > 1 && offset % align != 0 ? offset + align - offset % align : offset
        return StructLayout(size: size, alignment: align, members: out, packed: packed)
    }

    public func layoutUnion(_ members: [Member], packed: Bool, maxFieldAlignment: Int? = nil) throws(TypeLayoutError) -> StructLayout {
        var size = 0, align = 1
        var out: [Member] = []
        for var m in members {
            let (s, a0) = try sizeAndAlignment(of: m.type, visiting: [])
            let a = min(a0, max(1, maxFieldAlignment ?? a0))
            m.offset = 0
            if m.isBitfield { m.bitOffset = 0 }
            size = max(size, m.isBitfield ? ((m.bitSize ?? 0) + 7) / 8 : s)
            align = max(align, packed ? 1 : a)
            out.append(m)
        }
        if align > 1, size % align != 0 { size += align - size % align }
        return StructLayout(size: size, alignment: align, members: out, packed: packed)
    }
}

// MARK: C rendering

public enum CRender {
    /// Name of a base/named type, e.g. "int", "unsigned long", "struct point".
    public static func baseName(_ t: TypeRef, resolver: (any TypeResolver)?) -> String {
        let dm = resolver?.dataModel ?? .lp64
        switch t {
        case .void: return "void"
        case .bool: return "bool"
        case .char: return "char"
        case .int(let s, let signed):
            switch s {
            case 2: return signed ? "short" : "unsigned short"
            case 4: return signed ? "int" : "unsigned int"
            case dm.longSize: return signed ? "long" : "unsigned long"
            case 8: return signed ? "long long" : "unsigned long long"
            default: return signed ? "int\(s * 8)_t" : "uint\(s * 8)_t"
            }
        case .float(let s):
            switch s {
            case 4: return "float"
            case 8: return "double"
            default: return "long double"
            }
        case .undefined(let s): return s == 1 ? "undefined" : "undefined\(s)"
        case .named(let n):
            guard let d = resolver?.definition(named: n) else { return n }
            switch d.kind {
            case .struct: return "struct \(n)"
            case .union: return "union \(n)"
            case .enum: return "enum \(n)"
            default: return n
            }
        case .pointer, .array, .function, .qualified: return declaration(t, name: "", resolver: resolver)
        }
    }

    /// A C declaration of `name` with type `t` (abstract when `name` is empty): `char *argv[]`.
    public static func declaration(_ t: TypeRef, name: String, resolver: (any TypeResolver)?) -> String {
        func go(_ t: TypeRef, _ inner: String) -> String {
            switch t {
            case .pointer(let p):
                let s = "*" + inner
                switch p {
                case .array, .function: return go(p, "(" + s + ")")
                default: return go(p, s)
                }
            case .array(let e, let n): return go(e, inner + "[\(n)]")
            case .function(let f):
                return go(f.returnType, inner + "(" + parameterList(f, resolver: resolver) + ")")
            case .qualified(let base, let q):
                if case .pointer(let p) = base {
                    // `char *const p`: the qualifier follows the star.
                    let s = "*" + q.cText + (inner.isEmpty ? "" : " " + inner)
                    switch p {
                    case .array, .function: return go(p, "(" + s + ")")
                    default: return go(p, s)
                    }
                }
                let b = q.cText + " " + baseName(base, resolver: resolver)
                return inner.isEmpty ? b : b + " " + inner
            default:
                let b = baseName(t, resolver: resolver)
                return inner.isEmpty ? b : b + (inner.hasPrefix("*") || inner.hasPrefix("(") ? " " : " ") + inner
            }
        }
        return go(t, name)
    }

    public static func parameterList(_ f: FunctionPrototype, resolver: (any TypeResolver)?) -> String {
        var parts = f.parameters.map { declaration($0.type, name: $0.name ?? "", resolver: resolver) }
        if f.variadic { parts.append("...") }
        return parts.isEmpty ? "void" : parts.joined(separator: ", ")
    }

    /// `size_t strlen(const char *s)` style prototype.
    public static func prototype(_ f: FunctionPrototype, name: String, resolver: (any TypeResolver)?) -> String {
        let cc = f.callingConvention.map { $0 + " " } ?? ""
        let decl = cc + name + "(" + parameterList(f, resolver: resolver) + ")"
        return declaration(f.returnType, name: decl, resolver: resolver)
    }

    /// Full C definition of an archive type (parseable by `CParser`).
    public static func definition(_ d: TypeDefinition, resolver: (any TypeResolver)?) -> String {
        switch d.body {
        case .structure(let l), .union(let l):
            let keyword = d.kind == .union ? "union" : "struct"
            if l.isOpaque { return "\(keyword) \(d.name);" }
            return structBody(keyword: keyword, name: d.name, layout: l, isUnion: d.kind == .union, resolver: resolver)
        case .enumeration(let e):
            let items = e.values.map { "    \($0.name) = \($0.value)" }.joined(separator: ",\n")
            let base = e.size == (resolver?.dataModel.enumSize ?? 4) && e.signed ? "" : " : " + baseName(.int(size: e.size, signed: e.signed), resolver: resolver)
            return "enum \(d.name)\(base) {\n\(items)\n};"
        case .typedef(let t):
            return "typedef " + declaration(t, name: d.name, resolver: resolver) + ";"
        case .function(let f):
            return "typedef " + prototype(f, name: d.name, resolver: resolver) + ";"
        }
    }

    /// Members with explicit gap fillers so offsets survive a parse round trip.
    static func structBody(keyword: String, name: String, layout l: StructLayout, isUnion: Bool, resolver: (any TypeResolver)?) -> String {
        var lines: [String] = []
        var packed = l.packed
        if !isUnion, let r = resolver {
            // Natural placement must reproduce every offset, or the struct is printed packed.
            for m in l.members where !m.isBitfield {
                if let a = try? r.alignment(of: m.type), a > 1, m.offset % a != 0 { packed = true }
            }
            if let natural = try? r.layoutStruct(l.members, packed: false), natural.size != l.size,
               l.size % max(1, natural.alignment) != 0 { packed = true }
        }
        var cursor = 0
        var gap = 0
        func filler(_ to: Int) {
            guard to > cursor else { return }
            lines.append("    undefined1 _gap_\(hex(cursor))[\(to - cursor)];")
            gap += 1
            cursor = to
        }
        var lastBitUnit: Int?
        for m in l.members {
            let size = resolver?.sizeIfKnown(m.type) ?? 0
            if !isUnion {
                if m.isBitfield {
                    if lastBitUnit != m.offset {
                        // New storage unit: fill up to it (natural placement handles alignment).
                        if packed || (m.offset > cursor && naturalOffset(cursor, m.type, resolver) < m.offset) { filler(m.offset) }
                    }
                } else if packed || naturalOffset(cursor, m.type, resolver) != m.offset {
                    filler(m.offset)
                }
            }
            var line = "    " + declaration(m.type, name: m.name, resolver: resolver)
            if let bits = m.bitSize { line += " : \(bits)" }
            line += ";"
            let at = m.isBitfield ? "\(hex(m.offset)).\(m.bitOffset ?? 0)" : hex(m.offset)
            line += isUnion ? "" : "  // \(at)"
            if let c = m.comment, !c.isEmpty { line += isUnion ? "  // \(c)" : " \(c)" }
            lines.append(line)
            if !isUnion {
                if m.isBitfield {
                    lastBitUnit = m.offset
                    cursor = max(cursor, m.offset + ((m.bitOffset ?? 0) + (m.bitSize ?? 0) + 7) / 8)
                } else {
                    lastBitUnit = nil
                    cursor = max(cursor, m.offset + size)
                }
            }
        }
        if !isUnion {
            let align = packed ? 1 : max(1, l.alignment)
            let rounded = cursor % align == 0 ? cursor : cursor + align - cursor % align
            if l.size > rounded || (packed && l.size > cursor) { filler(l.size) }
        }
        let attr = packed && !isUnion ? " __attribute__((packed))" : ""
        return "\(keyword)\(attr) \(name) {\n" + lines.joined(separator: "\n") + "\n};"
    }

    static func naturalOffset(_ cursor: Int, _ t: TypeRef, _ resolver: (any TypeResolver)?) -> Int {
        let a = (try? resolver?.alignment(of: t)) ?? 1
        guard a > 1, cursor % a != 0 else { return cursor }
        return cursor + a - cursor % a
    }

    static func hex(_ v: Int) -> String { "0x" + String(v, radix: 16) }
}

// MARK: Names

extension TypeRef {
    /// Short display string (`struct point *`).
    public func cName(_ resolver: (any TypeResolver)?) -> String { CRender.declaration(self, name: "", resolver: resolver) }
}
