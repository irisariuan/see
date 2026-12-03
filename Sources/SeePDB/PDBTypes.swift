import SeeCore
import Foundation

/// CodeView type leaf kinds read from the TPI and IPI streams.
enum LF {
    static let modifier: UInt16 = 0x1001, pointer: UInt16 = 0x1002, procedure: UInt16 = 0x1008, mfunction: UInt16 = 0x1009
    static let arglist: UInt16 = 0x1201, fieldlist: UInt16 = 0x1203, bitfield: UInt16 = 0x1205, methodlist: UInt16 = 0x1206
    static let bclass: UInt16 = 0x1400, vbclass: UInt16 = 0x1401, ivbclass: UInt16 = 0x1402, index: UInt16 = 0x1404
    static let vfunctab: UInt16 = 0x1409
    static let enumerate: UInt16 = 0x1502, array: UInt16 = 0x1503, class_: UInt16 = 0x1504, structure: UInt16 = 0x1505
    static let union: UInt16 = 0x1506, enum_: UInt16 = 0x1507, member: UInt16 = 0x150d, stmember: UInt16 = 0x150e
    static let method: UInt16 = 0x150f, nesttype: UInt16 = 0x1510, onemethod: UInt16 = 0x1511, interface: UInt16 = 0x1519
    static let funcID: UInt16 = 0x1601, mfuncID: UInt16 = 0x1602
}

public enum PDBTypeKind: String, Sendable, Codable, CaseIterable {
    case base, pointer, modifier, array, procedure
    case memberFunction = "member_function"
    case argList = "arg_list", fieldList = "field_list"
    case structure, `class`, union, enumeration, interface, bitfield
    case other
}

public struct PDBMember: Sendable, Hashable, Codable {
    public enum Kind: String, Sendable, Codable { case member, baseClass = "base_class", staticMember = "static_member" }
    public var kind: Kind
    public var name: String
    public var type: UInt32
    /// Byte offset (members and base classes).
    public var offset: UInt64
    /// For bitfield members: bit position inside the storage unit at `offset`, and width.
    public var bitOffset: Int?
    public var bitSize: Int?
}

public struct PDBEnumerator: Sendable, Hashable, Codable {
    public var name: String
    public var value: Int64
}

/// A virtual base class (`LF_VBCLASS`, or `LF_IVBCLASS` for one inherited indirectly).
public struct PDBVirtualBase: Sendable, Hashable, Codable {
    public var type: UInt32
    public var isIndirect: Bool
    /// Type of the virtual base pointer, its offset in the class, and the base's slot in the vbtable.
    public var vbptrType: UInt32
    public var vbptrOffset: Int64
    public var vbtableIndex: Int64
    public var access: PDBAccess
}

public enum PDBAccess: String, Sendable, Hashable, Codable {
    case none, `private`, protected, `public`
    init(attributes a: UInt16) { self = [.none, .private, .protected, .public][Int(a & 3)] }
}

/// A member function (`LF_ONEMETHOD`, or one entry of an `LF_METHOD` overload list).
public struct PDBMethod: Sendable, Hashable, Codable {
    public enum Kind: String, Sendable, Codable {
        case vanilla, virtual, `static`, friend
        case introducingVirtual = "introducing_virtual", pureVirtual = "pure_virtual", pureIntroducingVirtual = "pure_introducing_virtual"
    }
    public var name: String
    /// `LF_MFUNCTION` type of the method.
    public var type: UInt32
    public var kind: Kind
    public var access: PDBAccess
    /// Offset of the slot in the vtable, for introducing virtual methods.
    public var vtableOffset: UInt32?
    public var isCompilerGenerated: Bool

    init(name: String, type: UInt32, attributes a: UInt16, vtableOffset: UInt32?) {
        self.name = name
        self.type = type
        let kinds: [Kind] = [.vanilla, .virtual, .static, .friend, .introducingVirtual, .pureVirtual, .pureIntroducingVirtual, .vanilla]
        kind = kinds[Int((a >> 2) & 7)]
        access = PDBAccess(attributes: a)
        self.vtableOffset = vtableOffset
        isCompilerGenerated = a & 0x200 != 0
    }

    /// `mprop` 4 and 6 (introducing virtual) carry a vtable offset.
    static func introduces(_ attributes: UInt16) -> Bool { [4, 6].contains((attributes >> 2) & 7) }
}

/// A type declared inside a class (`LF_NESTTYPE`).
public struct PDBNestedType: Sendable, Hashable, Codable {
    public var name: String
    public var type: UInt32
}

/// One decoded TPI record (or a synthesized description of a base type index below 0x1000).
public struct PDBType: Sendable, Hashable {
    public var index: UInt32
    public var kind: PDBTypeKind
    public var leaf: UInt16
    public var name: String?
    public var uniqueName: String?
    /// Byte size (records, arrays, base types); nil when not stated.
    public var size: UInt64?
    /// Pointee (pointer), modified type (modifier), element (array), underlying (enum), return
    /// type (procedures), storage type (bitfield).
    public var target: UInt32 = 0
    public var fieldList: UInt32 = 0
    public var argList: UInt32 = 0
    public var isForwardReference = false
    public var isConst = false
    public var isVolatile = false
    /// LF_POINTER mode: 0 pointer, 1 lvalue reference, 2 data member pointer, 3 method pointer, 4 rvalue reference.
    public var pointerMode: Int = 0
    public var pointerSize: Int = 0
    /// LF_POINTER `ptrtype` (CV_PTR_NEAR32 = 0x0a, CV_PTR_64 = 0x0c, …); gives the size when the record has none.
    var ptrtype: Int = 0
    /// LF_MFUNCTION: the class and `this` types.
    public var classType: UInt32 = 0
    public var thisType: UInt32 = 0
    public var callingConvention: UInt8 = 0
    public var bitOffset: Int = 0
    public var bitSize: Int = 0
    /// Resolved from the field list (structure/class/union/enum).
    public var members: [PDBMember] = []
    public var enumerators: [PDBEnumerator] = []
    public var virtualBases: [PDBVirtualBase] = []
    public var methods: [PDBMethod] = []
    public var nestedTypes: [PDBNestedType] = []
    /// `LF_VFUNCTAB`: the type of the class's own vtable pointer (at offset 0), 0 when it has none.
    public var vfptrType: UInt32 = 0
    /// Resolved from the argument list (procedures).
    public var parameters: [UInt32] = []
    public var isVariadic = false

    public var isAggregate: Bool { [.structure, .class, .union, .interface].contains(kind) }
}

/// Base ("simple") type indices below 0x1000: low byte = kind, bits 8-11 = pointer mode.
public enum PDBBaseType {
    public enum Encoding: String, Sendable { case void, signed, unsigned, char, wchar, float, bool, hresult, none }

    /// (name, size, encoding) of a simple type kind, or nil when unknown.
    public static func info(_ kind: UInt32) -> (name: String, size: Int, encoding: Encoding)? {
        switch kind {
        case 0x00: ("<no type>", 0, .none)
        case 0x03: ("void", 0, .void)
        case 0x08: ("HRESULT", 4, .hresult)
        case 0x10: ("signed char", 1, .signed)
        case 0x20: ("unsigned char", 1, .unsigned)
        case 0x68: ("int8_t", 1, .signed)
        case 0x69: ("uint8_t", 1, .unsigned)
        case 0x70: ("char", 1, .char)
        case 0x71: ("wchar_t", 2, .wchar)
        case 0x7a: ("char16_t", 2, .wchar)
        case 0x7b: ("char32_t", 4, .unsigned)
        case 0x7c: ("char8_t", 1, .char)
        case 0x11: ("short", 2, .signed)
        case 0x21: ("unsigned short", 2, .unsigned)
        case 0x72: ("int16_t", 2, .signed)
        case 0x73: ("uint16_t", 2, .unsigned)
        case 0x12: ("long", 4, .signed)
        case 0x22: ("unsigned long", 4, .unsigned)
        case 0x74: ("int", 4, .signed)
        case 0x75: ("unsigned int", 4, .unsigned)
        case 0x13: ("__int64", 8, .signed)
        case 0x23: ("unsigned __int64", 8, .unsigned)
        case 0x76: ("int64_t", 8, .signed)
        case 0x77: ("uint64_t", 8, .unsigned)
        case 0x14, 0x78: ("__int128", 16, .signed)
        case 0x24, 0x79: ("unsigned __int128", 16, .unsigned)
        case 0x46: ("_Float16", 2, .float)
        case 0x40: ("float", 4, .float)
        case 0x45: ("float", 4, .float)
        case 0x41: ("double", 8, .float)
        case 0x42: ("long double", 10, .float)
        case 0x43: ("__float128", 16, .float)
        case 0x30: ("bool", 1, .bool)
        case 0x31: ("bool16", 2, .bool)
        case 0x32: ("bool32", 4, .bool)
        case 0x33: ("bool64", 8, .bool)
        default: nil
        }
    }

    /// Pointer size for a simple-type pointer mode (0 = not a pointer).
    public static func pointerSize(mode: UInt32) -> Int {
        switch mode {
        case 1: 2
        case 2, 3, 4: 4
        case 5: 6
        case 6: 8
        case 7: 16
        default: 0
        }
    }
}

/// All TPI types, indexed by type index. Built once, then read-only.
public struct PDBTypeTable: Sendable {
    public let firstIndex: UInt32
    public let types: [PDBType]
    /// Complete (non-forward) records by unique name and by name.
    let byUniqueName: [String: UInt32]
    let byName: [String: UInt32]
    /// Target machine pointer size (from the DBI machine), used for simple-type pointers.
    public let pointerSize: Int

    public static let empty = PDBTypeTable(firstIndex: 0x1000, types: [], pointerSize: 8)

    init(firstIndex: UInt32, types: [PDBType], pointerSize: Int) {
        self.firstIndex = firstIndex
        self.types = types
        self.pointerSize = pointerSize
        var u: [String: UInt32] = [:], n: [String: UInt32] = [:]
        for t in types where (t.isAggregate || t.kind == .enumeration) && !t.isForwardReference {
            if let un = t.uniqueName, u[un] == nil { u[un] = t.index }
            if let nm = t.name, n[nm] == nil { n[nm] = t.index }
        }
        byUniqueName = u
        byName = n
    }

    public var count: Int { types.count }
    public var indices: [UInt32] { types.map(\.index) }

    /// The record for a type index (synthesized for simple types below `firstIndex`).
    public subscript(_ ti: UInt32) -> PDBType? {
        if ti < firstIndex {
            let mode = (ti >> 8) & 0xf
            guard ti < 0x1000, let b = PDBBaseType.info(ti & 0xff) else { return nil }
            if mode != 0 {
                return PDBType(index: ti, kind: .pointer, leaf: 0, name: b.name + " *", size: UInt64(PDBBaseType.pointerSize(mode: mode)),
                               target: ti & 0xff, pointerSize: PDBBaseType.pointerSize(mode: mode))
            }
            return PDBType(index: ti, kind: .base, leaf: 0, name: b.name, size: UInt64(b.size))
        }
        let i = Int(ti - firstIndex)
        return i < types.count ? types[i] : nil
    }

    /// The complete definition for a forward reference (same unique name, else same name).
    public func definition(of ti: UInt32) -> UInt32 {
        guard let t = self[ti], t.isForwardReference else { return ti }
        if let u = t.uniqueName, let d = byUniqueName[u] { return d }
        if let n = t.name, let d = byName[n] { return d }
        return ti
    }

    /// The complete record or enum named `name`.
    public func lookup(name: String) -> UInt32? { byName[name] ?? byUniqueName[name] }

    /// Strips modifiers.
    public func stripped(_ ti: UInt32) -> UInt32 {
        var cur = ti
        for _ in 0..<32 {
            guard let t = self[cur], t.kind == .modifier else { break }
            cur = t.target
        }
        return cur
    }

    public func size(of ti: UInt32, depth: Int = 0) -> UInt64? {
        guard depth < 32, let t = self[definition(of: ti)] else { return nil }
        switch t.kind {
        case .base: return t.size
        case .pointer: return UInt64(t.pointerSize > 0 ? t.pointerSize : pointerSize)
        case .modifier: return size(of: t.target, depth: depth + 1)
        case .bitfield: return size(of: t.target, depth: depth + 1)
        case .enumeration: return size(of: t.target, depth: depth + 1)
        case .array, .structure, .class, .union, .interface: return t.isForwardReference ? nil : t.size
        default: return nil
        }
    }

    /// C-like spelling of a type ("const char *", "struct point", "int (int, char *)").
    public func name(of ti: UInt32, depth: Int = 0) -> String {
        guard depth < 24 else { return "…" }
        if ti == 0 { return "<no type>" }
        guard let t = self[ti] else { return String(format: "<type 0x%x>", ti) }
        switch t.kind {
        case .base: return t.name ?? "?"
        case .pointer:
            if ti < firstIndex { return t.name ?? "?" }
            let sigil = t.pointerMode == 1 ? "&" : t.pointerMode == 4 ? "&&" : "*"
            if let p = self[stripped(t.target)], p.kind == .procedure || p.kind == .memberFunction {
                return "\(name(of: p.target, depth: depth + 1)) (\(sigil))(\(p.parameters.map { name(of: $0, depth: depth + 1) }.joined(separator: ", ")))"
            }
            return name(of: t.target, depth: depth + 1) + " " + sigil + (t.isConst ? " const" : "")
        case .modifier:
            var q: [String] = []
            if t.isConst { q.append("const") }
            if t.isVolatile { q.append("volatile") }
            return (q + [name(of: t.target, depth: depth + 1)]).joined(separator: " ")
        case .array:
            let elem = size(of: t.target) ?? 0
            let n = elem > 0 ? (t.size ?? 0) / elem : 0
            return "\(name(of: t.target, depth: depth + 1))[\(n)]"
        case .procedure, .memberFunction:
            let params = t.parameters.map { name(of: $0, depth: depth + 1) } + (t.isVariadic ? ["..."] : [])
            return "\(name(of: t.target, depth: depth + 1)) (\(params.joined(separator: ", ")))"
        case .structure, .class, .union, .interface, .enumeration:
            return t.name ?? String(format: "<anonymous 0x%x>", ti)
        case .bitfield:
            return "\(name(of: t.target, depth: depth + 1)) : \(t.bitSize)"
        default:
            return t.name ?? String(format: "<%@ 0x%x>", t.kind.rawValue, ti)
        }
    }

    /// Declaration of `name` with type `ti` ("int a", "char *p", "int v[4]").
    public func declaration(of ti: UInt32, named n: String) -> String {
        if let t = self[ti], t.kind == .array {
            let elem = size(of: t.target) ?? 0
            let count = elem > 0 ? (t.size ?? 0) / elem : 0
            return declaration(of: t.target, named: "\(n)[\(count)]")
        }
        let s = name(of: ti)
        return n.isEmpty ? s : (s.hasSuffix("*") || s.hasSuffix("&") ? s + n : s + " " + n)
    }

    /// Function signature for a procedure type ("int compute(point *, int)"); `name()` when
    /// `ti` is not a procedure type.
    public func signature(of ti: UInt32, named n: String) -> String {
        guard let t = self[ti], t.kind == .procedure || t.kind == .memberFunction else { return n + "()" }
        let params = t.parameters.map { name(of: $0) } + (t.isVariadic ? ["..."] : [])
        return "\(name(of: t.target)) \(n)(\(params.joined(separator: ", ")))"
    }

    /// Multi-line layout dump of a record or enum.
    public func layout(of ti: UInt32) -> String {
        let d = definition(of: ti)
        guard let t = self[d] else { return name(of: ti) }
        switch t.kind {
        case .structure, .class, .union, .interface:
            let kw = t.kind == .union ? "union" : t.kind == .class ? "class" : "struct"
            var lines = ["\(kw) \(t.name ?? "<anonymous>") {" + (t.size.map { String(format: " // size 0x%llx", $0) } ?? " // incomplete")]
            for v in t.virtualBases {
                lines.append("  virtual  base \(name(of: v.type));" + (v.isIndirect ? " // indirect" : "") + " // vbptr +0x\(String(v.vbptrOffset, radix: 16)), slot \(v.vbtableIndex)")
            }
            if t.vfptrType != 0 { lines.append("  +0x0     vfptr;") }
            for n in t.nestedTypes { lines.append("  typedef  \(name(of: n.type)) \(n.name);") }
            for m in t.members {
                let storage = self[m.type].flatMap { $0.kind == .bitfield ? $0.target : nil } ?? m.type
                let decl = declaration(of: storage, named: m.name)
                let bits = m.bitSize.map { " : \($0)" } ?? ""
                let where_ = m.kind == .staticMember ? "static" : String(format: "+0x%llx", m.offset) + (m.bitOffset.map { ".\($0)" } ?? "")
                let prefix = m.kind == .baseClass ? "base " : ""
                lines.append("  \(where_.padding(toLength: max(where_.count, 8), withPad: " ", startingAt: 0)) \(prefix)\(decl)\(bits);")
            }
            for m in t.methods {
                let kw = switch m.kind {
                case .virtual, .introducingVirtual: "virtual "
                case .pureVirtual, .pureIntroducingVirtual: "virtual "
                case .static: "static "
                default: ""
                }
                let pure = m.kind == .pureVirtual || m.kind == .pureIntroducingVirtual ? " = 0" : ""
                let slot = m.vtableOffset.map { " // vtable +0x\(String($0, radix: 16))" } ?? ""
                lines.append("  method   \(kw)\(signature(of: m.type, named: m.name))\(pure);\(slot)")
            }
            lines.append("};")
            return lines.joined(separator: "\n")
        case .enumeration:
            var lines = ["enum \(t.name ?? "<anonymous>") : \(name(of: t.target)) {"]
            for e in t.enumerators { lines.append("  \(e.name) = \(e.value),") }
            lines.append("};")
            return lines.joined(separator: "\n")
        default:
            return name(of: ti)
        }
    }

    // MARK: Parsing

    /// Decodes the TPI stream (stream 2). Returns an empty table for a missing or damaged stream
    /// and records the problem in `diagnostics`.
    /// PDB 2.0 (`pdb20`) TPI streams have the VC 4.0 header: u32 version, u16 first and
    /// end index, u32 record bytes, u16 hash stream (16 bytes with padding).
    static func parse(_ stream: MSFStream?, pointerSize: Int, pdb20: Bool = false, diagnostics: inout [String]) -> PDBTypeTable {
        guard let s = stream else { diagnostics.append("no TPI stream"); return PDBTypeTable(firstIndex: 0x1000, types: [], pointerSize: pointerSize) }
        let header: (Int, UInt32, UInt32, Int)?
        if pdb20 {
            // The records start after the hash stream number, padded (16) or packed (14); a header
            // without it (12) is accepted too. The size whose records fill the stream exactly wins.
            header = s.u16(at: 4).flatMap { b in s.u16(at: 6).flatMap { e in s.u32(at: 8).map { cb -> (Int, UInt32, UInt32, Int) in
                let size = [16, 14, 12].first { h in
                    guard h + Int(cb) <= s.size else { return false }
                    var n = 0, endOff = h
                    s.forEachRecord(from: h, to: h + Int(cb)) { _, off, r in n += 1; endOff = off + 4 + r.bytes.count; return true }
                    return endOff == h + Int(cb) && n == Int(e) - Int(b)
                } ?? 16
                return (size, UInt32(b), UInt32(e), Int(cb))
            } } }
        } else {
            header = s.u32(at: 4).flatMap { h in s.u32(at: 8).flatMap { b in s.u32(at: 12).flatMap { e in s.u32(at: 16).map { (Int(h), b, e, Int($0)) } } } }
        }
        guard let (headerSize, begin, end, recordBytes) = header, headerSize >= (pdb20 ? 12 : 56), begin >= 0x1000, end >= begin else {
            diagnostics.append("TPI header is damaged")
            return PDBTypeTable(firstIndex: 0x1000, types: [], pointerSize: pointerSize)
        }
        return build(s, headerSize: headerSize, begin: begin, expected: Int(min(end - begin, 10_000_000)), recordBytes: recordBytes,
                     pointerSize: pointerSize, diagnostics: &diagnostics)
    }

    /// The type records at `headerSize ..< headerSize + recordBytes`, numbered from `begin`.
    /// `expected` nil: as many as there are (an object file's `.debug$T`).
    static func build(_ s: MSFStream, headerSize: Int, begin: UInt32, expected: Int?, recordBytes: Int, pointerSize: Int,
                      diagnostics: inout [String]) -> PDBTypeTable {
        var raw: [PDBType] = []
        let checkCount = expected != nil
        let expected = expected ?? 10_000_000
        raw.reserveCapacity(min(expected, s.size / 8))
        var ti = begin
        s.forEachRecord(from: headerSize, to: headerSize + recordBytes) { kind, _, data in
            raw.append(decode(kind: kind, index: ti, data))
            ti += 1
            return raw.count < expected
        }
        if checkCount, raw.count < expected { diagnostics.append("TPI holds \(raw.count) of \(expected) type records (truncated or damaged)") }
        var table = PDBTypeTable(firstIndex: begin, types: raw, pointerSize: pointerSize)
        table = table.resolvingLists(stream: s, headerSize: headerSize, recordBytes: recordBytes)
        return table
    }

    /// Decodes one type record (field lists and argument lists are decoded on resolution).
    static func decode(kind leaf: UInt16, index: UInt32, _ data: RecordReader) -> PDBType {
        var r = data
        var t = PDBType(index: index, kind: .other, leaf: leaf)
        switch leaf {
        case LF.modifier:
            t.kind = .modifier
            t.target = r.u32()
            let attrs = r.u16()
            t.isConst = attrs & 1 != 0
            t.isVolatile = attrs & 2 != 0
        case LF.pointer:
            t.kind = .pointer
            t.target = r.u32()
            let attrs = r.u32()
            t.ptrtype = Int(attrs & 0x1f)
            t.pointerMode = Int((attrs >> 5) & 7)
            t.pointerSize = Int((attrs >> 13) & 0x3f)
            t.isConst = attrs & 0x400 != 0
            t.isVolatile = attrs & 0x200 != 0
            if t.pointerMode == 2 || t.pointerMode == 3 { t.classType = r.u32() }
            t.size = UInt64(t.pointerSize)
        case LF.procedure:
            t.kind = .procedure
            t.target = r.u32()
            t.callingConvention = r.u8()
            _ = r.u8()
            _ = r.u16()
            t.argList = r.u32()
        case LF.mfunction:
            t.kind = .memberFunction
            t.target = r.u32()
            t.classType = r.u32()
            t.thisType = r.u32()
            t.callingConvention = r.u8()
            _ = r.u8()
            _ = r.u16()
            t.argList = r.u32()
        case LF.arglist:
            t.kind = .argList
        case LF.fieldlist:
            t.kind = .fieldList
        case LF.bitfield:
            t.kind = .bitfield
            t.target = r.u32()
            t.bitSize = Int(r.u8())
            t.bitOffset = Int(r.u8())
        case LF.array:
            t.kind = .array
            t.target = r.u32()
            _ = r.u32() // index type
            t.size = r.numeric().map { UInt64(bitPattern: $0) }
            let n = r.cString()
            t.name = n.isEmpty ? nil : n
        case LF.class_, LF.structure, LF.interface:
            t.kind = leaf == LF.class_ ? .class : leaf == LF.interface ? .interface : .structure
            _ = r.u16() // member count
            let props = r.u16()
            t.fieldList = r.u32()
            _ = r.u32() // derived-from list
            _ = r.u32() // vtable shape
            t.size = r.numeric().map { UInt64(bitPattern: $0) }
            t.isForwardReference = props & 0x80 != 0
            t.name = r.cString()
            if props & 0x200 != 0 { t.uniqueName = r.cString() }
        case LF.union:
            t.kind = .union
            _ = r.u16()
            let props = r.u16()
            t.fieldList = r.u32()
            t.size = r.numeric().map { UInt64(bitPattern: $0) }
            t.isForwardReference = props & 0x80 != 0
            t.name = r.cString()
            if props & 0x200 != 0 { t.uniqueName = r.cString() }
        case LF.enum_:
            t.kind = .enumeration
            _ = r.u16()
            let props = r.u16()
            t.target = r.u32()
            t.fieldList = r.u32()
            t.isForwardReference = props & 0x80 != 0
            t.name = r.cString()
            if props & 0x200 != 0 { t.uniqueName = r.cString() }
        default:
            decodeLegacy(leaf: leaf, &r, into: &t)
        }
        if t.kind == .pointer, t.pointerSize == 0 { t.pointerSize = pointerSize(ptrtype: t.ptrtype); t.size = UInt64(t.pointerSize) }
        if let n = t.name, n.isEmpty || n == "<unnamed-tag>" || n == "<anonymous-tag>" || n.hasPrefix("<unnamed-type-") { t.name = nil }
        return t
    }

    /// Byte size of a pointer by its `ptrtype`, when the record does not state one (0 = unknown:
    /// the table's machine pointer size is used).
    static func pointerSize(ptrtype: Int) -> Int {
        switch ptrtype {
        case 0x0a: 4 // near32
        case 0x0b: 6 // far32
        case 0x0c: 8 // 64-bit
        case 0x0d: 16 // 128-bit
        default: 0
        }
    }

    /// The PDB 2.0 `_16t` leaves (16-bit type indices) and the VC 5–6 `_ST` leaves (32-bit
    /// indices, length-prefixed names), decoded into the same model as the current leaves.
    static func decodeLegacy(leaf: UInt16, _ r: inout RecordReader, into t: inout PDBType) {
        func ti16() -> UInt32 { UInt32(r.u16()) }
        switch leaf {
        case 0x0001: // LF_MODIFIER_16t
            t.kind = .modifier
            let attrs = r.u16()
            t.target = ti16()
            t.isConst = attrs & 1 != 0
            t.isVolatile = attrs & 2 != 0
        case 0x0002: // LF_POINTER_16t
            t.kind = .pointer
            let attrs = r.u16()
            t.target = ti16()
            t.ptrtype = Int(attrs & 0x1f)
            t.pointerMode = Int((attrs >> 5) & 7)
            t.isVolatile = attrs & 0x200 != 0
            t.isConst = attrs & 0x400 != 0
            if t.pointerMode == 2 || t.pointerMode == 3 { t.classType = ti16() }
            // near 16 = 2 bytes; far / huge = 4.
            t.pointerSize = pointerSize(ptrtype: t.ptrtype) != 0 ? pointerSize(ptrtype: t.ptrtype) : t.ptrtype == 0 ? 2 : 4
            t.size = UInt64(t.pointerSize)
        case 0x0003, 0x1003: // LF_ARRAY_16t, LF_ARRAY_ST
            t.kind = .array
            if leaf == 0x0003 { t.target = ti16(); _ = r.u16() } else { t.target = r.u32(); _ = r.u32() }
            t.size = r.numeric().map { UInt64(bitPattern: $0) }
            let n = r.pascalString()
            t.name = n.isEmpty ? nil : n
        case 0x0004, 0x0005, 0x1004, 0x1005: // LF_CLASS/STRUCTURE _16t and _ST
            t.kind = leaf & 0xff == 4 ? .class : .structure
            let props: UInt16
            if leaf < 0x1000 {
                _ = r.u16(); t.fieldList = ti16(); props = r.u16(); _ = r.u16(); _ = r.u16()
            } else {
                _ = r.u16(); props = r.u16(); t.fieldList = r.u32(); _ = r.u32(); _ = r.u32()
            }
            t.size = r.numeric().map { UInt64(bitPattern: $0) }
            t.isForwardReference = props & 0x80 != 0
            t.name = r.pascalString()
        case 0x0006, 0x1006: // LF_UNION_16t, LF_UNION_ST
            t.kind = .union
            let props: UInt16
            if leaf < 0x1000 { _ = r.u16(); t.fieldList = ti16(); props = r.u16() } else { _ = r.u16(); props = r.u16(); t.fieldList = r.u32() }
            t.size = r.numeric().map { UInt64(bitPattern: $0) }
            t.isForwardReference = props & 0x80 != 0
            t.name = r.pascalString()
        case 0x0007, 0x1007: // LF_ENUM_16t, LF_ENUM_ST
            t.kind = .enumeration
            let props: UInt16
            if leaf < 0x1000 {
                _ = r.u16(); t.target = ti16(); t.fieldList = ti16(); props = r.u16()
            } else {
                _ = r.u16(); props = r.u16(); t.target = r.u32(); t.fieldList = r.u32()
            }
            t.isForwardReference = props & 0x80 != 0
            t.name = r.pascalString()
        case 0x0008: // LF_PROCEDURE_16t
            t.kind = .procedure
            t.target = ti16()
            t.callingConvention = r.u8()
            _ = r.u8(); _ = r.u16()
            t.argList = ti16()
        case 0x0009: // LF_MFUNCTION_16t
            t.kind = .memberFunction
            t.target = ti16(); t.classType = ti16(); t.thisType = ti16()
            t.callingConvention = r.u8()
            _ = r.u8(); _ = r.u16()
            t.argList = ti16()
        case 0x0201: t.kind = .argList
        case 0x0204: t.kind = .fieldList
        case 0x0206: // LF_BITFIELD_16t
            t.kind = .bitfield
            t.bitSize = Int(r.u8())
            t.bitOffset = Int(r.u8())
            t.target = ti16()
        default:
            break
        }
    }

    /// Fills `members`/`enumerators` from field lists and `parameters` from argument lists.
    func resolvingLists(stream s: MSFStream, headerSize: Int, recordBytes: Int) -> PDBTypeTable {
        // Field lists and arg lists are re-read from the stream by record offset.
        var offsets: [Int] = []
        offsets.reserveCapacity(types.count)
        s.forEachRecord(from: headerSize, to: headerSize + recordBytes) { _, off, _ in
            offsets.append(off)
            return offsets.count < types.count
        }
        func withRecord<R>(_ ti: UInt32, _ body: (UInt16, RecordReader) -> R) -> R? {
            guard ti >= firstIndex else { return nil }
            let i = Int(ti - firstIndex)
            guard i < offsets.count, let len = s.u16(at: offsets[i]).map(Int.init), len >= 2, let kind = s.u16(at: offsets[i] + 2) else { return nil }
            return s.withBytes(at: offsets[i] + 4, count: len - 2) { body(kind, RecordReader($0)) }
        }
        var out = types
        for i in out.indices {
            switch out[i].kind {
            case .structure, .class, .union, .interface, .enumeration:
                guard out[i].fieldList != 0 else { continue }
                var f = FieldList()
                var list = out[i].fieldList
                var visited = Set<UInt32>()
                let methodList: (UInt32) -> [MethodListEntry] = { ti in
                    withRecord(ti) { kind, r in
                        kind == LF.methodlist || kind == 0x0207 ? Self.parseMethodList(r, sixteenBit: kind == 0x0207) : []
                    } ?? []
                }
                while list != 0, visited.insert(list).inserted, visited.count < 64 {
                    let next = withRecord(list) { kind, r -> UInt32 in
                        guard kind == LF.fieldlist || kind == 0x0204 else { return 0 }
                        return Self.parseFieldList(r, into: &f, methodList: methodList)
                    } ?? 0
                    list = next
                }
                // Bitfield members: storage type + bit position come from LF_BITFIELD.
                for m in f.members.indices where f.members[m].kind == .member {
                    if let bt = self[f.members[m].type], bt.kind == .bitfield {
                        f.members[m].bitOffset = bt.bitOffset
                        f.members[m].bitSize = bt.bitSize
                    }
                }
                out[i].members = f.members
                out[i].enumerators = f.enumerators
                out[i].virtualBases = f.virtualBases
                out[i].methods = f.methods
                out[i].nestedTypes = f.nestedTypes
                out[i].vfptrType = f.vfptrType
            case .procedure, .memberFunction:
                guard out[i].argList != 0 else { continue }
                let args = withRecord(out[i].argList) { kind, r -> [UInt32] in
                    var rr = r
                    var a: [UInt32] = []
                    if kind == LF.arglist {
                        let n = Int(rr.u32())
                        for _ in 0..<min(n, rr.remaining / 4) { a.append(rr.u32()) }
                    } else if kind == 0x0201 { // LF_ARGLIST_16t
                        let n = Int(rr.u16())
                        for _ in 0..<min(n, rr.remaining / 2) { a.append(UInt32(rr.u16())) }
                    }
                    return a
                } ?? []
                if args.last == 0 { out[i].isVariadic = true; out[i].parameters = Array(args.dropLast()) } else { out[i].parameters = args }
            default:
                continue
            }
        }
        return PDBTypeTable(firstIndex: firstIndex, types: out, pointerSize: pointerSize)
    }

    /// What a field list (and its `LF_INDEX` continuations) declares.
    struct FieldList {
        var members: [PDBMember] = []
        var enumerators: [PDBEnumerator] = []
        var virtualBases: [PDBVirtualBase] = []
        var methods: [PDBMethod] = []
        var nestedTypes: [PDBNestedType] = []
        var vfptrType: UInt32 = 0
    }

    /// One `LF_METHODLIST` entry: attributes, method type and (introducing virtual) vtable offset.
    typealias MethodListEntry = (attributes: UInt16, type: UInt32, vtableOffset: UInt32?)

    /// Parses an LF_FIELDLIST body: the current leaves, the VC 5–6 `_ST` leaves (length-prefixed
    /// names) and the PDB 2.0 `_16t` leaves (16-bit type indices). Returns the LF_INDEX continuation
    /// (0 when none). Stops at the first unknown sub-record, whose length cannot be known.
    /// `methodList` resolves an `LF_METHOD` overload list.
    static func parseFieldList(_ data: RecordReader, into f: inout FieldList, methodList: (UInt32) -> [MethodListEntry] = { _ in [] }) -> UInt32 {
        var r = data
        var continuation: UInt32 = 0
        func ti16() -> UInt32 { UInt32(r.u16()) }
        while r.remaining >= 2 {
            // Sub-records are padded to 4 bytes with LF_PAD bytes (0xF0 | n).
            if let b = r.bytes.count > r.offset ? r.bytes[r.offset] : nil, b >= 0xf0 { r.skip(Int(b & 0x0f) == 0 ? 1 : Int(b & 0x0f)); continue }
            let leaf = r.u16()
            let pascal = leaf < 0x1000 || (leaf >= 0x1400 && leaf < 0x1500) && leaf != LF.bclass && leaf != LF.vbclass && leaf != LF.ivbclass
            func name() -> String { pascal ? r.pascalString() : r.cString() }
            switch leaf {
            case LF.member, 0x1405, 0x0406:
                let type: UInt32, attrs: UInt16
                if leaf == 0x0406 { type = ti16(); attrs = r.u16() } else { attrs = r.u16(); type = r.u32() }
                _ = attrs
                guard let off = r.numeric() else { return continuation }
                f.members.append(PDBMember(kind: .member, name: name(), type: type, offset: UInt64(bitPattern: off)))
            case LF.stmember, 0x1406, 0x0407:
                let type: UInt32
                if leaf == 0x0407 { type = ti16(); _ = r.u16() } else { _ = r.u16(); type = r.u32() }
                f.members.append(PDBMember(kind: .staticMember, name: name(), type: type, offset: 0))
            case LF.bclass, 0x0400:
                let type: UInt32
                if leaf == 0x0400 { type = ti16(); _ = r.u16() } else { _ = r.u16(); type = r.u32() }
                guard let off = r.numeric() else { return continuation }
                f.members.append(PDBMember(kind: .baseClass, name: "", type: type, offset: UInt64(bitPattern: off)))
            case LF.vbclass, LF.ivbclass, 0x0401, 0x0402:
                let attrs: UInt16, base: UInt32, vbptr: UInt32
                if leaf < 0x1000 { base = ti16(); vbptr = ti16(); attrs = r.u16() } else { attrs = r.u16(); base = r.u32(); vbptr = r.u32() }
                guard let off = r.numeric(), let slot = r.numeric() else { return continuation }
                f.virtualBases.append(PDBVirtualBase(type: base, isIndirect: leaf == LF.ivbclass || leaf == 0x0402, vbptrType: vbptr,
                                                     vbptrOffset: off, vbtableIndex: slot, access: PDBAccess(attributes: attrs)))
            case LF.enumerate, 0x0403:
                _ = r.u16()
                guard let v = r.numeric() else { return continuation }
                f.enumerators.append(PDBEnumerator(name: name(), value: v))
            case LF.method, 0x1407, 0x0408:
                _ = r.u16() // overload count
                let list = leaf == 0x0408 ? ti16() : r.u32()
                let n = name()
                for e in methodList(list) { f.methods.append(PDBMethod(name: n, type: e.type, attributes: e.attributes, vtableOffset: e.vtableOffset)) }
            case LF.onemethod, 0x140b, 0x040c:
                let attrs = r.u16()
                let type = leaf == 0x040c ? ti16() : r.u32()
                let vt: UInt32? = PDBMethod.introduces(attrs) ? r.u32() : nil
                f.methods.append(PDBMethod(name: name(), type: type, attributes: attrs, vtableOffset: vt))
            case LF.nesttype, 0x1408, 0x0409, 0x1512:
                let type: UInt32
                if leaf == 0x0409 { type = ti16() } else { _ = r.u16(); type = r.u32() }
                f.nestedTypes.append(PDBNestedType(name: name(), type: type))
            case LF.vfunctab, 0x040a:
                if leaf == 0x040a { f.vfptrType = ti16() } else { _ = r.u16(); f.vfptrType = r.u32() }
            case 0x140c: // LF_VFUNCOFF
                _ = r.u16(); _ = r.u32(); _ = r.u32()
            case 0x150c, 0x140a: // LF_FRIENDFCN, LF_FRIENDCLS
                _ = r.u16(); _ = r.u32()
                if leaf == 0x150c { _ = r.cString() }
            case LF.index, 0x0404:
                if leaf == 0x0404 { continuation = ti16() } else { _ = r.u16(); continuation = r.u32() }
            default:
                return continuation
            }
        }
        return continuation
    }

    /// Entries of an `LF_METHODLIST` (or PDB 2.0 `LF_MLIST_16t`) body.
    static func parseMethodList(_ data: RecordReader, sixteenBit: Bool) -> [MethodListEntry] {
        var r = data
        var out: [MethodListEntry] = []
        while r.remaining >= (sixteenBit ? 4 : 8), out.count < 4096 {
            let attrs = r.u16()
            let type: UInt32
            if sixteenBit { type = UInt32(r.u16()) } else { _ = r.u16(); type = r.u32() }
            out.append((attrs, type, PDBMethod.introduces(attrs) ? r.u32() : nil))
        }
        return out
    }
}

/// Function ids from the IPI stream (stream 4): LF_FUNC_ID / LF_MFUNC_ID → function type and name.
struct PDBIdTable: Sendable {
    var functionTypes: [UInt32: UInt32] = [:]
    var functionNames: [UInt32: String] = [:]

    static func parse(_ stream: MSFStream?) -> PDBIdTable {
        var t = PDBIdTable()
        guard let s = stream, let headerSize = s.u32(at: 4).map(Int.init), let begin = s.u32(at: 8),
              let recordBytes = s.u32(at: 16).map(Int.init), headerSize >= 56 else { return t }
        return records(s, from: headerSize, to: headerSize + recordBytes, begin: begin)
    }

    /// Function ids among the records at `start..<end`, numbered from `begin` (an IPI stream, or
    /// an object file's `.debug$T`, where ids and types share one index space).
    static func records(_ s: MSFStream, from start: Int, to end: Int, begin: UInt32) -> PDBIdTable {
        var t = PDBIdTable()
        var ti = begin
        s.forEachRecord(from: start, to: end) { kind, _, data in
            var r = data
            if kind == LF.funcID || kind == LF.mfuncID {
                _ = r.u32() // scope / parent type
                t.functionTypes[ti] = r.u32()
                t.functionNames[ti] = r.cString()
            }
            ti += 1
            return true
        }
        return t
    }
}
