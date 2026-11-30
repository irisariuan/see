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
    /// LF_MFUNCTION: the class and `this` types.
    public var classType: UInt32 = 0
    public var thisType: UInt32 = 0
    public var callingConvention: UInt8 = 0
    public var bitOffset: Int = 0
    public var bitSize: Int = 0
    /// Resolved from the field list (structure/class/union/enum).
    public var members: [PDBMember] = []
    public var enumerators: [PDBEnumerator] = []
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
            for m in t.members {
                let storage = self[m.type].flatMap { $0.kind == .bitfield ? $0.target : nil } ?? m.type
                let decl = declaration(of: storage, named: m.name)
                let bits = m.bitSize.map { " : \($0)" } ?? ""
                let where_ = m.kind == .staticMember ? "static" : String(format: "+0x%llx", m.offset) + (m.bitOffset.map { ".\($0)" } ?? "")
                let prefix = m.kind == .baseClass ? "base " : ""
                lines.append("  \(where_.padding(toLength: max(where_.count, 8), withPad: " ", startingAt: 0)) \(prefix)\(decl)\(bits);")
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
    static func parse(_ stream: MSFStream?, pointerSize: Int, diagnostics: inout [String]) -> PDBTypeTable {
        guard let s = stream else { diagnostics.append("no TPI stream"); return PDBTypeTable(firstIndex: 0x1000, types: [], pointerSize: pointerSize) }
        guard let headerSize = s.u32(at: 4).map(Int.init), let begin = s.u32(at: 8), let end = s.u32(at: 12),
              let recordBytes = s.u32(at: 16).map(Int.init), headerSize >= 56, begin >= 0x1000, end >= begin else {
            diagnostics.append("TPI header is damaged")
            return PDBTypeTable(firstIndex: 0x1000, types: [], pointerSize: pointerSize)
        }
        var raw: [PDBType] = []
        let expected = Int(min(end - begin, 10_000_000))
        raw.reserveCapacity(min(expected, s.size / 8))
        var ti = begin
        s.forEachRecord(from: headerSize, to: headerSize + recordBytes) { kind, _, data in
            raw.append(decode(kind: kind, index: ti, data))
            ti += 1
            return raw.count < expected
        }
        if raw.count < expected { diagnostics.append("TPI holds \(raw.count) of \(expected) type records (truncated or damaged)") }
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
            break
        }
        if let n = t.name, n.isEmpty || n == "<unnamed-tag>" || n == "<anonymous-tag>" || n.hasPrefix("<unnamed-type-") { t.name = nil }
        return t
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
                var members: [PDBMember] = [], enums: [PDBEnumerator] = []
                var list = out[i].fieldList
                var visited = Set<UInt32>()
                while list != 0, visited.insert(list).inserted, visited.count < 64 {
                    let next = withRecord(list) { kind, r -> UInt32 in
                        guard kind == LF.fieldlist else { return 0 }
                        return Self.parseFieldList(r, members: &members, enumerators: &enums)
                    } ?? 0
                    list = next
                }
                // Bitfield members: storage type + bit position come from LF_BITFIELD.
                for m in members.indices where members[m].kind == .member {
                    if let bt = self[members[m].type], bt.kind == .bitfield {
                        members[m].bitOffset = bt.bitOffset
                        members[m].bitSize = bt.bitSize
                    }
                }
                out[i].members = members
                out[i].enumerators = enums
            case .procedure, .memberFunction:
                guard out[i].argList != 0 else { continue }
                let args = withRecord(out[i].argList) { kind, r -> [UInt32] in
                    guard kind == LF.arglist else { return [] }
                    var rr = r
                    let n = Int(rr.u32())
                    var a: [UInt32] = []
                    for _ in 0..<min(n, rr.remaining / 4) { a.append(rr.u32()) }
                    return a
                } ?? []
                if args.last == 0 { out[i].isVariadic = true; out[i].parameters = Array(args.dropLast()) } else { out[i].parameters = args }
            default:
                continue
            }
        }
        return PDBTypeTable(firstIndex: firstIndex, types: out, pointerSize: pointerSize)
    }

    /// Parses an LF_FIELDLIST body. Returns the LF_INDEX continuation (0 when none). Stops at
    /// the first unknown sub-record, whose length cannot be known.
    static func parseFieldList(_ data: RecordReader, members: inout [PDBMember], enumerators: inout [PDBEnumerator]) -> UInt32 {
        var r = data
        var continuation: UInt32 = 0
        while r.remaining >= 2 {
            // Sub-records are padded to 4 bytes with LF_PAD bytes (0xF0 | n).
            if let b = r.bytes.count > r.offset ? r.bytes[r.offset] : nil, b >= 0xf0 { r.skip(Int(b & 0x0f) == 0 ? 1 : Int(b & 0x0f)); continue }
            let leaf = r.u16()
            switch leaf {
            case LF.member:
                _ = r.u16()
                let type = r.u32()
                guard let off = r.numeric() else { return continuation }
                members.append(PDBMember(kind: .member, name: r.cString(), type: type, offset: UInt64(bitPattern: off)))
            case LF.stmember:
                _ = r.u16()
                let type = r.u32()
                members.append(PDBMember(kind: .staticMember, name: r.cString(), type: type, offset: 0))
            case LF.bclass:
                _ = r.u16()
                let type = r.u32()
                guard let off = r.numeric() else { return continuation }
                members.append(PDBMember(kind: .baseClass, name: "", type: type, offset: UInt64(bitPattern: off)))
            case LF.vbclass, LF.ivbclass:
                _ = r.u16()
                _ = r.u32(); _ = r.u32()
                guard r.numeric() != nil, r.numeric() != nil else { return continuation }
            case LF.enumerate:
                _ = r.u16()
                guard let v = r.numeric() else { return continuation }
                enumerators.append(PDBEnumerator(name: r.cString(), value: v))
            case LF.method:
                _ = r.u16(); _ = r.u32(); _ = r.cString()
            case LF.onemethod:
                let attrs = r.u16()
                _ = r.u32()
                let mprop = (attrs >> 2) & 7
                if mprop == 4 || mprop == 6 { _ = r.u32() } // introducing virtual: vtable offset
                _ = r.cString()
            case LF.nesttype:
                _ = r.u16(); _ = r.u32(); _ = r.cString()
            case LF.vfunctab:
                _ = r.u16(); _ = r.u32()
            case LF.index:
                _ = r.u16()
                continuation = r.u32()
            default:
                return continuation
            }
        }
        return continuation
    }
}

/// Function ids from the IPI stream (stream 4): LF_FUNC_ID / LF_MFUNC_ID → function type and name.
struct PDBIdTable: Sendable {
    var functionTypes: [UInt32: UInt32] = [:]

    static func parse(_ stream: MSFStream?) -> PDBIdTable {
        var t = PDBIdTable()
        guard let s = stream, let headerSize = s.u32(at: 4).map(Int.init), let begin = s.u32(at: 8),
              let recordBytes = s.u32(at: 16).map(Int.init), headerSize >= 56 else { return t }
        var ti = begin
        s.forEachRecord(from: headerSize, to: headerSize + recordBytes) { kind, _, data in
            var r = data
            if kind == LF.funcID || kind == LF.mfuncID {
                _ = r.u32() // scope / parent type
                t.functionTypes[ti] = r.u32()
            }
            ti += 1
            return true
        }
        return t
    }
}
