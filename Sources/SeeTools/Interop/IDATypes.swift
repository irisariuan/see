import SeeCore
import Foundation

/// IDA's serialized type strings (`type_t` sequences, typeinf.hpp) and TIL files, decoded to C.
///
/// Used for function prototypes and item types stored in ID0 (supvals 0x3000 type / 0x3001
/// argument names) and for the local types in the database's TIL section. Implemented from the
/// SDK's documented encoding: base types, pointers, arrays, functions, struct/union/enum
/// definitions and references, typedef names and `#ordinal` references. Unknown encodings make
/// the decoder return nil, and the caller reports a warning instead of guessing.
enum IDATypes {
    /// A decoded type.
    indirect enum T: Equatable {
        case base(String)
        case pointer(T)
        case array(T, Int)
        case function(ret: T, args: [T], varargs: Bool)
        case named(String)
        case structure(union: Bool, members: [T])
        case enumeration(size: Int, values: [Int64])
        case bitfield(bits: Int, unsigned: Bool)
    }

    struct Cursor {
        let b: [UInt8]
        var i = 0
        init(_ b: [UInt8]) { self.b = b }
        var atEnd: Bool { i >= b.count || b[i] == 0 }
        mutating func u8() -> UInt8? { guard i < b.count else { return nil }; defer { i += 1 }; return b[i] }
        func peek() -> UInt8? { i < b.count ? b[i] : nil }

        /// `dt`: 1 or 2 bytes, value + 1 (so no zero byte appears).
        mutating func dt() -> Int? {
            guard let v = u8(), v != 0 else { return nil }
            if v & 0x80 == 0 { return Int(v) - 1 }
            guard let w = u8(), w != 0 else { return nil }
            return (Int(v & 0x7F) | Int(w) << 7) - 1
        }

        /// `de`: 7 bits per continuation byte (high bit set), 6 bits in the last byte.
        mutating func de() -> UInt32? {
            var val: UInt32 = 0
            for _ in 0..<5 {
                guard let c = u8(), c != 0 else { return nil }
                if c & 0x80 == 0 { return val << 6 | UInt32(c & 0x3F) }
                val = val << 7 | UInt32(c & 0x7F)
            }
            return nil
        }

        /// A `dt`-length string (typedef names, field names).
        mutating func pstring() -> String? {
            guard let n = dt(), n >= 0, i + n <= b.count else { return nil }
            defer { i += n }
            return String(decoding: b[i..<(i + n)], as: UTF8.self)
        }

        /// Skip a type-attribute header (`TAH_BYTE` 0xFE) when present.
        mutating func skipAttributes() {
            guard peek() == 0xFE else { return }
            i += 1
            guard let bits = de() else { return }
            if bits & 0x10 != 0, let n = de() {  // TAH_HASATTRS: n (key, value) pairs
                for _ in 0..<n { _ = pstring(); _ = pstring() }
            }
        }
    }

    // MARK: Encoding helpers (tests build fixtures with these)

    static func encodeDT(_ n: Int) -> [UInt8] {
        let v = n + 1
        return v < 0x80 ? [UInt8(v)] : [UInt8(v & 0x7F) | 0x80, UInt8(v >> 7)]
    }

    static func encodeDE(_ v: UInt32) -> [UInt8] {
        var groups: [UInt8] = [UInt8(v & 0x3F)]
        var rest = v >> 6
        while rest != 0 { groups.insert(UInt8(rest & 0x7F) | 0x80, at: 0); rest >>= 7 }
        return groups
    }

    static func encodePString(_ s: String) -> [UInt8] { encodeDT(s.utf8.count) + Array(s.utf8) }

    // MARK: Decoding

    /// Decode one type at the cursor. `ordinals` resolves `#n` references to names.
    static func decode(_ c: inout Cursor, ordinals: [UInt32: String] = [:], depth: Int = 0) -> T? {
        guard depth < 32, let t = c.u8(), t != 0 else { return nil }
        let base = t & 0x0F, flags = t & 0x30
        switch base {
        case 0x00:  // BT_UNK
            switch flags {
            case 0x10: return .base("uint16_t")
            case 0x20: return .base("uint64_t")
            default: return .base("uint8_t")
            }
        case 0x01:  // BT_VOID (with size flags: unknown bytes)
            switch flags {
            case 0x10: return .base("uint8_t")
            case 0x20: return .base("uint32_t")
            case 0x30: return .array(.base("uint8_t"), 16)
            default: return .base("void")
            }
        case 0x02...0x07:
            let width = [0x02: 8, 0x03: 16, 0x04: 32, 0x05: 64, 0x06: 128, 0x07: 32][Int(base)] ?? 32
            if flags == 0x30 { return .base("char") }
            let unsigned = flags == 0x20
            if base == 0x07 { return .base(unsigned ? "unsigned int" : "int") }
            if width == 128 { return .array(.base(unsigned ? "uint64_t" : "int64_t"), 2) }
            return .base("\(unsigned ? "u" : "")int\(width)_t")
        case 0x08:  // BT_BOOL
            switch flags {
            case 0x10: return .base("uint8_t")
            case 0x20: return .base("uint16_t")
            case 0x30: return .base("uint32_t")
            default: return .base("_Bool")
            }
        case 0x09:  // BT_FLOAT
            switch flags {
            case 0x10: return .base("double")
            case 0x20: return .base("long double")
            case 0x30: return .base("uint16_t")  // special floats (half): keep the size
            default: return .base("float")
            }
        case 0x0A:  // BT_PTR
            if flags == 0x30 { // closure: a based pointer — keep a plain pointer
                if c.peek() == 0xFF { _ = c.u8(); _ = decode(&c, ordinals: ordinals, depth: depth + 1) } else { _ = c.u8() }
            }
            c.skipAttributes()
            guard let target = decode(&c, ordinals: ordinals, depth: depth + 1) else { return nil }
            return .pointer(target)
        case 0x0B:  // BT_ARRAY
            let n: Int
            if flags & 0x10 != 0 {
                guard let v = c.dt() else { return nil }
                n = v
            } else {
                guard let v = c.de(), c.de() != nil else { return nil }  // da: count, base
                n = Int(v)
            }
            c.skipAttributes()
            guard let e = decode(&c, ordinals: ordinals, depth: depth + 1) else { return nil }
            return .array(e, n)
        case 0x0C:  // BT_FUNC
            guard var cm = c.u8() else { return nil }
            if cm & 0xF0 == 0xA0 {  // CM_CC_SPOILED: skip the spoiled list, then the real cm
                let count = Int(cm & 0x0F)
                for _ in 0..<count { guard let r = c.u8() else { return nil }; if r == 0xFF { _ = c.u8() ; _ = c.u8() } }
                guard let real = c.u8() else { return nil }
                cm = real
            }
            c.skipAttributes()
            guard let ret = decode(&c, ordinals: ordinals, depth: depth + 1) else { return nil }
            let cc = cm & 0xF0
            if cc >= 0xD0 { return nil }  // __usercall-style argument locations: not decoded
            if cc == 0x20 { return .function(ret: ret, args: [], varargs: false) }  // CM_CC_VOIDARG
            guard let n = c.dt() else { return .function(ret: ret, args: [], varargs: cc == 0x40) }
            var args: [T] = []
            for _ in 0..<n {
                guard let a = decode(&c, ordinals: ordinals, depth: depth + 1) else { return nil }
                args.append(a)
            }
            return .function(ret: ret, args: args, varargs: cc == 0x40)
        case 0x0D:  // BT_COMPLEX
            if flags == 0x30 {  // typedef name
                guard let n = referenceName(&c, ordinals: ordinals) else { return nil }
                return .named(n)
            }
            guard let n = c.dt() else { return nil }
            if n == 0 {  // reference by name
                guard let name = referenceName(&c, ordinals: ordinals) else { return nil }
                return .named(name)
            }
            if flags == 0x20 {  // enum definition: n members
                c.skipAttributes()
                guard let bte = c.u8() else { return nil }
                let sz = Int(bte & 0x07)
                let size = sz == 0 ? 4 : 1 << (sz - 1)
                var values: [Int64] = []
                var v: Int64 = 0
                for _ in 0..<n {
                    guard let d = c.de() else { return nil }
                    var delta = UInt64(d)
                    if size > 4 { guard let hi = c.de() else { return nil }; delta |= UInt64(hi) << 32 }
                    v &+= Int64(bitPattern: delta)
                    values.append(v)
                }
                return .enumeration(size: size, values: values)
            }
            // struct/union: n = members << 3 | alignment
            let count = n >> 3
            if c.peek().map({ ($0 & 0xCF) == 0xC0 || ($0 & 0xCF) == 0xC1 }) == true { _ = c.u8() }  // sdacl
            c.skipAttributes()
            var members: [T] = []
            for _ in 0..<count {
                guard let m = decode(&c, ordinals: ordinals, depth: depth + 1) else { return nil }
                members.append(m)
                if c.peek().map({ ($0 & 0xCF) == 0xC0 || ($0 & 0xCF) == 0xC1 }) == true { _ = c.u8() }
            }
            return .structure(union: flags == 0x10, members: members)
        case 0x0E:  // BT_BITFIELD: dt (bits << 1 | unsigned)
            guard let v = c.dt() else { return nil }
            return .bitfield(bits: v >> 1, unsigned: v & 1 != 0)
        default:
            return nil
        }
    }

    /// A typedef/struct reference: a `dt` string, or `#` + `de` ordinal.
    static func referenceName(_ c: inout Cursor, ordinals: [UInt32: String]) -> String? {
        guard let s = c.pstring() else { return nil }
        guard s.hasPrefix("#") else { return s.isEmpty ? nil : s }
        var sub = Cursor(Array(s.utf8.dropFirst()))
        guard let ord = sub.de() else { return nil }
        return ordinals[ord] ?? "ordinal_\(ord)"
    }

    /// Argument names from a fields string (0x3001 supval or a TIL entry's fields).
    static func fieldNames(_ bytes: [UInt8]) -> [String] {
        var c = Cursor(bytes)
        var out: [String] = []
        while !c.atEnd, let s = c.pstring() { out.append(s) }
        return out
    }

    // MARK: Rendering

    /// C declaration of `t` declaring `name` (empty for an abstract declarator).
    static func render(_ t: T, _ name: String, argNames: [String] = []) -> String? {
        func decl(_ t: T, _ inner: String) -> String? {
            switch t {
            case .base(let b), .named(let b):
                return inner.isEmpty ? b : "\(b) \(inner)"
            case .pointer(let p):
                switch p {
                case .function, .array: return decl(p, "(*\(inner))")
                default: return decl(p, "*\(inner)")
                }
            case .array(let e, let n):
                return decl(e, "\(inner)[\(n)]")
            case .function(let ret, let args, let varargs):
                var parts: [String] = []
                for (i, a) in args.enumerated() {
                    let n = i < argNames.count && !argNames[i].isEmpty ? argNames[i] : ""
                    guard let d = render(a, n) else { return nil }
                    parts.append(d)
                }
                if varargs { parts.append("...") }
                return decl(ret, "\(inner)(\(parts.isEmpty ? "void" : parts.joined(separator: ", ")))")
            case .bitfield(_, let unsigned):
                return decl(.base(unsigned ? "unsigned int" : "int"), inner)
            case .structure, .enumeration:
                return nil  // anonymous inline definitions are not rendered
            }
        }
        return decl(t, name)
    }

    /// A C definition for a named TIL type.
    static func definition(name: String, type: T, fields: [String]) -> String? {
        switch type {
        case .structure(let union, let members):
            var lines: [String] = []
            for (i, m) in members.enumerated() {
                let n = i < fields.count && !fields[i].isEmpty ? InteropText.sanitizedName(fields[i]) : "field_\(i)"
                if case .bitfield(let bits, let unsigned) = m {
                    lines.append("    \(unsigned ? "unsigned int" : "int") \(n) : \(bits);")
                    continue
                }
                guard let d = render(m, n) else { return nil }
                lines.append("    \(d);")
            }
            return "\(union ? "union" : "struct") \(name) {\n\(lines.joined(separator: "\n"))\n};"
        case .enumeration(let size, let values):
            let items = values.enumerated().map { i, v in
                "    \(i < fields.count && !fields[i].isEmpty ? InteropText.sanitizedName(fields[i]) : "\(name)_\(i)") = \(v)"
            }
            let base = size == 4 ? "" : " : " + (size == 1 ? "uint8_t" : size == 2 ? "uint16_t" : "uint64_t")
            return "enum \(name)\(base) {\n\(items.joined(separator: ",\n"))\n};"
        default:
            if case .named(let n) = type, n == name { return nil }
            return render(type, name).map { "typedef \($0);" }
        }
    }

    // MARK: TIL files

    struct TILEntry: Equatable {
        var name: String
        var ordinal: UInt32?
        var type: [UInt8]
        var fields: [UInt8]
    }

    /// Named types of a TIL file (`IDATIL` header, symbol and type buckets).
    static func readTIL(_ data: [UInt8]) throws(SeeError) -> [TILEntry] {
        var c = Cursor(data)
        guard data.count > 16, String(decoding: data.prefix(6), as: UTF8.self) == "IDATIL" else {
            throw .invalidArgument(field: "til", message: "no IDATIL signature")
        }
        c.i = 6
        func u32() -> UInt32? {
            guard c.i + 4 <= data.count else { return nil }
            defer { c.i += 4 }
            return (0..<4).reduce(UInt32(0)) { $0 | UInt32(data[c.i + $1]) << (8 * UInt32($1)) }
        }
        func shortString() -> Bool {
            guard let n = c.u8(), c.i + Int(n) <= data.count else { return false }
            c.i += Int(n); return true
        }
        guard u32() != nil, let flags = u32(), shortString(), shortString() else { throw .malformed("truncated TIL header") }
        c.i += 6  // id, cm, size_i, size_b, size_e, def_align
        if flags & 0x0004 != 0 { c.i += 3 }  // TIL_ESI: size_s, size_l, size_ll
        if flags & 0x0100 != 0 { c.i += 1 }  // TIL_SLD: size_ldbl
        func bucket() -> (count: Int, bytes: [UInt8])? {
            guard let n = u32(), let len = u32() else { return nil }
            if flags & 0x0001 != 0 {  // TIL_ZIP
                guard let packed = u32(), c.i + Int(packed) <= data.count, packed > 2 else { return nil }
                let raw = Data(data[(c.i + 2)..<(c.i + Int(packed))])
                c.i += Int(packed)
                guard let out = try? (raw as NSData).decompressed(using: .zlib) else { return nil }
                return (Int(n), [UInt8](out as Data))
            }
            guard c.i + Int(len) <= data.count else { return nil }
            defer { c.i += Int(len) }
            return (Int(n), Array(data[c.i..<(c.i + Int(len))]))
        }
        guard bucket() != nil else { throw .malformed("cannot read the TIL symbol bucket") }
        if flags & 0x0010 != 0 { _ = u32() }  // TIL_ORD: number of ordinals
        if flags & 0x0020 != 0 {  // TIL_ALI: aliases (count, then ordinal pairs)
            if let n = u32() { c.i += Int(n) * 8 }
        }
        guard let types = bucket() else { throw .malformed("cannot read the TIL type bucket") }
        // Entry layout with and without the ordinal field; keep the one that parses cleanly.
        for withOrdinal in [flags & 0x0010 != 0, flags & 0x0010 == 0] {
            if let entries = parseEntries(types.bytes, count: types.count, withOrdinal: withOrdinal) { return entries }
        }
        throw .malformed("TIL type bucket has an unknown entry layout")
    }

    static func parseEntries(_ b: [UInt8], count: Int, withOrdinal: Bool) -> [TILEntry]? {
        var i = 0
        func zstring() -> [UInt8]? {
            guard let end = b[i...].firstIndex(of: 0) else { return nil }
            defer { i = end + 1 }
            return Array(b[i..<end])
        }
        var out: [TILEntry] = []
        for _ in 0..<count {
            guard i + 4 <= b.count else { return nil }
            i += 4  // flags
            guard let name = zstring() else { return nil }
            var ordinal: UInt32?
            if withOrdinal {
                guard i + 4 <= b.count else { return nil }
                ordinal = (0..<4).reduce(UInt32(0)) { $0 | UInt32(b[i + $1]) << (8 * UInt32($1)) }
                i += 4
            }
            guard let type = zstring(), let fields = zstring(), zstring() != nil, zstring() != nil, i < b.count else { return nil }
            i += 1  // sclass
            guard let first = type.first, first & 0x0F <= 0x0E, !name.isEmpty else { return nil }
            out.append(TILEntry(name: String(decoding: name, as: UTF8.self), ordinal: ordinal, type: type, fields: fields))
        }
        return i <= b.count ? out : nil
    }

    /// C definitions of a TIL's named types, and the ordinal → name map for references.
    static func definitions(_ entries: [TILEntry], warnings: inout [String]) -> (decls: [String], ordinals: [UInt32: String]) {
        var ordinals: [UInt32: String] = [:]
        for e in entries { if let o = e.ordinal { ordinals[o] = e.name } }
        var decls: [String] = []
        var failed = 0
        for e in entries {
            var c = Cursor(e.type)
            guard let t = decode(&c, ordinals: ordinals), let d = definition(name: e.name, type: t, fields: fieldNames(e.fields)) else {
                failed += 1; continue
            }
            decls.append(d)
        }
        if failed > 0 { warnings.append("\(failed) IDA local type(s) use an encoding See does not decode and were skipped") }
        return (decls, ordinals)
    }
}
