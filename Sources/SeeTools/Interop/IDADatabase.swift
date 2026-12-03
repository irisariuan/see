public import SeeCore
public import Foundation

/// Reads an IDA database (`.idb` 32-bit, `.i64` 64-bit) without IDA.
///
/// Parsed: the file header (old and new layouts), the ID0 section (stored or zlib-compressed),
/// its B-tree ("B-tree v2" of IDA 6–9 and "B-tree v 1.6" of IDA ≤ 5, full traversal with leaf key
/// prefix compression) and these netnodes: address names (tag `N`), regular and repeatable
/// comments (`S` 0/1), anterior/posterior extra comments (`S` 1000+/2000+), the `$ funcs` netnode
/// (function start and end from the packed `func_t`, function comments `C`/`R`) and the input
/// file name (`Root Node`). Not parsed: the TIL section (types, prototypes), NAM/SEG/ID1/ID2,
/// structs and enums, bookmarks, xrefs. See docs/interop.md.
public enum IDADatabase {
    public struct Record: Sendable, Equatable {
        public var key: [UInt8]
        public var value: [UInt8]
    }

    struct Reader {
        let d: [UInt8]
        func u8(_ o: Int) -> UInt8? { o >= 0 && o < d.count ? d[o] : nil }
        func u16(_ o: Int) -> Int? { o >= 0 && o + 2 <= d.count ? Int(d[o]) | Int(d[o + 1]) << 8 : nil }
        func u32(_ o: Int) -> UInt64? {
            guard o >= 0, o + 4 <= d.count else { return nil }
            return (0..<4).reduce(UInt64(0)) { $0 | UInt64(d[o + $1]) << (8 * UInt64($1)) }
        }
        func u64(_ o: Int) -> UInt64? {
            guard o >= 0, o + 8 <= d.count else { return nil }
            return (0..<8).reduce(UInt64(0)) { $0 | UInt64(d[o + $1]) << (8 * UInt64($1)) }
        }
    }

    /// The decompressed ID0 section and the database word size (4 or 8).
    public static func id0(of data: Data) throws(SeeError) -> (bytes: [UInt8], wordSize: Int) {
        let r = Reader(d: [UInt8](data))
        guard data.count >= 0x40, let magic = String(bytes: data.prefix(4), encoding: .ascii), magic.hasPrefix("IDA") else {
            throw .invalidArgument(field: "path", message: "not an IDA database (no IDA0/IDA1/IDA2 signature)")
        }
        let wordSize = magic == "IDA2" ? 8 : 4
        guard let version = r.u16(0x1E) else { throw .invalidArgument(field: "path", message: "truncated IDA header") }
        let newLayout = version >= 5
        guard let id0Offset = newLayout ? r.u64(0x06) : r.u32(0x06), id0Offset > 0, Int(id0Offset) < data.count else {
            throw .invalidArgument(field: "path", message: "IDA database has no ID0 section (packed or unsupported database version \(version))")
        }
        if r.u32(0x1A) != 0xAABB_CCDD {
            throw .invalidArgument(field: "path", message: "IDA header signature mismatch (unsupported database version \(version))")
        }
        let o = Int(id0Offset)
        guard let method = r.u8(o), let length = newLayout ? r.u64(o + 1) : r.u32(o + 1) else {
            throw .invalidArgument(field: "path", message: "truncated ID0 section header")
        }
        let start = o + (newLayout ? 9 : 5)
        guard length > 0, start + Int(length) <= data.count else { throw .invalidArgument(field: "path", message: "ID0 section runs past the end of the file") }
        let raw = data.subdata(in: start..<(start + Int(length)))
        switch method {
        case 0: return ([UInt8](raw), wordSize)
        case 2:
            // zlib: drop the 2-byte header; Foundation's .zlib is raw DEFLATE.
            guard raw.count > 2, let inflated = try? (raw.dropFirst(2) as NSData).decompressed(using: .zlib) else {
                throw .invalidArgument(field: "path", message: "cannot decompress the ID0 section")
            }
            return ([UInt8](inflated as Data), wordSize)
        default:
            throw .invalidArgument(field: "path", message: "unsupported ID0 compression method \(method)")
        }
    }

    /// The TIL section (local types): from the header offset (stored or zlib), else the first
    /// uncompressed `IDATIL` signature in the file. Nil when there is none.
    public static func til(of data: Data) -> [UInt8]? {
        let r = Reader(d: [UInt8](data))
        guard data.count >= 0x40, let version = r.u16(0x1E) else { return nil }
        let newLayout = version >= 5
        if let off = newLayout ? r.u64(0x30) : r.u32(0x28), off > 0, Int(off) + 9 < data.count {
            let o = Int(off)
            if let method = r.u8(o), let length = newLayout ? r.u64(o + 1) : r.u32(o + 1) {
                let start = o + (newLayout ? 9 : 5)
                if length > 6, start + Int(length) <= data.count {
                    let raw = data.subdata(in: start..<(start + Int(length)))
                    if method == 0, raw.starts(with: Data("IDATIL".utf8)) { return [UInt8](raw) }
                    if method == 2, raw.count > 2, let inflated = try? (raw.dropFirst(2) as NSData).decompressed(using: .zlib),
                       (inflated as Data).starts(with: Data("IDATIL".utf8)) { return [UInt8](inflated as Data) }
                }
            }
        }
        guard let at = data.range(of: Data("IDATIL".utf8)) else { return nil }
        return [UInt8](data[at.lowerBound...])
    }

    /// Every ID0 record in key order.
    public static func records(id0 bytes: [UInt8]) throws(SeeError) -> [Record] {
        let r = Reader(d: bytes)
        guard let pageSize = r.u16(4), pageSize > 0, let root = r.u32(6) else { throw .invalidArgument(field: "path", message: "bad ID0 B-tree header") }
        let sig = String(decoding: bytes[min(0x13, bytes.count)..<min(0x13 + 25, bytes.count)], as: UTF8.self)
        let v2: Bool
        if sig.hasPrefix("B-tree v2") { v2 = true } else if sig.hasPrefix("B-tree v 1.6") || sig.hasPrefix("B-tree v1.6") { v2 = false } else {
            throw .invalidArgument(field: "path", message: "unknown ID0 B-tree '\(sig.prefix(while: { $0 != "\0" }))'")
        }
        var out: [Record] = []
        var visited = Set<UInt64>()

        func record(_ page: Int, _ offset: Int) -> (key: [UInt8], value: [UInt8])? {
            let o = page + offset + (v2 ? 0 : 1)
            guard let kl = r.u16(o), o + 2 + kl + 2 <= bytes.count, let vl = r.u16(o + 2 + kl), o + 4 + kl + vl <= bytes.count else { return nil }
            return (Array(bytes[(o + 2)..<(o + 2 + kl)]), Array(bytes[(o + 4 + kl)..<(o + 4 + kl + vl)]))
        }

        func walk(_ pageNumber: UInt64, depth: Int) throws(SeeError) {
            guard depth < 64, visited.insert(pageNumber).inserted else { throw .invalidArgument(field: "path", message: "ID0 B-tree has a cycle") }
            let page = Int(pageNumber) * pageSize
            guard page + 6 <= bytes.count, let left = r.u32(page), let count = r.u16(page + 4) else {
                throw .invalidArgument(field: "path", message: "ID0 page \(pageNumber) is outside the section")
            }
            if left == 0 {
                var previous: [UInt8] = []
                for i in 0..<count {
                    let e = page + 6 + i * 6
                    let prefix: Int
                    let offset: Int
                    if v2 { guard let p = r.u16(e), let off = r.u16(e + 4) else { break }; prefix = p; offset = off }
                    else { guard let p = r.u8(e), let off = r.u16(e + 4) else { break }; prefix = Int(p); offset = off }
                    guard let (suffix, value) = record(page, offset) else { continue }
                    let key = Array(previous.prefix(prefix)) + suffix
                    out.append(Record(key: key, value: value))
                    previous = key
                }
            } else {
                try walk(left, depth: depth + 1)
                for i in 0..<count {
                    let e = page + 6 + i * 6
                    guard let child = r.u32(e), let offset = r.u16(e + 4) else { break }
                    if let (key, value) = record(page, offset) { out.append(Record(key: key, value: value)) }
                    try walk(child, depth: depth + 1)
                }
            }
        }
        try walk(root, depth: 0)
        return out
    }

    // MARK: Packed integers (func_t)

    /// IDA's packed dword; returns the value and bytes consumed.
    static func unpackDD(_ b: [UInt8], _ o: Int) -> (UInt64, Int)? {
        guard o < b.count else { return nil }
        let b0 = b[o]
        if b0 & 0x80 == 0 { return (UInt64(b0), 1) }
        if b0 & 0xC0 != 0xC0 { guard o + 1 < b.count else { return nil }; return (UInt64(b0 & 0x7F) << 8 | UInt64(b[o + 1]), 2) }
        if b0 & 0xE0 == 0xE0 {
            guard o + 4 < b.count else { return nil }
            let hi = UInt64(b[o + 1]) << 8 | UInt64(b[o + 2]), lo = UInt64(b[o + 3]) << 8 | UInt64(b[o + 4])
            return (hi << 16 | lo, 5)
        }
        guard o + 3 < b.count else { return nil }
        let hi = UInt64(b0 & 0x3F) << 8 | UInt64(b[o + 1]), lo = UInt64(b[o + 2]) << 8 | UInt64(b[o + 3])
        return (hi << 16 | lo, 4)
    }

    static func unpackAddress(_ b: [UInt8], _ o: Int, wordSize: Int) -> (UInt64, Int)? {
        guard let (lo, n1) = unpackDD(b, o) else { return nil }
        if wordSize == 4 { return (lo, n1) }
        guard let (hi, n2) = unpackDD(b, o + n1) else { return nil }
        return (hi << 32 &+ lo, n1 + n2)
    }

    /// Pack a dword the way IDA does (used by tests to build fixtures).
    public static func packDD(_ v: UInt32) -> [UInt8] {
        switch v {
        case 0..<0x80: [UInt8(v)]
        case 0x80..<0x4000: [UInt8(0x80 | (v >> 8)), UInt8(v & 0xFF)]
        case 0x4000..<0x2000_0000: [UInt8(0xC0 | (v >> 24)), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
        default: [0xFF, UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
        }
    }

    // MARK: Netnodes

    static func bigEndian(_ b: ArraySlice<UInt8>) -> UInt64 { b.reduce(0) { $0 << 8 | UInt64($1) } }
    static func littleEndian(_ b: [UInt8]) -> UInt64 { b.reversed().reduce(0) { $0 << 8 | UInt64($1) } }
    static func text(_ b: [UInt8]) -> String { String(decoding: b.prefix { $0 != 0 }, as: UTF8.self) }

    public static func read(_ data: Data) throws(SeeError) -> InteropAnalysis {
        let (id0, w) = try id0(of: data)
        let recs = try records(id0: id0)
        return analysis(from: recs, wordSize: w, til: til(of: data))
    }

    /// Decode netnodes from ID0 records (and local types from the TIL section, when given).
    public static func analysis(from records: [Record], wordSize w: Int, til: [UInt8]? = nil) -> InteropAnalysis {
        var out = InteropAnalysis(format: .idaDatabase)
        var ordinals: [UInt32: String] = [:]
        if let til {
            do throws(SeeError) {
                let entries = try IDATypes.readTIL(til)
                let (decls, ords) = IDATypes.definitions(entries, warnings: &out.warnings)
                out.types = decls
                ordinals = ords
            } catch {
                out.warnings.append("IDA local types (TIL section) not read: \(error.message)")
            }
        }
        var typeInfo: [UInt64: [UInt8]] = [:], fieldInfo: [UInt64: [UInt8]] = [:]
        let nodeBase: UInt64 = w == 8 ? 0xFF00_0000_0000_0000 : 0xFF00_0000
        var named: [String: UInt64] = [:]
        for r in records where r.key.first == UInt8(ascii: "N") {
            named[String(decoding: r.key.dropFirst(), as: UTF8.self)] = littleEndian(r.value)
        }
        let funcs = named["$ funcs"]
        let rootNode = named["Root Node"]
        var extra: [UInt64: [UInt64: String]] = [:]
        var functions: [UInt64: InteropAnalysis.Function] = [:]
        var names: [UInt64: String] = [:]
        var skippedFunctions = 0

        for r in records where r.key.first == UInt8(ascii: ".") && r.key.count >= 2 + w {
            let node = bigEndian(r.key[1...w])
            let tag = r.key[1 + w]
            let hasIndex = r.key.count == 2 + 2 * w
            let index: UInt64? = hasIndex ? bigEndian(r.key[(2 + w)...]) : nil
            if node == funcs {
                guard let ea = index else { continue }
                switch tag {
                case UInt8(ascii: "S"):
                    // func_t: start, size (both packed), flags; tails (flags & 0x8000) are skipped.
                    guard let (start, n1) = unpackAddress(r.value, 0, wordSize: w) else { skippedFunctions += 1; continue }
                    var f = functions[ea] ?? .init(address: ea)
                    if start == ea, let (size, n2) = unpackAddress(r.value, n1, wordSize: w), size > 0, size < 1 << 32 {
                        if let (flags, _) = unpackDD(r.value, n1 + n2), flags & 0x8000 != 0 { continue }
                        f.end = start + size
                    }
                    functions[ea] = f
                case UInt8(ascii: "C"), UInt8(ascii: "R"):
                    let t = text(r.value)
                    if !t.isEmpty { out.comments.append(.init(address: ea, kind: tag == UInt8(ascii: "C") ? .plate : .repeatable, text: t)) }
                default: break
                }
                continue
            }
            if node == rootNode {
                let badaddr: UInt64 = w == 8 ? UInt64.max : 0xFFFF_FFFF
                let imageBaseIndex: UInt64? = badaddr - 5
                switch (tag, index) {
                case (UInt8(ascii: "V"), nil): out.programName = (text(r.value) as NSString).lastPathComponent
                case (UInt8(ascii: "A"), imageBaseIndex):  // RIDX_ALT_IMAGEBASE = -6
                    let base = littleEndian(r.value)
                    if base != 0, base != badaddr { out.imageBase = base }
                case (UInt8(ascii: "S"), 1302?) where r.value.count >= 16:  // RIDX_MD5
                    out.inputMD5 = r.value.prefix(16).map { String(format: "%02x", $0) }.joined()
                case (UInt8(ascii: "S"), 1349?) where r.value.count >= 32:  // RIDX_SHA256
                    out.inputSHA256 = r.value.prefix(32).map { String(format: "%02x", $0) }.joined()
                default: break
                }
                continue
            }
            guard node < nodeBase else { continue }  // other internal netnodes
            // Type strings are binary: take them before the text handling below.
            if tag == UInt8(ascii: "S"), index == 0x3000 { typeInfo[node] = r.value; continue }
            if tag == UInt8(ascii: "S"), index == 0x3001 { fieldInfo[node] = r.value; continue }
            switch tag {
            case UInt8(ascii: "N") where !hasIndex:
                let n = text(r.value)
                if !n.isEmpty { names[node] = n }
            case UInt8(ascii: "S"):
                guard let i = index else { continue }
                let t = text(r.value)
                guard !t.isEmpty else { continue }
                switch i {
                case 0: out.comments.append(.init(address: node, kind: .regular, text: t))
                case 1: out.comments.append(.init(address: node, kind: .repeatable, text: t))
                case 1000..<3000: extra[node, default: [:]][i] = t
                default: break
                }
            default: break
            }
        }
        for (ea, lines) in extra.sorted(by: { $0.key < $1.key }) {
            let pre = lines.filter { $0.key < 2000 }.sorted { $0.key < $1.key }.map(\.value)
            let post = lines.filter { $0.key >= 2000 }.sorted { $0.key < $1.key }.map(\.value)
            if !pre.isEmpty { out.comments.append(.init(address: ea, kind: .pre, text: pre.joined(separator: "\n"))) }
            if !post.isEmpty { out.comments.append(.init(address: ea, kind: .post, text: post.joined(separator: "\n"))) }
        }
        for (ea, var f) in functions.sorted(by: { $0.key < $1.key }) {
            f.name = names.removeValue(forKey: ea)
            out.functions.append(f)
        }
        // Prototypes (functions) and item types (data) from the 0x3000/0x3001 supvals.
        var undecoded = 0
        let fnIndex = Dictionary(uniqueKeysWithValues: out.functions.enumerated().map { ($1.address, $0) })
        for (ea, bytes) in typeInfo.sorted(by: { $0.key < $1.key }) {
            var c = IDATypes.Cursor(bytes)
            guard let t = IDATypes.decode(&c, ordinals: ordinals) else { undecoded += 1; continue }
            if case .function = t, let i = fnIndex[ea] {
                let name = out.functions[i].name.map(InteropText.sanitizedName) ?? "sub_\(String(ea, radix: 16))"
                if let p = IDATypes.render(t, name, argNames: fieldInfo[ea].map(IDATypes.fieldNames) ?? []) {
                    out.functions[i].prototype = p
                } else { undecoded += 1 }
            } else if case .function = t {
                continue  // a prototype on a non-function (call site / import): not a data type
            } else if let text = IDATypes.render(t, "") {
                out.data.append(.init(address: ea, type: text))
            } else { undecoded += 1 }
        }
        if undecoded > 0 { out.warnings.append("\(undecoded) IDA type string(s) use an encoding See does not decode (e.g. __usercall argument locations)") }
        out.symbols = names.sorted { $0.key < $1.key }.map { .init(address: $0.key, name: $0.value) }
        out.comments.sort { ($0.address, $0.kind.rawValue) < ($1.address, $1.kind.rawValue) }
        if skippedFunctions > 0 { out.warnings.append("\(skippedFunctions) function record(s) could not be unpacked") }
        if funcs == nil { out.warnings.append("no '$ funcs' netnode: function boundaries were not imported") }
        if til == nil && typeInfo.isEmpty { out.warnings.append("the database has no local types or prototypes See could find") }
        return out
    }
}
