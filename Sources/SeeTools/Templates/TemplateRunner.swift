public import SeeCore
public import Foundation

// MARK: - Public results

/// What a parsed field is (drives the tree icon and how `apply` defines it).
public enum TemplateFieldKind: String, Sendable, Codable, Hashable {
    case integer, float, character, chars, string, enumeration, structure, array
}

/// One field the template declared: a node of the result tree.
public struct TemplateField: Sendable, Hashable, Identifiable, Codable {
    /// Unique within one result (depth-first order).
    public var id: Int
    public var name: String
    /// Type as written in the template (`uint`, `PNG_CHUNK`, `uchar[4]`).
    public var type: String
    public var kind: TemplateFieldKind
    /// Offset from the start of the template's input.
    public var offset: Int
    public var size: Int
    /// Display value (nil for structures).
    public var value: String?
    /// Numeric value of integer, character and enum fields.
    public var number: Int64?
    /// Element size for arrays of primitives (`uint x[4]` → 4), 0 otherwise.
    public var elementSize: Int
    public var comment: String?
    public var children: [TemplateField]
    /// Bitfields: the bits of the storage unit (`offset`/`size`) this field occupies, counted
    /// from the unit's least significant bit.
    public var bits: Range<Int>? = nil

    public var range: Range<Int> { offset..<(offset + size) }

    /// The field and every descendant, depth first.
    public func flattened() -> [TemplateField] { [self] + children.flatMap { $0.flattened() } }
}

/// Result of running a template: the fields (possibly partial), `Printf` output and an error.
public struct TemplateResult: Sendable, Codable {
    public var fields: [TemplateField]
    public var messages: [String]
    public var error: String?
    /// Highest offset any field reached.
    public var end: Int
    public var duration: TimeInterval

    /// Every field depth first.
    public var allFields: [TemplateField] { fields.flatMap { $0.flattened() } }

    /// The innermost field containing `offset`.
    public func field(containing offset: Int) -> TemplateField? {
        var best: TemplateField?
        func walk(_ fs: [TemplateField]) {
            for f in fs where f.range.contains(offset) {
                best = f
                walk(f.children)
                return
            }
        }
        walk(fields)
        return best
    }

    /// Path of field names from the root to `id` ("hdr.chunk[2].length").
    public func path(to id: Int) -> String? {
        func walk(_ fs: [TemplateField], _ prefix: String) -> String? {
            for f in fs {
                let p = prefix.isEmpty ? f.name : (f.name.hasPrefix("[") ? prefix + f.name : prefix + "." + f.name)
                if f.id == id { return p }
                if let r = walk(f.children, p) { return r }
            }
            return nil
        }
        return walk(fields, "")
    }
}

/// The bytes a template parses: `size` bytes read through `read(offset, count)`.
public struct TemplateInput: Sendable {
    public var size: Int
    public var read: @Sendable (Int, Int) -> [UInt8]?

    public init(size: Int, read: @escaping @Sendable (Int, Int) -> [UInt8]?) {
        self.size = size
        self.read = read
    }

    public init(bytes: [UInt8]) {
        self.size = bytes.count
        self.read = { off, n in
            guard off >= 0, n >= 0, off + n <= bytes.count else { return nil }
            return Array(bytes[off..<(off + n)])
        }
    }
}

public struct TemplateOptions: Sendable {
    /// Stop after this many fields (huge arrays of structs).
    public var maxFields: Int
    /// Stop after this many executed statements and expressions (runaway loops).
    public var maxSteps: Int
    /// Start in big-endian mode (templates usually call BigEndian()/LittleEndian() themselves).
    public var bigEndian: Bool
    public var timeout: TimeInterval
    /// Where relative `#include` paths resolve (the template file's directory; the user template
    /// directory for inline sources).
    public var includeDirectory: URL?

    public init(maxFields: Int = 200_000, maxSteps: Int = 20_000_000, bigEndian: Bool = false, timeout: TimeInterval = 20,
                includeDirectory: URL? = nil) {
        self.maxFields = maxFields
        self.maxSteps = maxSteps
        self.bigEndian = bigEndian
        self.timeout = timeout
        self.includeDirectory = includeDirectory
    }
}

public enum BinaryTemplate {
    /// Parse and run `source` over `input`. Never throws: errors are in `TemplateResult.error`,
    /// with the fields declared before the error kept.
    public static func run(_ source: String, input: TemplateInput, options: TemplateOptions = .init()) -> TemplateResult {
        let start = Date()
        let program: [TStmt]
        do throws(SeeError) { program = try TParser.parse(source, includeDirectory: options.includeDirectory) } catch {
            return TemplateResult(fields: [], messages: [], error: "syntax error: " + error.message, end: 0, duration: Date().timeIntervalSince(start))
        }
        let r = TRunner(input: input, options: options)
        var failure: String?
        do throws(TFail) { try r.runTop(program) } catch { failure = r.line > 0 ? "line \(r.line): \(error.message)" : error.message }
        var nextID = 0
        let fields = r.root.children.compactMap { r.export($0, &nextID) }
        return TemplateResult(fields: fields, messages: r.messages, error: failure, end: r.maxEnd, duration: Date().timeIntervalSince(start))
    }

    /// Check a template for syntax errors without running it.
    public static func validate(_ source: String, includeDirectory: URL? = nil) -> String? {
        do throws(SeeError) { _ = try TParser.parse(source, includeDirectory: includeDirectory); return nil } catch { return error.message }
    }
}

// MARK: - Interpreter

struct TFail: Error { var message: String }

private struct Prim {
    var name: String
    var size: Int
    var signed: Bool
    var isFloat = false
    var isChar = false
    /// Zero-terminated string (`string`) or UTF-16 (`wstring`).
    var isString = false
    var wide = false
}

private final class EnumInfo {
    let name: String
    let base: Prim
    var cases: [(String, Int64)] = []
    init(name: String, base: Prim) { self.name = name; self.base = base }
    func label(_ v: Int64) -> String? { cases.first { $0.1 == v }?.0 }
}

private indirect enum TType {
    case prim(Prim)
    case structure(TStructDef)
    case enumeration(EnumInfo)
    case array(TType, TExpr, String)

    var name: String {
        switch self {
        case .prim(let p): p.name
        case .structure(let s): s.name
        case .enumeration(let e): e.name
        case .array(_, _, let n): n
        }
    }
}

private final class Node {
    var name: String
    var type: String
    var kind: TemplateFieldKind
    var offset: Int
    var size = 0
    var scalar: TValue?
    var display: String?
    var comment: String?
    var hidden = false
    var children: [Node] = []
    var byName: [String: [Node]] = [:]
    weak var parent: Node?
    /// Arrays of primitives read on demand (`elements` children are only made for short arrays).
    var element: Prim?
    var elementCount = 0
    var littleEndian = true
    var bits: Range<Int>?

    init(name: String, type: String, kind: TemplateFieldKind, offset: Int) {
        self.name = name
        self.type = type
        self.kind = kind
        self.offset = offset
    }

    func add(_ child: Node) {
        child.parent = self
        children.append(child)
        // Re-declaring a name makes an array (010 semantics): chunk, chunk → chunk[0], chunk[1].
        let base = child.name
        var group = byName[base] ?? []
        group.append(child)
        byName[base] = group
        if group.count > 1 {
            for (i, n) in group.enumerated() { n.name = "\(base)[\(i)]" }
        }
    }
}

private enum TValue {
    case int(Int64)
    case double(Double)
    case string(String)
    case node(Node)
    case group([Node])
    /// A local array (`local int a[4];`, `local uchar k[] = { 1, 2 };`).
    case array([TValue])
    case void
}

private enum Flow { case normal, breakLoop, continueLoop, ret(TValue) }

private final class TRunner {
    let input: TemplateInput
    let options: TemplateOptions
    let root = Node(name: "", type: "", kind: .structure, offset: 0)
    var pos = 0
    var maxEnd = 0
    var little: Bool
    var messages: [String] = []
    var line = 0
    var steps = 0
    var fieldCount = 0
    let deadline: Date

    var types: [String: TType] = [:]
    var enumConstants: [String: Int64] = [:]
    var functions: [String: ([(TTypeRef, String)], [TStmt])] = [:]
    /// Innermost last.
    var containers: [Node] = []
    var locals: [[String: TValue]] = [[:]]
    /// The storage unit consecutive bitfields are packed into.
    struct BitUnit { weak var container: Node?; var type: String; var offset: Int; var size: Int; var used: Int; var raw: UInt64; var little: Bool }
    var bitUnit: BitUnit?

    init(input: TemplateInput, options: TemplateOptions) {
        self.input = input
        self.options = options
        little = !options.bigEndian
        deadline = Date().addingTimeInterval(options.timeout)
        containers = [root]
        for (n, p) in Self.prims { types[n] = .prim(p) }
    }

    static let prims: [String: Prim] = {
        var m: [String: Prim] = [:]
        func add(_ names: [String], _ p: Prim) { for n in names { var q = p; q.name = n; m[n] = q } }
        add(["char", "CHAR", "int8", "int8_t"], Prim(name: "", size: 1, signed: true, isChar: true))
        add(["uchar", "UCHAR", "byte", "BYTE", "ubyte", "UBYTE", "uint8", "uint8_t", "bool", "boolean"], Prim(name: "", size: 1, signed: false, isChar: false))
        add(["short", "SHORT", "int16", "int16_t"], Prim(name: "", size: 2, signed: true))
        add(["ushort", "USHORT", "WORD", "uint16", "uint16_t", "wchar_t", "DOSDATE", "DOSTIME"], Prim(name: "", size: 2, signed: false))
        add(["int", "INT", "long", "LONG", "int32", "int32_t"], Prim(name: "", size: 4, signed: true))
        add(["uint", "UINT", "ulong", "ULONG", "DWORD", "uint32", "uint32_t", "time_t"], Prim(name: "", size: 4, signed: false))
        add(["int64", "INT64", "quad", "QUAD", "int64_t", "__int64"], Prim(name: "", size: 8, signed: true))
        add(["uint64", "UINT64", "uquad", "UQUAD", "QWORD", "uint64_t", "__uint64"], Prim(name: "", size: 8, signed: false))
        add(["float", "FLOAT"], Prim(name: "", size: 4, signed: true, isFloat: true))
        add(["double", "DOUBLE"], Prim(name: "", size: 8, signed: true, isFloat: true))
        add(["hfloat"], Prim(name: "", size: 2, signed: true, isFloat: true))
        add(["string"], Prim(name: "", size: 0, signed: false, isString: true))
        add(["wstring"], Prim(name: "", size: 0, signed: false, isString: true, wide: true))
        add(["void"], Prim(name: "", size: 0, signed: false))
        return m
    }()

    // MARK: Running

    func runTop(_ stmts: [TStmt]) throws(TFail) {
        switch try exec(stmts) {
        case .normal, .ret: break
        case .breakLoop, .continueLoop: throw TFail(message: "break/continue outside a loop")
        }
    }

    func tick() throws(TFail) {
        steps += 1
        if steps > options.maxSteps { throw TFail(message: "stopped after \(options.maxSteps) steps (infinite loop?)") }
        if steps & 0xfff == 0, Date() > deadline { throw TFail(message: "stopped after \(Int(options.timeout))s") }
    }

    func exec(_ stmts: [TStmt]) throws(TFail) -> Flow {
        for s in stmts {
            let f = try exec(s)
            if case .normal = f { continue }
            return f
        }
        return .normal
    }

    func exec(_ s: TStmt) throws(TFail) -> Flow {
        try tick()
        switch s {
        case .empty: return .normal
        case .expr(let e): _ = try eval(e); return .normal
        case .block(let b):
            return try exec(b)
        case .declare(let t, let ds):
            let type = try resolve(t)
            for d in ds { line = d.line; try declare(type, d) }
            return .normal
        case .local(let t, let ds):
            let type = try resolve(t)
            for d in ds {
                line = d.line
                let zero: TValue = isFloatType(type) ? .double(0) : (isStringType(type) ? .string("") : .int(0))
                if let arr = d.array {
                    var items: [TValue] = []
                    if case .list(let es)? = d.initial { for e in es { items.append(try coerce(try eval(e), to: type)) } }
                    else if let e = d.initial { throw TFail(message: "array \(d.name) needs a '{…}' initialiser, not \(e)") }
                    if let countExpr = arr {
                        let n = try int(try eval(countExpr))
                        guard n >= 0, n <= 1 << 24 else { throw TFail(message: "bad local array size \(n) for \(d.name)") }
                        guard items.count <= n else { throw TFail(message: "\(items.count) initialisers for \(d.name)[\(n)]") }
                        items += Array(repeating: zero, count: n - items.count)
                    } else if d.initial == nil {
                        throw TFail(message: "local array \(d.name)[] needs a size or an initialiser")
                    }
                    locals[locals.count - 1][d.name] = .array(items)
                    continue
                }
                var v = zero
                if let e = d.initial { v = try coerce(try eval(e), to: type) }
                locals[locals.count - 1][d.name] = v
            }
            return .normal
        case .defineStruct(let def):
            types[def.name] = .structure(def)
            return .normal
        case .defineEnum(let def):
            let base: Prim
            if case .prim(let p) = try resolve(def.base) { base = p } else { throw TFail(message: "enum base must be an integer type") }
            let info = EnumInfo(name: def.name, base: base)
            var next: Int64 = 0
            for (n, e) in def.cases {
                if let e { next = Int64(try int(try eval(e))) }
                info.cases.append((n, next))
                enumConstants[n] = next
                next &+= 1
            }
            types[def.name] = .enumeration(info)
            return .normal
        case .typedef(let t, let alias, let array):
            let target = try resolve(t)
            if let array { types[alias] = .array(target, array, alias) } else if t.name != alias { types[alias] = target }
            if types[alias] == nil { types[alias] = target }
            return .normal
        case .if(let c, let a, let b):
            if try truthy(try eval(c)) { return try exec(a) }
            if let b { return try exec(b) }
            return .normal
        case .while(let c, let body):
            while try truthy(try eval(c)) {
                switch try exec(body) {
                case .breakLoop: return .normal
                case .ret(let v): return .ret(v)
                default: break
                }
            }
            return .normal
        case .doWhile(let body, let c):
            repeat {
                switch try exec(body) {
                case .breakLoop: return .normal
                case .ret(let v): return .ret(v)
                default: break
                }
            } while try truthy(try eval(c))
            return .normal
        case .for(let initial, let c, let step, let body):
            if let initial { _ = try exec(initial) }
            while try c.map({ e throws(TFail) in try truthy(try eval(e)) }) ?? true {
                switch try exec(body) {
                case .breakLoop: return .normal
                case .ret(let v): return .ret(v)
                default: break
                }
                if let step { _ = try eval(step) }
            }
            return .normal
        case .switch(let e, let cases):
            let v = try int(try eval(e))
            var matched = false
            for pass in 0..<2 {
                for (label, body) in cases {
                    if !matched {
                        if pass == 0, let label { matched = try int(try eval(label)) == v }
                        else if pass == 1, label == nil { matched = true }
                    }
                    guard matched else { continue }
                    switch try exec(body) {
                    case .breakLoop: return .normal
                    case .ret(let r): return .ret(r)
                    case .continueLoop: return .continueLoop
                    case .normal: break
                    }
                }
                if matched { return .normal }
            }
            return .normal
        case .break: return .breakLoop
        case .continue: return .continueLoop
        case .return(let e): return .ret(try e.map { e throws(TFail) in try eval(e) } ?? .void)
        case .function(let n, let params, let body):
            functions[n] = (params, body)
            return .normal
        }
    }

    func resolve(_ t: TTypeRef) throws(TFail) -> TType {
        guard let type = types[t.name] else { throw TFail(message: "unknown type '\(t.name)'") }
        return type
    }

    private func isFloatType(_ t: TType) -> Bool { if case .prim(let p) = t { return p.isFloat }; return false }
    private func isStringType(_ t: TType) -> Bool { if case .prim(let p) = t { return p.isString }; return false }

    // MARK: Declaring fields

    func checkFieldLimit() throws(TFail) {
        fieldCount += 1
        if fieldCount > options.maxFields { throw TFail(message: "stopped after \(options.maxFields) fields") }
    }

    func readBytes(_ off: Int, _ n: Int) throws(TFail) -> [UInt8] {
        guard off >= 0, n >= 0, off + n <= input.size, let b = input.read(off, n) else {
            throw TFail(message: "read of \(n) bytes at offset 0x\(String(off, radix: 16)) is past the end of the data (0x\(String(input.size, radix: 16)) bytes)")
        }
        return b
    }

    func readPrim(_ p: Prim, at off: Int, little: Bool) throws(TFail) -> TValue {
        let b = try readBytes(off, p.size)
        var raw: UInt64 = 0
        if little { for (i, x) in b.enumerated() { raw |= UInt64(x) << (8 * UInt64(i)) } }
        else { for x in b { raw = raw << 8 | UInt64(x) } }
        if p.isFloat {
            switch p.size {
            case 4: return .double(Double(Float(bitPattern: UInt32(truncatingIfNeeded: raw))))
            case 2: return .double(Double(Float16(bitPattern: UInt16(truncatingIfNeeded: raw))))
            default: return .double(Double(bitPattern: raw))
            }
        }
        if p.signed, p.size < 8 {
            let shift = UInt64(64 - p.size * 8)
            return .int(Int64(bitPattern: raw << shift) >> Int64(shift))
        }
        return .int(Int64(bitPattern: raw))
    }

    /// Bytes of a zero-terminated string at `off` (excluding the terminator) and its total size.
    func readCString(at off: Int, wide: Bool, max: Int = 1 << 20) throws(TFail) -> (String, Int) {
        var bytes: [UInt8] = []
        var o = off
        let unit = wide ? 2 : 1
        while true {
            guard bytes.count < max else { break }
            let b = try readBytes(o, unit)
            o += unit
            if b.allSatisfy({ $0 == 0 }) { break }
            bytes += b
        }
        if wide {
            var units: [UInt16] = []
            for i in stride(from: 0, to: bytes.count, by: 2) {
                units.append(little ? UInt16(bytes[i]) | UInt16(bytes[i + 1]) << 8 : UInt16(bytes[i]) << 8 | UInt16(bytes[i + 1]))
            }
            return (String(decoding: units, as: UTF16.self), o - off)
        }
        return (String(decoding: bytes, as: UTF8.self), o - off)
    }

    static func quote(_ bytes: [UInt8], limit: Int = 64) -> String {
        var s = "\""
        for b in bytes.prefix(limit) {
            switch b {
            case 0x20...0x7e where b != 0x22 && b != 0x5c: s.unicodeScalars.append(Unicode.Scalar(b))
            case 0x0a: s += "\\n"
            case 0x0d: s += "\\r"
            case 0x09: s += "\\t"
            case 0: s += "\\0"
            default: s += String(format: "\\x%02x", b)
            }
        }
        s += "\""
        return bytes.count > limit ? s + "…" : s
    }

    func format(_ v: TValue, prim: Prim, attrs: TAttributes) -> String {
        switch v {
        case .double(let d): return String(d)
        case .int(let i):
            let unsigned = UInt64(bitPattern: i) & (prim.size >= 8 ? ~0 : (UInt64(1) << UInt64(prim.size * 8)) - 1)
            switch attrs.format?.lowercased() {
            case "hex": return "0x" + String(unsigned, radix: 16, uppercase: true)
            case "binary": return "0b" + String(unsigned, radix: 2)
            case "octal": return "0" + String(unsigned, radix: 8)
            default:
                if prim.isChar, prim.size == 1 {
                    let c = UInt8(truncatingIfNeeded: i)
                    return (0x20...0x7e).contains(c) ? "\(i) '\(Character(Unicode.Scalar(c)))'" : "\(i)"
                }
                return prim.signed ? String(i) : String(unsigned)
            }
        case .string(let s): return "\"" + s + "\""
        default: return ""
        }
    }

    func declare(_ type: TType, _ d: TDeclarator) throws(TFail) {
        if let width = d.bits { try declareBitfield(type, d, width); return }
        bitUnit = nil
        let container = containers[containers.count - 1]
        var type = type
        var arrayExpr: TExpr?? = d.array
        // A typedef'd array (`typedef uchar MAGIC[4];`) behaves like the declarator's own array.
        if case .array(let inner, let count, _) = type, arrayExpr == nil {
            type = inner
            arrayExpr = .some(count)
        }
        let start = pos
        let node: Node
        if let arrayExpr {
            guard let countExpr = arrayExpr else {
                // `char s[];` — zero-terminated string.
                guard case .prim(let p) = type, p.size == 1 || p.size == 2 else { throw TFail(message: "'[]' needs a count except on char strings") }
                let (s, n) = try readCString(at: pos, wide: p.size == 2)
                node = Node(name: d.name, type: p.name + "[]", kind: .string, offset: start)
                node.display = "\"\(s)\""
                node.scalar = .string(s)
                node.size = n
                pos += n
                try finish(node, d, container)
                return
            }
            let count = try int(try eval(countExpr))
            guard count >= 0 else { throw TFail(message: "negative array count \(count) for \(d.name)") }
            switch type {
            case .prim(let p) where !p.isString:
                let total = count * p.size
                _ = try readBytes(pos, total)
                let isChars = p.size == 1 && (p.isChar || ["uchar", "UCHAR", "BYTE", "byte", "ubyte", "UBYTE", "uint8", "uint8_t"].contains(p.name))
                node = Node(name: d.name, type: "\(p.name)[\(count)]", kind: p.isChar ? .chars : .array, offset: start)
                node.size = total
                node.element = p
                node.elementCount = count
                node.littleEndian = little
                if isChars {
                    let preview = try readBytes(pos, min(count, 64))
                    if p.isChar {
                        let all = try readBytes(pos, count)
                        let text = all.prefix { $0 != 0 }
                        // Fixed-size names padded with NULs (segname[16]) show without the padding.
                        node.display = text.count < count && all[text.count...].allSatisfy({ $0 == 0 })
                            ? Self.quote(Array(text)) : Self.quote(preview) + (count > 64 ? "…" : "")
                        node.scalar = .string(String(decoding: text, as: UTF8.self))
                    } else {
                        node.display = preview.prefix(16).map { String(format: "%02X", $0) }.joined(separator: " ") + (count > 16 ? " …" : "")
                    }
                } else {
                    var parts: [String] = []
                    for i in 0..<min(count, 8) { parts.append(format(try readPrim(p, at: pos + i * p.size, little: little), prim: p, attrs: d.attributes)) }
                    node.display = "[" + parts.joined(separator: ", ") + (count > 8 ? ", …" : "") + "]"
                    if count <= 256 {
                        for i in 0..<count {
                            try checkFieldLimit()
                            let e = Node(name: "[\(i)]", type: p.name, kind: p.isFloat ? .float : .integer, offset: pos + i * p.size)
                            e.size = p.size
                            let v = try readPrim(p, at: e.offset, little: little)
                            e.scalar = v
                            e.display = format(v, prim: p, attrs: d.attributes)
                            node.children.append(e)
                            e.parent = node
                        }
                    }
                }
                pos += total
            default:
                node = Node(name: d.name, type: "\(type.name)[\(count)]", kind: .array, offset: start)
                // Elements go into the array node; it is attached first so element code can see siblings.
                containers.append(node)
                defer { containers.removeLast() }
                container.add(node)
                for i in 0..<count {
                    var ed = d
                    ed.name = "[\(i)]"
                    ed.array = nil
                    try declareScalar(type, ed, into: node, attach: { node.children.append($0); $0.parent = node })
                }
                node.size = pos - start
                maxEnd = max(maxEnd, pos)
                applyAttributes(node, d)
                return
            }
            try finish(node, d, container)
            return
        }
        try declareScalar(type, d, into: container, attach: { container.add($0) })
    }

    /// `int x : 4;` — 010 Editor's default packing: consecutive bitfields of the same type share
    /// one storage unit, filled from the least significant bit in little-endian mode and from
    /// the most significant bit in big-endian mode. A different type, a full unit, `: 0` or any
    /// other declaration starts a new unit.
    private func declareBitfield(_ type: TType, _ d: TDeclarator, _ widthExpr: TExpr) throws(TFail) {
        let p: Prim, info: EnumInfo?
        switch type {
        case .prim(let x) where !x.isFloat && !x.isString && x.size > 0 && x.size <= 8: p = x; info = nil
        case .enumeration(let e): p = e.base; info = e
        default: throw TFail(message: "bitfield \(d.name) needs an integer or enum type")
        }
        let width = try int(try eval(widthExpr))
        guard width >= 0, width <= p.size * 8 else { throw TFail(message: "bitfield \(d.name) is \(width) bits wide; \(p.name) has \(p.size * 8)") }
        let container = containers[containers.count - 1]
        if width == 0 { bitUnit = nil; return }
        let typeName = info?.name ?? p.name
        if let u = bitUnit, u.container === container, u.type == typeName, u.size == p.size, u.used + width <= p.size * 8, pos == u.offset + u.size, u.little == little {
            // Keep packing into the current unit.
        } else {
            var unsigned = p
            unsigned.signed = false
            guard case .int(let raw) = try readPrim(unsigned, at: pos, little: little) else { throw TFail(message: "bitfield read failed") }
            bitUnit = BitUnit(container: container, type: typeName, offset: pos, size: p.size, used: 0, raw: UInt64(bitPattern: raw), little: little)
            pos += p.size
        }
        var u = bitUnit!
        let shift = u.little ? u.used : u.size * 8 - u.used - width
        let mask: UInt64 = width == 64 ? ~0 : (1 << UInt64(width)) - 1
        var v = Int64(bitPattern: (u.raw >> UInt64(shift)) & mask)
        if p.signed, width < 64, (v >> Int64(width - 1)) & 1 == 1 { v -= Int64(1) << Int64(width) }
        u.used += width
        bitUnit = u
        let node = Node(name: d.name, type: "\(info?.name ?? p.name) : \(width)", kind: info == nil ? .integer : .enumeration, offset: u.offset)
        node.size = u.size
        node.scalar = .int(v)
        node.bits = shift..<(shift + width)
        var shown = p
        shown.size = max(1, (width + 7) / 8)
        let raw = format(.int(v), prim: shown, attrs: d.attributes)
        node.display = info?.label(v).map { "\($0) (\(raw))" } ?? raw
        try finish(node, d, container)
    }

    private func applyAttributes(_ node: Node, _ d: TDeclarator) {
        if let c = d.attributes.comment { node.comment = c }
        if let n = d.attributes.displayName { node.comment = [n, node.comment].compactMap { $0 }.joined(separator: " — ") }
        node.hidden = d.attributes.hidden
    }

    private func finish(_ node: Node, _ d: TDeclarator, _ container: Node) throws(TFail) {
        try checkFieldLimit()
        applyAttributes(node, d)
        container.add(node)
        maxEnd = max(maxEnd, pos)
    }

    private func declareScalar(_ type: TType, _ d: TDeclarator, into container: Node, attach: (Node) -> Void) throws(TFail) {
        let start = pos
        switch type {
        case .prim(let p):
            if p.size == 0 && !p.isString { throw TFail(message: "cannot declare a field of type \(p.name)") }
            let node: Node
            if p.isString {
                let (s, n) = try readCString(at: pos, wide: p.wide)
                node = Node(name: d.name, type: p.name, kind: .string, offset: start)
                node.scalar = .string(s)
                node.display = "\"\(s)\""
                node.size = n
            } else {
                let v = try readPrim(p, at: pos, little: little)
                node = Node(name: d.name, type: p.name, kind: p.isFloat ? .float : (p.isChar ? .character : .integer), offset: start)
                node.scalar = v
                node.display = format(v, prim: p, attrs: d.attributes)
                node.size = p.size
            }
            pos += node.size
            maxEnd = max(maxEnd, pos)
            try checkFieldLimit()
            applyAttributes(node, d)
            attach(node)
        case .enumeration(let info):
            let v = try readPrim(info.base, at: pos, little: little)
            let node = Node(name: d.name, type: info.name, kind: .enumeration, offset: start)
            node.scalar = v
            let n = (try? int(v)) ?? 0
            let raw = format(v, prim: info.base, attrs: d.attributes)
            node.display = info.label(Int64(n)).map { "\($0) (\(raw))" } ?? raw
            node.size = info.base.size
            pos += node.size
            maxEnd = max(maxEnd, pos)
            try checkFieldLimit()
            applyAttributes(node, d)
            attach(node)
        case .structure(let def):
            try checkFieldLimit()
            let node = Node(name: d.name, type: def.name, kind: .structure, offset: start)
            applyAttributes(node, d)
            attach(node)
            var frame: [String: TValue] = [:]
            if def.parameters.count != d.args.count {
                throw TFail(message: "\(def.name) takes \(def.parameters.count) argument(s), \(d.args.count) given")
            }
            for ((_, pn), a) in zip(def.parameters, d.args) { frame[pn] = try eval(a) }
            containers.append(node)
            locals.append(frame)
            defer { containers.removeLast(); locals.removeLast() }
            if def.isUnion {
                var maxSize = 0
                for s in def.body {
                    pos = start
                    if case .ret = try exec(s) { break }
                    maxSize = max(maxSize, pos - start)
                }
                pos = start + maxSize
            } else {
                _ = try exec(def.body)
            }
            node.size = pos - start
            maxEnd = max(maxEnd, pos)
        case .array(let inner, let count, _):
            var ad = d
            ad.array = .some(count)
            try declareArrayInto(inner, ad, container: container, attach: attach)
        }
    }

    /// Arrays of typedef'd arrays (rare): declared inline.
    private func declareArrayInto(_ type: TType, _ d: TDeclarator, container: Node, attach: (Node) -> Void) throws(TFail) {
        containers.append(container)
        defer { containers.removeLast() }
        try declare(type, d)
    }

    // MARK: Expressions

    func truthy(_ v: TValue) throws(TFail) -> Bool {
        switch try scalar(v) {
        case .double(let d): return d != 0
        case .string(let s): return !s.isEmpty
        case .int(let i): return i != 0
        default: return false
        }
    }

    /// The plain value behind a field reference.
    func scalar(_ v: TValue) throws(TFail) -> TValue {
        switch v {
        case .node(let n):
            if let s = n.scalar { return s }
            throw TFail(message: "\(n.name) (\(n.type)) has no single value")
        case .group(let g):
            guard let last = g.last else { return .void }
            return try scalar(.node(last))
        default: return v
        }
    }

    func int(_ v: TValue) throws(TFail) -> Int {
        switch try scalar(v) {
        case .int(let i): return Int(truncatingIfNeeded: i)
        case .double(let d): return Int(d)
        case .string(let s): return Int(s) ?? 0
        default: throw TFail(message: "expected a number")
        }
    }

    func coerce(_ v: TValue, to type: TType) throws(TFail) -> TValue {
        let s = try scalar(v)
        guard case .prim(let p) = type else { return s }
        if p.isString { if case .string = s { return s }; return .string(try text(s)) }
        if p.isFloat {
            switch s {
            case .int(let i): return .double(Double(i))
            case .double: return s
            default: throw TFail(message: "expected a number")
            }
        }
        if case .double(let d) = s { return .int(truncate(Int64(d), p)) }
        if case .int(let i) = s { return .int(truncate(i, p)) }
        if case .string(let str) = s, p.size > 0 { return .int(Int64(str.unicodeScalars.first?.value ?? 0)) }
        return s
    }

    func truncate(_ i: Int64, _ p: Prim) -> Int64 {
        guard p.size > 0, p.size < 8 else { return i }
        let bits = UInt64(p.size * 8)
        let masked = UInt64(bitPattern: i) & ((1 << bits) - 1)
        if p.signed { return Int64(bitPattern: masked << (64 - bits)) >> Int64(64 - bits) }
        return Int64(bitPattern: masked)
    }

    func text(_ v: TValue) throws(TFail) -> String {
        switch try scalar(v) {
        case .int(let i): return String(i)
        case .double(let d): return String(d)
        case .string(let s): return s
        default: return ""
        }
    }

    func lookup(_ name: String) -> TValue? {
        for frame in locals.reversed() { if let v = frame[name] { return v } }
        for c in containers.reversed() {
            if let g = c.byName[name] { return g.count == 1 ? .node(g[0]) : .group(g) }
        }
        if let v = enumConstants[name] { return .int(v) }
        return nil
    }

    func eval(_ e: TExpr) throws(TFail) -> TValue {
        try tick()
        switch e {
        case .int(let i): return .int(i)
        case .double(let d): return .double(d)
        case .string(let s): return .string(s)
        case .name(let n):
            guard let v = lookup(n) else { throw TFail(message: "unknown name '\(n)'") }
            return v
        case .member(let base, let name):
            let b = try eval(base)
            let node: Node
            switch b {
            case .node(let n): node = n
            case .group(let g) where !g.isEmpty: node = g[g.count - 1]
            default: throw TFail(message: "'.\(name)' on a value that is not a structure")
            }
            guard let g = node.byName[name] else { throw TFail(message: "\(node.name) has no field '\(name)'") }
            return g.count == 1 ? .node(g[0]) : .group(g)
        case .index(let base, let idx):
            let b = try eval(base)
            let i = try int(try eval(idx))
            switch b {
            case .group(let g):
                guard i >= 0, i < g.count else { throw TFail(message: "index \(i) out of range (0..<\(g.count))") }
                return .node(g[i])
            case .node(let n):
                if let p = n.element {
                    guard i >= 0, i < n.elementCount else { throw TFail(message: "index \(i) out of range for \(n.name) (0..<\(n.elementCount))") }
                    return try readPrim(p, at: n.offset + i * p.size, little: n.littleEndian)
                }
                if n.kind == .array {
                    guard i >= 0, i < n.children.count else { throw TFail(message: "index \(i) out of range for \(n.name)") }
                    return .node(n.children[i])
                }
                if case .string(let s)? = n.scalar {
                    let u = Array(s.utf8)
                    guard i >= 0, i < u.count else { return .int(0) }
                    return .int(Int64(u[i]))
                }
                throw TFail(message: "\(n.name) is not an array")
            case .string(let s):
                let u = Array(s.utf8)
                return .int(i >= 0 && i < u.count ? Int64(u[i]) : 0)
            case .array(let a):
                guard i >= 0, i < a.count else { throw TFail(message: "index \(i) out of range (0..<\(a.count))") }
                return a[i]
            default: throw TFail(message: "indexing a value that is not an array")
            }
        case .unary(let op, let x):
            let v = try scalar(try eval(x))
            switch (op, v) {
            case ("-", .int(let i)): return .int(0 &- i)
            case ("-", .double(let d)): return .double(-d)
            case ("+", _): return v
            case ("!", _): return .int(try truthy(v) ? 0 : 1)
            case ("~", .int(let i)): return .int(~i)
            default: throw TFail(message: "bad operand for '\(op)'")
            }
        case .binary(let op, let a, let b):
            if op == "&&" {
                guard try truthy(try eval(a)) else { return .int(0) }
                return .int(try truthy(try eval(b)) ? 1 : 0)
            }
            if op == "||" {
                if try truthy(try eval(a)) { return .int(1) }
                return .int(try truthy(try eval(b)) ? 1 : 0)
            }
            if op == "," { _ = try eval(a); return try eval(b) }
            return try binary(op, try scalar(try eval(a)), try scalar(try eval(b)))
        case .ternary(let c, let a, let b):
            return try truthy(try eval(c)) ? try eval(a) : try eval(b)
        case .assign(let op, let target, let value):
            if case .index(.name(let n), let idx) = target { return try assignElement(n, idx, op: op, value: value) }
            guard case .name(let n) = target else { throw TFail(message: "only local variables can be assigned") }
            guard let frame = locals.lastIndex(where: { $0[n] != nil }) else {
                throw TFail(message: lookup(n) != nil ? "'\(n)' is a field; only local variables can be assigned" : "unknown variable '\(n)'")
            }
            var v = try scalar(try eval(value))
            if op != "=" { v = try binary(String(op.dropLast()), try scalar(locals[frame][n]!), v) }
            if case .double = locals[frame][n]!, case .int(let i) = v { v = .double(Double(i)) }
            if case .int = locals[frame][n]!, case .double(let d) = v { v = .int(Int64(d)) }
            locals[frame][n] = v
            return v
        case .incDec(let op, let target, let prefix):
            if case .index(.name(let n), let idx) = target {
                let old = try scalar(try eval(target))
                let new = try assignElement(n, idx, op: op == "++" ? "+=" : "-=", value: .int(1))
                return prefix ? new : old
            }
            guard case .name(let n) = target, let frame = locals.lastIndex(where: { $0[n] != nil }) else {
                throw TFail(message: "only local variables can be incremented")
            }
            let old = try scalar(locals[frame][n]!)
            let new = try binary(op == "++" ? "+" : "-", old, .int(1))
            locals[frame][n] = new
            return prefix ? new : old
        case .sizeofType(let t):
            switch try resolve(t) {
            case .prim(let p): return .int(Int64(p.size))
            case .enumeration(let info): return .int(Int64(info.base.size))
            case .array(.prim(let p), let c, _): return .int(Int64(p.size * (try int(try eval(c)))))
            default: throw TFail(message: "sizeof(\(t.name)): only primitive types have a fixed size; use sizeof(field)")
            }
        case .call(let name, let args):
            return try call(name, args)
        case .list(let items):
            var out: [TValue] = []
            for e in items { out.append(try scalar(try eval(e))) }
            return .array(out)
        }
    }

    /// `a[i] = v` / `a[i] += v` on a local array.
    func assignElement(_ n: String, _ idx: TExpr, op: String, value: TExpr) throws(TFail) -> TValue {
        guard let frame = locals.lastIndex(where: { $0[n] != nil }), case .array(var items) = locals[frame][n]! else {
            throw TFail(message: "'\(n)' is not a local array")
        }
        let i = try int(try eval(idx))
        guard i >= 0, i < items.count else { throw TFail(message: "index \(i) out of range for \(n) (0..<\(items.count))") }
        var v = try scalar(try eval(value))
        if op != "=" { v = try binary(String(op.dropLast()), try scalar(items[i]), v) }
        if case .double = items[i], case .int(let x) = v { v = .double(Double(x)) }
        if case .int = items[i], case .double(let d) = v { v = .int(Int64(d)) }
        items[i] = v
        locals[frame][n] = .array(items)
        return v
    }

    func binary(_ op: String, _ a: TValue, _ b: TValue) throws(TFail) -> TValue {
        if case .string(let x) = a, case .string(let y) = b {
            switch op {
            case "+": return .string(x + y)
            case "==": return .int(x == y ? 1 : 0)
            case "!=": return .int(x != y ? 1 : 0)
            case "<": return .int(x < y ? 1 : 0)
            case ">": return .int(x > y ? 1 : 0)
            default: throw TFail(message: "bad operands for '\(op)' (strings)")
            }
        }
        if case .double = a { return try floating(op, a, b) }
        if case .double = b { return try floating(op, a, b) }
        guard case .int(let x) = a, case .int(let y) = b else { throw TFail(message: "bad operands for '\(op)'") }
        switch op {
        case "+": return .int(x &+ y)
        case "-": return .int(x &- y)
        case "*": return .int(x &* y)
        case "/": guard y != 0 else { throw TFail(message: "division by zero") }; return .int(x / y)
        case "%": guard y != 0 else { throw TFail(message: "division by zero") }; return .int(x % y)
        case "<<": return .int(y >= 64 ? 0 : x << y)
        case ">>": return .int(y >= 64 ? 0 : Int64(bitPattern: UInt64(bitPattern: x) >> UInt64(y)))
        case "&": return .int(x & y)
        case "|": return .int(x | y)
        case "^": return .int(x ^ y)
        case "==": return .int(x == y ? 1 : 0)
        case "!=": return .int(x != y ? 1 : 0)
        case "<": return .int(x < y ? 1 : 0)
        case ">": return .int(x > y ? 1 : 0)
        case "<=": return .int(x <= y ? 1 : 0)
        case ">=": return .int(x >= y ? 1 : 0)
        default: throw TFail(message: "unknown operator '\(op)'")
        }
    }

    func floating(_ op: String, _ a: TValue, _ b: TValue) throws(TFail) -> TValue {
        func d(_ v: TValue) throws(TFail) -> Double {
            switch v { case .int(let i): return Double(i); case .double(let x): return x; default: throw TFail(message: "expected a number") }
        }
        let x = try d(a), y = try d(b)
        switch op {
        case "+": return .double(x + y)
        case "-": return .double(x - y)
        case "*": return .double(x * y)
        case "/": return .double(x / y)
        case "==": return .int(x == y ? 1 : 0)
        case "!=": return .int(x != y ? 1 : 0)
        case "<": return .int(x < y ? 1 : 0)
        case ">": return .int(x > y ? 1 : 0)
        case "<=": return .int(x <= y ? 1 : 0)
        case ">=": return .int(x >= y ? 1 : 0)
        default: throw TFail(message: "bad operands for '\(op)' (floating point)")
        }
    }

    // MARK: Built-in functions

    func call(_ name: String, _ args: [TExpr]) throws(TFail) -> TValue {
        func arg(_ i: Int) throws(TFail) -> TValue {
            guard i < args.count else { throw TFail(message: "\(name) needs \(i + 1) argument(s)") }
            return try eval(args[i])
        }
        func intArg(_ i: Int, default d: Int? = nil) throws(TFail) -> Int {
            if i >= args.count, let d { return d }
            return try int(try arg(i))
        }
        if name.hasPrefix("__cast_") {
            return try coerce(try arg(0), to: try resolve(TTypeRef(name: String(name.dropFirst(7)))))
        }
        let readers: [String: String] = ["ReadByte": "char", "ReadUByte": "uchar", "ReadChar": "char", "ReadUChar": "uchar",
                                         "ReadShort": "short", "ReadUShort": "ushort", "ReadInt": "int", "ReadUInt": "uint",
                                         "ReadInt64": "int64", "ReadUInt64": "uint64", "ReadQuad": "int64", "ReadUQuad": "uint64",
                                         "ReadFloat": "float", "ReadDouble": "double"]
        if let t = readers[name], let p = Self.prims[t] {
            return try readPrim(p, at: try intArg(0, default: pos), little: little)
        }
        switch name {
        case "FTell": return .int(Int64(pos))
        case "FSeek":
            let to = try intArg(0)
            guard to >= 0, to <= input.size else { return .int(-1) }
            pos = to
            return .int(0)
        case "FSkip":
            let to = pos + (try intArg(0))
            guard to >= 0, to <= input.size else { return .int(-1) }
            pos = to
            return .int(0)
        case "FEof": return .int(pos >= input.size ? 1 : 0)
        case "FileSize": return .int(Int64(input.size))
        case "LittleEndian": little = true; return .void
        case "BigEndian": little = false; return .void
        case "IsLittleEndian": return .int(little ? 1 : 0)
        case "IsBigEndian": return .int(little ? 0 : 1)
        case "ReadString":
            let at = try intArg(0, default: pos)
            let max = try intArg(1, default: -1)
            let (s, _) = try readCString(at: at, wide: false, max: max < 0 ? 1 << 20 : max)
            return .string(s)
        case "ReadBytes": throw TFail(message: "ReadBytes is not supported; use ReadUByte in a loop")
        case "Printf":
            messages.append(try printf(args))
            return .void
        case "Warning":
            messages.append("warning: " + (try printf(args)))
            return .void
        case "Assert":
            if !(try truthy(try arg(0))) { throw TFail(message: args.count > 1 ? try text(try arg(1)) : "assertion failed") }
            return .void
        case "Exit", "Terminate": throw TFail(message: "template exited")
        case "exists":
            guard case .name(let n)? = args.first else {
                if case .member? = args.first { return .int(((try? eval(args[0])) != nil) ? 1 : 0) }
                throw TFail(message: "exists(name)")
            }
            return .int(lookup(n) != nil ? 1 : 0)
        case "sizeof":
            switch try arg(0) {
            case .node(let n): return .int(Int64(n.size))
            case .group(let g): return .int(Int64(g.last?.size ?? 0))
            case .string(let s): return .int(Int64(s.utf8.count))
            case .double: return .int(8)
            default: return .int(8)
            }
        case "startof":
            switch try arg(0) {
            case .node(let n): return .int(Int64(n.offset))
            case .group(let g): return .int(Int64(g.first?.offset ?? 0))
            default: throw TFail(message: "startof needs a field")
            }
        case "Strlen": return .int(Int64(try text(try arg(0)).utf8.count))
        case "Strcmp":
            let a = try text(try arg(0)), b = try text(try arg(1))
            return .int(a == b ? 0 : (a < b ? -1 : 1))
        case "Str", "SPrintf": return .string(try printf(args))
        case "Min": return .int(Int64(Swift.min(try intArg(0), try intArg(1))))
        case "Max": return .int(Int64(Swift.max(try intArg(0), try intArg(1))))
        case "Abs": return .int(Int64(abs(try intArg(0))))
        case "EnumToString":
            if case .node(let n) = try arg(0), let d = n.display, let space = d.firstIndex(of: " ") { return .string(String(d[..<space])) }
            return .string("")
        default:
            guard let (params, body) = functions[name] else { throw TFail(message: "unknown function '\(name)'") }
            guard params.count == args.count else { throw TFail(message: "\(name) takes \(params.count) argument(s)") }
            var frame: [String: TValue] = [:]
            for ((t, pn), a) in zip(params, args) {
                let v = try eval(a)
                if case .node = v { frame[pn] = v } else { frame[pn] = try coerce(v, to: try resolve(t)) }
            }
            locals.append(frame)
            defer { locals.removeLast() }
            if locals.count > 200 { throw TFail(message: "recursion too deep in \(name)") }
            if case .ret(let v) = try exec(body) { return v }
            return .void
        }
    }

    /// C-style formatting for Printf/Warning/Str: %d %i %u %x %X %o %c %s %f %g %e %%, with flags,
    /// width, precision and length modifiers (l, ll, L, h, I64) accepted.
    func printf(_ args: [TExpr]) throws(TFail) -> String {
        guard let first = args.first else { return "" }
        let fmt = Array(try text(try eval(first)))
        var out = ""
        var ai = 1
        var i = 0
        func next() throws(TFail) -> TValue {
            guard ai < args.count else { return .int(0) }
            defer { ai += 1 }
            return try scalar(try eval(args[ai]))
        }
        while i < fmt.count {
            let c = fmt[i]
            guard c == "%", i + 1 < fmt.count else { out.append(c); i += 1; continue }
            i += 1
            if fmt[i] == "%" { out.append("%"); i += 1; continue }
            var spec = "%"
            while i < fmt.count, "-+ #0".contains(fmt[i]) { spec.append(fmt[i]); i += 1 }
            while i < fmt.count, fmt[i].isNumber || fmt[i] == "." { spec.append(fmt[i]); i += 1 }
            while i < fmt.count, "lhLqjztI64".contains(fmt[i]) { i += 1 }
            guard i < fmt.count else { break }
            let conv = fmt[i]
            i += 1
            let v = try next()
            switch conv {
            case "d", "i":
                out += String(format: spec + "lld", Int64(try int(v)))
            case "u":
                if case .int(let x) = v { out += String(format: spec + "llu", UInt64(bitPattern: x)) }
            case "x", "X", "o":
                if case .int(let x) = v { out += String(format: spec + "ll" + String(conv), UInt64(bitPattern: x)) }
                else { out += String(format: spec + "ll" + String(conv), UInt64(max(0, try int(v)))) }
            case "c":
                let code = try int(v)
                out.append(Character(Unicode.Scalar(UInt8(truncatingIfNeeded: code))))
            case "s":
                out += try text(v)
            case "f", "g", "e", "F", "G", "E":
                let d: Double = if case .double(let x) = v { x } else { Double(try int(v)) }
                out += String(format: spec + String(conv), d)
            default:
                out += spec + String(conv)
            }
        }
        return out
    }

    // MARK: Export

    func export(_ n: Node, _ nextID: inout Int) -> TemplateField? {
        if n.hidden { return nil }
        let id = nextID
        nextID += 1
        var number: Int64?
        if case .int(let i)? = n.scalar, n.kind == .integer || n.kind == .character || n.kind == .enumeration { number = i }
        let kids = n.children.compactMap { export($0, &nextID) }
        return TemplateField(id: id, name: n.name, type: n.type, kind: n.kind, offset: n.offset, size: n.size,
                             value: n.display, number: number, elementSize: n.element?.size ?? 0, comment: n.comment, children: kids,
                             bits: n.bits)
    }
}
