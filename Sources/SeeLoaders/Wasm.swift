public import SeeCore
public import Foundation

/// A parsed WebAssembly binary module (MVP format plus the names section, bulk memory,
/// reference types, multi-value, SIMD, threads, tail calls and exception handling opcodes).
/// There is no SLEIGH processor for WebAssembly, so modules are not loaded as a `LoadedImage`;
/// `WasmDisassembler` decodes function bodies natively for listings (docs/formats.md).
public struct WasmModule: Sendable {
    public struct SectionInfo: Sendable, Codable, Hashable {
        public var id: Int
        public var name: String
        public var offset: Int
        public var size: Int
    }
    public struct FuncType: Sendable, Codable, Hashable {
        public var params: [String]
        public var results: [String]
        public var description: String { "(\(params.joined(separator: ", "))) -> (\(results.joined(separator: ", ")))" }
    }
    public struct Import: Sendable, Codable, Hashable {
        public var module: String
        public var name: String
        public var kind: String
        /// Function imports: type index; other kinds: nil.
        public var typeIndex: Int?
        public var detail: String?
    }
    public struct Export: Sendable, Codable, Hashable {
        public var name: String
        public var kind: String
        public var index: Int
    }
    public struct Function: Sendable, Hashable {
        /// Index in the function index space (imports first).
        public var index: Int
        public var typeIndex: Int
        /// Offset of the body (after its size) and its length, in file bytes.
        public var bodyOffset: Int
        public var bodySize: Int
        /// Offset of the first instruction (after the local declarations).
        public var codeOffset: Int
        /// Local declarations (count, type).
        public var locals: [(count: Int, type: String)]

        public static func == (a: Function, b: Function) -> Bool { a.index == b.index && a.bodyOffset == b.bodyOffset }
        public func hash(into h: inout Hasher) { h.combine(index); h.combine(bodyOffset) }
    }
    public struct DataSegment: Sendable, Codable, Hashable {
        public var index: Int
        /// "active" or "passive".
        public var mode: String
        public var memory: Int
        /// Constant offset of an active segment when its offset expression is `i32/i64.const`.
        public var address: UInt64?
        public var offsetExpression: String?
        public var fileOffset: Int
        public var size: Int
        public var name: String?
    }
    public struct Global: Sendable, Codable, Hashable {
        public var index: Int
        public var type: String
        public var mutable: Bool
        public var initializer: String?
        public var imported: Bool
    }

    public var version: UInt32
    public var sections: [SectionInfo] = []
    public var types: [FuncType] = []
    public var imports: [Import] = []
    public var exports: [Export] = []
    public var functions: [Function] = []
    public var globals: [Global] = []
    public var memories: [String] = []
    public var tables: [String] = []
    public var data: [DataSegment] = []
    public var start: Int?
    public var moduleName: String?
    /// Function index → name (names section, else exports, else imports).
    public var functionNames: [Int: String] = [:]
    /// Function index → local index → name.
    public var localNames: [Int: [Int: String]] = [:]
    public var globalNames: [Int: String] = [:]
    public var importedFunctionCount: Int { imports.filter { $0.kind == "func" }.count }

    public static func isWasm(_ buf: UnsafeRawBufferPointer) -> Bool {
        buf.count >= 8 && buf[0] == 0 && buf[1] == 0x61 && buf[2] == 0x73 && buf[3] == 0x6d
    }

    public func functionName(_ index: Int) -> String { functionNames[index] ?? "func\(index)" }

    /// Type of function `index` (imported or defined).
    public func type(ofFunction index: Int) -> FuncType? {
        let imported = imports.filter { $0.kind == "func" }
        let t: Int?
        if index < imported.count { t = imported[index].typeIndex } else {
            t = functions.first { $0.index == index }?.typeIndex
        }
        guard let t, t < types.count else { return nil }
        return types[t]
    }

    public func function(named name: String) -> Function? {
        if let i = functions.first(where: { functionName($0.index) == name }) { return i }
        if name.hasPrefix("func"), let n = Int(name.dropFirst(4)) { return functions.first { $0.index == n } }
        if let n = Int(name) { return functions.first { $0.index == n } }
        return nil
    }

    // MARK: Parsing

    public init(_ buf: UnsafeRawBufferPointer) throws(SeeError) {
        guard Self.isWasm(buf) else { throw .malformed("missing \\0asm signature") }
        var r = WasmReader(buf: buf, offset: 4)
        version = try r.u32le()
        guard version == 1 else {
            throw .unsupported("WebAssembly binary version \(version) (\(version == 0x1000d ? "a component, not a core module" : "unknown")); core modules are version 1")
        }
        var functionTypes: [Int] = []
        var funcCount = 0, globalCount = 0
        while r.offset < buf.count {
            let id = Int(try r.byte())
            let size = Int(try r.uleb())
            let start = r.offset
            guard start + size <= buf.count else { throw .malformed("section \(id) runs past the end of the module") }
            var s = WasmReader(buf: UnsafeRawBufferPointer(rebasing: buf[0..<(start + size)]), offset: start)
            var name = Self.sectionNames[id] ?? "section\(id)"
            do throws(SeeError) {
                switch id {
                case 0:
                    name = try s.name()
                    if name == "name" { try parseNames(&s) }
                    if name == "linking" { try parseLinking(&s) }
                case 1:
                    for _ in 0..<(try s.uleb()) {
                        let form = try s.byte()
                        guard form == 0x60 else { break } // GC rec/sub types are not decoded
                        let p = try (0..<s.uleb()).map { _ throws(SeeError) in try s.valType() }
                        let res = try (0..<s.uleb()).map { _ throws(SeeError) in try s.valType() }
                        types.append(FuncType(params: p, results: res))
                    }
                case 2:
                    for _ in 0..<(try s.uleb()) {
                        let m = try s.name(), n = try s.name()
                        let kind = try s.byte()
                        switch kind {
                        case 0:
                            let t = Int(try s.uleb())
                            functionNames[funcCount] = n
                            funcCount += 1
                            imports.append(Import(module: m, name: n, kind: "func", typeIndex: t, detail: t < types.count ? types[t].description : nil))
                        case 1:
                            let rt = try s.valType()
                            imports.append(Import(module: m, name: n, kind: "table", detail: "\(rt) \(try s.limits())"))
                        case 2: imports.append(Import(module: m, name: n, kind: "memory", detail: try s.limits()))
                        case 3:
                            let t = try s.valType(), mutable = try s.byte() == 1
                            globals.append(Global(index: globalCount, type: t, mutable: mutable, initializer: nil, imported: true))
                            globalNames[globalCount] = n
                            globalCount += 1
                            imports.append(Import(module: m, name: n, kind: "global", detail: (mutable ? "mut " : "") + t))
                        case 4:
                            _ = try s.byte()
                            imports.append(Import(module: m, name: n, kind: "tag", typeIndex: Int(try s.uleb())))
                        default: throw .malformed("unknown import kind \(kind)")
                        }
                    }
                case 3:
                    functionTypes = try (0..<s.uleb()).map { _ throws(SeeError) in Int(try s.uleb()) }
                case 4:
                    for _ in 0..<(try s.uleb()) {
                        let rt = try s.valType()
                        tables.append("\(rt) \(try s.limits())")
                    }
                case 5:
                    for _ in 0..<(try s.uleb()) { memories.append(try s.limits()) }
                case 6:
                    for _ in 0..<(try s.uleb()) {
                        let t = try s.valType(), mutable = try s.byte() == 1
                        let expr = try s.constExpr()
                        globals.append(Global(index: globalCount, type: t, mutable: mutable, initializer: expr.text, imported: false))
                        globalCount += 1
                    }
                case 7:
                    for _ in 0..<(try s.uleb()) {
                        let n = try s.name()
                        let k = try s.byte()
                        let idx = Int(try s.uleb())
                        let kind = ["func", "table", "memory", "global", "tag"][min(Int(k), 4)]
                        exports.append(Export(name: n, kind: kind, index: idx))
                    }
                case 8: self.start = Int(try s.uleb())
                case 10:
                    let n = Int(try s.uleb())
                    let firstDefined = funcCount
                    for i in 0..<n {
                        let bodySize = Int(try s.uleb())
                        let bodyStart = s.offset
                        guard bodyStart + bodySize <= start + size else { throw .malformed("function body \(i) runs past its section") }
                        var b = WasmReader(buf: UnsafeRawBufferPointer(rebasing: buf[0..<(bodyStart + bodySize)]), offset: bodyStart)
                        var locals: [(Int, String)] = []
                        for _ in 0..<(try b.uleb()) { locals.append((Int(try b.uleb()), try b.valType())) }
                        let t = i < functionTypes.count ? functionTypes[i] : 0
                        functions.append(Function(index: firstDefined + i, typeIndex: t, bodyOffset: bodyStart, bodySize: bodySize,
                                                  codeOffset: b.offset, locals: locals))
                        s.offset = bodyStart + bodySize
                    }
                case 11:
                    for i in 0..<Int(try s.uleb()) {
                        let flags = try s.uleb()
                        var seg = DataSegment(index: i, mode: flags == 1 ? "passive" : "active", memory: 0, fileOffset: 0, size: 0)
                        if flags == 2 { seg.memory = Int(try s.uleb()) }
                        if flags != 1 {
                            let e = try s.constExpr()
                            seg.offsetExpression = e.text
                            seg.address = e.value
                        }
                        seg.size = Int(try s.uleb())
                        seg.fileOffset = s.offset
                        try s.skip(seg.size)
                        data.append(seg)
                    }
                default: break // element, data count, tag sections: listed only
                }
            } catch {
                // A malformed section is reported in its name but does not hide the others.
                name += " (unparsed: \(error.message))"
            }
            sections.append(SectionInfo(id: id, name: name, offset: start, size: size))
            r.offset = start + size
        }
        for (k, v) in linkingNames where functionNames[k] == nil || k < importedFunctionCount { functionNames[k] = v }
        for e in exports where e.kind == "func" && functionNames[e.index] == nil { functionNames[e.index] = e.name }
        for e in exports where e.kind == "global" && globalNames[e.index] == nil { globalNames[e.index] = e.name }
    }

    static let sectionNames: [Int: String] = [1: "type", 2: "import", 3: "function", 4: "table", 5: "memory", 6: "global",
                                              7: "export", 8: "start", 9: "element", 10: "code", 11: "data", 12: "datacount", 13: "tag"]

    private var dataNames: [Int: String] = [:]

    /// Symbol table of a relocatable object (`linking` section, version 2): names functions and
    /// globals that the names section of a linked module would.
    private mutating func parseLinking(_ s: inout WasmReader) throws(SeeError) {
        guard try s.uleb() == 2 else { return }
        while s.offset < s.buf.count {
            let sub = try s.byte()
            let size = Int(try s.uleb())
            let end = s.offset + size
            guard end <= s.buf.count else { return }
            if sub == 8 {
                for _ in 0..<(try s.uleb()) {
                    let kind = try s.byte()
                    let flags = try s.uleb()
                    let undefined = flags & 0x10 != 0, explicit = flags & 0x40 != 0
                    switch kind {
                    case 0, 2, 4, 5: // function, global, tag, table
                        let index = Int(try s.uleb())
                        if !undefined || explicit {
                            let n = try s.name()
                            if kind == 0, linkingNames[index] == nil { linkingNames[index] = n }
                            if kind == 2, globalNames[index] == nil { globalNames[index] = n }
                        }
                    case 1: // data
                        _ = try s.name()
                        if !undefined { _ = try s.uleb(); _ = try s.uleb(); _ = try s.uleb() }
                    case 3: _ = try s.uleb() // section
                    default: return
                    }
                }
            }
            s.offset = end
        }
    }

    private var linkingNames: [Int: String] = [:]

    private mutating func parseNames(_ s: inout WasmReader) throws(SeeError) {
        while s.offset < s.buf.count {
            let sub = try s.byte()
            let size = Int(try s.uleb())
            let end = s.offset + size
            guard end <= s.buf.count else { return }
            func nameMap(_ s: inout WasmReader) throws(SeeError) -> [Int: String] {
                var m: [Int: String] = [:]
                for _ in 0..<(try s.uleb()) {
                    let i = Int(try s.uleb())
                    m[i] = try s.name()
                }
                return m
            }
            switch sub {
            case 0: moduleName = try s.name()
            case 1: for (k, v) in try nameMap(&s) { functionNames[k] = v }
            case 2:
                for _ in 0..<(try s.uleb()) {
                    let f = Int(try s.uleb())
                    localNames[f] = try nameMap(&s)
                }
            case 7: for (k, v) in try nameMap(&s) { globalNames[k] = v }
            case 9: dataNames = try nameMap(&s)
            default: break
            }
            s.offset = end
        }
        for i in data.indices { data[i].name = dataNames[data[i].index] }
    }
}

extension WasmModule {
    /// Names of data segments arrive in the names section, which precedes or follows the data
    /// section; apply them once everything is parsed.
    public mutating func applyDataNames() {
        for i in data.indices where data[i].name == nil { data[i].name = dataNames[data[i].index] }
    }

    public static func parse(_ buf: UnsafeRawBufferPointer) throws(SeeError) -> WasmModule {
        var m = try WasmModule(buf)
        m.applyDataNames()
        return m
    }
}

/// LEB128 and value-type reader for WebAssembly.
struct WasmReader {
    let buf: UnsafeRawBufferPointer
    var offset: Int

    mutating func byte() throws(SeeError) -> UInt8 {
        guard offset < buf.count else { throw .malformed("unexpected end of WebAssembly data at offset \(offset)") }
        defer { offset += 1 }
        return buf[offset]
    }
    mutating func skip(_ n: Int) throws(SeeError) {
        guard n >= 0, offset + n <= buf.count else { throw .malformed("unexpected end of WebAssembly data at offset \(offset)") }
        offset += n
    }
    mutating func u32le() throws(SeeError) -> UInt32 {
        var v: UInt32 = 0
        for i in 0..<4 { v |= UInt32(try byte()) << (8 * i) }
        return v
    }
    mutating func uleb() throws(SeeError) -> UInt64 {
        var result: UInt64 = 0, shift: UInt64 = 0
        while true {
            let b = try byte()
            if shift < 64 { result |= UInt64(b & 0x7f) << shift }
            if b & 0x80 == 0 { return result }
            shift += 7
            guard shift < 70 else { throw .malformed("LEB128 too long at offset \(offset)") }
        }
    }
    mutating func sleb(bits: Int = 64) throws(SeeError) -> Int64 {
        var result: Int64 = 0, shift: Int64 = 0
        var b: UInt8
        repeat {
            b = try byte()
            if shift < 64 { result |= Int64(b & 0x7f) << shift }
            shift += 7
            guard shift < 77 else { throw .malformed("LEB128 too long at offset \(offset)") }
        } while b & 0x80 != 0
        if shift < 64, b & 0x40 != 0 { result |= -1 << shift }
        return result
    }
    mutating func name() throws(SeeError) -> String {
        let n = Int(try uleb())
        let start = offset
        try skip(n)
        return String(decoding: buf[start..<(start + n)], as: UTF8.self)
    }
    mutating func valType() throws(SeeError) -> String {
        let b = try byte()
        switch b {
        case 0x7f: return "i32"
        case 0x7e: return "i64"
        case 0x7d: return "f32"
        case 0x7c: return "f64"
        case 0x7b: return "v128"
        case 0x70: return "funcref"
        case 0x6f: return "externref"
        case 0x69: return "exnref"
        case 0x63, 0x64:
            let h = try sleb()
            return "(ref \(b == 0x63 ? "null " : "")\(h >= 0 ? "\(h)" : "heap\(h)"))"
        default: return String(format: "type_0x%02x", b)
        }
    }
    mutating func limits() throws(SeeError) -> String {
        let flags = try byte()
        let min = try uleb()
        var s = "min \(min)"
        if flags & 1 != 0 { s += " max \(try uleb())" }
        if flags & 2 != 0 { s += " shared" }
        if flags & 4 != 0 { s += " i64" }
        return s
    }
    /// A constant expression (`… end`): its text and, for a single `iNN.const`, its value.
    mutating func constExpr() throws(SeeError) -> (text: String, value: UInt64?) {
        var parts: [String] = []
        var value: UInt64?
        var count = 0
        while true {
            let op = try byte()
            count += 1
            switch op {
            case 0x0b: return (parts.joined(separator: "; "), count == 2 ? value : nil)
            case 0x41: let v = try sleb(bits: 32); parts.append("i32.const \(v)"); value = UInt64(UInt32(truncatingIfNeeded: v))
            case 0x42: let v = try sleb(); parts.append("i64.const \(v)"); value = UInt64(bitPattern: v)
            case 0x43: try skip(4); parts.append("f32.const")
            case 0x44: try skip(8); parts.append("f64.const")
            case 0x23: parts.append("global.get \(try uleb())")
            case 0xd2: parts.append("ref.func \(try uleb())")
            case 0xd0: parts.append("ref.null \(try valTypeOrHeap())")
            case 0x6a, 0x6b, 0x6c, 0x7c, 0x7d, 0x7e: parts.append(WasmDisassembler.simpleNames[op] ?? "op")
            default: throw .malformed(String(format: "unsupported constant expression opcode 0x%02x", op))
            }
        }
    }
    mutating func valTypeOrHeap() throws(SeeError) -> String {
        let b = buf[offset]
        if b == 0x70 || b == 0x6f { return try valType() }
        return "\(try sleb())"
    }
}
