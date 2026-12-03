public import SeeCore
import Foundation

/// A parsed Android DEX file: string, type, proto, field, method and class-def tables, class
/// data and code items (https://source.android.com/docs/core/runtime/dex-format).
public struct DexFile: Sendable {
    public struct Proto: Sendable, Hashable {
        public var shorty: String
        public var returnType: String
        public var parameters: [String]
        /// JVM-style descriptor `(…)R`.
        public var descriptor: String { "(" + parameters.joined() + ")" + returnType }
    }

    public struct FieldID: Sendable, Hashable {
        public var owner: String
        public var type: String
        public var name: String
    }

    public struct MethodID: Sendable, Hashable {
        public var owner: String
        public var proto: Int
        public var name: String
    }

    public struct TryItem: Sendable, Hashable {
        /// In 16-bit code units.
        public var start: Int
        public var count: Int
        public var handlers: [(type: String?, address: Int)]
        public static func == (a: Self, b: Self) -> Bool {
            a.start == b.start && a.count == b.count && a.handlers.map(\.address) == b.handlers.map(\.address)
                && a.handlers.map(\.type) == b.handlers.map(\.type)
        }
        public func hash(into h: inout Hasher) { h.combine(start); h.combine(count) }
    }

    public struct Code: Sendable {
        public var registers: Int
        public var ins: Int
        public var outs: Int
        /// File offset of the first instruction.
        public var offset: Int
        /// Instruction stream, in 16-bit code units.
        public var insns: [UInt16]
        public var tries: [TryItem]
        public var debugInfoOffset: Int
        /// Decoded debug_info_item (parameter and local names, line table), when present.
        public var debugInfo: DebugInfo? = nil
    }

    /// A debug_info_item: parameter names, register names per code range and the line table.
    public struct DebugInfo: Sendable {
        public struct Local: Sendable, Hashable {
            public var register: Int
            public var name: String
            public var type: String?
            public var signature: String?
            /// Code-unit range [start, end).
            public var start: Int
            public var end: Int
        }
        public var parameterNames: [String?]
        public var locals: [Local]
        public var lines: [(address: Int, line: Int)]

        /// Name of `register` at code-unit address `pc`.
        public func name(register: Int, pc: Int) -> String? {
            locals.first { $0.register == register && pc >= $0.start && pc < $0.end }?.name
        }
    }

    public struct EncodedMethod: Sendable {
        public var method: Int
        public var access: UInt32
        public var code: Code?
        public var isVirtual: Bool
    }

    public struct EncodedField: Sendable, Hashable {
        public var field: Int
        public var access: UInt32
        public var isStatic: Bool
    }

    public struct ClassDef: Sendable {
        /// Type descriptor (`Lcom/example/Foo;`).
        public var type: String
        public var access: UInt32
        public var superclass: String?
        public var interfaces: [String]
        public var sourceFile: String?
        public var fields: [EncodedField]
        public var methods: [EncodedMethod]
    }

    public var version: String
    public var strings: [String]
    /// File offset of each string's data (for string listings).
    public var stringOffsets: [Int]
    public var types: [String]
    public var protos: [Proto]
    public var fields: [FieldID]
    public var methods: [MethodID]
    public var classes: [ClassDef]

    public static func isDex(_ buf: UnsafeRawBufferPointer) -> Bool {
        buf.count >= 0x70 && buf[0] == 0x64 && buf[1] == 0x65 && buf[2] == 0x78 && buf[3] == 0x0a && buf[7] == 0
    }

    public init(_ buf: UnsafeRawBufferPointer) throws(SeeError) {
        guard Self.isDex(buf) else { throw .malformed("not a DEX file (bad magic)") }
        let r = Reader(buf: buf)
        version = String(decoding: buf[4..<7], as: UTF8.self)
        guard try r.u32(40) == 0x12345678 else { throw .unsupported("DEX file is not little-endian (endian_tag)") }
        func table(_ at: Int) throws(SeeError) -> (Int, Int) { (try r.u32(at), try r.u32(at + 4)) }
        let (nStr, oStr) = try table(56), (nType, oType) = try table(64), (nProto, oProto) = try table(72)
        let (nField, oField) = try table(80), (nMethod, oMethod) = try table(88), (nClass, oClass) = try table(96)

        var strs: [String] = [], soffs: [Int] = []
        strs.reserveCapacity(nStr)
        for i in 0..<nStr {
            var p = try r.u32(oStr + 4 * i)
            _ = try r.uleb(&p) // UTF-16 length
            var e = p
            while e < buf.count, buf[e] != 0 { e += 1 }
            strs.append(JavaClassFile.modifiedUTF8(buf[p..<e]))
            soffs.append(p)
        }
        strings = strs
        stringOffsets = soffs
        func str(_ i: Int) -> String { i >= 0 && i < strs.count ? strs[i] : "?" }
        var tys: [String] = []
        for i in 0..<nType { tys.append(str(try r.u32(oType + 4 * i))) }
        types = tys
        func ty(_ i: Int) -> String { i >= 0 && i < tys.count ? tys[i] : "?" }
        func typeList(_ off: Int) throws(SeeError) -> [String] {
            guard off != 0 else { return [] }
            let n = try r.u32(off)
            var out: [String] = []
            for k in 0..<n { out.append(ty(try r.u16(off + 4 + 2 * k))) }
            return out
        }
        var ps: [Proto] = []
        for i in 0..<nProto {
            let b = oProto + 12 * i
            ps.append(Proto(shorty: str(try r.u32(b)), returnType: ty(try r.u32(b + 4)), parameters: try typeList(try r.u32(b + 8))))
        }
        protos = ps
        var fs: [FieldID] = []
        for i in 0..<nField {
            let b = oField + 8 * i
            fs.append(FieldID(owner: ty(try r.u16(b)), type: ty(try r.u16(b + 2)), name: str(try r.u32(b + 4))))
        }
        fields = fs
        var ms: [MethodID] = []
        for i in 0..<nMethod {
            let b = oMethod + 8 * i
            ms.append(MethodID(owner: ty(try r.u16(b)), proto: try r.u16(b + 2), name: str(try r.u32(b + 4))))
        }
        methods = ms

        var cs: [ClassDef] = []
        for i in 0..<nClass {
            let b = oClass + 32 * i
            let sup = try r.u32(b + 8), src = try r.u32(b + 16)
            var c = ClassDef(type: ty(try r.u32(b)), access: UInt32(try r.u32(b + 4)),
                             superclass: sup == 0xffff_ffff ? nil : ty(sup), interfaces: try typeList(try r.u32(b + 12)),
                             sourceFile: src == 0xffff_ffff ? nil : str(src), fields: [], methods: [])
            let dataOff = try r.u32(b + 24)
            if dataOff != 0 {
                var p = dataOff
                let nsf = try r.uleb(&p), nif = try r.uleb(&p), ndm = try r.uleb(&p), nvm = try r.uleb(&p)
                var idx = 0
                for k in 0..<(nsf + nif) {
                    if k == nsf { idx = 0 }
                    idx += try r.uleb(&p)
                    c.fields.append(EncodedField(field: idx, access: UInt32(try r.uleb(&p)), isStatic: k < nsf))
                }
                for k in 0..<(ndm + nvm) {
                    if k == ndm { idx = 0 } else if k == 0 { idx = 0 }
                    idx += try r.uleb(&p)
                    let acc = UInt32(try r.uleb(&p))
                    let codeOff = try r.uleb(&p)
                    c.methods.append(EncodedMethod(method: idx, access: acc, code: codeOff == 0 ? nil : try Self.code(r, at: codeOff, types: tys, strings: strs),
                                                   isVirtual: k >= ndm))
                }
            }
            cs.append(c)
        }
        classes = cs
    }

    static func code(_ r: Reader, at off: Int, types: [String], strings: [String] = []) throws(SeeError) -> Code {
        let regs = try r.u16(off), ins = try r.u16(off + 2), outs = try r.u16(off + 4), ntries = try r.u16(off + 6)
        let debug = try r.u32(off + 8), n = try r.u32(off + 12)
        let start = off + 16
        guard start + 2 * n <= r.buf.count else { throw .malformed("DEX code item at 0x\(String(off, radix: 16)) runs past the end of the file") }
        var insns = [UInt16](repeating: 0, count: n)
        for k in 0..<n { insns[k] = UInt16(r.buf[start + 2 * k]) | UInt16(r.buf[start + 2 * k + 1]) << 8 }
        var tries: [TryItem] = []
        if ntries > 0 {
            var t = start + 2 * n
            if n % 2 == 1 { t += 2 }
            let handlersBase = t + 8 * ntries
            for k in 0..<ntries {
                let b = t + 8 * k
                let s = try r.u32(b), cnt = try r.u16(b + 4), hoff = try r.u16(b + 6)
                var p = handlersBase + hoff
                let size = try r.sleb(&p)
                var hs: [(type: String?, address: Int)] = []
                for _ in 0..<abs(size) {
                    let ti = try r.uleb(&p), addr = try r.uleb(&p)
                    hs.append((ti < types.count ? types[ti] : "?", addr))
                }
                if size <= 0 { hs.append((nil, try r.uleb(&p))) }
                tries.append(TryItem(start: s, count: cnt, handlers: hs))
            }
        }
        var c = Code(registers: regs, ins: ins, outs: outs, offset: start, insns: insns, tries: tries, debugInfoOffset: debug)
        if debug != 0 { c.debugInfo = try? Self.debugInfo(r, at: debug, codeUnits: n, types: types, strings: strings) }
        return c
    }

    /// Runs the debug_info state machine (DBG_START_LOCAL … special opcodes).
    static func debugInfo(_ r: Reader, at off: Int, codeUnits: Int, types: [String], strings: [String]) throws(SeeError) -> DebugInfo {
        var p = off
        func string(_ idx: Int) -> String? { idx >= 0 && idx < strings.count ? strings[idx] : nil }
        func type(_ idx: Int) -> String? { idx >= 0 && idx < types.count ? types[idx] : nil }
        var line = try r.uleb(&p)
        let nparams = try r.uleb(&p)
        var params: [String?] = []
        for _ in 0..<min(nparams, 256) { params.append(string(try r.uleb(&p) - 1)) }
        var address = 0
        var open: [Int: DebugInfo.Local] = [:], last: [Int: DebugInfo.Local] = [:]
        var locals: [DebugInfo.Local] = [], lines: [(address: Int, line: Int)] = []
        func close(_ reg: Int) {
            if var l = open.removeValue(forKey: reg) { l.end = address; if l.end > l.start { locals.append(l) }; last[reg] = l }
        }
        var steps = 0
        loop: while p < r.buf.count, steps < 1_000_000 {
            steps += 1
            let op = Int(r.buf[p]); p += 1
            switch op {
            case 0x00: break loop
            case 0x01: address += try r.uleb(&p)
            case 0x02: line += try r.sleb(&p)
            case 0x03, 0x04:
                let reg = try r.uleb(&p), name = string(try r.uleb(&p) - 1), t = type(try r.uleb(&p) - 1)
                let sig = op == 0x04 ? string(try r.uleb(&p) - 1) : nil
                close(reg)
                if let name { open[reg] = DebugInfo.Local(register: reg, name: name, type: t, signature: sig, start: address, end: address) }
            case 0x05: close(try r.uleb(&p))
            case 0x06:
                let reg = try r.uleb(&p)
                if let l = last[reg] { close(reg); open[reg] = DebugInfo.Local(register: reg, name: l.name, type: l.type, signature: l.signature, start: address, end: address) }
            case 0x07, 0x08: break
            case 0x09: _ = try r.uleb(&p)
            default:
                let adj = op - 0x0a
                address += adj / 15
                line += -4 + adj % 15
                lines.append((address, line))
            }
        }
        address = max(address, codeUnits)
        for reg in Array(open.keys) { close(reg) }
        return DebugInfo(parameterNames: params, locals: locals.sorted { ($0.start, $0.register) < ($1.start, $1.register) }, lines: lines)
    }

    // MARK: Names

    public func methodDescriptor(_ i: Int) -> String { i < methods.count && methods[i].proto < protos.count ? protos[methods[i].proto].descriptor : "()V" }

    /// `pkg.Class.method(sig)`.
    public func methodName(_ i: Int) -> String {
        guard i < methods.count else { return "method@\(i)" }
        let m = methods[i]
        return JavaDescriptor.methodName(owner: m.owner, name: m.name, descriptor: methodDescriptor(i))
    }

    public func fieldName(_ i: Int) -> String {
        guard i < fields.count else { return "field@\(i)" }
        return "\(JavaDescriptor.dottedClass(fields[i].owner)).\(fields[i].name)"
    }

    struct Reader {
        let buf: UnsafeRawBufferPointer
        func u16(_ o: Int) throws(SeeError) -> Int {
            guard o >= 0, o + 2 <= buf.count else { throw .malformed("DEX read past end at 0x\(String(o, radix: 16))") }
            return Int(buf[o]) | Int(buf[o + 1]) << 8
        }
        func u32(_ o: Int) throws(SeeError) -> Int { try u16(o) | (try u16(o + 2)) << 16 }
        func uleb(_ p: inout Int) throws(SeeError) -> Int {
            var v = 0, shift = 0
            while true {
                guard p < buf.count, shift < 35 else { throw .malformed("DEX: bad uleb128 at 0x\(String(p, radix: 16))") }
                let b = Int(buf[p]); p += 1
                v |= (b & 0x7f) << shift
                shift += 7
                if b & 0x80 == 0 { return v }
            }
        }
        func sleb(_ p: inout Int) throws(SeeError) -> Int {
            var v = 0, shift = 0, b = 0
            repeat {
                guard p < buf.count, shift < 35 else { throw .malformed("DEX: bad sleb128 at 0x\(String(p, radix: 16))") }
                b = Int(buf[p]); p += 1
                v |= (b & 0x7f) << shift
                shift += 7
            } while b & 0x80 != 0
            if shift < 64, b & 0x40 != 0 { v |= -1 << shift }
            return v
        }
    }
}
