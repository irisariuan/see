public import SeeCore

/// A decoded CIL method body (ECMA-335 II.25.4): tiny or fat header, code and exception clauses.
public struct CILMethodBody: Sendable, Hashable {
    public struct Clause: Sendable, Hashable, Codable {
        /// "catch", "filter", "finally" or "fault".
        public var kind: String
        public var tryStart: Int
        public var tryEnd: Int
        public var handlerStart: Int
        public var handlerEnd: Int
        /// Catch type token, or 0.
        public var catchToken: UInt32
        /// Filter block start for filter clauses.
        public var filterStart: Int?
    }
    public var headerAddress: Address
    public var codeAddress: Address
    public var isTiny: Bool
    public var maxStack: Int
    public var localsToken: UInt32
    public var initLocals: Bool
    public var code: [UInt8]
    public var clauses: [Clause]
    /// Address just past the header, code and extra data sections.
    public var endAddress: Address
}

public struct CILInstruction: Sendable, Hashable {
    public enum Operand: Sendable, Hashable {
        case none
        case int(Int64)
        case float(Double)
        case branch(Int)
        case switchTable([Int])
        case token(UInt32)
        case variable(Int)
    }
    /// IL offset within the method body.
    public var offset: Int
    public var address: Address
    public var length: Int
    public var opcode: UInt16
    public var mnemonic: String
    public var operand: Operand

    public var token: UInt32? { if case .token(let t) = operand { return t }; return nil }
    public var branchTargets: [Int] {
        switch operand {
        case .branch(let t): return [t]
        case .switchTable(let t): return t
        default: return []
        }
    }
    public var isCall: Bool { ["call", "callvirt", "newobj", "jmp", "calli"].contains(mnemonic) }
    public var isTerminator: Bool { ["ret", "throw", "rethrow", "br", "br.s", "leave", "leave.s", "endfinally", "endfilter", "jmp"].contains(mnemonic) }
    public var label: String { String(format: "IL_%04x", offset) }
}

/// Native CIL decoder: method bodies to instructions, with tokens resolved through the
/// metadata. Mirrors `WasmDisassembler` (no SLEIGH processor exists for CIL).
public enum CILDisassembler {
    enum Kind { case none, i8, i32, i64, r4, r8, br8, br32, sw, tok, var8, var16, u8 }

    /// One-byte opcodes 0x00…0xE0.
    static let oneByte: [UInt8: (String, Kind)] = {
        var t: [UInt8: (String, Kind)] = [:]
        let simple: [(UInt8, String)] = [
            (0x00, "nop"), (0x01, "break"), (0x02, "ldarg.0"), (0x03, "ldarg.1"), (0x04, "ldarg.2"), (0x05, "ldarg.3"),
            (0x06, "ldloc.0"), (0x07, "ldloc.1"), (0x08, "ldloc.2"), (0x09, "ldloc.3"), (0x0A, "stloc.0"), (0x0B, "stloc.1"),
            (0x0C, "stloc.2"), (0x0D, "stloc.3"), (0x14, "ldnull"), (0x15, "ldc.i4.m1"), (0x16, "ldc.i4.0"), (0x17, "ldc.i4.1"),
            (0x18, "ldc.i4.2"), (0x19, "ldc.i4.3"), (0x1A, "ldc.i4.4"), (0x1B, "ldc.i4.5"), (0x1C, "ldc.i4.6"), (0x1D, "ldc.i4.7"),
            (0x1E, "ldc.i4.8"), (0x25, "dup"), (0x26, "pop"), (0x2A, "ret"),
            (0x46, "ldind.i1"), (0x47, "ldind.u1"), (0x48, "ldind.i2"), (0x49, "ldind.u2"), (0x4A, "ldind.i4"), (0x4B, "ldind.u4"),
            (0x4C, "ldind.i8"), (0x4D, "ldind.i"), (0x4E, "ldind.r4"), (0x4F, "ldind.r8"), (0x50, "ldind.ref"), (0x51, "stind.ref"),
            (0x52, "stind.i1"), (0x53, "stind.i2"), (0x54, "stind.i4"), (0x55, "stind.i8"), (0x56, "stind.r4"), (0x57, "stind.r8"),
            (0x58, "add"), (0x59, "sub"), (0x5A, "mul"), (0x5B, "div"), (0x5C, "div.un"), (0x5D, "rem"), (0x5E, "rem.un"),
            (0x5F, "and"), (0x60, "or"), (0x61, "xor"), (0x62, "shl"), (0x63, "shr"), (0x64, "shr.un"), (0x65, "neg"), (0x66, "not"),
            (0x67, "conv.i1"), (0x68, "conv.i2"), (0x69, "conv.i4"), (0x6A, "conv.i8"), (0x6B, "conv.r4"), (0x6C, "conv.r8"),
            (0x6D, "conv.u4"), (0x6E, "conv.u8"), (0x76, "conv.r.un"), (0x7A, "throw"),
            (0x82, "conv.ovf.i1.un"), (0x83, "conv.ovf.i2.un"), (0x84, "conv.ovf.i4.un"), (0x85, "conv.ovf.i8.un"),
            (0x86, "conv.ovf.u1.un"), (0x87, "conv.ovf.u2.un"), (0x88, "conv.ovf.u4.un"), (0x89, "conv.ovf.u8.un"),
            (0x8A, "conv.ovf.i.un"), (0x8B, "conv.ovf.u.un"), (0x8E, "ldlen"),
            (0x90, "ldelem.i1"), (0x91, "ldelem.u1"), (0x92, "ldelem.i2"), (0x93, "ldelem.u2"), (0x94, "ldelem.i4"), (0x95, "ldelem.u4"),
            (0x96, "ldelem.i8"), (0x97, "ldelem.i"), (0x98, "ldelem.r4"), (0x99, "ldelem.r8"), (0x9A, "ldelem.ref"),
            (0x9B, "stelem.i"), (0x9C, "stelem.i1"), (0x9D, "stelem.i2"), (0x9E, "stelem.i4"), (0x9F, "stelem.i8"),
            (0xA0, "stelem.r4"), (0xA1, "stelem.r8"), (0xA2, "stelem.ref"),
            (0xB3, "conv.ovf.i1"), (0xB4, "conv.ovf.u1"), (0xB5, "conv.ovf.i2"), (0xB6, "conv.ovf.u2"), (0xB7, "conv.ovf.i4"),
            (0xB8, "conv.ovf.u4"), (0xB9, "conv.ovf.i8"), (0xBA, "conv.ovf.u8"), (0xC3, "ckfinite"),
            (0xD1, "conv.u2"), (0xD2, "conv.u1"), (0xD3, "conv.i"), (0xD4, "conv.ovf.i"), (0xD5, "conv.ovf.u"),
            (0xD6, "add.ovf"), (0xD7, "add.ovf.un"), (0xD8, "mul.ovf"), (0xD9, "mul.ovf.un"), (0xDA, "sub.ovf"), (0xDB, "sub.ovf.un"),
            (0xDC, "endfinally"), (0xDF, "stind.i"), (0xE0, "conv.u"),
        ]
        for (op, n) in simple { t[op] = (n, .none) }
        let withOperand: [(UInt8, String, Kind)] = [
            (0x0E, "ldarg.s", .var8), (0x0F, "ldarga.s", .var8), (0x10, "starg.s", .var8), (0x11, "ldloc.s", .var8),
            (0x12, "ldloca.s", .var8), (0x13, "stloc.s", .var8), (0x1F, "ldc.i4.s", .i8), (0x20, "ldc.i4", .i32),
            (0x21, "ldc.i8", .i64), (0x22, "ldc.r4", .r4), (0x23, "ldc.r8", .r8), (0x27, "jmp", .tok), (0x28, "call", .tok),
            (0x29, "calli", .tok), (0x45, "switch", .sw), (0x6F, "callvirt", .tok), (0x70, "cpobj", .tok), (0x71, "ldobj", .tok),
            (0x72, "ldstr", .tok), (0x73, "newobj", .tok), (0x74, "castclass", .tok), (0x75, "isinst", .tok), (0x79, "unbox", .tok),
            (0x7B, "ldfld", .tok), (0x7C, "ldflda", .tok), (0x7D, "stfld", .tok), (0x7E, "ldsfld", .tok), (0x7F, "ldsflda", .tok),
            (0x80, "stsfld", .tok), (0x81, "stobj", .tok), (0x8C, "box", .tok), (0x8D, "newarr", .tok), (0x8F, "ldelema", .tok),
            (0xA3, "ldelem", .tok), (0xA4, "stelem", .tok), (0xA5, "unbox.any", .tok), (0xC2, "refanyval", .tok),
            (0xC6, "mkrefany", .tok), (0xD0, "ldtoken", .tok), (0xDD, "leave", .br32), (0xDE, "leave.s", .br8),
        ]
        for (op, n, k) in withOperand { t[op] = (n, k) }
        let branches = ["br", "brfalse", "brtrue", "beq", "bge", "bgt", "ble", "blt", "bne.un", "bge.un", "bgt.un", "ble.un", "blt.un"]
        for (i, b) in branches.enumerated() {
            t[0x2B + UInt8(i)] = (b + ".s", .br8)
            t[0x38 + UInt8(i)] = (b, .br32)
        }
        return t
    }()

    /// Two-byte opcodes 0xFE xx.
    static let twoByte: [UInt8: (String, Kind)] = [
        0x00: ("arglist", .none), 0x01: ("ceq", .none), 0x02: ("cgt", .none), 0x03: ("cgt.un", .none), 0x04: ("clt", .none),
        0x05: ("clt.un", .none), 0x06: ("ldftn", .tok), 0x07: ("ldvirtftn", .tok), 0x09: ("ldarg", .var16), 0x0A: ("ldarga", .var16),
        0x0B: ("starg", .var16), 0x0C: ("ldloc", .var16), 0x0D: ("ldloca", .var16), 0x0E: ("stloc", .var16), 0x0F: ("localloc", .none),
        0x11: ("endfilter", .none), 0x12: ("unaligned.", .u8), 0x13: ("volatile.", .none), 0x14: ("tail.", .none),
        0x15: ("initobj", .tok), 0x16: ("constrained.", .tok), 0x17: ("cpblk", .none), 0x18: ("initblk", .none),
        0x19: ("no.", .u8), 0x1A: ("rethrow", .none), 0x1C: ("sizeof", .tok), 0x1D: ("refanytype", .none), 0x1E: ("readonly.", .none),
    ]

    // MARK: Bodies

    /// Parses the method body header at `address`. `read` returns bytes of the image.
    public static func body(at address: Address, read: (Address, Int) -> [UInt8]?) throws(SeeError) -> CILMethodBody {
        guard let first = read(address, 1)?.first else { throw .notFound("method body at \(address.hex) is not mapped") }
        if first & 3 == 2 {
            let size = Int(first >> 2)
            guard let code = read(address + 1, size) else { throw .malformed("tiny method body at \(address.hex) runs past its section") }
            return CILMethodBody(headerAddress: address, codeAddress: address + 1, isTiny: true, maxStack: 8, localsToken: 0,
                                 initLocals: false, code: code, clauses: [], endAddress: address + 1 + UInt64(size))
        }
        guard first & 3 == 3, let h = read(address, 12) else {
            throw .malformed(String(format: "method body at %@ has an invalid header byte 0x%02x", address.hex, first))
        }
        let flags = Int(h[0]) | Int(h[1]) << 8
        let headerSize = (flags >> 12) * 4
        guard headerSize >= 12 else { throw .malformed("fat method header at \(address.hex) declares \(headerSize) bytes") }
        let maxStack = Int(h[2]) | Int(h[3]) << 8
        let codeSize = Int(h[4]) | Int(h[5]) << 8 | Int(h[6]) << 16 | Int(h[7]) << 24
        let locals = UInt32(h[8]) | UInt32(h[9]) << 8 | UInt32(h[10]) << 16 | UInt32(h[11]) << 24
        guard codeSize < 0x0100_0000, let code = read(address + UInt64(headerSize), codeSize) else {
            throw .malformed("fat method body at \(address.hex) (\(codeSize) bytes of code) runs past its section")
        }
        var end = address + UInt64(headerSize + codeSize)
        var clauses: [CILMethodBody.Clause] = []
        var more = flags & 0x8 != 0
        var guardCount = 0
        while more, guardCount < 64 {
            guardCount += 1
            end = (end + 3) & ~3
            guard let sh = read(end, 4) else { break }
            let kind = sh[0]
            let fat = kind & 0x40 != 0
            let size = fat ? Int(sh[1]) | Int(sh[2]) << 8 | Int(sh[3]) << 16 : Int(sh[1])
            guard size >= 4, let data = read(end, size) else { break }
            if kind & 0x1 != 0 {
                let n = fat ? (size - 4) / 24 : (size - 4) / 12
                for i in 0..<n {
                    let o = 4 + i * (fat ? 24 : 12)
                    func u(_ at: Int, _ w: Int) -> Int { (0..<w).reduce(0) { $0 | Int(data[o + at + $1]) << (8 * $1) } }
                    let f, ts, tl, hs, hl, ct: Int
                    if fat { (f, ts, tl, hs, hl, ct) = (u(0, 4), u(4, 4), u(8, 4), u(12, 4), u(16, 4), u(20, 4)) } else {
                        (f, ts, tl, hs, hl, ct) = (u(0, 2), u(2, 2), u(4, 1), u(5, 2), u(7, 1), u(8, 4))
                    }
                    let kindName = f & 4 != 0 ? "fault" : f & 2 != 0 ? "finally" : f & 1 != 0 ? "filter" : "catch"
                    clauses.append(.init(kind: kindName, tryStart: ts, tryEnd: ts + tl, handlerStart: hs, handlerEnd: hs + hl,
                                         catchToken: f == 0 ? UInt32(truncatingIfNeeded: ct) : 0, filterStart: f & 1 != 0 ? ct : nil))
                }
            }
            end += UInt64(size)
            more = kind & 0x80 != 0
        }
        return CILMethodBody(headerAddress: address, codeAddress: address + UInt64(headerSize), isTiny: false, maxStack: maxStack,
                             localsToken: locals, initLocals: flags & 0x10 != 0, code: code, clauses: clauses, endAddress: end)
    }

    // MARK: Instructions

    public static func decode(_ body: CILMethodBody) -> [CILInstruction] {
        decode(code: body.code, base: body.codeAddress)
    }

    public static func decode(code c: [UInt8], base: Address) -> [CILInstruction] {
        var out: [CILInstruction] = []
        var o = 0
        func le(_ at: Int, _ n: Int) -> UInt64? {
            guard at + n <= c.count else { return nil }
            return (0..<n).reduce(UInt64(0)) { $0 | UInt64(c[at + $1]) << (8 * UInt64($1)) }
        }
        while o < c.count {
            let start = o
            var op = UInt16(c[o])
            var entry = oneByte[c[o]]
            o += 1
            if c[start] == 0xFE {
                guard o < c.count else { entry = nil; break }
                op = 0xFE00 | UInt16(c[o])
                entry = twoByte[c[o]]
                o += 1
            }
            guard let (name, kind) = entry else {
                out.append(CILInstruction(offset: start, address: base + UInt64(start), length: o - start, opcode: op,
                                          mnemonic: String(format: op > 0xff ? ".unknown 0x%04x" : ".unknown 0x%02x", op), operand: .none))
                continue
            }
            var operand = CILInstruction.Operand.none
            var ok = true
            switch kind {
            case .none: break
            case .i8: if let v = le(o, 1) { operand = .int(Int64(Int8(truncatingIfNeeded: v))); o += 1 } else { ok = false }
            case .u8: if let v = le(o, 1) { operand = .int(Int64(v)); o += 1 } else { ok = false }
            case .var8: if let v = le(o, 1) { operand = .variable(Int(v)); o += 1 } else { ok = false }
            case .var16: if let v = le(o, 2) { operand = .variable(Int(v)); o += 2 } else { ok = false }
            case .i32: if let v = le(o, 4) { operand = .int(Int64(Int32(truncatingIfNeeded: v))); o += 4 } else { ok = false }
            case .i64: if let v = le(o, 8) { operand = .int(Int64(bitPattern: v)); o += 8 } else { ok = false }
            case .r4: if let v = le(o, 4) { operand = .float(Double(Float(bitPattern: UInt32(v)))); o += 4 } else { ok = false }
            case .r8: if let v = le(o, 8) { operand = .float(Double(bitPattern: v)); o += 8 } else { ok = false }
            case .tok: if let v = le(o, 4) { operand = .token(UInt32(v)); o += 4 } else { ok = false }
            case .br8: if let v = le(o, 1) { o += 1; operand = .branch(o + Int(Int8(truncatingIfNeeded: v))) } else { ok = false }
            case .br32: if let v = le(o, 4) { o += 4; operand = .branch(o + Int(Int32(truncatingIfNeeded: v))) } else { ok = false }
            case .sw:
                if let n = le(o, 4), n < 0x10000, o + 4 + Int(n) * 4 <= c.count {
                    let after = o + 4 + Int(n) * 4
                    operand = .switchTable((0..<Int(n)).map { after + Int(Int32(truncatingIfNeeded: le(o + 4 + $0 * 4, 4)!)) })
                    o = after
                } else { ok = false }
            }
            if !ok { o = c.count }
            out.append(CILInstruction(offset: start, address: base + UInt64(start), length: o - start, opcode: op,
                                      mnemonic: ok ? name : name + " <truncated>", operand: operand))
        }
        return out
    }

    // MARK: Text

    /// Operand text with tokens resolved: `void System.Console::WriteLine(string)`, `"hello"`, `IL_0012`.
    public static func operandText(_ i: CILInstruction, metadata md: CLIMetadata?, method: CLIMetadata.MethodDef? = nil) -> String {
        switch i.operand {
        case .none: return ""
        case .int(let v): return "\(v)"
        case .float(let d): return "\(d)"
        case .branch(let t): return String(format: "IL_%04x", t)
        case .switchTable(let ts): return "(" + ts.map { String(format: "IL_%04x", $0) }.joined(separator: ", ") + ")"
        case .variable(let n):
            if i.mnemonic.contains("arg"), let m = method {
                let idx = m.signature.hasThis ? n - 1 : n
                if idx == -1 { return "this" }
                if let p = m.params.first(where: { $0.sequence == idx + 1 }), !p.name.isEmpty { return p.name }
                return "A_\(n)"
            }
            return i.mnemonic.contains("loc") ? "V_\(n)" : "\(n)"
        case .token(let t):
            guard let md else { return String(format: "0x%08x", t) }
            return md.tokenName(t)
        }
    }

    /// ILDasm-style listing of one method: signature, header facts, locals, clauses, instructions.
    public static func listing(method m: CLIMetadata.MethodDef, metadata md: CLIMetadata, body: CILMethodBody?) -> String {
        var lines = [".method \(m.signature.returnType) \(md.methodName(m))  // token 0x\(String(m.token, radix: 16)), RVA 0x\(String(m.rva, radix: 16))"]
        guard let body else {
            lines.append(m.pinvoke.map { "  // P/Invoke \($0)" } ?? (m.isNative ? "  // native code" : "  // no IL body"))
            return lines.joined(separator: "\n")
        }
        lines.append("  .maxstack \(body.maxStack)" + (body.isTiny ? "  // tiny header" : ""))
        if body.localsToken != 0 { lines.append("  .locals \(body.initLocals ? "init " : "")\(md.tokenName(body.localsToken).replacingOccurrences(of: "locals(", with: "("))") }
        for c in body.clauses {
            let what = c.kind == "catch" ? "catch \(md.tokenName(c.catchToken))" : c.kind == "filter" ? String(format: "filter IL_%04x", c.filterStart ?? 0) : c.kind
            lines.append(String(format: "  .try IL_%04x to IL_%04x ", c.tryStart, c.tryEnd) + what + String(format: " handler IL_%04x to IL_%04x", c.handlerStart, c.handlerEnd))
        }
        for i in decode(body) {
            let ops = operandText(i, metadata: md, method: m)
            lines.append("  \(i.label): \(i.mnemonic)\(ops.isEmpty ? "" : " " + ops)")
        }
        return lines.joined(separator: "\n")
    }
}
