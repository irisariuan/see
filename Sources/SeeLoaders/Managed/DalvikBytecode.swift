import Foundation

/// One decoded Dalvik instruction. Offsets and lengths are in 16-bit code units.
public struct DalvikInstruction: Sendable, Hashable {
    public enum Payload: Sendable, Hashable { case packedSwitch, sparseSwitch, fillArrayData }

    public var offset: Int
    public var length: Int
    public var opcode: UInt8
    public var format: String
    /// Registers in operand order (vA, vB, vC… or the argument list of an invoke).
    public var registers: [Int] = []
    /// Literal operand (const, lit8/lit16, shifted high16 values already applied).
    public var literal: Int64 = 0
    /// string/type/field/method/proto/call-site index.
    public var index: Int = 0
    /// invoke-polymorphic proto index.
    public var index2: Int = 0
    /// Branch target or payload address (code units).
    public var target: Int?
    /// Set on switch/array payload pseudo-instructions.
    public var payload: Payload?
    /// Switch payload: (key, relative target) pairs; targets are relative to the switch opcode.
    public var cases: [(key: Int, delta: Int)] = []

    public var mnemonic: String {
        switch payload {
        case .packedSwitch?: "packed-switch-payload"
        case .sparseSwitch?: "sparse-switch-payload"
        case .fillArrayData?: "fill-array-data-payload"
        case nil: DalvikBytecode.ops[Int(opcode)].name
        }
    }

    public static func == (a: Self, b: Self) -> Bool { a.offset == b.offset && a.length == b.length && a.opcode == b.opcode }
    public func hash(into h: inout Hasher) { h.combine(offset) }
}

public enum DalvikBytecode {
    public struct Op: Sendable { public var name: String; public var format: String }

    /// What an instruction's `index` refers to.
    public enum IndexKind: Sendable { case none, string, type, field, method, callSite, methodHandle, proto }

    public static let ops: [Op] = {
        var t = [Op](repeating: Op(name: "unused", format: "10x"), count: 256)
        func set(_ op: Int, _ n: String, _ f: String) { t[op] = Op(name: n, format: f) }
        let simple: [(Int, String, String)] = [
            (0x00, "nop", "10x"), (0x01, "move", "12x"), (0x02, "move/from16", "22x"), (0x03, "move/16", "32x"),
            (0x04, "move-wide", "12x"), (0x05, "move-wide/from16", "22x"), (0x06, "move-wide/16", "32x"),
            (0x07, "move-object", "12x"), (0x08, "move-object/from16", "22x"), (0x09, "move-object/16", "32x"),
            (0x0a, "move-result", "11x"), (0x0b, "move-result-wide", "11x"), (0x0c, "move-result-object", "11x"),
            (0x0d, "move-exception", "11x"), (0x0e, "return-void", "10x"), (0x0f, "return", "11x"),
            (0x10, "return-wide", "11x"), (0x11, "return-object", "11x"), (0x12, "const/4", "11n"), (0x13, "const/16", "21s"),
            (0x14, "const", "31i"), (0x15, "const/high16", "21h"), (0x16, "const-wide/16", "21s"), (0x17, "const-wide/32", "31i"),
            (0x18, "const-wide", "51l"), (0x19, "const-wide/high16", "21h"), (0x1a, "const-string", "21c"),
            (0x1b, "const-string/jumbo", "31c"), (0x1c, "const-class", "21c"), (0x1d, "monitor-enter", "11x"),
            (0x1e, "monitor-exit", "11x"), (0x1f, "check-cast", "21c"), (0x20, "instance-of", "22c"), (0x21, "array-length", "12x"),
            (0x22, "new-instance", "21c"), (0x23, "new-array", "22c"), (0x24, "filled-new-array", "35c"),
            (0x25, "filled-new-array/range", "3rc"), (0x26, "fill-array-data", "31t"), (0x27, "throw", "11x"),
            (0x28, "goto", "10t"), (0x29, "goto/16", "20t"), (0x2a, "goto/32", "30t"), (0x2b, "packed-switch", "31t"),
            (0x2c, "sparse-switch", "31t"), (0xfa, "invoke-polymorphic", "45cc"), (0xfb, "invoke-polymorphic/range", "4rcc"),
            (0xfc, "invoke-custom", "35c"), (0xfd, "invoke-custom/range", "3rc"), (0xfe, "const-method-handle", "21c"),
            (0xff, "const-method-type", "21c"),
        ]
        for (o, n, f) in simple { set(o, n, f) }
        for (k, n) in ["cmpl-float", "cmpg-float", "cmpl-double", "cmpg-double", "cmp-long"].enumerated() { set(0x2d + k, n, "23x") }
        for (k, n) in ["eq", "ne", "lt", "ge", "gt", "le"].enumerated() {
            set(0x32 + k, "if-\(n)", "22t")
            set(0x38 + k, "if-\(n)z", "21t")
        }
        let kinds = ["", "-wide", "-object", "-boolean", "-byte", "-char", "-short"]
        for (k, s) in kinds.enumerated() {
            set(0x44 + k, "aget\(s)", "23x"); set(0x4b + k, "aput\(s)", "23x")
            set(0x52 + k, "iget\(s)", "22c"); set(0x59 + k, "iput\(s)", "22c")
            set(0x60 + k, "sget\(s)", "21c"); set(0x67 + k, "sput\(s)", "21c")
        }
        for (k, n) in ["virtual", "super", "direct", "static", "interface"].enumerated() {
            set(0x6e + k, "invoke-\(n)", "35c"); set(0x74 + k, "invoke-\(n)/range", "3rc")
        }
        let un = ["neg-int", "not-int", "neg-long", "not-long", "neg-float", "neg-double", "int-to-long", "int-to-float",
                  "int-to-double", "long-to-int", "long-to-float", "long-to-double", "float-to-int", "float-to-long",
                  "float-to-double", "double-to-int", "double-to-long", "double-to-float", "int-to-byte", "int-to-char", "int-to-short"]
        for (k, n) in un.enumerated() { set(0x7b + k, n, "12x") }
        for (k, n) in binops.enumerated() {
            set(0x90 + k, n, "23x")
            set(0xb0 + k, n + "/2addr", "12x")
        }
        for (k, n) in ["add-int", "rsub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int", "xor-int"].enumerated() {
            set(0xd0 + k, k == 1 ? n : n + "/lit16", "22s")
        }
        for (k, n) in ["add-int", "rsub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int", "xor-int", "shl-int", "shr-int", "ushr-int"].enumerated() {
            set(0xd8 + k, n + "/lit8", "22b")
        }
        return t
    }()

    /// 0x90…0xaf in order: int, long (11 each), float, double (5 each).
    public static let binops: [String] = {
        let full = ["add", "sub", "mul", "div", "rem", "and", "or", "xor", "shl", "shr", "ushr"]
        let fp = ["add", "sub", "mul", "div", "rem"]
        return full.map { "\($0)-int" } + full.map { "\($0)-long" } + fp.map { "\($0)-float" } + fp.map { "\($0)-double" }
    }()

    static let units: [String: Int] = [
        "10x": 1, "12x": 1, "11n": 1, "11x": 1, "10t": 1, "20t": 2, "22x": 2, "21t": 2, "21s": 2, "21h": 2, "21c": 2,
        "23x": 2, "22b": 2, "22t": 2, "22s": 2, "22c": 2, "32x": 3, "30t": 3, "31t": 3, "31i": 3, "31c": 3, "35c": 3,
        "3rc": 3, "45cc": 4, "4rcc": 4, "51l": 5,
    ]

    public static func indexKind(_ op: UInt8) -> IndexKind {
        switch op {
        case 0x1a, 0x1b: .string
        case 0x1c, 0x1f, 0x20, 0x22, 0x23, 0x24, 0x25: .type
        case 0x52...0x6d: .field
        case 0x6e...0x72, 0x74...0x78, 0xfa, 0xfb: .method
        case 0xfc, 0xfd: .callSite
        case 0xfe: .methodHandle
        case 0xff: .proto
        default: .none
        }
    }

    public static func decode(_ insns: [UInt16]) -> [DalvikInstruction] {
        var out: [DalvikInstruction] = []
        var pc = 0
        while pc < insns.count, let i = decode(insns, at: pc) {
            out.append(i)
            pc += i.length
        }
        return out
    }

    public static func decode(_ c: [UInt16], at pc: Int) -> DalvikInstruction? {
        guard pc < c.count else { return nil }
        let u0 = Int(c[pc])
        func u(_ k: Int) -> Int? { pc + k < c.count ? Int(c[pc + k]) : nil }
        let op = UInt8(u0 & 0xff)
        // Payload pseudo-instructions live in the instruction stream behind a nop opcode.
        if op == 0, u0 != 0 {
            var i = DalvikInstruction(offset: pc, length: 1, opcode: 0, format: "payload")
            guard let size = u(1) else { return nil }
            switch u0 {
            case 0x0100:
                guard let k0 = u(2), let k1 = u(3) else { return nil }
                let first = Int(Int32(truncatingIfNeeded: k0 | k1 << 16))
                i.payload = .packedSwitch
                i.length = 4 + size * 2
                for k in 0..<size {
                    guard let a = u(4 + 2 * k), let b = u(5 + 2 * k) else { return nil }
                    i.cases.append((first + k, Int(Int32(truncatingIfNeeded: a | b << 16))))
                }
            case 0x0200:
                i.payload = .sparseSwitch
                i.length = 2 + size * 4
                for k in 0..<size {
                    guard let ka = u(2 + 2 * k), let kb = u(3 + 2 * k), let a = u(2 + 2 * size + 2 * k), let b = u(3 + 2 * size + 2 * k) else { return nil }
                    i.cases.append((Int(Int32(truncatingIfNeeded: ka | kb << 16)), Int(Int32(truncatingIfNeeded: a | b << 16))))
                }
            case 0x0300:
                guard let lo = u(2), let hi = u(3) else { return nil }
                i.payload = .fillArrayData
                i.literal = Int64(size)        // element width
                i.index = lo | hi << 16        // element count
                i.length = 4 + (i.index * size + 1) / 2
            default:
                return i // a nop with a non-zero high byte; treat as one unit
            }
            guard pc + i.length <= c.count else { return nil }
            return i
        }
        let def = ops[Int(op)]
        guard let n = units[def.format], pc + n <= c.count else { return nil }
        var i = DalvikInstruction(offset: pc, length: n, opcode: op, format: def.format)
        let a8 = u0 >> 8, a4 = (u0 >> 8) & 0xf, b4 = u0 >> 12
        func s16(_ v: Int) -> Int { Int(Int16(truncatingIfNeeded: v)) }
        func s32(_ lo: Int, _ hi: Int) -> Int { Int(Int32(truncatingIfNeeded: lo | hi << 16)) }
        let u1 = u(1) ?? 0, u2 = u(2) ?? 0
        switch def.format {
        case "10x": break
        case "12x": i.registers = [a4, b4]
        case "11n": i.registers = [a4]; i.literal = Int64(Int8(truncatingIfNeeded: b4 << 4) >> 4)
        case "11x": i.registers = [a8]
        case "10t": i.target = pc + Int(Int8(truncatingIfNeeded: a8))
        case "20t": i.target = pc + s16(u1)
        case "22x": i.registers = [a8, u1]
        case "21t": i.registers = [a8]; i.target = pc + s16(u1)
        case "21s": i.registers = [a8]; i.literal = Int64(s16(u1))
        case "21h":
            i.registers = [a8]
            i.literal = op == 0x15 ? Int64(Int32(truncatingIfNeeded: u1 << 16)) : Int64(Int16(truncatingIfNeeded: u1)) << 48
        case "21c": i.registers = [a8]; i.index = u1
        case "23x": i.registers = [a8, u1 & 0xff, u1 >> 8]
        case "22b": i.registers = [a8, u1 & 0xff]; i.literal = Int64(Int8(truncatingIfNeeded: u1 >> 8))
        case "22t": i.registers = [a4, b4]; i.target = pc + s16(u1)
        case "22s": i.registers = [a4, b4]; i.literal = Int64(s16(u1))
        case "22c": i.registers = [a4, b4]; i.index = u1
        case "32x": i.registers = [u1, u2]
        case "30t": i.target = pc + s32(u1, u2)
        case "31t": i.registers = [a8]; i.target = pc + s32(u1, u2)
        case "31i": i.registers = [a8]; i.literal = Int64(s32(u1, u2))
        case "31c": i.registers = [a8]; i.index = u1 | u2 << 16
        case "35c", "45cc":
            let count = b4
            let regs = [u2 & 0xf, (u2 >> 4) & 0xf, (u2 >> 8) & 0xf, u2 >> 12, a4]
            i.registers = Array(regs.prefix(min(count, 5)))
            i.index = u1
            if def.format == "45cc" { i.index2 = u(3) ?? 0 }
        case "3rc", "4rcc":
            i.registers = a8 > 0 ? Array(u2..<(u2 + a8)) : []
            i.index = u1
            if def.format == "4rcc" { i.index2 = u(3) ?? 0 }
        case "51l":
            var v: UInt64 = 0
            for k in 0..<4 { v |= UInt64(u(1 + k) ?? 0) << (16 * UInt64(k)) }
            i.registers = [a8]
            i.literal = Int64(bitPattern: v)
        default: break
        }
        return i
    }

    public static func isInvoke(_ op: UInt8) -> Bool { (0x6e...0x72).contains(op) || (0x74...0x78).contains(op) || (0xfa...0xfd).contains(op) }
    public static func isConditional(_ op: UInt8) -> Bool { (0x32...0x3d).contains(op) }
    public static func endsFlow(_ op: UInt8) -> Bool { (0x0e...0x11).contains(op) || op == 0x27 || (0x28...0x2a).contains(op) }

    /// Text with indices resolved through `dex`; branch targets are code-unit offsets, or
    /// addresses when `base` (the method's address) is given.
    public static func text(_ i: DalvikInstruction, in dex: DexFile, base: UInt64? = nil) -> String {
        let ops = operands(i, in: dex, base: base)
        return ops.isEmpty ? i.mnemonic : "\(i.mnemonic) \(ops)"
    }

    public static func operands(_ i: DalvikInstruction, in dex: DexFile, base: UInt64? = nil) -> String {
        func loc(_ units: Int) -> String { base.map { String(format: "0x%llx", $0 &+ UInt64(units * 2)) } ?? String(format: "+0x%x", units) }
        if let p = i.payload {
            if p == .fillArrayData { return "width=\(i.literal) count=\(i.index)" }
            return "{\(i.cases.prefix(8).map { "\($0.key): +\($0.delta)" }.joined(separator: ", "))\(i.cases.count > 8 ? ", …" : "")}"
        }
        let regs = i.registers.map { "v\($0)" }
        var parts: [String] = []
        let isList = ["35c", "3rc", "45cc", "4rcc"].contains(i.format)
        if isList { parts.append("{" + regs.joined(separator: ", ") + "}") } else { parts += regs }
        switch indexKind(i.opcode) {
        case .string: parts.append(JVMBytecode.quoted(i.index < dex.strings.count ? dex.strings[i.index] : "string@\(i.index)"))
        case .type: parts.append(i.index < dex.types.count ? JavaDescriptor.typeName(dex.types[i.index]) : "type@\(i.index)")
        case .field:
            let t = i.index < dex.fields.count ? JavaDescriptor.typeName(dex.fields[i.index].type) : "?"
            parts.append("\(dex.fieldName(i.index)) : \(t)")
        case .method: parts.append(dex.methodName(i.index))
        case .callSite: parts.append("call_site@\(i.index)")
        case .methodHandle: parts.append("method_handle@\(i.index)")
        case .proto: parts.append(i.index < dex.protos.count ? dex.protos[i.index].descriptor : "proto@\(i.index)")
        case .none:
            if let t = i.target { parts.append(loc(t)) }
            else if ["11n", "21s", "21h", "31i", "51l", "22s", "22b"].contains(i.format) { parts.append("#\(i.literal)") }
        }
        return parts.joined(separator: ", ")
    }
}
