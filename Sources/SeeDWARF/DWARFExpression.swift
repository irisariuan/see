// DWARF location expressions: decoding every DW_OP (DWARF 2–5 plus the GNU extensions),
// simplifying common shapes to the plain `DWARFLocation` cases, and rendering the rest by
// symbolic stack evaluation into readable text.

enum DWARFExpression {
    /// What decoding needs from the unit.
    struct Context {
        var addressSize: Int
        var offsetSize: Int
        var version: Int
        var register: (UInt64) -> String?
        var addressIndex: (UInt64) -> UInt64?
    }

    // MARK: Decoding

    /// Decodes `c` to its end; nil when an opcode is unknown or an operand is truncated.
    static func decode(_ c: inout DWCursor, _ x: Context) -> [DWARFExpressionOp]? {
        var ops: [DWARFExpressionOp] = []
        while !c.atEnd {
            guard let op = try? decodeOne(&c, x) else { return nil }
            ops.append(op)
            if ops.count > 10_000 { return nil }
        }
        return ops
    }

    private static func decodeOne(_ c: inout DWCursor, _ x: Context) throws(DWARFError) -> DWARFExpressionOp {
        let code = try c.u8()
        func op(_ args: UInt64...) -> DWARFExpressionOp { DWARFExpressionOp(code: code, operands: args) }
        func s(_ v: Int64) -> UInt64 { UInt64(bitPattern: v) }
        switch code {
        case 0x03: return op(try c.uint(size: x.addressSize))
        case 0x08: return op(UInt64(try c.u8()))
        case 0x09: return op(s(Int64(try c.i8())))
        case 0x0a: return op(UInt64(try c.u16()))
        case 0x0b: return op(s(Int64(try c.i16())))
        case 0x0c: return op(UInt64(try c.u32()))
        case 0x0d: return op(s(Int64(Int32(bitPattern: try c.u32()))))
        case 0x0e, 0x0f: return op(try c.u64())
        case 0x10, 0x23, 0x93, 0xa8, 0xa9, 0xf7, 0xf9: return op(try c.uleb())
        case 0x11, 0x91: return op(s(try c.sleb()))
        case 0x70...0x8f: return DWARFExpressionOp(code: code, operands: [s(try c.sleb())], register: x.register(UInt64(code - 0x70)))
        case 0x50...0x6f: return DWARFExpressionOp(code: code, register: x.register(UInt64(code - 0x50)))
        case 0x90:
            let r = try c.uleb()
            return DWARFExpressionOp(code: code, operands: [r], register: x.register(r))
        case 0x92:
            let r = try c.uleb()
            return DWARFExpressionOp(code: code, operands: [r, s(try c.sleb())], register: x.register(r))
        case 0x15, 0x94, 0x95: return op(UInt64(try c.u8()))
        case 0x28, 0x2f: return op(s(Int64(try c.i16())))
        case 0x98: return op(UInt64(try c.u16()))
        case 0x99, 0xfa: return op(UInt64(try c.u32()))
        case 0x9a: return op(try c.uint(size: x.offsetSize))
        case 0x9d: return op(try c.uleb(), try c.uleb())
        case 0x9e:
            let n = Int(try c.uleb()); let p = c.pos; try c.skip(n)
            return DWARFExpressionOp(code: code, operands: [UInt64(n)], bytes: c.bytes(at: p, count: n))
        case 0xa0, 0xf2:
            let ref = try c.uint(size: x.version <= 2 ? x.addressSize : x.offsetSize)
            return op(ref, s(try c.sleb()))
        case 0xa1, 0xfb:
            let i = try c.uleb()
            guard let a = x.addressIndex(i) else { throw DWARFError("bad address index") }
            return DWARFExpressionOp(code: 0x03, operands: [a])
        case 0xa2, 0xfc:
            let i = try c.uleb()
            guard let v = x.addressIndex(i) else { throw DWARFError("bad constant index") }
            return DWARFExpressionOp(code: 0x10, operands: [v])
        case 0xa3, 0xf3:
            let n = Int(try c.uleb())
            let p = c.pos
            try c.skip(n)
            var sub = DWCursor(base: c.base, from: p, to: p + n, bigEndian: c.bigEndian)
            guard let inner = decode(&sub, x) else { throw DWARFError("bad entry value") }
            return DWARFExpressionOp(code: code, subexpression: inner)
        case 0xa4, 0xf4:
            let t = try c.uleb()
            let n = Int(try c.u8()); let p = c.pos; try c.skip(n)
            return DWARFExpressionOp(code: code, operands: [t], bytes: c.bytes(at: p, count: n))
        case 0xa5, 0xf5:
            let r = try c.uleb()
            return DWARFExpressionOp(code: code, operands: [r, try c.uleb()], register: x.register(r))
        case 0xa6, 0xa7, 0xf6: return op(UInt64(try c.u8()), try c.uleb())
        case 0xed: // DW_OP_WASM_location
            let kind = try c.u8()
            return op(UInt64(kind), kind == 3 ? UInt64(try c.u32()) : try c.uleb())
        case 0x06, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x19...0x22, 0x24...0x27, 0x29...0x2e, 0x30...0x4f,
             0x96, 0x97, 0x9b, 0x9c, 0x9f, 0xe0, 0xf0:
            return op()
        default: throw DWARFError("unknown DW_OP 0x\(String(code, radix: 16))")
        }
    }

    // MARK: Simplification

    /// The location an expression describes.
    static func location(_ ops: [DWARFExpressionOp]) -> DWARFLocation {
        if ops.isEmpty { return .optimizedOut }
        if ops.contains(where: { $0.code == 0x93 || $0.code == 0x9d }) {
            var pieces: [DWARFLocationPiece] = []
            var cur: [DWARFExpressionOp] = []
            for op in ops {
                if op.code == 0x93 || op.code == 0x9d {
                    let bits = op.code == 0x93 ? op.operands[0] * 8 : op.operands[0]
                    pieces.append(DWARFLocationPiece(sizeInBits: bits, bitOffset: op.code == 0x9d ? op.operands[1] : nil,
                                                     location: cur.isEmpty ? nil : location(cur)))
                    cur = []
                } else {
                    cur.append(op)
                }
            }
            return .pieces(pieces)
        }
        if ops.count == 1 {
            let o = ops[0]
            switch o.code {
            case 0x03: return .address(o.operands[0])
            case 0x91: return .frameOffset(Int64(bitPattern: o.operands[0]))
            case 0x50...0x6f: return .register(number: UInt64(o.code - 0x50), name: o.register)
            case 0x90: return .register(number: o.operands[0], name: o.register)
            case 0x70...0x8f: return .registerOffset(number: UInt64(o.code - 0x70), name: o.register, offset: Int64(bitPattern: o.operands[0]))
            case 0x92: return .registerOffset(number: o.operands[0], name: o.register, offset: Int64(bitPattern: o.operands[1]))
            case 0x9c: return .callFrameCFA
            case 0x9e: return .implicitValue(o.bytes ?? [])
            default: break
            }
        }
        // Constant address / base+offset arithmetic folds to the simple cases.
        if let last = ops.last, last.code == 0x9f, let v = evaluate(Array(ops.dropLast())), case .const(let k) = v.top {
            return .constant(k)
        }
        if let v = evaluate(ops), !v.isValue {
            switch v.top {
            case .const(let a): return .address(UInt64(bitPattern: a))
            case .reg(let n, let name, let off): return .registerOffset(number: n, name: name, offset: off)
            case .fb(let off): return .frameOffset(off)
            default: break
            }
        }
        return .computed(DWARFComputedLocation(operations: ops))
    }

    // MARK: Symbolic evaluation

    /// A symbolic stack value.
    indirect enum Sym {
        case const(Int64)
        case reg(UInt64, String?, Int64)   // register value + offset (DW_OP_bregN)
        case fb(Int64)                      // frame base + offset
        case text(String, prec: Int)        // anything else; prec: 0 atom, 1 multiplicative, 2 additive, 3 other

        func render(_ outer: Int = 9) -> String {
            switch self {
            case .const(let v): return Self.hex(v)
            case .reg(let n, let name, let off): return paren(Self.withOffset(name ?? "reg\(n)", off), off == 0 ? 0 : 2, outer)
            case .fb(let off): return paren(Self.withOffset("fb", off), off == 0 ? 0 : 2, outer)
            case .text(let s, let p): return paren(s, p, outer)
            }
        }
        var prec: Int {
            switch self {
            case .const: 0
            case .reg(_, _, let o), .fb(let o): o == 0 ? 0 : 2
            case .text(_, let p): p
            }
        }
        private func paren(_ s: String, _ p: Int, _ outer: Int) -> String { p > outer ? "(\(s))" : s }
        static func hex(_ v: Int64) -> String {
            if v >= 0 && v < 10 { return String(v) }
            if v < 0 && v > -10 { return String(v) }
            return v < 0 ? "-0x" + String(UInt64(bitPattern: v).magnitudeNegated, radix: 16) : "0x" + String(v, radix: 16)
        }
        static func withOffset(_ base: String, _ off: Int64) -> String {
            off == 0 ? base : off > 0 ? "\(base)+\(hex(off))" : "\(base)-\(hex(off == .min ? off : -off))"
        }
    }

    struct Evaluation {
        var top: Sym
        var isValue: Bool
        /// The location is a register (DW_OP_regN), not memory.
        var isRegister = false
    }

    /// Evaluates without control flow; nil when the expression branches, calls another DIE, or
    /// underflows the stack.
    static func evaluate(_ ops: [DWARFExpressionOp]) -> Evaluation? {
        var st: [Sym] = []
        var isValue = false
        var regResult: Sym?
        func pop() -> Sym? { st.popLast() }
        func binary(_ sym: String, _ prec: Int, fold: (Int64, Int64) -> Int64?) -> Bool {
            guard let b = pop(), let a = pop() else { return false }
            if case .const(let x) = a, case .const(let y) = b, let r = fold(x, y) { st.append(.const(r)); return true }
            st.append(.text("\(a.render(prec)) \(sym) \(b.render(prec - 1))", prec: prec))
            return true
        }
        func add(_ a: Sym, _ k: Int64) -> Sym {
            switch a {
            case .const(let x): .const(x &+ k)
            case .reg(let n, let name, let o): .reg(n, name, o &+ k)
            case .fb(let o): .fb(o &+ k)
            case .text: k == 0 ? a : .text(Sym.withOffset(a.render(2), k), prec: 2)
            }
        }
        for o in ops {
            let a0 = o.operands.first ?? 0
            switch o.code {
            case 0x03, 0x08, 0x0a, 0x0c, 0x0e, 0x10: st.append(.const(Int64(bitPattern: a0)))
            case 0x09, 0x0b, 0x0d, 0x0f, 0x11: st.append(.const(Int64(bitPattern: a0)))
            case 0x30...0x4f: st.append(.const(Int64(o.code - 0x30)))
            case 0x70...0x8f: st.append(.reg(UInt64(o.code - 0x70), o.register, Int64(bitPattern: a0)))
            case 0x92: st.append(.reg(a0, o.register, Int64(bitPattern: o.operands[1])))
            case 0x91: st.append(.fb(Int64(bitPattern: a0)))
            case 0x9c: st.append(.text("cfa", prec: 0))
            case 0x50...0x6f: regResult = .text(o.register ?? "reg\(o.code - 0x50)", prec: 0)
            case 0x90: regResult = .text(o.register ?? "reg\(a0)", prec: 0)
            case 0xa5, 0xf5: st.append(.text(o.register ?? "reg\(a0)", prec: 0))
            case 0x12: guard let t = st.last else { return nil }; st.append(t)
            case 0x13: guard pop() != nil else { return nil }
            case 0x14: guard st.count >= 2 else { return nil }; st.append(st[st.count - 2])
            case 0x15: guard Int(a0) < st.count else { return nil }; st.append(st[st.count - 1 - Int(a0)])
            case 0x16: guard st.count >= 2 else { return nil }; st.swapAt(st.count - 1, st.count - 2)
            case 0x17:
                guard st.count >= 3 else { return nil }
                let t = st.removeLast(); st.insert(t, at: st.count - 2)
            case 0x06: guard let a = pop() else { return nil }; st.append(.text("[\(a.render())]", prec: 0))
            case 0x94, 0xa6, 0xf6:
                guard let a = pop() else { return nil }
                st.append(.text("u\(a0 * 8)[\(a.render())]", prec: 0))
            case 0x18, 0x95, 0xa7: // xderef: address space on the stack
                guard let a = pop(), let sp = pop() else { return nil }
                st.append(.text("[\(sp.render()):\(a.render())]", prec: 0))
            case 0x23: guard let a = pop() else { return nil }; st.append(add(a, Int64(bitPattern: a0)))
            case 0x22:
                guard let b = pop(), let a = pop() else { return nil }
                if case .const(let k) = b { st.append(add(a, k)) } else if case .const(let k) = a { st.append(add(b, k)) } else {
                    st.append(.text("\(a.render(2)) + \(b.render(2))", prec: 2))
                }
            case 0x1c:
                guard let b = pop(), let a = pop() else { return nil }
                if case .const(let k) = b { st.append(add(a, 0 &- k)) } else { st.append(.text("\(a.render(2)) - \(b.render(1))", prec: 2)) }
            case 0x1e: guard binary("*", 1, fold: { $0 &* $1 }) else { return nil }
            case 0x1b: guard binary("/", 1, fold: { $1 == 0 ? nil : $0 / $1 }) else { return nil }
            case 0x1d: guard binary("%", 1, fold: { $1 == 0 ? nil : Int64(bitPattern: UInt64(bitPattern: $0) % UInt64(bitPattern: $1)) }) else { return nil }
            case 0x1a: guard binary("&", 3, fold: { $0 & $1 }) else { return nil }
            case 0x21: guard binary("|", 3, fold: { $0 | $1 }) else { return nil }
            case 0x27: guard binary("^", 3, fold: { $0 ^ $1 }) else { return nil }
            case 0x24: guard binary("<<", 3, fold: { $1 >= 0 && $1 < 64 ? $0 << $1 : nil }) else { return nil }
            case 0x25: guard binary(">>", 3, fold: { $1 >= 0 && $1 < 64 ? Int64(bitPattern: UInt64(bitPattern: $0) >> UInt64($1)) : nil }) else { return nil }
            case 0x26: guard binary(">>>", 3, fold: { $1 >= 0 && $1 < 64 ? $0 >> $1 : nil }) else { return nil }
            case 0x29: guard binary("==", 3, fold: { $0 == $1 ? 1 : 0 }) else { return nil }
            case 0x2e: guard binary("!=", 3, fold: { $0 != $1 ? 1 : 0 }) else { return nil }
            case 0x2a: guard binary(">=", 3, fold: { $0 >= $1 ? 1 : 0 }) else { return nil }
            case 0x2b: guard binary(">", 3, fold: { $0 > $1 ? 1 : 0 }) else { return nil }
            case 0x2c: guard binary("<=", 3, fold: { $0 <= $1 ? 1 : 0 }) else { return nil }
            case 0x2d: guard binary("<", 3, fold: { $0 < $1 ? 1 : 0 }) else { return nil }
            case 0x1f:
                guard let a = pop() else { return nil }
                if case .const(let k) = a { st.append(.const(0 &- k)) } else { st.append(.text("-\(a.render(0))", prec: 0)) }
            case 0x20:
                guard let a = pop() else { return nil }
                if case .const(let k) = a { st.append(.const(~k)) } else { st.append(.text("~\(a.render(0))", prec: 0)) }
            case 0x19:
                guard let a = pop() else { return nil }
                if case .const(let k) = a { st.append(.const(k < 0 ? 0 &- k : k)) } else { st.append(.text("abs(\(a.render()))", prec: 0)) }
            case 0x9b, 0xe0: guard let a = pop() else { return nil }; st.append(.text("tls(\(a.render()))", prec: 0))
            case 0x97: st.append(.text("object", prec: 0))
            case 0xa3, 0xf3:
                guard let sub = o.subexpression else { return nil }
                let inner: String
                if let v = evaluate(sub) { inner = v.isRegister || v.isValue ? v.top.render() : "[\(v.top.render())]" } else {
                    inner = sub.map(\.name).joined(separator: ", ")
                }
                st.append(.text("entry(\(inner))", prec: 0))
            case 0xa4, 0xf4:
                let b = o.bytes ?? []
                var v: UInt64 = 0
                for (i, x) in b.prefix(8).enumerated() { v |= UInt64(x) << UInt64(8 * i) }
                st.append(.const(Int64(bitPattern: v)))
            case 0xa8, 0xa9, 0xf7, 0xf9, 0x96: break // convert / reinterpret / nop: same value
            case 0x9f: isValue = true
            case 0xa0, 0xf2:
                return Evaluation(top: .text("&die_0x\(String(a0, radix: 16))\(o.operands[1] == 0 ? "" : "+" + String(Int64(bitPattern: o.operands[1])))", prec: 0),
                                  isValue: true)
            case 0xfa: st.append(.text("param_0x\(String(a0, radix: 16))", prec: 0))
            case 0xf0: break // GNU_uninit
            case 0x9e: return Evaluation(top: .text("0x" + (o.bytes ?? []).reversed().map { String(format: "%02x", $0) }.joined(), prec: 0), isValue: true)
            case 0xed: st.append(.text("wasm_\(["local", "global", "stack", "global"][Int(min(a0, 3))])[\(o.operands[1])]", prec: 0))
            default: return nil // control flow, calls, pieces
            }
        }
        if let r = regResult, st.isEmpty { return Evaluation(top: r, isValue: false, isRegister: true) }
        guard let top = st.last else { return nil }
        return Evaluation(top: top, isValue: isValue)
    }

    /// The readable form: the address of a memory location, or the value.
    static func render(_ ops: [DWARFExpressionOp]) -> (text: String, isValue: Bool) {
        if let v = evaluate(ops) { return (v.top.render(), v.isValue || v.isRegister) }
        return (ops.map(\.name).joined(separator: ", "), true)
    }

    // MARK: Names

    static func opName(_ o: DWARFExpressionOp) -> String {
        let a = o.operands
        func sx(_ v: UInt64) -> String { let s = Int64(bitPattern: v); return s >= 0 ? "+\(s)" : "\(s)" }
        switch o.code {
        case 0x03: return "DW_OP_addr 0x" + String(a[0], radix: 16)
        case 0x30...0x4f: return "DW_OP_lit\(o.code - 0x30)"
        case 0x50...0x6f: return "DW_OP_reg\(o.code - 0x50)" + (o.register.map { " (\($0))" } ?? "")
        case 0x70...0x8f: return "DW_OP_breg\(o.code - 0x70)" + (o.register.map { " (\($0))" } ?? "") + " " + sx(a[0])
        case 0x92: return "DW_OP_bregx \(a[0])" + (o.register.map { " (\($0))" } ?? "") + " " + sx(a[1])
        case 0x90: return "DW_OP_regx \(a[0])" + (o.register.map { " (\($0))" } ?? "")
        case 0x91: return "DW_OP_fbreg " + sx(a[0])
        case 0x11, 0x09, 0x0b, 0x0d, 0x0f, 0x28, 0x2f: return (names[o.code] ?? "DW_OP_0x\(String(o.code, radix: 16))") + " " + sx(a[0])
        case 0xa3, 0xf3: return (names[o.code] ?? "") + "(" + (o.subexpression ?? []).map(opName).joined(separator: ", ") + ")"
        default:
            let base = names[o.code] ?? "DW_OP_0x\(String(o.code, radix: 16))"
            return a.isEmpty ? base : base + " " + a.map { String($0) }.joined(separator: " ")
        }
    }

    static let names: [UInt8: String] = [
        0x06: "DW_OP_deref", 0x08: "DW_OP_const1u", 0x09: "DW_OP_const1s", 0x0a: "DW_OP_const2u", 0x0b: "DW_OP_const2s",
        0x0c: "DW_OP_const4u", 0x0d: "DW_OP_const4s", 0x0e: "DW_OP_const8u", 0x0f: "DW_OP_const8s", 0x10: "DW_OP_constu",
        0x11: "DW_OP_consts", 0x12: "DW_OP_dup", 0x13: "DW_OP_drop", 0x14: "DW_OP_over", 0x15: "DW_OP_pick", 0x16: "DW_OP_swap",
        0x17: "DW_OP_rot", 0x18: "DW_OP_xderef", 0x19: "DW_OP_abs", 0x1a: "DW_OP_and", 0x1b: "DW_OP_div", 0x1c: "DW_OP_minus",
        0x1d: "DW_OP_mod", 0x1e: "DW_OP_mul", 0x1f: "DW_OP_neg", 0x20: "DW_OP_not", 0x21: "DW_OP_or", 0x22: "DW_OP_plus",
        0x23: "DW_OP_plus_uconst", 0x24: "DW_OP_shl", 0x25: "DW_OP_shr", 0x26: "DW_OP_shra", 0x27: "DW_OP_xor", 0x28: "DW_OP_bra",
        0x29: "DW_OP_eq", 0x2a: "DW_OP_ge", 0x2b: "DW_OP_gt", 0x2c: "DW_OP_le", 0x2d: "DW_OP_lt", 0x2e: "DW_OP_ne", 0x2f: "DW_OP_skip",
        0x93: "DW_OP_piece", 0x94: "DW_OP_deref_size", 0x95: "DW_OP_xderef_size", 0x96: "DW_OP_nop",
        0x97: "DW_OP_push_object_address", 0x98: "DW_OP_call2", 0x99: "DW_OP_call4", 0x9a: "DW_OP_call_ref",
        0x9b: "DW_OP_form_tls_address", 0x9c: "DW_OP_call_frame_cfa", 0x9d: "DW_OP_bit_piece", 0x9e: "DW_OP_implicit_value",
        0x9f: "DW_OP_stack_value", 0xa0: "DW_OP_implicit_pointer", 0xa3: "DW_OP_entry_value", 0xa4: "DW_OP_const_type",
        0xa5: "DW_OP_regval_type", 0xa6: "DW_OP_deref_type", 0xa7: "DW_OP_xderef_type", 0xa8: "DW_OP_convert",
        0xa9: "DW_OP_reinterpret", 0xe0: "DW_OP_GNU_push_tls_address", 0xed: "DW_OP_WASM_location", 0xf0: "DW_OP_GNU_uninit",
        0xf2: "DW_OP_GNU_implicit_pointer", 0xf3: "DW_OP_GNU_entry_value", 0xf4: "DW_OP_GNU_const_type",
        0xf5: "DW_OP_GNU_regval_type", 0xf6: "DW_OP_GNU_deref_type", 0xf7: "DW_OP_GNU_convert", 0xf9: "DW_OP_GNU_reinterpret",
        0xfa: "DW_OP_GNU_parameter_ref",
    ]
}

private extension UInt64 {
    /// Two's-complement magnitude of a negative Int64 bit pattern.
    var magnitudeNegated: UInt64 { 0 &- self }
}
