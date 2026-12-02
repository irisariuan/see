import Foundation

/// One decoded JVM bytecode instruction.
public struct JVMInstruction: Sendable, Hashable {
    public var offset: Int
    public var length: Int
    public var opcode: UInt8
    public var wide: Bool
    /// Constant-pool index (ldc, field/method/class refs), local index, or immediate.
    public var index: Int = 0
    /// Second immediate: iinc constant, invokeinterface count, multianewarray dimensions,
    /// newarray type, bipush/sipush value.
    public var value: Int = 0
    /// Branch target (code offset).
    public var target: Int?
    /// tableswitch / lookupswitch: default and (key, target) pairs.
    public var switchDefault: Int?
    public var switchCases: [(key: Int, target: Int)] = []

    public var mnemonic: String { (wide ? "wide " : "") + JVMBytecode.mnemonics[Int(opcode)] }

    public static func == (a: Self, b: Self) -> Bool { a.offset == b.offset && a.length == b.length && a.opcode == b.opcode }
    public func hash(into h: inout Hasher) { h.combine(offset) }
}

public enum JVMBytecode {
    public static let mnemonics: [String] = {
        let names = """
        nop aconst_null iconst_m1 iconst_0 iconst_1 iconst_2 iconst_3 iconst_4 iconst_5 lconst_0 lconst_1 fconst_0 fconst_1 fconst_2 \
        dconst_0 dconst_1 bipush sipush ldc ldc_w ldc2_w iload lload fload dload aload iload_0 iload_1 iload_2 iload_3 lload_0 lload_1 \
        lload_2 lload_3 fload_0 fload_1 fload_2 fload_3 dload_0 dload_1 dload_2 dload_3 aload_0 aload_1 aload_2 aload_3 iaload laload \
        faload daload aaload baload caload saload istore lstore fstore dstore astore istore_0 istore_1 istore_2 istore_3 lstore_0 \
        lstore_1 lstore_2 lstore_3 fstore_0 fstore_1 fstore_2 fstore_3 dstore_0 dstore_1 dstore_2 dstore_3 astore_0 astore_1 astore_2 \
        astore_3 iastore lastore fastore dastore aastore bastore castore sastore pop pop2 dup dup_x1 dup_x2 dup2 dup2_x1 dup2_x2 swap \
        iadd ladd fadd dadd isub lsub fsub dsub imul lmul fmul dmul idiv ldiv fdiv ddiv irem lrem frem drem ineg lneg fneg dneg ishl \
        lshl ishr lshr iushr lushr iand land ior lor ixor lxor iinc i2l i2f i2d l2i l2f l2d f2i f2l f2d d2i d2l d2f i2b i2c i2s lcmp \
        fcmpl fcmpg dcmpl dcmpg ifeq ifne iflt ifge ifgt ifle if_icmpeq if_icmpne if_icmplt if_icmpge if_icmpgt if_icmple if_acmpeq \
        if_acmpne goto jsr ret tableswitch lookupswitch ireturn lreturn freturn dreturn areturn return getstatic putstatic getfield \
        putfield invokevirtual invokespecial invokestatic invokeinterface invokedynamic new newarray anewarray arraylength athrow \
        checkcast instanceof monitorenter monitorexit wide multianewarray ifnull ifnonnull goto_w jsr_w
        """.split(whereSeparator: { $0 == " " || $0 == "\n" }).map(String.init)
        return names + (names.count..<256).map { $0 == 0xca ? "breakpoint" : $0 >= 0xfe ? "impdep\($0 - 0xfd)" : "op_\(String($0, radix: 16))" }
    }()

    /// Decode every instruction of `code`. Stops at the first undecodable byte.
    public static func decode(_ code: [UInt8]) -> [JVMInstruction] {
        var out: [JVMInstruction] = []
        var pc = 0
        while pc < code.count, let i = decode(code, at: pc) {
            out.append(i)
            pc += i.length
        }
        return out
    }

    public static func decode(_ c: [UInt8], at pc: Int) -> JVMInstruction? {
        guard pc < c.count else { return nil }
        func u8(_ o: Int) -> Int? { o < c.count ? Int(c[o]) : nil }
        func s8(_ o: Int) -> Int? { u8(o).map { Int(Int8(truncatingIfNeeded: $0)) } }
        func u16(_ o: Int) -> Int? { guard let a = u8(o), let b = u8(o + 1) else { return nil }; return a << 8 | b }
        func s16(_ o: Int) -> Int? { u16(o).map { Int(Int16(truncatingIfNeeded: $0)) } }
        func s32(_ o: Int) -> Int? {
            guard let a = u16(o), let b = u16(o + 2) else { return nil }
            return Int(Int32(truncatingIfNeeded: a << 16 | b))
        }
        let op = c[pc]
        var i = JVMInstruction(offset: pc, length: 1, opcode: op, wide: false)
        switch op {
        case 0x10: guard let v = s8(pc + 1) else { return nil }; i.value = v; i.length = 2
        case 0x11: guard let v = s16(pc + 1) else { return nil }; i.value = v; i.length = 3
        case 0x12: guard let v = u8(pc + 1) else { return nil }; i.index = v; i.length = 2
        case 0x13, 0x14, 0xb2...0xb8, 0xbb, 0xbd, 0xc0, 0xc1:
            guard let v = u16(pc + 1) else { return nil }; i.index = v; i.length = 3
        case 0x15...0x19, 0x36...0x3a, 0xa9:
            guard let v = u8(pc + 1) else { return nil }; i.index = v; i.length = 2
        case 0x84:
            guard let v = u8(pc + 1), let k = s8(pc + 2) else { return nil }; i.index = v; i.value = k; i.length = 3
        case 0x99...0xa8, 0xc6, 0xc7:
            guard let d = s16(pc + 1) else { return nil }; i.target = pc + d; i.length = 3
        case 0xc8, 0xc9:
            guard let d = s32(pc + 1) else { return nil }; i.target = pc + d; i.length = 5
        case 0xb9, 0xba:
            guard let v = u16(pc + 1) else { return nil }; i.index = v; i.value = u8(pc + 3) ?? 0; i.length = 5
        case 0xbc: guard let v = u8(pc + 1) else { return nil }; i.value = v; i.length = 2
        case 0xc5:
            guard let v = u16(pc + 1), let d = u8(pc + 3) else { return nil }; i.index = v; i.value = d; i.length = 4
        case 0xaa, 0xab:
            var p = (pc + 4) & ~3
            guard let def = s32(p) else { return nil }
            i.switchDefault = pc + def
            if op == 0xaa {
                guard let lo = s32(p + 4), let hi = s32(p + 8), hi >= lo, hi - lo < 65536 else { return nil }
                p += 12
                for k in lo...hi {
                    guard let d = s32(p) else { return nil }
                    i.switchCases.append((k, pc + d)); p += 4
                }
            } else {
                guard let n = s32(p + 4), n >= 0, n < 65536 else { return nil }
                p += 8
                for _ in 0..<n {
                    guard let k = s32(p), let d = s32(p + 4) else { return nil }
                    i.switchCases.append((k, pc + d)); p += 8
                }
            }
            i.length = p - pc
        case 0xc4:
            guard let sub = u8(pc + 1), let v = u16(pc + 2) else { return nil }
            i.opcode = UInt8(sub)
            i.wide = true
            i.index = v
            i.length = 4
            if sub == 0x84 { guard let k = s16(pc + 4) else { return nil }; i.value = k; i.length = 6 }
        default:
            if op > 0xc9 { return nil }
        }
        guard pc + i.length <= c.count else { return nil }
        return i
    }

    /// Conditional branches (fall through as well as jump).
    public static func isConditional(_ op: UInt8) -> Bool { (0x99...0xa6).contains(op) || op == 0xc6 || op == 0xc7 }
    /// Instructions after which control never falls through.
    public static func endsFlow(_ op: UInt8) -> Bool {
        [0xa7, 0xc8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xbf].contains(op)
    }

    /// Text with constant-pool operands resolved through `cf`; branch targets are code offsets,
    /// or addresses when `base` (the method's address) is given.
    public static func text(_ i: JVMInstruction, in cf: JavaClassFile, base: UInt64? = nil) -> String {
        let ops = operands(i, in: cf, base: base)
        return ops.isEmpty ? i.mnemonic : "\(i.mnemonic) \(ops)"
    }

    public static func operands(_ i: JVMInstruction, in cf: JavaClassFile, base: UInt64? = nil) -> String {
        func loc(_ t: Int) -> String { base.map { String(format: "0x%llx", $0 &+ UInt64(t)) } ?? String(t) }
        switch i.opcode {
        case 0x10, 0x11: return "\(i.value)"
        case 0x12, 0x13, 0x14: return constantText(i.index, cf)
        case 0xb2...0xb5:
            guard let r = cf.memberRef(i.index) else { return "#\(i.index)" }
            return "\(JavaDescriptor.dottedClass(r.owner)).\(r.name) : \(JavaDescriptor.typeName(r.descriptor))"
        case 0xb6...0xba:
            guard let r = cf.memberRef(i.index) else { return "#\(i.index)" }
            if i.opcode == 0xba { return "\(r.name)\(JavaDescriptor.parameterList(r.descriptor))" }
            return JavaDescriptor.methodName(owner: r.owner, name: r.name, descriptor: r.descriptor)
        case 0xbb, 0xbd, 0xc0, 0xc1, 0xc5:
            let n = cf.className(i.index).map(JavaDescriptor.dottedClass) ?? "#\(i.index)"
            return i.opcode == 0xc5 ? "\(n), \(i.value)" : n
        case 0xbc: return arrayType(i.value)
        case 0x15...0x19, 0x36...0x3a, 0xa9: return "\(i.index)"
        case 0x84: return "\(i.index), \(i.value)"
        case 0xaa, 0xab:
            let keys = i.opcode == 0xaa ? "\(i.switchCases.first?.key ?? 0)..\(i.switchCases.last?.key ?? 0)" : "\(i.switchCases.count) pairs"
            return "\(keys), default: \(loc(i.switchDefault ?? 0))"
        default:
            if let t = i.target { return loc(t) }
            return ""
        }
    }

    public static func arrayType(_ t: Int) -> String {
        switch t {
        case 4: "boolean"
        case 5: "char"
        case 6: "float"
        case 7: "double"
        case 8: "byte"
        case 9: "short"
        case 10: "int"
        case 11: "long"
        default: "type\(t)"
        }
    }

    /// Java source text of an ldc constant.
    public static func constantText(_ index: Int, _ cf: JavaClassFile) -> String {
        switch cf.constant(index) {
        case .integer(let v): return String(v)
        case .float(let v): return "\(v)f"
        case .long(let v): return "\(v)L"
        case .double(let v): return "\(v)"
        case .string(let u): return quoted(cf.utf8(u) ?? "")
        case .classRef: return "\(JavaDescriptor.dottedClass(cf.className(index) ?? "?")).class"
        case .methodType(let d): return "MethodType\(JavaDescriptor.parameterList(cf.utf8(d) ?? ""))"
        case .methodHandle: return "MethodHandle#\(index)"
        case .dynamic: return "dynamic#\(index)"
        default: return "#\(index)"
        }
    }

    public static func quoted(_ s: String) -> String {
        var out = "\""
        for ch in s.unicodeScalars {
            switch ch {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if ch.value < 0x20 { out += String(format: "\\u%04x", ch.value) } else { out.unicodeScalars.append(ch) }
            }
        }
        return out + "\""
    }
}
