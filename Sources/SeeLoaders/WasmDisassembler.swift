public import SeeCore
public import Foundation

/// Native WebAssembly instruction decoder (See has no SLEIGH processor for Wasm). Decodes one
/// function body into a structured listing: file offset, raw bytes, mnemonic, operands (with
/// function, global and local names resolved) and block depth.
public enum WasmDisassembler {
    public struct Instruction: Sendable, Codable, Hashable {
        /// Offset of the instruction in the module file.
        public var offset: Int
        public var bytes: [UInt8]
        public var mnemonic: String
        public var operands: String
        /// Nesting depth of the enclosing blocks (0 = function body).
        public var depth: Int
        /// Callee function index for `call` / `return_call`.
        public var callee: Int?

        public var text: String { operands.isEmpty ? mnemonic : "\(mnemonic) \(operands)" }
    }

    enum Imm {
        case none, block, label, brTable, function, callIndirect, local, global, table, memarg, memory
        case i32, i64, f32, f64, selectT, refType, tag, type, tableCopy, tableInit, memoryCopy, memoryInit, data, elem
        case lane, memargLane, v128, shuffle, byte, tryTable
    }

    static let simpleNames: [UInt8: String] = {
        var t: [UInt8: String] = [0x00: "unreachable", 0x01: "nop", 0x0f: "return", 0x1a: "drop", 0x1b: "select",
                                  0x0b: "end", 0x05: "else", 0xd1: "ref.is_null", 0xd3: "ref.eq", 0xd4: "ref.as_non_null",
                                  0x0a: "throw_ref"]
        let numeric = """
        i32.eqz i32.eq i32.ne i32.lt_s i32.lt_u i32.gt_s i32.gt_u i32.le_s i32.le_u i32.ge_s i32.ge_u \
        i64.eqz i64.eq i64.ne i64.lt_s i64.lt_u i64.gt_s i64.gt_u i64.le_s i64.le_u i64.ge_s i64.ge_u \
        f32.eq f32.ne f32.lt f32.gt f32.le f32.ge f64.eq f64.ne f64.lt f64.gt f64.le f64.ge \
        i32.clz i32.ctz i32.popcnt i32.add i32.sub i32.mul i32.div_s i32.div_u i32.rem_s i32.rem_u i32.and i32.or i32.xor \
        i32.shl i32.shr_s i32.shr_u i32.rotl i32.rotr \
        i64.clz i64.ctz i64.popcnt i64.add i64.sub i64.mul i64.div_s i64.div_u i64.rem_s i64.rem_u i64.and i64.or i64.xor \
        i64.shl i64.shr_s i64.shr_u i64.rotl i64.rotr \
        f32.abs f32.neg f32.ceil f32.floor f32.trunc f32.nearest f32.sqrt f32.add f32.sub f32.mul f32.div f32.min f32.max f32.copysign \
        f64.abs f64.neg f64.ceil f64.floor f64.trunc f64.nearest f64.sqrt f64.add f64.sub f64.mul f64.div f64.min f64.max f64.copysign \
        i32.wrap_i64 i32.trunc_f32_s i32.trunc_f32_u i32.trunc_f64_s i32.trunc_f64_u i64.extend_i32_s i64.extend_i32_u \
        i64.trunc_f32_s i64.trunc_f32_u i64.trunc_f64_s i64.trunc_f64_u f32.convert_i32_s f32.convert_i32_u f32.convert_i64_s \
        f32.convert_i64_u f32.demote_f64 f64.convert_i32_s f64.convert_i32_u f64.convert_i64_s f64.convert_i64_u f64.promote_f32 \
        i32.reinterpret_f32 i64.reinterpret_f64 f32.reinterpret_i32 f64.reinterpret_i64 \
        i32.extend8_s i32.extend16_s i64.extend8_s i64.extend16_s i64.extend32_s
        """.split(separator: " ")
        for (i, n) in numeric.enumerated() { t[UInt8(0x45 + i)] = String(n) }
        return t
    }()

    static let immediates: [UInt8: (String, Imm)] = [
        0x02: ("block", .block), 0x03: ("loop", .block), 0x04: ("if", .block), 0x06: ("try", .block),
        0x07: ("catch", .tag), 0x08: ("throw", .tag), 0x09: ("rethrow", .label), 0x19: ("catch_all", .none),
        0x18: ("delegate", .label), 0x1f: ("try_table", .tryTable),
        0x0c: ("br", .label), 0x0d: ("br_if", .label), 0x0e: ("br_table", .brTable),
        0x10: ("call", .function), 0x11: ("call_indirect", .callIndirect), 0x12: ("return_call", .function),
        0x13: ("return_call_indirect", .callIndirect), 0x14: ("call_ref", .type), 0x15: ("return_call_ref", .type),
        0x1c: ("select", .selectT),
        0x20: ("local.get", .local), 0x21: ("local.set", .local), 0x22: ("local.tee", .local),
        0x23: ("global.get", .global), 0x24: ("global.set", .global), 0x25: ("table.get", .table), 0x26: ("table.set", .table),
        0x28: ("i32.load", .memarg), 0x29: ("i64.load", .memarg), 0x2a: ("f32.load", .memarg), 0x2b: ("f64.load", .memarg),
        0x2c: ("i32.load8_s", .memarg), 0x2d: ("i32.load8_u", .memarg), 0x2e: ("i32.load16_s", .memarg), 0x2f: ("i32.load16_u", .memarg),
        0x30: ("i64.load8_s", .memarg), 0x31: ("i64.load8_u", .memarg), 0x32: ("i64.load16_s", .memarg), 0x33: ("i64.load16_u", .memarg),
        0x34: ("i64.load32_s", .memarg), 0x35: ("i64.load32_u", .memarg), 0x36: ("i32.store", .memarg), 0x37: ("i64.store", .memarg),
        0x38: ("f32.store", .memarg), 0x39: ("f64.store", .memarg), 0x3a: ("i32.store8", .memarg), 0x3b: ("i32.store16", .memarg),
        0x3c: ("i64.store8", .memarg), 0x3d: ("i64.store16", .memarg), 0x3e: ("i64.store32", .memarg),
        0x3f: ("memory.size", .memory), 0x40: ("memory.grow", .memory),
        0x41: ("i32.const", .i32), 0x42: ("i64.const", .i64), 0x43: ("f32.const", .f32), 0x44: ("f64.const", .f64),
        0xd0: ("ref.null", .refType), 0xd2: ("ref.func", .function), 0xd5: ("br_on_null", .label), 0xd6: ("br_on_non_null", .label),
    ]

    static let fcNames: [UInt64: (String, Imm)] = [
        0: ("i32.trunc_sat_f32_s", .none), 1: ("i32.trunc_sat_f32_u", .none), 2: ("i32.trunc_sat_f64_s", .none),
        3: ("i32.trunc_sat_f64_u", .none), 4: ("i64.trunc_sat_f32_s", .none), 5: ("i64.trunc_sat_f32_u", .none),
        6: ("i64.trunc_sat_f64_s", .none), 7: ("i64.trunc_sat_f64_u", .none),
        8: ("memory.init", .memoryInit), 9: ("data.drop", .data), 10: ("memory.copy", .memoryCopy), 11: ("memory.fill", .memory),
        12: ("table.init", .tableInit), 13: ("elem.drop", .elem), 14: ("table.copy", .tableCopy),
        15: ("table.grow", .table), 16: ("table.size", .table), 17: ("table.fill", .table),
    ]

    static let simdMemarg: Set<UInt64> = Set(0...11).union([92, 93])
    static let simdLane: Set<UInt64> = Set(21...34)
    static let simdMemargLane: Set<UInt64> = Set(84...91)
    static let simdNames: [UInt64: String] = [
        0: "v128.load", 1: "v128.load8x8_s", 2: "v128.load8x8_u", 3: "v128.load16x4_s", 4: "v128.load16x4_u",
        5: "v128.load32x2_s", 6: "v128.load32x2_u", 7: "v128.load8_splat", 8: "v128.load16_splat", 9: "v128.load32_splat",
        10: "v128.load64_splat", 11: "v128.store", 12: "v128.const", 13: "i8x16.shuffle", 14: "i8x16.swizzle",
        15: "i8x16.splat", 16: "i16x8.splat", 17: "i32x4.splat", 18: "i64x2.splat", 19: "f32x4.splat", 20: "f64x2.splat",
        21: "i8x16.extract_lane_s", 22: "i8x16.extract_lane_u", 23: "i8x16.replace_lane", 24: "i16x8.extract_lane_s",
        25: "i16x8.extract_lane_u", 26: "i16x8.replace_lane", 27: "i32x4.extract_lane", 28: "i32x4.replace_lane",
        29: "i64x2.extract_lane", 30: "i64x2.replace_lane", 31: "f32x4.extract_lane", 32: "f32x4.replace_lane",
        33: "f64x2.extract_lane", 34: "f64x2.replace_lane", 35: "i8x16.eq", 36: "i8x16.ne", 77: "v128.not", 78: "v128.and",
        79: "v128.andnot", 80: "v128.or", 81: "v128.xor", 82: "v128.bitselect", 83: "v128.any_true",
        84: "v128.load8_lane", 85: "v128.load16_lane", 86: "v128.load32_lane", 87: "v128.load64_lane",
        88: "v128.store8_lane", 89: "v128.store16_lane", 90: "v128.store32_lane", 91: "v128.store64_lane",
        92: "v128.load32_zero", 93: "v128.load64_zero", 110: "i8x16.add", 113: "i8x16.sub", 142: "i16x8.add", 145: "i16x8.sub",
        149: "i16x8.mul", 174: "i32x4.add", 177: "i32x4.sub", 181: "i32x4.mul", 206: "i64x2.add", 209: "i64x2.sub",
        213: "i64x2.mul", 228: "f32x4.add", 229: "f32x4.sub", 230: "f32x4.mul", 231: "f32x4.div", 240: "f64x2.add",
        241: "f64x2.sub", 242: "f64x2.mul", 243: "f64x2.div",
    ]

    /// Decodes the body of `function`. Stops at the end of the body or at the first byte that
    /// cannot be decoded (reported as a `.byte` pseudo-instruction).
    public static func disassemble(_ function: WasmModule.Function, in module: WasmModule, bytes buf: UnsafeRawBufferPointer) -> [Instruction] {
        let end = function.bodyOffset + function.bodySize
        guard end <= buf.count else { return [] }
        var r = WasmReader(buf: UnsafeRawBufferPointer(rebasing: buf[0..<end]), offset: function.codeOffset)
        var out: [Instruction] = []
        var depth = 0
        let locals = module.localNames[function.index] ?? [:]
        while r.offset < end {
            let start = r.offset
            do throws(SeeError) {
                let (mn, ops, callee, delta) = try decodeOne(&r, module: module, locals: locals)
                var shown = depth
                if mn == "end" || mn == "delegate" { depth = max(0, depth - 1); shown = depth }
                else if mn == "else" || mn == "catch" || mn == "catch_all" { shown = max(0, depth - 1) }
                depth += delta
                out.append(Instruction(offset: start, bytes: Array(buf[start..<r.offset]), mnemonic: mn, operands: ops, depth: shown, callee: callee))
            } catch {
                out.append(Instruction(offset: start, bytes: [buf[start]], mnemonic: ".byte", operands: String(format: "0x%02x", buf[start]), depth: depth, callee: nil))
                r.offset = start + 1
            }
        }
        return out
    }

    static func decodeOne(_ r: inout WasmReader, module m: WasmModule, locals: [Int: String]) throws(SeeError) -> (String, String, Int?, Int) {
        let op = try r.byte()
        if let n = simpleNames[op] { return (n, "", nil, 0) }
        if op == 0xfc {
            let sub = try r.uleb()
            guard let (n, imm) = fcNames[sub] else { return (String(format: "0xfc.%d", sub), "", nil, 0) }
            return (n, try operands(imm, &r, m, locals).0, nil, 0)
        }
        if op == 0xfd {
            let sub = try r.uleb()
            let n = simdNames[sub] ?? "simd.\(sub)"
            var o = ""
            if simdMemarg.contains(sub) { o = try operands(.memarg, &r, m, locals).0 }
            else if simdLane.contains(sub) { o = "\(try r.byte())" }
            else if simdMemargLane.contains(sub) { o = try operands(.memarg, &r, m, locals).0 + " lane \(try r.byte())" }
            else if sub == 12 || sub == 13 {
                var bytes: [String] = []
                for _ in 0..<16 { bytes.append(String(format: "%02x", try r.byte())) }
                o = bytes.joined(separator: " ")
            }
            return (n, o, nil, 0)
        }
        if op == 0xfe {
            let sub = try r.uleb()
            if sub == 3 { _ = try r.byte(); return ("atomic.fence", "", nil, 0) }
            let o = try operands(.memarg, &r, m, locals).0
            let names: [UInt64: String] = [0: "memory.atomic.notify", 1: "memory.atomic.wait32", 2: "memory.atomic.wait64",
                                           0x10: "i32.atomic.load", 0x11: "i64.atomic.load", 0x17: "i32.atomic.store",
                                           0x18: "i64.atomic.store", 0x1e: "i32.atomic.rmw.add", 0x1f: "i64.atomic.rmw.add",
                                           0x48: "i32.atomic.rmw.cmpxchg", 0x49: "i64.atomic.rmw.cmpxchg"]
            return (names[sub] ?? String(format: "atomic.0x%02x", sub), o, nil, 0)
        }
        guard let (n, imm) = immediates[op] else { throw .malformed(String(format: "unknown opcode 0x%02x", op)) }
        let (o, callee) = try operands(imm, &r, m, locals)
        let opens = (op >= 0x02 && op <= 0x04) || op == 0x06 || op == 0x1f
        return (n, o, callee, opens ? 1 : 0)
    }

    static func operands(_ imm: Imm, _ r: inout WasmReader, _ m: WasmModule, _ locals: [Int: String]) throws(SeeError) -> (String, Int?) {
        switch imm {
        case .none: return ("", nil)
        case .block:
            let b = r.buf[r.offset]
            if b == 0x40 { r.offset += 1; return ("", nil) }
            if b >= 0x6f && b <= 0x7f || b == 0x63 || b == 0x64 || b == 0x69 { return ("(result \(try r.valType()))", nil) }
            let t = Int(try r.sleb())
            return ("(type \(t))" + (t >= 0 && t < m.types.count ? " \(m.types[t].description)" : ""), nil)
        case .label, .tag, .type, .data, .elem, .table: return ("\(try r.uleb())", nil)
        case .brTable:
            let n = try r.uleb()
            var labels: [String] = []
            for _ in 0..<n { labels.append("\(try r.uleb())") }
            return ("[\(labels.joined(separator: " "))] default \(try r.uleb())", nil)
        case .function:
            let f = Int(try r.uleb())
            return (m.functionName(f), f)
        case .callIndirect:
            let t = Int(try r.uleb()), table = try r.uleb()
            return ("(type \(t))" + (t < m.types.count ? " \(m.types[t].description)" : "") + (table == 0 ? "" : " table \(table)"), nil)
        case .local:
            let i = Int(try r.uleb())
            return (locals[i].map { "\(i) ;; \($0)" } ?? "\(i)", nil)
        case .global:
            let i = Int(try r.uleb())
            return (m.globalNames[i].map { "\(i) ;; \($0)" } ?? "\(i)", nil)
        case .memarg:
            let align = try r.uleb()
            var memory: UInt64 = 0
            var a = align
            if a & 0x40 != 0 { a &= ~0x40; memory = try r.uleb() }
            let offset = try r.uleb()
            var parts: [String] = []
            if memory != 0 { parts.append("memory \(memory)") }
            if offset != 0 { parts.append("offset=\(offset)") }
            parts.append("align=\(1 << min(a, 16))")
            return (parts.joined(separator: " "), nil)
        case .memory: return (try r.uleb() == 0 ? "" : "memory", nil)
        case .i32: return ("\(Int32(truncatingIfNeeded: try r.sleb(bits: 32)))", nil)
        case .i64: return ("\(try r.sleb())", nil)
        case .f32:
            var v: UInt32 = 0
            for i in 0..<4 { v |= UInt32(try r.byte()) << (8 * i) }
            return ("\(Float(bitPattern: v))", nil)
        case .f64:
            var v: UInt64 = 0
            for i in 0..<8 { v |= UInt64(try r.byte()) << (8 * i) }
            return ("\(Double(bitPattern: v))", nil)
        case .selectT:
            var ts: [String] = []
            for _ in 0..<(try r.uleb()) { ts.append(try r.valType()) }
            return ("(result \(ts.joined(separator: " ")))", nil)
        case .refType: return (try r.valTypeOrHeap(), nil)
        case .tableCopy: return ("\(try r.uleb()) \(try r.uleb())", nil)
        case .tableInit: let e = try r.uleb(); return ("\(try r.uleb()) \(e)", nil)
        case .memoryCopy: _ = try r.uleb(); _ = try r.uleb(); return ("", nil)
        case .memoryInit: let d = try r.uleb(); _ = try r.uleb(); return ("\(d)", nil)
        case .lane: return ("\(try r.byte())", nil)
        case .byte: return ("\(try r.byte())", nil)
        case .memargLane, .v128, .shuffle: return ("", nil)
        case .tryTable:
            let bt = try operands(.block, &r, m, locals).0
            var clauses: [String] = []
            for _ in 0..<(try r.uleb()) {
                let kind = try r.byte()
                switch kind {
                case 0, 1: let t = try r.uleb(); clauses.append("(\(kind == 0 ? "catch" : "catch_ref") \(t) \(try r.uleb()))")
                default: clauses.append("(\(kind == 2 ? "catch_all" : "catch_all_ref") \(try r.uleb()))")
                }
            }
            return (([bt] + clauses).filter { !$0.isEmpty }.joined(separator: " "), nil)
        }
    }

    /// The listing of one function as text (wasm-objdump style).
    public static func listing(_ function: WasmModule.Function, in module: WasmModule, bytes: UnsafeRawBufferPointer) -> String {
        var lines: [String] = []
        let sig = module.type(ofFunction: function.index)?.description ?? "?"
        lines.append(String(format: "%06x func[%d] ", function.bodyOffset, function.index) + "<\(module.functionName(function.index))> \(sig)")
        var localIndex = module.type(ofFunction: function.index)?.params.count ?? 0
        for (count, type) in function.locals {
            lines.append("        ;; local[\(localIndex)..\(localIndex + count - 1)] \(type)")
            localIndex += count
        }
        for insn in disassemble(function, in: module, bytes: bytes) {
            let hex = insn.bytes.prefix(10).map { String(format: "%02x", $0) }.joined(separator: " ") + (insn.bytes.count > 10 ? " …" : "")
            let pad = hex.count < 30 ? hex + String(repeating: " ", count: 30 - hex.count) : hex
            lines.append(String(format: "%06x  ", insn.offset) + pad + " " + String(repeating: "  ", count: insn.depth) + insn.text)
        }
        return lines.joined(separator: "\n")
    }
}
