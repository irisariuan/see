public import SeeCore
public import SeeSleigh
import SeeAnalysis

// IL levels (docs/decompiler-controls.md): between raw p-code (per instruction) and the
// structured pseudocode, the native decompiler's IR can be shown at three stages, in a
// three-address form with one operation per line:
//   lifted — p-code ops gathered into basic blocks, before any pass;
//   ssa    — after the ABI and SSA passes (versioned registers, φ nodes, call arguments);
//   mlil   — after every IR pass (simplified, coalesced into variables, switches recovered),
//            the input to structuring.

/// Which stage of the native IR to show.
public enum NILStage: String, Sendable, CaseIterable, Codable {
    case lifted, ssa, mlil

    public var title: String {
        switch self {
        case .lifted: "Lifted IR"
        case .ssa: "SSA IR"
        case .mlil: "Mid-level IL"
        }
    }
}

/// One line of the IL listing.
public struct NILLine: Sendable, Hashable {
    public enum Kind: String, Sendable, Hashable, Codable { case block, op, note }
    public var kind: Kind
    public var block: Int
    /// Instruction address (ops), block start (headers).
    public var address: Address?
    public var text: String

    public init(kind: Kind, block: Int, address: Address?, text: String) {
        self.kind = kind
        self.block = block
        self.address = address
        self.text = text
    }
}

extension NativeBackend {
    /// The function's native IR after `stage`.
    public func intermediate(function address: Address, stage: NILStage) throws(SeeError) -> NFunction {
        let info = try function(address)
        var f: NFunction
        if let lifted = liftWithoutEngine(info, options: .init()) {
            f = lifted
        } else {
            do {
                f = try engines.withEngine(priority: .interactive) { engine in self.lift(info, engine: engine, options: .init()) }
            } catch { throw .engine("\(error)") }
        }
        switch stage {
        case .lifted: break
        case .ssa:
            for p in pipeline.irPasses {
                p.run(&f)
                if p is SSAPass { break }
            }
        case .mlil:
            for p in pipeline.irPasses { p.run(&f) }
        }
        return f
    }

    /// The function's IR after `stage` as text lines (names from the program).
    public func intermediateListing(function address: Address, stage: NILStage) throws(SeeError) -> [NILLine] {
        let f = try intermediate(function: address, stage: stage)
        let p = program
        return NILRenderer.render(f) { p.name(at: $0) }
    }
}

/// Renders `NFunction` as three-address code.
public enum NILRenderer {
    public static func render(_ f: NFunction, name: (Address) -> String? = { _ in nil }) -> [NILLine] {
        var out: [NILLine] = []
        var blockAt: [Address: Int] = [:]
        for (i, b) in f.blocks.enumerated() { blockAt[b.start] = i }

        func value(_ id: NValueID) -> String {
            guard id >= 0 else { return "?" }
            switch NLowering.leaf(f, id) {
            case .constant(let c, let size): return constant(c, size: size)
            case .variable(let n, _, _): return n
            case .load(.address(let a, _), let size): return "mem\(size * 8)[\(name(a) ?? a.hex)]"
            case let e: return "\(e)"
            }
        }
        func constant(_ c: UInt64, size: Int32) -> String {
            let bits = UInt64(max(1, min(8, Int(size))) * 8)
            let masked = bits == 64 ? c : c & ((1 << bits) - 1)
            if masked < 10 { return String(masked) }
            // Small negative numbers read better signed.
            let signBit: UInt64 = 1 << (bits - 1)
            if masked & signBit != 0, (bits == 64 ? ~masked : (~masked & ((1 << bits) - 1))) < 0x1000 {
                let neg = bits == 64 ? ~masked &+ 1 : ((~masked &+ 1) & ((1 << bits) - 1))
                return "-0x" + String(neg, radix: 16)
            }
            return "0x" + String(masked, radix: 16)
        }
        func target(_ id: NValueID) -> String {
            let v = f[id]
            if v.kind == .constant || v.kind == .memory {
                if let b = blockAt[v.loc.offset] { return "block_\(b)" }
                return name(v.loc.offset) ?? v.loc.offset.hex
            }
            return value(id)
        }

        for (bi, b) in f.blocks.enumerated() {
            var header = "block_\(bi) @ \(b.start.hex)"
            if !b.preds.isEmpty { header += "  ← " + b.preds.map { "block_\($0)" }.joined(separator: ", ") }
            out.append(NILLine(kind: .block, block: bi, address: b.start, text: header))
            var terminated = false
            for id in b.ops {
                let op = f.ops[Int(id)]
                guard !op.dead else { continue }
                // After coalescing, φ nodes whose inputs are all the output variable say nothing.
                if op.opcode == .multiequal, op.output >= 0, op.inputs.allSatisfy({ value($0) == value(op.output) }) { continue }
                let text = render(op, id, f, value: value, target: target, name: name, blockAt: blockAt)
                switch op.opcode {
                case .branch, .branchind, .return: terminated = true
                default: break
                }
                out.append(NILLine(kind: .op, block: bi, address: op.address, text: text))
            }
            if let sw = f.switches[NBlockID(bi)] {
                var cases = sw.groups.map { g in g.values.map(String.init).joined(separator: ", ") + " → block_\(g.target)" }
                if sw.defaultTarget >= 0 { cases.append("default → block_\(sw.defaultTarget)") }
                out.append(NILLine(kind: .note, block: bi, address: nil, text: "switch (\(value(sw.index))) { " + cases.joined(separator: "; ") + " }"))
            }
            if !terminated, b.fallthroughBlock >= 0 {
                out.append(NILLine(kind: .note, block: bi, address: nil, text: "→ block_\(b.fallthroughBlock)"))
            }
        }
        return out
    }

    static let infix: [PcodeOpcode: String] = [
        .intAdd: "+", .intSub: "-", .intMult: "*", .intDiv: "/", .intSDiv: "s/", .intRem: "%", .intSRem: "s%",
        .intAnd: "&", .intOr: "|", .intXor: "^", .intLeft: "<<", .intRight: ">>", .intSRight: "s>>",
        .intEqual: "==", .intNotEqual: "!=", .intLess: "<", .intLessEqual: "<=", .intSLess: "s<", .intSLessEqual: "s<=",
        .boolAnd: "&&", .boolOr: "||", .boolXor: "^^",
        .floatAdd: "f+", .floatSub: "f-", .floatMult: "f*", .floatDiv: "f/",
        .floatEqual: "f==", .floatNotEqual: "f!=", .floatLess: "f<", .floatLessEqual: "f<=",
        .ptradd: "+", .ptrsub: "+",
    ]
    static let prefix: [PcodeOpcode: String] = [.int2Comp: "-", .intNegate: "~", .boolNegate: "!", .floatNeg: "f-"]

    static func render(_ op: NOp, _ id: NOpID, _ f: NFunction, value: (NValueID) -> String, target: (NValueID) -> String,
                       name: (Address) -> String?, blockAt: [Address: Int]) -> String {
        let ins = op.inputs
        func lhs() -> String { op.output >= 0 ? value(op.output) + " = " : "" }
        func arg(_ i: Int) -> String { i < ins.count ? value(ins[i]) : "?" }
        func size(_ v: NValueID) -> Int32 { v >= 0 ? f[v].loc.size : 0 }
        switch op.opcode {
        case .copy:
            let out = op.output >= 0 ? f[op.output] : nil
            if let out, out.kind == .memory, f.variableOf[op.output] == nil {
                return "mem\(out.loc.size * 8)[\(name(out.loc.offset) ?? out.loc.offset.hex)] = \(arg(0))"
            }
            return lhs() + arg(0)
        case .load:
            return lhs() + "mem\(size(op.output) * 8)[\(arg(1))]"
        case .store:
            return "mem\(size(ins.count > 2 ? ins[2] : -1) * 8)[\(arg(1))] = \(arg(2))"
        case .branch:
            return "goto " + (ins.isEmpty ? "?" : target(ins[0]))
        case .cbranch:
            return "if (\(arg(1))) goto " + (ins.isEmpty ? "?" : target(ins[0]))
        case .branchind:
            switch f.indirectJumps[op.block] {
            case .tailCall?: return "tailcall *\(arg(0))"
            case .trap?: return "trap"
            case nil: return "goto *\(arg(0))"
            }
        case .call, .callind:
            let t = op.opcode == .call ? (ins.isEmpty ? "?" : target(ins[0])) : "*" + arg(0)
            let info = f.calls[id]
            let args = info.map { $0.args.map(value) } ?? ins.dropFirst().map(value)
            let result = info.flatMap { $0.result >= 0 ? value($0.result) + " = " : nil } ?? lhs()
            return result + "call \(t)(\(args.joined(separator: ", ")))"
        case .callother:
            let n = ins.isEmpty ? "callother" : (f.arch.userOps[f[ins[0]].loc.offset] ?? "callother")
            return lhs() + n + "(" + ins.dropFirst().map(value).joined(separator: ", ") + ")"
        case .return:
            if let r = f.returns[id] { return "return \(value(r))" }
            return "return"
        case .multiequal:
            return lhs() + "φ(" + ins.map(value).joined(separator: ", ") + ")"
        case .indirect:
            return lhs() + "clobber(\(arg(0)))"
        case .intZext: return lhs() + "zext\(size(op.output) * 8)(\(arg(0)))"
        case .intSext: return lhs() + "sext\(size(op.output) * 8)(\(arg(0)))"
        case .subpiece:
            let shift = ins.count > 1 ? f[ins[1]].loc.offset : 0
            return lhs() + (shift == 0 ? "low\(size(op.output) * 8)(\(arg(0)))" : "\(arg(0))[\(shift * 8):+\(size(op.output) * 8)]")
        case .piece: return lhs() + "concat(\(arg(0)), \(arg(1)))"
        default:
            if let sym = infix[op.opcode], ins.count == 2 { return lhs() + "\(arg(0)) \(sym) \(arg(1))" }
            if let sym = prefix[op.opcode], ins.count == 1 { return lhs() + sym + arg(0) }
            return lhs() + op.opcode.description.lowercased() + "(" + ins.map(value).joined(separator: ", ") + ")"
        }
    }
}
