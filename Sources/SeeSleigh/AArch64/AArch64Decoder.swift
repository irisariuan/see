public import SeeCore

/// Entry points of the native AArch64 decoder/lifter (no SLEIGH engine). Covers ~99.5–100% of
/// real-world instructions; returns nil for the rest, which callers decode with SLEIGH.
public enum AArch64Decoder {
    /// Decode and lift one instruction word; nil if not covered natively.
    public static func decode(_ word: UInt32, at address: Address, registers t: AArch64Registers) -> Instruction? {
        var l = A64Lifter(t, address: address)
        guard l.lift(word) else { return nil }
        let (flow, target, ft) = classify(l.ops, constSpace: t.constSpace)
        return Instruction(address: address, length: 4, mnemonic: "", operands: "", flow: flow, target: target,
                           hasFallthrough: ft, pcode: l.ops, unimplemented: false)
    }

    /// Same rules as `SleighEngine.classify`, so flow facts match SLEIGH exactly.
    static func classify(_ ops: [PcodeOp], constSpace: Int32) -> (FlowKind, Address?, Bool) {
        var internalConditional = false
        var flow: FlowKind = .fallthrough
        var target: Address?
        for op in ops {
            switch op.opcode {
            case .cbranch:
                guard let dst = op.inputs.first else { continue }
                if dst.space == constSpace { internalConditional = true }
                else if flow == .fallthrough { flow = .conditionalJump; target = dst.offset }
            case .branch:
                guard let dst = op.inputs.first, dst.space != constSpace else { continue }
                if flow == .fallthrough { flow = .jump; target = dst.offset }
            case .branchind:
                if flow == .fallthrough || flow == .conditionalJump { flow = .indirectJump }
            case .call:
                if let dst = op.inputs.first { flow = .call; target = dst.offset }
            case .callind:
                flow = .indirectCall
            case .return:
                flow = .return
            default:
                break
            }
        }
        switch flow {
        case .jump, .indirectJump: return (flow, target, internalConditional)
        case .return: return (internalConditional ? .conditionalReturn : .return, nil, internalConditional)
        default: return (flow, target, true)
        }
    }
}

/// Per-thread native AArch64 decoding into `RawInstruction` views, the form the auto-analysis
/// hot loop consumes from SLEIGH (`SleighEngine.withRawInstruction`). Not thread-safe: one per
/// worker. Holds only reusable buffers; the register table is shared.
public final class AArch64RawDecoder {
    public let registers: AArch64Registers
    private let scratch = DecodeScratch()

    public init(registers: AArch64Registers) { self.registers = registers }

    /// Decode `word` at `address` and pass it to `body`; nil (body not called) when the native
    /// decoder does not cover the word. Flow facts and p-code are those of
    /// `AArch64Decoder.decode`; the views are valid only inside `body`.
    @inline(__always)
    public func withRawInstruction<R>(word: UInt32, at address: Address, _ body: (RawInstruction) -> R) -> R? {
        var l = A64Lifter(registers, address: address)
        guard l.lift(word) else { return nil }
        let ops = l.ops
        var inputCount = 0
        for op in ops { inputCount += op.inputs.count }
        scratch.reserve(ops: ops.count, varnodes: inputCount)
        let rawOps = scratch.ops
        let vns = scratch.varnodes
        var vi = 0
        for (i, op) in ops.enumerated() {
            let start = vi
            for v in op.inputs { vns[vi] = v; vi += 1 }
            rawOps[i] = RawPcodeOp(opcode: op.opcode, hasOutput: op.output != nil,
                                   output: op.output ?? Varnode(space: 0, offset: 0, size: 0),
                                   inputStart: Int32(start), inputCount: Int32(op.inputs.count))
        }
        let (flow, target, ft) = AArch64Decoder.classify(ops, constSpace: registers.constSpace)
        return body(RawInstruction(address: address, length: 4, flow: flow, target: target, hasFallthrough: ft,
                                   unimplemented: false,
                                   ops: UnsafeBufferPointer(start: rawOps, count: ops.count),
                                   varnodes: UnsafeBufferPointer(start: vns, count: inputCount)))
    }
}
