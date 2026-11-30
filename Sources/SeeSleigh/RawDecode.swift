public import SeeCore
import CSeeGhidra

/// One p-code op of a `RawInstruction`: inputs live in the instruction's shared varnode buffer.
public struct RawPcodeOp: Sendable {
    public var opcode: PcodeOpcode
    public var hasOutput: Bool
    public var output: Varnode
    public var inputStart: Int32
    public var inputCount: Int32
}

/// A decoded instruction viewed in place: no arrays, no allocation. The buffers belong to the
/// engine and are valid only inside the `withRawInstruction` closure that produced it.
public struct RawInstruction {
    public var address: Address
    public var length: Int
    public var flow: FlowKind
    public var target: Address?
    public var hasFallthrough: Bool
    public var unimplemented: Bool
    public var ops: UnsafeBufferPointer<RawPcodeOp>
    public var varnodes: UnsafeBufferPointer<Varnode>

    @inline(__always)
    public func input(_ op: RawPcodeOp, _ i: Int) -> Varnode { varnodes[Int(op.inputStart) + i] }
}

/// Reusable per-engine decode buffers (grown, never shrunk).
final class DecodeScratch {
    var ops: UnsafeMutablePointer<RawPcodeOp>
    var opCapacity = 32
    var varnodes: UnsafeMutablePointer<Varnode>
    var varnodeCapacity = 96

    init() {
        ops = .allocate(capacity: opCapacity)
        varnodes = .allocate(capacity: varnodeCapacity)
    }

    deinit {
        ops.deallocate()
        varnodes.deallocate()
    }

    func reserve(ops n: Int, varnodes m: Int) {
        if n > opCapacity {
            ops.deallocate()
            opCapacity = max(n, opCapacity * 2)
            ops = .allocate(capacity: opCapacity)
        }
        if m > varnodeCapacity {
            varnodes.deallocate()
            varnodeCapacity = max(m, varnodeCapacity * 2)
            varnodes = .allocate(capacity: varnodeCapacity)
        }
    }
}

extension SleighEngine {
    /// Decode one instruction for analysis (p-code, flow, no text) without allocating, and pass
    /// it to `body`. Returns nil for unmapped or undecodable bytes. Same flow classification as
    /// `decode(at:text:pcode:)`; ops with opcodes unknown to `PcodeOpcode` are skipped there too.
    @inline(__always)
    public func withRawInstruction<R>(at address: Address, _ body: (RawInstruction) -> R) -> R? {
        var insn = see_insn()
        let st = see_decode(handle, address, UInt32(SEE_DECODE_PCODE), &insn)
        guard st == SEE_DECODE_OK, insn.length > 0 else { return nil }
        let opCount = Int(insn.op_count)
        let inputCount = Int(insn.input_count)
        scratch.reserve(ops: opCount, varnodes: inputCount)
        let ops = scratch.ops
        let vns = scratch.varnodes
        for i in 0..<inputCount {
            let v = insn.inputs[i]
            vns[i] = Varnode(space: v.space, offset: v.offset, size: v.size)
        }
        var n = 0
        for i in 0..<opCount {
            let o = insn.ops[i]
            guard let code = PcodeOpcode(rawValue: o.opcode) else { continue }
            ops[n] = RawPcodeOp(opcode: code, hasOutput: o.has_output != 0,
                                output: Varnode(space: o.output.space, offset: o.output.offset, size: o.output.size),
                                inputStart: Int32(o.input_start), inputCount: Int32(o.input_count))
            n += 1
        }
        let opBuf = UnsafeBufferPointer(start: ops, count: n)
        let vnBuf = UnsafeBufferPointer(start: vns, count: inputCount)
        let (flow, target, ft) = classifyRaw(opBuf, vnBuf, unimplemented: insn.unimplemented != 0)
        return body(RawInstruction(address: address, length: Int(insn.length), flow: flow, target: target,
                                   hasFallthrough: ft, unimplemented: insn.unimplemented != 0, ops: opBuf, varnodes: vnBuf))
    }

    /// Mirror of `classify` over raw ops.
    @inline(__always)
    func classifyRaw(_ ops: UnsafeBufferPointer<RawPcodeOp>, _ vns: UnsafeBufferPointer<Varnode>, unimplemented: Bool) -> (FlowKind, Address?, Bool) {
        if unimplemented { return (.`fallthrough`, nil, true) }
        var internalConditional = false
        var flow: FlowKind = .`fallthrough`
        var target: Address?
        for op in ops {
            switch op.opcode {
            case .cbranch:
                guard op.inputCount > 0 else { continue }
                let dst = vns[Int(op.inputStart)]
                if isConstSpace(dst.space) { internalConditional = true }
                else if flow == .`fallthrough` { flow = .conditionalJump; target = dst.offset }
            case .branch:
                guard op.inputCount > 0 else { continue }
                let dst = vns[Int(op.inputStart)]
                guard !isConstSpace(dst.space) else { continue }
                if flow == .`fallthrough` { flow = .jump; target = dst.offset }
            case .branchind:
                if flow == .`fallthrough` || flow == .conditionalJump { flow = .indirectJump }
            case .call:
                if op.inputCount > 0 { flow = .call; target = vns[Int(op.inputStart)].offset }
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

    /// Index of the "register" address space (-1 if none). Cached by the engine.
    public var registerSpace: Int32 { registerSpaceIndex }
}
