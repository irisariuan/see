public import SeeCore
public import SeeSleigh
public import SeeLoaders

/// Native AArch64 `NInstructionSource`: decodes and lifts straight from the image bytes, with no
/// SLEIGH engine. Returns nil for instructions it does not cover (pair it with SLEIGH through
/// `FallbackInstructionSource`).
public struct AArch64InstructionSource: NInstructionSource {
    public let registers: AArch64Registers
    public let image: LoadedImage
    public var arch: NArch { registers.arch }

    public init(image: LoadedImage, registers: AArch64Registers) {
        self.image = image
        self.registers = registers
    }

    public func instruction(at address: Address) -> Instruction? {
        guard address & 3 == 0, let b = image.bytes(at: address, count: 4) else { return nil }
        return Self.decode(UInt32(littleEndian: b.loadUnaligned(as: UInt32.self)), at: address, registers: registers)
    }

    public func registerName(_ v: Varnode) -> String? { registers.names[v] }
    public func userOpName(_ index: UInt64) -> String? { registers.userOpNames[index] }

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
