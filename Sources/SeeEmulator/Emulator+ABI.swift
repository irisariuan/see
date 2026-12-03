public import SeeCore
public import SeeSleigh

/// The machine facts the emulator derived from the language and compiler spec, for other
/// p-code interpreters (SeeSymbolic) that must set up a frame the same way.
public struct MachineABI: Sendable {
    /// Index of the register address space.
    public var registerSpace: Int32
    public var stackPointer: Varnode
    /// Program counter register, when the language names one (pc / rip / eip).
    public var programCounter: Varnode?
    /// Return address in a register (link register), or nil when it is on the stack.
    public var returnAddressRegister: Varnode?
    /// Return address on the stack: offset from the stack pointer on entry, and size.
    public var returnAddressStack: (offset: Int64, size: Int)?
    /// Bytes a call moves the stack pointer by (the pushed return address).
    public var stackShift: UInt64
    public var stackGrowsDown: Bool
    /// Integer return registers, most significant first.
    public var returnRegisters: [Varnode]
    /// Integer parameter registers, in order.
    public var argumentRegisters: [Varnode]
    /// First stack argument offset from the entry stack pointer, and slot alignment.
    public var stackArguments: (offset: Int64, align: Int)?
    public var argumentSize: Int
    public var pointerSize: Int
    /// Address planted as the return address of the starting frame.
    public var sentinel: Address
    public var stackTop: Address
    public var stackLow: Address
    public var callingConvention: String?
    public var bigEndian: Bool
}

extension Emulator {
    private func varnode(_ v: VN) -> Varnode { Varnode(space: registerSpaceIndex, offset: v.offset, size: Int32(v.size)) }

    /// Frame and calling-convention facts (see `MachineABI`).
    public var abi: MachineABI {
        MachineABI(registerSpace: registerSpaceIndex, stackPointer: varnode(sp), programCounter: pcReg.map(varnode),
                   returnAddressRegister: returnAddress.map(varnode), returnAddressStack: raStack,
                   stackShift: stackShift, stackGrowsDown: stackGrowsDown,
                   returnRegisters: retRegs.map(varnode), argumentRegisters: argRegs.map(varnode),
                   stackArguments: stackArgs, argumentSize: argumentSize, pointerSize: pointerSize,
                   sentinel: sentinel, stackTop: stackTop, stackLow: stackLow,
                   callingConvention: callingConvention?.name, bigEndian: regs.bigEndian)
    }

    /// Whether a call to `target` never returns (exit, abort, __stack_chk_fail, a function the
    /// analyser marked non-returning).
    public func isNoReturnTarget(_ target: Address) -> Bool { isNoReturn(target) }

    /// Top-level registers (not contained in a larger register), offset-ordered.
    public var topLevelRegisters: [RegisterInfo] { table.topLevel }
}
