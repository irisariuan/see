public import SeeCore

/// Where a value lives. Derived from the varnode's space (see `NArch.kind(of:)`).
public enum NLocKind: UInt8, Sendable, Hashable {
    case constant, register, temp, memory, stack, other
}

/// Facts about the target the passes need, captured while the instruction source is borrowed.
public struct NArch: Sendable {
    public var languageID: String
    public var pointerSize: Int
    public var constSpace: Int32
    public var registerSpace: Int32
    public var tempSpace: Int32
    public var ramSpace: Int32
    public var stackSpace: Int32 = -1
    public var stackPointer: Varnode?
    public var returnAddress: Varnode?
    /// Names of every register varnode seen during lifting.
    public var registerNames: [Varnode: String] = [:]
    /// CALLOTHER index → user-op name.
    public var userOps: [UInt64: String] = [:]
    /// LOAD/STORE space id constant → space index.
    public var spaceIDs: [UInt64: Int32] = [:]

    public init(languageID: String, pointerSize: Int, constSpace: Int32, registerSpace: Int32, tempSpace: Int32, ramSpace: Int32) {
        self.languageID = languageID
        self.pointerSize = pointerSize
        self.constSpace = constSpace
        self.registerSpace = registerSpace
        self.tempSpace = tempSpace
        self.ramSpace = ramSpace
    }

    public func kind(of v: Varnode) -> NLocKind {
        switch v.space {
        case constSpace: .constant
        case registerSpace: .register
        case tempSpace: .temp
        case ramSpace: .memory
        case stackSpace where stackSpace >= 0: .stack
        default: .other
        }
    }

    public var isAArch64: Bool { languageID.hasPrefix("AARCH64") }
    public var isX86: Bool { languageID.hasPrefix("x86") }
}
