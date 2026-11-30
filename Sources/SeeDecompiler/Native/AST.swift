public import SeeCore
public import SeeSleigh

// Structured output of the native decompiler. Lowering turns IR into per-block statement lists,
// a structurer arranges them into control flow, and the emitter prints the tree as tokens.

public indirect enum NExpr: Sendable, Hashable {
    public enum VarKind: UInt8, Sendable, Hashable { case register, temp, local, parameter, stack }

    case variable(String, kind: VarKind, size: Int32)
    case constant(UInt64, size: Int32)
    /// A known address: function, string, global (emitter picks name or literal).
    case address(Address, size: Int32)
    /// A p-code operation over sub-expressions; the emitter maps opcodes to C operators.
    case op(PcodeOpcode, [NExpr], size: Int32)
    /// `*(uintN_t *)addr`
    case load(NExpr, size: Int32)
    case call(target: NExpr, args: [NExpr], size: Int32)
    /// User-defined p-code op (CALLOTHER), printed as an intrinsic call.
    case intrinsic(String, [NExpr], size: Int32)

    public var size: Int32 {
        switch self {
        case .variable(_, _, let s), .constant(_, let s), .address(_, let s), .op(_, _, let s),
             .load(_, let s), .call(_, _, let s), .intrinsic(_, _, let s): s
        }
    }

    public var hasSideEffects: Bool {
        switch self {
        case .call, .intrinsic: true
        case .op(_, let a, _): a.contains { $0.hasSideEffects }
        case .load(let a, _): a.hasSideEffects
        default: false
        }
    }

    public var readsMemory: Bool {
        switch self {
        case .load, .call, .intrinsic: true
        case .op(_, let a, _): a.contains { $0.readsMemory }
        default: false
        }
    }
}

public struct NCase: Sendable, Hashable {
    public var values: [Int64]
    public var body: [NStmt]
    public init(values: [Int64], body: [NStmt]) {
        self.values = values
        self.body = body
    }
}

public indirect enum NStmt: Sendable, Hashable {
    case assign(NExpr, NExpr, at: Address)
    /// `*(uintN_t *)addr = value`
    case store(NExpr, NExpr, size: Int32, at: Address)
    /// Expression evaluated for its side effects (calls).
    case expr(NExpr, at: Address)
    case `return`(NExpr?, at: Address)
    /// Jump to the label of block `NBlockID`.
    case goto(NBlockID, at: Address)
    case gotoIndirect(NExpr, at: Address)
    case label(NBlockID)
    /// Block terminator before structuring: `if (cond) goto taken;` (fallthrough implied).
    case branch(NExpr, taken: NBlockID, at: Address)
    case `if`(NExpr, then: [NStmt], else: [NStmt])
    case `while`(NExpr, [NStmt])
    case doWhile([NStmt], NExpr)
    case loop([NStmt])
    case `break`
    case `continue`
    case `switch`(NExpr, [NCase], default: [NStmt])
    case comment(String)
}

/// Statements of one basic block, produced by lowering and consumed by a structurer.
public struct NBlockCode: Sendable {
    /// Straight-line statements, excluding the terminator.
    public var body: [NStmt]
    /// `.goto`, `.branch`, `.return`, `.gotoIndirect`, or nil when the block falls through.
    public var terminator: NStmt?
    public init(body: [NStmt], terminator: NStmt?) {
        self.body = body
        self.terminator = terminator
    }
}
