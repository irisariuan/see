/// Engine-neutral p-code model (Ghidra's IR). Values match Ghidra's OpCode enum.
public enum PcodeOpcode: UInt32, Sendable, Codable, CustomStringConvertible {
    case copy = 1, load, store, branch, cbranch, branchind, call, callind, callother, `return`
    case intEqual, intNotEqual, intSLess, intSLessEqual, intLess, intLessEqual, intZext, intSext
    case intAdd, intSub, intCarry, intSCarry, intSBorrow, int2Comp, intNegate, intXor, intAnd, intOr
    case intLeft, intRight, intSRight, intMult, intDiv, intSDiv, intRem, intSRem
    case boolNegate, boolXor, boolAnd, boolOr
    case floatEqual = 41, floatNotEqual, floatLess, floatLessEqual
    case floatNan = 46, floatAdd, floatDiv, floatMult, floatSub, floatNeg, floatAbs, floatSqrt
    case floatInt2Float, floatFloat2Float, floatTrunc, floatCeil, floatFloor, floatRound
    case multiequal, indirect, piece, subpiece, cast, ptradd, ptrsub, segmentop, cpoolref, new
    case insert, zpull, popcount, lzcount, spull
    /// `out = in0 ? in1 : in2`. Not a Ghidra/SLEIGH opcode: the native decompiler makes it when
    /// it flattens an instruction's internal (p-code-relative) branches.
    case select = 0x100

    public var description: String {
        switch self {
        case .copy: "COPY"; case .load: "LOAD"; case .store: "STORE"; case .branch: "BRANCH"
        case .cbranch: "CBRANCH"; case .branchind: "BRANCHIND"; case .call: "CALL"; case .callind: "CALLIND"
        case .callother: "CALLOTHER"; case .return: "RETURN"; case .intEqual: "INT_EQUAL"
        case .intNotEqual: "INT_NOTEQUAL"; case .intSLess: "INT_SLESS"; case .intSLessEqual: "INT_SLESSEQUAL"
        case .intLess: "INT_LESS"; case .intLessEqual: "INT_LESSEQUAL"; case .intZext: "INT_ZEXT"
        case .intSext: "INT_SEXT"; case .intAdd: "INT_ADD"; case .intSub: "INT_SUB"; case .intCarry: "INT_CARRY"
        case .intSCarry: "INT_SCARRY"; case .intSBorrow: "INT_SBORROW"; case .int2Comp: "INT_2COMP"
        case .intNegate: "INT_NEGATE"; case .intXor: "INT_XOR"; case .intAnd: "INT_AND"; case .intOr: "INT_OR"
        case .intLeft: "INT_LEFT"; case .intRight: "INT_RIGHT"; case .intSRight: "INT_SRIGHT"
        case .intMult: "INT_MULT"; case .intDiv: "INT_DIV"; case .intSDiv: "INT_SDIV"; case .intRem: "INT_REM"
        case .intSRem: "INT_SREM"; case .boolNegate: "BOOL_NEGATE"; case .boolXor: "BOOL_XOR"
        case .boolAnd: "BOOL_AND"; case .boolOr: "BOOL_OR"; case .floatEqual: "FLOAT_EQUAL"
        case .floatNotEqual: "FLOAT_NOTEQUAL"; case .floatLess: "FLOAT_LESS"; case .floatLessEqual: "FLOAT_LESSEQUAL"
        case .floatNan: "FLOAT_NAN"; case .floatAdd: "FLOAT_ADD"; case .floatDiv: "FLOAT_DIV"
        case .floatMult: "FLOAT_MULT"; case .floatSub: "FLOAT_SUB"; case .floatNeg: "FLOAT_NEG"
        case .floatAbs: "FLOAT_ABS"; case .floatSqrt: "FLOAT_SQRT"; case .floatInt2Float: "INT2FLOAT"
        case .floatFloat2Float: "FLOAT2FLOAT"; case .floatTrunc: "TRUNC"; case .floatCeil: "CEIL"
        case .floatFloor: "FLOOR"; case .floatRound: "ROUND"; case .multiequal: "MULTIEQUAL"
        case .indirect: "INDIRECT"; case .piece: "PIECE"; case .subpiece: "SUBPIECE"; case .cast: "CAST"
        case .ptradd: "PTRADD"; case .ptrsub: "PTRSUB"; case .segmentop: "SEGMENTOP"; case .cpoolref: "CPOOLREF"
        case .new: "NEW"; case .insert: "INSERT"; case .zpull: "ZPULL"; case .popcount: "POPCOUNT"
        case .lzcount: "LZCOUNT"; case .spull: "SPULL"; case .select: "SELECT"
        }
    }
}

public struct Varnode: Sendable, Codable, Hashable {
    public var space: Int32
    public var offset: UInt64
    public var size: Int32
    public init(space: Int32, offset: UInt64, size: Int32) {
        self.space = space
        self.offset = offset
        self.size = size
    }
}

public struct PcodeOp: Sendable, Codable, Hashable {
    public var opcode: PcodeOpcode
    public var output: Varnode?
    public var inputs: [Varnode]
    public init(opcode: PcodeOpcode, output: Varnode?, inputs: [Varnode]) {
        self.opcode = opcode
        self.output = output
        self.inputs = inputs
    }
}

public struct AddressSpaceInfo: Sendable, Codable, Hashable {
    public enum Kind: Int32, Sendable, Codable { case constant = 0, processor, spacebase, `internal`, fspec, iop, join }
    public var index: Int32
    public var name: String
    public var kind: Kind
    public var wordSize: Int32
    public var addressSize: Int32
}

/// Control flow of one instruction, derived from its p-code.
public enum FlowKind: UInt8, Sendable, Codable {
    case `fallthrough` = 0       // ordinary instruction
    case jump                  // unconditional direct branch
    case conditionalJump       // conditional direct branch
    case indirectJump          // computed branch (switch, tail call through register)
    case call                  // direct call
    case indirectCall
    case `return`
    case conditionalReturn
    case invalid
}
