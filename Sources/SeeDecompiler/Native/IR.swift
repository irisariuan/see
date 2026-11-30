public import SeeCore
public import SeeSleigh

// Native decompiler IR: flat arrays addressed by Int32 ids. No class graphs, no strings until
// the emitter. Passes take `inout NFunction` and keep no state of their own, so any number of
// functions can be decompiled concurrently without locks.

public typealias NValueID = Int32
public typealias NOpID = Int32
public typealias NBlockID = Int32

/// Where a value lives. Derived from the varnode's space (see `NArch.kind(of:)`).
public enum NLocKind: UInt8, Sendable, Hashable {
    case constant, register, temp, memory, stack, other
}

/// One value. Before SSA there is one value per distinct varnode (`version == -1`); the SSA pass
/// creates one value per definition and sets `version` and `def`.
public struct NValue: Sendable, Hashable {
    public var loc: Varnode
    public var kind: NLocKind
    public var version: Int32 = -1
    /// Defining op (SSA only); -1 = function input or not in SSA form.
    public var def: NOpID = -1
    public init(loc: Varnode, kind: NLocKind) {
        self.loc = loc
        self.kind = kind
    }
    public var isConstant: Bool { kind == .constant }
}

public struct NOp: Sendable, Hashable {
    public var opcode: PcodeOpcode
    public var output: NValueID = -1
    public var inputs: [NValueID]
    /// Machine instruction this op was lifted from.
    public var address: Address
    public var block: NBlockID
    /// Removed by a pass; lowering skips it. Ops are never physically deleted (ids stay stable).
    public var dead = false
    /// Lowering substitutes this op's expression into its single use instead of emitting an
    /// assignment.
    public var fold = false
    public init(opcode: PcodeOpcode, output: NValueID = -1, inputs: [NValueID], address: Address, block: NBlockID) {
        self.opcode = opcode
        self.output = output
        self.inputs = inputs
        self.address = address
        self.block = block
    }
}

public struct NBlock: Sendable, Hashable {
    public var start: Address
    public var end: Address
    /// Ops in execution order (ids into `NFunction.ops`). Passes may insert (e.g. phi nodes).
    public var ops: [NOpID] = []
    public var succs: [NBlockID] = []
    public var preds: [NBlockID] = []
    /// Successor taken when the block falls through or its conditional branch is not taken.
    public var fallthroughBlock: NBlockID = -1
    public init(start: Address, end: Address) {
        self.start = start
        self.end = end
    }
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

/// A user-visible variable introduced by a pass (parameter, local, stack slot).
public struct NVariable: Sendable, Hashable {
    public enum Kind: UInt8, Sendable, Hashable { case parameter, local, stack, global }
    public var name: String
    public var kind: Kind
    public var size: Int32
    public init(name: String, kind: Kind, size: Int32) {
        self.name = name
        self.kind = kind
        self.size = size
    }
}

/// Arguments and result of one call op (filled by the ABI pass).
public struct NCall: Sendable, Hashable {
    public var args: [NValueID]
    public var result: NValueID
    public init(args: [NValueID], result: NValueID = -1) {
        self.args = args
        self.result = result
    }
}

public struct NFunction: Sendable {
    public var address: Address
    public var name: String
    public var arch: NArch
    public var blocks: [NBlock] = []
    public var ops: [NOp] = []
    public var values: [NValue] = []
    /// Entry block (always 0 after lifting).
    public var entry: NBlockID = 0

    // Filled by passes; lowering and the emitter use them when present.
    /// Value → variable it belongs to (ABI / variable passes).
    public var variableOf: [NValueID: Int32] = [:]
    public var variables: [NVariable] = []
    /// Parameters in order (indices into `variables`).
    public var parameters: [Int32] = []
    /// Return type size in bytes; 0 = void / unknown.
    public var returnSize: Int32 = 0
    /// CALL/CALLIND op → arguments and result.
    public var calls: [NOpID: NCall] = [:]
    /// RETURN op → returned value.
    public var returns: [NOpID: NValueID] = [:]
    public var warnings: [String] = []
    /// Block → jump table that ends it as a `switch` (`SwitchPass`).
    public var switches: [NBlockID: NSwitch] = [:]
    /// Block ending in a BRANCHIND that is a trap or a tail call (`SwitchPass`).
    public var indirectJumps: [NBlockID: NIndirectKind] = [:]
    /// Read-only program memory (jump tables); set by the backend.
    public var memory: (any NMemory)?
    /// Set by `SSAPass`: register/temp values are SSA versions (`version`/`def` valid), CALL and
    /// RETURN ops carry the argument / return registers they read as extra inputs, and INDIRECT
    /// ops after each call mark clobbered registers. `CoalescePass` keeps it set but resets names.
    public var isSSA = false

    /// Interning table for pre-SSA values.
    private var interned: [Varnode: NValueID] = [:]

    public init(address: Address, name: String, arch: NArch) {
        self.address = address
        self.name = name
        self.arch = arch
    }

    /// The value for a varnode (one per varnode before SSA).
    public mutating func value(_ v: Varnode) -> NValueID {
        if let id = interned[v] { return id }
        let id = NValueID(values.count)
        values.append(NValue(loc: v, kind: arch.kind(of: v)))
        interned[v] = id
        return id
    }

    /// A fresh value not shared with any other def (SSA versions, pass-made temps).
    public mutating func newValue(_ v: Varnode, version: Int32 = -1, def: NOpID = -1) -> NValueID {
        var nv = NValue(loc: v, kind: arch.kind(of: v))
        nv.version = version
        nv.def = def
        values.append(nv)
        return NValueID(values.count - 1)
    }

    public mutating func constant(_ c: UInt64, size: Int32) -> NValueID {
        value(Varnode(space: arch.constSpace, offset: c, size: size))
    }

    @discardableResult
    public mutating func appendOp(_ op: NOp) -> NOpID {
        ops.append(op)
        let id = NOpID(ops.count - 1)
        blocks[Int(op.block)].ops.append(id)
        return id
    }

    public subscript(_ v: NValueID) -> NValue { values[Int(v)] }

    /// Live ops of a block in order.
    public func liveOps(_ b: NBlockID) -> some Sequence<NOpID> {
        blocks[Int(b)].ops.lazy.filter { !self.ops[Int($0)].dead }
    }

    public var instructionCount: Int { Set(ops.lazy.map(\.address)).count }
}
