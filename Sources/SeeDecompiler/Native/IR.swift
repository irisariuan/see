public import SeeCore
public import SeeSleigh

// Native decompiler IR: flat arrays addressed by Int32 ids. No class graphs, no strings until
// the emitter. Passes take `inout NFunction` and keep no state of their own, so any number of
// functions can be decompiled concurrently without locks.

public typealias NValueID = Int32
public typealias NOpID = Int32
public typealias NBlockID = Int32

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

/// What the backend knows about a direct callee's register arguments. Objective-C selector
/// stubs read the receiver (slot 0) and one argument per colon (slots 2…), but not the selector
/// register (slot 1), which the stub loads itself. `ABIPass` passes at least `argumentCount`
/// arguments, so a value an earlier call left in an argument register (the receiver of a
/// chained message send) still flows into the call; an unread slot nothing defined is passed
/// as a 0 placeholder rather than as a read of the register.
public struct NKnownCallee: Sendable, Hashable {
    public var argumentCount: Int
    /// Argument slots the callee does not read.
    public var unreadSlots: UInt32
    public init(argumentCount: Int, unreadSlots: UInt32 = 0) {
        self.argumentCount = argumentCount
        self.unreadSlots = unreadSlots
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
    /// Direct callees whose register arguments are known (set by the backend; see `NKnownCallee`).
    public var knownCallees: [Address: NKnownCallee] = [:]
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
    /// What the deobfuscation passes changed (nil when none ran).
    public var deobfuscation: DeobfuscationReport?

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
