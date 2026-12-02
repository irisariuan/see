import Foundation
@testable import SeeCore
@testable import SeeSleigh
@testable import SeeDecompiler

/// Hand-built native IR for unit tests: blocks, edges and ops over a fake AArch64-like (or
/// x86-like) register file, so a pass can be driven without a binary.
///
/// Spaces: 0 constant, 2 unique (temps), 3 ram, 4 register. GPR n is `0x4000 + 8n` (AArch64
/// layout, `x<n>` / `w<n>`), sp is register offset 8.
struct NIRBuilder {
    static let constSpace: Int32 = 0
    static let tempSpace: Int32 = 2
    static let ramSpace: Int32 = 3
    static let regSpace: Int32 = 4

    var f: NFunction
    private var nextAddress: Address

    /// An AArch64 target (has a calling convention, SSA runs).
    static var arm: NArch {
        var a = NArch(languageID: "AARCH64:LE:64:AppleSilicon", pointerSize: 8, constSpace: constSpace,
                      registerSpace: regSpace, tempSpace: tempSpace, ramSpace: ramSpace)
        let sp = Varnode(space: regSpace, offset: 8, size: 8)
        a.stackPointer = sp
        a.registerNames[sp] = "sp"
        for n in 0...30 {
            a.registerNames[Varnode(space: regSpace, offset: 0x4000 + UInt64(n) * 8, size: 8)] = "x\(n)"
            a.registerNames[Varnode(space: regSpace, offset: 0x4000 + UInt64(n) * 8, size: 4)] = "w\(n)"
        }
        return a
    }

    /// A target without a calling convention (no ABI, no SSA).
    static var plain: NArch {
        NArch(languageID: "test", pointerSize: 8, constSpace: constSpace, registerSpace: regSpace, tempSpace: tempSpace, ramSpace: ramSpace)
    }

    /// `blocks` blocks at 0x1000, 0x1100, …; block i spans 0x100 bytes.
    init(arch: NArch = NIRBuilder.arm, blocks: Int = 1, address: Address = 0x1000) {
        f = NFunction(address: address, name: "f", arch: arch)
        for i in 0..<blocks {
            let s = address + UInt64(i) * 0x100
            f.blocks.append(NBlock(start: s, end: s + 0x100))
        }
        nextAddress = address
    }

    static func blockStart(_ b: Int, base: Address = 0x1000) -> Address { base + UInt64(b) * 0x100 }

    // MARK: Varnodes

    static func x(_ n: Int, _ size: Int32 = 8) -> Varnode { Varnode(space: regSpace, offset: 0x4000 + UInt64(n) * 8, size: size) }
    static var sp: Varnode { Varnode(space: regSpace, offset: 8, size: 8) }
    static func t(_ off: UInt64, _ size: Int32 = 8) -> Varnode { Varnode(space: tempSpace, offset: off, size: size) }
    static func k(_ v: UInt64, _ size: Int32 = 8) -> Varnode { Varnode(space: constSpace, offset: v, size: size) }
    static func ram(_ a: UInt64, _ size: Int32 = 8) -> Varnode { Varnode(space: ramSpace, offset: a, size: size) }
    /// LOAD/STORE space-id operand.
    static var ramID: Varnode { k(UInt64(ramSpace), 8) }
    /// Block address as a branch destination.
    static func dest(_ b: Int, base: Address = 0x1000) -> Varnode { Varnode(space: ramSpace, offset: blockStart(b, base: base), size: 8) }

    // MARK: Graph

    /// `a → b`; `fall` marks it as the fall-through edge.
    mutating func edge(_ a: Int, _ b: Int, fall: Bool = false) {
        if !f.blocks[a].succs.contains(NBlockID(b)) { f.blocks[a].succs.append(NBlockID(b)) }
        if !f.blocks[b].preds.contains(NBlockID(a)) { f.blocks[b].preds.append(NBlockID(a)) }
        if fall { f.blocks[a].fallthroughBlock = NBlockID(b) }
    }

    // MARK: Ops

    /// Appends an op to block `b`. `at` nil = a new instruction address.
    @discardableResult
    mutating func op(_ b: Int, _ opc: PcodeOpcode, _ out: Varnode?, _ ins: [Varnode], at: Address? = nil) -> NOpID {
        let a: Address
        if let at { a = at } else { a = nextAddress; nextAddress += 4 }
        let inputs = ins.map { f.value($0) }
        let o = out.map { f.value($0) } ?? -1
        return f.appendOp(NOp(opcode: opc, output: o, inputs: inputs, address: a, block: NBlockID(b)))
    }

    /// The next fresh instruction address (for several ops in one instruction).
    mutating func address() -> Address {
        defer { nextAddress += 4 }
        return nextAddress
    }

    func value(_ v: Varnode) -> NValueID? { f.values.firstIndex { $0.loc == v && $0.version < 0 }.map(NValueID.init) }

    // MARK: SSA form (values built by hand)

    /// A new SSA version of `loc` (`def` is set when it becomes an op's output).
    mutating func ver(_ loc: Varnode, _ version: Int32) -> NValueID { f.newValue(loc, version: version) }
    mutating func cst(_ k: UInt64, _ size: Int32 = 8) -> NValueID { f.constant(k, size: size) }
    mutating func val(_ loc: Varnode) -> NValueID { f.value(loc) }

    /// Appends an op over value ids; its output's `def` points at it.
    @discardableResult
    mutating func ssa(_ b: Int, _ opc: PcodeOpcode, _ out: NValueID, _ ins: [NValueID], at: Address? = nil) -> NOpID {
        let a: Address
        if let at { a = at } else { a = nextAddress; nextAddress += 4 }
        let id = f.appendOp(NOp(opcode: opc, output: out, inputs: ins, address: a, block: NBlockID(b)))
        if out >= 0 { f.values[Int(out)].def = id }
        return id
    }
}

/// A fixed instruction source for lifter tests.
struct FakeInstructionSource: NInstructionSource {
    var arch: NArch
    var instructions: [Address: Instruction]
    var names: [Varnode: String] = [:]
    var userOps: [UInt64: String] = [:]
    func instruction(at address: Address) -> Instruction? { instructions[address] }
    func registerName(_ v: Varnode) -> String? { names[v] }
    func userOpName(_ index: UInt64) -> String? { userOps[index] }

    static func insn(_ a: Address, _ pcode: [PcodeOp], length: Int = 4, flow: FlowKind = .fallthrough, target: Address? = nil) -> Instruction {
        Instruction(address: a, length: length, mnemonic: "op", operands: "", flow: flow, target: target,
                    hasFallthrough: flow != .jump && flow != .return && flow != .indirectJump, pcode: pcode, unimplemented: false)
    }
}

/// Read-only memory from a dictionary of little-endian bytes; `code` addresses are executable.
struct FakeMemory: NMemory {
    var bytes: [Address: UInt8] = [:]
    var code: Set<Address> = []
    var codeRange: Range<Address>? = nil

    func read(_ address: Address, size: Int) -> UInt64? {
        var v: UInt64 = 0
        for i in stride(from: size - 1, through: 0, by: -1) {
            guard let b = bytes[address + UInt64(i)] else { return nil }
            v = v << 8 | UInt64(b)
        }
        return v
    }

    func isCode(_ address: Address) -> Bool { code.contains(address) || (codeRange?.contains(address) ?? false) }

    mutating func write(_ address: Address, _ value: UInt64, size: Int) {
        for i in 0..<size { bytes[address + UInt64(i)] = UInt8(truncatingIfNeeded: value >> (UInt64(i) * 8)) }
    }
}
