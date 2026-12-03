public import SeeCore
public import SeeSleigh
public import SeeAnalysis

/// Where the native decompiler gets machine instructions and their p-code. SLEIGH is the only
/// implementation today; a native Swift decoder (e.g. AArch64) can conform later without any
/// pass changing.
public protocol NInstructionSource {
    var arch: NArch { get }
    /// Decode one instruction with p-code. nil = unmapped or undecodable.
    func instruction(at address: Address) -> Instruction?
    func registerName(_ v: Varnode) -> String?
    /// Name of a CALLOTHER user op.
    func userOpName(_ index: UInt64) -> String?
}

/// `NInstructionSource` over a borrowed SLEIGH engine (valid only while the engine is borrowed).
public struct SleighInstructionSource: NInstructionSource {
    public let engine: SleighEngine
    public let arch: NArch
    /// Move each instruction's unique-space temps into one of `tempBanks` banks chosen by
    /// address (0 = keep SLEIGH's offsets). SLEIGH reuses a constructor's temps in every
    /// instruction, so a temp can be clobbered by the next instruction of the same kind; banked
    /// temps match the native AArch64 lifter's layout, which keeps the two sources interchangeable.
    public var tempBanks: UInt64

    public init(engine: SleighEngine, tempBanks: UInt64 = 0) {
        self.engine = engine
        self.tempBanks = tempBanks
        let constSpace = engine.spaces.first { $0.kind == .constant }!.index   // every SLEIGH language has these
        let reg = engine.spaces.first { $0.name == "register" }!.index
        let temp = engine.spaces.first { $0.name == "unique" }!.index
        var a = NArch(languageID: engine.languageID, pointerSize: engine.pointerSize, constSpace: constSpace,
                      registerSpace: reg, tempSpace: temp, ramSpace: engine.codeSpace)
        a.stackPointer = engine.stackPointerVarnode
        a.returnAddress = engine.returnAddressVarnode
        for s in engine.spaces { a.spaceIDs[engine.spaceID(s.index)] = s.index }
        if let sp = a.stackPointer, let n = engine.registerName(sp) { a.registerNames[sp] = n }
        arch = a
    }

    public func instruction(at address: Address) -> Instruction? {
        guard var insn = engine.decode(at: address, text: false, pcode: true) else { return nil }
        if tempBanks > 0 {
            let shift = Self.bankedTempBase &+ (((address >> 2) % tempBanks) << 24)
            let temp = arch.tempSpace
            @inline(__always) func move(_ v: inout Varnode) {
                if v.space == temp, v.offset < 1 << 24 { v.offset &+= shift }
            }
            for i in insn.pcode.indices {
                if var o = insn.pcode[i].output, o.space == temp { move(&o); insn.pcode[i].output = o }
                if insn.pcode[i].inputs.contains(where: { $0.space == temp }) {
                    for j in insn.pcode[i].inputs.indices { move(&insn.pcode[i].inputs[j]) }
                }
            }
        }
        return insn
    }

    /// Base of banked SLEIGH temps (bank `b` covers `base + b << 24`, SLEIGH offsets < 1 << 24);
    /// clear of the native lifter's temps and of passes' `freshTemp` range.
    public static let bankedTempBase: UInt64 = 0x4000_0000

    public func registerName(_ v: Varnode) -> String? { engine.registerName(v) }
    public func userOpName(_ index: UInt64) -> String? { engine.userOpName(index) }
}

/// Builds an `NFunction` from analysis blocks and instruction p-code.
public enum NLifter {
    /// CALLOTHER index of the `__exception_thrown()` intrinsic exception edges branch on.
    public static let exceptionUserOp: UInt64 = 0x00ee_0001

    /// Splits blocks after each exception-edge site, so the site ends its block and the edge
    /// can be the block's conditional branch.
    static func split(_ blocks: [BasicBlock], after sites: Set<Address>) -> [BasicBlock] {
        guard !sites.isEmpty else { return blocks }
        var out: [BasicBlock] = []
        for b in blocks {
            var cur = b.start, start = b.start
            var lens: [UInt8] = []
            for (k, l) in b.lengths.enumerated() {
                lens.append(l)
                let a = cur
                cur &+= UInt64(l)
                if sites.contains(a), k < b.lengths.count - 1 {
                    out.append(BasicBlock(start: start, lengths: lens, successors: [cur]))
                    start = cur
                    lens = []
                }
            }
            out.append(BasicBlock(start: start, lengths: lens, successors: b.successors))
        }
        return out
    }

    /// `exceptionEdges`: instruction → handler blocks (docs/exceptions.md). Each site ends its
    /// block with `if (__exception_thrown()) goto handler;`, so landing pads and `__except`
    /// bodies are reached code of the function.
    public static func lift(_ info: FunctionInfo, name: String, source: some NInstructionSource,
                            exceptionEdges: [Address: [Address]] = [:]) -> NFunction {
        var f = NFunction(address: info.address, name: name, arch: source.arch)
        let blocks = split(info.blocks, after: Set(exceptionEdges.keys))
        // Entry block first, then address order (stable listing order for the flat structurer).
        let sorted = blocks.sorted { a, b in
            if (a.start == info.address) != (b.start == info.address) { return a.start == info.address }
            return a.start < b.start
        }
        var index: [Address: NBlockID] = [:]
        // Blocks made for conditional tail calls, and (block, tail-call block) edges.
        var tailCalls: [NBlockID] = []
        var exits: [(NBlockID, NBlockID)] = []
        for (i, b) in sorted.enumerated() {
            f.blocks.append(NBlock(start: b.start, end: b.end))
            index[b.start] = NBlockID(i)
        }
        for (i, b) in sorted.enumerated() {
            let bid = NBlockID(i)
            for addr in b.instructionAddresses {
                guard let insn = source.instruction(at: addr) else {
                    f.warnings.append("cannot decode instruction at \(addr.hex)")
                    break
                }
                var pcode = insn.pcode
                let ft = addr &+ UInt64(insn.length)
                if f.arch.isX86, let zero = NX86Pcode.zeroIdiom(pcode, arch: f.arch) { pcode = zero }
                if NPredication.hasInternalBranch(pcode, fallthrough: ft, constSpace: f.arch.constSpace) {
                    if f.arch.isX86, let straight = NX86Pcode.rewrite(pcode, address: addr, fallthrough: ft, arch: f.arch) {
                        // rep movs/stos, cmpxchg, bsf/bsr as intrinsics.
                        pcode = straight
                        for op in straight where op.opcode == .callother {
                            let id = op.inputs[0].offset
                            if let n = NX86Pcode.userOpNames[id] { f.arch.userOps[id] = n }
                        }
                    } else if let flat = NPredication.flatten(pcode, fallthrough: ft, constSpace: f.arch.constSpace,
                                                       tempSpace: f.arch.tempSpace) {
                        pcode = flat
                    } else {
                        f.warnings.append("p-code relative branch at \(addr.hex) is not structured")
                    }
                }
                for op in pcode {
                    // A conditional branch out of the function is a conditional tail call: branch
                    // to a block of its own that calls the target and returns.
                    if op.opcode == .cbranch, let dst = op.inputs.first, dst.space == f.arch.ramSpace, index[dst.offset] == nil {
                        let t = NBlockID(f.blocks.count)
                        f.blocks.append(NBlock(start: dst.offset, end: dst.offset))
                        index[dst.offset] = t
                        tailCalls.append(t)
                    }
                    if op.opcode == .cbranch, let dst = op.inputs.first, dst.space == f.arch.ramSpace,
                       let t = index[dst.offset], tailCalls.contains(t) {
                        exits.append((bid, t))
                    }
                    // A branch out of the function is a tail call: lift it as CALL + RETURN so
                    // the ABI pass recovers its arguments and return value like any other call.
                    if op.opcode == .branch, let dst = op.inputs.first, dst.space == f.arch.ramSpace,
                       index[dst.offset].map({ tailCalls.contains($0) }) ?? true {
                        let target = f.value(dst)
                        f.appendOp(NOp(opcode: .call, output: -1, inputs: [target], address: addr, block: bid))
                        let ra = f.arch.returnAddress.map { f.value($0) } ?? target
                        f.appendOp(NOp(opcode: .return, output: -1, inputs: [ra], address: addr, block: bid))
                        continue
                    }
                    var ins: [NValueID] = []
                    ins.reserveCapacity(op.inputs.count)
                    for v in op.inputs {
                        ins.append(f.value(v))
                        if v.space == f.arch.registerSpace, f.arch.registerNames[v] == nil {
                            f.arch.registerNames[v] = source.registerName(v)
                        }
                    }
                    var out: NValueID = -1
                    if let o = op.output {
                        out = f.value(o)
                        if o.space == f.arch.registerSpace, f.arch.registerNames[o] == nil {
                            f.arch.registerNames[o] = source.registerName(o)
                        }
                    }
                    if op.opcode == .callother, let first = op.inputs.first, f.arch.userOps[first.offset] == nil {
                        f.arch.userOps[first.offset] = source.userOpName(first.offset)
                    }
                    f.appendOp(NOp(opcode: op.opcode, output: out, inputs: ins, address: addr, block: bid))
                }
                // Exception edge: the site is the block's last instruction and falls through.
                if let handlers = exceptionEdges[addr], addr &+ UInt64(insn.length) == b.end, insn.hasFallthrough,
                   !pcode.contains(where: { [.branch, .cbranch, .branchind, .return].contains($0.opcode) }) {
                    for h in handlers {
                        guard let t = index[h] else { continue }
                        f.arch.userOps[exceptionUserOp] = "__exception_thrown"
                        let cond = f.value(Varnode(space: f.arch.tempSpace, offset: 0x3e00_0000 &+ UInt64(f.ops.count) &* 0x10, size: 1))
                        let id = f.value(Varnode(space: f.arch.constSpace, offset: exceptionUserOp, size: 4))
                        f.appendOp(NOp(opcode: .callother, output: cond, inputs: [id], address: addr, block: bid))
                        let dst = f.value(Varnode(space: f.arch.ramSpace, offset: h, size: Int32(f.arch.pointerSize)))
                        f.appendOp(NOp(opcode: .cbranch, output: -1, inputs: [dst, cond], address: addr, block: bid))
                        if !f.blocks[i].succs.contains(t) { f.blocks[i].succs.append(t) }
                        if !f.blocks[Int(t)].preds.contains(bid) { f.blocks[Int(t)].preds.append(bid) }
                        break // one conditional branch per block
                    }
                }
            }
            for s in b.successors {
                guard let t = index[s] else { continue }
                if !f.blocks[i].succs.contains(t) { f.blocks[i].succs.append(t) }
                if !f.blocks[Int(t)].preds.contains(bid) { f.blocks[Int(t)].preds.append(bid) }
                if s == b.end { f.blocks[i].fallthroughBlock = t }
            }
        }
        for (from, t) in exits {
            if !f.blocks[Int(from)].succs.contains(t) { f.blocks[Int(from)].succs.append(t) }
            if !f.blocks[Int(t)].preds.contains(from) { f.blocks[Int(t)].preds.append(from) }
        }
        for t in tailCalls {
            let addr = f.blocks[Int(t)].start
            let target = f.value(Varnode(space: f.arch.ramSpace, offset: addr, size: Int32(f.arch.pointerSize)))
            // Attributed to the branch, so the call is listed with the instruction that makes it.
            let at = exits.first { $0.1 == t }.map { f.blocks[Int($0.0)].end } ?? addr
            let from = exits.first { $0.1 == t }.flatMap { e in f.blocks[Int(e.0)].ops.last.map { f.ops[Int($0)].address } } ?? at
            f.appendOp(NOp(opcode: .call, output: -1, inputs: [target], address: from, block: t))
            let ra = f.arch.returnAddress.map { f.value($0) } ?? target
            f.appendOp(NOp(opcode: .return, output: -1, inputs: [ra], address: from, block: t))
        }
        return f
    }
}

/// Tries `primary` first and falls back to `fallback` per instruction (e.g. native AArch64 with
/// SLEIGH for whatever the native decoder does not cover). Both must describe the same language.
public struct FallbackInstructionSource<Primary: NInstructionSource, Fallback: NInstructionSource>: NInstructionSource {
    public let primary: Primary
    public let fallback: Fallback
    public let arch: NArch

    public init(primary: Primary, fallback: Fallback) {
        self.primary = primary
        self.fallback = fallback
        var a = primary.arch
        // LOAD/STORE space ids differ per source; accept both.
        a.spaceIDs.merge(fallback.arch.spaceIDs) { p, _ in p }
        a.registerNames.merge(fallback.arch.registerNames) { p, _ in p }
        arch = a
    }

    public func instruction(at address: Address) -> Instruction? {
        primary.instruction(at: address) ?? fallback.instruction(at: address)
    }
    public func registerName(_ v: Varnode) -> String? { primary.registerName(v) ?? fallback.registerName(v) }
    public func userOpName(_ index: UInt64) -> String? { primary.userOpName(index) ?? fallback.userOpName(index) }
}
