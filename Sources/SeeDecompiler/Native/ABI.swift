public import SeeCore
public import SeeSleigh

// Calling conventions, call sites, parameters and return values for the native decompiler.
//
// Everything here is keyed by general-purpose register *number* (hardware encoding), computed
// from a varnode's register-space offset with a little arithmetic — no strings, no dictionaries
// of names. Register sets are `UInt64` bit masks over those numbers.

/// A hand-written calling convention (integer/pointer part).
public struct NCallingConvention: Sendable, Hashable {
    public enum Kind: UInt8, Sendable, Hashable { case aapcs64Apple, sysV64, win64 }

    public var kind: Kind
    public var registerSpace: Int32
    public var stackPointer: Varnode
    /// Integer/pointer argument registers in ABI order (GPR numbers).
    public var argRegisters: [Int] { didSet { argSlotTable = Self.slotTable(argRegisters) } }
    /// Packed GPR → argument slot table (4 bits per GPR).
    private var argSlotTable: UInt128
    public var returnRegister: Int
    /// Register a call writes its return address to (AArch64 x30), -1 when the call pushes it.
    public var linkRegister: Int
    public var framePointer: Int
    /// Registers a call may clobber.
    public var callerSaved: UInt64
    /// Registers a callee must preserve (their prologue spills are hidden).
    public var calleeSaved: UInt64
    /// Entry-SP offset of the first incoming stack argument.
    public var stackArgStart: Int64
    /// Bytes a CALL instruction pushes and the callee pops (x86 return address).
    public var callPush: Int64

    public init(kind: Kind, registerSpace: Int32, stackPointer: Varnode, argRegisters: [Int], returnRegister: Int,
                linkRegister: Int, framePointer: Int, callerSaved: UInt64, calleeSaved: UInt64,
                stackArgStart: Int64, callPush: Int64) {
        self.kind = kind
        self.registerSpace = registerSpace
        self.stackPointer = stackPointer
        self.argRegisters = argRegisters
        self.argSlotTable = Self.slotTable(argRegisters)
        self.returnRegister = returnRegister
        self.linkRegister = linkRegister
        self.framePointer = framePointer
        self.callerSaved = callerSaved
        self.calleeSaved = calleeSaved
        self.stackArgStart = stackArgStart
        self.callPush = callPush
    }

    static func mask(_ regs: [Int]) -> UInt64 { regs.reduce(0) { $0 | (1 << UInt64($1)) } }

    /// The convention for a target, or nil when it has none here (32-bit targets, other ISAs).
    public static func `for`(_ arch: NArch) -> NCallingConvention? {
        guard let sp = arch.stackPointer, arch.pointerSize == 8 else { return nil }
        if arch.isAArch64 {
            return NCallingConvention(
                kind: .aapcs64Apple, registerSpace: arch.registerSpace, stackPointer: sp,
                argRegisters: Array(0...7), returnRegister: 0, linkRegister: 30, framePointer: 29,
                callerSaved: mask(Array(0...18) + [30]), calleeSaved: mask(Array(19...29)),
                stackArgStart: 0, callPush: 0)
        }
        if arch.isX86 {
            // GPR numbers: RAX 0, RCX 1, RDX 2, RBX 3, RSP 4, RBP 5, RSI 6, RDI 7, R8..R15 8..15.
            if arch.languageID.lowercased().contains("windows") {
                return NCallingConvention(
                    kind: .win64, registerSpace: arch.registerSpace, stackPointer: sp,
                    argRegisters: [1, 2, 8, 9], returnRegister: 0, linkRegister: -1, framePointer: 5,
                    callerSaved: mask([0, 1, 2, 8, 9, 10, 11]), calleeSaved: mask([3, 5, 6, 7, 12, 13, 14, 15]),
                    stackArgStart: 0x28, callPush: 8)
            }
            return NCallingConvention(
                kind: .sysV64, registerSpace: arch.registerSpace, stackPointer: sp,
                argRegisters: [7, 6, 2, 1, 8, 9], returnRegister: 0, linkRegister: -1, framePointer: 5,
                callerSaved: mask([0, 1, 2, 6, 7, 8, 9, 10, 11]), calleeSaved: mask([3, 5, 12, 13, 14, 15]),
                stackArgStart: 8, callPush: 8)
        }
        return nil
    }

    /// GPR number of a register varnode (any width/sub-register), or -1.
    @inline(__always)
    public func gpr(_ v: Varnode) -> Int {
        guard v.space == registerSpace else { return -1 }
        switch kind {
        case .aapcs64Apple:
            return v.offset >= 0x4000 && v.offset < 0x40F8 ? Int((v.offset - 0x4000) >> 3) : -1
        case .sysV64, .win64:
            if v.offset < 0x40 { return Int(v.offset >> 3) }
            if v.offset >= 0x80 && v.offset < 0xC0 { return Int((v.offset - 0x80) >> 3) + 8 }
            return -1
        }
    }

    /// Full-width varnode of GPR `n`.
    public func gprVarnode(_ n: Int) -> Varnode {
        switch kind {
        case .aapcs64Apple: Varnode(space: registerSpace, offset: 0x4000 + UInt64(n) * 8, size: 8)
        case .sysV64, .win64: Varnode(space: registerSpace, offset: n < 8 ? UInt64(n) * 8 : 0x80 + UInt64(n - 8) * 8, size: 8)
        }
    }

    @inline(__always)
    public func isStackPointer(_ v: Varnode) -> Bool { NCallingConvention.overlaps(v, stackPointer) }

    @inline(__always)
    public static func overlaps(_ a: Varnode, _ b: Varnode) -> Bool {
        a.space == b.space && a.offset < b.offset &+ UInt64(b.size) && b.offset < a.offset &+ UInt64(a.size)
    }

    /// Index of GPR `n` in the argument list, or -1 (table lookup: 4 bits per GPR, 0xF = none).
    @inline(__always)
    public func argIndex(_ n: Int) -> Int {
        guard n >= 0, n < 32 else { return -1 }
        let i = Int((argSlotTable >> UInt128(n * 4)) & 0xF)
        return i == 0xF ? -1 : i
    }

    static func slotTable(_ regs: [Int]) -> UInt128 {
        var t = UInt128.max
        for (i, r) in regs.enumerated() {
            t &= ~(UInt128(0xF) << UInt128(r * 4))
            t |= UInt128(i) << UInt128(r * 4)
        }
        return t
    }
}

/// Recovers call arguments and results, parameters and the return value.
///
/// Runs after `StackFramePass` (stack slots are already variables) and works on pre-SSA IR as
/// well as SSA IR: it only reasons about definitions inside a block and about which argument
/// registers may hold their entry value, which needs one bit per register per block.
public struct ABIPass: NativePass {
    public let name = "abi"
    public init() {}

    public func run(_ f: inout NFunction) {
        guard let cc = NCallingConvention.for(f.arch) else { return }
        let n = f.blocks.count
        guard n > 0 else { return }
        var live: [[NOpID]] = f.blocks.map { b in b.ops.filter { !f.ops[Int($0)].dead } }

        // 1. Return-address writes next to calls are noise (`x30 = pc + 4`).
        if cc.linkRegister >= 0 {
            for b in 0..<n {
                let ids = live[b]
                var callAt = Set<Address>()
                for id in ids where f.ops[Int(id)].opcode == .call || f.ops[Int(id)].opcode == .callind {
                    callAt.insert(f.ops[Int(id)].address)
                }
                guard !callAt.isEmpty else { continue }
                var changed = false
                for id in ids {
                    let op = f.ops[Int(id)]
                    if op.output >= 0, callAt.contains(op.address), cc.gpr(f[op.output].loc) == cc.linkRegister {
                        f.ops[Int(id)].dead = true
                        changed = true
                    }
                }
                if changed { live[b] = live[b].filter { !f.ops[Int($0)].dead } }
            }
        }

        // 2. Call arguments: argument registers defined in the block since the previous call,
        //    plus any lower argument registers (no gaps).
        var callSites: [(block: Int, index: Int)] = []
        let argIn = argumentsDefinedAtEntry(f, live, cc)
        // x86 keeps few values in argument registers across instructions, so a register that
        // was consumed (read by an instruction with an effect other than flags) before the call
        // is a scratch value, not an argument, unless a higher argument is passed.
        let scratchAware = cc.linkRegister < 0
        let effectful = scratchAware ? effectfulInstructions(f, live) : []
        let unreadIn = scratchAware ? argumentsUnreadAtEntry(f, live, cc, effectful) : []
        for b in 0..<n {
            let ids = live[b]
            var firstCall = true
            for (k, id) in ids.enumerated() {
                let opc = f.ops[Int(id)].opcode
                guard opc == .call || opc == .callind else { continue }
                callSites.append((b, k))
                var defs = [Int](repeating: -1, count: cc.argRegisters.count)
                var maxSlot = -1
                var j = k - 1
                while j >= 0 {
                    let op = f.ops[Int(ids[j])]
                    if op.opcode == .call || op.opcode == .callind { break }
                    if op.output >= 0 {
                        let slot = cc.argIndex(cc.gpr(f[op.output].loc))
                        if slot >= 0, defs[slot] < 0 {
                            defs[slot] = j
                            maxSlot = max(maxSlot, slot)
                        }
                    }
                    j -= 1
                }
                var unread: UInt32 = 0
                if opc == .call, let known = f.knownCallees[f[f.ops[Int(id)].inputs[0]].loc.offset] {
                    maxSlot = max(maxSlot, min(known.argumentCount, cc.argRegisters.count) - 1)
                    unread = known.unreadSlots
                }
                if scratchAware {
                    // Highest slot whose value reaches the call unconsumed.
                    var strong = -1
                    for slot in 0..<cc.argRegisters.count where defs[slot] >= 0 {
                        if !consumed(f, ids, from: defs[slot], to: k, gpr: cc.argRegisters[slot], cc, effectful) { strong = max(strong, slot) }
                    }
                    if firstCall {
                        for slot in 0..<cc.argRegisters.count
                        where defs[slot] < 0 && argIn[b] & unreadIn[b] & (1 << UInt32(slot)) != 0
                            && !consumed(f, ids, from: -1, to: k, gpr: cc.argRegisters[slot], cc, effectful) {
                            strong = max(strong, slot)
                        }
                    }
                    maxSlot = strong
                    firstCall = false
                }
                if firstCall {
                    // Argument registers set by an instruction on every path since the last call.
                    for slot in 0..<cc.argRegisters.count where argIn[b] & (1 << UInt32(slot)) != 0 {
                        maxSlot = max(maxSlot, slot)
                    }
                    firstCall = false
                }
                var args: [NValueID] = []
                if maxSlot >= 0 {
                    for slot in 0...maxSlot {
                        if defs[slot] >= 0 {
                            let d = ids[defs[slot]]
                            args.append(f.ops[Int(d)].output)
                            if canFoldIntoCall(f, ids, def: defs[slot], call: k, cc: cc) { f.ops[Int(d)].fold = true }
                        } else if unread & (1 << UInt32(slot)) != 0 {
                            args.append(f.constant(0, size: Int32(f.arch.pointerSize)))
                        } else {
                            args.append(f.value(cc.gprVarnode(cc.argRegisters[slot])))
                        }
                    }
                }
                f.calls[id] = NCall(args: args)
            }
        }

        // 3. Return value: the return register is written on every path to every RETURN, by
        //    an instruction on at least one (a call alone may be a void call).
        let retState = returnRegisterStates(f, live, cc)
        var returnOps: [(block: Int, id: NOpID, state: UInt8)] = []
        for b in 0..<n {
            var s = retState[b]
            for id in live[b] {
                let op = f.ops[Int(id)]
                if op.opcode == .return { returnOps.append((b, id, s)) }
                s = Self.retTransfer(op, s, f, cc)
            }
        }
        let returnsValue = !returnOps.isEmpty && returnOps.allSatisfy { $0.state >= 1 } && returnOps.contains { $0.state == 2 }
        if returnsValue {
            var narrow = true
            for r in returnOps {
                let ids = live[r.block]
                var value: NValueID = -1
                if let k = ids.firstIndex(of: r.id) {
                    var j = k - 1
                    while j >= 0 {
                        let op = f.ops[Int(ids[j])]
                        if op.opcode == .call || op.opcode == .callind { break }
                        if op.output >= 0, cc.gpr(f[op.output].loc) == cc.returnRegister {
                            value = op.output
                            let narrowDef = (op.opcode == .intZext && f[op.inputs[0]].loc.size == 4)
                                || f[op.output].loc.size == 4
                            if !narrowDef { narrow = false }
                            break
                        }
                        j -= 1
                    }
                }
                if value < 0 {
                    narrow = false
                    value = f.value(cc.gprVarnode(cc.returnRegister))
                }
                f.returns[r.id] = value
            }
            f.returnSize = narrow ? 4 : Int32(f.arch.pointerSize)
        }

        // 4. Call results: the return register read after the call before being redefined.
        for site in callSites {
            let ids = live[site.block]
            let id = ids[site.index]
            var result: NValueID = -1
            var decided = false
            var j = site.index + 1
            while j < ids.count, !decided {
                let op = f.ops[Int(ids[j])]
                if let r = readOfReturnRegister(f, ids[j], cc, returnsValue: returnsValue) {
                    result = r
                    decided = true
                } else if op.opcode == .call || op.opcode == .callind {
                    decided = true
                } else if op.output >= 0, cc.gpr(f[op.output].loc) == cc.returnRegister {
                    decided = true
                }
                j += 1
            }
            if !decided {
                for s in f.blocks[site.block].succs {
                    var found = false
                    for sid in live[Int(s)] {
                        let op = f.ops[Int(sid)]
                        if let r = readOfReturnRegister(f, sid, cc, returnsValue: returnsValue) {
                            result = r
                            found = true
                            break
                        }
                        if op.opcode == .call || op.opcode == .callind { break }
                        if op.output >= 0, cc.gpr(f[op.output].loc) == cc.returnRegister { break }
                    }
                    if found { break }
                }
            }
            if result >= 0 { f.calls[id]?.result = result }
        }

        // 5. Register parameters: argument registers read where they may still hold their
        //    entry value. Reads that can only see the entry value become the parameter.
        recoverParameters(&f, live, cc)
    }

    /// Whether the definition at `ids[def]` can be printed inside the call at `ids[call]`.
    func canFoldIntoCall(_ f: NFunction, _ ids: [NOpID], def: Int, call: Int, cc: NCallingConvention) -> Bool {
        let d = f.ops[Int(ids[def])]
        guard !d.fold, d.output >= 0 else { return false }
        switch d.opcode {
        case .call, .callind, .callother, .store, .multiequal, .indirect: return false
        default: break
        }
        // Leaves of the expression the definition prints (folded temps expand inline).
        var leaves: [Varnode] = []
        var readsMemory = false
        func collect(_ opIndex: Int, depth: Int) -> Bool {
            guard depth < 8 else { return false }
            let op = f.ops[Int(ids[opIndex])]
            if op.opcode == .load { readsMemory = true }
            for (i, v) in op.inputs.enumerated() {
                if op.opcode == .load, i == 0 { continue }
                let val = f[v]
                if val.kind == .constant { continue }
                if val.kind == .temp, f.variableOf[v] == nil {
                    // Must be a folded temp defined earlier in the same instruction.
                    var k = opIndex - 1
                    var found = -1
                    while k >= 0 {
                        let o = f.ops[Int(ids[k])]
                        if o.address != op.address { break }
                        if o.output == v { found = k; break }
                        k -= 1
                    }
                    guard found >= 0, f.ops[Int(ids[found])].fold, collect(found, depth: depth + 1) else { return false }
                    continue
                }
                leaves.append(val.loc)
            }
            return true
        }
        guard collect(def, depth: 0) else { return false }
        let out = f[d.output].loc
        var j = def + 1
        while j < call {
            let op = f.ops[Int(ids[j])]
            if readsMemory, op.opcode == .store || op.opcode == .callother { return false }
            for v in op.inputs where NCallingConvention.overlaps(f[v].loc, out) { return false }
            if op.output >= 0 {
                let w = f[op.output].loc
                for l in leaves where NCallingConvention.overlaps(l, w) { return false }
            }
            j += 1
        }
        // The call must read the value exactly once (as an argument, not as its target).
        let c = f.ops[Int(ids[call])]
        if c.opcode == .callind, NCallingConvention.overlaps(f[c.inputs[0]].loc, out) { return false }
        return true
    }

    /// Instructions that write a register wider than a flag, or memory, or read memory (not
    /// register compares/tests, which often check an argument just before the call).
    func effectfulInstructions(_ f: NFunction, _ live: [[NOpID]]) -> Set<Address> {
        var out = Set<Address>()
        for ids in live {
            for id in ids {
                let op = f.ops[Int(id)]
                if op.opcode == .store || op.opcode == .load || op.opcode == .call || op.opcode == .callind || op.opcode == .return
                    || op.opcode == .branchind || op.opcode == .callother {
                    out.insert(op.address)
                } else if op.output >= 0, f[op.output].kind != .temp, f[op.output].loc.size > 1 {
                    out.insert(op.address)
                }
            }
        }
        return out
    }

    /// Whether GPR `gpr` is read by an effectful instruction after `ids[from]` (or the block
    /// start, `from` = -1) and before `ids[to]`, other than the defining instruction itself.
    func consumed(_ f: NFunction, _ ids: [NOpID], from: Int, to: Int, gpr: Int, _ cc: NCallingConvention, _ effectful: Set<Address>) -> Bool {
        let defAddr = from >= 0 ? f.ops[Int(ids[from])].address : nil
        var j = from + 1
        while j < to {
            let op = f.ops[Int(ids[j])]
            j += 1
            if op.address == defAddr || !effectful.contains(op.address) { continue }
            if op.inputs.contains(where: { cc.gpr(f[$0].loc) == gpr }) { return true }
        }
        return false
    }

    /// Argument slots whose last write (since the last call, on every path to each block's
    /// start) has not been consumed by an effectful instruction.
    func argumentsUnreadAtEntry(_ f: NFunction, _ live: [[NOpID]], _ cc: NCallingConvention, _ effectful: Set<Address>) -> [UInt32] {
        let n = f.blocks.count
        let all: UInt32 = (1 << UInt32(cc.argRegisters.count)) - 1
        var hasCall = [Bool](repeating: false, count: n)
        var lastW = [UInt32](repeating: 0, count: n)
        var lastR = [UInt32](repeating: 0, count: n)
        for b in 0..<n {
            var writeAddr = [Address?](repeating: nil, count: cc.argRegisters.count)
            for id in live[b] {
                let op = f.ops[Int(id)]
                if op.opcode == .call || op.opcode == .callind {
                    hasCall[b] = true; lastW[b] = 0; lastR[b] = 0
                    continue
                }
                if effectful.contains(op.address) {
                    for v in op.inputs {
                        let s = cc.argIndex(cc.gpr(f[v].loc))
                        guard s >= 0, writeAddr[s] != op.address else { continue }
                        lastR[b] |= 1 << UInt32(s); lastW[b] &= ~(1 << UInt32(s))
                    }
                }
                if op.output >= 0 {
                    let s = cc.argIndex(cc.gpr(f[op.output].loc))
                    if s >= 0 { lastW[b] |= 1 << UInt32(s); lastR[b] &= ~(1 << UInt32(s)); writeAddr[s] = op.address }
                }
            }
        }
        var out = [UInt32](repeating: all, count: n)
        var inMask = [UInt32](repeating: 0, count: n)
        var changed = true
        var rounds = 0
        while changed, rounds < 64 {
            changed = false
            rounds += 1
            for b in 0..<n {
                var m: UInt32 = 0
                if b != Int(f.entry), !f.blocks[b].preds.isEmpty {
                    m = all
                    for p in f.blocks[b].preds { m &= out[Int(p)] }
                }
                inMask[b] = m
                let o = hasCall[b] ? lastW[b] : (m & ~lastR[b]) | lastW[b]
                if out[b] != o { out[b] = o; changed = true }
            }
        }
        return inMask
    }

    /// Argument slots written by an instruction (not a call) on every path from the last call
    /// (or the entry) to each block's start.
    func argumentsDefinedAtEntry(_ f: NFunction, _ live: [[NOpID]], _ cc: NCallingConvention) -> [UInt32] {
        let n = f.blocks.count
        let all: UInt32 = (1 << UInt32(cc.argRegisters.count)) - 1
        // Per-block summary: whether it contains a call, and the slots written after the last one.
        var hasCall = [Bool](repeating: false, count: n)
        var gen = [UInt32](repeating: 0, count: n)
        for b in 0..<n {
            for id in live[b] {
                let op = f.ops[Int(id)]
                if op.opcode == .call || op.opcode == .callind { hasCall[b] = true; gen[b] = 0; continue }
                if op.output >= 0 {
                    let s = cc.argIndex(cc.gpr(f[op.output].loc))
                    if s >= 0 { gen[b] |= 1 << UInt32(s) }
                }
            }
        }
        var out = [UInt32](repeating: all, count: n)
        var inMask = [UInt32](repeating: 0, count: n)
        var changed = true
        var rounds = 0
        while changed, rounds < 64 {
            changed = false
            rounds += 1
            for b in 0..<n {
                var m: UInt32 = 0
                if b != Int(f.entry), !f.blocks[b].preds.isEmpty {
                    m = all
                    for p in f.blocks[b].preds { m &= out[Int(p)] }
                }
                inMask[b] = m
                let o = (hasCall[b] ? 0 : m) | gen[b]
                if out[b] != o { out[b] = o; changed = true }
            }
        }
        return inMask
    }

    /// 0 = return register not written, 1 = written by a call, 2 = written by an instruction.
    static func retTransfer(_ op: NOp, _ s: UInt8, _ f: NFunction, _ cc: NCallingConvention) -> UInt8 {
        if op.opcode == .call || op.opcode == .callind { return 1 }
        if op.output >= 0, cc.gpr(f[op.output].loc) == cc.returnRegister { return 2 }
        return s
    }

    func returnRegisterStates(_ f: NFunction, _ live: [[NOpID]], _ cc: NCallingConvention) -> [UInt8] {
        let n = f.blocks.count
        // Per-block summary: the state the block leaves behind, or 255 = passes its input through.
        var last = [UInt8](repeating: 255, count: n)
        for b in 0..<n {
            for id in live[b] {
                let s = Self.retTransfer(f.ops[Int(id)], 255, f, cc)
                if s != 255 { last[b] = s }
            }
        }
        var inState = [UInt8](repeating: 0, count: n)
        var outState = [UInt8](repeating: 0, count: n)
        var visited = [Bool](repeating: false, count: n)
        var changed = true
        var rounds = 0
        while changed, rounds < 64 {
            changed = false
            rounds += 1
            for b in 0..<n {
                var s: UInt8 = 0
                if b != Int(f.entry) {
                    var first = true
                    for p in f.blocks[b].preds where visited[Int(p)] {
                        s = first ? outState[Int(p)] : min(s, outState[Int(p)])
                        first = false
                    }
                }
                inState[b] = s
                let o = last[b] == 255 ? s : last[b]
                if !visited[b] || outState[b] != o { changed = true }
                visited[b] = true
                outState[b] = o
            }
        }
        return inState
    }

    /// The value of the return register `id` reads, if it does.
    func readOfReturnRegister(_ f: NFunction, _ id: NOpID, _ cc: NCallingConvention, returnsValue: Bool) -> NValueID? {
        let op = f.ops[Int(id)]
        if op.opcode == .return {
            return returnsValue ? f.returns[id] : nil
        }
        for v in op.inputs where cc.gpr(f[v].loc) == cc.returnRegister { return v }
        if op.opcode == .call || op.opcode == .callind, let c = f.calls[id] {
            for v in c.args where cc.gpr(f[v].loc) == cc.returnRegister { return v }
        }
        return nil
    }

    func recoverParameters(_ f: inout NFunction, _ live: [[NOpID]], _ cc: NCallingConvention) {
        let n = f.blocks.count
        let slots = cc.argRegisters.count
        let all: UInt32 = (1 << UInt32(slots)) - 1
        var callClobber: UInt32 = 0
        for (i, r) in cc.argRegisters.enumerated() where cc.callerSaved & (1 << UInt64(r)) != 0 { callClobber |= 1 << UInt32(i) }

        // Argument slots written per block.
        var gen = [UInt32](repeating: 0, count: n)
        for b in 0..<n {
            for id in live[b] {
                let op = f.ops[Int(id)]
                if op.opcode == .call || op.opcode == .callind { gen[b] |= callClobber; continue }
                if op.output >= 0 {
                    let s = cc.argIndex(cc.gpr(f[op.output].loc))
                    if s >= 0 { gen[b] |= 1 << UInt32(s) }
                }
            }
        }
        // must-defined (AND over preds) and may-defined (OR over preds) at block entry.
        var mustIn = [UInt32](repeating: all, count: n)
        var mayIn = [UInt32](repeating: 0, count: n)
        mustIn[Int(f.entry)] = 0
        var changed = true
        var rounds = 0
        while changed, rounds < 64 {
            changed = false
            rounds += 1
            for b in 0..<n {
                var must: UInt32 = b == Int(f.entry) ? 0 : all
                var may: UInt32 = 0
                if b != Int(f.entry) {
                    if f.blocks[b].preds.isEmpty { must = 0 }
                    for p in f.blocks[b].preds {
                        must &= mustIn[Int(p)] | gen[Int(p)]
                        may |= mayIn[Int(p)] | gen[Int(p)]
                    }
                }
                if must != mustIn[b] || may != mayIn[b] { changed = true }
                mustIn[b] = must
                mayIn[b] = may
            }
        }

        // Walk the reads.
        var maxSlot = -1
        var slotSize = [Int32](repeating: 0, count: slots)
        var entryValue: [Varnode: NValueID] = [:]
        var entryValues: [[NValueID]] = Array(repeating: [], count: slots)
        func readsSlot(_ v: NValueID) -> Int {
            let val = f[v]
            guard val.kind == .register, f.variableOf[v] == nil else { return -1 }
            return cc.argIndex(cc.gpr(val.loc))
        }
        func entryRead(_ v: NValueID, _ s: Int) -> NValueID {
            let loc = f[v].loc
            if let e = entryValue[loc] { return e }
            let e = f.newValue(loc)
            entryValue[loc] = e
            entryValues[s].append(e)
            return e
        }
        for b in 0..<n {
            var must = mustIn[b]
            var may = mayIn[b]
            for id in live[b] {
                let op = f.ops[Int(id)]
                // `x ^ x` / `x - x` read nothing.
                let selfCancel = op.inputs.count == 2 && op.inputs[0] == op.inputs[1]
                    && (op.opcode == .intXor || op.opcode == .intSub)
                if !selfCancel {
                    for (i, v) in op.inputs.enumerated() {
                        let s = readsSlot(v)
                        guard s >= 0, must & (1 << UInt32(s)) == 0 else { continue }
                        maxSlot = max(maxSlot, s)
                        let size = f[v].loc.size
                        slotSize[s] = slotSize[s] == 0 ? size : min(slotSize[s], size)
                        if may & (1 << UInt32(s)) == 0 { f.ops[Int(id)].inputs[i] = entryRead(v, s) }
                    }
                }
                if op.opcode == .call || op.opcode == .callind, var call = f.calls[id] {
                    var touched = false
                    for (i, v) in call.args.enumerated() {
                        let s = readsSlot(v)
                        guard s >= 0, must & (1 << UInt32(s)) == 0 else { continue }
                        maxSlot = max(maxSlot, s)
                        let size = f[v].loc.size
                        slotSize[s] = slotSize[s] == 0 ? size : min(slotSize[s], size)
                        if may & (1 << UInt32(s)) == 0 { call.args[i] = entryRead(v, s); touched = true }
                    }
                    if touched { f.calls[id] = call }
                }
                if op.opcode == .return, let r = f.returns[id] {
                    let s = readsSlot(r)
                    if s >= 0, must & (1 << UInt32(s)) == 0 {
                        maxSlot = max(maxSlot, s)
                        if may & (1 << UInt32(s)) == 0 { f.returns[id] = entryRead(r, s) }
                    }
                }
                if op.opcode == .call || op.opcode == .callind {
                    must |= callClobber
                    may |= callClobber
                } else if op.output >= 0 {
                    let s = cc.argIndex(cc.gpr(f[op.output].loc))
                    if s >= 0 { must |= 1 << UInt32(s); may |= 1 << UInt32(s) }
                }
            }
        }

        // Stack parameters: incoming-argument slots that are read.
        var stackParams: [(offset: Int64, variable: Int32)] = []
        if f.arch.stackSpace >= 0 {
            var seen = Set<Int32>()
            for b in 0..<n {
                for id in live[b] {
                    for v in f.ops[Int(id)].inputs {
                        let val = f[v]
                        guard val.kind == .stack, let vi = f.variableOf[v] else { continue }
                        let off = Int64(bitPattern: val.loc.offset)
                        if off >= cc.stackArgStart, seen.insert(vi).inserted { stackParams.append((off, vi)) }
                    }
                }
            }
            stackParams.sort { $0.offset < $1.offset }
        }

        guard maxSlot >= 0 || !stackParams.isEmpty else { return }
        var number = 0
        if maxSlot >= 0 {
            for s in 0...maxSlot {
                number += 1
                let vi = Int32(f.variables.count)
                let size = slotSize[s] == 0 ? Int32(f.arch.pointerSize) : slotSize[s]
                f.variables.append(NVariable(name: "param_\(number)", kind: .parameter, size: size))
                f.parameters.append(vi)
                for e in entryValues[s] { f.variableOf[e] = vi }
            }
        }
        for p in stackParams {
            number += 1
            f.variables[Int(p.variable)].name = "param_\(number)"
            f.variables[Int(p.variable)].kind = .parameter
            f.parameters.append(p.variable)
        }
    }
}
