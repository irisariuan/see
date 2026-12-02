public import SeeCore
public import SeeSleigh

// Stack frame recovery and variable naming for the native decompiler.

/// Tracks stack-pointer-relative values from the function entry (prologue adjustments, frame
/// pointers, x86 push/pop and call pushes), then:
///   - turns `*(T *)(sp + k)` loads/stores into stack variables `local_<hex>` / `stack0x<hex>`,
///   - turns stack address computations into `&local_<hex>`,
///   - hides stack-pointer bookkeeping and callee-saved register spills/reloads.
/// Names depend only on entry-relative offsets, so they are stable across runs (user renames
/// keyed by token text keep working).
public struct StackFramePass: NativePass {
    public let name = "stack-frame"
    public init() {}

    /// A value known to be `entrySP + v` (stack) or the constant `v`.
    struct Known: Equatable {
        var stack: Bool
        var v: Int64
    }
    typealias State = [NValueID: Known]

    /// Space ids for synthesized varnodes when the target has no stack space of its own.
    static let syntheticStackSpace: Int32 = 0x7FFF_0000
    static let addressOfSpace: Int32 = 0x7FFF_0001

    public func run(_ f: inout NFunction) {
        guard let cc = NCallingConvention.for(f.arch) else { return }
        let n = f.blocks.count
        guard n > 0 else { return }
        if f.arch.stackSpace < 0 {
            if let ra = f.arch.returnAddress, ra.space != f.arch.registerSpace, ra.space != f.arch.ramSpace {
                f.arch.stackSpace = ra.space
            } else {
                f.arch.stackSpace = Self.syntheticStackSpace
            }
        }

        // Entry state: every value of the stack pointer not defined by an op holds offset 0.
        var entry = State()
        for (i, v) in f.values.enumerated() where v.def < 0 && v.loc == cc.stackPointer {
            entry[NValueID(i)] = Known(stack: true, v: 0)
        }
        guard !entry.isEmpty else { return }

        // 1. Forward dataflow to a fixed point (block-order sweeps; usually two).
        var inState = [State?](repeating: nil, count: n)
        var outState = [State?](repeating: nil, count: n)
        var changed = true
        var rounds = 0
        while changed, rounds < 16 {
            changed = false
            rounds += 1
            for b in 0..<n {
                var s: State
                if b == Int(f.entry) {
                    s = entry
                } else {
                    var acc: State?
                    for p in f.blocks[b].preds {
                        guard let o = outState[Int(p)] else { continue }
                        if let a = acc { acc = a.filter { o[$0.key] == $0.value } } else { acc = o }
                    }
                    s = acc ?? State()
                }
                // Only re-run a block whose input changed since it last ran.
                if outState[b] != nil, inState[b] == s { continue }
                inState[b] = s
                for id in f.blocks[b].ops where !f.ops[Int(id)].dead { transfer(f, id, &s, cc) }
                if outState[b] != s { changed = true; outState[b] = s }
            }
        }

        // 2. Rewrite.
        var slotVar: [Int64: Int32] = [:]
        var addrVar: [Int64: Int32] = [:]
        var spill: [Int64: Int] = [:]  // slot → callee-saved GPR spilled there
        var instructionKinds: [Address: UInt8] = [:]  // 1 = call, 2 = return
        for op in f.ops where !op.dead {
            if op.opcode == .call || op.opcode == .callind { instructionKinds[op.address] = 1 }
            else if op.opcode == .return, instructionKinds[op.address] == nil { instructionKinds[op.address] = 2 }
        }
        let preserved = cc.calleeSaved | (cc.linkRegister >= 0 ? 1 << UInt64(cc.linkRegister) : 0)
        var addressOps: [NOpID] = []

        func slotName(_ off: Int64) -> String {
            off < 0 ? "local_" + String(UInt64(-off), radix: 16) : "stack0x" + String(UInt64(off), radix: 16)
        }
        func slotValue(_ off: Int64, _ size: Int32) -> NValueID {
            let id = f.value(Varnode(space: f.arch.stackSpace, offset: UInt64(bitPattern: off), size: size))
            if let vi = slotVar[off] {
                if f.variables[Int(vi)].size < size { f.variables[Int(vi)].size = size }
                f.variableOf[id] = vi
            } else {
                let vi = Int32(f.variables.count)
                f.variables.append(NVariable(name: slotName(off), kind: .stack, size: size))
                slotVar[off] = vi
                f.variableOf[id] = vi
            }
            return id
        }
        func addressValue(_ off: Int64) -> NValueID {
            let id = f.value(Varnode(space: Self.addressOfSpace, offset: UInt64(bitPattern: off), size: Int32(f.arch.pointerSize)))
            if f.variableOf[id] == nil {
                let vi = addrVar[off] ?? {
                    let vi = Int32(f.variables.count)
                    f.variables.append(NVariable(name: "&" + slotName(off), kind: .local, size: Int32(f.arch.pointerSize)))
                    addrVar[off] = vi
                    return vi
                }()
                f.variableOf[id] = vi
            }
            return id
        }

        for b in 0..<n {
            var s = inState[b]!   // every block runs in the first sweep
            var writtenInEntry: UInt64 = 0
            let isEntry = b == Int(f.entry)
            // SLEIGH often moves through a temp: `t = x28; *sp = t` and `t = *sp; x28 = t`.
            var tempCopyOf: [NValueID: NValueID] = [:]   // temp → register it copies
            var tempReload: [NValueID: Int] = [:]        // temp → callee-saved GPR loaded from its spill slot
            for id in f.blocks[b].ops where !f.ops[Int(id)].dead {
                let op = f.ops[Int(id)]
                // Address known before this op runs (it may overwrite its own address input).
                let addr: Known? = (op.opcode == .load || op.opcode == .store) && op.inputs.count > 1 ? s[op.inputs[1]] : nil
                transfer(f, id, &s, cc)
                let kindHere = instructionKinds[op.address] ?? 0
                if op.output >= 0, f[op.output].kind == .temp {
                    tempCopyOf[op.output] = nil
                    tempReload[op.output] = nil
                }
                switch op.opcode {
                case .load:
                    guard let a = addr, a.stack, op.output >= 0 else { break }
                    let out = f[op.output].loc
                    let g = cc.gpr(out)
                    if kindHere == 2 || (g >= 0 && spill[a.v] == g) || cc.isStackPointer(out) && kindHere != 0 {
                        // Return-address pop, callee-saved reload.
                        f.ops[Int(id)].dead = true
                    } else {
                        if f[op.output].kind == .temp, let sg = spill[a.v] { tempReload[op.output] = sg }
                        f.ops[Int(id)].opcode = .copy
                        f.ops[Int(id)].inputs = [slotValue(a.v, out.size)]
                    }
                case .copy where op.output >= 0 && f[op.output].kind == .temp && f[op.inputs[0]].kind == .register:
                    tempCopyOf[op.output] = op.inputs[0]
                case .copy where op.output >= 0 && tempReload[op.inputs[0]] != nil:
                    if tempReload[op.inputs[0]] == cc.gpr(f[op.output].loc) { f.ops[Int(id)].dead = true }
                case .store:
                    guard let a = addr, a.stack else { break }
                    let val = f[tempCopyOf[op.inputs[2]] ?? op.inputs[2]]
                    let g = cc.gpr(val.loc)
                    if kindHere == 1 {
                        f.ops[Int(id)].dead = true  // pushed return address
                    } else if isEntry, g >= 0, preserved & (1 << UInt64(g)) != 0, writtenInEntry & (1 << UInt64(g)) == 0,
                              val.kind == .register, val.loc.size == 8, spill[a.v] == nil {
                        spill[a.v] = g
                        f.ops[Int(id)].dead = true
                    } else {
                        f.ops[Int(id)].opcode = .copy
                        f.ops[Int(id)].output = slotValue(a.v, val.loc.size)
                        f.ops[Int(id)].inputs = [op.inputs[2]]
                    }
                default:
                    guard op.output >= 0, let k = s[op.output], k.stack else { break }
                    let out = f[op.output].loc
                    if cc.isStackPointer(out) {
                        f.ops[Int(id)].dead = true
                    } else if op.opcode != .copy || f[op.inputs[0]].loc.space != Self.addressOfSpace {
                        f.ops[Int(id)].opcode = .copy
                        f.ops[Int(id)].inputs = [addressValue(k.v)]
                        addressOps.append(id)
                    }
                }
                if isEntry, op.output >= 0 {
                    let g = cc.gpr(f[op.output].loc)
                    if g >= 0 { writtenInEntry |= 1 << UInt64(g) }
                }
            }
        }

        // 2b. Spills the entry-block rule above misses (x86): `push rax` kept only to align the
        //     stack (a garbage register, never an argument), and a callee-saved register pushed
        //     outside the entry block (shrink-wrapped prologues before a cold call) whose slot is
        //     only ever reloaded into the same register.
        if f.arch.isX86 { Self.hideLateSpills(&f, cc) }

        // 3. Frame-pointer style registers whose every read was rewritten away: drop their
        //    address definitions. Only callee-saved registers (never call arguments).
        if !addressOps.isEmpty {
            var read: UInt64 = 0
            for op in f.ops where !op.dead {
                for v in op.inputs {
                    let g = cc.gpr(f[v].loc)
                    if g >= 0 { read |= 1 << UInt64(g) }
                }
            }
            for id in addressOps {
                let g = cc.gpr(f[f.ops[Int(id)].output].loc)
                if g >= 0, cc.calleeSaved & (1 << UInt64(g)) != 0, read & (1 << UInt64(g)) == 0 {
                    f.ops[Int(id)].dead = true
                }
            }
        }

        // 4. SLEIGH temporaries nobody reads any more (exact: they never cross instructions).
        Self.removeDeadTemps(&f)
    }

    /// See step 2b of `run`.
    static func hideLateSpills(_ f: inout NFunction, _ cc: NCallingConvention) {
        let space = f.arch.stackSpace
        var argMask: UInt64 = 0
        for r in cc.argRegisters { argMask |= 1 << UInt64(r) }
        // Slot offset → ops reading it.
        var reads: [UInt64: [NOpID]] = [:]
        var stores: [(id: NOpID, block: Int, index: Int, slot: UInt64, g: Int)] = []
        for b in f.blocks.indices {
            let ids = f.blocks[b].ops
            for (k, id) in ids.enumerated() {
                let op = f.ops[Int(id)]
                if op.dead { continue }
                for v in op.inputs where f[v].loc.space == space { reads[f[v].loc.offset, default: []].append(id) }
                guard op.opcode == .copy, op.output >= 0, f[op.output].loc.space == space, op.inputs.count == 1 else { continue }
                // The stored register, through SLEIGH's `t = COPY reg`.
                var src = f[op.inputs[0]]
                if src.kind == .temp {
                    var j = k - 1
                    while j >= 0, f.ops[Int(ids[j])].output != op.inputs[0] { j -= 1 }
                    guard j >= 0, f.ops[Int(ids[j])].opcode == .copy else { continue }
                    src = f[f.ops[Int(ids[j])].inputs[0]]
                }
                let g = cc.gpr(src.loc)
                guard src.kind == .register, src.loc.size == 8, g >= 0, argMask & (1 << UInt64(g)) == 0 else { continue }
                stores.append((id, b, k, f[op.output].loc.offset, g))
            }
        }
        guard !stores.isEmpty else { return }
        for st in stores {
            let preserved = cc.calleeSaved & (1 << UInt64(st.g)) != 0
            // Reloads: `t = COPY slot` / `g = COPY slot`, then `g = COPY t`.
            var reloads: [NOpID] = []
            var ok = true
            for r in reads[st.slot] ?? [] where r != st.id {
                let op = f.ops[Int(r)]
                guard op.opcode == .copy, op.output >= 0 else { ok = false; break }
                let out = f[op.output]
                if out.kind == .register {
                    if preserved, cc.gpr(out.loc) != st.g { ok = false; break }
                    reloads.append(r)
                    continue
                }
                guard out.kind == .temp, preserved else { ok = false; break }
                let ids = f.blocks[Int(op.block)].ops
                guard let k = ids.firstIndex(of: r),
                      let use = ids[(k + 1)...].first(where: { f.ops[Int($0)].inputs.contains(op.output) }),
                      f.ops[Int(use)].opcode == .copy, cc.gpr(f[f.ops[Int(use)].output].loc) == st.g
                else { ok = false; break }
                reloads.append(r)
                reloads.append(use)
            }
            guard ok, holdsEntryValue(f, st.g, block: st.block, index: st.index, cc, ignoring: Set(reloads)) else { continue }
            f.ops[Int(st.id)].dead = true
            // A garbage register's reload stays (it is dead or reads garbage either way).
            if preserved { for r in reloads { f.ops[Int(r)].dead = true } }
        }
    }

    /// Whether GPR `g` still holds its entry value before op `index` of `block`: not written
    /// earlier in the block, nor in any block that can reach it (`ignoring` aside).
    static func holdsEntryValue(_ f: NFunction, _ g: Int, block: Int, index: Int, _ cc: NCallingConvention, ignoring: Set<NOpID>) -> Bool {
        func writes(_ id: NOpID) -> Bool {
            let op = f.ops[Int(id)]
            return !op.dead && op.output >= 0 && !ignoring.contains(id) && cc.gpr(f[op.output].loc) == g
        }
        if f.blocks[block].ops[..<index].contains(where: writes) { return false }
        // Blocks that reach `block` (backwards over preds).
        var seen = Set<Int>()
        var work = f.blocks[block].preds.map(Int.init)
        while let b = work.popLast() {
            guard seen.insert(b).inserted else { continue }
            if f.blocks[b].ops.contains(where: writes) { return false }
            work.append(contentsOf: f.blocks[b].preds.map(Int.init))
            if seen.count > 512 { return false }
        }
        return true
    }

    /// Per-block backward liveness over unique-space temporaries.
    static func removeDeadTemps(_ f: inout NFunction) {
        // Keyed by temp offset: SLEIGH reads a temp narrower than it wrote it (`t:4 = w0; *b = t:1`).
        var liveTemps = Set<UInt64>()
        for b in f.blocks.indices {
            liveTemps.removeAll(keepingCapacity: true)
            for id in f.blocks[b].ops.reversed() {
                let op = f.ops[Int(id)]
                if op.dead { continue }
                if op.output >= 0, f[op.output].kind == .temp {
                    let pure: Bool
                    switch op.opcode {
                    case .call, .callind, .callother, .store, .branch, .cbranch, .branchind, .return: pure = false
                    default: pure = true
                    }
                    if pure, !liveTemps.contains(f[op.output].loc.offset) {
                        f.ops[Int(id)].dead = true
                        continue
                    }
                    liveTemps.remove(f[op.output].loc.offset)
                }
                for v in op.inputs where f[v].kind == .temp { liveTemps.insert(f[v].loc.offset) }
                if let c = f.calls[id] { for v in c.args where f[v].kind == .temp { liveTemps.insert(f[v].loc.offset) } }
            }
        }
    }

    @inline(__always)
    static func signed(_ c: UInt64, _ size: Int32) -> Int64 {
        guard size > 0, size < 8 else { return Int64(bitPattern: c) }
        let shift = UInt64(64 - size * 8)
        return Int64(bitPattern: c << shift) >> Int64(shift)
    }

    func known(_ f: NFunction, _ v: NValueID, _ s: State) -> Known? {
        let val = f[v]
        if val.kind == .constant { return Known(stack: false, v: Self.signed(val.loc.offset, val.loc.size)) }
        return s[v]
    }

    func transfer(_ f: NFunction, _ id: NOpID, _ s: inout State, _ cc: NCallingConvention) {
        let op = f.ops[Int(id)]
        if op.opcode == .call || op.opcode == .callind {
            // Caller-saved registers and temps are garbage after a call; the stack pointer is
            // back where it was before the call pushed its return address.
            if s.count > 1 { s = s.filter { key, _ in
                let loc = f[key].loc
                if cc.isStackPointer(loc) { return true }
                let g = cc.gpr(loc)
                return g >= 0 && cc.calleeSaved & (1 << UInt64(g)) != 0
            } }
            if cc.callPush != 0 {
                for (k, v) in s where v.stack && cc.isStackPointer(f[k].loc) { s[k] = Known(stack: true, v: v.v + cc.callPush) }
            }
            return
        }
        guard op.output >= 0 else { return }
        var result: Known?
        switch op.opcode {
        case .copy:
            result = known(f, op.inputs[0], s)
        case .intAdd:
            if let a = known(f, op.inputs[0], s), let b = known(f, op.inputs[1], s), !(a.stack && b.stack) {
                result = Known(stack: a.stack || b.stack, v: a.v &+ b.v)
            }
        case .intSub:
            if let a = known(f, op.inputs[0], s), let b = known(f, op.inputs[1], s), !b.stack {
                result = Known(stack: a.stack, v: a.v &- b.v)
            }
        case .multiequal:
            if let first = known(f, op.inputs[0], s), op.inputs.allSatisfy({ known(f, $0, s) == first }) { result = first }
        default:
            break
        }
        let out = f[op.output]
        if out.kind == .register, !s.isEmpty {
            // Partial writes (eax into rax, w8 into x8) invalidate overlapping registers.
            for k in s.keys where k != op.output {
                let l = f[k].loc
                if l.space == out.loc.space, NCallingConvention.overlaps(l, out.loc) { s[k] = nil }
            }
        }
        if let r = result {
            // Constants only matter as offsets; keep the map small.
            if r.stack || out.kind == .temp || out.kind == .register { s[op.output] = r } else { s[op.output] = nil }
        } else {
            s[op.output] = nil
        }
    }
}

/// Names what is left of machine registers and SLEIGH temporaries Ghidra-style: `uVar1`,
/// `bVar2` (1 byte), `sVar3` (2 bytes), in first-appearance order. Deterministic, so user
/// renames (keyed by token text) survive re-decompilation.
public struct RegisterNamingPass: NASTPass {
    public let name = "register-names"
    public init() {}

    public func run(_ body: inout [NStmt], _ f: NFunction) {
        var names: [String: String] = [:]
        var counter = 0
        let keep = f.arch.stackPointer.flatMap { f.arch.registerNames[$0] }
        func rename(_ e: NExpr) -> NExpr {
            switch e {
            case .variable(let n, let k, let size) where k == .register || k == .temp:
                if n == keep { return e }
                if let r = names[n] { return .variable(r, kind: .local, size: size) }
                counter += 1
                let prefix = switch size {
                case 1: "bVar"
                case 2: "sVar"
                case 16: "auVar"
                default: "uVar"
                }
                let r = prefix + String(counter)
                names[n] = r
                return .variable(r, kind: .local, size: size)
            case .op(let o, let a, let s): return .op(o, a.map(rename), size: s)
            case .load(let a, let s): return .load(rename(a), size: s)
            case .call(let t, let a, let s): return .call(target: rename(t), args: a.map(rename), size: s)
            case .intrinsic(let n, let a, let s): return .intrinsic(n, a.map(rename), size: s)
            default: return e
            }
        }
        func walk(_ s: [NStmt]) -> [NStmt] {
            s.map { st in
                switch st {
                case .assign(let l, let r, let a):
                    // Right side first: `x0 = x0 + 1` numbers the read before the write.
                    let rr = rename(r)
                    return .assign(rename(l), rr, at: a)
                case .store(let p, let v, let size, let a): return .store(rename(p), rename(v), size: size, at: a)
                case .expr(let e, let a): return .expr(rename(e), at: a)
                case .return(let e, let a): return .return(e.map(rename), at: a)
                case .gotoIndirect(let e, let a): return .gotoIndirect(rename(e), at: a)
                case .branch(let c, let t, let a): return .branch(rename(c), taken: t, at: a)
                case .if(let c, let t, let e):
                    let cc = rename(c)
                    return .if(cc, then: walk(t), else: walk(e))
                case .while(let c, let b):
                    let cc = rename(c)
                    return .while(cc, walk(b))
                case .doWhile(let b, let c):
                    let bb = walk(b)
                    return .doWhile(bb, rename(c))
                case .loop(let b): return .loop(walk(b))
                case .switch(let e, let cs, let d):
                    let ee = rename(e)
                    return .switch(ee, cs.map { NCase(values: $0.values, body: walk($0.body)) }, default: walk(d))
                default: return st
                }
            }
        }
        body = walk(body)
    }
}
