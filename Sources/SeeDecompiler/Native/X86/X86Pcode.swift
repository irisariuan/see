public import SeeCore
public import SeeSleigh

/// Straight-line p-code for the x86 instructions whose SLEIGH p-code loops or branches around a
/// side effect, so `NPredication` cannot flatten them:
///
/// - `rep movs{b,w,d,q}` / `rep stos{b,w,d,q}` → `memcpy(rdi, rsi, rcx * n)` / `memset(rdi, al, rcx)`
///   (`__stos{w,d,q}(rdi, value, rcx)` for wider stores), then the pointer and count updates;
/// - `[lock] cmpxchg [m], r` and `cmpxchg16b [m]` → `old = __sync_val_compare_and_swap(m, acc, r)`
///   with the flags computed from `acc - old` and `acc = old` (the hardware's result on both paths);
/// - `bsf` / `bsr` → `__builtin_ctz*` / `bits - 1 - __builtin_clz*` (the destination is undefined
///   for a zero source on hardware; ZF is still `src == 0`).
///
/// Anything else (`repe cmps`, `repne scas`, a register `cmpxchg`, …) returns nil and keeps the
/// "p-code relative branch" warning, so `auto` falls back to Ghidra for it.
public enum NX86Pcode {
    /// User-op ids for the intrinsics (far above SLEIGH's own user-op indices).
    public static let memcpyOp: UInt64 = 0x5EE0_0000
    public static let memsetOp: UInt64 = 0x5EE0_0001
    public static let stoswOp: UInt64 = 0x5EE0_0002
    public static let stosdOp: UInt64 = 0x5EE0_0003
    public static let stosqOp: UInt64 = 0x5EE0_0004
    public static let casOp: UInt64 = 0x5EE0_0005
    public static let ctzOp: UInt64 = 0x5EE0_0006
    public static let ctzllOp: UInt64 = 0x5EE0_0007
    public static let clzOp: UInt64 = 0x5EE0_0008
    public static let clzllOp: UInt64 = 0x5EE0_0009

    public static let userOpNames: [UInt64: String] = [
        memcpyOp: "memcpy", memsetOp: "memset", stoswOp: "__stosw", stosdOp: "__stosd", stosqOp: "__stosq",
        casOp: "__sync_val_compare_and_swap", ctzOp: "__builtin_ctz", ctzllOp: "__builtin_ctzll",
        clzOp: "__builtin_clz", clzllOp: "__builtin_clzll",
    ]

    /// Temps made here: clear of SLEIGH (< 0x0100_0000), native AArch64, `freshTemp`
    /// (0x1000_0000…), `NPredication` (0x3000_0000…) and banked SLEIGH temps (0x4000_0000…).
    static let tempBase: UInt64 = 0x3800_0000

    /// Straight-line replacement for `pcode` (one x86 instruction at `address`), or nil.
    public static func rewrite(_ pcode: [PcodeOp], address: Address, fallthrough ft: Address, arch: NArch) -> [PcodeOp]? {
        guard arch.isX86, !pcode.isEmpty else { return nil }
        return repString(pcode, address: address, ft: ft, arch: arch)
            ?? compareExchange(pcode, arch: arch)
            ?? bitScan(pcode, arch: arch)
    }

    /// `xorps/pxor/xorpd xmm, xmm` (SLEIGH: `lane = lane ^ lane` per lane) → one `xmm = 0`, so a
    /// later read of the whole register sees the zero (lanes and the full register are
    /// different varnodes to the dataflow passes).
    public static func zeroIdiom(_ pcode: [PcodeOp], arch: NArch) -> [PcodeOp]? {
        guard arch.isX86, pcode.count >= 2, pcode.count <= 8 else { return nil }
        var lo = UInt64.max, hi: UInt64 = 0
        var total: Int32 = 0
        for op in pcode {
            guard op.opcode == .intXor, op.inputs.count == 2, op.inputs[0] == op.inputs[1], let o = op.output,
                  o == op.inputs[0], o.space == arch.registerSpace else { return nil }
            lo = min(lo, o.offset)
            hi = max(hi, o.offset + UInt64(o.size))
            total += o.size
        }
        guard hi - lo == UInt64(total), [16, 32].contains(total) else { return nil }
        return [PcodeOp(opcode: .copy, output: Varnode(space: arch.registerSpace, offset: lo, size: total),
                        inputs: [Varnode(space: arch.constSpace, offset: 0, size: total)])]
    }

    // MARK: helpers

    struct Builder {
        let arch: NArch
        var ops: [PcodeOp] = []
        var next: UInt64 = 0
        mutating func temp(_ size: Int32) -> Varnode {
            defer { next += 1 }
            return Varnode(space: arch.tempSpace, offset: NX86Pcode.tempBase + next * 0x10, size: size)
        }
        func const(_ c: UInt64, _ size: Int32) -> Varnode { Varnode(space: arch.constSpace, offset: c, size: size) }
        mutating func op(_ opc: PcodeOpcode, _ out: Varnode?, _ ins: [Varnode]) { ops.append(PcodeOp(opcode: opc, output: out, inputs: ins)) }
    }

    static func isBranch(_ op: PcodeOp) -> Bool { op.opcode == .branch || op.opcode == .cbranch }

    /// The varnode `v` was copied from (`v = COPY src` before `index`), or `v`.
    static func copySource(_ v: Varnode, in pcode: [PcodeOp], before index: Int) -> Varnode {
        var i = index - 1
        while i >= 0 {
            if pcode[i].output == v { return pcode[i].opcode == .copy ? pcode[i].inputs[0] : v }
            i -= 1
        }
        return v
    }

    // MARK: rep movs / rep stos

    /// SLEIGH: `if (RCX == 0) goto ft; RCX -= 1; [rdi] = [rsi] or acc; rdi ±= n; [rsi ±= n]; goto self`.
    static func repString(_ pcode: [PcodeOp], address: Address, ft: Address, arch: NArch) -> [PcodeOp]? {
        guard pcode.count >= 4, let last = pcode.last, last.opcode == .branch,
              last.inputs.first?.space == arch.ramSpace, last.inputs.first?.offset == address,
              pcode[0].opcode == .intEqual, pcode[0].inputs.count == 2, pcode[0].inputs[0].space == arch.registerSpace,
              pcode[0].inputs[1].space == arch.constSpace, pcode[0].inputs[1].offset == 0,
              pcode[1].opcode == .cbranch, pcode[1].inputs.first?.offset == ft, pcode[1].inputs.count == 2,
              pcode[1].inputs[1] == pcode[0].output
        else { return nil }
        let count = pcode[0].inputs[0]
        let stores = pcode.indices.filter { pcode[$0].opcode == .store }
        let loads = pcode.indices.filter { pcode[$0].opcode == .load }
        guard stores.count == 1, loads.count <= 1,
              !pcode[2..<(pcode.count - 1)].contains(where: { isBranch($0) || $0.opcode == .callother }) else { return nil }
        let st = pcode[stores[0]]
        guard st.inputs.count == 3 else { return nil }
        let space = st.inputs[0]
        let dst = copySource(st.inputs[1], in: pcode, before: stores[0])
        let value = copySource(st.inputs[2], in: pcode, before: stores[0])
        let size = st.inputs[2].size
        guard dst.space == arch.registerSpace, [1, 2, 4, 8].contains(size) else { return nil }
        var b = Builder(arch: arch)
        let ptrSize = dst.size
        var bytes = count
        if size > 1 {
            bytes = b.temp(count.size)
            b.op(.intMult, bytes, [count, b.const(UInt64(size), count.size)])
        }
        if let li = loads.first {
            // movs: the stored value is the loaded one.
            let ld = pcode[li]
            guard ld.inputs.count == 2, ld.inputs[0] == space, value == ld.output || st.inputs[2] == ld.output else { return nil }
            let src = copySource(ld.inputs[1], in: pcode, before: li)
            guard src.space == arch.registerSpace else { return nil }
            b.op(.callother, nil, [b.const(memcpyOp, 4), dst, src, bytes])
            b.op(.intAdd, dst, [dst, bytes.size == ptrSize ? bytes : ext(&b, bytes, ptrSize)])
            b.op(.intAdd, src, [src, bytes.size == ptrSize ? bytes : ext(&b, bytes, ptrSize)])
        } else {
            guard value.space == arch.registerSpace else { return nil }
            let opID: UInt64 = switch size { case 1: memsetOp; case 2: stoswOp; case 4: stosdOp; default: stosqOp }
            b.op(.callother, nil, [b.const(opID, 4), dst, value, size == 1 ? bytes : count])
            b.op(.intAdd, dst, [dst, bytes.size == ptrSize ? bytes : ext(&b, bytes, ptrSize)])
        }
        b.op(.copy, count, [b.const(0, count.size)])
        return b.ops
    }

    static func ext(_ b: inout Builder, _ v: Varnode, _ size: Int32) -> Varnode {
        let t = b.temp(size)
        b.op(.intZext, t, [v])
        return t
    }

    // MARK: cmpxchg

    /// SLEIGH: `old = *m; flags(acc - old); if (ZF) goto then; acc = old; goto end; then: *m = new; end:`
    /// (with LOCK/UNLOCK user ops around it for `lock`).
    static func compareExchange(_ pcode: [PcodeOp], arch: NArch) -> [PcodeOp]? {
        let loads = pcode.indices.filter { pcode[$0].opcode == .load }
        let stores = pcode.indices.filter { pcode[$0].opcode == .store }
        let branches = pcode.indices.filter { isBranch(pcode[$0]) }
        guard loads.count == 1, stores.count == 1, branches.count == 2,
              case let li = loads[0], case let si = stores[0], case let cb = branches[0], case let br = branches[1],
              li < cb, cb < br, br < si, pcode[cb].opcode == .cbranch, pcode[br].opcode == .branch,
              pcode[cb].inputs[0].space == arch.constSpace, pcode[br].inputs[0].space == arch.constSpace,
              cb + Int(NConst.sext(pcode[cb].inputs[0].offset, pcode[cb].inputs[0].size)) == br + 1,
              br + Int(NConst.sext(pcode[br].inputs[0].offset, pcode[br].inputs[0].size)) == pcode.count
                || (pcode.last?.opcode == .callother && br + Int(NConst.sext(pcode[br].inputs[0].offset, pcode[br].inputs[0].size)) == pcode.count - 1),
              let old = pcode[li].output, pcode[si].inputs.count == 3,
              pcode[si].inputs[1] == pcode[li].inputs[1], pcode[si].inputs[0] == pcode[li].inputs[0]
        else { return nil }
        let addr = pcode[li].inputs[1]
        // The address must not change between the load and the store.
        guard !pcode[li..<si].contains(where: { $0.output == addr }) else { return nil }
        // The expected value: the other operand of the first compare / subtract that reads the
        // loaded value (or a copy of it).
        var oldNames: Set<Varnode> = [old]
        var expected: Varnode?
        for op in pcode[(li + 1)..<cb] {
            if op.opcode == .copy, oldNames.contains(op.inputs[0]), let o = op.output { oldNames.insert(o); continue }
            if expected == nil, op.inputs.count == 2, oldNames.contains(op.inputs[1]),
               [.intSub, .intEqual, .intLess, .intSBorrow].contains(op.opcode) {
                expected = op.inputs[0]
            }
        }
        guard let expected, expected.size == old.size else { return nil }
        var b = Builder(arch: arch)
        // Before the load (address arithmetic), minus the LOCK user op.
        for op in pcode[..<li] where op.opcode != .callother { b.ops.append(op) }
        // `then` arm: computes the new value (it may reuse the load's temp, so it runs first).
        let newValue = b.temp(old.size)
        for op in pcode[(br + 1)..<si] { b.ops.append(op) }
        b.op(.copy, newValue, [pcode[si].inputs[2]])
        // Between the load and the branch: what does not read the old value (the expected
        // value of cmpxchg16b) runs before the exchange, the flags from `acc - old` after it.
        var dependent: Set<Varnode> = [old]
        var after: [PcodeOp] = []
        for op in pcode[(li + 1)..<cb] {
            if op.inputs.contains(where: { dependent.contains($0) }) {
                if let o = op.output { dependent.insert(o) }
                after.append(op)
            } else {
                if let o = op.output { dependent.remove(o) }
                b.ops.append(op)
            }
        }
        b.op(.callother, old, [b.const(casOp, 4), addr, expected, newValue])
        b.ops.append(contentsOf: after)
        // `else` arm: acc = old (on success acc already equals old).
        for op in pcode[(cb + 1)..<br] { b.ops.append(op) }
        return b.ops
    }

    // MARK: bsf / bsr

    /// SLEIGH: `t = c; ZF = src == 0; if (ZF) goto end; loop: if (bit t of src) goto end; t ±= 1;
    /// goto loop; end: dst = t`.
    static func bitScan(_ pcode: [PcodeOp], arch: NArch) -> [PcodeOp]? {
        guard pcode.count >= 6, pcode[0].opcode == .copy, let t = pcode[0].output, t.space == arch.tempSpace,
              pcode[0].inputs[0].space == arch.constSpace,
              let back = pcode.indices.last(where: { pcode[$0].opcode == .branch }),
              pcode[back].inputs[0].space == arch.constSpace,
              NConst.sext(pcode[back].inputs[0].offset, pcode[back].inputs[0].size) < 0,
              let zi = pcode.firstIndex(where: { $0.opcode == .intEqual && $0.inputs.count == 2 && $0.inputs[1].space == arch.constSpace && $0.inputs[1].offset == 0 }),
              zi < back, let zf = pcode[zi].output
        else { return nil }
        let src = pcode[zi].inputs[0]
        let bits = UInt64(src.size) * 8
        let start = pcode[0].inputs[0].offset
        let forward: Bool
        if start == 0, pcode[(zi + 1)..<back].contains(where: { $0.opcode == .intAdd && $0.output == t }) {
            forward = true
        } else if start == bits - 1, pcode[(zi + 1)..<back].contains(where: { $0.opcode == .intSub && $0.output == t }) {
            forward = false
        } else {
            return nil
        }
        // The tail after the loop only moves t into the destination.
        let tail = pcode[(back + 1)...]
        guard !tail.isEmpty, tail.allSatisfy({ $0.opcode == .copy || $0.opcode == .intZext }),
              tail.contains(where: { $0.inputs.first == t }) else { return nil }
        var b = Builder(arch: arch)
        b.op(.intEqual, zf, [src, b.const(0, src.size)])
        let wide = src.size == 8
        if forward {
            b.op(.callother, t, [b.const(wide ? ctzllOp : ctzOp, 4), src])
        } else {
            let c = b.temp(t.size)
            b.op(.callother, c, [b.const(wide ? clzllOp : clzOp, 4), src])
            b.op(.intSub, t, [b.const(bits - 1, t.size), c])
        }
        b.ops.append(contentsOf: tail)
        return b.ops
    }
}
