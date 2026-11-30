import SeeCore
import SeeSleigh

/// Table-driven AArch64 decoder + p-code lifter. Emits the same varnodes (and, where practical,
/// the same op shapes) as SLEIGH's AARCH64 spec with its default context (PAC/BTI/MTE hidden).
/// `lift` returns false for anything not covered; the caller then falls back to SLEIGH.
struct A64Lifter {
    let t: AArch64Registers
    let addr: UInt64
    var ops: [PcodeOp] = []
    private var uniq: UInt64 = 0

    /// Temp bank of the instruction being lifted (see `AArch64Registers.tempOffset`).
    private var family: UInt64 = 0

    init(_ t: AArch64Registers, address: UInt64) {
        self.t = t
        addr = address
    }

    // MARK: Emission

    @inline(__always) func k(_ v: UInt64, _ s: Int32) -> Varnode {
        Varnode(space: t.constSpace, offset: s >= 8 ? v : v & ((1 << (UInt64(s) * 8)) - 1), size: s)
    }

    @inline(__always) mutating func tmp(_ s: Int32) -> Varnode {
        uniq &+= 1
        return Varnode(space: t.uniqueSpace, offset: AArch64Registers.tempOffset(uniq, size: s, family: family), size: s)
    }

    /// Append an op; the op list is allocated on first use (no allocation for op-less instructions).
    @inline(__always) mutating func push(_ op: PcodeOp) {
        if ops.capacity == 0 { ops.reserveCapacity(12) }
        ops.append(op)
    }

    /// One-input list, shared (no allocation) for registers and common constants.
    @inline(__always) func one(_ a: Varnode) -> [Varnode] { t.single(a) ?? [a] }

    @inline(__always) mutating func emit(_ code: PcodeOpcode, _ out: Varnode?, _ a: Varnode) {
        push(PcodeOp(opcode: code, output: out, inputs: one(a)))
    }

    @inline(__always) mutating func op(_ code: PcodeOpcode, _ s: Int32, _ a: Varnode) -> Varnode {
        let o = tmp(s)
        push(PcodeOp(opcode: code, output: o, inputs: one(a)))
        return o
    }

    @inline(__always) mutating func emit(_ code: PcodeOpcode, _ out: Varnode?, _ a: Varnode, _ b: Varnode) {
        push(PcodeOp(opcode: code, output: out, inputs: t.pair(a, b) ?? [a, b]))
    }

    @inline(__always) mutating func op(_ code: PcodeOpcode, _ s: Int32, _ a: Varnode, _ b: Varnode) -> Varnode {
        let o = tmp(s)
        push(PcodeOp(opcode: code, output: o, inputs: t.pair(a, b) ?? [a, b]))
        return o
    }

    @inline(__always) mutating func emit(_ code: PcodeOpcode, _ out: Varnode?, _ ins: Varnode...) {
        push(PcodeOp(opcode: code, output: out, inputs: ins))
    }

    @inline(__always) mutating func op(_ code: PcodeOpcode, _ s: Int32, _ ins: Varnode...) -> Varnode {
        let o = tmp(s)
        push(PcodeOp(opcode: code, output: o, inputs: ins))
        return o
    }

    @inline(__always) func ram(_ a: UInt64) -> Varnode { Varnode(space: t.ramSpace, offset: a, size: 8) }
    @inline(__always) var spaceID: Varnode { Varnode(space: t.constSpace, offset: t.ramSpaceID, size: 8) }

    @inline(__always) mutating func load(_ s: Int32, _ a: Varnode) -> Varnode {
        let o = tmp(s)
        push(PcodeOp(opcode: .load, output: o, inputs: [spaceID, a]))
        return o
    }
    @inline(__always) mutating func load(into o: Varnode, _ a: Varnode) {
        push(PcodeOp(opcode: .load, output: o, inputs: [spaceID, a]))
    }
    @inline(__always) mutating func store(_ a: Varnode, _ v: Varnode) {
        push(PcodeOp(opcode: .store, output: nil, inputs: [spaceID, a, v]))
    }

    @inline(__always) mutating func callother(_ out: Varnode?, _ name: String, _ args: [Varnode]) -> Bool {
        guard let i = t.userOps[name] else { return false }
        push(PcodeOp(opcode: .callother, output: out, inputs: [k(i, 4)] + args))
        return true
    }

    // MARK: Registers

    /// GPR `n` read as a 64-bit (`sf`) or 32-bit value. Register 31 is sp/wsp when `sp`, else zero
    /// (copied into a temp the way SLEIGH reads xzr/wzr).
    @inline(__always) mutating func gpr(_ n: Int, _ sf: Bool, sp: Bool = false) -> Varnode {
        if n == 31 {
            if sp { return sf ? t.sp : t.wsp }
            let z = tmp(sf ? 8 : 4)
            emit(.copy, z, k(0, sf ? 8 : 4))
            return z
        }
        return sf ? t.x[n] : t.w[n]
    }

    @inline(__always) func xreg(_ n: Int, sp: Bool) -> Varnode? {
        n == 31 ? (sp ? t.sp : nil) : t.x[n]
    }

    /// Rd = code(ins) for a 64-bit or 32-bit (zero-extended) result.
    @inline(__always) mutating func set(_ n: Int, _ sf: Bool, sp: Bool = false, _ code: PcodeOpcode, _ a: Varnode) {
        guard let d = xreg(n, sp: sp) else { return }
        if sf {
            emit(code, d, a)
        } else {
            let r = op(code, 4, a)
            emit(.intZext, d, r)
        }
    }

    @inline(__always) mutating func set(_ n: Int, _ sf: Bool, sp: Bool = false, _ code: PcodeOpcode, _ ins: Varnode...) {
        guard let d = xreg(n, sp: sp) else { return }
        if sf {
            push(PcodeOp(opcode: code, output: d, inputs: ins))
        } else {
            let r = tmp(4)
            push(PcodeOp(opcode: code, output: r, inputs: ins))
            emit(.intZext, d, r)
        }
    }

    /// Rd = v (COPY for 64-bit, INT_ZEXT for 32-bit values).
    @inline(__always) mutating func write(_ n: Int, _ v: Varnode, sp: Bool = false) {
        guard let d = xreg(n, sp: sp) else { return }
        emit(v.size == 8 ? .copy : .intZext, d, v)
    }

    // MARK: Flags

    mutating func addFlags(_ a: Varnode, _ b: Varnode) -> Varnode {
        emit(.intCarry, t.tmpCY, a, b)
        emit(.intSCarry, t.tmpOV, a, b)
        let r = op(.intAdd, a.size, a, b)
        resultFlags(r)
        return r
    }

    /// `subflags` with the second operand given both as the original value (`bk`, used for the
    /// carry/overflow tests like SLEIGH) and as `b` for the subtraction.
    mutating func subFlags(_ a: Varnode, _ b: Varnode, _ bk: Varnode) -> Varnode {
        emit(.intLessEqual, t.tmpCY, bk, a)
        emit(.intSBorrow, t.tmpOV, a, bk)
        let r = op(.intSub, a.size, a, b)
        resultFlags(r)
        return r
    }

    mutating func resultFlags(_ r: Varnode) {
        emit(.intSLess, t.tmpNG, r, k(0, r.size))
        emit(.intEqual, t.tmpZR, r, k(0, r.size))
    }

    /// NG/ZR/CY/OV = tmp flags (ADDS immediate commits them as CY, ZR, NG, OV in SLEIGH).
    mutating func affectFlags(addOrder: Bool = false) {
        if addOrder {
            emit(.copy, t.cy, t.tmpCY)
            emit(.copy, t.zr, t.tmpZR)
            emit(.copy, t.ng, t.tmpNG)
        } else {
            emit(.copy, t.ng, t.tmpNG)
            emit(.copy, t.zr, t.tmpZR)
            emit(.copy, t.cy, t.tmpCY)
        }
        emit(.copy, t.ov, t.tmpOV)
    }

    /// SLEIGH's setCC_NZCV: flags from the 4-bit immediate via a byte temp.
    mutating func setNZCV(_ nzcv: UInt64) {
        let u = op(.copy, 1, k(nzcv, 1))
        for (f, bit) in [(t.ng, 8), (t.zr, 4), (t.cy, 2), (t.ov, 1)] as [(Varnode, UInt64)] {
            let m = op(.intAnd, 1, u, k(bit, 1))
            emit(.intEqual, f, m, k(bit, 1))
        }
    }

    mutating func affectLogicFlags() {
        emit(.copy, t.ng, t.tmpNG)
        emit(.copy, t.zr, t.tmpZR)
        emit(.copy, t.cy, k(0, 1))
        emit(.copy, t.ov, k(0, 1))
    }

    /// Boolean for condition code `c` (0…13); nil for AL/NV.
    mutating func cond(_ c: UInt32) -> Varnode? {
        switch c {
        case 0: return t.zr
        case 1: return op(.boolNegate, 1, t.zr)
        case 2: return t.cy
        case 3: return op(.boolNegate, 1, t.cy)
        case 4: return t.ng
        case 5: return op(.boolNegate, 1, t.ng)
        case 6: return t.ov
        case 7: return op(.boolNegate, 1, t.ov)
        case 8:
            let nz = op(.boolNegate, 1, t.zr)
            return op(.boolAnd, 1, t.cy, nz)
        case 9:
            let nc = op(.boolNegate, 1, t.cy)
            return op(.boolOr, 1, nc, t.zr)
        case 10: return op(.intEqual, 1, t.ng, t.ov)
        case 11: return op(.intNotEqual, 1, t.ng, t.ov)
        case 12:
            let nz = op(.boolNegate, 1, t.zr)
            let ge = op(.intEqual, 1, t.ng, t.ov)
            return op(.boolAnd, 1, nz, ge)
        case 13:
            let lt = op(.intNotEqual, 1, t.ng, t.ov)
            return op(.boolOr, 1, t.zr, lt)
        default: return nil
        }
    }

    // MARK: Decode

    mutating func lift(_ w: UInt32) -> Bool {
        family = AArch64Registers.family(address: addr)
        switch (w >> 25) & 0xf {
        case 0b1000, 0b1001: return dataImmediate(w)
        case 0b1010, 0b1011: return branchSystem(w)
        case 0b0100, 0b0110, 0b1100, 0b1110: return loadStore(w)
        case 0b0101, 0b1101: return dataRegister(w)
        case 0b0111, 0b1111: return simdFP(w)
        case 0b0000:
            guard w >> 16 == 0 else { return false }
            let u = tmp(8)
            guard callother(u, "UndefinedInstructionException", [k(UInt64(w & 0xffff), 2), k(addr, 8)]) else { return false }
            emit(.branchind, nil, u)
            return true
        default: return false
        }
    }

    // MARK: Data processing — immediate

    mutating func dataImmediate(_ w: UInt32) -> Bool {
        let sf = w >> 31 == 1
        let size: Int32 = sf ? 8 : 4
        let bits = UInt64(size) * 8
        let rdn = Int(w & 31), rn = Int((w >> 5) & 31)
        switch (w >> 23) & 7 {
        case 0, 1:
            guard rdn != 31 else { return false }
            let lo = UInt64((w >> 29) & 3), hi = UInt64((w >> 5) & 0x7ffff)
            let imm = sext((hi << 2) | lo, 21)
            let value = sf ? (addr & ~0xfff) &+ (imm << 12) : addr &+ imm
            emit(.copy, t.x[rdn], k(value, 8))
            return true
        case 2:
            let sub = (w >> 30) & 1 == 1, s = (w >> 29) & 1 == 1, shifted = (w >> 22) & 1 == 1
            let imm12 = UInt64((w >> 10) & 0xfff)
            let imm = imm12 << (shifted ? 12 : 0)
            let n = gpr(rn, sf, sp: true)
            if !sub && !s && imm == 0 && (rdn == 31 || rn == 31) {
                // MOV to/from SP
                guard sf else { return false }
                emit(.copy, rdn == 31 ? t.sp : t.x[rdn], n)
                return true
            }
            // LSL #12 immediates are shifted in p-code, like SLEIGH.
            let iv = shifted ? op(.intLeft, size, k(imm12, size), k(12, size)) : k(imm, size)
            if !sub {
                let u = tmp(size)
                emit(.copy, u, iv)
                let r = addFlags(n, u)
                if s { write(rdn, r); affectFlags(addOrder: sf) } else { write(rdn, r, sp: true) }
            } else if !s {
                set(rdn, sf, sp: true, .intSub, n, iv)
            } else {
                let u = tmp(size)
                emit(.copy, u, iv)
                let r = subFlags(n, u, rdn == 31 && !sf && !shifted ? iv : u)
                write(rdn, r)
                affectFlags()
            }
            return true
        case 4:
            let opc = (w >> 29) & 3, nBit = (w >> 22) & 1
            if !sf && nBit == 1 { return false }
            guard let imm = decodeBitMasks(n: nBit, imms: (w >> 10) & 63, immr: (w >> 16) & 63, bits: Int(bits)) else { return false }
            let src = gpr(rn, sf)
            switch opc {
            case 0: set(rdn, sf, sp: true, .intAnd, src, k(imm, size))
            case 1: set(rdn, sf, sp: true, .intOr, src, k(imm, size))
            case 2: set(rdn, sf, sp: true, .intXor, src, k(imm, size))
            default:
                let r = op(.intAnd, size, src, k(imm, size))
                resultFlags(r)
                write(rdn, r)
                affectLogicFlags()
            }
            return true
        case 5:
            let opc = (w >> 29) & 3, hw = UInt64((w >> 21) & 3)
            if !sf && hw > 1 { return false }
            let imm = UInt64((w >> 5) & 0xffff) << (hw * 16)
            let mask: UInt64 = sf ? .max : 0xffff_ffff
            switch opc {
            case 0: if rdn != 31 { emit(.copy, t.x[rdn], k(~imm & mask, 8)) }
            case 2: if rdn != 31 { emit(.copy, t.x[rdn], k(imm, 8)) }
            case 3:
                guard rdn != 31 else { return true }
                let keep = ~(UInt64(0xffff) << (hw * 16)) & mask
                if sf {
                    emit(.intAnd, t.x[rdn], t.x[rdn], k(keep, 8))
                    emit(.intOr, t.x[rdn], t.x[rdn], k(imm, 8))
                } else {
                    let u = op(.intAnd, 4, t.w[rdn], k(keep, 4))
                    emit(.intOr, u, u, k(imm, 4))
                    emit(.intZext, t.x[rdn], u)
                }
            default: return false
            }
            return true
        case 6:
            return bitfield(w, sf: sf, rdn: rdn, rn: rn)
        case 7:
            guard (w >> 29) & 3 == 0, (w >> 21) & 1 == 0, (w >> 22) & 1 == w >> 31 else { return false }
            let rm = Int((w >> 16) & 31), lsb = UInt64((w >> 10) & 63)
            if !sf && lsb >= 32 { return false }
            let a = gpr(rn, sf), b = rn == rm ? a : gpr(rm, sf)
            let lo = op(.intRight, size, b, k(lsb, size))
            let sh = op(.intSub, size, k(bits, size), k(lsb, size))
            let hi = op(.intLeft, size, a, sh)
            set(rdn, sf, .intOr, lo, hi)
            return true
        default:
            return false
        }
    }

    mutating func bitfield(_ w: UInt32, sf: Bool, rdn: Int, rn: Int) -> Bool {
        let opc = (w >> 29) & 3
        guard opc != 3, (w >> 22) & 1 == w >> 31 else { return false }
        let size: Int32 = sf ? 8 : 4
        let bits = UInt64(size) * 8
        let immr = UInt64((w >> 16) & 63), imms = UInt64((w >> 10) & 63)
        if !sf && (immr >= 32 || imms >= 32) { return false }
        switch opc {
        case 2: // UBFM
            if imms == bits - 1 {
                let src = gpr(rn, sf)
                set(rdn, sf, .intRight, src, k(immr, size))
            } else if imms + 1 == immr {
                let src = gpr(rn, sf)
                set(rdn, sf, .intLeft, src, k(bits - 1 - imms, size))
            } else if immr == 0 && !sf && (imms == 7 || imms == 15) {
                let src = gpr(rn, sf)
                let u = op(.copy, 4, src)
                guard rdn != 31 else { return true }
                emit(.intZext, t.x[rdn], Varnode(space: u.space, offset: u.offset, size: imms == 7 ? 1 : 2))
            } else {
                // UBFX/UBFIZ: SLEIGH's ROR(src, immr) & wmask & tmask.
                guard let (wmask, tmask) = bitfieldMasks(n: (w >> 22) & 1, imms: imms, immr: immr, bits: bits) else { return false }
                let src = op(.copy, size, gpr(rn, sf))
                let lo = op(.intRight, size, src, k(immr, size))
                let n = op(.intSub, size, k(bits, size), k(immr, size))
                let hi = op(.intLeft, size, src, n)
                let r = op(.intOr, size, lo, hi)
                let m = op(.intAnd, size, r, k(wmask, size))
                set(rdn, sf, .intAnd, m, k(tmask, size))
            }
        case 0: // SBFM
            if imms == bits - 1 {
                let src = gpr(rn, sf)
                set(rdn, sf, .intSRight, src, k(immr, size))
            } else if immr == 0 && (imms == 7 || imms == 15 || (imms == 31 && sf)) {
                if imms == 31 {
                    guard rn != 31 else { return false }
                    guard rdn != 31 else { return true }
                    emit(.intSext, t.x[rdn], t.w[rn])
                } else {
                    let src = gpr(rn, false)
                    let u = op(.copy, 4, src)
                    let part = Varnode(space: u.space, offset: u.offset, size: imms == 7 ? 1 : 2)
                    if sf {
                        guard rdn != 31 else { return true }
                        emit(.intSext, t.x[rdn], part)
                    } else {
                        let e = op(.intSext, 4, part)
                        write(rdn, e)
                    }
                }
            } else if imms >= immr {
                // SBFX
                let src = gpr(rn, sf)
                let sh = bits - 1 - imms
                let u = op(.intLeft, size, src, k(sh, size))
                set(rdn, sf, .intSRight, u, k(sh + immr, size))
            } else {
                // SBFIZ / generic SBFM: SLEIGH's (Replicate(src<S>) & ~tmask) | (ROR(src, R) & wmask & tmask).
                guard let (wmask, tmask) = bitfieldMasks(n: (w >> 22) & 1, imms: imms, immr: immr, bits: bits) else { return false }
                let ut = op(.copy, size, k(tmask, size))
                let us = op(.copy, size, gpr(rn, sf))
                let r1 = op(.intRight, size, us, k(immr, size))
                let s1 = op(.intSub, size, k(bits, size), k(immr, size))
                let l1 = op(.intLeft, size, us, s1)
                let o1 = op(.intOr, size, r1, l1)
                let bot = op(.intAnd, size, o1, k(wmask, size))
                let t1 = op(.intRight, size, us, k(imms, size))
                let t2 = op(.intAnd, size, t1, k(1, size))
                let m1 = op(.int2Comp, size, k(1, size))
                let top = op(.intMult, size, t2, m1)
                let nt = op(.intNegate, size, ut)
                let a = op(.intAnd, size, top, nt)
                let b = op(.intAnd, size, bot, ut)
                set(rdn, sf, .intOr, a, b)
            }
        default: // BFM
            guard rdn != 31 else { return true }
            let cur = sf ? t.x[rdn] : t.w[rdn]
            if imms >= immr {
                // BFXIL
                let src = gpr(rn, sf)
                let d = op(.intSub, size, k(bits, size), k(imms - immr + 1, size))
                let m = op(.intRight, size, k(ones(bits), size), d)
                let f = op(.intRight, size, src, k(immr, size))
                let f2 = op(.intAnd, size, f, m)
                let nm = op(.intNegate, size, m)
                let kept = op(.intAnd, size, cur, nm)
                set(rdn, sf, .intOr, kept, f2)
            } else {
                // Generic BFM, as SLEIGH: bot = (dst & ~wmask) | (ROR(src, R) & wmask);
                // result = (dst & ~tmask) | (bot & tmask).
                guard let (wmask, tmask) = bitfieldMasks(n: (w >> 22) & 1, imms: imms, immr: immr, bits: bits) else { return false }
                let uw = op(.copy, size, k(wmask, size))
                let ut = op(.copy, size, k(tmask, size))
                let ud = op(.copy, size, cur)
                let us = op(.copy, size, gpr(rn, sf))
                let nw = op(.intNegate, size, uw)
                let a1 = op(.intAnd, size, ud, nw)
                let r1 = op(.intRight, size, us, k(immr, size))
                let s1 = op(.intSub, size, k(bits, size), k(immr, size))
                let l1 = op(.intLeft, size, us, s1)
                let o1 = op(.intOr, size, r1, l1)
                let a2 = op(.intAnd, size, o1, uw)
                let bot = op(.intOr, size, a1, a2)
                let nt = op(.intNegate, size, ut)
                let a3 = op(.intAnd, size, ud, nt)
                let a4 = op(.intAnd, size, bot, ut)
                set(rdn, sf, .intOr, a3, a4)
            }
        }
        return true
    }

    // MARK: Branches, exceptions, system

    mutating func branchSystem(_ w: UInt32) -> Bool {
        if w & 0x7c00_0000 == 0x1400_0000 {
            let target = addr &+ (sext(UInt64(w & 0x3ff_ffff), 26) << 2)
            if w >> 31 == 1 {
                emit(.intAdd, t.x[30], k(addr, 8), k(4, 8))
                emit(.call, nil, ram(target))
            } else {
                emit(.branch, nil, ram(target))
            }
            return true
        }
        if w & 0x7e00_0000 == 0x3400_0000 {
            let rt = Int(w & 31)
            guard rt != 31 else { return false }
            let sf = w >> 31 == 1
            let target = addr &+ (sext(UInt64((w >> 5) & 0x7ffff), 19) << 2)
            let r = sf ? t.x[rt] : t.w[rt]
            let c = op((w >> 24) & 1 == 1 ? .intNotEqual : .intEqual, 1, r, k(0, r.size))
            emit(.cbranch, nil, ram(target), c)
            return true
        }
        if w & 0x7e00_0000 == 0x3600_0000 {
            let rt = Int(w & 31)
            guard rt != 31 else { return false }
            let b5 = w >> 31
            let bit = UInt64((b5 << 5) | ((w >> 19) & 31))
            let target = addr &+ (sext(UInt64((w >> 5) & 0x3fff), 14) << 2)
            let r = b5 == 1 ? t.x[rt] : t.w[rt]
            let s = r.size
            let u1 = op(.intRight, s, r, k(bit, 4))
            let u2 = op(.intAnd, s, u1, k(1, s))
            let u3 = op(.intEqual, 1, u2, k(0, s))
            let u4 = op(.intEqual, 1, u3, k((w >> 24) & 1 == 1 ? 0 : 1, 1))
            emit(.cbranch, nil, ram(target), u4)
            return true
        }
        if w & 0xff00_0010 == 0x5400_0000 {
            let target = addr &+ (sext(UInt64((w >> 5) & 0x7ffff), 19) << 2)
            guard let c = cond(w & 15) else { return false }
            emit(.cbranch, nil, ram(target), c)
            return true
        }
        if w & 0xfe00_0000 == 0xd600_0000 {
            guard (w >> 16) & 31 == 31 else { return false }
            let opc = (w >> 21) & 15, op3 = (w >> 10) & 63, rn = Int((w >> 5) & 31), op4 = w & 31
            let plain = op3 == 0 && op4 == 0
            let pacZ = (op3 == 2 || op3 == 3) && op4 == 31
            let pacReg = op3 == 2 || op3 == 3
            switch opc {
            case 0, 8:
                guard (opc == 0 ? plain || pacZ : pacReg), rn != 31 else { return false }
                emit(.copy, t.pc, t.x[rn])
                emit(.branchind, nil, t.pc)
            case 1, 9:
                guard (opc == 1 ? plain || pacZ : pacReg), rn != 31 else { return false }
                emit(.copy, t.pc, t.x[rn])
                emit(.intAdd, t.x[30], k(addr, 8), k(4, 8))
                emit(.callind, nil, t.pc)
            case 2:
                guard (plain && rn != 31) || (pacZ && rn == 31) else { return false }
                emit(.copy, t.pc, t.x[pacZ ? 30 : rn])
                emit(.return, nil, t.pc)
            default:
                return false
            }
            return true
        }
        if w & 0xffe0_001f == 0xd400_0001 {
            return callother(nil, "CallSupervisor", [k(UInt64((w >> 5) & 0xffff), 2)])
        }
        if w & 0xffe0_001f == 0xd420_0000 {
            guard callother(t.pc, "SoftwareBreakpoint", [k(UInt64((w >> 5) & 0xffff), 2), k(addr &+ 4, 8)]) else { return false }
            emit(.branchind, nil, t.pc)
            return true
        }
        if w & 0xffd0_0000 == 0xd510_0000 {
            // MRS / MSR (register)
            let rt = Int(w & 31)
            guard rt != 31 else { return false }
            let enc = UInt16((w >> 5) & 0xffff)
            let fields = [(w >> 19) & 3, (w >> 16) & 7, (w >> 12) & 15, (w >> 8) & 15, (w >> 5) & 7].map { k(UInt64($0), 1) }
            if (w >> 21) & 1 == 1 {
                if let r = t.systemRead[enc] {
                    emit(.copy, t.x[rt], r)
                } else {
                    let u = tmp(8)
                    guard callother(u, "UnkSytemRegRead", fields) else { return false }
                    emit(.copy, t.x[rt], u)
                }
            } else if let r = t.systemWrite[enc] {
                emit(.copy, r, t.x[rt])
            } else {
                let u = tmp(8)
                guard callother(u, "UnkSytemRegWrite", fields + [t.x[rt]]) else { return false }
                emit(.copy, u, t.x[rt])
            }
            return true
        }
        if w & 0xffff_f0ff == 0xd503_30bf {
            let crm = UInt64((w >> 8) & 15)
            return callother(nil, "DataMemoryBarrier", [k(crm >> 2, 1), k(crm & 3, 1)])
        }
        if w & 0xffff_f0ff == 0xd503_309f {
            let crm = UInt64((w >> 8) & 15)
            return callother(nil, "DataSynchronizationBarrier", [k(crm >> 2, 1), k(crm & 3, 1)])
        }
        if w == 0xd503_3fdf {
            _ = op(.copy, 4, k(15, 4))
            return callother(nil, "InstructionSynchronizationBarrier", [])
        }
        if w & 0xffff_f01f == 0xd503_201f {
            // Hints: NOP, PAC*/AUT* 1716/SP/Z, XPACLRI, BTI — no p-code with PAC/BTI hidden.
            switch (w >> 5) & 0x7f {
            case 0, 0x07, 0x08, 0x0a, 0x0c, 0x0e, 0x18...0x1f, 0x20, 0x22, 0x24, 0x26: return true
            default: return false
            }
        }
        return false
    }

    // MARK: Data processing — register

    /// Operand 2 of the shifted-register forms; nil for an unallocated shift.
    mutating func shifted(_ rm: Int, _ sf: Bool, _ shift: UInt32, _ amount: UInt64) -> Varnode? {
        let size: Int32 = sf ? 8 : 4
        let m = gpr(rm, sf)
        guard amount != 0 else { return m }
        switch shift {
        case 0: return op(.intLeft, size, m, k(amount, 4))
        case 1: return op(.intRight, size, m, k(amount, 4))
        case 2: return op(.intSRight, size, m, k(amount, 4))
        default:
            let lo = op(.intRight, size, m, k(amount, 4))
            let n = op(.intSub, 4, k(UInt64(size) * 8, 4), k(amount, 4))
            let hi = op(.intLeft, size, m, n)
            return op(.intOr, size, lo, hi)
        }
    }

    mutating func dataRegister(_ w: UInt32) -> Bool {
        let sf = w >> 31 == 1
        let size: Int32 = sf ? 8 : 4
        let rdn = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
        let op2 = (w >> 21) & 15
        if (w >> 28) & 1 == 0 {
            let amount = UInt64((w >> 10) & 63)
            if op2 & 8 == 0 {
                // Logical (shifted register)
                if !sf && amount >= 32 { return false }
                let opc = (w >> 29) & 3, invert = (w >> 21) & 1 == 1
                let shift = (w >> 22) & 3
                if opc == 1 && rn == 31 && amount == 0 && shift == 0 {
                    guard rdn != 31 else { return true }
                    let m = gpr(rm, sf)
                    if invert { set(rdn, sf, .intNegate, m) } else { write(rdn, m) }
                    return true
                }
                guard var m = shifted(rm, sf, shift, amount) else { return false }
                if invert {
                    let ones = op(.int2Comp, size, k(1, size))
                    m = op(.intXor, size, m, ones)
                }
                let n = gpr(rn, sf)
                switch opc {
                case 0: set(rdn, sf, .intAnd, n, m)
                case 1: set(rdn, sf, .intOr, n, m)
                case 2: set(rdn, sf, .intXor, n, m)
                default:
                    let r = op(.intAnd, size, n, m)
                    resultFlags(r)
                    write(rdn, r)
                    affectLogicFlags()
                }
                return true
            }
            let sub = (w >> 30) & 1 == 1, s = (w >> 29) & 1 == 1
            let m: Varnode
            let n: Varnode
            if op2 & 1 == 0 {
                // Add/subtract (shifted register)
                let shift = (w >> 22) & 3
                guard shift != 3, sf || amount < 32 else { return false }
                if sub && rn == 31 && !s {
                    // NEG
                    guard let sh = shifted(rm, sf, shift, amount) else { return false }
                    set(rdn, sf, .int2Comp, sh)
                    return true
                }
                guard let sh = shifted(rm, sf, shift, amount) else { return false }
                // SLEIGH copies operand 2 for ADD/ADDS and SUBS (not SUB/CMP).
                m = !sub || (s && rdn != 31) ? op(.copy, size, sh) : sh
                n = gpr(rn, sf)
            } else {
                // Add/subtract (extended register)
                guard (w >> 22) & 3 == 0 else { return false }
                let option = (w >> 13) & 7, imm3 = UInt64((w >> 10) & 7)
                guard imm3 <= 4 else { return false }
                var e: Varnode
                if option & 3 == 3 || (!sf && option & 3 == 2) {
                    e = op(.copy, size, gpr(rm, sf))
                } else {
                    let src = gpr(rm, false)
                    let width: Int32 = [1, 2, 4][Int(option & 3)]
                    let part: Varnode
                    if width == 4 { part = src } else {
                        let u = op(.copy, 4, src)
                        part = Varnode(space: u.space, offset: u.offset, size: width)
                    }
                    e = op(option & 4 == 0 ? .intZext : .intSext, size, part)
                }
                let sh = op(.copy, size, e)
                emit(.intLeft, sh, sh, k(imm3, 8))
                m = sub ? sh : op(.copy, size, sh)
                n = gpr(rn, sf, sp: true)
            }
            let extended = op2 & 1 == 1
            if !sub {
                let r = addFlags(n, m)
                if s { write(rdn, r); affectFlags() } else { write(rdn, r, sp: extended) }
            } else if !s {
                set(rdn, sf, sp: extended, .intSub, n, m)
            } else {
                let r = subFlags(n, m, m)
                write(rdn, r)
                affectFlags()
            }
            return true
        }
        switch op2 {
        case 2:
            // Conditional compare
            guard (w >> 29) & 1 == 1, (w >> 10) & 1 == 0, (w >> 4) & 1 == 0 else { return false }
            guard let c0 = cond((w >> 12) & 15) else { return false }
            let nzcv = UInt64(w & 15)
            let c = op(.copy, 1, c0)
            setNZCV(nzcv)
            let nc = op(.boolNegate, 1, c)
            emit(.cbranch, nil, ram(addr &+ 4), nc)
            let a = gpr(rn, sf)
            let b = (w >> 11) & 1 == 1 ? k(UInt64(rm), size) : gpr(rm, sf)
            if (w >> 30) & 1 == 1 { _ = subFlags(a, b, b) } else { _ = addFlags(a, b) }
            affectFlags()
            return true
        case 4:
            // Conditional select
            guard (w >> 29) & 1 == 0, (w >> 11) & 1 == 0 else { return false }
            let inv = (w >> 30) & 1 == 1, inc = (w >> 10) & 1 == 1
            let cc = (w >> 12) & 15
            if !inv && inc && rn == 31 && rm == 31 {
                // CSET
                guard cc < 14, rdn != 31, let c = cond(cc ^ 1) else { return cc < 14 && rdn == 31 }
                emit(.intZext, t.x[rdn], c)
                return true
            }
            if inv && !inc && rn == 31 && rm == 31 {
                // CSETM
                guard cc < 14, let c = cond(cc ^ 1) else { return false }
                _ = op(.copy, size, k(0, size))
                _ = op(.copy, size, k(0, size))
                let z = op(.intZext, size, c)
                let m1 = op(.int2Comp, size, k(1, size))
                set(rdn, sf, .intMult, z, m1)
                return true
            }
            if rn == rm && rn != 31 && cc < 14 && (inc || inv) {
                // CINC / CINV / CNEG
                let n = gpr(rn, sf)
                let u = tmp(size)
                if inc && !inv {
                    guard let c = cond(cc ^ 1) else { return false }
                    emit(.copy, u, n)
                    let nc = op(.boolNegate, 1, c)
                    emit(.cbranch, nil, k(2, 4), nc)
                    emit(.intAdd, u, n, k(1, size))
                } else {
                    emit(inc ? .int2Comp : .intNegate, u, n)
                    guard let c = cond(cc ^ 1) else { return false }
                    emit(.cbranch, nil, k(2, 4), c)
                    emit(.copy, u, n)
                }
                write(rdn, u)
                return true
            }
            guard let c = cond(cc) else { return false }
            // SLEIGH reads a 64-bit zero register as a constant here, a 32-bit one via a temp
            // (made before the Rn copy).
            let m = rm == 31 && sf ? k(0, size) : gpr(rm, sf)
            let u = tmp(size)
            emit(.copy, u, gpr(rn, sf))
            emit(.cbranch, nil, k(2, 4), c)
            switch (inv, inc) {
            case (false, false): emit(.copy, u, m)
            case (false, true): emit(.intAdd, u, m, k(1, size))
            case (true, false): emit(.intNegate, u, m)
            case (true, true): emit(.int2Comp, u, m)
            }
            write(rdn, u)
            return true
        case 6:
            guard (w >> 29) & 1 == 0 else { return false }
            let opcode = (w >> 10) & 63
            if (w >> 30) & 1 == 0 {
                // Data processing (2 source)
                switch opcode {
                case 2, 3:
                    let n = gpr(rn, sf), m = gpr(rm, sf)
                    let u = tmp(size)
                    emit(.copy, u, k(0, size))
                    let z = op(.intEqual, 1, m, k(0, size))
                    emit(.cbranch, nil, k(2, 4), z)
                    emit(opcode == 2 ? .intDiv : .intSDiv, u, n, m)
                    write(rdn, u)
                case 8, 9, 10, 11:
                    let n = gpr(rn, sf), m = gpr(rm, sf)
                    var amt = op(.intAnd, size, m, k(sf ? 63 : 31, size))
                    if !sf { amt = op(.intZext, 8, amt) }
                    if opcode == 11 {
                        let lo = op(.intRight, size, n, amt)
                        let sh = op(.intSub, amt.size, k(UInt64(size) * 8, amt.size), amt)
                        let hi = op(.intLeft, size, n, sh)
                        set(rdn, sf, .intOr, lo, hi)
                    } else {
                        set(rdn, sf, [PcodeOpcode.intLeft, .intRight, .intSRight][Int(opcode - 8)], n, amt)
                    }
                default:
                    return false
                }
                return true
            }
            // Data processing (1 source)
            let opcode2 = (w >> 16) & 31
            if opcode2 == 1 {
                // PAC/AUT/XPAC: hidden with the default context.
                guard sf else { return false }
                switch opcode {
                case 0...7: return true
                case 8...17: return rn == 31
                default: return false
                }
            }
            guard opcode2 == 0 else { return false }
            switch opcode {
            case 4:
                guard rdn != 31 else { return true }
                emit(.lzcount, t.x[rdn], gpr(rn, sf))
            case 0, 1, 2, 3:
                if opcode == 3 && !sf { return false }
                var v = op(.copy, size, gpr(rn, sf))
                if opcode == 0 {
                    for (m, s) in [(0xaaaa_aaaa_aaaa_aaaa, 1), (0xcccc_cccc_cccc_cccc, 2), (0xf0f0_f0f0_f0f0_f0f0, 4)] as [(UInt64, UInt64)] {
                        v = swapStep(v, m, s)
                    }
                }
                let byteSteps: [(UInt64, UInt64)] = [(0xff00_ff00_ff00_ff00, 8), (0xffff_0000_ffff_0000, 16), (0xffff_ffff_0000_0000, 32)]
                // rbit/rev: full byte reverse; rev16: bytes in halfwords; rev32 (64-bit): bytes in words.
                let n = opcode == 0 || opcode == 3 || (opcode == 2 && !sf) ? (sf ? 3 : 2) : Int(opcode)
                for i in 0..<n { v = swapStep(v, byteSteps[i].0, byteSteps[i].1) }
                write(rdn, v)
            default:
                return false
            }
            return true
        case 8...15:
            // Data processing (3 source)
            guard (w >> 29) & 3 == 0 else { return false }
            let op31 = (w >> 21) & 7, o0 = (w >> 15) & 1 == 1, ra = Int((w >> 10) & 31)
            switch op31 {
            case 0:
                let n = gpr(rn, sf), m = gpr(rm, sf)
                if ra == 31 && !o0 {
                    set(rdn, sf, .intMult, n, m)
                } else {
                    let p = op(.intMult, size, n, m)
                    let a = gpr(ra, sf)
                    if !sf && !o0 {
                        // SLEIGH's 32-bit MADD also computes add carry/overflow into tmpCY/tmpOV.
                        emit(.intCarry, t.tmpCY, a, p)
                        emit(.intSCarry, t.tmpOV, a, p)
                    }
                    set(rdn, sf, o0 ? .intSub : .intAdd, a, p)
                }
            case 1, 5:
                guard sf else { return false }
                let ext: PcodeOpcode = op31 == 1 ? .intSext : .intZext
                // SMNEGL/UMNEGL: SLEIGH also sets tmpCY/tmpOV; leave them to SLEIGH.
                if ra == 31 && o0 { return false }
                let n = op(ext, 8, gpr(rn, false)), m = op(ext, 8, gpr(rm, false))
                if ra == 31 && !o0 {
                    set(rdn, true, .intMult, n, m)
                } else {
                    let p = op(.intMult, 8, n, m)
                    set(rdn, true, o0 ? .intSub : .intAdd, gpr(ra, true), p)
                }
            case 2, 6:
                guard sf, !o0 else { return false }
                let ext: PcodeOpcode = op31 == 2 ? .intSext : .intZext
                let n = op(ext, 16, gpr(rn, true)), m = op(ext, 16, gpr(rm, true))
                let p = op(.intMult, 16, n, m)
                set(rdn, true, .subpiece, p, k(8, 4))
            default:
                return false
            }
            return true
        default:
            return false
        }
    }

    mutating func swapStep(_ v: Varnode, _ mask: UInt64, _ shift: UInt64) -> Varnode {
        let s = v.size
        let m = s == 8 ? mask : mask & 0xffff_ffff
        let a = op(.intAnd, s, v, k(m, s))
        let b = op(.intRight, s, a, k(shift, s))
        let c = op(.intAnd, s, v, k(~m & (s == 8 ? .max : 0xffff_ffff), s))
        let d = op(.intLeft, s, c, k(shift, s))
        return op(.intOr, s, b, d)
    }

    // MARK: Loads and stores

    /// Zero the bytes of vector register `n` above its low `s` bytes (SLEIGH's zext_z* macros).
    mutating func zeroUpper(_ n: Int, _ s: Int32) {
        let base = t.vBase &+ UInt64(n) &* t.vStride
        var off = Int32(s)
        if off < 8 { emit(.copy, Varnode(space: t.registerSpace, offset: base &+ UInt64(off), size: 8 - off), k(0, 8 - off)); off = 8 }
        while off < t.vSize {
            emit(.copy, Varnode(space: t.registerSpace, offset: base &+ UInt64(off), size: 8), k(0, 8))
            off += 8
        }
    }

    mutating func loadStore(_ w: UInt32) -> Bool {
        let op0 = w >> 28, vec = (w >> 26) & 1 == 1, op2 = (w >> 23) & 3
        let rt = Int(w & 31), rn = Int((w >> 5) & 31)
        switch op0 & 3 {
        case 0:
            guard !vec, op2 >> 1 == 0 else { return false }
            return exclusive(w)
        case 1:
            guard op2 >> 1 == 0 else { return false }
            let opc = w >> 30
            let a = k(addr &+ (sext(UInt64((w >> 5) & 0x7ffff), 19) << 2), 8)
            if vec {
                guard opc < 3 else { return false }
                let s: Int32 = [4, 8, 16][Int(opc)]
                load(into: t.v(rt, s), a)
                zeroUpper(rt, s)
                return true
            }
            switch opc {
            case 0: let v = load(4, a); write(rt, v)
            case 1: if rt == 31 { _ = load(8, a) } else { load(into: t.x[rt], a) }
            case 2: let v = load(4, a); if rt != 31 { emit(.intSext, t.x[rt], v) }
            default: return false
            }
            return true
        case 2:
            return pair(w, vec: vec, mode: op2, rt: rt, rn: rn)
        default:
            return single(w, vec: vec, rt: rt, rn: rn)
        }
    }

    mutating func exclusive(_ w: UInt32) -> Bool {
        let size = w >> 30, o2 = (w >> 23) & 1, l = (w >> 22) & 1, o1 = (w >> 21) & 1, o0 = (w >> 15) & 1
        let rt = Int(w & 31), rn = Int((w >> 5) & 31)
        // LDAR/STLR, and LDXR/LDAXR as plain loads.
        guard o1 == 0, (w >> 16) & 31 == 31, (w >> 10) & 31 == 31, o2 == 1 ? o0 == 1 : l == 1 else { return false }
        let s = Int32(1 << size)
        let base = rn == 31 ? t.sp : t.x[rn]
        if l == 1 {
            // LDAR*
            guard rt != 31 else { return false }
            if s == 8 { load(into: t.x[rt], base) } else {
                let v = load(s, base)
                emit(.intZext, t.x[rt], v)
            }
        } else {
            // STLR*
            guard rt != 31 else { return false }
            if s >= 4 { store(base, s == 8 ? t.x[rt] : t.w[rt]) } else { return false }
        }
        return true
    }

    mutating func pair(_ w: UInt32, vec: Bool, mode: UInt32, rt: Int, rn: Int) -> Bool {
        let opc = w >> 30, isLoad = (w >> 22) & 1 == 1
        let rt2 = Int((w >> 10) & 31)
        let s: Int32
        var signed = false
        if vec {
            guard opc < 3 else { return false }
            s = [4, 8, 16][Int(opc)]
        } else {
            switch opc {
            case 0: s = 4
            case 1: guard isLoad, mode != 0 else { return false }; s = 4; signed = true
            case 2: s = 8
            default: return false
            }
        }
        if isLoad && !vec && (rt == 31 || rt2 == 31) { return false }
        let off = sext(UInt64((w >> 15) & 0x7f), 7) &* UInt64(s)
        let base = rn == 31 ? t.sp : t.x[rn]
        var v1 = Varnode(space: 0, offset: 0, size: 0), v2 = v1
        if !isLoad {
            if vec { v1 = t.v(rt, s); v2 = t.v(rt2, s) } else {
                let r1 = gpr(rt, s == 8), r2 = gpr(rt2, s == 8)
                v1 = op(.copy, s, r1); v2 = op(.copy, s, r2)
            }
        }
        let a: Varnode
        switch mode {
        case 1:
            a = op(.copy, 8, base)
            emit(.intAdd, base, base, k(off, 8))
        case 3:
            emit(.intAdd, base, base, k(off, 8))
            a = base
        default:
            a = off == 0 ? op(.copy, 8, base) : op(.intAdd, 8, base, k(off, 8))
        }
        if isLoad {
            if vec {
                load(into: t.v(rt, s), a)
                zeroUpper(rt, s)
                let a2 = op(.intAdd, 8, a, k(UInt64(s), 8))
                load(into: t.v(rt2, s), a2)
                zeroUpper(rt2, s)
            } else {
                var l1 = load(s, a)
                if s == 4 { l1 = op(signed ? .intSext : .intZext, 8, l1) }
                let a2 = op(.intAdd, 8, a, k(UInt64(s), 8))
                var l2 = load(s, a2)
                if s == 4 { l2 = op(signed ? .intSext : .intZext, 8, l2) }
                emit(.copy, t.x[rt], l1)
                emit(.copy, t.x[rt2], l2)
            }
        } else {
            store(a, v1)
            let a2 = op(.intAdd, 8, a, k(UInt64(s), 8))
            store(a2, v2)
        }
        return true
    }

    /// Value stored by STR*: the register (or a copy of it), or a temp holding its low bytes.
    mutating func storeData(_ rt: Int, _ s: Int32, vec: Bool, copy: Bool) -> Varnode {
        if vec { return t.v(rt, s) }
        if s >= 4 {
            let r = gpr(rt, s == 8)
            return copy && rt != 31 ? op(.copy, s, r) : r
        }
        let u = op(.copy, 4, gpr(rt, false))
        return Varnode(space: u.space, offset: u.offset, size: s)
    }

    mutating func single(_ w: UInt32, vec: Bool, rt: Int, rn: Int) -> Bool {
        let size = w >> 30, opc = (w >> 22) & 3
        // Access size, direction, and extension of the loaded value.
        let s: Int32
        let isLoad: Bool
        var signTo: Int32 = 0
        if vec {
            if opc >= 2 { guard size == 0 else { return false }; s = 16 } else { s = Int32(1 << size) }
            isLoad = opc & 1 == 1
        } else {
            s = Int32(1 << size)
            switch opc {
            case 0: isLoad = false
            case 1: isLoad = true
            case 2: guard size < 3 else { return false }; isLoad = true; signTo = 8
            default:
                // LDRS{B,H} Wt. SLEIGH sign-extends into all of Xt, except LDURSB, which it
                // zero-extends; match it.
                guard size < 2 else { return false }
                isLoad = true
                let unscaled = (w >> 24) & 1 == 0 && (w >> 21) & 1 == 0 && (w >> 10) & 3 == 0
                signTo = unscaled && size == 0 ? 0 : 8
            }
        }
        let base = rn == 31 ? t.sp : t.x[rn]
        let unsignedOffset = (w >> 24) & 1 == 1
        let registerOffset = !unsignedOffset && (w >> 21) & 1 == 1
        let mode = (w >> 10) & 3
        if registerOffset ? mode != 2 : (!unsignedOffset && mode == 2) { return false }
        // SLEIGH reads store data before the address (copying it) for the unscaled and
        // pre/post-indexed forms, and after it for the offset forms.
        let dataFirst = !unsignedOffset || (s < 4 && !vec && (w >> 10) & 0xfff != 0)
        var data: Varnode?
        if !isLoad && dataFirst { data = storeData(rt, s, vec: vec, copy: true) }
        let a: Varnode
        if unsignedOffset {
            let off = UInt64((w >> 10) & 0xfff) << UInt64(s.trailingZeroBitCount)
            a = off == 0 ? op(.copy, 8, base) : op(.intAdd, 8, base, k(off, 8))
        } else if !registerOffset {
            let imm = sext(UInt64((w >> 12) & 0x1ff), 9)
            switch mode {
            case 0: a = imm == 0 ? op(.copy, 8, base) : op(.intAdd, 8, base, k(imm, 8))
            case 1:
                a = op(.copy, 8, base)
                emit(.intAdd, base, base, k(imm, 8))
            default:
                emit(.intAdd, base, base, k(imm, 8))
                a = base
            }
        } else {
            let option = (w >> 13) & 7, rm = Int((w >> 16) & 31)
            let amount = (w >> 12) & 1 == 1 ? UInt64(s.trailingZeroBitCount) : 0
            if vec && option == 3 {
                let sh = op(.intLeft, 8, gpr(rm, true), k(amount, 1))
                a = op(.intAdd, 8, base, sh)
            } else {
            let e: Varnode
            switch option {
            case 3, 7: e = op(.copy, 8, gpr(rm, true))
            case 2: e = op(.intZext, 8, gpr(rm, false))
            case 6: e = op(.intSext, 8, gpr(rm, false))
            default: return false
            }
            let sh = op(.copy, 8, e)
            emit(.intLeft, sh, sh, k(amount, 8))
            a = op(.intAdd, 8, base, sh)
            }
        }
        if !isLoad && !dataFirst { data = storeData(rt, s, vec: vec, copy: false) }
        if let data {
            store(a, data)
        } else if vec {
            load(into: t.v(rt, s), a)
            zeroUpper(rt, s)
        } else if s == 8 && rt != 31 {
            load(into: t.x[rt], a)
        } else {
            let v = load(s, a)
            if rt != 31 {
                emit(signTo != 0 ? .intSext : .intZext, t.x[rt], v)
            }
        }
        return true
    }

    // MARK: SIMD and floating point

    mutating func simdFP(_ w: UInt32) -> Bool {
        if w & 0x5f00_0000 == 0x1e00_0000 && (w >> 21) & 1 == 1 && w >> 29 & 1 == 0 && w >> 31 == 0 || w & 0x7f20_0000 == 0x1e20_0000 && w >> 31 == 1 {
            return scalarFP(w)
        }
        if w & 0xff00_0000 == 0x1f00_0000 { return fpThreeSource(w) }
        if w & 0x9ff8_0400 == 0x0f00_0400 { return modifiedImmediate(w) }
        // ORR Vd, Vn, Vn (MOV vector)
        if w & 0xbfe0_fc00 == 0x0ea0_1c00 {
            let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
            guard rn == rm else { return false }
            let s: Int32 = (w >> 30) & 1 == 1 ? 16 : 8
            emit(.copy, t.v(rd, s), t.v(rn, s))
            zeroUpper(rd, s)
            return true
        }
        // DUP Vd.2D, Xn
        if w & 0xffe0_fc00 == 0x4e08_0c00 {
            let rd = Int(w & 31), rn = Int((w >> 5) & 31)
            guard rn != 31 else { return false }
            let d = t.v(rd, 8)
            emit(.copy, d, t.x[rn])
            emit(.copy, Varnode(space: d.space, offset: d.offset &+ 8, size: 8), t.x[rn])
            zeroUpper(rd, 16)
            return true
        }
        // SHA1/SHA256 three-register, SHA512
        if w & 0xffe0_8c00 == 0x5e00_0000 {
            let opc = (w >> 12) & 7
            let names = ["NEON_sha1c", "NEON_sha1p", "NEON_sha1m", "NEON_sha1su0", "NEON_sha256h", "NEON_sha256h2", "NEON_sha256su1"]
            guard opc < 7 else { return false }
            let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
            let n = opc < 3 ? t.v(rn, 4) : t.v(rn, 16)
            return callother(t.v(rd, 16), names[Int(opc)], [t.v(rd, 16), n, t.v(rm, 16), k(4, 1)])
        }
        if w & 0xffe0_b000 == 0xce60_8000 {
            let opc = (w >> 10) & 3
            guard opc != 3 || (w >> 14) & 1 == 0 else { return false }
            let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
            guard (w >> 14) & 1 == 0 else { return false }
            let names = ["NEON_sha512h", "NEON_sha512h2", "NEON_sha512su1"]
            guard opc < 3 else { return false }
            return callother(t.v(rd, 16), names[Int(opc)], [t.v(rd, 16), t.v(rn, 16), t.v(rm, 16), k(8, 1)])
        }
        if w & 0xffff_fc00 == 0xcec0_8000 {
            let rd = Int(w & 31), rn = Int((w >> 5) & 31)
            return callother(t.v(rd, 16), "NEON_sha512su0", [t.v(rd, 16), t.v(rn, 16), k(8, 1)])
        }
        if w & 0xffff_ec00 == 0x5e28_0800 {
            // SHA1SU1 / SHA256SU0 (two-register); SHA1H is computed, not a user op.
            let rd = Int(w & 31), rn = Int((w >> 5) & 31)
            switch (w >> 12) & 0x1f {
            case 1: return callother(t.v(rd, 16), "NEON_sha1su1", [t.v(rd, 16), t.v(rn, 16), k(4, 1)])
            case 2: return callother(t.v(rd, 16), "NEON_sha256su0", [t.v(rd, 16), t.v(rn, 16), k(4, 1)])
            default: return false
            }
        }
        return false
    }

    @inline(__always) func fpSize(_ ftype: UInt32) -> Int32? {
        switch ftype {
        case 0: 4
        case 1: 8
        default: nil
        }
    }

    /// Store an FP result `code(ins)` into vector register `rd` (low `s` bytes) and clear the rest.
    mutating func fpResult(_ rd: Int, _ s: Int32, _ code: PcodeOpcode, _ a: Varnode) {
        push(PcodeOp(opcode: code, output: t.v(rd, s), inputs: one(a)))
        zeroUpper(rd, s)
    }

    mutating func fpResult(_ rd: Int, _ s: Int32, _ code: PcodeOpcode, _ ins: Varnode...) {
        push(PcodeOp(opcode: code, output: t.v(rd, s), inputs: ins))
        zeroUpper(rd, s)
    }

    /// SLEIGH's ftestNAN + fcomp: unordered flags, leave (to the next instruction) when either
    /// operand is NaN, else the ordered comparison.
    mutating func fpCompare(_ a: Varnode, _ b: Varnode) {
        emit(.copy, t.ng, k(0, 1))
        emit(.copy, t.zr, k(0, 1))
        emit(.copy, t.cy, k(1, 1))
        emit(.copy, t.ov, k(1, 1))
        let na = op(.floatNan, 1, a)
        let nb = op(.floatNan, 1, b)
        let un = op(.boolOr, 1, na, nb)
        emit(.cbranch, nil, ram(addr &+ 4), un)
        emit(.floatLess, t.ng, a, b)
        emit(.floatEqual, t.zr, a, b)
        emit(.floatLessEqual, t.cy, b, a)
        emit(.copy, t.ov, k(0, 1))
    }

    mutating func scalarFP(_ w: UInt32) -> Bool {
        let ftype = (w >> 22) & 3, rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
        let sf = w >> 31 == 1
        if (w >> 10) & 63 == 0 {
            // Conversion between floating-point and integer
            let rmode = (w >> 19) & 3, opcode = (w >> 16) & 7
            guard let s = fpSize(ftype) else { return false }
            switch (rmode, opcode) {
            case (0, 6):
                // FMOV general <- FP
                guard rd != 31, sf == (s == 8) else { return false }
                if sf { emit(.copy, t.x[rd], t.v(rn, 8)) } else {
                    emit(.copy, t.w[rd], t.v(rn, 4))
                    emit(.copy, Varnode(space: t.registerSpace, offset: t.x[rd].offset &+ 4, size: 4), k(0, 4))
                }
            case (0, 7):
                // FMOV FP <- general
                guard sf == (s == 8) else { return false }
                fpResult(rd, s, .copy, gpr(rn, sf))
            case (0, 2):
                fpResult(rd, s, .floatInt2Float, gpr(rn, sf))
            case (0, 3):
                let z = op(.intZext, sf ? 9 : 8, gpr(rn, sf))
                fpResult(rd, s, .floatInt2Float, z)
            case (3, 0), (3, 1):
                guard rd != 31 else { return false }
                if sf { emit(.floatTrunc, t.x[rd], t.v(rn, s)) } else {
                    emit(.floatTrunc, t.w[rd], t.v(rn, s))
                    emit(.copy, Varnode(space: t.registerSpace, offset: t.x[rd].offset &+ 4, size: 4), k(0, 4))
                }
            default:
                return false
            }
            return true
        }
        guard !sf else { return false }
        if (w >> 10) & 31 == 0x10 {
            // Data processing (1 source)
            guard let s = fpSize(ftype) else { return false }
            switch (w >> 15) & 63 {
            case 0: fpResult(rd, s, .copy, t.v(rn, s))
            case 1: fpResult(rd, s, .floatAbs, t.v(rn, s))
            case 2: fpResult(rd, s, .floatNeg, t.v(rn, s))
            case 3: fpResult(rd, s, .floatSqrt, t.v(rn, s))
            case 4, 5:
                let to: Int32 = (w >> 15) & 1 == 0 ? 4 : 8
                guard to != s else { return false }
                fpResult(rd, to, .floatFloat2Float, t.v(rn, s))
            default: return false
            }
            return true
        }
        if (w >> 10) & 15 == 8 {
            // Compare
            guard let s = fpSize(ftype), (w >> 14) & 3 == 0, w & 7 == 0 else { return false }
            let b: Varnode
            if (w >> 3) & 1 == 1 {
                guard rm == 0 else { return false }
                b = op(.floatInt2Float, s, k(0, 4))
            } else {
                b = t.v(rm, s)
            }
            fpCompare(t.v(rn, s), b)
            return true
        }
        if (w >> 10) & 7 == 4 {
            // FMOV (scalar, immediate)
            guard let s = fpSize(ftype), (w >> 5) & 31 == 0 else { return false }
            let imm8 = UInt64((w >> 13) & 0xff)
            let sign = imm8 >> 7, b6 = (imm8 >> 6) & 1, cd = (imm8 >> 4) & 3, frac = imm8 & 15
            let bits: UInt64
            if s == 8 {
                let exp = ((b6 ^ 1) << 10) | ((b6 == 1 ? 0xff : 0) << 2) | cd
                bits = (sign << 63) | (exp << 52) | (frac << 48)
            } else {
                let exp = ((b6 ^ 1) << 7) | ((b6 == 1 ? 0x1f : 0) << 2) | cd
                bits = (sign << 31) | (exp << 23) | (frac << 19)
            }
            fpResult(rd, s, .copy, k(bits, s))
            return true
        }
        switch (w >> 10) & 3 {
        case 1:
            // FCCMP / FCCMPE
            guard let s = fpSize(ftype), let c = cond((w >> 12) & 15) else { return false }
            let nzcv = UInt64(w & 15)
            let nc = op(.boolNegate, 1, c)
            setNZCV(nzcv)
            emit(.cbranch, nil, ram(addr &+ 4), nc)
            fpCompare(t.v(rn, s), t.v(rm, s))
            return true
        case 2:
            // Data processing (2 source)
            guard let s = fpSize(ftype) else { return false }
            let a = t.v(rn, s), b = t.v(rm, s)
            switch (w >> 12) & 15 {
            case 0: fpResult(rd, s, .floatMult, a, b)
            case 1: fpResult(rd, s, .floatDiv, a, b)
            case 2: fpResult(rd, s, .floatAdd, a, b)
            case 3: fpResult(rd, s, .floatSub, a, b)
            default: return false
            }
            return true
        case 3:
            // FCSEL
            guard let s = fpSize(ftype), let c = cond((w >> 12) & 15) else { return false }
            let saved = op(.copy, s, t.v(rm, s))
            fpResult(rd, s, .copy, t.v(rn, s))
            emit(.cbranch, nil, ram(addr &+ 4), c)
            fpResult(rd, s, .copy, saved)
            return true
        default:
            return false
        }
    }

    mutating func fpThreeSource(_ w: UInt32) -> Bool {
        guard let s = fpSize((w >> 22) & 3), (w >> 21) & 1 == 0, (w >> 15) & 1 == 0 else { return false }
        let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31), ra = Int((w >> 10) & 31)
        let p = op(.floatMult, s, t.v(rm, s), t.v(rn, s))
        fpResult(rd, s, .floatAdd, t.v(ra, s), p)
        return true
    }

    /// Advanced SIMD modified immediate: only MOVI Dd/Vd.2D, #imm (byte mask).
    mutating func modifiedImmediate(_ w: UInt32) -> Bool {
        let q = (w >> 30) & 1, opBit = (w >> 29) & 1, cmode = (w >> 12) & 15, o2 = (w >> 11) & 1
        guard opBit == 1, cmode == 14, o2 == 0 else { return false }
        let abc = (w >> 16) & 7, defgh = (w >> 5) & 31
        let imm8 = (abc << 5) | defgh
        var imm: UInt64 = 0
        for i in 0..<8 where (imm8 >> UInt32(i)) & 1 == 1 { imm |= 0xff << UInt64(8 * i) }
        let rd = Int(w & 31)
        let u = op(.copy, 8, k(imm, 8))
        let d = t.v(rd, 8)
        emit(.copy, d, u)
        if q == 1 {
            emit(.copy, Varnode(space: d.space, offset: d.offset &+ 8, size: 8), u)
            zeroUpper(rd, 16)
        } else {
            zeroUpper(rd, 8)
        }
        return true
    }
}

// MARK: Bit helpers

/// DecodeBitMasks(immediate = FALSE) for bitfield moves: (wmask, tmask).
func bitfieldMasks(n: UInt32, imms: UInt64, immr: UInt64, bits: UInt64) -> (UInt64, UInt64)? {
    let combined = (n << 6) | (~UInt32(imms) & 0x3f)
    guard combined != 0 else { return nil }
    let len = 31 - combined.leadingZeroBitCount
    guard len >= 1 else { return nil }
    let esize = UInt64(1) << UInt64(len)
    let levels = esize - 1
    let s = imms & levels, r = immr & levels
    let d = (s &- r) & levels
    let emask = ones(esize)
    let welem = ones(s + 1)
    let wrot = r == 0 ? welem : ((welem >> r) | (welem << (esize - r))) & emask
    let telem = ones(d + 1)
    var wmask: UInt64 = 0, tmask: UInt64 = 0
    var i: UInt64 = 0
    while i < bits { wmask |= wrot << i; tmask |= telem << i; i += esize }
    let full = ones(bits)
    return (wmask & full, tmask & full)
}

@inline(__always) func sext(_ v: UInt64, _ bits: Int) -> UInt64 {
    let sh = UInt64(64 - bits)
    return UInt64(bitPattern: Int64(bitPattern: v << sh) >> Int64(sh))
}

@inline(__always) func ones(_ n: UInt64) -> UInt64 { n >= 64 ? .max : (1 << n) - 1 }

/// AArch64 DecodeBitMasks for logical immediates; nil for reserved encodings.
func decodeBitMasks(n: UInt32, imms: UInt32, immr: UInt32, bits: Int) -> UInt64? {
    let combined = (n << 6) | (~imms & 0x3f)
    guard combined != 0 else { return nil }
    let len = 31 - combined.leadingZeroBitCount
    guard len >= 1 else { return nil }
    let esize = 1 << len
    guard esize <= bits else { return nil }
    let levels = UInt32(esize - 1)
    let s = imms & levels, r = immr & levels
    guard s != levels else { return nil }
    let emask = ones(UInt64(esize))
    let welem = ones(UInt64(s) + 1)
    let elem = r == 0 ? welem : ((welem >> UInt64(r)) | (welem << UInt64(esize - Int(r)))) & emask
    var result: UInt64 = 0
    var i = 0
    while i < bits { result |= elem << UInt64(i); i += esize }
    return bits == 64 ? result : result & 0xffff_ffff
}
