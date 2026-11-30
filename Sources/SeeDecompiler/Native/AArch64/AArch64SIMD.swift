import SeeCore
import SeeSleigh

/// Advanced SIMD (integer, permute, reduction, crypto) and SIMD structure loads/stores.
/// Each form mirrors the p-code of SLEIGH's AARCH64neon/AARCH64ldst constructors: the same
/// per-lane ops, the same TMPQn/TMPDn scratch-register writes, the same user ops (with the same
/// arguments) where SLEIGH uses one, and the same upper-register zeroing (or lack of it).
extension A64Lifter {
    // MARK: Lanes

    /// Byte `off` of vector register `n`, `s` bytes wide.
    @inline(__always) func vl(_ n: Int, _ off: Int, _ s: Int32) -> Varnode {
        Varnode(space: t.registerSpace, offset: t.vBase &+ UInt64(n) &* t.vStride &+ UInt64(off), size: s)
    }

    /// Byte `off` of SLEIGH's scratch register TMPQk / TMPDk (k = 1…6).
    @inline(__always) func tq(_ k: Int, _ off: Int, _ s: Int32) -> Varnode {
        Varnode(space: t.registerSpace, offset: t.tmpQBase &+ UInt64(k - 1) &* 0x20 &+ UInt64(off), size: s)
    }

    /// Low `s` bytes of W register `n` (`Rn_GPR32[0,8*s]`; wzr is a zeroed temp, as in SLEIGH).
    @inline(__always) mutating func gprPart(_ n: Int, _ s: Int32) -> Varnode {
        let r = n == 31 ? gpr(31, false) : t.w[n]
        return Varnode(space: r.space, offset: r.offset, size: s)
    }

    /// Element size code from imm5 (lowest set bit), or nil.
    @inline(__always) func imm5Size(_ imm5: UInt32) -> Int? {
        imm5 & 15 == 0 ? nil : imm5.trailingZeroBitCount
    }

    // MARK: Entry points

    /// Advanced SIMD data processing (vector and scalar) plus AES/SHA1H. False when not covered.
    mutating func advancedSIMD(_ w: UInt32) -> Bool {
        if ops.capacity == 0 { ops.reserveCapacity(36) }
        let ok: Bool
        if w & 0xffff_cc00 == 0x4e28_4800 {
            ok = aes(w)
        } else if w & 0x9f00_0000 == 0x0e00_0000 {
            ok = vectorGroup(w)
        } else if w & 0x9f80_0400 == 0x0f00_0400 {
            ok = (w >> 19) & 15 == 0 ? modifiedImmediateAll(w) : shiftImmediate(w, scalar: false)
        } else if w & 0xdf00_0000 == 0x5e00_0000 {
            ok = scalarGroup(w)
        } else if w & 0xdf80_0400 == 0x5f00_0400 && (w >> 19) & 15 != 0 {
            ok = shiftImmediate(w, scalar: true)
        } else {
            ok = false
        }
        // Native temps hold at most 63 per instruction (see AArch64Registers.tempOffset).
        return ok && uniq <= 63
    }

    mutating func vectorGroup(_ w: UInt32) -> Bool {
        let bit21 = (w >> 21) & 1, b1110 = (w >> 10) & 3
        if bit21 == 1 {
            if b1110 & 1 == 1 { return threeSame(w) }
            if b1110 == 2 {
                switch (w >> 17) & 15 {
                case 0: return twoRegMisc(w)
                case 8: return acrossLanes(w)
                default: return false
                }
            }
            return false
        }
        if (w >> 15) & 1 != 0 { return false }
        if (w >> 29) & 1 == 0 && (w >> 22) & 3 == 0 && b1110 & 1 == 1 && (w >> 21) & 7 == 0 { return copy(w) }
        if (w >> 29) & 1 == 1 && (w >> 21) & 7 == 0 && b1110 & 1 == 1 { return insertElement(w) }
        if (w >> 29) & 1 == 0 && b1110 == 2 { return permute(w) }
        if (w >> 29) & 1 == 1 && b1110 & 1 == 0 && (w >> 22) & 3 == 0 { return extract(w) }
        return false
    }

    // MARK: Three same

    mutating func threeSame(_ w: UInt32) -> Bool {
        let q = (w >> 30) & 1 == 1, u = (w >> 29) & 1 == 1, size = Int((w >> 22) & 3)
        let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
        let bytes = q ? 16 : 8
        let opcode = (w >> 11) & 31
        if opcode == 3 {
            // Logical (size selects the operation)
            switch (u, size) {
            case (false, 0):
                if q { lanes2(.intAnd, rd, rn, rm, 1, 16) } else { emit(.intAnd, vl(rd, 0, 8), vl(rn, 0, 8), vl(rm, 0, 8)) }
            case (false, 1), (false, 3):
                // BIC / ORN through TMPQ1/TMPD1 = ~Rm
                for off in 0..<bytes { emit(.intNegate, tq(1, off, 1), vl(rm, off, 1)) }
                lanes2(size == 1 ? .intAnd : .intOr, rd, rn, -1, 1, bytes)
            case (false, 2):
                if rn == rm {
                    emit(.copy, vl(rd, 0, Int32(bytes)), vl(rn, 0, Int32(bytes)))
                } else {
                    lanes2(.intOr, rd, rn, rm, 1, bytes)
                }
            case (true, 0):
                lanes2(.intXor, rd, rn, rm, 1, bytes)
            default:
                // BSL / BIT / BIF on the whole register, with no upper zeroing (as in SLEIGH).
                let s = Int32(bytes)
                let d = vl(rd, 0, s), n = vl(rn, 0, s), m = vl(rm, 0, s)
                switch size {
                case 1:
                    let x = op(.intXor, s, m, n)
                    let a = op(.intAnd, s, x, d)
                    emit(.intXor, d, m, a)
                case 2:
                    let x = op(.intXor, s, d, n)
                    let a = op(.intAnd, s, x, m)
                    emit(.intXor, d, d, a)
                default:
                    let x = op(.intXor, s, d, n)
                    let nm = op(.intNegate, s, m)
                    let a = op(.intAnd, s, x, nm)
                    emit(.intXor, d, d, a)
                }
                return true
            }
            zeroUpper(rd, Int32(bytes))
            return true
        }
        guard size != 3 || q else { return false }
        let es = Int32(1 << size)
        switch opcode {
        case 0x10:
            lanes2(u ? .intSub : .intAdd, rd, rn, rm, es, bytes)
        case 0x11:
            if u { compareLanes(.intEqual, false, rd, rn, rm, es, bytes) } else { testLanes(rd, rn, rm, es, bytes) }
        case 0x06:
            compareLanes(u ? .intLess : .intSLess, true, rd, rn, rm, es, bytes)
        case 0x07:
            compareLanes(u ? .intLessEqual : .intSLessEqual, true, rd, rn, rm, es, bytes)
        case 0x08:
            // SSHL / USHL: user op, no upper zeroing.
            let s = Int32(bytes)
            return callother(vl(rd, 0, s), u ? "NEON_ushl" : "NEON_sshl", [vl(rn, 0, s), vl(rm, 0, s), k(UInt64(es), 1)])
        default:
            return false
        }
        zeroUpper(rd, Int32(bytes))
        return true
    }

    /// Rd[i] = code(Rn[i], Rm[i]) for each `es`-byte lane; `m` = -1 reads TMPQ1 instead.
    mutating func lanes2(_ code: PcodeOpcode, _ d: Int, _ n: Int, _ m: Int, _ es: Int32, _ bytes: Int) {
        var off = 0
        while off < bytes {
            emit(code, vl(d, off, es), vl(n, off, es), m < 0 ? tq(1, off, es) : vl(m, off, es))
            off += Int(es)
        }
    }

    /// Rd[i] = zext(cmp(Rn[i], Rm[i])) * ~0 (`swap` compares Rm with Rn); `m` = -1 compares with 0.
    mutating func compareLanes(_ cmp: PcodeOpcode, _ swap: Bool, _ d: Int, _ n: Int, _ m: Int, _ es: Int32, _ bytes: Int) {
        let all = op(.intNegate, es, k(0, es))
        let zero: Varnode? = m < 0 ? op(.copy, es, k(0, es)) : nil
        var off = 0
        while off < bytes {
            let a = vl(n, off, es), b = zero ?? vl(m, off, es)
            var c = swap ? op(cmp, 1, b, a) : op(cmp, 1, a, b)
            if es > 1 { c = op(.intZext, es, c) }
            emit(.intMult, vl(d, off, es), c, all)
            off += Int(es)
        }
    }

    /// CMTST: Rd[i] = ((Rn[i] & Rm[i]) != 0) * ~0.
    mutating func testLanes(_ d: Int, _ n: Int, _ m: Int, _ es: Int32, _ bytes: Int) {
        let all = op(.intNegate, es, k(0, es))
        var off = 0
        while off < bytes {
            let x = op(.intAnd, es, vl(n, off, es), vl(m, off, es))
            var c = op(.intNotEqual, 1, x, k(0, es))
            if es > 1 { c = op(.intZext, es, c) }
            emit(.intMult, vl(d, off, es), c, all)
            off += Int(es)
        }
    }

    // MARK: Two-register miscellaneous

    mutating func twoRegMisc(_ w: UInt32) -> Bool {
        let q = (w >> 30) & 1 == 1, u = (w >> 29) & 1 == 1, size = Int((w >> 22) & 3)
        let rd = Int(w & 31), rn = Int((w >> 5) & 31)
        let bytes = q ? 16 : 8, s = Int32(bytes)
        let opcode = (w >> 12) & 31
        switch (opcode, u) {
        case (0, false), (0, true), (1, false):
            // REV64 / REV32 / REV16: user ops on the whole register, no upper zeroing.
            let limit = opcode == 1 ? 1 : (u ? 2 : 3)
            guard size < limit else { return false }
            let name = opcode == 1 ? "NEON_rev16" : (u ? "NEON_rev32" : "NEON_rev64")
            return callother(vl(rd, 0, s), name, [vl(rn, 0, s), k(UInt64(1 << size), 1)])
        case (5, true):
            // NOT / MVN
            guard size == 0 else { return false }
            for off in 0..<bytes { emit(.intNegate, vl(rd, off, 1), vl(rn, off, 1)) }
        case (5, false):
            // CNT
            guard size == 0 else { return false }
            for off in 0..<bytes { emit(.popcount, vl(rd, off, 1), vl(rn, off, 1)) }
        case (0x12, false):
            // XTN / XTN2: narrow through TMPD1 into the low or high half of Rd.
            guard size < 3 else { return false }
            let es = Int32(1 << size), count = 8 / Int(es)
            for i in 0..<count { emit(.copy, tq(1, i * Int(es), es), vl(rn, i * 2 * Int(es), es)) }
            for i in 0..<count { emit(.copy, vl(rd, (q ? 8 : 0) + i * Int(es), es), tq(1, i * Int(es), es)) }
        case (11, false):
            // ABS: SLEIGH's MP_INT_ABS user op per lane
            guard size != 3 || q else { return false }
            let es = Int32(1 << size)
            var off = 0
            while off < bytes {
                guard callother(vl(rd, off, es), "MP_INT_ABS", [vl(rn, off, es)]) else { return false }
                off += Int(es)
            }
        case (11, true):
            // NEG
            guard size != 3 || q else { return false }
            let es = Int32(1 << size)
            var off = 0
            while off < bytes { emit(.int2Comp, vl(rd, off, es), vl(rn, off, es)); off += Int(es) }
        case (8, _), (9, _), (10, false):
            // CMGT/CMGE/CMEQ/CMLE/CMLT #0
            guard size != 3 || q else { return false }
            let es = Int32(1 << size)
            switch (opcode, u) {
            case (8, false): compareLanes(.intSLess, true, rd, rn, -1, es, bytes)
            case (8, true): compareLanes(.intSLessEqual, true, rd, rn, -1, es, bytes)
            case (9, false): compareLanes(.intEqual, false, rd, rn, -1, es, bytes)
            case (9, true): compareLanes(.intSLessEqual, false, rd, rn, -1, es, bytes)
            default: compareLanes(.intSLess, false, rd, rn, -1, es, bytes)
            }
        default:
            return false
        }
        zeroUpper(rd, s)
        return true
    }

    // MARK: Across lanes

    mutating func acrossLanes(_ w: UInt32) -> Bool {
        let q = (w >> 30) & 1 == 1, u = (w >> 29) & 1 == 1, size = Int((w >> 22) & 3)
        let rd = Int(w & 31), rn = Int((w >> 5) & 31)
        guard size < 2 || (size == 2 && q) else { return false }
        let bytes = q ? 16 : 8, es = Int32(1 << size)
        let opcode = (w >> 12) & 31
        let d = vl(rd, 0, es)
        switch (opcode, u) {
        case (0x1b, false):
            // ADDV
            if size == 2 {
                let ab = op(.intAdd, 4, vl(rn, 0, 4), vl(rn, 4, 4))
                let ce = op(.intAdd, 4, vl(rn, 8, 4), vl(rn, 12, 4))
                emit(.intAdd, d, ab, ce)
            } else {
                emit(.copy, d, vl(rn, 0, es))
                var off = Int(es)
                while off < bytes { emit(.intAdd, d, d, vl(rn, off, es)); off += Int(es) }
            }
        case (0x0a, _), (0x1a, _):
            let name = opcode == 0x0a ? (u ? "NEON_umaxv" : "NEON_smaxv") : (u ? "NEON_uminv" : "NEON_sminv")
            guard callother(d, name, [vl(rn, 0, Int32(bytes)), k(UInt64(es), 1)]) else { return false }
        default:
            return false
        }
        zeroUpper(rd, es)
        return true
    }

    // MARK: Copy (DUP / SMOV / UMOV / INS)

    mutating func copy(_ w: UInt32) -> Bool {
        let q = (w >> 30) & 1 == 1, imm5 = (w >> 16) & 31, imm4 = (w >> 11) & 15
        let rd = Int(w & 31), rn = Int((w >> 5) & 31)
        guard let size = imm5Size(imm5) else { return false }
        let es = Int32(1 << size), bytes = q ? 16 : 8
        let idx = Int(imm5 >> UInt32(size + 1))
        switch imm4 {
        case 0:
            // DUP (element)
            guard size < 3 || q else { return false }
            let v = op(.copy, es, vl(rn, idx * Int(es), es))
            var off = 0
            while off < bytes { emit(.copy, vl(rd, off, es), v); off += Int(es) }
            zeroUpper(rd, Int32(bytes))
        case 1:
            // DUP (general)
            guard size < 3 || q else { return false }
            let v: Varnode
            switch size {
            case 3: v = rn == 31 ? gpr(31, true) : t.x[rn]
            case 2: v = rn == 31 ? gpr(31, false) : t.w[rn]
            default:
                v = op(.copy, es, gprPart(rn, es))
            }
            var off = 0
            while off < bytes { emit(.copy, vl(rd, off, es), v); off += Int(es) }
            zeroUpper(rd, Int32(bytes))
        case 3:
            // INS (general)
            guard q else { return false }
            let lane = vl(rd, idx * Int(es), es)
            switch size {
            case 3: emit(.copy, lane, rn == 31 ? gpr(31, true) : t.x[rn])
            case 2: emit(.copy, lane, rn == 31 ? gpr(31, false) : t.w[rn])
            default: emit(.copy, lane, gprPart(rn, es))
            }
            zeroUpper(rd, 16)
        case 5, 7:
            // SMOV / UMOV (MOV to general for S/D)
            let signed = imm4 == 5
            if signed { guard size < 3, size < 2 || q else { return false } } else {
                guard q ? size == 3 : size < 3 else { return false }
            }
            let v = vl(rn, idx * Int(es), es)
            guard rd != 31 else { return true }
            if q {
                emit(signed ? .intSext : .copy, t.x[rd], v)
            } else {
                emit(signed ? .intSext : (size == 2 ? .copy : .intZext), t.w[rd], v)
                emit(.copy, Varnode(space: t.registerSpace, offset: t.x[rd].offset &+ 4, size: 4), k(0, 4))
            }
        default:
            return false
        }
        return true
    }

    /// INS (element): Rd[idx1] = Rn[idx2].
    mutating func insertElement(_ w: UInt32) -> Bool {
        guard (w >> 30) & 1 == 1, let size = imm5Size((w >> 16) & 31) else { return false }
        let rd = Int(w & 31), rn = Int((w >> 5) & 31)
        let es = Int32(1 << size)
        let dst = Int(((w >> 16) & 31) >> UInt32(size + 1)), src = Int(((w >> 11) & 15) >> UInt32(size))
        emit(.copy, vl(rd, dst * Int(es), es), vl(rn, src * Int(es), es))
        zeroUpper(rd, 16)
        return true
    }

    // MARK: Permute (UZP / TRN / ZIP)

    mutating func permute(_ w: UInt32) -> Bool {
        let q = (w >> 30) & 1 == 1, size = Int((w >> 22) & 3), opcode = (w >> 12) & 7
        let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
        guard opcode & 3 != 0, size < 3 || q else { return false }
        let bytes = q ? 16 : 8, es = Int32(1 << size), n = bytes / Int(es), half = n / 2
        emit(.copy, tq(2, 0, Int32(bytes)), vl(rm, 0, Int32(bytes)))
        emit(.copy, tq(1, 0, Int32(bytes)), vl(rn, 0, Int32(bytes)))
        let part = Int(opcode >> 2)
        // UZP fills lanes in order; TRN/ZIP fill the even lanes (Rn) first, then the odd ones (Rm).
        for step in 0..<n {
            let i = opcode & 3 == 1 ? step : (step < half ? 2 * step : 2 * (step - half) + 1)
            // Source register (1 = Rn copy, 2 = Rm copy) and element.
            let (src, e): (Int, Int)
            switch opcode & 3 {
            case 1:
                let j = 2 * i + part
                (src, e) = j < n ? (1, j) : (2, j - n)
            case 2:
                (src, e) = (i & 1 == 0 ? 1 : 2, (i & ~1) + part)
            default:
                (src, e) = (i & 1 == 0 ? 1 : 2, i / 2 + part * half)
            }
            emit(.copy, vl(rd, i * Int(es), es), tq(src, e * Int(es), es))
        }
        zeroUpper(rd, Int32(bytes))
        return true
    }

    // MARK: EXT

    mutating func extract(_ w: UInt32) -> Bool {
        let q = (w >> 30) & 1 == 1, imm4 = (w >> 11) & 15
        guard q || imm4 < 8 else { return false }
        let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
        let s: Int32 = q ? 16 : 8
        return callother(vl(rd, 0, s), "NEON_ext", [vl(rn, 0, s), vl(rm, 0, s), k(UInt64(imm4), 1), k(1, 1)])
    }

    // MARK: Shift by immediate

    mutating func shiftImmediate(_ w: UInt32, scalar: Bool) -> Bool {
        let q = (w >> 30) & 1 == 1, u = (w >> 29) & 1 == 1, immh = (w >> 19) & 15
        let rd = Int(w & 31), rn = Int((w >> 5) & 31)
        let opcode = (w >> 11) & 31
        let size = 31 - immh.leadingZeroBitCount  // highest set bit of immh: 0…3
        let es = Int32(1 << size), bits = UInt64(8 << size)
        let immhb = UInt64((w >> 16) & 0x7f)
        if scalar {
            guard immh & 8 != 0 else { return false }
            switch (opcode, u) {
            case (0, true):
                let sh = op(.intZext, 8, k(128 &- immhb, 4))
                emit(.intRight, vl(rd, 0, 8), vl(rn, 0, 8), sh)
                zeroUpper(rd, 8)
                return true
            case (0, false):
                return callother(vl(rd, 0, 8), "NEON_sshr", [vl(rn, 0, 8), k(128 &- immhb, 1)])
            case (0x0a, false):
                return callother(vl(rd, 0, 8), "NEON_shl", [vl(rn, 0, 8), k(immhb &- 64, 1)])
            default:
                return false
            }
        }
        let bytes = q ? 16 : 8
        switch (opcode, u) {
        case (0, _), (0x0a, false):
            guard size < 3 || q else { return false }
            let shr = opcode == 0
            let amount = shr ? 2 * bits &- immhb : immhb &- bits
            let sh: Varnode
            if !shr {
                sh = op(.copy, es, k(amount, es))
            } else {
                switch size {
                case 3: sh = op(.intZext, 8, k(amount, 4))
                case 2: sh = op(.copy, 4, k(amount, 4))
                default: sh = k(amount, es)
                }
            }
            let code: PcodeOpcode = shr ? (u ? .intRight : .intSRight) : .intLeft
            var off = 0
            while off < bytes { emit(code, vl(rd, off, es), vl(rn, off, es), sh); off += Int(es) }
            zeroUpper(rd, Int32(bytes))
        case (0x14, _):
            // SSHLL/USHLL (SXTL/UXTL when the shift is 0)
            guard size < 3 else { return false }
            let amount = immhb &- bits
            let ext: PcodeOpcode = u ? .intZext : .intSext
            let wide = es * 2
            if amount == 0 {
                emit(.copy, tq(1, 0, 8), vl(rn, q ? 8 : 0, 8))
                var i = 0
                while i * Int(es) < 8 { emit(ext, vl(rd, i * Int(wide), wide), tq(1, i * Int(es), es)); i += 1 }
            } else {
                let srcTmp: Int
                if q {
                    emit(.copy, tq(1, 0, 8), vl(rn, 8, 8))
                    srcTmp = 2
                    var i = 0
                    while i * Int(es) < 8 { emit(ext, tq(2, i * Int(wide), wide), tq(1, i * Int(es), es)); i += 1 }
                } else {
                    srcTmp = 1
                    var i = 0
                    while i * Int(es) < 8 { emit(ext, tq(1, i * Int(wide), wide), vl(rn, i * Int(es), es)); i += 1 }
                }
                let sh = op(.copy, wide, k(amount, wide))
                var off = 0
                while off < 16 { emit(.intLeft, vl(rd, off, wide), tq(srcTmp, off, wide), sh); off += Int(wide) }
            }
            zeroUpper(rd, 16)
        default:
            return false
        }
        return true
    }

    // MARK: Modified immediate (MOVI / MVNI / ORR / BIC / FMOV)

    mutating func modifiedImmediateAll(_ w: UInt32) -> Bool {
        let q = (w >> 30) & 1 == 1, opBit = (w >> 29) & 1, cmode = (w >> 12) & 15, o2 = (w >> 11) & 1
        guard o2 == 0 else { return false }
        let rd = Int(w & 31)
        let imm8 = UInt64(((w >> 16) & 7) << 5 | ((w >> 5) & 31))
        let bytes = q ? 16 : 8
        // Expanded 64-bit immediate and element size.
        var imm: UInt64
        var es: Int32
        switch cmode {
        case 0...7:
            let sh = UInt64(cmode >> 1) * 8
            imm = (imm8 << sh) | (imm8 << (sh + 32)); es = 4
        case 8...11:
            let sh = UInt64((cmode >> 1) & 1) * 8
            imm = (imm8 << sh) &* 0x0001_0001_0001_0001; es = 2
        case 12:
            let v = (imm8 << 8) | 0xff
            imm = v | (v << 32); es = 4
        case 13:
            let v = (imm8 << 16) | 0xffff
            imm = v | (v << 32); es = 4
        case 14:
            if opBit == 0 {
                imm = imm8 &* 0x0101_0101_0101_0101; es = 1
            } else {
                imm = 0
                for i in 0..<8 where (imm8 >> UInt64(i)) & 1 == 1 { imm |= 0xff << UInt64(8 * i) }
                es = 8
            }
        default:
            // FMOV (vector, immediate): user op
            let b = imm8
            if opBit == 0 {
                let v = ((b >> 7) << 31) | (((b >> 6) & 1 ^ 1) << 30) | (((b >> 6) & 1) * 0x1f << 25) | ((b & 0x3f) << 19)
                // SLEIGH builds the immediate in a temp: tmp = imm; tmp = tmp << 32 | tmp.
                let u = op(.copy, 8, k(v, 8))
                let h = op(.intLeft, 8, u, k(32, 4))
                emit(.intOr, u, h, u)
                return callother(vl(rd, 0, Int32(bytes)), "NEON_fmov", [Varnode(space: u.space, offset: u.offset, size: 4), k(4, 1)])
            }
            guard q else { return false }
            let v = ((b >> 7) << 63) | (((b >> 6) & 1 ^ 1) << 62) | (((b >> 6) & 1) * 0xff << 54) | ((b & 0x3f) << 48)
            let u = op(.copy, 8, k(v, 8))
            return callother(vl(rd, 0, 16), "NEON_fmov", [u, k(8, 1)])
        }
        let orrBic = cmode < 12 && cmode & 1 == 1
        let lane = imm & ones(UInt64(es) * 8)
        if orrBic {
            // ORR / BIC (immediate): Rd[i] |= imm / Rd[i] &= ~imm
            let v: Varnode = opBit == 1 ? op(.intNegate, es, k(lane, es)) : k(lane, es)
            var off = 0
            while off < bytes { emit(opBit == 1 ? .intAnd : .intOr, vl(rd, off, es), vl(rd, off, es), v); off += Int(es) }
        } else if opBit == 1 && cmode != 14 {
            // MVNI
            let v = op(.intNegate, es, k(lane, es))
            var off = 0
            while off < bytes { emit(.copy, vl(rd, off, es), v); off += Int(es) }
        } else if !q {
            // MOVI 64-bit forms (8B / 4H / 2S / Dd) write the whole D register.
            emit(.copy, vl(rd, 0, 8), k(imm, 8))
        } else if es == 8 {
            let v = op(.copy, 8, k(imm, 8))
            emit(.copy, vl(rd, 0, 8), v)
            emit(.copy, vl(rd, 8, 8), v)
        } else {
            var off = 0
            while off < bytes { emit(.copy, vl(rd, off, es), k(lane, es)); off += Int(es) }
        }
        zeroUpper(rd, Int32(bytes))
        return true
    }

    // MARK: Scalar

    mutating func scalarGroup(_ w: UInt32) -> Bool {
        let u = (w >> 29) & 1 == 1, size = (w >> 22) & 3
        let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
        let bit21 = (w >> 21) & 1, b1110 = (w >> 10) & 3
        if w & 0xffff_fc00 == 0x5e28_0800 {
            // SHA1H: Rd = Rn << 30 | Rn >> 2
            let a = op(.intLeft, 4, vl(rn, 0, 4), k(30, 1))
            let b = op(.intRight, 4, vl(rn, 0, 4), k(2, 1))
            emit(.intOr, vl(rd, 0, 4), a, b)
            zeroUpper(rd, 4)
            return true
        }
        if bit21 == 1 && b1110 & 1 == 1 {
            guard size == 3 else { return false }
            let d = vl(rd, 0, 8), n = vl(rn, 0, 8), m = vl(rm, 0, 8)
            switch ((w >> 11) & 31, u) {
            case (0x10, _): emit(u ? .intSub : .intAdd, d, n, m)
            case (0x11, true): scalarCompare(.intEqual, n, m, d)
            case (0x11, false):
                let x = op(.intAnd, 8, n, m)
                scalarMask(op(.intNotEqual, 1, x, k(0, 8)), d)
            case (0x06, _): scalarCompare(u ? .intLess : .intSLess, m, n, d)
            case (0x07, _): scalarCompare(u ? .intLessEqual : .intSLessEqual, m, n, d)
            case (0x08, _): return callother(d, u ? "NEON_ushl" : "NEON_sshl", [n, m])
            default: return false
            }
            zeroUpper(rd, 8)
            return true
        }
        if bit21 == 1 && b1110 == 2 && (w >> 17) & 15 == 0 {
            guard size == 3 else { return false }
            let d = vl(rd, 0, 8), n = vl(rn, 0, 8), z = k(0, 8)
            switch ((w >> 12) & 31, u) {
            case (8, false): scalarCompare(.intSLess, z, n, d)
            case (8, true): scalarCompare(.intSLessEqual, z, n, d)
            case (9, false): scalarCompare(.intEqual, n, z, d)
            case (9, true): scalarCompare(.intSLessEqual, n, z, d)
            case (10, false): scalarCompare(.intSLess, n, z, d)
            case (11, true): emit(.int2Comp, d, n)
            default: return false
            }
            zeroUpper(rd, 8)
            return true
        }
        if !u && w & 0x01e0_8400 == 0x0000_0400 && (w >> 11) & 15 == 0 {
            // DUP (element, scalar)
            let imm5 = (w >> 16) & 31
            guard let sz = imm5Size(imm5) else { return false }
            let es = Int32(1 << sz), idx = Int(imm5 >> UInt32(sz + 1))
            emit(.copy, vl(rd, 0, es), vl(rn, idx * Int(es), es))
            zeroUpper(rd, es)
            return true
        }
        return false
    }

    /// Scalar compare (64-bit): Rd = zext(cmp(a, b)) * ~0 (zeroing done by the caller).
    mutating func scalarCompare(_ cmp: PcodeOpcode, _ a: Varnode, _ b: Varnode, _ d: Varnode) {
        scalarMask(op(cmp, 1, a, b), d)
    }

    /// d = zext(c) * ~0 (SLEIGH's scalar compare tail).
    mutating func scalarMask(_ c: Varnode, _ d: Varnode) {
        let z = op(.intZext, 8, c)
        let all = op(.intNegate, 8, k(0, 8))
        emit(.intMult, d, z, all)
    }

    // MARK: AES

    mutating func aes(_ w: UInt32) -> Bool {
        let rd = Int(w & 31), rn = Int((w >> 5) & 31)
        let names = ["NEON_aese", "NEON_aesd", "NEON_aesmc", "NEON_aesimc"]
        return callother(vl(rd, 0, 16), names[Int((w >> 12) & 3)], [vl(rd, 0, 16), vl(rn, 0, 16)])
    }

    // MARK: Structure loads/stores (LD1/ST1)

    mutating func simdLoadStore(_ w: UInt32) -> Bool {
        // 0 Q 0011 0 P L 0 ... (multiple) / 0 Q 0011 0 1 P L R ... (single)
        guard w >> 31 == 0, (w >> 25) & 0x1f == 0b00110, (w >> 21) & 1 == 0 else { return false }
        let q = (w >> 30) & 1, single = (w >> 24) & 1 == 1, post = (w >> 23) & 1 == 1, isLoad = (w >> 22) & 1 == 1
        let rm = Int((w >> 16) & 31), rn = Int((w >> 5) & 31), rt = Int(w & 31)
        guard post || rm == 0 else { return false }
        let base = rn == 31 ? t.sp : t.x[rn]
        let a = t.tmpLdX
        if single {
            let opc = (w >> 13) & 7, s = (w >> 12) & 1, sz = (w >> 10) & 3
            let es: Int32, idx: UInt32
            switch opc {
            case 0: es = 1; idx = q << 3 | s << 2 | sz
            case 2: guard sz & 1 == 0 else { return false }; es = 2; idx = q << 2 | s << 1 | sz >> 1
            case 4:
                if sz == 0 { es = 4; idx = q << 1 | s }
                else if sz == 1 && s == 0 { es = 8; idx = q }
                else { return false }
            default: return false
            }
            emit(.copy, a, base)
            let lane = vl(rt, Int(idx) * Int(es), es)
            if isLoad { load(into: lane, a) } else { store(a, lane) }
            emit(.intAdd, a, a, k(UInt64(es), 8))
        } else {
            let nregs: Int
            switch (w >> 12) & 15 {
            case 7: nregs = 1
            case 10: nregs = 2
            case 6: nregs = 3
            case 2: nregs = 4
            default: return false
            }
            let es = Int32(1 << ((w >> 10) & 3)), bytes = q == 1 ? 16 : 8
            if ops.capacity < 3 + nregs * bytes / Int(es) * 2 { ops.reserveCapacity(3 + nregs * bytes / Int(es) * 2) }
            emit(.copy, a, base)
            for r in 0..<nregs {
                let reg = (rt + r) & 31
                var off = 0
                while off < bytes {
                    let lane = vl(reg, off, es)
                    if isLoad { load(into: lane, a) } else { store(a, lane) }
                    emit(.intAdd, a, a, k(UInt64(es), 8))
                    off += Int(es)
                }
            }
        }
        if post {
            if rm == 31 { emit(.copy, base, a) } else { emit(.intAdd, base, base, t.x[rm]) }
        }
        return true
    }
}
