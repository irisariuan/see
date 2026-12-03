// Thumb-2 / ARM immediate fields patched by Windows ARM (ARMNT) relocations: MOVW/MOVT pairs
// (IMAGE_REL_BASED_THUMB_MOV32, IMAGE_REL_ARM_MOV32T/MOV32) and B.W/BL/BLX branches
// (IMAGE_REL_ARM_BRANCH20T/BRANCH24T/BLX23T). Byte arrays are little-endian halfword pairs.

enum ThumbEncoding {
    @inline(__always) static func r16(_ b: UnsafeRawBufferPointer, _ o: Int) -> UInt32 { UInt32(b[o]) | UInt32(b[o + 1]) << 8 }
    @inline(__always) static func r16(_ b: [UInt8], _ o: Int) -> UInt32 { UInt32(b[o]) | UInt32(b[o + 1]) << 8 }

    /// imm16 of a Thumb-2 MOVW/MOVT (`hi`, `lo` are the two halfwords).
    static func movImm(hi: UInt32, lo: UInt32) -> UInt32 {
        (hi & 0xf) << 12 | ((hi >> 10) & 1) << 11 | ((lo >> 12) & 7) << 8 | lo & 0xff
    }

    /// Halfwords of a Thumb-2 MOVW/MOVT with imm16 replaced.
    static func setMovImm(hi: UInt32, lo: UInt32, _ imm: UInt32) -> (UInt32, UInt32) {
        let v = imm & 0xffff
        return ((hi & 0xfbf0) | (v >> 12) & 0xf | ((v >> 11) & 1) << 10, (lo & 0x8f00) | ((v >> 8) & 7) << 12 | v & 0xff)
    }

    /// The 32-bit value of a Thumb MOVW (at `o`) + MOVT (at `o + 4`) pair.
    static func mov32(_ b: [UInt8], _ o: Int) -> UInt32 {
        movImm(hi: r16(b, o), lo: r16(b, o + 2)) | movImm(hi: r16(b, o + 4), lo: r16(b, o + 6)) << 16
    }

    /// Writes `v` into a Thumb MOVW/MOVT pair.
    static func setMov32(_ b: inout [UInt8], _ o: Int, _ v: UInt32) {
        let (h0, l0) = setMovImm(hi: r16(b, o), lo: r16(b, o + 2), v & 0xffff)
        let (h1, l1) = setMovImm(hi: r16(b, o + 4), lo: r16(b, o + 6), v >> 16)
        for (k, h) in [h0, l0, h1, l1].enumerated() { b[o + 2 * k] = UInt8(h & 0xff); b[o + 2 * k + 1] = UInt8(h >> 8) }
    }

    /// The 32-bit value of an ARM-mode MOVW + MOVT pair.
    static func armMov32(_ b: [UInt8], _ o: Int) -> UInt32 {
        func w(_ o: Int) -> UInt32 { r16(b, o) | r16(b, o + 2) << 16 }
        func imm(_ i: UInt32) -> UInt32 { (i >> 4) & 0xf000 | i & 0xfff }
        return imm(w(o)) | imm(w(o + 4)) << 16
    }

    static func setArmMov32(_ b: inout [UInt8], _ o: Int, _ v: UInt32) {
        for (k, half) in [v & 0xffff, v >> 16].enumerated() {
            let at = o + 4 * k
            var i = r16(b, at) | r16(b, at + 2) << 16
            i = (i & 0xfff0_f000) | (half & 0xf000) << 4 | half & 0xfff
            for j in 0..<4 { b[at + j] = UInt8(truncatingIfNeeded: i >> (8 * UInt32(j))) }
        }
    }

    /// Signed byte offset of a Thumb-2 B.W / BL / BLX (T4 encoding: 25-bit; `cond` T3: 21-bit).
    static func branchOffset(hi: UInt32, lo: UInt32, conditional: Bool) -> Int64 {
        let s = (hi >> 10) & 1, j1 = (lo >> 13) & 1, j2 = (lo >> 11) & 1
        if conditional {
            let imm = s << 20 | j2 << 19 | j1 << 18 | (hi & 0x3f) << 12 | (lo & 0x7ff) << 1
            return Int64(Int32(bitPattern: imm << 11) >> 11)
        }
        let i1 = ~(j1 ^ s) & 1, i2 = ~(j2 ^ s) & 1
        let imm = s << 24 | i1 << 23 | i2 << 22 | (hi & 0x3ff) << 12 | (lo & 0x7ff) << 1
        return Int64(Int32(bitPattern: imm << 7) >> 7)
    }

    /// Halfwords of a Thumb-2 branch with offset `v` (bit 0 ignored).
    static func setBranchOffset(hi: UInt32, lo: UInt32, _ v: Int64, conditional: Bool) -> (UInt32, UInt32) {
        let u = UInt32(truncatingIfNeeded: v)
        if conditional {
            let s = (u >> 20) & 1, j2 = (u >> 19) & 1, j1 = (u >> 18) & 1
            return ((hi & 0xfbc0) | s << 10 | (u >> 12) & 0x3f, (lo & 0xd000) | j1 << 13 | j2 << 11 | (u >> 1) & 0x7ff)
        }
        let s = (u >> 24) & 1, i1 = (u >> 23) & 1, i2 = (u >> 22) & 1
        let j1 = (i1 ^ 1) ^ s, j2 = (i2 ^ 1) ^ s
        return ((hi & 0xf800) | s << 10 | (u >> 12) & 0x3ff, (lo & 0xd000) | j1 << 13 | j2 << 11 | (u >> 1) & 0x7ff)
    }
}
