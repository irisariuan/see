public import SeeCore
import SeeLoaders
import Foundation

/// Rewrites one conditional direct branch in place (`Patcher.planBranch`): flip its condition,
/// or make it always jump to the same target, keeping the instruction length.
///
/// Known encodings are edited at the bit level (AArch64, x86, ARM/Thumb, MIPS, PowerPC, RISC-V,
/// SPARC, AVR, MSP430). Any other SLEIGH language goes through the assembler: the condition in
/// the mnemonic is swapped (`bt`→`bf`, `beq`→`bne`, …) or a plain jump is assembled, padded with
/// NOPs to the original length. Every result is decoded back and must branch to the original
/// target (and, for `invert`, still be conditional), or the edit is refused.
enum BranchRewriter {
    struct Context {
        var address: Address
        var target: Address
        var bytes: [UInt8]
        var text: String
        var asm: AssemblyTarget
    }

    static func rewrite(_ edit: Patcher.BranchEdit, _ c: Context) throws(SeeError) -> [UInt8] {
        let out: [UInt8]?
        switch c.asm.processor {
        case "ARM": out = try c.asm.isThumb ? thumb(edit, c) : arm(edit, c)
        case "MIPS": out = c.asm.isCompressedMIPS ? nil : try mips(edit, c)
        case "PowerPC": out = try powerPC(edit, c)
        case "RISCV": out = try riscv(edit, c)
        case "sparc": out = try sparc(edit, c)
        case "avr8": out = try avr(edit, c)
        case "TI_MSP430", "TI_MSP430X": out = try msp430(edit, c)
        default: out = nil
        }
        if let out { return out }
        return try viaAssembler(edit, c)
    }

    // MARK: Word helpers

    static func word(_ b: [UInt8], _ o: Int, big: Bool) -> UInt32 {
        let x = b[o..<(o + 4)].map(UInt32.init)
        return big ? x[0] << 24 | x[1] << 16 | x[2] << 8 | x[3] : x[3] << 24 | x[2] << 16 | x[1] << 8 | x[0]
    }
    static func bytes(_ w: UInt32, big: Bool) -> [UInt8] {
        let le = [UInt8(w & 0xff), UInt8(w >> 8 & 0xff), UInt8(w >> 16 & 0xff), UInt8(w >> 24)]
        return big ? le.reversed() : le
    }
    static func half(_ b: [UInt8], _ o: Int, big: Bool) -> UInt16 {
        big ? UInt16(b[o]) << 8 | UInt16(b[o + 1]) : UInt16(b[o + 1]) << 8 | UInt16(b[o])
    }
    static func bytes(_ h: UInt16, big: Bool) -> [UInt8] {
        big ? [UInt8(h >> 8), UInt8(h & 0xff)] : [UInt8(h & 0xff), UInt8(h >> 8)]
    }
    static func offset(_ c: Context, from base: Address) -> Int64 { Int64(bitPattern: c.target &- base) }
    static func outOfRange(_ what: String) -> SeeError { .invalidArgument(field: "address", message: "target out of range for \(what)") }

    // MARK: ARM / Thumb

    static func arm(_ edit: Patcher.BranchEdit, _ c: Context) throws(SeeError) -> [UInt8]? {
        guard c.bytes.count == 4 else { return nil }
        let big = c.asm.bigEndian
        var w = word(c.bytes, 0, big: big)
        // B<c> (not BL): cccc 1010 imm24.
        guard w >> 25 & 7 == 0b101, w >> 24 & 1 == 0, w >> 28 < 0xe else { return nil }
        switch edit {
        case .invert: w ^= 1 << 28
        case .unconditional: w = w & 0x0fff_ffff | 0xe000_0000
        }
        return bytes(w, big: big)
    }

    static func thumb(_ edit: Patcher.BranchEdit, _ c: Context) throws(SeeError) -> [UInt8]? {
        let big = c.asm.bigEndian
        func b16() throws(SeeError) -> [UInt8] {
            let off = offset(c, from: c.address &+ 4)
            guard off >= -2048, off <= 2046, off & 1 == 0 else { throw outOfRange("a 16-bit Thumb b") }
            return bytes(UInt16(0xe000) | UInt16(truncatingIfNeeded: off >> 1) & 0x7ff, big: big)
        }
        if c.bytes.count == 2 {
            var h = half(c.bytes, 0, big: big)
            if h >> 12 == 0xd, h >> 8 & 0xf < 0xe {                 // B<c> T1
                if edit == .invert { h ^= 0x100; return bytes(h, big: big) }
                return try b16()
            }
            if h & 0xf500 == 0xb100 {                                // CBZ / CBNZ
                if edit == .invert { h ^= 0x0800; return bytes(h, big: big) }
                return try b16()
            }
            return nil
        }
        guard c.bytes.count == 4 else { return nil }
        var hw1 = half(c.bytes, 0, big: big)
        let hw2 = half(c.bytes, 2, big: big)
        guard hw1 & 0xf800 == 0xf000, hw2 & 0xd000 == 0x8000, hw1 >> 6 & 0xf < 0xe else { return nil }  // B<c>.W T3
        if edit == .invert {
            hw1 ^= 0x40
            return bytes(hw1, big: big) + bytes(hw2, big: big)
        }
        // B.W T4.
        let off = offset(c, from: c.address &+ 4)
        guard off >= -(1 << 24), off < (1 << 24), off & 1 == 0 else { throw outOfRange("Thumb b.w") }
        let s = UInt16(off < 0 ? 1 : 0)
        let i1 = UInt16(off >> 23 & 1), i2 = UInt16(off >> 22 & 1)
        let j1 = (i1 ^ 1) ^ s, j2 = (i2 ^ 1) ^ s
        let n1 = 0xf000 | s << 10 | UInt16(off >> 12 & 0x3ff)
        let n2 = 0x9000 | j1 << 13 | j2 << 11 | UInt16(off >> 1 & 0x7ff)
        return bytes(n1, big: big) + bytes(n2, big: big)
    }

    // MARK: MIPS

    static func mips(_ edit: Patcher.BranchEdit, _ c: Context) throws(SeeError) -> [UInt8]? {
        guard c.bytes.count == 4 else { return nil }
        let big = c.asm.bigEndian
        var w = word(c.bytes, 0, big: big)
        let op = w >> 26, rt = w >> 16 & 0x1f, rs = w >> 21 & 0x1f
        let invertible: Bool
        switch op {
        case 4, 5, 6, 7, 20, 21, 22, 23: invertible = true       // beq/bne, blez/bgtz and their -l forms
        case 1: invertible = rt <= 3                              // bltz/bgez(l)
        case 17: invertible = rs == 8                             // bc1f/bc1t
        default: return nil
        }
        guard invertible else { return nil }
        switch edit {
        case .invert: w ^= op == 1 || op == 17 ? 1 << 16 : 1 << 26
        case .unconditional: w = 0x1000_0000 | w & 0xffff          // beq zero, zero (b), same offset
        }
        return bytes(w, big: big)
    }

    // MARK: PowerPC

    static func powerPC(_ edit: Patcher.BranchEdit, _ c: Context) throws(SeeError) -> [UInt8]? {
        guard c.bytes.count == 4 else { return nil }
        let big = c.asm.bigEndian
        var w = word(c.bytes, 0, big: big)
        guard w >> 26 == 16 else { return nil }                    // bc
        let bo = w >> 21 & 0x1f
        switch edit {
        case .invert:
            if bo & 0x14 == 0x04 { w ^= 0x08 << 21 }               // condition tested, CTR untouched
            else if bo & 0x14 == 0x10 { w ^= 0x02 << 21 }          // CTR only: bdnz ↔ bdz
            else { throw .unsupported("cannot invert `\(c.text)` (it tests both CTR and a condition)") }
        case .unconditional:
            w = w & ~(0x3ff << 16) | 20 << 21                       // BO = branch always, BI = 0
        }
        return bytes(w, big: big)
    }

    // MARK: RISC-V

    static func riscv(_ edit: Patcher.BranchEdit, _ c: Context) throws(SeeError) -> [UInt8]? {
        if c.bytes.count == 4 {
            var w = word(c.bytes, 0, big: false)
            guard w & 0x7f == 0x63, [0, 1, 4, 5, 6, 7].contains(w >> 12 & 7) else { return nil }
            if edit == .invert { w ^= 1 << 12; return bytes(w, big: false) }
            let off = offset(c, from: c.address)
            guard off >= -(1 << 20), off < (1 << 20), off & 1 == 0 else { throw outOfRange("jal") }
            let u = UInt32(truncatingIfNeeded: off)
            let j = (u >> 20 & 1) << 31 | (u >> 1 & 0x3ff) << 21 | (u >> 11 & 1) << 20 | (u >> 12 & 0xff) << 12 | 0x6f
            return bytes(j, big: false)
        }
        guard c.bytes.count == 2 else { return nil }
        var h = half(c.bytes, 0, big: false)
        guard h & 3 == 1, h >> 13 == 6 || h >> 13 == 7 else { return nil }   // c.beqz / c.bnez
        if edit == .invert { h ^= 1 << 13; return bytes(h, big: false) }
        let off = offset(c, from: c.address)
        guard off >= -2048, off < 2048, off & 1 == 0 else { throw outOfRange("c.j") }
        let o = UInt16(truncatingIfNeeded: off)
        var cj: UInt16 = 0xa001                                     // c.j: funct3 101, op 01
        cj |= (o >> 11 & 1) << 12 | (o >> 4 & 1) << 11 | (o >> 8 & 3) << 9 | (o >> 10 & 1) << 8
        cj |= (o >> 6 & 1) << 7 | (o >> 7 & 1) << 6 | (o >> 1 & 7) << 3 | (o >> 5 & 1) << 2
        return bytes(cj, big: false)
    }

    // MARK: SPARC

    static func sparc(_ edit: Patcher.BranchEdit, _ c: Context) throws(SeeError) -> [UInt8]? {
        guard c.bytes.count == 4 else { return nil }
        var w = word(c.bytes, 0, big: true)
        guard w >> 30 == 0, [1, 2, 5, 6].contains(w >> 22 & 7), w >> 25 & 7 != 0 else { return nil }   // Bicc, BPcc, FBfcc, FBPfcc
        switch edit {
        case .invert: w ^= 1 << 28                                  // cond ↔ cond ^ 8 is the complement
        case .unconditional: w = w & ~(0xf << 25 | 1 << 29) | 8 << 25   // ba, no annul: the delay slot runs as on the taken path
        }
        return bytes(w, big: true)
    }

    // MARK: AVR

    static func avr(_ edit: Patcher.BranchEdit, _ c: Context) throws(SeeError) -> [UInt8]? {
        guard c.bytes.count == 2 else { return nil }
        var h = half(c.bytes, 0, big: false)
        guard h & 0xf800 == 0xf000 else { return nil }              // brbs / brbc
        if edit == .invert { h ^= 0x0400; return bytes(h, big: false) }
        // Work out whether addresses count bytes or words from the original offset.
        let k = Int64(Int8(bitPattern: UInt8(h >> 3 & 0x7f) << 1) >> 1)
        let words = c.target == c.address &+ UInt64(bitPattern: 1 + k)
        let off = words ? offset(c, from: c.address &+ 1) : offset(c, from: c.address &+ 2) / 2
        guard off >= -2048, off <= 2047 else { throw outOfRange("rjmp") }
        return bytes(UInt16(0xc000) | UInt16(truncatingIfNeeded: off) & 0x0fff, big: false)
    }

    // MARK: MSP430

    static func msp430(_ edit: Patcher.BranchEdit, _ c: Context) throws(SeeError) -> [UInt8]? {
        guard c.bytes.count == 2 else { return nil }
        var h = half(c.bytes, 0, big: false)
        guard h & 0xe000 == 0x2000 else { return nil }
        let cond = h >> 10 & 7
        let new: UInt16
        switch edit {
        case .invert:
            switch cond {
            case 0: new = 1
            case 1: new = 0
            case 2: new = 3
            case 3: new = 2
            case 5: new = 6
            case 6: new = 5
            default: throw .unsupported("`\(c.text)` has no inverse jump on MSP430 (there is no jp for jn)")
            }
        case .unconditional: new = 7
        }
        h = h & ~(7 << 10) | new << 10
        return bytes(h, big: false)
    }

    // MARK: Any other language: through the assembler

    static let conditionPairs: [(String, String)] = [
        ("eq", "ne"), ("ne", "eq"), ("nz", "z"), ("z", "nz"), ("cs", "cc"), ("cc", "cs"), ("hs", "lo"), ("lo", "hs"),
        ("mi", "pl"), ("pl", "mi"), ("vs", "vc"), ("vc", "vs"), ("hi", "ls"), ("ls", "hi"), ("ge", "lt"), ("lt", "ge"),
        ("gt", "le"), ("le", "gt"), ("nc", "c"), ("c", "nc"), ("t", "f"), ("f", "t"), ("e", "ne"),
    ]
    static let jumps = ["bra", "b", "jmp", "j", "ba", "br", "rjmp", "jr"]

    static func viaAssembler(_ edit: Patcher.BranchEdit, _ c: Context) throws(SeeError) -> [UInt8] {
        let parts = c.text.split(separator: " ", maxSplits: 1)
        let mnemonic = String(parts.first ?? "")
        let operands = parts.count > 1 ? String(parts[1]) : ""
        var candidates: [String] = []
        switch edit {
        case .invert:
            var base = mnemonic.lowercased(), size = ""
            if let dot = base.lastIndex(of: "."), base.distance(from: dot, to: base.endIndex) <= 2 {
                size = String(base[dot...]); base = String(base[..<dot])
            }
            for (a, b) in conditionPairs.sorted(by: { $0.0.count > $1.0.count }) where base.hasSuffix(a) && base.count > a.count {
                candidates.append(String(base.dropLast(a.count)) + b + size + (operands.isEmpty ? "" : " " + operands))
            }
        case .unconditional:
            candidates = jumps.map { "\($0) 0x" + String(c.target, radix: 16) }
        }
        for src in candidates {
            guard let r = try? Assembler.assemble(src, at: c.address, target: c.asm),
                  !r.bytes.isEmpty, r.bytes.count <= c.bytes.count else { continue }
            var out = r.bytes
            if out.count < c.bytes.count {
                guard let pad = try? Patcher.nopFill(count: c.bytes.count - out.count, target: c.asm) else { continue }
                out += pad
            }
            if (try? verify(edit, out, c)) != nil { return out }
        }
        throw .unsupported("cannot \(edit == .invert ? "invert" : "make unconditional") `\(c.text)` on \(c.asm.processor)")
    }

    /// Decode the new bytes: the first instruction must branch to the original target,
    /// conditionally for `invert`.
    static func verify(_ edit: Patcher.BranchEdit, _ out: [UInt8], _ c: Context) throws(SeeError) {
        // Delay-slot ISAs (SPARC, MIPS) decode the branch only with the next instruction present.
        let tail = (c.asm.nops.first ?? []) + (c.asm.nops.first ?? [])
        let decoded = try Assembler.disassemble(out + tail, at: c.address, target: c.asm)
        guard let first = decoded.first, first.target == c.target else {
            throw .unsupported("rewritten `\(c.text)` does not decode back to a branch to \(c.target.hex)")
        }
        if edit == .invert, first.text == c.text {
            throw .unsupported("rewritten `\(c.text)` decodes to the same instruction")
        }
    }
}
