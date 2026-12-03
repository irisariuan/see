import SeeCore
import Foundation

/// The code section of an assembler-produced ELF relocatable object, with its relocations.
struct ObjectCode {
    struct Relocation {
        var offset: Int
        var type: UInt32
        var symbol: String
        /// Symbol value when it is defined in the code section (a `.set` target symbol) or absolute.
        var value: UInt64?
        /// Explicit addend (RELA); nil for REL, whose addend is in the instruction.
        var addend: Int64?
    }

    var text: [UInt8]
    var relocations: [Relocation]

    /// Parse an ELF object (32/64-bit, either endianness): `.text` plus `.rel(a).text`.
    static func elf(_ d: [UInt8]) throws(SeeError) -> ObjectCode {
        guard d.count >= 52, d[0] == 0x7f, d[1] == 0x45, d[2] == 0x4c, d[3] == 0x46 else { throw .malformed("assembler output is not ELF") }
        let is64 = d[4] == 2, be = d[5] == 2
        func u(_ o: Int, _ n: Int) -> UInt64 {
            guard o >= 0, o + n <= d.count else { return 0 }
            var v: UInt64 = 0
            for k in 0..<n { v |= UInt64(d[o + (be ? n - 1 - k : k)]) << (8 * UInt64(k)) }
            return v
        }
        let shoff = Int(is64 ? u(0x28, 8) : u(0x20, 4))
        let shentsize = Int(u(is64 ? 0x3a : 0x2e, 2)), shnum = Int(u(is64 ? 0x3c : 0x30, 2)), shstrndx = Int(u(is64 ? 0x3e : 0x32, 2))
        guard shoff > 0, shnum > 0, shentsize > 0 else { throw .malformed("assembler output has no sections") }
        struct Sec { var name: Int; var type: UInt32; var offset: Int; var size: Int; var link: Int; var info: Int; var entsize: Int }
        var secs: [Sec] = []
        for i in 0..<shnum {
            let o = shoff + i * shentsize
            if is64 {
                secs.append(Sec(name: Int(u(o, 4)), type: UInt32(u(o + 4, 4)), offset: Int(u(o + 0x18, 8)), size: Int(u(o + 0x20, 8)),
                                link: Int(u(o + 0x28, 4)), info: Int(u(o + 0x2c, 4)), entsize: Int(u(o + 0x38, 8))))
            } else {
                secs.append(Sec(name: Int(u(o, 4)), type: UInt32(u(o + 4, 4)), offset: Int(u(o + 0x10, 4)), size: Int(u(o + 0x14, 4)),
                                link: Int(u(o + 0x18, 4)), info: Int(u(o + 0x1c, 4)), entsize: Int(u(o + 0x24, 4))))
            }
        }
        func cstr(_ o: Int) -> String {
            guard o >= 0, o < d.count else { return "" }
            var e = o
            while e < d.count, d[e] != 0 { e += 1 }
            return String(decoding: d[o..<e], as: UTF8.self)
        }
        let strtab = shstrndx < secs.count ? secs[shstrndx].offset : 0
        func name(_ s: Sec) -> String { cstr(strtab + s.name) }
        guard let ti = secs.firstIndex(where: { name($0) == ".text" }) else { return ObjectCode(text: [], relocations: []) }
        let t = secs[ti]
        guard t.offset >= 0, t.offset + t.size <= d.count else { throw .malformed("assembler output is truncated") }
        let text = t.type == 8 ? [UInt8](repeating: 0, count: t.size) : Array(d[t.offset..<(t.offset + t.size)])

        var relocs: [Relocation] = []
        for s in secs where (s.type == 9 || s.type == 4) && s.info == ti && s.size > 0 {
            let rela = s.type == 4
            let ent = s.entsize > 0 ? s.entsize : (is64 ? (rela ? 24 : 16) : (rela ? 12 : 8))
            guard s.link < secs.count else { continue }
            let sym = secs[s.link]
            let symstr = sym.link < secs.count ? secs[sym.link].offset : 0
            let symEnt = sym.entsize > 0 ? sym.entsize : (is64 ? 24 : 16)
            for k in 0..<(s.size / ent) {
                let o = s.offset + k * ent
                let off: Int, info: UInt64, addend: Int64?
                if is64 {
                    off = Int(u(o, 8)); info = u(o + 8, 8); addend = rela ? Int64(bitPattern: u(o + 16, 8)) : nil
                } else {
                    off = Int(u(o, 4)); info = u(o + 4, 4); addend = rela ? Int64(Int32(bitPattern: UInt32(u(o + 8, 4)))) : nil
                }
                let symIndex = Int(is64 ? info >> 32 : info >> 8)
                let type = UInt32(is64 ? info & 0xffff_ffff : info & 0xff)
                let so = sym.offset + symIndex * symEnt
                let nameOff: Int, value: UInt64, shndx: Int
                if is64 { nameOff = Int(u(so, 4)); shndx = Int(u(so + 6, 2)); value = u(so + 8, 8) }
                else { nameOff = Int(u(so, 4)); value = u(so + 4, 4); shndx = Int(u(so + 14, 2)) }
                let defined = shndx == ti || shndx == 0xfff1
                relocs.append(Relocation(offset: off, type: type, symbol: cstr(symstr + nameOff), value: defined ? value : nil, addend: addend))
            }
        }
        return ObjectCode(text: text, relocations: relocs)
    }

    // MARK: ARM interworking branches

    /// Resolve the branch relocations an ARM assembler keeps for `bl`/`blx` even to symbols in
    /// the same section (the linker may switch ARM/Thumb). The targets are `.set` symbols at
    /// fixed offsets, so the displacement is known; the instruction (BL or BLX) is kept.
    /// Returns the relocations it could not apply.
    static func applyARMBranches(_ code: inout [UInt8], _ relocs: [Relocation], bigEndian: Bool) -> [Relocation] {
        var rest: [Relocation] = []
        func r32(_ o: Int) -> UInt32 {
            let b = code[o..<(o + 4)].map(UInt32.init)
            return bigEndian ? b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3] : b[3] << 24 | b[2] << 16 | b[1] << 8 | b[0]
        }
        func w32(_ o: Int, _ v: UInt32) {
            let b = [UInt8(v & 0xff), UInt8(v >> 8 & 0xff), UInt8(v >> 16 & 0xff), UInt8(v >> 24)]
            for k in 0..<4 { code[o + k] = bigEndian ? b[3 - k] : b[k] }
        }
        func r16(_ o: Int) -> UInt32 { bigEndian ? UInt32(code[o]) << 8 | UInt32(code[o + 1]) : UInt32(code[o + 1]) << 8 | UInt32(code[o]) }
        func w16(_ o: Int, _ v: UInt32) {
            if bigEndian { code[o] = UInt8(v >> 8 & 0xff); code[o + 1] = UInt8(v & 0xff) } else { code[o] = UInt8(v & 0xff); code[o + 1] = UInt8(v >> 8 & 0xff) }
        }
        for r in relocs {
            guard let s = r.value, r.offset >= 0, r.offset + 4 <= code.count else { rest.append(r); continue }
            let p = Int64(r.offset)
            switch r.type {
            case 28, 29: // R_ARM_CALL, R_ARM_JUMP24 (A32 B/BL/BLX imm24)
                let insn = r32(r.offset)
                let a = r.addend ?? (Int64(Int32(bitPattern: (insn & 0x00ff_ffff) << 8)) >> 6)
                let isBLX = insn >> 28 == 0xf
                let off = Int64(bitPattern: s) + a - p
                guard off >= -(1 << 25), off < (1 << 25), isBLX ? off & 1 == 0 : off & 3 == 0 else { rest.append(r); continue }
                var n = (insn & 0xff00_0000) | (UInt32(truncatingIfNeeded: off >> 2) & 0x00ff_ffff)
                if isBLX { n = (n & ~0x0100_0000) | (UInt32(truncatingIfNeeded: (off >> 1) & 1) << 24) }
                w32(r.offset, n)
            case 10, 30: // R_ARM_THM_CALL, R_ARM_THM_JUMP24 (Thumb-2 BL/BLX/B.W)
                let hi = r16(r.offset), lo = r16(r.offset + 2)
                let isBLX = lo & 0x1000 == 0 && r.type == 10
                func decodeImm() -> Int64 {
                    let sgn = (hi >> 10) & 1, j1 = (lo >> 13) & 1, j2 = (lo >> 11) & 1
                    let i1 = ~(j1 ^ sgn) & 1, i2 = ~(j2 ^ sgn) & 1
                    let v = sgn << 24 | i1 << 23 | i2 << 22 | (hi & 0x3ff) << 12 | (lo & 0x7ff) << 1
                    return Int64(Int32(bitPattern: v << 7)) >> 7
                }
                let a = r.addend ?? decodeImm()
                var off = Int64(bitPattern: s) + a - p
                if isBLX { off = Int64(bitPattern: s) + a - (p & ~3) }
                guard off >= -(1 << 24), off < (1 << 24), isBLX ? off & 3 == 0 : off & 1 == 0 else { rest.append(r); continue }
                let v = UInt32(truncatingIfNeeded: off)
                let sgn = (v >> 24) & 1, i1 = (v >> 23) & 1, i2 = (v >> 22) & 1
                let j1 = (~i1 ^ sgn) & 1, j2 = (~i2 ^ sgn) & 1
                let nhi = (hi & 0xf800) | sgn << 10 | ((v >> 12) & 0x3ff)
                var nlo = (lo & 0xd000) | j1 << 13 | j2 << 11 | ((v >> 1) & 0x7ff)
                if isBLX { nlo &= ~1 }
                w16(r.offset, nhi)
                w16(r.offset + 2, nlo)
            default:
                rest.append(r)
            }
        }
        return rest
    }
}
