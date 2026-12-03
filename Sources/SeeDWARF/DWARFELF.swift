import Compression

/// A minimal ELF reader for debug sections: section headers in either byte order and class,
/// decompression (`SHF_COMPRESSED` zlib/zstd and GNU `.zdebug_*`), and the relocations
/// relocatable objects apply to non-allocated debug sections, for every architecture whose
/// compilers emit DWARF in ELF objects.
///
/// It works on raw bytes, so it also reads split-DWARF files (`.dwo`, `.dwp`) that the image
/// loader would not open.
struct ELFDebugFile {
    struct Shdr {
        var index: Int
        var name: String
        var type: UInt32
        var flags: UInt64
        var offset: Int
        var size: Int
        var link: Int
        var info: Int
        var entsize: Int
    }

    let data: UnsafeRawBufferPointer
    let bigEndian: Bool
    let is64: Bool
    let machine: UInt16
    let type: UInt16
    let sections: [Shdr]

    static let SHF_COMPRESSED: UInt64 = 0x800
    static let SHT_RELA: UInt32 = 4, SHT_REL: UInt32 = 9

    init?(_ data: UnsafeRawBufferPointer) {
        guard data.count >= 52, data[0] == 0x7f, data[1] == 0x45, data[2] == 0x4c, data[3] == 0x46,
              data[4] == 1 || data[4] == 2, data[5] == 1 || data[5] == 2 else { return nil }
        self.data = data
        is64 = data[4] == 2
        bigEndian = data[5] == 2
        guard !is64 || data.count >= 64 else { return nil }
        let r = Self.reader(data, bigEndian: bigEndian)
        type = UInt16(r.u(16, 16))
        machine = UInt16(r.u(18, 16))
        let shoff = Int(is64 ? r.u(0x28, 64) : r.u(0x20, 32))
        let shentsize = Int(r.u(is64 ? 0x3a : 0x2e, 16))
        var shnum = Int(r.u(is64 ? 0x3c : 0x30, 16))
        var shstrndx = Int(r.u(is64 ? 0x3e : 0x32, 16))
        let esz = is64 ? 64 : 40
        guard shoff > 0, shentsize >= esz, shoff < data.count else { sections = []; return }
        if shnum == 0 || shstrndx == 0xffff, shoff + esz <= data.count {
            // Extended numbering: the counts live in section header 0.
            if shnum == 0 { shnum = Int(is64 ? r.u(shoff + 0x20, 64) : r.u(shoff + 0x14, 32)) }
            if shstrndx == 0xffff { shstrndx = Int(r.u(shoff + (is64 ? 0x28 : 0x18), 32)) }
        }
        guard shnum > 0, shnum < 1 << 20, shoff + shnum * shentsize <= data.count else { sections = []; return }
        var raw: [(nameOff: Int, Shdr)] = []
        for i in 0..<shnum {
            let o = shoff + i * shentsize
            let s: Shdr
            if is64 {
                s = Shdr(index: i, name: "", type: UInt32(r.u(o + 4, 32)), flags: r.u(o + 8, 64), offset: Int(clamping: r.u(o + 0x18, 64)),
                         size: Int(clamping: r.u(o + 0x20, 64)), link: Int(r.u(o + 0x28, 32)), info: Int(r.u(o + 0x2c, 32)),
                         entsize: Int(clamping: r.u(o + 0x38, 64)))
            } else {
                s = Shdr(index: i, name: "", type: UInt32(r.u(o + 4, 32)), flags: r.u(o + 8, 32), offset: Int(r.u(o + 0x10, 32)),
                         size: Int(r.u(o + 0x14, 32)), link: Int(r.u(o + 0x18, 32)), info: Int(r.u(o + 0x1c, 32)),
                         entsize: Int(r.u(o + 0x24, 32)))
            }
            raw.append((Int(r.u(o, 32)), s))
        }
        var out = raw.map(\.1)
        if shstrndx < out.count {
            let str = out[shstrndx]
            if str.offset >= 0, str.offset + str.size <= data.count {
                for i in out.indices where raw[i].nameOff < str.size {
                    out[i].name = Self.cString(data, at: str.offset + raw[i].nameOff, limit: str.offset + str.size)
                }
            }
        }
        sections = out
    }

    // MARK: Byte access

    struct Reader {
        let data: UnsafeRawBufferPointer
        let bigEndian: Bool
        func u(_ o: Int, _ bits: Int) -> UInt64 {
            let n = bits / 8
            guard o >= 0, o + n <= data.count else { return 0 }
            var v: UInt64 = 0
            for i in 0..<n {
                let b = UInt64(data[o + (bigEndian ? i : n - 1 - i)])
                v = v << 8 | b
            }
            return v
        }
    }

    static func reader(_ d: UnsafeRawBufferPointer, bigEndian: Bool) -> Reader { Reader(data: d, bigEndian: bigEndian) }
    var r: Reader { Reader(data: data, bigEndian: bigEndian) }

    static func cString(_ d: UnsafeRawBufferPointer, at o: Int, limit: Int) -> String {
        var e = o
        while e < limit, e < d.count, d[e] != 0 { e += 1 }
        return String(decoding: UnsafeRawBufferPointer(rebasing: d[o..<e]), as: UTF8.self)
    }

    func section(named name: String) -> Shdr? { sections.first { $0.name == name && $0.type != 8 } }

    func raw(_ s: Shdr) -> [UInt8]? {
        guard s.type != 8, s.offset >= 0, s.size >= 0, s.offset + s.size <= data.count else { return nil }
        return Array(UnsafeRawBufferPointer(rebasing: data[s.offset..<(s.offset + s.size)]))
    }

    // MARK: Decompression

    /// The section's contents, decompressed when it is `SHF_COMPRESSED` or a GNU `.zdebug_*`
    /// section. Throws for an unsupported or corrupt compressed section.
    func contents(_ s: Shdr) throws(DWARFError) -> [UInt8] {
        guard let bytes = raw(s) else { throw DWARFError("section \(s.name) lies outside the file") }
        if s.flags & Self.SHF_COMPRESSED != 0 {
            let hdr = is64 ? 24 : 12
            guard bytes.count >= hdr else { throw DWARFError("truncated compression header in \(s.name)") }
            let typ = DebugRelocation.read(bytes, 0, 4, bigEndian)
            let size = Int(clamping: is64 ? DebugRelocation.read(bytes, 8, 8, bigEndian) : DebugRelocation.read(bytes, 4, 4, bigEndian))
            let payload = Array(bytes[hdr...])
            switch typ {
            case 1: return try Self.inflate(payload, size: size, name: s.name)
            case 2:
                do {
                    let out = try Zstd.decompress(payload, expectedSize: size)
                    guard out.count == size else { throw DWARFError("zstd section \(s.name) decompressed to \(out.count) bytes, expected \(size)") }
                    return out
                } catch let e as ZstdError {
                    if case .malformed(let m) = e { throw DWARFError("zstd section \(s.name): \(m)") }
                    throw DWARFError("zstd section \(s.name) is corrupt")
                } catch let e as DWARFError { throw e } catch { throw DWARFError("zstd section \(s.name) is corrupt") }
            default: throw DWARFError("section \(s.name) uses unknown compression type \(typ)")
            }
        }
        if s.name.hasPrefix(".zdebug"), bytes.count >= 12, bytes[0] == 0x5a, bytes[1] == 0x4c, bytes[2] == 0x49, bytes[3] == 0x42 {
            var size = 0
            for i in 4..<12 { size = size << 8 | Int(bytes[i]) }
            return try Self.inflate(Array(bytes[12...]), size: size, name: s.name)
        }
        return bytes
    }

    /// Inflates a zlib stream (RFC 1950) of known decompressed size with libcompression.
    static func inflate(_ zlib: [UInt8], size: Int, name: String) throws(DWARFError) -> [UInt8] {
        guard size >= 0, size < 1 << 32 else { throw DWARFError("implausible decompressed size for \(name)") }
        guard zlib.count > 2, zlib[0] & 0x0f == 8, (UInt16(zlib[0]) << 8 | UInt16(zlib[1])) % 31 == 0, zlib[1] & 0x20 == 0 else {
            throw DWARFError("section \(name) is not a zlib stream")
        }
        if size == 0 { return [] }
        var out = [UInt8](repeating: 0, count: size)
        let n = out.withUnsafeMutableBufferPointer { dst in
            zlib.withUnsafeBufferPointer { src in
                compression_decode_buffer(dst.baseAddress!, size, src.baseAddress! + 2, src.count - 2, nil, COMPRESSION_ZLIB)
            }
        }
        guard n == size else { throw DWARFError("zlib section \(name) decompressed to \(n) bytes, expected \(size)") }
        return out
    }

    // MARK: Relocation

    struct Symbol { var value: UInt64; var shndx: Int }

    func symbols(_ symtab: Int) -> [Symbol] {
        guard symtab > 0, symtab < sections.count else { return [] }
        let s = sections[symtab]
        let esz = is64 ? 24 : 16
        guard s.entsize >= esz, s.offset >= 0, s.offset + s.size <= data.count else { return [] }
        let r = self.r
        return (0..<(s.size / s.entsize)).map { i in
            let o = s.offset + i * s.entsize
            if is64 { return Symbol(value: r.u(o + 8, 64), shndx: Int(r.u(o + 6, 16))) }
            return Symbol(value: r.u(o + 4, 32), shndx: Int(r.u(o + 14, 16)))
        }
    }

    /// Applies the `SHT_REL`/`SHT_RELA` sections that target `target` to `buf`. `sectionAddress`
    /// gives the load address of an allocated section (nil = 0, as for other debug sections);
    /// `tlsOffset` gives a `SHF_TLS` section's offset in the TLS block (for DTP-relative
    /// relocations of TLS variable locations). Returns the relocation types it did not know.
    @discardableResult
    func relocate(_ buf: inout [UInt8], target: Int, sectionAddress: (Int) -> UInt64?, tlsOffset: (Int) -> UInt64?) -> Set<UInt32> {
        var unknown = Set<UInt32>()
        let r = self.r
        let ws = is64 ? 8 : 4
        for rs in sections where (rs.type == Self.SHT_RELA || rs.type == Self.SHT_REL) && rs.info == target {
            let rela = rs.type == Self.SHT_RELA
            let ent = max(rs.entsize, rela ? 3 * ws : 2 * ws)
            guard rs.offset >= 0, rs.offset + rs.size <= data.count else { continue }
            let syms = symbols(rs.link)
            for i in 0..<(rs.size / ent) {
                let o = rs.offset + i * ent
                let off = r.u(o, ws * 8)
                let info = r.u(o + ws, ws * 8)
                var type: UInt32, symIndex: Int
                if is64 {
                    if machine == 8 && !bigEndian {
                        // MIPS64 little-endian: r_sym is a 32-bit LE word, then ssym, type3, type2, type bytes.
                        symIndex = Int(info & 0xffff_ffff)
                        type = UInt32((info >> 56) & 0xff)
                    } else if machine == 8 {
                        symIndex = Int(info >> 32)
                        type = UInt32(info & 0xff)
                    } else {
                        symIndex = Int(info >> 32)
                        type = UInt32(truncatingIfNeeded: info)
                    }
                } else {
                    symIndex = Int(info >> 8)
                    type = UInt32(info & 0xff)
                }
                let addend: Int64? = rela ? Int64(bitPattern: r.u(o + 2 * ws, ws * 8)) : nil
                guard off < UInt64(buf.count) else { continue }
                var s: UInt64 = 0, tls: UInt64 = 0
                if symIndex != 0 {
                    guard symIndex < syms.count else { continue }
                    let sym = syms[symIndex]
                    switch sym.shndx {
                    case 0, 0xfff2: s = 0
                    case 0xfff1: s = sym.value
                    default:
                        s = (sectionAddress(sym.shndx) ?? 0) &+ sym.value
                        tls = (tlsOffset(sym.shndx) ?? 0) &+ sym.value
                    }
                }
                if !DebugRelocation.apply(machine: machine, is64: is64, type: type, at: Int(off), in: &buf, bigEndian: bigEndian,
                                          s: s, tls: tls, addend: addend, place: off) {
                    unknown.insert(type)
                }
            }
        }
        return unknown
    }
}

/// Relocation arithmetic for debug sections. Debug sections hold absolute addresses, section
/// offsets (`strp`, `stmt_list`, …), DTP-relative TLS offsets, occasional PC-relative words, and
/// on RISC-V and LoongArch (linker relaxation) ADD/SUB/SET pairs and ULEB128 differences.
enum DebugRelocation {
    enum Op {
        case abs(Int)          // S + A
        case pcrel(Int)        // S + A - P
        case dtprel(Int, Int64) // TLS offset + A - bias
        case add(Int), sub(Int) // in place + / - (S + A)
        case set(Int)          // S + A, plain store of a narrow width (RISC-V SET8/16/32)
        case set6, sub6, add6  // low 6 bits
        case setULEB, subULEB, addULEB
        case ignore
    }

    /// What `type` means for `machine` (e_machine), or nil when unknown.
    static func op(machine: UInt16, is64: Bool, type: UInt32) -> Op? {
        switch machine {
        case 62: // x86-64
            switch type {
            case 0: .ignore
            case 1: .abs(8); case 10, 11: .abs(4); case 12: .abs(2); case 14: .abs(1)
            case 2: .pcrel(4); case 24: .pcrel(8); case 13: .pcrel(2); case 15: .pcrel(1)
            case 17: .dtprel(8, 0); case 21: .dtprel(4, 0)
            default: nil
            }
        case 3: // i386
            switch type {
            case 0: .ignore
            case 1: .abs(4); case 2: .pcrel(4); case 20: .abs(2); case 22: .abs(1)
            case 32: .dtprel(4, 0)
            default: nil
            }
        case 183: // AArch64
            switch type {
            case 0, 256: .ignore
            case 257: .abs(8); case 258: .abs(4); case 259: .abs(2)
            case 260: .pcrel(8); case 261: .pcrel(4); case 262: .pcrel(2)
            case 1029: .dtprel(8, 0)
            default: nil
            }
        case 40: // ARM
            switch type {
            case 0: .ignore
            case 2, 38: .abs(4); case 3: .pcrel(4); case 5: .abs(2); case 8: .abs(1)
            case 106: .dtprel(4, 0)
            default: nil
            }
        case 8, 10: // MIPS
            switch type {
            case 0: .ignore
            case 2: .abs(4); case 18: .abs(8); case 1: .abs(2); case 3: .pcrel(4)
            case 47: .dtprel(4, 0x8000); case 48: .dtprel(8, 0x8000)
            default: nil
            }
        case 20: // PowerPC
            switch type {
            case 0: .ignore
            case 1, 24: .abs(4); case 3: .abs(2); case 26: .pcrel(4)
            case 78: .dtprel(4, 0x8000)
            default: nil
            }
        case 21: // PowerPC64
            switch type {
            case 0: .ignore
            case 38: .abs(8); case 1, 24: .abs(4); case 3: .abs(2); case 26: .pcrel(4); case 44: .pcrel(8)
            case 78: .dtprel(8, 0x8000)
            default: nil
            }
        case 243: // RISC-V
            switch type {
            case 0, 51: .ignore // R_RISCV_RELAX
            case 1: .abs(4); case 2: .abs(8)
            case 8: .dtprel(4, 0); case 9: .dtprel(8, 0)
            case 33: .add(1); case 34: .add(2); case 35: .add(4); case 36: .add(8)
            case 37: .sub(1); case 38: .sub(2); case 39: .sub(4); case 40: .sub(8)
            case 52: .sub6; case 53: .set6; case 54: .set(1); case 55: .set(2); case 56: .set(4)
            case 57: .pcrel(4)
            case 60: .setULEB; case 61: .subULEB
            default: nil
            }
        case 258: // LoongArch
            switch type {
            case 0, 100: .ignore // R_LARCH_RELAX
            case 1: .abs(4); case 2: .abs(8)
            case 8: .dtprel(4, 0); case 9: .dtprel(8, 0)
            case 47: .add(1); case 48: .add(2); case 49: .add(3); case 50: .add(4); case 51: .add(8)
            case 52: .sub(1); case 53: .sub(2); case 54: .sub(3); case 55: .sub(4); case 56: .sub(8)
            case 105: .add6; case 106: .sub6; case 107: .addULEB; case 108: .subULEB
            case 99: .pcrel(4); case 109: .pcrel(8)
            default: nil
            }
        case 2, 18, 43: // SPARC
            switch type {
            case 0: .ignore
            case 3, 23: .abs(4); case 32, 54: .abs(8); case 2: .abs(2); case 1: .abs(1); case 6: .pcrel(4)
            case 76: .dtprel(4, 0); case 77: .dtprel(8, 0)
            default: nil
            }
        case 22: // s390
            switch type {
            case 0: .ignore
            case 4: .abs(4); case 22: .abs(8); case 3: .abs(2); case 1: .abs(1); case 5: .pcrel(4); case 23: .pcrel(8)
            case 52: .dtprel(4, 0); case 53: .dtprel(8, 0)
            default: nil
            }
        case 42: switch type { case 0: .ignore; case 1: .abs(4); case 2: .pcrel(4); default: nil } // SuperH
        case 4: switch type { case 0: .ignore; case 1: .abs(4); case 2: .abs(2); case 3: .abs(1); case 4: .pcrel(4); default: nil } // m68k
        case 94: switch type { case 0: .ignore; case 1: .abs(4); case 14: .pcrel(4); default: nil } // Xtensa
        case 247: switch type { case 0: .ignore; case 3: .abs(8); case 10: .abs(4); default: nil } // BPF
        case 164: switch type { case 0: .ignore; case 6: .abs(4); case 4: .abs(2); case 8: .abs(1); default: nil } // Hexagon
        case 92: switch type { case 0: .ignore; case 1: .abs(4); case 2: .abs(2); case 3: .abs(1); default: nil } // OpenRISC
        case 83: switch type { case 0: .ignore; case 1: .abs(4); case 4: .abs(2); default: nil } // AVR
        case 105: switch type { case 0: .ignore; case 1: .abs(4); case 5: .abs(2); default: nil } // MSP430
        case 15: switch type { case 0: .ignore; case 1: .abs(4); case 80: .abs(8); default: nil } // PA-RISC
        default: nil
        }
    }

    static func read(_ b: [UInt8], _ o: Int, _ n: Int, _ be: Bool) -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<n { v = v << 8 | UInt64(b[o + (be ? i : n - 1 - i)]) }
        return v
    }

    static func write(_ b: inout [UInt8], _ o: Int, _ n: Int, _ v: UInt64, _ be: Bool) {
        for i in 0..<n { b[o + (be ? n - 1 - i : i)] = UInt8(truncatingIfNeeded: v >> UInt64(8 * i)) }
    }

    static func signExtend(_ v: UInt64, bytes n: Int) -> Int64 {
        n >= 8 ? Int64(bitPattern: v) : Int64(bitPattern: v << UInt64(64 - 8 * n)) >> Int64(64 - 8 * n)
    }

    /// Applies one relocation; false when the type is unknown or does not fit.
    static func apply(machine: UInt16, is64: Bool, type: UInt32, at o: Int, in b: inout [UInt8], bigEndian be: Bool,
                      s: UInt64, tls: UInt64, addend: Int64?, place: UInt64) -> Bool {
        guard let op = op(machine: machine, is64: is64, type: type) else { return false }
        func fits(_ n: Int) -> Bool { o >= 0 && o + n <= b.count }
        func a(_ n: Int) -> UInt64 { UInt64(bitPattern: addend ?? signExtend(read(b, o, n, be), bytes: n)) }
        switch op {
        case .ignore: return true
        case .abs(let n):
            guard fits(n) else { return false }
            write(&b, o, n, s &+ a(n), be)
        case .pcrel(let n):
            guard fits(n) else { return false }
            write(&b, o, n, s &+ a(n) &- place, be)
        case .dtprel(let n, let bias):
            guard fits(n) else { return false }
            write(&b, o, n, tls &+ a(n) &- UInt64(bitPattern: bias), be)
        case .add(let n), .sub(let n), .set(let n):
            guard fits(n) else { return false }
            let old = read(b, o, n, be)
            let sa = s &+ UInt64(bitPattern: addend ?? 0)
            let v: UInt64
            switch op { case .add: v = old &+ sa; case .sub: v = old &- sa; default: v = sa }
            write(&b, o, n, v, be)
        case .set6, .sub6, .add6:
            guard fits(1) else { return false }
            let sa = s &+ UInt64(bitPattern: addend ?? 0)
            let old = UInt64(b[o])
            let low: UInt64
            switch op { case .set6: low = sa; case .sub6: low = old &- sa; default: low = old &+ sa }
            b[o] = UInt8(old & 0xc0) | UInt8(low & 0x3f)
        case .setULEB, .subULEB, .addULEB:
            var n = 0
            var old: UInt64 = 0
            while o + n < b.count {
                let x = b[o + n]
                if n < 10 { old |= UInt64(x & 0x7f) << UInt64(7 * n) }
                n += 1
                if x & 0x80 == 0 { break }
            }
            guard n > 0, o + n <= b.count else { return false }
            let sa = s &+ UInt64(bitPattern: addend ?? 0)
            var v: UInt64
            switch op { case .setULEB: v = sa; case .subULEB: v = old &- sa; default: v = old &+ sa }
            // Keep the field's length: the linker padded it.
            for i in 0..<n {
                b[o + i] = UInt8(v & 0x7f) | (i + 1 < n ? 0x80 : 0)
                v >>= 7
            }
        }
        return true
    }
}
