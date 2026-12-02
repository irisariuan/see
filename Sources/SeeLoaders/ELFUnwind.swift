import SeeCore
import Foundation

// Entry points, function starts (.eh_frame_hdr / .eh_frame / .ARM.exidx) and notes for the ELF loader.

struct NoteInfo {
    var buildID: String?
    var platform: String?
    var minOS: String?
}

extension ELFParser {
    // MARK: Entry points

    func entryPoints(dyn: DynamicInfo, symbols: [ImageSymbol], image: LoadedImage) -> [EntryPoint] {
        var out: [EntryPoint] = []
        var seen = Set<Address>()
        func add(_ name: String, _ addr: Address) {
            var a = addr
            if arch == .arm { a &= ~1 }
            guard a != 0, image.isExecutable(a), seen.insert(a).inserted else { return }
            out.append(EntryPoint(name: name, address: a))
        }
        let entry = f.entry &+ slide
        if f.type != Self.ET_REL, f.entry != 0 { add("entry", entry) }
        if let i = dyn[tag: Self.DT_INIT] { add("init", i &+ slide) }
        if let i = dyn[tag: Self.DT_FINI] { add("fini", i &+ slide) }

        var arrays: [(String, UInt64, UInt64)] = []
        if let a = dyn.preinitArray { arrays.append(("preinit_array", a.0, a.1)) }
        if let a = dyn.initArray { arrays.append(("init_array", a.0, a.1)) }
        if let a = dyn.finiArray { arrays.append(("fini_array", a.0, a.1)) }
        if arrays.isEmpty {
            for s in shdrs where s.isAlloc {
                let a = f.type == Self.ET_REL ? (relocatableAddress[s.index] ?? 0) : s.addr
                switch s.name {
                case ".preinit_array": arrays.append(("preinit_array", a, s.size))
                case ".init_array": arrays.append(("init_array", a, s.size))
                case ".fini_array": arrays.append(("fini_array", a, s.size))
                default: break
                }
            }
        }
        let ws = UInt64(f.wordSize)
        let allOnes: UInt64 = f.is64 ? .max : 0xffff_ffff
        for (name, base, size) in arrays {
            let addr = f.type == Self.ET_REL ? base : base &+ slide
            for i in 0..<min(size / ws, 4096) {
                guard let p = image.pointer(at: addr &+ i * ws), p != 0, p != allOnes else { continue }
                add("\(name)_\(i)", p)
            }
        }
        if !symbols.contains(where: { $0.name == "main" }), f.entry != 0, let m = findMain(entry: entry, image: image) {
            add("main", m)
        }
        return out
    }

    /// Recognise the C runtime's `_start` passing `main` to `__libc_start_main` (x86-64, i386,
    /// AArch64), so stripped executables still get a `main` entry point.
    func findMain(entry: Address, image: LoadedImage) -> Address? {
        guard let b = image.bytes(at: entry, count: 64) ?? image.bytes(at: entry, count: 32) else { return nil }
        let n = b.count
        @inline(__always) func le32(_ i: Int) -> UInt32 { b.loadUnaligned(fromByteOffset: i, as: UInt32.self).littleEndian }
        var candidate: Address?
        switch arch {
        case .x86_64:
            var i = 0
            while i + 5 <= n {
                if i + 7 <= n, b[i] == 0x48, b[i + 1] == 0x8d, b[i + 2] == 0x3d { // lea rdi, [rip+d]
                    candidate = (entry &+ UInt64(i + 7)) &+ UInt64(bitPattern: Int64(Int32(bitPattern: le32(i + 3)))); i += 7; continue
                }
                if i + 7 <= n, b[i] == 0x48, b[i + 1] == 0xc7, b[i + 2] == 0xc7 { // mov rdi, imm32
                    candidate = UInt64(bitPattern: Int64(Int32(bitPattern: le32(i + 3)))); i += 7; continue
                }
                if b[i] == 0xbf { candidate = UInt64(le32(i + 1)); i += 5; continue } // mov edi, imm32
                if b[i] == 0xe8 || (b[i] == 0xff && i + 1 < n && b[i + 1] == 0x15) { break }
                i += 1
            }
        case .x86:
            var i = 0
            while i + 5 <= n {
                if b[i] == 0x68 { candidate = UInt64(le32(i + 1)); i += 5; continue } // push imm32
                if b[i] == 0xe8 || (b[i] == 0xff && i + 1 < n && (b[i + 1] == 0x15 || b[i + 1] == 0x93)) { break }
                i += 1
            }
        case .arm64, .arm64e:
            var i = 0
            while i + 8 <= n {
                let w = le32(i)
                if w & 0xfc00_0000 == 0x9400_0000 { break } // bl
                if w & 0x9f00_001f == 0x9000_0000 { // adrp x0
                    let immlo = UInt64((w >> 29) & 3), immhi = UInt64((w >> 5) & 0x7ffff)
                    var imm = Int64((immhi << 2) | immlo)
                    if imm & (1 << 20) != 0 { imm -= 1 << 21 }
                    let page = ((entry &+ UInt64(i)) & ~0xfff) &+ UInt64(bitPattern: imm << 12)
                    let w2 = le32(i + 4)
                    if w2 & 0xffc0_03ff == 0xf940_0000 { // ldr x0, [x0, #imm]
                        candidate = image.pointer(at: page &+ UInt64((w2 >> 10) & 0xfff) * 8)
                        break
                    } else if w2 & 0xffc0_03ff == 0x9100_0000 { // add x0, x0, #imm
                        candidate = page &+ UInt64((w2 >> 10) & 0xfff)
                        break
                    }
                }
                i += 4
            }
        case .arm:
            return nil
        default:
            return nil
        }
        guard let c = candidate, c != entry, image.isExecutable(c) else { return nil }
        return c
    }

    // MARK: Function starts

    func functionStarts(sections: [Section]) -> [Address] {
        var starts: [UInt64] = []
        if let p = phdrs.first(where: { $0.type == Self.PT_GNU_EH_FRAME }), f.contains(p.offset, p.filesz), p.filesz > 0 {
            starts = parseEHFrameHdr(offset: Int(p.offset), size: Int(p.filesz), va: p.vaddr)
        } else if let s = shdrs.first(where: { $0.name == ".eh_frame_hdr" && $0.isAlloc }), f.contains(s.offset, s.size) {
            starts = parseEHFrameHdr(offset: Int(s.offset), size: Int(s.size), va: f.type == Self.ET_REL ? (relocatableAddress[s.index] ?? 0) : s.addr)
        }
        if f.type == Self.ET_REL {
            // Objects: every allocated unwind section, at its synthetic address (the loader has
            // already applied the section's relocations to the mapped bytes).
            for s in shdrs where s.isAlloc && !s.isNoBits && f.contains(s.offset, s.size) {
                guard let va = relocatableAddress[s.index] else { continue }
                if s.name == ".eh_frame" { starts += parseEHFrame(offset: Int(s.offset), size: Int(s.size), va: va) }
                if arch == .arm, s.type == Self.SHT_ARM_EXIDX { starts += parseExidx(offset: Int(s.offset), size: Int(s.size), va: va) }
            }
            if arch == .arm { starts = starts.map { $0 & ~1 } }
        } else if starts.isEmpty, let s = shdrs.first(where: { $0.name == ".eh_frame" && !$0.isNoBits }), f.contains(s.offset, s.size) {
            starts = parseEHFrame(offset: Int(s.offset), size: Int(s.size), va: s.addr)
        }
        if arch == .arm && f.type != Self.ET_REL {
            if let p = phdrs.first(where: { $0.type == Self.PT_ARM_EXIDX }), f.contains(p.offset, p.filesz) {
                starts += parseExidx(offset: Int(p.offset), size: Int(p.filesz), va: p.vaddr)
            } else if let s = shdrs.first(where: { $0.type == Self.SHT_ARM_EXIDX }), f.contains(s.offset, s.size) {
                starts += parseExidx(offset: Int(s.offset), size: Int(s.size), va: s.addr)
            }
            starts = starts.map { $0 & ~1 }
        }
        var out = starts.filter { $0 != 0 && isExecutable($0) }.map { f.type == Self.ET_REL ? $0 : $0 &+ slide }
        out.sort()
        var unique: [Address] = []
        unique.reserveCapacity(out.count)
        for a in out where unique.last != a { unique.append(a) }
        return unique
    }

    /// DW_EH_PE-encoded value at file offset `o`; `va` is the field's link-time address.
    func readEncoded(_ enc: UInt8, at o: Int, va: UInt64, dataBase: UInt64) -> (UInt64, Int)? {
        guard enc != 0xff else { return nil }
        var r = f.reader
        r.offset = o
        var v: UInt64
        switch enc & 0x0f {
        case 0x00: guard let x = f.is64 ? try? r.read(UInt64.self) : (try? r.read(UInt32.self)).map(UInt64.init) else { return nil }; v = x
        case 0x01: guard let x = try? r.uleb128() else { return nil }; v = x
        case 0x02: guard let x = try? r.read(UInt16.self) else { return nil }; v = UInt64(x)
        case 0x03: guard let x = try? r.read(UInt32.self) else { return nil }; v = UInt64(x)
        case 0x04: guard let x = try? r.read(UInt64.self) else { return nil }; v = x
        case 0x09: guard let x = try? r.sleb128() else { return nil }; v = UInt64(bitPattern: x)
        case 0x0a: guard let x = try? r.read(Int16.self) else { return nil }; v = UInt64(bitPattern: Int64(x))
        case 0x0b: guard let x = try? r.read(Int32.self) else { return nil }; v = UInt64(bitPattern: Int64(x))
        case 0x0c: guard let x = try? r.read(Int64.self) else { return nil }; v = UInt64(bitPattern: x)
        default: return nil
        }
        switch enc & 0x70 {
        case 0x00: break
        case 0x10: v = v &+ va
        case 0x30: v = v &+ dataBase
        default: return nil
        }
        if !f.is64 { v &= 0xffff_ffff }
        return (v, r.offset - o)
    }

    func parseEHFrameHdr(offset o: Int, size: Int, va: UInt64) -> [UInt64] {
        guard size >= 4, f.u8(o) == 1 else { return [] }
        let ptrEnc = f.u8(o + 1), countEnc = f.u8(o + 2), tableEnc = f.u8(o + 3)
        var p = o + 4
        guard let (_, s1) = readEncoded(ptrEnc, at: p, va: va &+ UInt64(p - o), dataBase: va) else { return [] }
        p += s1
        guard let (count, s2) = readEncoded(countEnc, at: p, va: va &+ UInt64(p - o), dataBase: va), tableEnc != 0xff else { return [] }
        p += s2
        var out: [UInt64] = []
        let n = Int(min(count, UInt64(size)))
        out.reserveCapacity(n)
        if tableEnc == 0x3b { // datarel | sdata4: the common case, read straight
            guard f.contains(UInt64(p), UInt64(n) * 8), p + n * 8 <= o + size else { return [] }
            for i in 0..<n {
                out.append(va &+ UInt64(bitPattern: Int64(Int32(bitPattern: f.u32(p + i * 8)))))
            }
            return out
        }
        for _ in 0..<n {
            guard p < o + size, let (loc, a) = readEncoded(tableEnc, at: p, va: va &+ UInt64(p - o), dataBase: va) else { break }
            p += a
            guard let (_, b) = readEncoded(tableEnc, at: p, va: va &+ UInt64(p - o), dataBase: va) else { break }
            p += b
            out.append(loc)
        }
        return out
    }

    /// Walk .eh_frame CIEs/FDEs; each FDE's pc_begin is a function start.
    func parseEHFrame(offset base: Int, size: Int, va: UInt64) -> [UInt64] {
        var out: [UInt64] = []
        var cieEncoding: [Int: UInt8] = [:]
        let end = base + size
        func cieFDEEncoding(_ start: Int) -> UInt8 {
            if let e = cieEncoding[start] { return e }
            var e: UInt8 = 0
            var len = UInt64(f.u32(start)), hdr = 4
            if len == 0xffff_ffff { len = f.u64(start + 4); hdr = 12 }
            let idSize = hdr == 12 ? 8 : 4
            var r = f.reader
            r.offset = start + hdr + idSize
            let recEnd = start + hdr + Int(min(len, UInt64(size)))
            parse: do {
                let version = try r.read(UInt8.self)
                guard let aug = f.cString(r.offset, limit: 64) else { break parse }
                try r.skip(aug.utf8.count + 1)
                if aug.contains("eh") { try r.skip(f.wordSize) }
                _ = try r.uleb128(); _ = try r.sleb128()
                if version == 1 { try r.skip(1) } else { _ = try r.uleb128() }
                guard aug.hasPrefix("z") else { break parse }
                _ = try r.uleb128()
                for c in aug.utf8.dropFirst() {
                    guard r.offset < recEnd else { break }
                    switch c {
                    case UInt8(ascii: "R"): e = try r.read(UInt8.self)
                    case UInt8(ascii: "L"): try r.skip(1)
                    case UInt8(ascii: "P"):
                        let penc = try r.read(UInt8.self)
                        guard let (_, n) = readEncoded(penc & 0x7f, at: r.offset, va: 0, dataBase: 0) else { break parse }
                        try r.skip(n)
                    case UInt8(ascii: "S"), UInt8(ascii: "B"), UInt8(ascii: "G"): break
                    default: break parse
                    }
                }
            } catch {}
            cieEncoding[start] = e
            return e
        }
        var p = base
        var guardCount = 0
        while p + 8 <= end, guardCount < 1 << 22 {
            guardCount += 1
            var len = UInt64(f.u32(p)), hdr = 4
            if len == 0 { break }
            if len == 0xffff_ffff { len = f.u64(p + 4); hdr = 12 }
            let idOff = p + hdr
            guard len <= UInt64(end - idOff) else { break }
            let recEnd = idOff + Int(len)
            let idSize = hdr == 12 ? 8 : 4
            let id = idSize == 8 ? f.u64(idOff) : UInt64(f.u32(idOff))
            if id != 0, id <= UInt64(idOff - base) {
                let cie = idOff - Int(id)
                let enc = cieFDEEncoding(cie)
                let field = idOff + idSize
                if enc & 0x80 == 0, let (pc, _) = readEncoded(enc, at: field, va: va &+ UInt64(field - base), dataBase: 0), pc != 0 {
                    out.append(pc)
                }
            }
            p = recEnd
        }
        return out
    }

    func parseExidx(offset o: Int, size: Int, va: UInt64) -> [UInt64] {
        var out: [UInt64] = []
        out.reserveCapacity(size / 8)
        for i in 0..<(size / 8) {
            let w = f.u32(o + i * 8)
            let off = Int64(Int32(bitPattern: w << 1) >> 1)
            out.append((va &+ UInt64(i * 8) &+ UInt64(bitPattern: off)) & 0xffff_ffff)
        }
        return out
    }

    // MARK: Notes

    func parseNotes() -> NoteInfo {
        var info = NoteInfo()
        var regions: [(Int, Int, Int)] = []
        // Section headers are finer-grained (PT_NOTE may cover only some notes); fall back to
        // program headers for stripped files.
        for s in shdrs where s.type == Self.SHT_NOTE && f.contains(s.offset, s.size) {
            regions.append((Int(s.offset), Int(s.size), s.align == 8 ? 8 : 4))
        }
        if regions.isEmpty {
            for p in phdrs where p.type == Self.PT_NOTE && f.contains(p.offset, p.filesz) {
                regions.append((Int(p.offset), Int(p.filesz), p.align == 8 ? 8 : 4))
            }
        }
        func align(_ v: Int, _ a: Int) -> Int { (v + a - 1) & ~(a - 1) }
        for (start, size, al) in regions {
            var p = start
            let end = start + size
            while p + 12 <= end {
                let namesz = Int(f.u32(p)), descsz = Int(f.u32(p + 4)), type = f.u32(p + 8)
                guard namesz < 4096, descsz < 1 << 20 else { break }
                let nameOff = p + 12, descOff = nameOff + align(namesz, al)
                guard descOff + descsz <= end else { break }
                let name = namesz > 0 ? (f.cString(nameOff, limit: namesz) ?? "") : ""
                switch (name, type) {
                case ("GNU", 3) where descsz > 0:
                    info.buildID = (0..<descsz).map { String(format: "%02x", f.u8(descOff + $0)) }.joined()
                case ("GNU", 1) where descsz >= 16:
                    let os = f.u32(descOff)
                    info.platform = info.platform ?? [0: "Linux", 1: "GNU/Hurd", 2: "Solaris", 3: "FreeBSD"][os]
                    info.minOS = info.minOS ?? "\(f.u32(descOff + 4)).\(f.u32(descOff + 8)).\(f.u32(descOff + 12))"
                case ("Android", 1) where descsz >= 4:
                    info.platform = "Android"
                    info.minOS = "API \(f.u32(descOff))"
                case ("FreeBSD", 1) where descsz >= 4:
                    let v = f.u32(descOff)
                    info.platform = "FreeBSD"
                    info.minOS = "\(v / 100_000).\((v / 1000) % 100)"
                case ("OpenBSD", 1): info.platform = info.platform ?? "OpenBSD"
                case ("NetBSD", 1): info.platform = info.platform ?? "NetBSD"
                default: break
                }
                p = descOff + align(descsz, al)
            }
        }
        return info
    }
}
