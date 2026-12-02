import SeeCore
import Foundation

/// Mach-O relocatable objects (`MH_OBJECT`, 64-bit arm64 and x86-64). Sections keep the
/// addresses the compiler gave them (they do not overlap); after them come a `COMMON` block for
/// common symbols and an `EXTERNAL` block with one slot per undefined symbol, named as an import
/// stub. External relocations are applied to the private mapping, so calls and address loads
/// reach those slots and local symbols. Section-relative relocations already hold the right
/// values for this layout and are left alone.
enum MachOObject {
    struct Sect { var addr: UInt64; var size: UInt64; var offset: UInt32; var reloff: UInt32; var nreloc: UInt32; var flags: UInt32 }
    struct NList { var name: String; var type: UInt8; var sect: UInt8; var value: UInt64 }

    static func relocate(file: MappedFile, sliceOffset: Int, buf: UnsafeRawBufferPointer, arch: CPUArchitecture,
                         segments: inout [Segment], sections: inout [Section], symbols: inout [ImageSymbol],
                         imports: inout [ImportRef], fixups: inout [Address: Fixup], intern: (String) -> Int) {
        guard arch == .arm64 || arch == .arm64e || arch == .x86_64 else { return }
        let r = ByteReader(buf)
        guard let ncmds: UInt32 = try? r.peek(UInt32.self, at: 16) else { return }
        var sects: [Sect] = []
        var symtab: (UInt32, UInt32, UInt32, UInt32)?
        var off = 32
        for _ in 0..<ncmds {
            guard let cmd: UInt32 = try? r.peek(UInt32.self, at: off), let size: UInt32 = try? r.peek(UInt32.self, at: off + 4), size >= 8 else { return }
            if cmd == MachOLoader.LC_SEGMENT_64, let n: UInt32 = try? r.peek(UInt32.self, at: off + 64) {
                for i in 0..<Int(n) {
                    let s = off + 72 + i * 80
                    guard let addr: UInt64 = try? r.peek(UInt64.self, at: s + 32), let sz: UInt64 = try? r.peek(UInt64.self, at: s + 40),
                          let fo: UInt32 = try? r.peek(UInt32.self, at: s + 48), let ro: UInt32 = try? r.peek(UInt32.self, at: s + 56),
                          let nr: UInt32 = try? r.peek(UInt32.self, at: s + 60), let fl: UInt32 = try? r.peek(UInt32.self, at: s + 64) else { return }
                    sects.append(Sect(addr: addr, size: sz, offset: fo, reloff: ro, nreloc: nr, flags: fl))
                }
            } else if cmd == MachOLoader.LC_SYMTAB {
                symtab = ((try? r.peek(UInt32.self, at: off + 8)) ?? 0, (try? r.peek(UInt32.self, at: off + 12)) ?? 0,
                          (try? r.peek(UInt32.self, at: off + 16)) ?? 0, (try? r.peek(UInt32.self, at: off + 20)) ?? 0)
            }
            off += Int(size)
        }
        var nlist: [NList] = []
        if let (symoff, nsyms, stroff, strsize) = symtab {
            for i in 0..<Int(nsyms) {
                let o = Int(symoff) + i * 16
                guard o + 16 <= buf.count, let strx: UInt32 = try? r.peek(UInt32.self, at: o) else { break }
                let name = strx < strsize ? (r.cString(at: Int(stroff) + Int(strx)) ?? "") : ""
                nlist.append(NList(name: name, type: (try? r.peek(UInt8.self, at: o + 4)) ?? 0, sect: (try? r.peek(UInt8.self, at: o + 5)) ?? 0,
                                   value: (try? r.peek(UInt64.self, at: o + 8)) ?? 0))
            }
        }

        // COMMON and EXTERNAL areas after the last section.
        func align(_ v: UInt64, _ a: UInt64) -> UInt64 { (v + a - 1) / a * a }
        var cursor = align(sects.map { $0.addr + $0.size }.max() ?? 0, 16)
        var address: [Int: UInt64] = [:]  // symbol index → S for undefined/common symbols
        var externalName: [Int: String] = [:]
        var commonsDone: [String: UInt64] = [:]
        let commonStart = cursor
        for (i, s) in nlist.enumerated() where s.type & 0xe0 == 0 && s.type & 0x0e == 0 && s.type & 1 != 0 && s.value > 0 {
            if let a = commonsDone[s.name] { address[i] = a; continue }
            cursor = align(cursor, 16)
            address[i] = cursor
            commonsDone[s.name] = cursor
            symbols.append(ImageSymbol(name: s.name, address: cursor, kind: .data, isExported: true, size: s.value))
            cursor += s.value
        }
        if cursor > commonStart {
            segments.append(Segment(name: "COMMON", vmaddr: commonStart, vmsize: cursor - commonStart, fileOffset: 0, fileSize: 0, protection: [.read, .write]))
            sections.append(Section(segment: "COMMON", name: "COMMON", address: commonStart, size: cursor - commonStart, fileOffset: 0, kind: .zeroFill))
        }
        cursor = align(cursor, 16)
        let extStart = cursor
        var slots: [String: UInt64] = [:]
        for (i, s) in nlist.enumerated() where s.type & 0xe0 == 0 && s.type & 0x0e == 0 && s.type & 1 != 0 && s.value == 0 && !s.name.isEmpty {
            if let a = slots[s.name] { address[i] = a; externalName[i] = s.name; continue }
            slots[s.name] = cursor
            address[i] = cursor
            externalName[i] = s.name
            _ = intern(s.name)
            imports.append(ImportRef(name: s.name, library: nil, address: cursor, site: .stub))
            cursor += 8
        }
        if cursor > extStart {
            segments.append(Segment(name: "EXTERNAL", vmaddr: extStart, vmsize: cursor - extStart, fileOffset: 0, fileSize: 0, protection: [.read, .execute]))
            sections.append(Section(segment: "EXTERNAL", name: "EXTERNAL", address: extStart, size: cursor - extStart, fileOffset: 0, kind: .symbolStubs))
        }
        func symbolValue(_ i: Int) -> UInt64? {
            guard i < nlist.count else { return nil }
            if let a = address[i] { return a }
            let s = nlist[i]
            return s.type & 0x0e == 0x0e || s.type & 0x0e == 0x02 ? s.value : nil
        }

        let firstLoad = file.mark("macho-object-relocations")
        typealias R = ObjectRelocator
        for sec in sects where sec.nreloc > 0 && sec.size > 0 && sec.offset > 0 && sec.flags & 0xff != 1 && sec.flags & 0xff != 0xc {
            let o = sliceOffset + Int(sec.offset), n = Int(sec.size)
            guard Int(sec.offset) + n <= buf.count else { continue }
            let original: [UInt8]
            if firstLoad { original = Array(buf[Int(sec.offset)..<(Int(sec.offset) + n)]) } else {
                guard let d = file.diskBytes(at: o, count: n) else { continue }
                original = d
            }
            var b = original
            let isCode = sec.flags & 0x8000_0400 != 0
            var pendingAddend: Int64 = 0
            var subtrahend: UInt64?
            for k in 0..<Int(sec.nreloc) {
                let ro = Int(sec.reloff) + k * 8
                guard let rAddr: Int32 = try? r.peek(Int32.self, at: ro), let info: UInt32 = try? r.peek(UInt32.self, at: ro + 4) else { break }
                if rAddr < 0 { continue } // scattered (32-bit only)
                let at = Int(rAddr)
                let symnum = Int(info & 0xff_ffff), length = (info >> 25) & 3, ext = (info >> 27) & 1 != 0, type = info >> 28
                let p = sec.addr &+ UInt64(at)
                if arch == .x86_64 {
                    if type == 5 { subtrahend = ext ? symbolValue(symnum) : nil; continue }
                    defer { subtrahend = nil }
                    guard ext, let s = symbolValue(symnum) else { continue }
                    switch type {
                    case 0: // UNSIGNED
                        let sub = subtrahend ?? 0
                        if length == 3, at + 8 <= n {
                            let v = s &+ R.r64(b, at) &- sub
                            R.w64(&b, at, v)
                            if subtrahend == nil, !isCode { fixups[p] = pointerFixup(v, symnum, externalName, s, intern) }
                        } else if length == 2, at + 4 <= n {
                            R.w32(&b, at, UInt32(truncatingIfNeeded: s &+ UInt64(R.r32(b, at)) &- sub))
                        }
                    case 1, 2, 3, 4, 6, 7, 8, 9: // pc-relative 32-bit
                        guard at + 4 <= n else { continue }
                        if type == 3, at >= 2, b[at - 2] == 0x8b { b[at - 2] = 0x8d } // movq GOT → leaq
                        let a = R.signExtend(UInt64(R.r32(b, at)), bits: 32)
                        R.w32(&b, at, UInt32(truncatingIfNeeded: s &+ UInt64(bitPattern: a) &- (p &+ 4)))
                    default: break
                    }
                } else {
                    if type == 10 { pendingAddend = R.signExtend(UInt64(symnum), bits: 24); continue }
                    if type == 1 { subtrahend = ext ? symbolValue(symnum) : nil; continue }
                    let addend = pendingAddend
                    pendingAddend = 0
                    defer { subtrahend = nil }
                    guard ext, let s = symbolValue(symnum) else { continue }
                    let sa = s &+ UInt64(bitPattern: addend)
                    switch type {
                    case 0: // UNSIGNED
                        let sub = subtrahend ?? 0
                        if length == 3, at + 8 <= n {
                            let v = s &+ R.r64(b, at) &- sub
                            R.w64(&b, at, v)
                            if subtrahend == nil, !isCode { fixups[p] = pointerFixup(v, symnum, externalName, s, intern) }
                        } else if length == 2, at + 4 <= n {
                            R.w32(&b, at, UInt32(truncatingIfNeeded: s &+ UInt64(R.r32(b, at)) &- sub))
                        }
                    case 2, 3, 4, 5, 6, 8, 9:
                        guard at + 4 <= n else { continue }
                        var insn = R.r32(b, at)
                        switch type {
                        case 2: // BRANCH26
                            insn = (insn & 0xfc00_0000) | (UInt32(truncatingIfNeeded: (sa &- p) >> 2) & 0x03ff_ffff)
                        case 3, 5, 8: // PAGE21, GOT_LOAD_PAGE21, TLVP_LOAD_PAGE21 (the GOT load is relaxed below)
                            let imm = UInt32(truncatingIfNeeded: (sa >> 12) &- (p >> 12))
                            insn = (insn & 0x9f00_001f) | ((imm & 3) << 29) | (((imm >> 2) & 0x7ffff) << 5)
                        case 6, 9: // GOT_LOAD_PAGEOFF12: `ldr xT, [xN, #got]` → `add xT, xN, #lo12`
                            if insn & 0xffc0_0000 == 0xf940_0000 {
                                insn = 0x9100_0000 | (UInt32(truncatingIfNeeded: sa & 0xfff) << 10) | (insn & 0x3ff)
                            }
                        default: // 4: PAGEOFF12 (add or load/store, scaled by the access size)
                            var shift: UInt64 = 0
                            if insn & 0x3b00_0000 == 0x3900_0000 {
                                shift = UInt64(insn >> 30)
                                if insn & 0x0480_0000 == 0x0480_0000 { shift = 4 }
                            }
                            insn = (insn & 0xffc0_03ff) | (UInt32(truncatingIfNeeded: ((sa & 0xfff) >> shift) & 0xfff) << 10)
                        }
                        R.w32(&b, at, insn)
                    default: break
                    }
                }
            }
            if firstLoad, b != original { _ = file.writePrivate(b, at: o) }
        }
    }

    private static func pointerFixup(_ v: UInt64, _ symnum: Int, _ externalName: [Int: String], _ s: UInt64,
                                     _ intern: (String) -> Int) -> Fixup {
        if let name = externalName[symnum] { return .bind(importIndex: intern(name), addend: Int64(bitPattern: v &- s)) }
        return .rebase(target: v)
    }
}
