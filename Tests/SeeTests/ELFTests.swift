import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools

// MARK: - Fixture builder

/// A tiny ELF "linker" for tests (no ELF toolchain ships with macOS). It lays out the classic
/// three PT_LOAD segments (r--, r-x, rw- with a zero-fill tail) and synthesises everything a
/// real linker emits for a dynamically linked image: .interp, a GNU build-id note, .hash,
/// .dynsym/.dynstr, symbol versions, RELA/REL dynamic and PLT relocations, a lazy-binding PLT
/// with .got/.got.plt, .dynamic, .init_array, .eh_frame_hdr, .symtab/.strtab and section headers.
struct ELFFixture {
    enum Arch { case x86_64, i386, aarch64, arm }
    struct Function {
        var name: String
        var global = true
        var inSymtab = true
        var thumb = false
        var code: (Layout) -> [UInt8]
    }
    struct Layout {
        var plt: [String: UInt64] = [:]
        var got: [String: UInt64] = [:]
        var fn: [String: UInt64] = [:]
        var str: [UInt64] = []
        func plt(_ n: String) -> UInt64 { plt[n] ?? 0 }
        func got(_ n: String) -> UInt64 { got[n] ?? 0 }
        func fn(_ n: String) -> UInt64 { fn[n] ?? 0 }
    }

    var arch: Arch
    var type: UInt16 = 3 // ET_DYN
    var interp: String? = "/lib64/ld-linux-x86-64.so.2"
    var pieFlag = true
    var base: UInt64 = 0
    var sectionHeaders = true
    var pltImports: [String] = []
    var gotImports: [String] = []
    var absImports: [String] = []
    var copyImports: [String] = []
    /// Imports without a symbol version (no library attribution when several are needed).
    var unversioned: Set<String> = []
    var needed: [String] = ["libc.so.6"]
    var soname: String?
    var strings: [String] = []
    var functions: [Function] = []
    var entry: String?
    var initFunctions: [String] = []
    /// .data words pointing at strings[i] (RELATIVE relocations in PIC images).
    var dataStringPointers: [Int] = []
    var buildID: [UInt8] = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]
    var debugSections: [(name: String, bytes: [UInt8])] = []

    var is64: Bool { arch == .x86_64 || arch == .aarch64 }
    var ws: Int { is64 ? 8 : 4 }
    var rela: Bool { is64 }
    var machine: UInt16 { switch arch { case .x86_64: 62; case .i386: 3; case .aarch64: 183; case .arm: 40 } }
    var relType: (relative: UInt32, glob: UInt32, jump: UInt32, abs: UInt32, copy: UInt32) {
        switch arch {
        case .x86_64, .i386: (8, 6, 7, 1, 5)
        case .aarch64: (1027, 1025, 1026, 257, 1024)
        case .arm: (23, 21, 22, 2, 20)
        }
    }
    var pltHeaderSize: Int { switch arch { case .x86_64, .i386: 16; case .aarch64: 32; case .arm: 20 } }
    var pltEntrySize: Int { arch == .arm ? 12 : 16 }
    var codeAlign: Int { arch == .x86_64 || arch == .i386 ? 16 : 4 }

    // Fixed file/address layout.
    static let rxOffset = 0x1000, rwOffset = 0x2000, rwAddrDelta: UInt64 = 0x3000, tailOffset = 0x3000

    func build() -> [UInt8] {
        var out = [UInt8](repeating: 0, count: Self.tailOffset)
        func grow(_ n: Int) { if out.count < n { out += [UInt8](repeating: 0, count: n - out.count) } }
        func p8(_ v: UInt8, _ o: Int) { grow(o + 1); out[o] = v }
        func p16(_ v: UInt16, _ o: Int) { grow(o + 2); for i in 0..<2 { out[o + i] = UInt8(truncatingIfNeeded: v >> (8 * i)) } }
        func p32(_ v: UInt32, _ o: Int) { grow(o + 4); for i in 0..<4 { out[o + i] = UInt8(truncatingIfNeeded: v >> (8 * i)) } }
        func p64(_ v: UInt64, _ o: Int) { grow(o + 8); for i in 0..<8 { out[o + i] = UInt8(truncatingIfNeeded: v >> (8 * i)) } }
        func pw(_ v: UInt64, _ o: Int) { if is64 { p64(v, o) } else { p32(UInt32(truncatingIfNeeded: v), o) } }
        func bytes(_ b: [UInt8], _ o: Int) { grow(o + b.count); out.replaceSubrange(o..<(o + b.count), with: b) }
        func align(_ v: Int, _ a: Int) -> Int { (v + a - 1) / a * a }

        let rxBase = base + UInt64(Self.rxOffset), rwBase = base + Self.rwAddrDelta
        func va(_ off: Int) -> UInt64 { off >= Self.rwOffset ? rwBase + UInt64(off - Self.rwOffset) : off >= Self.rxOffset ? rxBase + UInt64(off - Self.rxOffset) : base + UInt64(off) }

        // String tables
        var dynstr: [UInt8] = [0]
        func addDynstr(_ s: String) -> UInt32 { let o = UInt32(dynstr.count); dynstr += Array(s.utf8) + [0]; return o }
        var strtab: [UInt8] = [0]
        func addStr(_ s: String) -> UInt32 { let o = UInt32(strtab.count); strtab += Array(s.utf8) + [0]; return o }

        // Section list (index order)
        var secNames = [""]
        if interp != nil { secNames.append(".interp") }
        secNames += [".note.gnu.build-id", ".hash", ".dynsym", ".dynstr", ".gnu.version", ".gnu.version_r",
                     rela ? ".rela.dyn" : ".rel.dyn", rela ? ".rela.plt" : ".rel.plt", ".rodata", ".eh_frame_hdr",
                     ".plt", ".text", ".dynamic", ".got", ".got.plt", ".data", ".init_array", ".bss", ".symtab", ".strtab", ".shstrtab"]
        secNames += debugSections.map(\.name)
        func idx(_ n: String) -> Int { secNames.firstIndex(of: n)! }

        // Program headers
        let ehsize = is64 ? 64 : 52, phent = is64 ? 56 : 32
        var phTypes: [UInt32] = []
        if interp != nil { phTypes.append(3) }
        phTypes += [1, 1, 1, 2, 4, 0x6474_e550]
        var cur = ehsize + phTypes.count * phent

        // --- R segment
        var interpRange = (0, 0)
        if let i = interp { cur = align(cur, 1); bytes(Array(i.utf8) + [0], cur); interpRange = (cur, i.utf8.count + 1); cur += interpRange.1 }
        cur = align(cur, 4)
        let noteOff = cur
        p32(4, cur); p32(UInt32(buildID.count), cur + 4); p32(3, cur + 8); bytes(Array("GNU".utf8) + [0], cur + 12); bytes(buildID, cur + 16)
        cur += 16 + align(buildID.count, 4)
        let noteSize = cur - noteOff

        // dynsym entries: null, plt imports, got imports, abs imports, copy imports, exported functions
        struct DSym { var name: String; var value: UInt64; var size: UInt64; var info: UInt8; var shndx: UInt16; var version: UInt16 }
        var dsyms: [DSym] = [DSym(name: "", value: 0, size: 0, info: 0, shndx: 0, version: 0)]
        for n in pltImports { dsyms.append(DSym(name: n, value: 0, size: 0, info: 0x12, shndx: 0, version: unversioned.contains(n) ? 1 : 2)) }
        for n in gotImports where !pltImports.contains(n) { dsyms.append(DSym(name: n, value: 0, size: 0, info: 0x12, shndx: 0, version: unversioned.contains(n) ? 1 : 2)) }
        for n in absImports { dsyms.append(DSym(name: n, value: 0, size: 0, info: 0x11, shndx: 0, version: 2)) }
        for n in copyImports { dsyms.append(DSym(name: n, value: 0, size: 8, info: 0x11, shndx: 0, version: 2)) }
        let exported = functions.filter { $0.global && $0.inSymtab }
        let firstExport = dsyms.count
        for f in exported { dsyms.append(DSym(name: f.name, value: 0, size: 0, info: 0x12, shndx: UInt16(idx(".text")), version: 1)) }
        func dsymIndex(_ n: String) -> Int { dsyms.firstIndex { $0.name == n }! }

        cur = align(cur, 4)
        let hashOff = cur
        p32(1, cur); p32(UInt32(dsyms.count), cur + 4); p32(0, cur + 8)
        cur += 12 + 4 * dsyms.count
        cur = align(cur, ws)
        let symEnt = is64 ? 24 : 16
        let dynsymOff = cur
        cur += symEnt * dsyms.count
        let nameOffsets = dsyms.map { $0.name.isEmpty ? UInt32(0) : addDynstr($0.name) }
        let neededOffsets = needed.map(addDynstr)
        let sonameOffset = soname.map(addDynstr)
        let verName = addDynstr("GLIBC_2.2.5")
        let dynstrOff = cur
        cur += dynstr.count // written later (complete now)
        bytes(dynstr, dynstrOff)
        cur = align(cur, 2)
        let versymOff = cur
        for (i, d) in dsyms.enumerated() { p16(d.version, cur + i * 2) }
        cur += 2 * dsyms.count
        cur = align(cur, 4)
        let verneedOff = cur
        p16(1, cur); p16(1, cur + 2); p32(neededOffsets[0], cur + 4); p32(16, cur + 8); p32(0, cur + 12)
        p32(0x0d69_6914, cur + 16); p16(0, cur + 20); p16(2, cur + 22); p32(verName, cur + 24); p32(0, cur + 28)
        cur += 32

        // Code layout (two passes: sizes do not depend on addresses)
        var layout = Layout()
        let pltOff = Self.rxOffset
        let pltSize = pltHeaderSize + pltEntrySize * pltImports.count
        var textOff = align(pltOff + pltSize, codeAlign)
        var fnOffsets: [Int] = []
        var o = textOff
        for f in functions {
            o = align(o, codeAlign)
            fnOffsets.append(o)
            o += f.code(layout).count
        }
        let textSize = o - textOff
        for (i, f) in functions.enumerated() { layout.fn[f.name] = va(fnOffsets[i]) }
        for (i, n) in pltImports.enumerated() { layout.plt[n] = va(pltOff + pltHeaderSize + i * pltEntrySize) }

        // RW layout
        var rw = Self.rwOffset
        let dynamicOff = rw
        let dynCount = 24
        rw += dynCount * 2 * ws
        let gotOff = rw
        let gotSlots = gotImports.count
        rw += max(1, gotSlots) * ws
        let gotpltOff = rw
        rw += (3 + pltImports.count) * ws
        let dataOff = rw
        let dataWords = dataStringPointers.count + absImports.count + 1 // + counter
        rw += dataWords * ws
        rw = align(rw, ws)
        let initOff = rw
        rw += initFunctions.count * ws
        let rwFileEnd = rw
        let bssAddr = va(rwFileEnd)
        let bssSize: UInt64 = 0x40
        for (i, n) in gotImports.enumerated() { layout.got[n] = va(gotOff + i * ws) }
        for (i, n) in pltImports.enumerated() where layout.got[n] == nil { layout.got[n] = va(gotpltOff + (3 + i) * ws) }

        // .rodata strings (R segment) + eh_frame_hdr
        let rodataOff = cur
        for s in strings { layout.str.append(va(cur)); bytes(Array(s.utf8) + [0], cur); cur += s.utf8.count + 1 }
        let rodataSize = cur - rodataOff

        // Relocations
        var dynRelocs: [(UInt64, UInt32, Int, Int64)] = [] // offset, type, sym, addend
        var pltRelocs: [(UInt64, UInt32, Int, Int64)] = []
        let pic = type == 3
        for (i, si) in dataStringPointers.enumerated() {
            let slot = dataOff + i * ws
            if pic {
                dynRelocs.append((va(slot), relType.relative, 0, Int64(layout.str[si])))
                pw(rela ? 0 : layout.str[si], slot)
            } else { pw(layout.str[si], slot) }
        }
        for (i, n) in absImports.enumerated() {
            let slot = dataOff + (dataStringPointers.count + i) * ws
            dynRelocs.append((va(slot), relType.abs, dsymIndex(n), 0))
        }
        for (i, n) in initFunctions.enumerated() {
            let slot = initOff + i * ws
            let target = layout.fn(n)
            if pic { dynRelocs.append((va(slot), relType.relative, 0, Int64(target))); pw(rela ? 0 : target, slot) } else { pw(target, slot) }
        }
        for n in gotImports { dynRelocs.append((layout.got(n), relType.glob, dsymIndex(n), 0)) }
        for (i, n) in copyImports.enumerated() { dynRelocs.append((bssAddr + UInt64(i * 8), relType.copy, dsymIndex(n), 0)) }
        for (i, n) in pltImports.enumerated() { pltRelocs.append((va(gotpltOff + (3 + i) * ws), relType.jump, dsymIndex(n), 0)) }
        let relEnt = rela ? 3 * ws : 2 * ws
        cur = align(cur, ws)
        func writeRelocs(_ rs: [(UInt64, UInt32, Int, Int64)], at off: Int) {
            for (i, r) in rs.enumerated() {
                let e = off + i * relEnt
                pw(r.0, e)
                if is64 { p64(UInt64(r.2) << 32 | UInt64(r.1), e + 8) } else { p32(UInt32(r.2) << 8 | r.1, e + 4) }
                if rela { pw(UInt64(bitPattern: r.3), e + 2 * ws) }
            }
        }
        let relDynOff = cur
        writeRelocs(dynRelocs, at: cur); cur += dynRelocs.count * relEnt
        let relPltOff = cur
        writeRelocs(pltRelocs, at: cur); cur += pltRelocs.count * relEnt

        // eh_frame_hdr: version 1, pcrel|sdata4, udata4, datarel|sdata4 table
        cur = align(cur, 4)
        let ehOff = cur
        let ehAddr = va(ehOff)
        let fnAddrs = functions.map { layout.fn($0.name) }.sorted()
        p8(1, cur); p8(0x1b, cur + 1); p8(0x03, cur + 2); p8(0x3b, cur + 3); p32(0, cur + 4); p32(UInt32(fnAddrs.count), cur + 8)
        for (i, a) in fnAddrs.enumerated() {
            p32(UInt32(truncatingIfNeeded: Int64(bitPattern: a &- ehAddr)), cur + 12 + i * 8)
            p32(0, cur + 16 + i * 8)
        }
        cur += 12 + 8 * fnAddrs.count
        let ehSize = cur - ehOff
        precondition(cur < Self.rxOffset, "R segment overflow")
        let rEnd = cur

        // Dynamic symbol table (needs final addresses)
        for (i, d) in dsyms.enumerated() {
            let e = dynsymOff + i * symEnt
            let value = i >= firstExport ? layout.fn(d.name) | (functions.first { $0.name == d.name }?.thumb == true ? 1 : 0) : d.value
            p32(nameOffsets[i], e)
            if is64 { p8(d.info, e + 4); p16(d.shndx, e + 6); p64(value, e + 8); p64(d.size, e + 16) }
            else { p32(UInt32(value), e + 4); p32(UInt32(d.size), e + 8); p8(d.info, e + 12); p16(d.shndx, e + 14) }
        }

        // PLT
        let plt0 = va(pltOff), gotplt = va(gotpltOff)
        bytes(pltCode(plt0: plt0, gotplt: gotplt, layout: layout), pltOff)
        // Code
        for (i, f) in functions.enumerated() { bytes(f.code(layout), fnOffsets[i]) }
        textOff = fnOffsets.first ?? textOff

        // .got.plt initial values (lazy binding)
        pw(va(dynamicOff), gotpltOff)
        for (i, n) in pltImports.enumerated() {
            let initial: UInt64 = (arch == .x86_64 || arch == .i386) ? layout.plt(n) + 6 : plt0
            pw(initial, gotpltOff + (3 + i) * ws)
        }

        // .dynamic
        var dyn: [(Int64, UInt64)] = needed.indices.map { (1, UInt64(neededOffsets[$0])) }
        if let s = sonameOffset { dyn.append((14, UInt64(s))) }
        dyn += [(4, va(hashOff)), (5, va(dynstrOff)), (6, va(dynsymOff)), (10, UInt64(dynstr.count)), (11, UInt64(symEnt)),
                (3, gotplt), (2, UInt64(pltRelocs.count * relEnt)), (20, rela ? 7 : 17), (23, va(relPltOff)),
                (rela ? 7 : 17, va(relDynOff)), (rela ? 8 : 18, UInt64(dynRelocs.count * relEnt)), (rela ? 9 : 19, UInt64(relEnt)),
                (0x6fff_fff0, va(versymOff)), (0x6fff_fffe, va(verneedOff)), (0x6fff_ffff, 1)]
        if !initFunctions.isEmpty { dyn += [(25, va(initOff)), (27, UInt64(initFunctions.count * ws))] }
        if pieFlag { dyn.append((0x6fff_fffb, 0x0800_0000)) }
        dyn.append((0, 0))
        precondition(dyn.count <= dynCount)
        for (i, d) in dyn.enumerated() { pw(UInt64(bitPattern: d.0), dynamicOff + i * 2 * ws); pw(d.1, dynamicOff + i * 2 * ws + ws) }
        // .data counter
        p32(7, dataOff + (dataWords - 1) * ws)

        // Non-allocated tail: .symtab, .strtab, .shstrtab, section headers
        var tail = Self.tailOffset
        var symtab: [(UInt32, UInt64, UInt64, UInt8, UInt16)] = [(0, 0, 0, 0, 0)]
        symtab.append((addStr("test.c"), 0, 0, 0x04, 0xfff1))          // STT_FILE (skipped)
        symtab.append((0, va(textOff), 0, 0x03, UInt16(idx(".text")))) // STT_SECTION (skipped)
        if arch == .arm || arch == .aarch64 { symtab.append((addStr(arch == .arm ? "$a" : "$x"), va(textOff), 0, 0x00, UInt16(idx(".text")))) }
        if arch == .arm {
            // Mapping symbols per function: $t for Thumb code, $a for ARM code.
            for f in functions { symtab.append((addStr(f.thumb ? "$t" : "$a"), layout.fn(f.name), 0, 0x00, UInt16(idx(".text")))) }
        }
        let firstGlobalPlaceholder = symtab.count
        for f in functions where f.inSymtab && !f.global {
            symtab.append((addStr(f.name), layout.fn(f.name) | (f.thumb ? 1 : 0), UInt64(f.code(layout).count), 0x02, UInt16(idx(".text"))))
        }
        let firstGlobal = symtab.count
        _ = firstGlobalPlaceholder
        for f in functions where f.inSymtab && f.global {
            symtab.append((addStr(f.name), layout.fn(f.name) | (f.thumb ? 1 : 0), UInt64(f.code(layout).count), 0x12, UInt16(idx(".text"))))
        }
        symtab.append((addStr("counter"), va(dataOff + (dataWords - 1) * ws), 4, 0x11, UInt16(idx(".data"))))
        for n in pltImports { symtab.append((addStr(n), 0, 0, 0x12, 0)) }
        let symtabOff = tail
        for (i, s) in symtab.enumerated() {
            let e = tail + i * symEnt
            p32(s.0, e)
            if is64 { p8(s.3, e + 4); p16(s.4, e + 6); p64(s.1, e + 8); p64(s.2, e + 16) }
            else { p32(UInt32(s.1), e + 4); p32(UInt32(s.2), e + 8); p8(s.3, e + 12); p16(s.4, e + 14) }
        }
        tail += symtab.count * symEnt
        let strtabOff = tail
        bytes(strtab, tail); tail += strtab.count
        var debugOffsets: [String: (offset: Int, size: Int)] = [:]
        for section in debugSections {
            debugOffsets[section.name] = (tail, section.bytes.count)
            bytes(section.bytes, tail)
            tail += section.bytes.count
        }
        var shstr: [UInt8] = [0]
        var shNameOff: [UInt32] = []
        for n in secNames { if n.isEmpty { shNameOff.append(0) } else { shNameOff.append(UInt32(shstr.count)); shstr += Array(n.utf8) + [0] } }
        let shstrOff = tail
        bytes(shstr, tail); tail += shstr.count
        tail = align(tail, 8)
        let shoff = tail
        let shent = is64 ? 64 : 40

        // name: (type, flags, addr, off, size, link, info, align, entsize)
        let A: UInt64 = 2, W: UInt64 = 1, X: UInt64 = 4
        var sh: [String: (UInt32, UInt64, UInt64, Int, Int, Int, Int, Int, Int)] = [:]
        if interp != nil { sh[".interp"] = (1, A, va(interpRange.0), interpRange.0, interpRange.1, 0, 0, 1, 0) }
        sh[".note.gnu.build-id"] = (7, A, va(noteOff), noteOff, noteSize, 0, 0, 4, 0)
        sh[".hash"] = (5, A, va(hashOff), hashOff, 12 + 4 * dsyms.count, idx(".dynsym"), 0, 4, 4)
        sh[".dynsym"] = (11, A, va(dynsymOff), dynsymOff, symEnt * dsyms.count, idx(".dynstr"), 1, ws, symEnt)
        sh[".dynstr"] = (3, A, va(dynstrOff), dynstrOff, dynstr.count, 0, 0, 1, 0)
        sh[".gnu.version"] = (0x6fff_ffff, A, va(versymOff), versymOff, 2 * dsyms.count, idx(".dynsym"), 0, 2, 2)
        sh[".gnu.version_r"] = (0x6fff_fffe, A, va(verneedOff), verneedOff, 32, idx(".dynstr"), 1, 4, 0)
        sh[rela ? ".rela.dyn" : ".rel.dyn"] = (rela ? 4 : 9, A, va(relDynOff), relDynOff, dynRelocs.count * relEnt, idx(".dynsym"), 0, ws, relEnt)
        sh[rela ? ".rela.plt" : ".rel.plt"] = (rela ? 4 : 9, A | 0x40, va(relPltOff), relPltOff, pltRelocs.count * relEnt, idx(".dynsym"), idx(".got.plt"), ws, relEnt)
        sh[".rodata"] = (1, A, va(rodataOff), rodataOff, rodataSize, 0, 0, 1, 0)
        sh[".eh_frame_hdr"] = (1, A, ehAddr, ehOff, ehSize, 0, 0, 4, 0)
        sh[".plt"] = (1, A | X, plt0, pltOff, pltSize, 0, 0, 16, arch == .arm ? 4 : 16)
        sh[".text"] = (1, A | X, va(textOff), textOff, textSize, 0, 0, codeAlign, 0)
        sh[".dynamic"] = (6, A | W, va(dynamicOff), dynamicOff, dynCount * 2 * ws, idx(".dynstr"), 0, ws, 2 * ws)
        sh[".got"] = (1, A | W, va(gotOff), gotOff, max(1, gotSlots) * ws, 0, 0, ws, ws)
        sh[".got.plt"] = (1, A | W, gotplt, gotpltOff, (3 + pltImports.count) * ws, 0, 0, ws, ws)
        sh[".data"] = (1, A | W, va(dataOff), dataOff, dataWords * ws, 0, 0, ws, 0)
        sh[".init_array"] = (14, A | W, va(initOff), initOff, initFunctions.count * ws, 0, 0, ws, ws)
        sh[".bss"] = (8, A | W, bssAddr, rwFileEnd, Int(bssSize), 0, 0, 16, 0)
        sh[".symtab"] = (2, 0, 0, symtabOff, symtab.count * symEnt, idx(".strtab"), firstGlobal, ws, symEnt)
        sh[".strtab"] = (3, 0, 0, strtabOff, strtab.count, 0, 0, 1, 0)
        sh[".shstrtab"] = (3, 0, 0, shstrOff, shstr.count, 0, 0, 1, 0)
        for (name, data) in debugOffsets { sh[name] = (1, 0, 0, data.offset, data.size, 0, 0, 1, 0) }
        if sectionHeaders {
            for (i, n) in secNames.enumerated() {
                let e = shoff + i * shent
                guard let s = sh[n] else { grow(e + shent); continue }
                p32(shNameOff[i], e); p32(s.0, e + 4)
                if is64 {
                    p64(s.1, e + 8); p64(s.2, e + 16); p64(UInt64(s.3), e + 24); p64(UInt64(s.4), e + 32)
                    p32(UInt32(s.5), e + 40); p32(UInt32(s.6), e + 44); p64(UInt64(s.7), e + 48); p64(UInt64(s.8), e + 56)
                } else {
                    p32(UInt32(s.1), e + 8); p32(UInt32(s.2), e + 12); p32(UInt32(s.3), e + 16); p32(UInt32(s.4), e + 20)
                    p32(UInt32(s.5), e + 24); p32(UInt32(s.6), e + 28); p32(UInt32(s.7), e + 32); p32(UInt32(s.8), e + 36)
                }
            }
        }

        // Program headers
        let phoff = ehsize
        let segs: [(UInt32, UInt32, Int, UInt64, Int, Int, Int)] = { // type, flags, off, vaddr, filesz, memsz, align
            var s: [(UInt32, UInt32, Int, UInt64, Int, Int, Int)] = []
            if interp != nil { s.append((3, 4, interpRange.0, va(interpRange.0), interpRange.1, interpRange.1, 1)) }
            s.append((1, 4, 0, base, rEnd, rEnd, 0x1000))
            s.append((1, 5, Self.rxOffset, rxBase, textOff + textSize - Self.rxOffset, textOff + textSize - Self.rxOffset, 0x1000))
            s.append((1, 6, Self.rwOffset, rwBase, rwFileEnd - Self.rwOffset, rwFileEnd - Self.rwOffset + Int(bssSize), 0x1000))
            s.append((2, 6, dynamicOff, va(dynamicOff), dynCount * 2 * ws, dynCount * 2 * ws, ws))
            s.append((4, 4, noteOff, va(noteOff), noteSize, noteSize, 4))
            s.append((0x6474_e550, 4, ehOff, ehAddr, ehSize, ehSize, 4))
            return s
        }()
        for (i, s) in segs.enumerated() {
            let e = phoff + i * phent
            if is64 {
                p32(s.0, e); p32(s.1, e + 4); p64(UInt64(s.2), e + 8); p64(s.3, e + 16); p64(s.3, e + 24)
                p64(UInt64(s.4), e + 32); p64(UInt64(s.5), e + 40); p64(UInt64(s.6), e + 48)
            } else {
                p32(s.0, e); p32(UInt32(s.2), e + 4); p32(UInt32(s.3), e + 8); p32(UInt32(s.3), e + 12)
                p32(UInt32(s.4), e + 16); p32(UInt32(s.5), e + 20); p32(s.1, e + 24); p32(UInt32(s.6), e + 28)
            }
        }

        // ELF header
        bytes([0x7f, 0x45, 0x4c, 0x46, is64 ? 2 : 1, 1, 1, 0], 0)
        p16(type, 16); p16(machine, 18); p32(1, 20)
        let entryAddr = entry.map { layout.fn($0) } ?? 0
        if is64 {
            p64(entryAddr, 24); p64(UInt64(phoff), 32); p64(sectionHeaders ? UInt64(shoff) : 0, 40); p32(0, 48)
            p16(64, 52); p16(UInt16(phent), 54); p16(UInt16(segs.count), 56); p16(UInt16(shent), 58)
            p16(sectionHeaders ? UInt16(secNames.count) : 0, 60); p16(sectionHeaders ? UInt16(idx(".shstrtab")) : 0, 62)
        } else {
            p32(UInt32(entryAddr), 24); p32(UInt32(phoff), 28); p32(sectionHeaders ? UInt32(shoff) : 0, 32)
            p32(arch == .arm ? 0x0500_0000 : 0, 36)
            p16(52, 40); p16(UInt16(phent), 42); p16(UInt16(segs.count), 44); p16(UInt16(shent), 46)
            p16(sectionHeaders ? UInt16(secNames.count) : 0, 48); p16(sectionHeaders ? UInt16(idx(".shstrtab")) : 0, 50)
        }
        grow(shoff + (sectionHeaders ? secNames.count * shent : 0))
        return out
    }

    func pltCode(plt0: UInt64, gotplt: UInt64, layout: Layout) -> [UInt8] {
        var b: [UInt8] = []
        switch arch {
        case .x86_64:
            b += [0xff, 0x35] + Enc.rel32(gotplt + 8, from: plt0 + 6) + [0xff, 0x25] + Enc.rel32(gotplt + 16, from: plt0 + 12) + [0x0f, 0x1f, 0x40, 0x00]
            for (i, n) in pltImports.enumerated() {
                let p = layout.plt(n)
                b += [0xff, 0x25] + Enc.rel32(layout.got(n), from: p + 6) + [0x68] + Enc.le32(UInt32(i)) + [0xe9] + Enc.rel32(plt0, from: p + 16)
            }
        case .i386:
            b += [0xff, 0x35] + Enc.le32(UInt32(gotplt + 4)) + [0xff, 0x25] + Enc.le32(UInt32(gotplt + 8)) + [0, 0, 0, 0]
            for (i, n) in pltImports.enumerated() {
                let p = layout.plt(n)
                b += [0xff, 0x25] + Enc.le32(UInt32(layout.got(n))) + [0x68] + Enc.le32(UInt32(i * 8)) + [0xe9] + Enc.rel32(plt0, from: p + 16)
            }
        case .aarch64:
            let t = gotplt + 16
            b += Enc.words([0xa9bf_7bf0, Enc.adrp(16, pc: plt0 + 4, target: t), Enc.ldrX(17, 16, Int(t & 0xfff)),
                            Enc.addImm(16, 16, Int(t & 0xfff)), 0xd61f_0220, 0xd503_201f, 0xd503_201f, 0xd503_201f])
            for n in pltImports {
                let p = layout.plt(n), s = layout.got(n)
                b += Enc.words([Enc.adrp(16, pc: p, target: s), Enc.ldrX(17, 16, Int(s & 0xfff)), Enc.addImm(16, 16, Int(s & 0xfff)), 0xd61f_0220])
            }
        case .arm:
            b += Enc.words([0xe52d_e004, 0xe59f_e004, 0xe08f_e00e, 0xe5be_f008, UInt32(truncatingIfNeeded: gotplt &- (plt0 + 16))])
            for n in pltImports {
                let p = layout.plt(n)
                let off = UInt32(truncatingIfNeeded: layout.got(n) &- (p + 8))
                b += Enc.words([0xe28f_c600 | ((off >> 20) & 0xff), 0xe28c_ca00 | ((off >> 12) & 0xff), 0xe5bc_f000 | (off & 0xfff)])
            }
        }
        return b
    }
}

/// Instruction/byte encoders for the fixtures.
enum Enc {
    static func le32(_ v: UInt32) -> [UInt8] { (0..<4).map { UInt8(truncatingIfNeeded: v >> (8 * $0)) } }
    static func rel32(_ target: UInt64, from end: UInt64) -> [UInt8] { le32(UInt32(truncatingIfNeeded: target &- end)) }
    static func words(_ w: [UInt32]) -> [UInt8] { w.flatMap(le32) }
    // AArch64
    static func adrp(_ rd: UInt32, pc: UInt64, target: UInt64) -> UInt32 {
        let imm = UInt32(truncatingIfNeeded: (Int64(bitPattern: target & ~0xfff) &- Int64(bitPattern: pc & ~0xfff)) >> 12)
        return 0x9000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7ffff) << 5) | rd
    }
    static func addImm(_ rd: UInt32, _ rn: UInt32, _ imm: Int) -> UInt32 { 0x9100_0000 | (UInt32(imm & 0xfff) << 10) | (rn << 5) | rd }
    static func ldrX(_ rt: UInt32, _ rn: UInt32, _ off: Int) -> UInt32 { 0xf940_0000 | (UInt32((off / 8) & 0xfff) << 10) | (rn << 5) | rt }
    static func bl64(pc: UInt64, target: UInt64) -> UInt32 { 0x9400_0000 | (UInt32(truncatingIfNeeded: (target &- pc) >> 2) & 0x3ff_ffff) }
    // ARM
    static func blARM(pc: UInt64, target: UInt64) -> UInt32 { 0xeb00_0000 | (UInt32(truncatingIfNeeded: (target &- (pc + 8)) >> 2) & 0xff_ffff) }
}

/// A minimal ELF relocatable object (`.o`) writer: .text/.data with their relocation sections,
/// optional extra (non-allocated) sections with relocations, .symtab with section, mapping,
/// local and global (defined or undefined) symbols.
struct ELFObjectFixture {
    struct Symbol {
        var name: String
        /// ".text", ".data", an extra section name, or nil for undefined.
        var section: String?
        var value: UInt64 = 0
        var size: UInt64 = 0
        var type: UInt8 = 2 // STT_FUNC
        var global = true
    }
    struct Reloc {
        var offset: UInt64
        var type: UInt32
        /// Symbol name, or a section name for the section symbol.
        var symbol: String
        var addend: Int64 = 0
    }
    var arch: ELFFixture.Arch
    var text: [UInt8] = []
    var data: [UInt8] = []
    var symbols: [Symbol] = []
    var textRelocs: [Reloc] = []
    var dataRelocs: [Reloc] = []
    var extra: [(name: String, bytes: [UInt8], relocs: [Reloc])] = []
    /// sh_flags of extra sections (default 0: non-allocated), e.g. 0x403 for `.tdata`.
    var extraFlags: [String: UInt64] = [:]

    var is64: Bool { arch == .x86_64 || arch == .aarch64 }
    var rela: Bool { is64 }
    var machine: UInt16 { switch arch { case .x86_64: 62; case .i386: 3; case .aarch64: 183; case .arm: 40 } }

    func build() -> [UInt8] {
        var out: [UInt8] = []
        func align(_ a: Int) { while out.count % a != 0 { out.append(0) } }
        func le(_ v: UInt64, _ n: Int) -> [UInt8] { (0..<n).map { UInt8(truncatingIfNeeded: v >> (8 * $0)) } }
        let ws = is64 ? 8 : 4

        // Section list: null, .text, .data, extras, then .rel(a) sections, .symtab, .strtab, .shstrtab.
        var names = ["", ".text", ".data"] + extra.map(\.name)
        let relName = rela ? ".rela" : ".rel"
        var relTargets: [(String, [Reloc])] = [(".text", textRelocs), (".data", dataRelocs)] + extra.map { ($0.name, $0.relocs) }
        relTargets = relTargets.filter { !$0.1.isEmpty }
        names += relTargets.map { relName + $0.0 }
        names += [".symtab", ".strtab", ".shstrtab"]
        func idx(_ n: String) -> Int { names.firstIndex(of: n)! }

        // Symbols: null, section symbols, locals, globals.
        var strtab: [UInt8] = [0]
        func str(_ s: String) -> UInt32 { let o = UInt32(strtab.count); strtab += Array(s.utf8) + [0]; return o }
        struct Raw { var name: UInt32; var value: UInt64; var size: UInt64; var info: UInt8; var shndx: UInt16; var key: String }
        var syms: [Raw] = [Raw(name: 0, value: 0, size: 0, info: 0, shndx: 0, key: "")]
        for n in [".text", ".data"] + extra.map(\.name) { syms.append(Raw(name: 0, value: 0, size: 0, info: 0x03, shndx: UInt16(idx(n)), key: n)) }
        let ordered = symbols.filter { !$0.global } + symbols.filter { $0.global }
        let firstGlobal = syms.count + symbols.filter { !$0.global }.count
        for s in ordered {
            let bind: UInt8 = s.global ? 1 : 0
            let type: UInt8 = s.section == nil ? 0 : s.type
            syms.append(Raw(name: str(s.name), value: s.value, size: s.size, info: bind << 4 | type,
                            shndx: s.section.map { UInt16(idx($0)) } ?? 0, key: s.name))
        }
        func symIndex(_ n: String) -> Int { syms.lastIndex { $0.key == n }! }

        // ELF header placeholder
        out = [UInt8](repeating: 0, count: is64 ? 64 : 52)
        var placed: [String: (off: Int, size: Int)] = [:]
        func place(_ n: String, _ b: [UInt8], _ a: Int) { align(a); placed[n] = (out.count, b.count); out += b }
        place(".text", text, 16)
        place(".data", data, 8)
        for e in extra { place(e.name, e.bytes, 1) }
        for (target, relocs) in relTargets {
            var b: [UInt8] = []
            for r in relocs {
                b += le(r.offset, ws)
                let si = UInt64(symIndex(r.symbol))
                b += is64 ? le(si << 32 | UInt64(r.type), 8) : le(si << 8 | UInt64(r.type), 4)
                if rela { b += le(UInt64(bitPattern: r.addend), ws) }
            }
            place(relName + target, b, ws)
        }
        var symtab: [UInt8] = []
        for s in syms {
            if is64 { symtab += le(UInt64(s.name), 4) + [s.info, 0] + le(UInt64(s.shndx), 2) + le(s.value, 8) + le(s.size, 8) }
            else { symtab += le(UInt64(s.name), 4) + le(s.value, 4) + le(s.size, 4) + [s.info, 0] + le(UInt64(s.shndx), 2) }
        }
        place(".symtab", symtab, ws)
        place(".strtab", strtab, 1)
        var shstr: [UInt8] = [0]
        var shName: [UInt32] = []
        for n in names { if n.isEmpty { shName.append(0) } else { shName.append(UInt32(shstr.count)); shstr += Array(n.utf8) + [0] } }
        place(".shstrtab", shstr, 1)
        align(8)
        let shoff = out.count
        for (i, n) in names.enumerated() {
            var type: UInt32 = 0, flags: UInt64 = 0, link: UInt32 = 0, info: UInt32 = 0, al: UInt64 = 1, entsize: UInt64 = 0
            switch n {
            case "": break
            case ".text": type = 1; flags = 6; al = 16
            case ".data": type = 1; flags = 3; al = 8
            case ".symtab": type = 2; link = UInt32(idx(".strtab")); info = UInt32(firstGlobal); al = UInt64(ws); entsize = is64 ? 24 : 16
            case ".strtab", ".shstrtab": type = 3
            default:
                if relTargets.contains(where: { relName + $0.0 == n }) { // ".rela.text", or ".relaswift5_types" for an undotted name
                    type = rela ? 4 : 9; link = UInt32(idx(".symtab")); info = UInt32(idx(String(n.dropFirst(relName.count))))
                    al = UInt64(ws); entsize = UInt64(rela ? 3 * ws : 2 * ws)
                } else { type = 1; flags = extraFlags[n] ?? 0 } // extra section (non-allocated by default)
            }
            let p = placed[n] ?? (0, 0)
            if is64 {
                out += le(UInt64(shName[i]), 4) + le(UInt64(type), 4) + le(flags, 8) + le(0, 8) + le(UInt64(p.off), 8) + le(UInt64(p.size), 8)
                out += le(UInt64(link), 4) + le(UInt64(info), 4) + le(al, 8) + le(entsize, 8)
            } else {
                out += le(UInt64(shName[i]), 4) + le(UInt64(type), 4) + le(flags, 4) + le(0, 4) + le(UInt64(p.off), 4) + le(UInt64(p.size), 4)
                out += le(UInt64(link), 4) + le(UInt64(info), 4) + le(al, 4) + le(entsize, 4)
            }
        }
        // ELF header
        out.replaceSubrange(0..<8, with: [0x7f, 0x45, 0x4c, 0x46, is64 ? 2 : 1, 1, 1, 0])
        func put(_ v: UInt64, _ n: Int, at o: Int) { out.replaceSubrange(o..<(o + n), with: le(v, n)) }
        put(1, 2, at: 16); put(UInt64(machine), 2, at: 18); put(1, 4, at: 20)
        if is64 {
            put(UInt64(shoff), 8, at: 40); put(64, 2, at: 52); put(64, 2, at: 58); put(UInt64(names.count), 2, at: 60); put(UInt64(idx(".shstrtab")), 2, at: 62)
        } else {
            put(UInt64(shoff), 4, at: 32); put(arch == .arm ? 0x0500_0000 : 0, 4, at: 36); put(52, 2, at: 40); put(40, 2, at: 46)
            put(UInt64(names.count), 2, at: 48); put(UInt64(idx(".shstrtab")), 2, at: 50)
        }
        return out
    }

    func load(_ name: String) throws -> LoadedImage {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-elf-tests-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(name)
        try Data(build()).write(to: url)
        return try Loader.load(url: url)
    }

    /// x86-64: compute() calls a local helper and an undefined ext_fn, reads the local `counter`
    /// (PC32) and an undefined `ext_var` through the GOT (REX_GOTPCRELX, relaxed to lea); .data
    /// holds counter and two R_X86_64_64 pointers (local helper, undefined ext_fn).
    static func x86_64() -> ELFObjectFixture {
        var o = ELFObjectFixture(arch: .x86_64)
        o.text = [0x55, 0x48, 0x89, 0xe5,
                  0xe8, 0, 0, 0, 0,                   // 0x04 call helper
                  0xe8, 0, 0, 0, 0,                   // 0x09 call ext_fn
                  0x8b, 0x05, 0, 0, 0, 0,             // 0x0e mov eax, [rip+counter]
                  0x48, 0x8b, 0x0d, 0, 0, 0, 0,       // 0x14 mov rcx, [rip+ext_var@GOTPCREL]
                  0x03, 0x01,                         // 0x1b add eax, [rcx]
                  0x5d, 0xc3]                         // 0x1d
        o.text += [UInt8](repeating: 0xcc, count: 0x30 - o.text.count)
        o.text += [0xb8, 0x2a, 0, 0, 0, 0xc3]         // 0x30 helper
        o.data = Enc.le32(7) + [0, 0, 0, 0] + [UInt8](repeating: 0, count: 16)
        o.symbols = [
            Symbol(name: "helper", section: ".text", value: 0x30, size: 6, global: false),
            Symbol(name: "compute", section: ".text", value: 0, size: 0x1f),
            Symbol(name: "counter", section: ".data", value: 0, size: 4, type: 1),
            Symbol(name: "ext_fn", section: nil),
            Symbol(name: "ext_var", section: nil),
        ]
        o.textRelocs = [
            Reloc(offset: 0x05, type: 4, symbol: "helper", addend: -4),     // PLT32
            Reloc(offset: 0x0a, type: 4, symbol: "ext_fn", addend: -4),     // PLT32
            Reloc(offset: 0x10, type: 2, symbol: ".data", addend: -4),      // PC32 against the section symbol
            Reloc(offset: 0x17, type: 42, symbol: "ext_var", addend: -4),   // REX_GOTPCRELX
        ]
        o.dataRelocs = [
            Reloc(offset: 8, type: 1, symbol: "helper"),                    // R_X86_64_64
            Reloc(offset: 16, type: 1, symbol: "ext_fn", addend: 8),
        ]
        return o
    }

    /// AArch64: compute() with CALL26 to a local helper and an undefined ext_fn,
    /// ADRP/LDR of `counter`, a GOT load of `ext_var` (relaxed to ADRP/ADD), ABS64 data pointers.
    static func aarch64() -> ELFObjectFixture {
        var o = ELFObjectFixture(arch: .aarch64)
        o.text = Enc.words([0xa9bf_7bfd, 0x9100_03fd,
                            0x9400_0000,               // 0x08 bl helper
                            0x9400_0000,               // 0x0c bl ext_fn
                            0x9000_0008,               // 0x10 adrp x8, counter
                            0xb940_0109,               // 0x14 ldr w9, [x8, #:lo12:counter]
                            0x9000_000a,               // 0x18 adrp x10, :got:ext_var
                            0xf940_014a,               // 0x1c ldr x10, [x10, #:got_lo12:ext_var]
                            0xb940_014a,               // 0x20 ldr w10, [x10]
                            0x0b0a_0120,               // 0x24 add w0, w9, w10
                            0xa8c1_7bfd, 0xd65f_03c0,  // 0x28
                            0x5280_0540, 0xd65f_03c0]) // 0x30 helper
        o.data = Enc.le32(7) + [0, 0, 0, 0] + [UInt8](repeating: 0, count: 16)
        o.symbols = [
            Symbol(name: "helper", section: ".text", value: 0x30, size: 8, global: false),
            Symbol(name: "compute", section: ".text", value: 0, size: 0x30),
            Symbol(name: "counter", section: ".data", value: 0, size: 4, type: 1),
            Symbol(name: "ext_fn", section: nil),
            Symbol(name: "ext_var", section: nil),
        ]
        o.textRelocs = [
            Reloc(offset: 0x08, type: 283, symbol: "helper"),
            Reloc(offset: 0x0c, type: 283, symbol: "ext_fn"),
            Reloc(offset: 0x10, type: 275, symbol: "counter"),
            Reloc(offset: 0x14, type: 285, symbol: "counter"),
            Reloc(offset: 0x18, type: 311, symbol: "ext_var"),
            Reloc(offset: 0x1c, type: 312, symbol: "ext_var"),
        ]
        o.dataRelocs = [
            Reloc(offset: 8, type: 257, symbol: "helper"),
            Reloc(offset: 16, type: 257, symbol: "ext_fn", addend: 8),
        ]
        return o
    }

    /// i386 (REL, addends in place): call to an undefined function (PC32), a local call
    /// (PLT32), an absolute data reference (R_386_32) and a data pointer to a local function.
    static func i386() -> ELFObjectFixture {
        var o = ELFObjectFixture(arch: .i386)
        o.text = [0x55, 0x89, 0xe5,
                  0xe8] + Enc.le32(0xffff_fffc) +              // 0x03 call ext_fn (A = -4 in place)
                 [0xe8] + Enc.le32(0xffff_fffc) +              // 0x08 call helper
                 [0xa1] + Enc.le32(0) +                         // 0x0d mov eax, [counter]
                 [0x5d, 0xc3]                                    // 0x12
        o.text += [0xb8, 0x2a, 0, 0, 0, 0xc3]                    // 0x14 helper
        o.data = Enc.le32(7) + Enc.le32(0)
        o.symbols = [
            Symbol(name: "helper", section: ".text", value: 0x14, size: 6, global: false),
            Symbol(name: "compute", section: ".text", value: 0, size: 0x14),
            Symbol(name: "counter", section: ".data", value: 0, size: 4, type: 1),
            Symbol(name: "ext_fn", section: nil),
        ]
        o.textRelocs = [
            Reloc(offset: 0x04, type: 2, symbol: "ext_fn"),
            Reloc(offset: 0x09, type: 4, symbol: "helper"),
            Reloc(offset: 0x0e, type: 1, symbol: "counter"),
        ]
        o.dataRelocs = [Reloc(offset: 4, type: 1, symbol: "helper")]
        return o
    }

    /// 32-bit ARM object mixing ARM and Thumb code (with $a/$t mapping symbols):
    /// arm_fn (ARM) calls thumb_fn (R_ARM_CALL → BLX), ext_fn (R_ARM_CALL) and an unnamed Thumb
    /// function through a direct `blx`; thumb_fn (Thumb) calls arm_leaf (R_ARM_THM_CALL → BLX).
    static func armMixed() -> ELFObjectFixture {
        var o = ELFObjectFixture(arch: .arm)
        o.text = Enc.words([0xe92d_4800,   // 0x00 push {r11, lr}
                            0xebff_fffe,   // 0x04 bl thumb_fn  (A = -8 in place)
                            0xebff_fffe,   // 0x08 bl ext_fn
                            0xfa00_0002,   // 0x0c blx 0x1c (hidden Thumb code)
                            0xe8bd_8800,   // 0x10 pop {r11, pc}
                            0xe3a0_002a,   // 0x14 arm_leaf: mov r0, #42
                            0xe12f_ff1e])  // 0x18 bx lr
        o.text += [0x07, 0x20, 0x70, 0x47]                     // 0x1c movs r0, #7; bx lr (no symbol)
        o.text += [0x80, 0xb5, 0xff, 0xf7, 0xfe, 0xff,         // 0x20 thumb_fn: push {r7, lr}; bl arm_leaf (A = -4)
                   0x01, 0x30, 0x80, 0xbd, 0x00, 0xbf]         // 0x26 adds r0, #1; pop {r7, pc}; nop
        o.data = Enc.le32(0) + Enc.le32(0)
        o.symbols = [
            Symbol(name: "$a", section: ".text", value: 0, type: 0, global: false),
            Symbol(name: "$t", section: ".text", value: 0x20, type: 0, global: false),
            Symbol(name: "$d", section: ".data", value: 0, type: 0, global: false),
            Symbol(name: "arm_leaf", section: ".text", value: 0x14, size: 8, global: false),
            Symbol(name: "arm_fn", section: ".text", value: 0, size: 0x14),
            Symbol(name: "thumb_fn", section: ".text", value: 0x21, size: 12),
            Symbol(name: "ext_fn", section: nil),
        ]
        o.textRelocs = [
            Reloc(offset: 0x04, type: 28, symbol: "thumb_fn"),
            Reloc(offset: 0x08, type: 28, symbol: "ext_fn"),
            Reloc(offset: 0x22, type: 10, symbol: "arm_leaf"),
        ]
        o.dataRelocs = [Reloc(offset: 0, type: 2, symbol: "thumb_fn"), Reloc(offset: 4, type: 2, symbol: "ext_fn")]
        return o
    }
}

// MARK: - Fixtures

extension ELFFixture {
    static let message = "hello from elf"

    /// x86-64 PIE: _start → __libc_start_main(main); main calls puts@plt and a local helper.
    static func x86_64PIE() -> ELFFixture {
        var f = ELFFixture(arch: .x86_64)
        f.pltImports = ["puts", "cos"]
        f.unversioned = ["cos"]
        f.gotImports = ["__libc_start_main"]
        f.absImports = ["environ"]
        f.copyImports = ["stdout"]
        f.needed = ["libc.so.6", "libm.so.6"]
        f.strings = [message, "second string"]
        f.dataStringPointers = [1]
        f.entry = "_start"
        f.initFunctions = ["init_fn"]
        f.functions = [
            Function(name: "_start") { l in
                let s = l.fn("_start")
                return [0x31, 0xed, 0x48, 0x8d, 0x3d] + Enc.rel32(l.fn("main"), from: s + 9)
                    + [0xff, 0x15] + Enc.rel32(l.got("__libc_start_main"), from: s + 15) + [0xf4]
            },
            Function(name: "main") { l in
                let m = l.fn("main")
                return [0x55, 0x48, 0x89, 0xe5, 0x48, 0x8d, 0x3d] + Enc.rel32(l.str.first ?? 0, from: m + 11)
                    + [0xe8] + Enc.rel32(l.plt("puts"), from: m + 16)
                    + [0xe8] + Enc.rel32(l.fn("helper"), from: m + 21) + [0x5d, 0xc3]
            },
            Function(name: "helper", global: false) { _ in [0xb8, 0x2a, 0, 0, 0, 0xc3] },
            Function(name: "init_fn", global: false) { _ in [0x31, 0xc0, 0xc3] },
            Function(name: "hidden_fn", global: false, inSymtab: false) { _ in [0xb8, 0x07, 0, 0, 0, 0xc3] },
        ]
        return f
    }

    /// AArch64 shared object exporting `api_fn` (calls puts@plt and a local helper).
    static func aarch64SharedObject() -> ELFFixture {
        var f = ELFFixture(arch: .aarch64)
        f.interp = nil
        f.pieFlag = false
        f.soname = "libdemo.so.1"
        f.pltImports = ["puts", "free"]
        f.strings = [message]
        f.functions = [
            Function(name: "api_fn") { l in
                let a = l.fn("api_fn"), s = l.str.first ?? 0
                return Enc.words([0xa9bf_7bfd, 0x9100_03fd, Enc.adrp(0, pc: a + 8, target: s), Enc.addImm(0, 0, Int(s & 0xfff)),
                                  Enc.bl64(pc: a + 16, target: l.plt("puts")), Enc.bl64(pc: a + 20, target: l.fn("helper")),
                                  0xa8c1_7bfd, 0xd65f_03c0])
            },
            Function(name: "helper", global: false) { _ in Enc.words([0x5280_0540, 0xd65f_03c0]) },
        ]
        return f
    }

    /// i386 non-PIE executable without section headers (sstrip-style).
    static func i386Stripped() -> ELFFixture {
        var f = ELFFixture(arch: .i386)
        f.type = 2
        f.base = 0x0804_8000
        f.interp = "/lib/ld-linux.so.2"
        f.pieFlag = false
        f.sectionHeaders = false
        f.pltImports = ["puts", "__libc_start_main"]
        f.strings = [message]
        f.entry = "_start"
        f.functions = [
            Function(name: "_start") { l in
                let s = l.fn("_start")
                return [0x31, 0xed, 0x68] + Enc.le32(UInt32(truncatingIfNeeded: l.fn("main"))) + [0xe8] + Enc.rel32(l.plt("__libc_start_main"), from: s + 12) + [0xf4]
            },
            Function(name: "main") { l in
                let m = l.fn("main")
                return [0x55, 0x89, 0xe5, 0x68] + Enc.le32(UInt32(truncatingIfNeeded: l.str.first ?? 0)) + [0xe8] + Enc.rel32(l.plt("puts"), from: m + 13)
                    + [0x83, 0xc4, 0x04, 0xe8] + Enc.rel32(l.fn("helper"), from: m + 21) + [0x5d, 0xc3]
            },
            Function(name: "helper", global: false) { _ in [0xb8, 0x2a, 0, 0, 0, 0xc3] },
        ]
        return f
    }

    /// 32-bit ARM executable with REL relocations, a 12-byte-entry PLT and a Thumb function.
    static func armExecutable() -> ELFFixture {
        var f = ELFFixture(arch: .arm)
        f.type = 2
        f.base = 0x10000
        f.interp = "/lib/ld-linux-armhf.so.3"
        f.pieFlag = false
        f.pltImports = ["puts", "__libc_start_main"]
        f.strings = [message]
        f.entry = "_start"
        f.functions = [
            Function(name: "_start") { l in
                let s = l.fn("_start")
                return Enc.words([0xe3a0_b000, 0xe59f_0004, Enc.blARM(pc: s + 8, target: l.plt("__libc_start_main")), 0xe7f0_00f0,
                                  UInt32(truncatingIfNeeded: l.fn("main"))])
            },
            Function(name: "main") { l in
                let m = l.fn("main")
                return Enc.words([0xe92d_4800, 0xe59f_0008, Enc.blARM(pc: m + 8, target: l.plt("puts")),
                                  Enc.blARM(pc: m + 12, target: l.fn("helper")), 0xe8bd_8800, UInt32(truncatingIfNeeded: l.str.first ?? 0)])
            },
            Function(name: "helper", global: false) { _ in Enc.words([0xe3a0_002a, 0xe12f_ff1e]) },
            Function(name: "thumb_fn", thumb: true) { _ in [0x2a, 0x20, 0x70, 0x47] },
        ]
        return f
    }

    func write(_ name: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-elf-tests-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(name)
        try Data(build()).write(to: url)
        return url
    }

    func load(_ name: String, options: LoadOptions = .init()) throws -> LoadedImage {
        try Loader.load(url: try write(name), options: options)
    }
}

// MARK: - Tests

@Suite(.serialized) struct ELFTests {
    static func analysed(_ img: LoadedImage) -> Program {
        let p = Program(id: "elf", image: img, url: img.file.url)
        Analyzer(program: p).run()
        return p
    }

    @Test func x86_64PIEStructure() throws {
        let img = try ELFFixture.x86_64PIE().load("pie-x64")
        #expect(img.format == .elf)
        #expect(img.architecture == .x86_64)
        #expect(img.fileType == "ELF executable (PIE)")
        #expect(img.imageBase == 0x100000)
        #expect(img.libraries == ["libc.so.6", "libm.so.6"])
        #expect(img.uuid == "deadbeef01020304")
        #expect(img.platform == "Linux")

        // Segments: r--, r-x, rw- with a zero-fill tail.
        #expect(img.segments.map(\.protection.description) == ["r--", "r-x", "rw-"])
        let rw = try #require(img.segments.last)
        #expect(rw.vmaddr == img.imageBase + 0x3000 && rw.fileOffset == 0x2000 && rw.vmsize == rw.fileSize + 0x40)

        // Sections mapped like Mach-O kinds; non-allocated ones are left out.
        func sec(_ n: String) -> Section? { img.sections.first { $0.name == n } }
        #expect(sec(".text")?.kind == .code)
        #expect(sec(".plt")?.kind == .symbolStubs && sec(".plt")?.reserved2 == 16)
        #expect(sec(".rodata")?.kind == .constData)
        #expect(sec(".got")?.kind == .nonLazyPointers)
        #expect(sec(".got.plt")?.kind == .lazyPointers)
        #expect(sec(".bss")?.kind == .zeroFill)
        #expect(sec(".symtab") == nil && sec(".shstrtab") == nil)
        #expect(sec(".text")?.segment == "LOAD1")
        #expect(ELFLoader.fileSections(of: img).contains { $0.name == ".symtab" && !$0.isAllocated })

        // Symbols: .symtab locals and globals, sizes; FILE/SECTION symbols skipped.
        let main = try #require(img.symbols.first { $0.name == "main" })
        #expect(main.kind == .function && main.isExported && main.size == 23)
        let helper = try #require(img.symbols.first { $0.name == "helper" })
        #expect(helper.kind == .function && !helper.isExported)
        #expect(img.symbols.first { $0.name == "counter" }?.kind == .data)
        #expect(!img.symbols.contains { $0.name == "test.c" || $0.name == "hidden_fn" })
        #expect(img.symbols.filter { $0.name == "main" }.count == 1, "symtab and dynsym entries are merged")

        // Imports: PLT stubs and GOT slots named by symbol; versioned imports name their library.
        let putsStub = try #require(img.imports.first { ELFSymbolVersion.baseName($0.name) == "puts" && $0.site == .stub })
        #expect(putsStub.address == img.imageBase + 0x1010)
        #expect(putsStub.library == "libc.so.6")
        #expect(putsStub.name == "puts@GLIBC_2.2.5", "versioned imports keep their version in the name")
        #expect(img.imports.first { ELFSymbolVersion.baseName($0.name) == "cos" && $0.site == .stub }?.address == img.imageBase + 0x1020)
        #expect(img.imports.first { ELFSymbolVersion.baseName($0.name) == "cos" }?.library == nil, "unversioned import with two DT_NEEDED")
        let putsSlot = try #require(img.imports.first { ELFSymbolVersion.baseName($0.name) == "puts" && $0.site == .pointer })
        #expect(img.boundImport(at: putsSlot.address).map(ELFSymbolVersion.baseName) == "puts")
        let lsm = try #require(img.imports.first { ELFSymbolVersion.baseName($0.name) == "__libc_start_main" })
        #expect(lsm.site == .pointer && img.section(containing: lsm.address)?.name == ".got")
        // R_X86_64_64 against an import binds the data slot; COPY names the copied object.
        let envSlot = try #require(img.sections.first { $0.name == ".data" }).address + 8
        #expect(img.boundImport(at: envSlot).map(ELFSymbolVersion.baseName) == "environ")
        #expect(img.symbols.contains { ELFSymbolVersion.baseName($0.name) == "stdout" && img.section(containing: $0.address)?.name == ".bss" })

        // RELATIVE relocations: pointer(at:) resolves PIE pointers (in-place value is 0).
        let data = try #require(img.sections.first { $0.name == ".data" })
        let target = try #require(img.pointer(at: data.address))
        #expect(img.cString(at: target) == "second string")
        #expect(img.readInteger(UInt64.self, at: data.address) == 0)

        // Entry points: e_entry, .init_array; function starts from .eh_frame_hdr.
        #expect(img.entryPoints.first?.name == "entry")
        #expect(img.entryPoints.first?.address == img.symbols.first { $0.name == "_start" }?.address)
        let initFn = try #require(img.symbols.first { $0.name == "init_fn" }).address
        #expect(img.entryPoints.contains { $0.name == "init_array_0" && $0.address == initFn })
        #expect(img.functionStarts.count == 5)
        #expect(img.functionStarts.allSatisfy { img.isExecutable($0) })
    }

    @Test func x86_64PIEAnalysisAndDecompilation() throws {
        let img = try ELFFixture.x86_64PIE().load("pie-x64-dec")
        let p = Self.analysed(img)
        let main = try #require(p.resolve("main"))
        let helper = try #require(p.resolve("helper"))
        #expect(p.function(at: main) != nil && p.function(at: helper) != nil)
        // The stripped function is found from .eh_frame_hdr.
        let symAddrs = Set(img.symbols.map(\.address))
        let hidden = try #require(img.functionStarts.first { !symAddrs.contains($0) })
        #expect(p.function(at: hidden) != nil)
        #expect(p.functions().contains { $0.kind == .importStub && $0.importName == "puts" })
        let d = Decompiler(program: p)
        let out = try d.decompile(main)
        #expect(out.text.contains("puts("), "\(out.text)")
        #expect(out.text.contains("helper("), "\(out.text)")
        #expect(out.text.contains("puts(\"\(ELFFixture.message)\")"), "\(out.text)")
    }

    @Test func pieBaseFromOptions() throws {
        let img = try ELFFixture.x86_64PIE().load("pie-x64-base", options: .init(rawBase: 0x5555_5555_4000))
        #expect(img.imageBase == 0x5555_5555_4000)
        let main = try #require(img.symbols.first { $0.name == "main" }).address
        #expect(main == 0x5555_5555_4000 + 0x1040)
        #expect(img.imports.first { ELFSymbolVersion.baseName($0.name) == "puts" && $0.site == .stub }?.address == 0x5555_5555_5010)
        let data = try #require(img.sections.first { $0.name == ".data" })
        let target = try #require(img.pointer(at: data.address))
        #expect(img.cString(at: target) == "second string")
        #expect(img.entryPoints.contains { $0.name == "init_array_0" && img.isExecutable($0.address) })
    }

    @Test func aarch64SharedObject() throws {
        let img = try ELFFixture.aarch64SharedObject().load("lib-a64.so")
        #expect(img.architecture == .arm64)
        #expect(img.fileType == "ELF shared object")
        #expect(img.entryPoints.isEmpty)
        let stub = try #require(img.imports.first { ELFSymbolVersion.baseName($0.name) == "puts" && $0.site == .stub })
        #expect(img.section(containing: stub.address)?.name == ".plt")
        #expect(img.imports.contains { ELFSymbolVersion.baseName($0.name) == "free" && $0.site == .stub && $0.address == stub.address + 16 })
        #expect(!img.symbols.contains { $0.name == "$x" }, "mapping symbols are dropped")
        // ELF AArch64 selects the generic AAPCS64 language (not Apple's); it decodes and decompiles.
        #expect(img.languageID == "AARCH64:LE:64:v8A:default")
        let engine = try SleighEngine(languageID: img.languageID, regions: img.regions.map {
            MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable)
        }, owner: img)
        let apiAddr = try #require(img.symbols.first { $0.name == "api_fn" }).address
        #expect(engine.decode(at: apiAddr)?.mnemonic.lowercased() == "stp")
        let raw = try engine.decompile(apiAddr, includeHighPcode: false)
        #expect(raw.tokens.contains { $0.kind == 4 }, "a call appears in the v8A decompilation")

        let p = Self.analysed(img)
        let api = try #require(p.resolve("api_fn"))
        let out = try Decompiler(program: p).decompile(api)
        #expect(out.text.contains("puts("), "\(out.text)")
        #expect(out.text.contains("helper("), "\(out.text)")
    }

    @Test func i386WithoutSectionHeaders() throws {
        let img = try ELFFixture.i386Stripped().load("exec-i386")
        #expect(img.architecture == .x86)
        #expect(img.fileType == "ELF executable")
        #expect(img.imageBase == 0x0804_8000)
        #expect(img.sections.contains { $0.kind == .code }, "synthetic sections from segments")
        // Dynamic symbols come from DT_SYMTAB sized by DT_HASH.
        let main = try #require(img.symbols.first { $0.name == "main" })
        #expect(main.kind == .function)
        // PLT found from the lazy GOT values; REL JUMP_SLOT binds the slots.
        let stub = try #require(img.imports.first { ELFSymbolVersion.baseName($0.name) == "puts" && $0.site == .stub })
        #expect(stub.address == 0x0804_9010)
        #expect(img.imports.contains { ELFSymbolVersion.baseName($0.name) == "__libc_start_main" && $0.site == .stub })
        let slot = try #require(img.imports.first { ELFSymbolVersion.baseName($0.name) == "puts" && $0.site == .pointer })
        #expect(img.boundImport(at: slot.address).map(ELFSymbolVersion.baseName) == "puts")
        #expect(img.functionStarts.count == 3)
        let p = Self.analysed(img)
        #expect(p.function(at: main.address) != nil)
        let out = try Decompiler(program: p).decompile(main.address)
        #expect(out.text.contains("puts("), "\(out.text)")
    }

    @Test func armExecutable() throws {
        let img = try ELFFixture.armExecutable().load("exec-arm")
        #expect(img.architecture == .arm)
        #expect(img.fileType == "ELF executable")
        #expect(img.sections.first { $0.name == ".plt" }?.reserved2 == 12)
        let stub = try #require(img.imports.first { ELFSymbolVersion.baseName($0.name) == "puts" && $0.site == .stub })
        #expect(stub.address == 0x11014)
        #expect(img.imports.contains { ELFSymbolVersion.baseName($0.name) == "__libc_start_main" && $0.site == .stub && $0.address == 0x11020 })
        let thumb = try #require(img.symbols.first { $0.name == "thumb_fn" })
        #expect(thumb.address & 1 == 0, "Thumb bit stripped from the symbol address")
        #expect(!img.symbols.contains { $0.name == "$a" })
        #expect(img.languageID == "ARM:LE:32:v8:default")
        // A Thumb entry point selects the Thumb-default language; addresses stay even.
        var thumbEntry = ELFFixture.armExecutable().build()
        thumbEntry[24] |= 1
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-elf-thumb-\(ProcessInfo.processInfo.processIdentifier)")
        try Data(thumbEntry).write(to: url)
        let t = try Loader.load(url: url)
        #expect(t.languageID == "ARM:LE:32:v8T:default")
        #expect(t.entryPoints.first.map { $0.address & 1 == 0 } == true)
        let p = Self.analysed(img)
        let main = try #require(p.resolve("main"))
        let out = try Decompiler(program: p).decompile(main)
        #expect(out.text.contains("puts("), "\(out.text)")
    }

    @Test func rejectsUnsupportedMachinesFactually() throws {
        // Hexagon has no bundled SLEIGH language (RISC-V, big-endian AArch64 … now load: ProcessorTests).
        var hexagon = ELFFixture.x86_64PIE().build()
        hexagon[18] = 164; hexagon[19] = 0
        let url1 = FileManager.default.temporaryDirectory.appendingPathComponent("see-elf-hexagon-\(ProcessInfo.processInfo.processIdentifier)")
        try Data(hexagon).write(to: url1)
        #expect(throws: SeeError.self) { try Loader.load(url: url1) }
        do { _ = try Loader.load(url: url1) } catch {
            #expect(error.code == "unsupported")
            #expect(error.message.contains("Hexagon") && error.message.contains("164"))
        }

        var riscv = ELFFixture.x86_64PIE().build()
        riscv[18] = 243; riscv[19] = 0
        let url2 = FileManager.default.temporaryDirectory.appendingPathComponent("see-elf-riscv-\(ProcessInfo.processInfo.processIdentifier)")
        try Data(riscv).write(to: url2)
        #expect(try Loader.load(url: url2).languageID.hasPrefix("RISCV:LE:64:"))

        let url3 = FileManager.default.temporaryDirectory.appendingPathComponent("see-elf-trunc-\(ProcessInfo.processInfo.processIdentifier)")
        try Data(ELFFixture.x86_64PIE().build().prefix(40)).write(to: url3)
        do { _ = try Loader.load(url: url3); Issue.record("expected an error") } catch { #expect(error.code == "malformed_input") }
    }

    /// Corrupted tables must never crash the loader (errors or partial images are fine).
    @Test func survivesCorruption() throws {
        let originals = [ELFFixture.x86_64PIE().build(), ELFFixture.aarch64SharedObject().build(),
                         ELFFixture.i386Stripped().build(), ELFFixture.armExecutable().build(),
                         ELFObjectFixture.x86_64().build(), ELFObjectFixture.aarch64().build(),
                         ELFObjectFixture.i386().build(), ELFObjectFixture.armMixed().build()]
        var rng = SplitMix(seed: 0x5ee)
        let dir = FileManager.default.temporaryDirectory
        for i in 0..<1200 {
            var b = originals[i % originals.count]
            for _ in 0..<(1 + Int(rng.next() % 24)) {
                let at = Int(rng.next() % UInt64(b.count))
                b[at] = UInt8(truncatingIfNeeded: rng.next())
            }
            if i % 10 == 0 { b = Array(b.prefix(Int(rng.next() % UInt64(b.count)) + 16)) }
            let url = dir.appendingPathComponent("see-elf-fuzz-\(ProcessInfo.processInfo.processIdentifier)")
            try Data(b).write(to: url)
            if let img = try? Loader.load(url: url) {
                _ = img.imports.count + img.symbols.count
                for s in img.sections.prefix(4) { _ = img.bytes(at: s.address, count: 1) }
            }
        }
    }

    @Test func openBinaryTool() async throws {
        let url = try ELFFixture.x86_64PIE().write("tool-pie-x64")
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await reg.call("open_binary", arguments: ["path": .string(url.path), "wait_seconds": 60])
        #expect(open.structured["format"] == "elf")
        #expect(open.structured["file_type"] == "ELF executable (PIE)")
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let imps = try await reg.call("list_imports", arguments: ["binary_id": .string(id), "query": "puts"])
        let rows = imps.structured["imports"]?.arrayValue ?? []
        #expect(rows.contains { $0["site"] == "stub" && $0["library"] == "libc.so.6" }, "\(imps.summary)")
        let dec = try await reg.call("decompile", arguments: ["binary_id": .string(id), "address": "main"])
        #expect(dec.structured["code"]?.stringValue?.contains("puts(") == true)
    }

    // MARK: Relocatable objects

    static func rel32Target(_ img: LoadedImage, at field: Address, end: Address) -> Address? {
        img.readInteger(Int32.self, at: field).map { end &+ UInt64(bitPattern: Int64($0)) }
    }

    @Test func x86_64ObjectRelocations() throws {
        let img = try ELFObjectFixture.x86_64().load("obj-x64.o")
        #expect(img.fileType == "ELF relocatable object")
        let text = try #require(img.sections.first { $0.name == ".text" })
        let data = try #require(img.sections.first { $0.name == ".data" })
        #expect(text.address == 0x10000)
        #expect(data.address % 8 == 0 && data.address >= text.address + text.size)
        // Section-relative symbols get synthetic addresses.
        let helper = try #require(img.symbols.first { $0.name == "helper" })
        let compute = try #require(img.symbols.first { $0.name == "compute" })
        let counter = try #require(img.symbols.first { $0.name == "counter" })
        #expect(helper.address == text.address + 0x30 && helper.kind == .function && !helper.isExported)
        #expect(compute.address == text.address && compute.isExported)
        #expect(counter.address == data.address && counter.kind == .data)
        // Undefined symbols live in the EXTERNAL area as import stubs.
        let ext = try #require(img.sections.first { $0.name == "EXTERNAL" })
        #expect(ext.kind == .symbolStubs && img.segment(containing: ext.address)?.protection.contains(.execute) == true)
        let extFn = try #require(img.imports.first { $0.name == "ext_fn" && $0.site == .stub })
        let extVar = try #require(img.imports.first { $0.name == "ext_var" && $0.site == .stub })
        #expect(ext.range.contains(extFn.address) && ext.range.contains(extVar.address))
        // Relocated instruction bytes: calls, PC32 data reference, relaxed GOT load (mov → lea).
        #expect(Self.rel32Target(img, at: text.address + 0x05, end: text.address + 0x09) == helper.address)
        #expect(Self.rel32Target(img, at: text.address + 0x0a, end: text.address + 0x0e) == extFn.address)
        #expect(Self.rel32Target(img, at: text.address + 0x10, end: text.address + 0x14) == counter.address)
        #expect(img.bytes(at: text.address + 0x15, count: 1)?.first == 0x8d, "REX_GOTPCRELX mov relaxed to lea")
        #expect(Self.rel32Target(img, at: text.address + 0x17, end: text.address + 0x1b) == extVar.address)
        #expect(!img.sections.contains { $0.name == ".got" }, "relaxed GOT references need no GOT")
        // R_X86_64_64 in data: rebase to a local function, bind to an import (bytes hold the slot + addend).
        #expect(img.pointer(at: data.address + 8) == helper.address)
        #expect(img.readInteger(UInt64.self, at: data.address + 8) == helper.address)
        #expect(img.boundImport(at: data.address + 16) == "ext_fn")
        #expect(img.readInteger(UInt64.self, at: data.address + 16) == extFn.address + 8)
        // The file on disk is unchanged; loading the same file again gives the same image.
        let again = try ELFObjectFixture.x86_64().load("obj-x64.o")
        #expect(again.readInteger(UInt64.self, at: data.address + 8) == helper.address)

        // Analysis and decompilation resolve the calls to named callees.
        let p = Self.analysed(img)
        #expect(p.function(at: helper.address) != nil)
        #expect(p.functions().contains { $0.kind == .importStub && $0.importName == "ext_fn" && $0.address == extFn.address })
        #expect(p.xrefs(to: extFn.address).contains { $0.from == text.address + 0x09 && $0.kind == .call })
        let out = try Decompiler(program: p).decompile(compute.address)
        #expect(out.text.contains("helper("), "\(out.text)")
        #expect(out.text.contains("ext_fn("), "\(out.text)")
        #expect(out.text.contains("ext_var"), "\(out.text)")
    }

    @Test func aarch64ObjectRelocations() throws {
        let img = try ELFObjectFixture.aarch64().load("obj-a64.o")
        #expect(img.languageID == "AARCH64:LE:64:v8A:default")
        let text = try #require(img.sections.first { $0.name == ".text" })
        let data = try #require(img.sections.first { $0.name == ".data" })
        let helper = try #require(img.symbols.first { $0.name == "helper" }).address
        let counter = try #require(img.symbols.first { $0.name == "counter" }).address
        let extFn = try #require(img.imports.first { $0.name == "ext_fn" && $0.site == .stub }).address
        let extVar = try #require(img.imports.first { $0.name == "ext_var" && $0.site == .stub }).address
        func word(_ off: UInt64) -> UInt32 { img.readInteger(UInt32.self, at: text.address + off) ?? 0 }
        func blTarget(_ off: UInt64) -> Address {
            text.address + off &+ UInt64(bitPattern: Int64(Int32(bitPattern: word(off) << 6) >> 6) * 4)
        }
        func adrpPage(_ off: UInt64) -> Address {
            let w = word(off)
            let imm = Int64(Int32(bitPattern: (((w >> 5) & 0x7ffff) << 2 | (w >> 29) & 3) << 11) >> 11)
            return ((text.address + off) & ~0xfff) &+ UInt64(bitPattern: imm << 12)
        }
        #expect(blTarget(0x08) == helper)
        #expect(blTarget(0x0c) == extFn)
        #expect(adrpPage(0x10) == counter & ~0xfff)
        #expect(UInt64((word(0x14) >> 10) & 0xfff) * 4 == counter & 0xfff, "LDST32_ABS_LO12_NC scales by 4")
        #expect(adrpPage(0x18) == extVar & ~0xfff)
        #expect(word(0x1c) & 0xffc0_0000 == 0x9100_0000, "GOT load relaxed to add")
        #expect(UInt64((word(0x1c) >> 10) & 0xfff) == extVar & 0xfff)
        #expect(img.pointer(at: data.address + 8) == helper)
        #expect(img.boundImport(at: data.address + 16) == "ext_fn")

        let p = Self.analysed(img)
        let out = try Decompiler(program: p).decompile(text.address)
        #expect(out.text.contains("helper("), "\(out.text)")
        #expect(out.text.contains("ext_fn("), "\(out.text)")
    }

    @Test func i386ObjectRelocations() throws {
        let img = try ELFObjectFixture.i386().load("obj-i386.o")
        let text = try #require(img.sections.first { $0.name == ".text" })
        let data = try #require(img.sections.first { $0.name == ".data" })
        let helper = try #require(img.symbols.first { $0.name == "helper" }).address
        let extFn = try #require(img.imports.first { $0.name == "ext_fn" && $0.site == .stub }).address
        #expect(Self.rel32Target(img, at: text.address + 4, end: text.address + 8) == extFn)
        #expect(Self.rel32Target(img, at: text.address + 9, end: text.address + 13) == helper)
        #expect(img.readInteger(UInt32.self, at: text.address + 0x0e).map(Address.init) == data.address)
        #expect(img.pointer(at: data.address + 4) == helper)
        let p = Self.analysed(img)
        let out = try Decompiler(program: p).decompile(text.address)
        #expect(out.text.contains("ext_fn("), "\(out.text)")
        #expect(out.text.contains("helper("), "\(out.text)")
    }

    /// ARM and Thumb functions in one image decode and decompile in their own mode.
    @Test func armThumbObjectPerFunctionMode() throws {
        let img = try ELFObjectFixture.armMixed().load("obj-arm-mixed.o")
        #expect(img.architecture == .arm)
        let text = try #require(img.sections.first { $0.name == ".text" }).address
        let armFn = try #require(img.symbols.first { $0.name == "arm_fn" }).address
        let armLeaf = try #require(img.symbols.first { $0.name == "arm_leaf" }).address
        let thumbFn = try #require(img.symbols.first { $0.name == "thumb_fn" }).address
        let extFn = try #require(img.imports.first { $0.name == "ext_fn" && $0.site == .stub }).address
        #expect(armFn == text && armLeaf == text + 0x14 && thumbFn == text + 0x20)
        // Mapping symbols / the Thumb bit give the mode per range.
        #expect(img.processorContext.value("TMode", at: armFn) == 0)
        #expect(img.processorContext.value("TMode", at: thumbFn) == 1)
        // R_ARM_CALL to a Thumb symbol became BLX; R_ARM_THM_CALL to ARM code became BLX.
        #expect(img.readInteger(UInt32.self, at: text + 4) == 0xfa00_0005)
        #expect(img.readInteger(UInt32.self, at: text + 8).map { $0 >> 24 } == 0xeb)
        #expect(img.readInteger(UInt16.self, at: text + 0x24).map { $0 & 0x1000 } == 0, "Thumb BL to ARM code is BLX")
        // ABS32 to a Thumb function keeps the Thumb bit; to an import it binds.
        let data = try #require(img.sections.first { $0.name == ".data" }).address
        #expect(img.readInteger(UInt32.self, at: data).map(Address.init) == thumbFn | 1)
        #expect(img.boundImport(at: data + 4) == "ext_fn")

        let p = Self.analysed(img)
        try p.engines.withEngine { e in
            let push = try #require(e.decode(at: thumbFn))
            #expect(push.length == 2 && push.mnemonic.lowercased() == "push", "\(push.text)")
            let blx = try #require(e.decode(at: thumbFn + 2))
            #expect(blx.length == 4 && blx.mnemonic.lowercased() == "blx" && blx.target == armLeaf, "\(blx.text)")
            let armPush = try #require(e.decode(at: armFn))
            #expect(armPush.length == 4, "\(armPush.text)")
            let armBLX = try #require(e.decode(at: armFn + 4))
            #expect(armBLX.mnemonic.lowercased() == "blx" && armBLX.target == thumbFn, "\(armBLX.text)")
            #expect(e.decode(at: armFn + 8)?.target == extFn)
        }
        // The unnamed function reached only through `blx` is recorded as Thumb and decoded so.
        let hidden = text + 0x1c
        #expect(img.processorContext.value("TMode", at: hidden) == 1)
        // A fresh engine fed the image context decodes it as Thumb before seeing any BLX.
        let fresh = try SleighEngine(languageID: img.languageID, regions: img.regions.map {
            MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable)
        }, owner: img)
        let provider = try #require(img.engineContext)
        try fresh.setContext(provider())
        #expect(fresh.decode(at: hidden)?.length == 2)
        #expect(fresh.decode(at: thumbFn)?.length == 2)
        #expect(fresh.decode(at: armLeaf)?.length == 4)
        let hf = try #require(p.function(at: hidden))
        #expect(hf.blocks.flatMap(\.lengths) == [2, 2], "\(hf.blocks)")
        #expect(p.function(at: thumbFn)?.blocks.flatMap(\.lengths).first == 2)
        #expect(p.function(at: armFn)?.blocks.flatMap(\.lengths).allSatisfy { $0 == 4 } == true)

        let d = Decompiler(program: p)
        let armOut = try d.decompile(armFn)
        #expect(armOut.text.contains("thumb_fn("), "\(armOut.text)")
        #expect(armOut.text.contains("ext_fn("), "\(armOut.text)")
        let thumbOut = try d.decompile(thumbFn)
        #expect(thumbOut.text.contains("arm_leaf("), "\(thumbOut.text)")
        #expect(thumbOut.text.contains("+ 1"), "\(thumbOut.text)")
        let leafOut = try d.decompile(armLeaf)
        #expect(leafOut.text.contains("0x2a") || leafOut.text.contains("42"), "\(leafOut.text)")
        let hiddenOut = try d.decompile(hidden)
        #expect(hiddenOut.text.contains("return 7"), "\(hiddenOut.text)")
    }

    /// A linked ARM executable with mapping symbols: the Thumb function decodes as Thumb while
    /// the rest of the image (ARM default language) decodes as ARM.
    @Test func armExecutableMixesModes() throws {
        let img = try ELFFixture.armExecutable().load("exec-arm-mixed")
        #expect(img.languageID == "ARM:LE:32:v8:default")
        let thumb = try #require(img.symbols.first { $0.name == "thumb_fn" }).address
        let main = try #require(img.symbols.first { $0.name == "main" }).address
        #expect(img.processorContext.value("TMode", at: thumb) == 1)
        #expect(img.processorContext.value("TMode", at: main) == 0)
        let p = Self.analysed(img)
        try p.engines.withEngine { e in
            #expect(e.decode(at: thumb)?.length == 2)
            #expect(e.decode(at: thumb)?.mnemonic.lowercased() == "movs")
            #expect(e.decode(at: main)?.length == 4)
        }
        let out = try Decompiler(program: p).decompile(thumb)
        #expect(out.text.contains("0x2a") || out.text.contains("42"), "\(out.text)")
        #expect(try Decompiler(program: p).decompile(main).text.contains("puts("))
    }

    /// Real objects from clang's integrated assembler (cross-compiled; no linker needed), when
    /// clang can target ELF on this machine.
    @Test(.enabled(if: ELFTests.clangELF)) func clangObjects() throws {
        let src = """
        extern int ext_fn(int);
        extern int ext_var;
        int counter = 3;
        static int helper(int x) { return x * 2 + counter; }
        int compute(int a) { return helper(a) + ext_fn(a) + ext_var; }
        __attribute__((target("thumb"))) int thumb_add(int a) { return ext_fn(a) + 1; }
        __attribute__((target("arm"))) int arm_add(int a) { return thumb_add(a) + 2; }
        """
        for (triple, extra) in [("x86_64-unknown-linux-gnu", [String]()), ("aarch64-unknown-linux-gnu", []),
                                ("i386-unknown-linux-gnu", ["-fno-pic"]), ("armv7a-unknown-linux-gnueabihf", ["-fno-pic"])] {
            var source = src
            if !triple.hasPrefix("arm") { source = source.components(separatedBy: "\n").filter { !$0.contains("__attribute__") }.joined(separator: "\n") }
            let obj = try Self.clangObject(source, name: "clang-\(triple)", args: ["-target", triple, "-O1"] + extra)
            let img = try Loader.load(url: obj)
            #expect(img.fileType == "ELF relocatable object")
            let p = Self.analysed(img)
            let compute = try #require(p.resolve("compute"), "\(triple)")
            let out = try Decompiler(program: p).decompile(compute)
            #expect(out.text.contains("ext_fn("), "\(triple): \(out.text)")
            if triple.hasPrefix("arm") {
                let thumbAdd = try #require(p.resolve("thumb_add"))
                let armAdd = try #require(p.resolve("arm_add"))
                #expect(img.processorContext.value("TMode", at: thumbAdd) == 1)
                #expect(img.processorContext.value("TMode", at: armAdd) == 0)
                let a = try Decompiler(program: p).decompile(armAdd)
                #expect(a.text.contains("thumb_add("), "\(a.text)")
                let t = try Decompiler(program: p).decompile(thumbAdd)
                #expect(t.text.contains("ext_fn("), "\(t.text)")
            }
        }
    }

    static let clangELF: Bool = {
        (try? clangObject("int f(void) { return 1; }", name: "probe", args: ["-target", "x86_64-unknown-linux-gnu"])) != nil
    }()

    static func clangObject(_ source: String, name: String, args: [String]) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-elf-clang-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let c = dir.appendingPathComponent(name + ".c"), o = dir.appendingPathComponent(name + ".o")
        try source.write(to: c, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang"] + args + ["-c", c.path, "-o", o.path]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.engine("clang failed for \(name)") }
        return o
    }

    /// Real gcc-built binaries from Go's debug/elf test data, when present on this machine.
    @Test(.enabled(if: ELFTests.goTestData != nil)) func realGCCBinaries() throws {
        let dir = try #require(Self.goTestData)
        let exe = try Loader.load(url: dir.appendingPathComponent("gcc-amd64-linux-exec"))
        #expect(exe.fileType == "ELF executable")
        #expect(exe.imports.contains { ELFSymbolVersion.baseName($0.name) == "puts" && $0.site == .stub })
        let p = Self.analysed(exe)
        let out = try Decompiler(program: p).decompile(try #require(p.resolve("main")))
        #expect(out.text.contains("puts(\"hello, world\")"), "\(out.text)")
        let bsd = try Loader.load(url: dir.appendingPathComponent("gcc-386-freebsd-exec"))
        #expect(bsd.platform == "FreeBSD" && bsd.architecture == .x86)
        #expect(bsd.imports.contains { $0.name == "printf" && $0.site == .stub })
    }

    static let goTestData: URL? = {
        let home = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("go/pkg/mod/golang.org")
        guard let items = try? FileManager.default.contentsOfDirectory(atPath: home.path) else { return nil }
        for t in items.sorted().reversed() where t.hasPrefix("toolchain@") {
            let d = home.appendingPathComponent(t).appendingPathComponent("src/debug/elf/testdata")
            if FileManager.default.fileExists(atPath: d.appendingPathComponent("gcc-amd64-linux-exec").path) { return d }
        }
        return nil
    }()
}

struct SplitMix {
    var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9e37_79b9_7f4a_7c15
        var z = state
        z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
        z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
        return z ^ (z >> 31)
    }
}
