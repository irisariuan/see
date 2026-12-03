import SeeCore
import Foundation

// Dynamic section, symbol tables, symbol versions, relocations and PLT stubs for the ELF loader.

struct DynamicInfo {
    var needed: [String] = []
    var soname: String?
    var flags1: UInt64 = 0
    var values: [Int64: UInt64] = [:]
    var initArray: (UInt64, UInt64)?
    var finiArray: (UInt64, UInt64)?
    var preinitArray: (UInt64, UInt64)?
    /// Version index (from .gnu.version_r) → library file name.
    var versionLibrary: [UInt16: String] = [:]
    /// Version index → version name: needed versions (.gnu.version_r, `GLIBC_2.14`) and
    /// defined versions (.gnu.version_d).
    var versionName: [UInt16: String] = [:]
    var isPresent = false

    subscript(tag tag: Int64) -> UInt64? { values[tag] }
}

/// One entry of .dynsym/.symtab.
struct RawSymbol {
    var name: String
    var value: UInt64
    var size: UInt64
    var info: UInt8
    var other: UInt8
    var shndx: UInt16
    var type: UInt8 { info & 0xf }
    var binding: UInt8 { info >> 4 }
    var isDefined: Bool { shndx != 0 }
}

struct SymbolContext {
    /// .dynsym by index (relocations refer to it).
    var dynsym: [RawSymbol] = []
    /// Names users see for .dynsym entries: undefined symbols carry their needed version
    /// (`memcpy@GLIBC_2.14`), defined hidden (non-default) versions `name@VERS`.
    var dynsymNames: [String] = []
    /// .gnu.version entries parallel to `dynsym`.
    var versym: [UInt16] = []
    /// Section-header relocation tables refer to their own symbol table (sh_link).
    var tables: [Int: [RawSymbol]] = [:]
}

/// Collects import names (shared by stubs, pointer slots and bind fixups).
struct ImportBuilder {
    var names: [String] = []
    var index: [String: Int] = [:]
    var refs: [ImportRef] = []
    /// Link-time GOT slot → import index (undefined symbols only).
    var slots: [UInt64: Int] = [:]
    var versionIndex: [String: UInt16] = [:]
    var copied: [(UInt64, String, UInt64)] = []
    /// TLS GOT slots (link-time address, symbol name or "", relocation kind).
    var tls: [(UInt64, String, ELFParser.RelocationKind)] = []

    mutating func intern(_ name: String) -> Int {
        if let i = index[name] { return i }
        names.append(name)
        index[name] = names.count - 1
        return names.count - 1
    }

    func library(for name: String, dyn: DynamicInfo) -> String? {
        if let v = versionIndex[name], let lib = dyn.versionLibrary[v] { return lib }
        return dyn.needed.count == 1 ? dyn.needed[0] : nil
    }
}

extension ELFParser {
    static let DT_NEEDED: Int64 = 1, DT_PLTRELSZ: Int64 = 2, DT_PLTGOT: Int64 = 3, DT_HASH: Int64 = 4, DT_STRTAB: Int64 = 5
    static let DT_SYMTAB: Int64 = 6, DT_RELA: Int64 = 7, DT_RELASZ: Int64 = 8, DT_RELAENT: Int64 = 9, DT_STRSZ: Int64 = 10
    static let DT_SYMENT: Int64 = 11, DT_INIT: Int64 = 12, DT_FINI: Int64 = 13, DT_SONAME: Int64 = 14, DT_REL: Int64 = 17
    static let DT_RELSZ: Int64 = 18, DT_RELENT: Int64 = 19, DT_PLTREL: Int64 = 20, DT_JMPREL: Int64 = 23
    static let DT_INIT_ARRAY: Int64 = 25, DT_FINI_ARRAY: Int64 = 26, DT_INIT_ARRAYSZ: Int64 = 27, DT_FINI_ARRAYSZ: Int64 = 28
    static let DT_PREINIT_ARRAY: Int64 = 32, DT_PREINIT_ARRAYSZ: Int64 = 33, DT_RELRSZ: Int64 = 35, DT_RELR: Int64 = 36
    static let DT_GNU_HASH: Int64 = 0x6fff_fef5, DT_VERSYM: Int64 = 0x6fff_fff0, DT_FLAGS_1: Int64 = 0x6fff_fffb
    static let DT_VERNEED: Int64 = 0x6fff_fffe, DT_VERNEEDNUM: Int64 = 0x6fff_ffff
    static let DT_VERDEF: Int64 = 0x6fff_fffc, DT_VERDEFNUM: Int64 = 0x6fff_fffd
    static let DT_ANDROID_REL: Int64 = 0x6000_000f, DT_ANDROID_RELSZ: Int64 = 0x6000_0010
    static let DT_ANDROID_RELA: Int64 = 0x6000_0011, DT_ANDROID_RELASZ: Int64 = 0x6000_0012
    static let DT_ANDROID_RELR: Int64 = 0x6fff_e000, DT_ANDROID_RELRSZ: Int64 = 0x6fff_e001, DT_ANDROID_RELRENT: Int64 = 0x6fff_e003

    // MARK: Dynamic section

    func parseDynamic() -> DynamicInfo {
        var info = DynamicInfo()
        var range: (Int, Int)?
        if let p = phdrs.first(where: { $0.type == Self.PT_DYNAMIC }), f.contains(p.offset, p.filesz), p.filesz > 0 {
            range = (Int(p.offset), Int(p.filesz))
        } else if let s = shdrs.first(where: { $0.type == Self.SHT_DYNAMIC }), f.contains(s.offset, s.size) {
            range = (Int(s.offset), Int(s.size))
        }
        guard let (start, size) = range else { return info }
        info.isPresent = true
        let esz = f.wordSize * 2
        var neededOffsets: [UInt64] = []
        var o = start
        while o + esz <= start + size {
            let tag = f.sword(o), val = f.word(o + f.wordSize)
            o += esz
            if tag == 0 { break }
            if tag == Self.DT_NEEDED { neededOffsets.append(val); continue }
            info.values[tag] = val
        }
        info.flags1 = info[tag: Self.DT_FLAGS_1] ?? 0
        if let a = info[tag: Self.DT_INIT_ARRAY], let n = info[tag: Self.DT_INIT_ARRAYSZ] { info.initArray = (a, n) }
        if let a = info[tag: Self.DT_FINI_ARRAY], let n = info[tag: Self.DT_FINI_ARRAYSZ] { info.finiArray = (a, n) }
        if let a = info[tag: Self.DT_PREINIT_ARRAY], let n = info[tag: Self.DT_PREINIT_ARRAYSZ] { info.preinitArray = (a, n) }

        // Strings come from DT_STRTAB (a link-time address).
        let strtab = dynamicStringTable(info)
        func str(_ off: UInt64) -> String? {
            guard let (base, size) = strtab, off < size else { return nil }
            return f.cString(base + Int(off), limit: Int(min(size - off, 4096)))
        }
        info.needed = neededOffsets.map { str($0) ?? "?" }
        info.soname = info[tag: Self.DT_SONAME].flatMap(str)

        // Symbol versions needed: version index → library.
        if let vn = info[tag: Self.DT_VERNEED], let count = info[tag: Self.DT_VERNEEDNUM], var o = offset(of: vn, 16) {
            for _ in 0..<Int(min(count, 4096)) {
                let cnt = Int(f.u16(o + 2)), file = f.u32(o + 4), aux = Int(f.u32(o + 8)), next = Int(f.u32(o + 12))
                let lib = str(UInt64(file))
                var a = o + aux
                for _ in 0..<min(cnt, 4096) {
                    guard f.contains(UInt64(a), 16) else { break }
                    let other = f.u16(a + 6), vname = f.u32(a + 8), anext = Int(f.u32(a + 12))
                    if let lib { info.versionLibrary[other & 0x7fff] = lib }
                    if let n = str(UInt64(vname)), !n.isEmpty { info.versionName[other & 0x7fff] = n }
                    if anext == 0 { break }
                    a += anext
                }
                if next == 0 { break }
                o += next
                guard f.contains(UInt64(o), 16) else { break }
            }
        }
        // Versions defined by this object: index → name (first Verdaux; the base version, flag
        // VER_FLG_BASE, names the file itself and is never attached to symbols).
        if let vd = info[tag: Self.DT_VERDEF], let count = info[tag: Self.DT_VERDEFNUM], var o = offset(of: vd, 20) {
            for _ in 0..<Int(min(count, 4096)) {
                let flags = f.u16(o + 2), ndx = f.u16(o + 4), cnt = f.u16(o + 6), aux = Int(f.u32(o + 12)), next = Int(f.u32(o + 16))
                if cnt > 0, flags & 1 == 0, f.contains(UInt64(o + aux), 8), let n = str(UInt64(f.u32(o + aux))), !n.isEmpty {
                    info.versionName[ndx & 0x7fff] = info.versionName[ndx & 0x7fff] ?? n
                }
                if next == 0 { break }
                o += next
                guard f.contains(UInt64(o), 20) else { break }
            }
        }
        return info
    }

    func dynamicStringTable(_ info: DynamicInfo) -> (Int, UInt64)? {
        if let s = info[tag: Self.DT_STRTAB], let o = offset(of: s) {
            let size = info[tag: Self.DT_STRSZ] ?? UInt64(f.buf.count - o)
            return (o, min(size, UInt64(f.buf.count - o)))
        }
        if let d = shdrs.first(where: { $0.type == Self.SHT_DYNSYM }), Int(d.link) < shdrs.count {
            let s = shdrs[Int(d.link)]
            if f.contains(s.offset, s.size) { return (Int(s.offset), s.size) }
        }
        return nil
    }

    // MARK: Symbols

    func readSymbols(offset off: Int, count: Int, entsize: Int, strOff: Int, strSize: UInt64) -> [RawSymbol] {
        let esz = f.is64 ? 24 : 16
        guard count > 0, entsize >= esz, entsize <= 4096, count <= f.buf.count, f.contains(UInt64(off), UInt64(count) * UInt64(entsize)) else { return [] }
        var out: [RawSymbol] = []
        out.reserveCapacity(count)
        for i in 0..<count {
            let o = off + i * entsize
            let nameOff = UInt64(f.u32(o))
            let name = nameOff > 0 && nameOff < strSize ? (f.cString(strOff + Int(nameOff), limit: Int(min(strSize - nameOff, 4096))) ?? "") : ""
            if f.is64 {
                out.append(RawSymbol(name: name, value: f.u64(o + 8), size: f.u64(o + 16), info: f.u8(o + 4), other: f.u8(o + 5), shndx: f.u16(o + 6)))
            } else {
                out.append(RawSymbol(name: name, value: UInt64(f.u32(o + 4)), size: UInt64(f.u32(o + 8)), info: f.u8(o + 12),
                                     other: f.u8(o + 13), shndx: f.u16(o + 14)))
            }
        }
        return out
    }

    func readSymbolSection(_ s: ELFFile.SectionHeader) -> [RawSymbol] {
        guard Int(s.link) < shdrs.count, s.entsize > 0, s.entsize <= 4096, f.contains(s.offset, s.size) else { return [] }
        let str = shdrs[Int(s.link)]
        guard f.contains(str.offset, str.size) else { return [] }
        return readSymbols(offset: Int(s.offset), count: Int(s.size / s.entsize), entsize: Int(s.entsize),
                           strOff: Int(str.offset), strSize: str.size)
    }

    /// Number of .dynsym entries when only the dynamic section describes them.
    func dynamicSymbolCount(_ info: DynamicInfo) -> Int {
        if let h = info[tag: Self.DT_HASH], let o = offset(of: h, 8) { return Int(min(f.u32(o + 4), 1 << 24)) }
        if let h = info[tag: Self.DT_GNU_HASH], let o = offset(of: h, 16) {
            let nbuckets = Int(f.u32(o)), symoffset = Int(f.u32(o + 4)), bloomSize = Int(f.u32(o + 8))
            let buckets = o + 16 + bloomSize * f.wordSize
            guard nbuckets < 1 << 24, bloomSize < 1 << 24, f.contains(UInt64(buckets), UInt64(nbuckets) * 4) else { return 0 }
            var maxSym = 0
            for i in 0..<nbuckets { maxSym = max(maxSym, Int(f.u32(buckets + i * 4))) }
            guard maxSym >= symoffset else { return symoffset }
            let chain = buckets + nbuckets * 4
            var idx = maxSym
            while idx < 1 << 24, f.contains(UInt64(chain + (idx - symoffset) * 4), 4), f.u32(chain + (idx - symoffset) * 4) & 1 == 0 { idx += 1 }
            return idx + 1
        }
        return 0
    }

    func symbolAddress(_ s: RawSymbol) -> UInt64? {
        if s.shndx == 0xfff2, f.type == Self.ET_REL { return objectLayout?.commonAddress[s.name] } // COMMON block of an object
        guard s.isDefined, s.shndx != 0xfff2 else { return nil } // undefined / SHN_COMMON
        if s.shndx == 0xfff1 { return nil } // SHN_ABS: not an address in the image
        var v = s.value
        if f.type == Self.ET_REL {
            guard let base = relocatableAddress[Int(s.shndx)] else { return nil }
            v = base &+ v
        } else {
            v = v &+ slide
        }
        if arch == .arm, s.type == 2 || s.type == 10 { v &= ~1 } // Thumb bit
        return v
    }

    static func isARMMappingSymbol(_ n: String) -> Bool {
        guard n.hasPrefix("$"), n.count >= 2 else { return false }
        let c = n[n.index(after: n.startIndex)]
        return (c == "a" || c == "t" || c == "d" || c == "x") && (n.count == 2 || n.dropFirst(2).hasPrefix("."))
    }

    mutating func buildSymbols(dyn: DynamicInfo, ctx: inout SymbolContext) -> [ImageSymbol] {
        // Dynamic symbols (section header if present, else via DT_SYMTAB + hash table).
        if let d = shdrs.first(where: { $0.type == Self.SHT_DYNSYM }) {
            ctx.dynsym = readSymbolSection(d)
            ctx.tables[d.index] = ctx.dynsym
        } else if let st = dyn[tag: Self.DT_SYMTAB], let o = offset(of: st), let (strOff, strSize) = dynamicStringTable(dyn) {
            let esz = Int(min(dyn[tag: Self.DT_SYMENT] ?? UInt64(f.is64 ? 24 : 16), 4096))
            var count = dynamicSymbolCount(dyn)
            if count == 0 { count = min((f.buf.count - o) / max(esz, 1), 1 << 16) } // bounded guess
            ctx.dynsym = readSymbols(offset: o, count: min(count, (f.buf.count - o) / max(esz, 1)), entsize: esz, strOff: strOff, strSize: strSize)
        }
        if let vs = dyn[tag: Self.DT_VERSYM], let o = offset(of: vs, UInt64(ctx.dynsym.count * 2)) {
            ctx.versym = (0..<ctx.dynsym.count).map { f.u16(o + $0 * 2) }
        } else if let vs = shdrs.first(where: { $0.type == 0x6fff_ffff }), f.contains(vs.offset, UInt64(ctx.dynsym.count * 2)) {
            ctx.versym = (0..<ctx.dynsym.count).map { f.u16(Int(vs.offset) + $0 * 2) } // SHT_GNU_versym
        }
        ctx.dynsymNames = ctx.dynsym.enumerated().map { i, s in
            Self.versionedName(s, versym: i < ctx.versym.count ? ctx.versym[i] : nil, names: dyn.versionName)
        }

        var out: [ImageSymbol] = []
        struct Key: Hashable { var name: String; var addr: UInt64 }
        var seen = Set<Key>()
        func add(_ s0: RawSymbol, dynamic: Bool, name: String? = nil) {
            var s = s0
            if let name { s.name = name }
            let t = s.type
            guard !s.name.isEmpty, t != 3, t != 4 else { return } // STT_SECTION, STT_FILE
            guard let addr = symbolAddress(s) else { return }
            if arch == .arm || arch == .arm64, Self.isARMMappingSymbol(s.name) { return }
            guard seen.insert(Key(name: s.name, addr: addr)).inserted else { return }
            if arch == .arm, t == 2 { if s.value & 1 != 0 { thumbVotes += 1 } else { armVotes += 1 } }
            let kind: ImageSymbol.Kind
            switch t {
            case 2, 10: kind = .function // STT_FUNC, STT_GNU_IFUNC
            case 1, 5, 6: kind = .data   // STT_OBJECT, STT_COMMON, STT_TLS
            default:
                let sec = Int(s.shndx) < shdrs.count ? shdrs[Int(s.shndx)] : nil
                kind = sec?.isExec == true ? .function : .unknown
            }
            let bind = s.binding, vis = s.other & 3
            let exported = (bind == 1 || bind == 2 || bind == 10) && (vis == 0 || vis == 3)
            out.append(ImageSymbol(name: s.name, address: addr, kind: kind, isExported: exported, size: s.size > 0 ? s.size : nil))
        }
        for s in shdrs where s.type == Self.SHT_SYMTAB {
            let syms = readSymbolSection(s)
            ctx.tables[s.index] = syms
            out.reserveCapacity(out.count + syms.count)
            for sym in syms { add(sym, dynamic: false) }
        }
        for (i, sym) in ctx.dynsym.enumerated() { add(sym, dynamic: true, name: i < ctx.dynsymNames.count ? ctx.dynsymNames[i] : nil) }
        return out
    }

    /// The name a user sees for a dynamic symbol (as `nm -D` and IDA print it): an undefined
    /// symbol with a needed version is `name@VERSION`; a defined symbol of a hidden
    /// (non-default) version is `name@VERSION`; default versions and unversioned symbols keep
    /// the plain name. `@` suffixes are stripped again where names are matched against known
    /// APIs (type libraries, no-return lists, emulator hooks: `ELFSymbolVersion.baseName`).
    static func versionedName(_ s: RawSymbol, versym: UInt16?, names: [UInt16: String]) -> String {
        guard !s.name.isEmpty, !s.name.contains("@"), let v = versym else { return s.name }
        let idx = v & 0x7fff
        guard idx >= 2, let ver = names[idx] else { return s.name }
        if !s.isDefined { return s.name + "@" + ver }
        return v & 0x8000 != 0 ? s.name + "@" + ver : s.name
    }

    // MARK: Relocations

    enum RelocationKind { case none, relative, irelative, glob, jump, abs, copy, tlsModule, tlsOffset, tlsTPOffset, tlsDesc }

    func relocationKind(_ t: UInt32) -> RelocationKind {
        switch arch {
        case .x86_64:
            switch t {
            case 1: .abs; case 5: .copy; case 6: .glob; case 7: .jump; case 8: .relative; case 37: .irelative
            case 16: .tlsModule; case 17: .tlsOffset; case 18: .tlsTPOffset; case 36: .tlsDesc
            default: .none
            }
        case .x86:
            switch t {
            case 1: .abs; case 5: .copy; case 6: .glob; case 7: .jump; case 8: .relative; case 42: .irelative
            case 35: .tlsModule; case 36: .tlsOffset; case 14, 37: .tlsTPOffset; case 41: .tlsDesc
            default: .none
            }
        case .arm64, .arm64e:
            switch t {
            case 257: .abs; case 1024: .copy; case 1025: .glob; case 1026: .jump; case 1027: .relative; case 1032: .irelative
            case 1028: .tlsModule; case 1029: .tlsOffset; case 1030: .tlsTPOffset; case 1031: .tlsDesc
            default: .none
            }
        case .arm:
            switch t {
            case 2: .abs; case 20: .copy; case 21: .glob; case 22: .jump; case 23: .relative; case 160: .irelative
            case 17: .tlsModule; case 18: .tlsOffset; case 19: .tlsTPOffset; case 13: .tlsDesc
            default: .none
            }
        default: .none
        }
    }

    struct RelocationTable {
        var offset: Int; var size: Int; var rela: Bool; var relr: Bool; var entsize: Int; var symtab: Int?
        /// Android packed relocations (`APS2`, DT_ANDROID_REL[A]): `offset`/`size` cover the stream.
        var packed = false
    }

    func relocationTables(dyn: DynamicInfo) -> [RelocationTable] {
        let ws = f.wordSize
        var out: [RelocationTable] = []
        func add(_ addrTag: Int64, _ sizeTag: Int64, rela: Bool, relr: Bool = false, entTag: Int64? = nil) {
            guard let a = dyn[tag: addrTag], let n = dyn[tag: sizeTag], n > 0, let o = offset(of: a, n) else { return }
            let defaultEnt = relr ? ws : rela ? ws * 3 : ws * 2
            let ent = entTag.flatMap { dyn[tag: $0] }.map { Int(min($0, 4096)) } ?? defaultEnt
            out.append(RelocationTable(offset: o, size: Int(n), rela: rela, relr: relr, entsize: max(ent, defaultEnt), symtab: nil))
        }
        add(Self.DT_RELA, Self.DT_RELASZ, rela: true, entTag: Self.DT_RELAENT)
        add(Self.DT_REL, Self.DT_RELSZ, rela: false, entTag: Self.DT_RELENT)
        add(Self.DT_JMPREL, Self.DT_PLTRELSZ, rela: (dyn[tag: Self.DT_PLTREL] ?? 7) == 7)
        add(Self.DT_RELR, Self.DT_RELRSZ, rela: false, relr: true)
        if dyn[tag: Self.DT_RELR] == nil { add(Self.DT_ANDROID_RELR, Self.DT_ANDROID_RELRSZ, rela: false, relr: true, entTag: Self.DT_ANDROID_RELRENT) }
        for (tag, sizeTag, rela) in [(Self.DT_ANDROID_RELA, Self.DT_ANDROID_RELASZ, true), (Self.DT_ANDROID_REL, Self.DT_ANDROID_RELSZ, false)] {
            if let a = dyn[tag: tag], let n = dyn[tag: sizeTag], n >= 4, let o = offset(of: a, n) {
                out.append(RelocationTable(offset: o, size: Int(n), rela: rela, relr: false, entsize: 1, symtab: nil, packed: true))
            }
        }
        if !out.isEmpty || f.type == Self.ET_REL { return out }
        // No dynamic tables (static executables keep IRELATIVE relocations in .rela.plt).
        for s in shdrs where s.isAlloc && (s.type == Self.SHT_RELA || s.type == Self.SHT_REL || s.type == Self.SHT_RELR || s.type == Self.SHT_ANDROID_RELR
                                            || s.type == Self.SHT_ANDROID_REL || s.type == Self.SHT_ANDROID_RELA) {
            guard f.contains(s.offset, s.size), s.size > 0 else { continue }
            if s.type == Self.SHT_ANDROID_REL || s.type == Self.SHT_ANDROID_RELA {
                out.append(RelocationTable(offset: Int(s.offset), size: Int(s.size), rela: s.type == Self.SHT_ANDROID_RELA, relr: false,
                                           entsize: 1, symtab: s.link > 0 ? Int(s.link) : nil, packed: true))
                continue
            }
            let rela = s.type == Self.SHT_RELA, relr = s.type == Self.SHT_RELR || s.type == Self.SHT_ANDROID_RELR
            let defaultEnt = relr ? ws : rela ? ws * 3 : ws * 2
            out.append(RelocationTable(offset: Int(s.offset), size: Int(s.size), rela: rela, relr: relr,
                                       entsize: max(Int(min(s.entsize, 4096)), defaultEnt), symtab: s.link > 0 ? Int(s.link) : nil))
        }
        return out
    }

    func applyRelocations(dyn: DynamicInfo, ctx: SymbolContext, imports: inout ImportBuilder) -> [Address: Fixup] {
        var fixups: [Address: Fixup] = [:]
        let tables = relocationTables(dyn: dyn)
        fixups.reserveCapacity(tables.reduce(0) { $0 + $1.size / max(1, $1.entsize) })
        let ws = UInt64(f.wordSize)
        for t in tables {
            if t.relr {
                // SHT_RELR: even entries are addresses, odd entries bitmaps of following words.
                var next: UInt64 = 0
                let count = t.size / t.entsize
                for i in 0..<count {
                    let e = f.word(t.offset + i * t.entsize)
                    if e & 1 == 0 {
                        rebaseInPlace(at: e, fixups: &fixups)
                        next = e &+ ws
                    } else {
                        var bits = e >> 1, a = next
                        while bits != 0 {
                            if bits & 1 != 0 { rebaseInPlace(at: a, fixups: &fixups) }
                            bits >>= 1
                            a &+= ws
                        }
                        next &+= ws * (ws * 8 - 1)
                    }
                }
                continue
            }
            let syms = t.symtab.flatMap { ctx.tables[$0] } ?? ctx.dynsym
            func name(_ i: Int) -> String {
                t.symtab == nil && i < ctx.dynsymNames.count ? ctx.dynsymNames[i] : syms[i].name
            }
            var entries: [(UInt64, UInt64, Int64)] = []
            if t.packed {
                entries = Self.unpackAndroidRelocations(f, offset: t.offset, size: t.size, rela: t.rela)
            } else {
                let count = t.size / t.entsize
                entries.reserveCapacity(count)
                for i in 0..<count {
                    let o = t.offset + i * t.entsize
                    entries.append((f.word(o), f.word(o + f.wordSize), t.rela ? f.sword(o + 2 * f.wordSize) : 0))
                }
            }
            for (where_, info, addend) in entries {
                let type = f.is64 ? UInt32(truncatingIfNeeded: info) : UInt32(info & 0xff)
                let symIndex = f.is64 ? Int(info >> 32) : Int(info >> 8)
                let kind = relocationKind(type)
                if kind == .none { continue }
                let slotAddr = where_ &+ slide
                switch kind {
                case .none: break
                case .tlsModule, .tlsOffset, .tlsTPOffset, .tlsDesc:
                    // TLS GOT slots hold a module id or an offset into a TLS block, not an
                    // address: named (`errno@tpoff`), never rebased or bound.
                    let n = symIndex > 0 && symIndex < syms.count ? name(symIndex) : ""
                    imports.tls.append((where_, n, kind))
                case .relative, .irelative:
                    let a = t.rela ? UInt64(bitPattern: addend) : (readWord(at: where_) ?? 0)
                    fixups[slotAddr] = .rebase(target: a &+ slide)
                case .glob, .jump, .abs, .copy:
                    guard symIndex > 0, symIndex < syms.count else {
                        if kind == .abs {
                            let a = t.rela ? UInt64(bitPattern: addend) : (readWord(at: where_) ?? 0)
                            fixups[slotAddr] = .rebase(target: a)
                        }
                        continue
                    }
                    var s = syms[symIndex]
                    s.name = name(symIndex)
                    if kind == .copy {
                        if !s.name.isEmpty { imports.copied.append((where_, s.name, s.size)) }
                        continue
                    }
                    // REL tables keep the addend in place for absolute relocations only.
                    let a: Int64 = t.rela ? addend : (kind == .abs ? Int64(bitPattern: readWord(at: where_) ?? 0) : 0)
                    if s.isDefined, s.shndx != 0xfff1 || s.value != 0 {
                        let base = s.shndx == 0xfff1 ? s.value : s.value &+ slide
                        fixups[slotAddr] = .rebase(target: base &+ UInt64(bitPattern: a))
                    } else if !s.name.isEmpty {
                        let idx = imports.intern(s.name)
                        if t.symtab == nil, symIndex < ctx.versym.count { imports.versionIndex[s.name] = ctx.versym[symIndex] & 0x7fff }
                        fixups[slotAddr] = .bind(importIndex: idx, addend: a)
                        if kind == .glob || kind == .jump {
                            if imports.slots[where_] == nil {
                                imports.slots[where_] = idx
                                imports.refs.append(ImportRef(name: s.name, library: nil, address: where_, site: .pointer))
                            }
                        }
                    }
                }
            }
        }
        return fixups
    }

    /// Decodes an Android packed relocation stream (`APS2` + SLEB128 groups, as bionic's
    /// `packed_reloc_iterator` reads it) into (r_offset, r_info, r_addend) entries.
    static func unpackAndroidRelocations(_ f: ELFFile, offset: Int, size: Int, rela: Bool) -> [(UInt64, UInt64, Int64)] {
        guard size >= 4, f.u8(offset) == 0x41, f.u8(offset + 1) == 0x50, f.u8(offset + 2) == 0x53, f.u8(offset + 3) == 0x32 else { return [] }
        var p = offset + 4
        let end = offset + size
        var bad = false
        func sleb() -> Int64 {
            var result: Int64 = 0, shift: Int64 = 0, byte: UInt8 = 0
            repeat {
                guard p < end, shift < 64 else { bad = true; return 0 }
                byte = f.u8(p); p += 1
                result |= Int64(byte & 0x7f) << shift
                shift += 7
            } while byte & 0x80 != 0
            if shift < 64, byte & 0x40 != 0 { result |= -(Int64(1) << shift) }
            return result
        }
        let wordMask: UInt64 = f.is64 ? .max : 0xffff_ffff
        let count = sleb()
        var rOffset = UInt64(bitPattern: sleb()) & wordMask
        guard !bad, count > 0 else { return [] }
        var out: [(UInt64, UInt64, Int64)] = []
        out.reserveCapacity(Int(min(count, 1 << 22)))
        var info: UInt64 = 0, addend: Int64 = 0
        while out.count < Int(min(count, 1 << 24)), !bad {
            let groupSize = sleb(), flags = sleb()
            guard !bad, groupSize > 0, groupSize <= count else { break }
            let byInfo = flags & 1 != 0, byOffset = flags & 2 != 0, byAddend = flags & 4 != 0, hasAddend = flags & 8 != 0
            var groupDelta: Int64 = 0
            if byOffset { groupDelta = sleb() }
            if byInfo { info = UInt64(bitPattern: sleb()) & wordMask }
            if hasAddend && byAddend { addend &+= sleb() } else if !hasAddend { addend = 0 }
            for _ in 0..<groupSize {
                rOffset = (rOffset &+ UInt64(bitPattern: byOffset ? groupDelta : sleb())) & wordMask
                if !byInfo { info = UInt64(bitPattern: sleb()) & wordMask }
                if hasAddend && !byAddend { addend &+= sleb() }
                guard !bad else { break }
                out.append((rOffset, info, rela ? (f.is64 ? addend : Int64(Int32(truncatingIfNeeded: addend))) : 0))
                if out.count >= Int(min(count, 1 << 24)) { break }
            }
        }
        return out
    }

    private func rebaseInPlace(at va: UInt64, fixups: inout [Address: Fixup]) {
        guard let v = readWord(at: va) else { return }
        fixups[va &+ slide] = .rebase(target: v &+ slide)
    }

    // MARK: PLT stubs

    /// Name PLT stubs by decoding each entry's GOT slot. Without section headers the PLT is found
    /// from the lazy-binding values its GOT slots initially hold.
    func resolvePLT(sections: [Section], dyn: DynamicInfo, imports: inout ImportBuilder) {
        guard !imports.slots.isEmpty else { return }
        let gotBase = dyn[tag: Self.DT_PLTGOT]
        var found: [(UInt64, UInt64)] = []
        let stubSections = shdrs.filter { $0.isAlloc && $0.isExec && sectionKind($0) == .symbolStubs }
        for s in stubSections {
            let va = f.type == Self.ET_REL ? (relocatableAddress[s.index] ?? 0) : s.addr
            guard let o = offset(of: va, s.size) else { continue }
            found += scanPLT(UnsafeRawBufferPointer(rebasing: f.buf[o..<(o + Int(s.size))]), base: va, gotBase: gotBase, slots: imports.slots)
        }
        if stubSections.isEmpty {
            // Lazy GOT values point into the PLT (x86: stub+6; ARM/AArch64: PLT0).
            let initial = imports.slots.keys.compactMap { readWord(at: $0) }.filter { $0 != 0 && isExecutable($0) }
            if let low = initial.min() {
                let start = low > 64 ? low - 64 : 0
                let span = UInt64(96 + 48 * min(imports.slots.count + 1, 1 << 20))
                if let l = loads.first(where: { low >= $0.vaddr && low - $0.vaddr < $0.filesz }) {
                    let lo = max(start, l.vaddr), hi = min(low.addingReportingOverflow(span).overflow ? .max : low + span, l.vaddr &+ l.filesz)
                    if hi > lo, let o = offset(of: lo, hi - lo) {
                        found += scanPLT(UnsafeRawBufferPointer(rebasing: f.buf[o..<(o + Int(hi - lo))]), base: lo, gotBase: gotBase, slots: imports.slots)
                    }
                }
            }
            if found.isEmpty {
                // Last resort: scan executable segments (bounded).
                var budget = 64 << 20
                for l in loads where l.flags & 1 != 0 && l.filesz > 0 && Int(l.filesz) <= budget {
                    budget -= Int(l.filesz)
                    guard let o = offset(of: l.vaddr, l.filesz) else { continue }
                    found += scanPLT(UnsafeRawBufferPointer(rebasing: f.buf[o..<(o + Int(l.filesz))]), base: l.vaddr, gotBase: gotBase, slots: imports.slots)
                }
            }
        }
        var seen = Set<UInt64>()
        for (stub, slot) in found where seen.insert(stub).inserted {
            guard let idx = imports.slots[slot] else { continue }
            imports.refs.append(ImportRef(name: imports.names[idx], library: nil, address: stub, site: .stub))
        }
    }

    /// Find PLT entries in `b` (link-time address `base`) whose GOT slot is a known import slot.
    /// Returns (entry start, slot) pairs.
    func scanPLT(_ b: UnsafeRawBufferPointer, base: UInt64, gotBase: UInt64?, slots: [UInt64: Int]) -> [(UInt64, UInt64)] {
        var out: [(UInt64, UInt64)] = []
        let n = b.count
        @inline(__always) func le32(_ i: Int) -> UInt32 { b.loadUnaligned(fromByteOffset: i, as: UInt32.self).littleEndian }
        switch arch {
        case .x86_64, .x86:
            var i = 0
            while i + 6 <= n {
                defer { i += 1 }
                guard b[i] == 0xff else { continue }
                let m = b[i + 1]
                let disp = Int32(bitPattern: le32(i + 2))
                var slot: UInt64?
                if m == 0x25 {
                    // x86-64: jmp [rip+disp]; i386: jmp [abs32]
                    slot = arch == .x86_64 ? (base &+ UInt64(i + 6)) &+ UInt64(bitPattern: Int64(disp)) : UInt64(UInt32(bitPattern: disp))
                } else if m == 0xa3, arch == .x86, let g = gotBase {
                    slot = UInt64(UInt32(truncatingIfNeeded: g &+ UInt64(bitPattern: Int64(disp)))) // jmp [ebx+disp]
                }
                guard let s = slot, slots[s] != nil else { continue }
                var start = i
                if start >= 1, b[start - 1] == 0xf2 { start -= 1 } // bnd
                if start >= 4, b[start - 4] == 0xf3, b[start - 3] == 0x0f, b[start - 2] == 0x1e, b[start - 1] == 0xfa || b[start - 1] == 0xfb {
                    start -= 4 // endbr64 / endbr32
                }
                out.append((base &+ UInt64(start), s))
                i += 5
            }
        case .arm64, .arm64e:
            var i = 0
            while i + 8 <= n {
                defer { i += 4 }
                let w = le32(i)
                guard w & 0x9f00_001f == 0x9000_0010 else { continue } // adrp x16
                let w2 = le32(i + 4)
                guard w2 & 0xffc0_03ff == 0xf940_0211 else { continue } // ldr x17, [x16, #imm]
                let immlo = UInt64((w >> 29) & 3), immhi = UInt64((w >> 5) & 0x7ffff)
                var imm = Int64((immhi << 2) | immlo)
                if imm & (1 << 20) != 0 { imm -= 1 << 21 }
                let pc = base &+ UInt64(i)
                let page = (pc & ~0xfff) &+ UInt64(bitPattern: imm << 12)
                let slot = page &+ UInt64((w2 >> 10) & 0xfff) * 8
                guard slots[slot] != nil else { continue }
                var start = i
                if start >= 4, le32(start - 4) & 0xffff_ff3f == 0xd503_241f { start -= 4 } // bti
                out.append((base &+ UInt64(start), slot))
            }
        case .arm:
            func rot(_ w: UInt32) -> UInt64 {
                let imm = w & 0xff, r = ((w >> 8) & 0xf) * 2
                return UInt64(r == 0 ? imm : (imm >> r) | (imm << (32 - r)))
            }
            var i = 0
            while i + 12 <= n {
                defer { i += 4 }
                let w = le32(i)
                let pc = base &+ UInt64(i)
                var ip: UInt64
                var j = i + 4
                if w & 0xffff_f000 == 0xe28f_c000 { // add ip, pc, #imm
                    ip = pc &+ 8 &+ rot(w)
                } else if w == 0xe59f_c004, i + 16 <= n, le32(i + 4) == 0xe08c_c00f { // ldr ip, [pc, #4]; add ip, ip, pc
                    ip = (pc &+ 12) &+ UInt64(le32(i + 12))
                    j = i + 8
                } else { continue }
                var slot: UInt64?
                for _ in 0..<3 where j + 4 <= n {
                    let x = le32(j)
                    if x & 0xffff_f000 == 0xe28c_c000 { ip = ip &+ rot(x); j += 4; continue }      // add ip, ip, #imm
                    if x & 0xff7f_f000 == 0xe53c_f000 || x & 0xff7f_f000 == 0xe51c_f000 {           // ldr pc, [ip, #±imm](!)
                        let off = UInt64(x & 0xfff)
                        slot = UInt32(x >> 23) & 1 != 0 ? ip &+ off : ip &- off
                    }
                    break
                }
                guard let s = slot.map({ $0 & 0xffff_ffff }), slots[s] != nil else { continue }
                out.append((pc, s))
            }
        default:
            break
        }
        return out
    }
}

/// ELF symbol version suffixes in names (`memcpy@GLIBC_2.14`, `foo@@VERS_1`).
public enum ELFSymbolVersion {
    /// `name` without an ELF version suffix (`memcpy@GLIBC_2.14` → `memcpy`). Names that start
    /// with `@` or whose suffix is only digits (stdcall `_f@12`) are returned unchanged.
    public static func baseName(_ name: String) -> String {
        guard let at = name.firstIndex(of: "@"), at != name.startIndex else { return name }
        let suffix = name[name.index(after: at)...].drop { $0 == "@" }
        guard !suffix.isEmpty, !suffix.allSatisfy(\.isNumber) else { return name }
        return String(name[..<at])
    }
}
