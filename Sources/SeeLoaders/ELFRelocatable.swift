import SeeCore
import Foundation

// Relocatable objects (ET_REL): synthetic layout, external/common/GOT areas, and relocation
// processing for allocated sections (applied to the private mapping) and for non-allocated
// sections such as .debug_* (returned as relocated copies).

/// Synthetic addresses the loader gave an ELF relocatable object (`LoadedImage.objectLayout`).
public struct ELFObjectLayout: Sendable, Hashable {
    /// Section header index → address of the section in the image (allocated sections only).
    public var sectionAddress: [Int: UInt64] = [:]
    /// Undefined symbol name → its slot in the `EXTERNAL` area (named as an import stub).
    public var externalAddress: [String: UInt64] = [:]
    /// `SHN_COMMON` symbol name → address in the `COMMON` area.
    public var commonAddress: [String: UInt64] = [:]
    /// Target address → slot in the synthetic `.got` (GOT-relative references of every machine).
    public var gotAddress: [UInt64: UInt64] = [:]
    /// Address of the synthetic `.got` (`_GLOBAL_OFFSET_TABLE_`, the GOT origin of
    /// `GOTOFF`/`GOTPC`/`BASE_PREL` relocations), or nil when nothing refers to the GOT.
    public var gotBase: UInt64?
    /// Size of one external slot.
    public var externalSlotSize: UInt64 = 8
    /// Section groups (`SHT_GROUP`), in file order.
    public var groups: [ELFSectionGroup] = []
    /// Members of COMDAT groups whose signature an earlier group already defined: not laid
    /// out; references to their symbols resolve to the kept group's definitions.
    public var discardedSections: Set<Int> = []
    /// Global symbol name → address of its definition in a kept section (resolves references
    /// to symbols of discarded COMDAT members).
    var keptDefinitions: [String: UInt64] = [:]
    /// TLS template: section index (`SHF_TLS`) → offset of the section in the TLS block.
    public var tlsOffset: [Int: UInt64] = [:]
    public var tlsSize: UInt64 = 0
    public var tlsAlignment: UInt64 = 1
}

/// One `SHT_GROUP` section of a relocatable object.
public struct ELFSectionGroup: Sendable, Hashable {
    /// Name of the signature symbol (the COMDAT key, e.g. an inline function's mangled name).
    public var signature: String
    public var isCOMDAT: Bool
    /// Member section indices.
    public var sections: [Int]
    /// False when an earlier COMDAT group with the same signature was kept instead.
    public var kept: Bool
}

/// One extra synthetic block of an object image (COMMON, .got, EXTERNAL).
struct ObjectArea {
    var name: String
    var address: UInt64
    var size: UInt64
    var kind: Section.Kind
    var flags: UInt32
}

extension ELFLoader {
    /// The bytes of section `name` of an ELF relocatable object with its relocations
    /// (`.rel[a].<name>`) applied against the image's synthetic layout, or nil when the image is
    /// not a relocatable object or the section does not exist. Meant for non-allocated sections
    /// (`.debug_info`, `.debug_line`, …): addresses then agree with the loaded image, and offsets
    /// into other debug sections (string offsets, line tables) are resolved.
    public static func relocatedSection(named name: String, of image: LoadedImage) -> [UInt8]? {
        guard image.format == .elf, let layout = image.objectLayout,
              let f = try? ELFFile(image.slice), let shdrs = try? f.sectionHeaders(),
              let arch = try? ELFParser.architecture(f),
              let target = shdrs.first(where: { $0.name == name && !$0.isNoBits }), f.contains(target.offset, target.size),
              target.size < 1 << 32 else { return nil }
        var buf = Array(UnsafeRawBufferPointer(rebasing: f.buf[Int(target.offset)..<Int(target.offset + target.size)]))
        // Allocated sections were relocated in the mapping at load time.
        if target.isAlloc { return buf }
        var relocator = ObjectRelocator(f: f, arch: arch, shdrs: shdrs, layout: layout)
        let base = layout.sectionAddress[target.index] ?? 0
        for rs in relocator.relocationSections(for: target.index) {
            _ = relocator.apply(table: rs, to: &buf, base: base)
        }
        return buf
    }
}

/// Relocation arithmetic shared by the loader (allocated sections) and `relocatedSection`.
struct ObjectRelocator {
    let f: ELFFile
    let arch: CPUArchitecture
    let shdrs: [ELFFile.SectionHeader]
    let layout: ELFObjectLayout
    private var symbolCache: [Int: [RawSymbol]] = [:]
    /// Places (in the section being relocated) rewritten by a TLS relaxation: later relocations
    /// there (the `__tls_get_addr` call) are skipped.
    var relaxedPlaces: Set<UInt64> = []
    /// A local-dynamic sequence was relaxed to local-exec, so module-relative offsets in code
    /// (`DTPOFF32`, `TLS_LDO_32`) become thread-pointer offsets.
    var relaxedLocalDynamic = false
    /// AArch64: a GD/LD sequence was relaxed and its `bl __tls_get_addr` is still to come.
    var pendingTLSCall = false

    static let globalOffsetTable = "_GLOBAL_OFFSET_TABLE_"

    /// GOT-relative relocation types that need a slot of their own in the synthetic `.got`
    /// (x86-64 `GOTPCREL*` are listed separately because most are relaxed).
    static func needsGOTSlot(_ arch: CPUArchitecture, _ type: UInt32) -> Bool {
        switch arch {
        case .x86_64: return type == 3 || type == 27 || type == 28
        case .x86: return type == 3 || type == 43
        case .arm: return type == 26 || type == 95 || type == 96 || type == 41
        case .arm64, .arm64e: return type == 309 || type == 313
        default: return false
        }
    }

    /// Relocation types that refer to the GOT origin (so the object needs a `.got`).
    static func usesGOTOrigin(_ arch: CPUArchitecture, _ type: UInt32) -> Bool {
        switch arch {
        case .x86_64: return type == 25 || type == 26 || type == 29
        case .x86: return type == 9 || type == 10
        case .arm: return type == 24 || type == 25
        default: return false
        }
    }

    init(f: ELFFile, arch: CPUArchitecture, shdrs: [ELFFile.SectionHeader], layout: ELFObjectLayout) {
        self.f = f
        self.arch = arch
        self.shdrs = shdrs
        self.layout = layout
    }

    static let SHT_RELA: UInt32 = 4, SHT_REL: UInt32 = 9

    /// SHT_REL/SHT_RELA sections whose sh_info names `index`.
    func relocationSections(for index: Int) -> [ELFFile.SectionHeader] {
        shdrs.filter { ($0.type == Self.SHT_RELA || $0.type == Self.SHT_REL) && Int($0.info) == index && f.contains($0.offset, $0.size) }
    }

    mutating func symbols(_ symtab: Int) -> [RawSymbol] {
        if let s = symbolCache[symtab] { return s }
        guard symtab > 0, symtab < shdrs.count else { return [] }
        let s = shdrs[symtab]
        var out: [RawSymbol] = []
        if Int(s.link) < shdrs.count, s.entsize > 0, s.entsize <= 4096, f.contains(s.offset, s.size) {
            let str = shdrs[Int(s.link)]
            if f.contains(str.offset, str.size) {
                out = Self.readSymbols(f, offset: Int(s.offset), count: Int(s.size / s.entsize), entsize: Int(s.entsize),
                                       strOff: Int(str.offset), strSize: str.size)
            }
        }
        symbolCache[symtab] = out
        return out
    }

    static func readSymbols(_ f: ELFFile, offset off: Int, count: Int, entsize: Int, strOff: Int, strSize: UInt64) -> [RawSymbol] {
        let esz = f.is64 ? 24 : 16
        guard count > 0, entsize >= esz, count <= f.buf.count, f.contains(UInt64(off), UInt64(count) * UInt64(entsize)) else { return [] }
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

    /// Resolved symbol: address S (Thumb bit cleared), Thumb flag T, external name if undefined.
    struct Resolved {
        var value: UInt64
        var thumb: Bool
        var external: String?
        var name: String
        /// Offset of the symbol in the TLS block, for symbols of `SHF_TLS` sections.
        var tls: UInt64? = nil
    }

    func resolve(_ s: RawSymbol) -> Resolved? {
        var thumb = false
        let v: UInt64
        switch s.shndx {
        case 0:
            if s.name == Self.globalOffsetTable, let g = layout.gotBase {
                return Resolved(value: g, thumb: false, external: nil, name: s.name)
            }
            guard !s.name.isEmpty, let a = layout.externalAddress[s.name] else { return s.name.isEmpty ? Resolved(value: 0, thumb: false, external: nil, name: "") : nil }
            return Resolved(value: a, thumb: false, external: s.name, name: s.name)
        case 0xfff1: v = s.value
        case 0xfff2:
            guard let a = layout.commonAddress[s.name] else { return nil }
            v = a
        default:
            if layout.discardedSections.contains(Int(s.shndx)) {
                // A symbol of a discarded COMDAT member: the kept group's definition.
                guard let kept = layout.keptDefinitions[s.name] else { return nil }
                v = kept
                break
            }
            if let t = layout.tlsOffset[Int(s.shndx)] {
                return Resolved(value: (layout.sectionAddress[Int(s.shndx)] ?? 0) &+ s.value, thumb: false, external: nil, name: s.name,
                                tls: t &+ s.value)
            }
            // Non-allocated sections (.debug_str, …) sit at 0 in an object.
            v = (layout.sectionAddress[Int(s.shndx)] ?? 0) &+ s.value
        }
        var value = v
        if arch == .arm, s.type == 2 || s.type == 10, value & 1 != 0 { thumb = true; value &= ~1 }
        return Resolved(value: value, thumb: thumb, external: nil, name: s.name)
    }

    /// What one applied relocation means for fixups and imports.
    struct Result {
        var place: UInt64
        /// The relocation wrote a full pointer (S + A) at `place`.
        var pointer: Bool
        var target: UInt64
        var addend: Int64
        var external: String?
    }

    /// Applies every entry of relocation section `rs` to `buf` (the target section's bytes,
    /// at address `base`). Unknown types are skipped.
    @discardableResult
    mutating func apply(table rs: ELFFile.SectionHeader, to buf: inout [UInt8], base: UInt64) -> [Result] {
        var results: [Result] = []
        let rela = rs.type == Self.SHT_RELA
        let ws = f.wordSize
        let defaultEnt = rela ? 3 * ws : 2 * ws
        let ent = max(Int(min(rs.entsize, 4096)), defaultEnt)
        let syms = symbols(Int(rs.link))
        let count = Int(rs.size) / ent
        for i in 0..<count {
            let o = Int(rs.offset) + i * ent
            let off = f.word(o)
            let info = f.word(o + ws)
            let type = f.is64 ? UInt32(truncatingIfNeeded: info) : UInt32(info & 0xff)
            let symIndex = f.is64 ? Int(info >> 32) : Int(info >> 8)
            let addend: Int64? = rela ? f.sword(o + 2 * ws) : nil
            guard off < UInt64(buf.count), !relaxedPlaces.contains(off) else { continue }
            var sym = Resolved(value: 0, thumb: false, external: nil, name: "")
            if symIndex != 0 {
                guard symIndex < syms.count, let r = resolve(syms[symIndex]) else { continue }
                sym = r
            }
            if let r = applyOne(type: type, at: Int(off), in: &buf, place: base &+ off, sym: sym, addend: addend) {
                results.append(r)
            }
        }
        return results
    }

    // MARK: Byte helpers

    @inline(__always) static func r16(_ b: [UInt8], _ o: Int) -> UInt32 { UInt32(b[o]) | UInt32(b[o + 1]) << 8 }
    @inline(__always) static func r32(_ b: [UInt8], _ o: Int) -> UInt32 { r16(b, o) | r16(b, o + 2) << 16 }
    @inline(__always) static func r64(_ b: [UInt8], _ o: Int) -> UInt64 { UInt64(r32(b, o)) | UInt64(r32(b, o + 4)) << 32 }
    @inline(__always) static func w16(_ b: inout [UInt8], _ o: Int, _ v: UInt32) { b[o] = UInt8(truncatingIfNeeded: v); b[o + 1] = UInt8(truncatingIfNeeded: v >> 8) }
    @inline(__always) static func w32(_ b: inout [UInt8], _ o: Int, _ v: UInt32) { w16(&b, o, v); w16(&b, o + 2, v >> 16) }
    @inline(__always) static func w64(_ b: inout [UInt8], _ o: Int, _ v: UInt64) { w32(&b, o, UInt32(truncatingIfNeeded: v)); w32(&b, o + 4, UInt32(truncatingIfNeeded: v >> 32)) }
    @inline(__always) static func signExtend(_ v: UInt64, bits: Int) -> Int64 { Int64(bitPattern: v << (64 - bits)) >> (64 - bits) }

    // MARK: TLS

    /// Offset of a TLS symbol from the thread pointer for the local-exec model: variant II
    /// (x86: the block ends at TP) or variant I (AArch64: 16-byte TCB, ARM: 8-byte TCB before it).
    func tpOffset(_ tls: UInt64) -> UInt64 {
        func up(_ v: UInt64, _ a: UInt64) -> UInt64 { (v + a - 1) / a * a }
        let a = max(1, layout.tlsAlignment)
        switch arch {
        case .x86_64, .x86: return tls &- up(layout.tlsSize, a)
        case .arm64, .arm64e: return up(16, a) &+ tls
        default: return up(8, a) &+ tls
        }
    }

    // MARK: Per-architecture arithmetic

    /// Applies one relocation. `addend` is nil for REL entries (the addend is read in place).
    mutating func applyOne(type: UInt32, at o: Int, in b: inout [UInt8], place p: UInt64, sym: Resolved, addend: Int64?) -> Result? {
        let n = b.count
        func fits(_ w: Int) -> Bool { o >= 0 && o + w <= n }
        let s = sym.value
        switch arch {
        case .x86_64:
            switch type {
            case 1, 24: // R_X86_64_64, PC64
                guard fits(8) else { return nil }
                let a = addend ?? Int64(bitPattern: Self.r64(b, o))
                let v = type == 1 ? s &+ UInt64(bitPattern: a) : s &+ UInt64(bitPattern: a) &- p
                Self.w64(&b, o, v)
                return type == 1 ? Result(place: p, pointer: true, target: v, addend: a, external: sym.external) : nil
            case 2, 4, 10, 11: // PC32, PLT32, 32, 32S
                guard fits(4) else { return nil }
                let a = addend ?? Self.signExtend(UInt64(Self.r32(b, o)), bits: 32)
                let v = type == 10 || type == 11 ? s &+ UInt64(bitPattern: a) : s &+ UInt64(bitPattern: a) &- p
                Self.w32(&b, o, UInt32(truncatingIfNeeded: v))
                return nil
            case 9, 41, 42: // GOTPCREL, GOTPCRELX, REX_GOTPCRELX
                guard fits(4) else { return nil }
                let a = addend ?? Self.signExtend(UInt64(Self.r32(b, o)), bits: 32)
                if type != 9, o >= 2 {
                    // Relax as the linker does: mov reg, [rip+GOT] → lea reg, [rip+sym];
                    // call/jmp [rip+GOT] → direct call/jmp.
                    let op = b[o - 2], modrm = b[o - 1]
                    if op == 0x8b, modrm & 0xc7 == 0x05 {
                        b[o - 2] = 0x8d
                        Self.w32(&b, o, UInt32(truncatingIfNeeded: s &+ UInt64(bitPattern: a) &- p))
                        return nil
                    }
                    if op == 0xff, modrm == 0x15 {
                        b[o - 2] = 0x67; b[o - 1] = 0xe8 // addr32 call rel32
                        Self.w32(&b, o, UInt32(truncatingIfNeeded: s &+ UInt64(bitPattern: a) &- p))
                        return nil
                    }
                    if op == 0xff, modrm == 0x25, fits(5) {
                        b[o - 2] = 0xe9 // jmp rel32; nop
                        Self.w32(&b, o - 1, UInt32(truncatingIfNeeded: s &+ UInt64(bitPattern: a) &- (p &- 1)))
                        b[o + 3] = 0x90
                        return nil
                    }
                }
                guard let slot = layout.gotAddress[s] else { return nil }
                Self.w32(&b, o, UInt32(truncatingIfNeeded: slot &+ UInt64(bitPattern: a) &- p))
                return nil
            case 23, 18, 21, 17: // TPOFF32, TPOFF64, DTPOFF32, DTPOFF64
                guard let tls = sym.tls else { return nil }
                let w = type == 18 || type == 17 ? 8 : 4
                guard fits(w) else { return nil }
                let a = addend ?? (w == 8 ? Int64(bitPattern: Self.r64(b, o)) : Self.signExtend(UInt64(Self.r32(b, o)), bits: 32))
                let tpRelative = type == 23 || type == 18 || (type == 21 && relaxedLocalDynamic)
                let v = (tpRelative ? tpOffset(tls) : tls) &+ UInt64(bitPattern: a)
                if w == 8 { Self.w64(&b, o, v) } else { Self.w32(&b, o, UInt32(truncatingIfNeeded: v)) }
                return nil
            case 22: // GOTTPOFF: initial-exec, relaxed to local-exec as ld does for an executable
                guard let tls = sym.tls, fits(4), o >= 3 else { return nil }
                let a = addend ?? 0
                let rex = b[o - 3], op = b[o - 2], modrm = b[o - 1]
                guard rex & 0xf0 == 0x40, modrm & 0xc7 == 0x05 else { return nil }
                let reg = (modrm >> 3) & 7
                let v = tpOffset(tls) &+ UInt64(bitPattern: a) &+ 4 // the addend is -4 (rip-relative); the immediate is not
                if op == 0x8b { // mov foo@gottpoff(%rip), %reg → mov $tpoff, %reg
                    b[o - 3] = 0x48 | (rex & 0x08) | ((rex >> 2) & 1)
                    b[o - 2] = 0xc7; b[o - 1] = 0xc0 | reg
                } else if op == 0x03 { // add foo@gottpoff(%rip), %reg → add $tpoff, %reg
                    b[o - 3] = 0x48 | (rex & 0x08) | ((rex >> 2) & 1)
                    b[o - 2] = 0x81; b[o - 1] = 0xc0 | reg
                } else { return nil }
                Self.w32(&b, o, UInt32(truncatingIfNeeded: v))
                return nil
            case 3, 27, 28: // GOT32, GOT64 (G + A), GOTPCREL64 (G + GOT + A - P)
                let w = type == 3 ? 4 : 8
                guard fits(w), let slot = layout.gotAddress[s], let got = layout.gotBase else { return nil }
                let a = addend ?? 0
                let v = type == 28 ? slot &+ UInt64(bitPattern: a) &- p : slot &- got &+ UInt64(bitPattern: a)
                if w == 8 { Self.w64(&b, o, v) } else { Self.w32(&b, o, UInt32(truncatingIfNeeded: v)) }
                return nil
            case 25, 26, 29: // GOTOFF64 (S + A - GOT), GOTPC32, GOTPC64 (GOT + A - P)
                let w = type == 26 ? 4 : 8
                guard fits(w), let got = layout.gotBase else { return nil }
                let a = UInt64(bitPattern: addend ?? 0)
                let v = type == 25 ? s &+ a &- got : got &+ a &- p
                if w == 8 { Self.w64(&b, o, v) } else { Self.w32(&b, o, UInt32(truncatingIfNeeded: v)) }
                return nil
            case 12, 13, 14, 15: // 16, PC16, 8, PC8
                let w = type <= 13 ? 2 : 1
                guard fits(w) else { return nil }
                let a = UInt64(bitPattern: addend ?? 0)
                let v = type == 12 || type == 14 ? s &+ a : s &+ a &- p
                b[o] = UInt8(truncatingIfNeeded: v)
                if w == 2 { b[o + 1] = UInt8(truncatingIfNeeded: v >> 8) }
                return nil
            case 19, 20, 34, 35: // TLSGD, TLSLD, GOTPC32_TLSDESC, TLSDESC_CALL
                return relaxX86_64TLS(type: type, at: o, in: &b, sym: sym, addend: addend ?? 0)
            default: return nil
            }
        case .x86:
            switch type {
            case 1, 2, 4: // R_386_32, PC32, PLT32
                guard fits(4) else { return nil }
                let a = addend ?? Self.signExtend(UInt64(Self.r32(b, o)), bits: 32)
                let v = type == 1 ? s &+ UInt64(bitPattern: a) : s &+ UInt64(bitPattern: a) &- p
                Self.w32(&b, o, UInt32(truncatingIfNeeded: v))
                return type == 1 ? Result(place: p, pointer: true, target: v & 0xffff_ffff, addend: a, external: sym.external) : nil
            case 17, 34, 32: // TLS_LE (TP-relative), TLS_LE_32 (negated), TLS_LDO_32 (module-relative)
                guard let tls = sym.tls, fits(4) else { return nil }
                let a = addend ?? Self.signExtend(UInt64(Self.r32(b, o)), bits: 32)
                let ldo = type == 32 && !relaxedLocalDynamic
                let v: UInt64 = type == 34 ? 0 &- (tpOffset(tls) &+ UInt64(bitPattern: a)) : ldo ? tls &+ UInt64(bitPattern: a) : tpOffset(tls) &+ UInt64(bitPattern: a)
                Self.w32(&b, o, UInt32(truncatingIfNeeded: v))
                return nil
            case 3, 43: // GOT32, GOT32X: G + A from the GOT base register, or the slot address without one
                guard fits(4), let slot = layout.gotAddress[s], let got = layout.gotBase else { return nil }
                let a = UInt64(bitPattern: addend ?? Self.signExtend(UInt64(Self.r32(b, o)), bits: 32))
                let absolute = o >= 1 && b[o - 1] & 0xc7 == 0x05
                Self.w32(&b, o, UInt32(truncatingIfNeeded: (absolute ? slot : slot &- got) &+ a))
                return nil
            case 9, 10: // GOTOFF (S + A - GOT), GOTPC (GOT + A - P)
                guard fits(4), let got = layout.gotBase else { return nil }
                let a = UInt64(bitPattern: addend ?? Self.signExtend(UInt64(Self.r32(b, o)), bits: 32))
                Self.w32(&b, o, UInt32(truncatingIfNeeded: type == 9 ? s &+ a &- got : got &+ a &- p))
                return nil
            case 20, 21, 22, 23: // 16, PC16, 8, PC8
                let w = type <= 21 ? 2 : 1
                guard fits(w) else { return nil }
                let inPlace = w == 2 ? Self.signExtend(UInt64(Self.r16(b, o)), bits: 16) : Self.signExtend(UInt64(b[o]), bits: 8)
                let a = UInt64(bitPattern: addend ?? inPlace)
                let v = type == 20 || type == 22 ? s &+ a : s &+ a &- p
                b[o] = UInt8(truncatingIfNeeded: v)
                if w == 2 { b[o + 1] = UInt8(truncatingIfNeeded: v >> 8) }
                return nil
            case 15, 16, 18, 19, 33, 39, 40: // TLS_IE, GOTIE, GD, LDM, IE_32, GOTDESC, DESC_CALL
                return relaxI386TLS(type: type, at: o, in: &b, sym: sym)
            default: return nil
            }
        case .arm64, .arm64e:
            return applyAArch64(type: type, at: o, in: &b, place: p, sym: sym, addend: addend ?? 0)
        case .arm:
            return applyARM(type: type, at: o, in: &b, place: p, sym: sym, addend: addend)
        default:
            return nil
        }
    }

    mutating func applyAArch64(type: UInt32, at o: Int, in b: inout [UInt8], place p: UInt64, sym: Resolved, addend a: Int64) -> Result? {
        let n = b.count
        guard o >= 0 else { return nil }
        let sa = sym.value &+ UInt64(bitPattern: a)
        func page(_ x: UInt64) -> UInt64 { x & ~0xfff }
        switch type {
        case 257: // ABS64
            guard o + 8 <= n else { return nil }
            Self.w64(&b, o, sa)
            return Result(place: p, pointer: true, target: sa, addend: a, external: sym.external)
        case 258, 261: // ABS32, PREL32
            guard o + 4 <= n else { return nil }
            Self.w32(&b, o, UInt32(truncatingIfNeeded: type == 258 ? sa : sa &- p))
            return nil
        case 260: // PREL64
            guard o + 8 <= n else { return nil }
            Self.w64(&b, o, sa &- p)
            return nil
        case 259, 262: // ABS16, PREL16
            guard o + 2 <= n else { return nil }
            Self.w16(&b, o, UInt32(truncatingIfNeeded: type == 259 ? sa : sa &- p))
            return nil
        default: break
        }
        guard o + 4 <= n else { return nil }
        var insn = Self.r32(b, o)
        switch type {
        case 282, 283: // JUMP26, CALL26
            if type == 283, pendingTLSCall, sym.name == "__tls_get_addr", o + 8 <= n {
                // GD/LD relaxed to local-exec: `bl __tls_get_addr; nop` → `mrs x1, tpidr_el0; add x0, x1, x0`.
                pendingTLSCall = false
                Self.w32(&b, o, 0xd53b_d041)
                if Self.r32(b, o + 4) == 0xd503_201f { Self.w32(&b, o + 4, 0x8b00_0020) }
                return nil
            }
            insn = (insn & 0xfc00_0000) | (UInt32(truncatingIfNeeded: (sa &- p) >> 2) & 0x03ff_ffff)
        case 280: // CONDBR19
            insn = (insn & 0xff00_001f) | ((UInt32(truncatingIfNeeded: (sa &- p) >> 2) & 0x7ffff) << 5)
        case 279: // TSTBR14
            insn = (insn & 0xfff8_001f) | ((UInt32(truncatingIfNeeded: (sa &- p) >> 2) & 0x3fff) << 5)
        case 274, 275, 276, 311: // ADR_PREL_LO21, ADR_PREL_PG_HI21(_NC), ADR_GOT_PAGE (as a direct page)
            let v = type == 274 ? sa &- p : (page(sa) &- page(p)) >> 12
            let imm = UInt32(truncatingIfNeeded: v)
            insn = (insn & 0x9f00_001f) | ((imm & 3) << 29) | (((imm >> 2) & 0x7ffff) << 5)
        case 277, 278, 284, 285, 286, 299: // ADD_ABS_LO12_NC, LDST{8,16,32,64,128}_ABS_LO12_NC
            let shift: UInt64 = switch type { case 284: 1; case 285: 2; case 286: 3; case 299: 4; default: 0 }
            insn = (insn & 0xffc0_03ff) | ((UInt32(truncatingIfNeeded: (sa & 0xfff) >> shift) & 0xfff) << 10)
        case 312: // LD64_GOT_LO12_NC: relax `ldr xT, [xN, #:got_lo12:]` to `add xT, xN, #:lo12:`
            if insn & 0xffc0_0000 == 0xf940_0000 {
                insn = 0x9100_0000 | (UInt32(truncatingIfNeeded: sa & 0xfff) << 10) | (insn & 0x3ff)
            } else {
                insn = (insn & 0xffc0_03ff) | ((UInt32(truncatingIfNeeded: (sa & 0xfff) >> 3) & 0xfff) << 10)
            }
        case 549, 550, 551, 528, 529, 530: // TLSLE_ADD_TPREL_HI12/LO12(_NC), TLSLD_ADD_DTPREL_HI12/LO12(_NC)
            guard let tls = sym.tls else { return nil }
            let v = (type >= 549 ? tpOffset(tls) : tls) &+ UInt64(bitPattern: a)
            let hi = type == 549 || type == 528
            let imm = hi ? (v >> 12) & 0xfff : v & 0xfff
            insn = (insn & 0xffc0_03ff) | (UInt32(truncatingIfNeeded: imm) << 10)
            if hi { insn |= 1 << 22 } // LSL #12
        case 263...272, 287...293, 523...527, 544...548: // MOVW_UABS/SABS/PREL_G*, TLSLD_MOVW_DTPREL_G*, TLSLE_MOVW_TPREL_G*
            guard let m = Self.aarch64MOVW(type) else { return nil }
            var v: UInt64
            switch type {
            case 287...293: v = sa &- p
            case 523...527, 544...548:
                guard let tls = sym.tls else { return nil }
                v = (type >= 544 ? tpOffset(tls) : tls) &+ UInt64(bitPattern: a)
            default: v = sa
            }
            if m.signed {
                // MOVZ for a non-negative value, MOVN (of the inverted value) for a negative one.
                if Int64(bitPattern: v) < 0 { v = ~v; insn &= ~(3 << 29) } else { insn = (insn & ~(3 << 29)) | (2 << 29) }
            }
            insn = (insn & 0xffe0_001f) | ((UInt32(truncatingIfNeeded: v >> m.shift) & 0xffff) << 5)
        case 273, 309: // LD_PREL_LO19, GOT_LD_PREL19 (ldr literal)
            var target = sa
            if type == 309 { guard let slot = layout.gotAddress[sym.value] else { return nil }; target = slot &+ UInt64(bitPattern: a) }
            insn = (insn & 0xff00_001f) | ((UInt32(truncatingIfNeeded: (target &- p) >> 2) & 0x7ffff) << 5)
        case 313: // LD64_GOTPAGE_LO15: offset of the slot from the GOT's page
            guard let slot = layout.gotAddress[sym.value], let got = layout.gotBase else { return nil }
            insn = (insn & 0xffc0_03ff) | ((UInt32(truncatingIfNeeded: (slot &- page(got)) >> 3) & 0xfff) << 10)
        case 541, 513, 518, 562: // TLSIE_ADR_GOTTPREL_PAGE21, TLSGD/TLSLD/TLSDESC_ADR_PAGE21 → movz xD, #:tprel_g1:
            guard let tls = type == 518 ? 0 : sym.tls else { return nil }
            let v = tpOffset(tls) &+ (type == 518 ? 0 : UInt64(bitPattern: a))
            let rd = type == 541 ? insn & 0x1f : 0
            insn = 0xd2a0_0000 | ((UInt32(truncatingIfNeeded: v >> 16) & 0xffff) << 5) | rd
            if type != 541 { pendingTLSCall = true }
        case 542, 514, 519, 563: // TLSIE_LD64_GOTTPREL_LO12_NC, TLSGD/TLSLD_ADD_LO12_NC, TLSDESC_LD64_LO12 → movk xD, #:tprel_g0_nc:
            guard let tls = type == 519 ? 0 : sym.tls else { return nil }
            let v = tpOffset(tls) &+ (type == 519 ? 0 : UInt64(bitPattern: a))
            let rd = type == 542 ? insn & 0x1f : 0
            insn = 0xf280_0000 | ((UInt32(truncatingIfNeeded: v) & 0xffff) << 5) | rd
        case 564, 569: // TLSDESC_ADD_LO12, TLSDESC_CALL (blr) → nop
            insn = 0xd503_201f
            pendingTLSCall = false
        default: return nil
        }
        Self.w32(&b, o, insn)
        return nil
    }

    /// AArch64 MOVZ/MOVK/MOVN group relocations: the bit position of the 16-bit field, and
    /// whether the (non-`_NC`) signed form switches between MOVZ and MOVN.
    static func aarch64MOVW(_ type: UInt32) -> (shift: UInt64, signed: Bool)? {
        switch type {
        case 263, 264: (0, false)
        case 265, 266: (16, false)
        case 267, 268: (32, false)
        case 269: (48, false)
        case 270: (0, true)
        case 271: (16, true)
        case 272: (32, true)
        case 287: (0, true)
        case 288: (0, false)
        case 289: (16, true)
        case 290: (16, false)
        case 291: (32, true)
        case 292: (32, false)
        case 293: (48, true)
        case 523, 544: (32, true)
        case 524, 545: (16, true)
        case 525, 546: (16, false)
        case 526, 547: (0, true)
        case 527, 548: (0, false)
        default: nil
        }
    }

    /// x86-64 general-dynamic, local-dynamic and descriptor TLS sequences relaxed to local-exec,
    /// with the byte patterns and replacements GNU ld uses for an executable.
    mutating func relaxX86_64TLS(type: UInt32, at o: Int, in b: inout [UInt8], sym: Resolved, addend a: Int64) -> Result? {
        let n = b.count
        func match(_ at: Int, _ pattern: [UInt8]) -> Bool {
            at >= 0 && at + pattern.count <= n && Array(b[at..<(at + pattern.count)]) == pattern
        }
        func put(_ at: Int, _ bytes: [UInt8]) { b.replaceSubrange(at..<(at + bytes.count), with: bytes) }
        switch type {
        case 19: // leaq x@tlsgd(%rip),%rdi; call __tls_get_addr → movq %fs:0,%rax; leaq x@tpoff(%rax),%rax
            guard let tls = sym.tls, match(o - 4, [0x66, 0x48, 0x8d, 0x3d]),
                  match(o + 4, [0x66, 0x66, 0x48, 0xe8]) || match(o + 4, [0x66, 0x48, 0xff, 0x15]) else { return nil }
            let v = tpOffset(tls) &+ UInt64(bitPattern: a &+ 4)
            put(o - 4, [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0x48, 0x8d, 0x80])
            Self.w32(&b, o + 8, UInt32(truncatingIfNeeded: v))
            relaxedPlaces.insert(UInt64(o + 8))
        case 20: // leaq x@tlsld(%rip),%rdi; call __tls_get_addr → movq %fs:0,%rax (padded)
            guard match(o - 3, [0x48, 0x8d, 0x3d]) else { return nil }
            if match(o + 4, [0xe8]), o + 9 <= n {
                put(o - 3, [0x66, 0x66, 0x66, 0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0])
                relaxedPlaces.insert(UInt64(o + 5))
            } else if match(o + 4, [0xff, 0x15]), o + 10 <= n {
                put(o - 3, [0x66, 0x66, 0x66, 0x66, 0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0])
                relaxedPlaces.insert(UInt64(o + 6))
            } else { return nil }
            relaxedLocalDynamic = true
        case 34: // leaq x@tlsdesc(%rip),%rax → movq $x@tpoff,%rax
            guard let tls = sym.tls, o >= 3, o + 4 <= n, b[o - 3] & 0xf8 == 0x48, b[o - 2] == 0x8d, b[o - 1] & 0xc7 == 0x05 else { return nil }
            let reg = (b[o - 1] >> 3) & 7
            b[o - 3] = 0x48 | ((b[o - 3] >> 2) & 1)
            b[o - 2] = 0xc7; b[o - 1] = 0xc0 | reg
            Self.w32(&b, o, UInt32(truncatingIfNeeded: tpOffset(tls) &+ UInt64(bitPattern: a &+ 4)))
        case 35: // call *x@tlscall(%rax) → xchg %ax,%ax
            guard match(o, [0xff, 0x10]) else { return nil }
            put(o, [0x66, 0x90])
        default: return nil
        }
        return nil
    }

    /// i386 TLS sequences (GD, LDM, IE, GOTIE, IE_32, GNU2 descriptors) relaxed to local-exec
    /// as GNU ld does for an executable.
    mutating func relaxI386TLS(type: UInt32, at o: Int, in b: inout [UInt8], sym: Resolved) -> Result? {
        let n = b.count
        guard o + 4 <= n else { return nil }
        func put(_ at: Int, _ bytes: [UInt8]) { b.replaceSubrange(at..<(at + bytes.count), with: bytes) }
        func w(_ v: UInt64) { Self.w32(&b, o, UInt32(truncatingIfNeeded: v)) }
        switch type {
        case 18: // leal x@tlsgd(,%ebx,1),%eax / leal x@tlsgd(%reg),%eax; call ___tls_get_addr
            guard let tls = sym.tls, o + 9 <= n else { return nil }
            let start: Int
            if o >= 3, b[o - 3] == 0x8d, b[o - 2] == 0x04, b[o - 1] & 0xc7 == 0x05 { start = o - 3 }
            else if o >= 2, b[o - 2] == 0x8d, b[o - 1] & 0xf8 == 0x80 { start = o - 2 }
            else { return nil }
            guard b[o + 4] == 0xe8 || b[o + 4] == 0xff, start + 12 <= n else { return nil }
            // movl %gs:0,%eax; subl $x@tpoff,%eax
            put(start, [0x65, 0xa1, 0, 0, 0, 0, 0x81, 0xe8])
            Self.w32(&b, start + 8, UInt32(truncatingIfNeeded: 0 &- tpOffset(tls)))
            if b[o + 4] == 0xff, start + 13 <= n, start == o - 3 { b[start + 12] = 0x90 }
            relaxedPlaces.insert(UInt64(o + 5)); relaxedPlaces.insert(UInt64(o + 6))
        case 19: // leal x@tlsldm(%ebx),%eax; call ___tls_get_addr → movl %gs:0,%eax (padded)
            guard o >= 2, b[o - 2] == 0x8d, b[o - 1] & 0xf8 == 0x80, o + 9 <= n else { return nil }
            if b[o + 4] == 0xe8 {
                put(o - 2, [0x65, 0xa1, 0, 0, 0, 0, 0x90, 0x8d, 0x74, 0x26, 0])
            } else if b[o + 4] == 0xff, o + 10 <= n {
                put(o - 2, [0x65, 0xa1, 0, 0, 0, 0, 0x8d, 0xb6, 0, 0, 0, 0])
            } else { return nil }
            relaxedPlaces.insert(UInt64(o + 5)); relaxedPlaces.insert(UInt64(o + 6))
            relaxedLocalDynamic = true
        case 15, 16, 33: // movl/addl x@indntpoff / x@gotntpoff(%reg) / x@gottpoff(%reg) → movl/addl $imm,%reg
            guard let tls = sym.tls else { return nil }
            let v = type == 33 ? 0 &- tpOffset(tls) : tpOffset(tls)
            if type == 15, o >= 1, b[o - 1] == 0xa1 { b[o - 1] = 0xb8; w(v); return nil }
            guard o >= 2 else { return nil }
            let op = b[o - 2], modrm = b[o - 1], reg = (modrm >> 3) & 7
            if op == 0x8b { b[o - 2] = 0xc7 } else if op == 0x03 { b[o - 2] = 0x81 } else if op == 0x2b, type == 33 { b[o - 2] = 0x81; b[o - 1] = 0xe8 | reg; w(v); return nil } else { return nil }
            b[o - 1] = 0xc0 | reg
            w(v)
        case 39: // leal x@tlsdesc(%ebx),%eax → leal x@ntpoff,%eax
            guard let tls = sym.tls, o >= 2, b[o - 2] == 0x8d else { return nil }
            b[o - 1] = (b[o - 1] & 0x38) | 0x05
            w(tpOffset(tls))
        case 40: // call *(%eax) → xchg %ax,%ax
            guard b[o] == 0xff, b[o + 1] == 0x10 else { return nil }
            put(o, [0x66, 0x90])
        default: return nil
        }
        return nil
    }

    func applyARM(type: UInt32, at o: Int, in b: inout [UInt8], place p: UInt64, sym: Resolved, addend: Int64?) -> Result? {
        guard o >= 0, o + 4 <= b.count else { return nil }
        let s = sym.value
        let t: UInt64 = sym.thumb ? 1 : 0
        let insn = Self.r32(b, o)
        let mask32: UInt64 = 0xffff_ffff
        switch type {
        case 2, 38, 3, 41: // ABS32, TARGET1, REL32, TARGET2 (LSDA type entries; an object has no GOT, so absolute)
            let a = addend ?? Self.signExtend(UInt64(insn), bits: 32)
            var v = (s &+ UInt64(bitPattern: a)) | t
            if type == 3 { v = v &- p }
            Self.w32(&b, o, UInt32(truncatingIfNeeded: v))
            return type == 3 ? nil : Result(place: p, pointer: true, target: v & mask32, addend: a, external: sym.external)
        case 42: // PREL31
            let a = addend ?? Self.signExtend(UInt64(insn & 0x7fff_ffff), bits: 31)
            let v = ((s &+ UInt64(bitPattern: a)) | t) &- p
            Self.w32(&b, o, (insn & 0x8000_0000) | (UInt32(truncatingIfNeeded: v) & 0x7fff_ffff))
        case 1, 28, 29: // PC24, CALL, JUMP24 (ARM B/BL/BLX)
            let isBLX = insn >> 28 == 0xf
            let a = addend ?? Self.signExtend(UInt64((insn & 0xff_ffff) << 2 | (isBLX ? (insn >> 23) & 2 : 0)), bits: 26)
            let v = s &+ UInt64(bitPattern: a) &- p
            var out: UInt32
            if type == 28 && t == 1 {
                out = 0xfa00_0000 | (UInt32(truncatingIfNeeded: (v >> 1) & 1) << 24) | (UInt32(truncatingIfNeeded: v >> 2) & 0xff_ffff) // BLX
            } else if isBLX && t == 0 {
                out = 0xeb00_0000 | (UInt32(truncatingIfNeeded: v >> 2) & 0xff_ffff) // BLX → BL
            } else {
                out = (insn & 0xff00_0000) | (UInt32(truncatingIfNeeded: v >> 2) & 0xff_ffff)
            }
            Self.w32(&b, o, out)
        case 10, 30: // THM_CALL, THM_JUMP24 (Thumb-2 BL/BLX/B.W)
            var hi = Self.r16(b, o), lo = Self.r16(b, o + 2)
            let a: Int64
            if let addend { a = addend } else {
                let sb = (hi >> 10) & 1, j1 = (lo >> 13) & 1, j2 = (lo >> 11) & 1
                let i1 = ~(j1 ^ sb) & 1, i2 = ~(j2 ^ sb) & 1
                let imm = UInt64(sb << 24 | i1 << 23 | i2 << 22 | (hi & 0x3ff) << 12 | (lo & 0x7ff) << 1)
                a = Self.signExtend(imm, bits: 25)
            }
            var v: UInt64
            if type == 10 && t == 0 && sym.external == nil {
                v = s &+ UInt64(bitPattern: a) &- (p & ~3) // BLX to ARM code: offset from Align(PC, 4)
                v &= ~3
                lo &= ~0x1000
            } else {
                v = s &+ UInt64(bitPattern: a) &- p
                if type == 10 { lo |= 0x1000 }
            }
            let sb = UInt32(truncatingIfNeeded: v >> 24) & 1
            let i1 = UInt32(truncatingIfNeeded: v >> 23) & 1, i2 = UInt32(truncatingIfNeeded: v >> 22) & 1
            let j1 = (i1 ^ 1) ^ sb, j2 = (i2 ^ 1) ^ sb
            hi = (hi & 0xf800) | sb << 10 | (UInt32(truncatingIfNeeded: v >> 12) & 0x3ff)
            lo = (lo & 0xd000) | j1 << 13 | j2 << 11 | (UInt32(truncatingIfNeeded: v >> 1) & 0x7ff)
            Self.w16(&b, o, hi); Self.w16(&b, o + 2, lo)
        case 43, 44, 45, 46: // MOVW_ABS_NC, MOVT_ABS, MOVW_PREL_NC, MOVT_PREL (ARM)
            let a = addend ?? Self.signExtend(UInt64((insn >> 4) & 0xf000 | insn & 0xfff), bits: 16)
            var x = s &+ UInt64(bitPattern: a)
            if type == 43 || type == 45 { x |= t }
            if type >= 45 { x = x &- p }
            let v = type == 43 || type == 45 ? x : x >> 16
            let imm = UInt32(truncatingIfNeeded: v) & 0xffff
            Self.w32(&b, o, (insn & 0xfff0_f000) | (imm & 0xf000) << 4 | imm & 0xfff)
        case 26, 95, 96, 41: // GOT_BREL (G - GOT_ORG), GOT_ABS (G), GOT_PREL / TARGET2 (G - P), each + A
            guard let slot = layout.gotAddress[s], let got = layout.gotBase else { return nil }
            let a = UInt64(bitPattern: addend ?? Self.signExtend(UInt64(insn), bits: 32))
            let v = type == 26 ? slot &- got &+ a : type == 95 ? slot &+ a : slot &+ a &- p
            Self.w32(&b, o, UInt32(truncatingIfNeeded: v))
        case 24, 25: // GOTOFF32 (S + A - GOT_ORG), BASE_PREL (B(S) + A - P; B is the GOT for _GLOBAL_OFFSET_TABLE_)
            guard let got = layout.gotBase else { return nil }
            let a = UInt64(bitPattern: addend ?? Self.signExtend(UInt64(insn), bits: 32))
            Self.w32(&b, o, UInt32(truncatingIfNeeded: type == 24 ? ((s &+ a) | t) &- got : s &+ a &- p))
        case 5: // ABS16
            let a = UInt64(bitPattern: addend ?? Self.signExtend(UInt64(insn & 0xffff), bits: 16))
            Self.w16(&b, o, UInt32(truncatingIfNeeded: s &+ a))
        case 51: // THM_JUMP19 (Thumb-2 B<cond>.W)
            var hi = Self.r16(b, o), lo = Self.r16(b, o + 2)
            let a: Int64
            if let addend { a = addend } else {
                let imm = UInt64((hi >> 10) & 1) << 20 | UInt64((lo >> 11) & 1) << 19 | UInt64((lo >> 13) & 1) << 18 | UInt64(hi & 0x3f) << 12 | UInt64(lo & 0x7ff) << 1
                a = Self.signExtend(imm, bits: 21)
            }
            let v = s &+ UInt64(bitPattern: a) &- p
            hi = (hi & 0xfbc0) | (UInt32(truncatingIfNeeded: v >> 20) & 1) << 10 | (UInt32(truncatingIfNeeded: v >> 12) & 0x3f)
            lo = (lo & 0xd000) | (UInt32(truncatingIfNeeded: v >> 18) & 1) << 13 | (UInt32(truncatingIfNeeded: v >> 19) & 1) << 11 | (UInt32(truncatingIfNeeded: v >> 1) & 0x7ff)
            Self.w16(&b, o, hi); Self.w16(&b, o + 2, lo)
        case 47, 48, 49, 50: // THM_MOVW_ABS_NC, THM_MOVT_ABS, THM_MOVW_PREL_NC, THM_MOVT_PREL
            var hi = Self.r16(b, o), lo = Self.r16(b, o + 2)
            let a = addend ?? Self.signExtend(UInt64((hi & 0xf) << 12 | ((hi >> 10) & 1) << 11 | ((lo >> 12) & 7) << 8 | lo & 0xff), bits: 16)
            var x = s &+ UInt64(bitPattern: a)
            if type == 47 || type == 49 { x |= t }
            if type >= 49 { x = x &- p }
            let v = type == 47 || type == 49 ? x : x >> 16
            let imm = UInt32(truncatingIfNeeded: v) & 0xffff
            hi = (hi & 0xfbf0) | (imm >> 12) & 0xf | ((imm >> 11) & 1) << 10
            lo = (lo & 0x8f00) | ((imm >> 8) & 7) << 12 | imm & 0xff
            Self.w16(&b, o, hi); Self.w16(&b, o + 2, lo)
        case 108, 106: // TLS_LE32 (TP-relative), TLS_LDO32 (module-relative)
            guard let tls = sym.tls else { return nil }
            let a = addend ?? Self.signExtend(UInt64(insn), bits: 32)
            let v = (type == 108 ? tpOffset(tls) : tls) &+ UInt64(bitPattern: a)
            Self.w32(&b, o, UInt32(truncatingIfNeeded: v))
        default: return nil
        }
        return nil
    }
}

// MARK: - Loader side

extension ELFParser {
    static let SHN_COMMON: UInt16 = 0xfff2

    /// Relocatable objects have no addresses. Like Ghidra's ELF loader, allocated sections are
    /// laid out from the base (option `rawBase`, default 0x10000) at their alignment, one
    /// synthetic segment per section, followed by a `COMMON` block for `SHN_COMMON` symbols, a
    /// synthetic `.got` for GOT-relative references that cannot be relaxed, and an `EXTERNAL`
    /// block with one slot per undefined symbol (named as import stubs).
    mutating func layoutRelocatable() {
        var cursor = options.rawBase != 0 ? options.rawBase : 0x10000
        // Section groups: a COMDAT group whose signature an earlier group defined is discarded
        // (as a linker keeps one copy of an inline function or template instance).
        var groups: [ELFSectionGroup] = []
        var discarded = Set<Int>()
        var seenSignatures = Set<String>()
        for g in shdrs where g.type == Self.SHT_GROUP && g.size >= 4 && f.contains(g.offset, g.size) {
            let flags = f.u32(Int(g.offset))
            var members: [Int] = []
            for k in 1..<Int(min(g.size / 4, 1 << 16)) {
                let idx = Int(f.u32(Int(g.offset) + k * 4))
                if idx > 0, idx < shdrs.count { members.append(idx) }
            }
            var signature = ""
            if Int(g.link) < shdrs.count {
                let syms = readSymbolSection(shdrs[Int(g.link)])
                if Int(g.info) < syms.count {
                    let sym = syms[Int(g.info)]
                    // A section symbol as signature names the group by its section.
                    signature = sym.type == 3 && Int(sym.shndx) < shdrs.count ? shdrs[Int(sym.shndx)].name : sym.name
                }
            }
            let comdat = flags & 1 != 0
            let kept = !comdat || signature.isEmpty || seenSignatures.insert(signature).inserted
            if !kept { discarded.formUnion(members) }
            groups.append(ELFSectionGroup(signature: signature, isCOMDAT: comdat, sections: members, kept: kept))
        }
        for s in shdrs where s.isAlloc && s.size > 0 && !(s.isNoBits && s.isTLS) && !discarded.contains(s.index) {
            let align = max(1, min(s.align, 1 << 16))
            guard s.size < 1 << 40, cursor < 1 << 62 else { continue }
            cursor = (cursor + align - 1) / align * align
            relocatableAddress[s.index] = cursor
            var flags: UInt32 = 4
            if s.isWrite { flags |= 2 }
            if s.isExec { flags |= 1 }
            let fsz = s.isNoBits || !f.contains(s.offset, s.size) ? 0 : s.size
            loads.append((cursor, s.size, fsz > 0 ? s.offset : 0, fsz, flags, s.name.isEmpty ? "SECTION\(s.index)" : s.name))
            cursor += s.size
        }
        var layout = ELFObjectLayout()
        layout.sectionAddress = relocatableAddress
        layout.groups = groups
        layout.discardedSections = discarded
        // TLS template: .tdata sections, then .tbss, each at its alignment.
        var tlsCursor: UInt64 = 0
        for pass in 0..<2 {
            for s in shdrs where s.isAlloc && s.isTLS && s.isNoBits == (pass == 1) && !discarded.contains(s.index) {
                let a = max(1, min(s.align, 1 << 16))
                tlsCursor = (tlsCursor + a - 1) / a * a
                layout.tlsOffset[s.index] = tlsCursor
                layout.tlsAlignment = max(layout.tlsAlignment, a)
                tlsCursor += min(s.size, 1 << 32)
            }
        }
        layout.tlsSize = tlsCursor
        if !discarded.isEmpty {
            for st in shdrs where st.type == Self.SHT_SYMTAB {
                for sym in readSymbolSection(st) where !sym.name.isEmpty && sym.binding != 0 && sym.shndx != 0 && sym.shndx < 0xff00 {
                    guard !discarded.contains(Int(sym.shndx)), let base = relocatableAddress[Int(sym.shndx)] else { continue }
                    layout.keptDefinitions[sym.name] = layout.keptDefinitions[sym.name] ?? (base &+ sym.value)
                }
            }
        }
        let wordSize = UInt64(f.wordSize)
        func align(_ v: UInt64, _ a: UInt64) -> UInt64 { (v + a - 1) / a * a }

        // Symbols of every symbol table (objects normally have one .symtab).
        var undefined: [String] = []
        var seenUndefined = Set<String>()
        var referencesGOT = false
        var commons: [(String, UInt64, UInt64)] = []
        var seenCommon = Set<String>()
        for s in shdrs where s.type == Self.SHT_SYMTAB {
            for sym in readSymbolSection(s) where !sym.name.isEmpty && sym.type != 3 && sym.type != 4 {
                if sym.shndx == 0, sym.name == ObjectRelocator.globalOffsetTable { referencesGOT = true; continue }
                if sym.shndx == 0, sym.binding != 0, seenUndefined.insert(sym.name).inserted { undefined.append(sym.name) }
                if sym.shndx == Self.SHN_COMMON, seenCommon.insert(sym.name).inserted {
                    commons.append((sym.name, max(1, min(sym.value, 1 << 12)), min(sym.size, 1 << 32)))
                }
            }
        }
        if !commons.isEmpty, cursor < 1 << 62 {
            cursor = align(cursor, 16)
            let start = cursor
            for (name, a, size) in commons {
                cursor = align(cursor, a)
                layout.commonAddress[name] = cursor
                cursor += max(size, 1)
                guard cursor < 1 << 62 else { break }
            }
            objectAreas.append(ObjectArea(name: "COMMON", address: start, size: cursor - start, kind: .zeroFill, flags: 6))
            loads.append((start, cursor - start, 0, 0, 6, "COMMON"))
        }
        if !undefined.isEmpty, cursor < 1 << 62 {
            cursor = align(cursor, 16)
            let start = cursor
            layout.externalSlotSize = 8
            for name in undefined {
                layout.externalAddress[name] = cursor
                cursor += layout.externalSlotSize
            }
            objectAreas.append(ObjectArea(name: "EXTERNAL", address: start, size: cursor - start, kind: .symbolStubs, flags: 5))
            loads.append((start, cursor - start, 0, 0, 5, "EXTERNAL"))
        }

        // GOT slots for GOT-relative relocations (x86-64 GOTPCREL forms only when they cannot be
        // relaxed), and the GOT origin for GOTOFF/GOTPC/BASE_PREL references.
        if cursor < 1 << 62 {
            var targets: [UInt64] = []
            var seen = Set<UInt64>()
            var needsOrigin = referencesGOT
            let resolver = ObjectRelocator(f: f, arch: arch, shdrs: shdrs, layout: layout)
            let ws = f.wordSize
            for rs in shdrs where (rs.type == Self.SHT_RELA || rs.type == ObjectRelocator.SHT_REL) && Int(rs.info) < shdrs.count
                && shdrs[Int(rs.info)].isAlloc && f.contains(rs.offset, rs.size) {
                guard Int(rs.link) < shdrs.count else { continue }
                let syms = readSymbolSection(shdrs[Int(rs.link)])
                let target = shdrs[Int(rs.info)]
                let ent = max(Int(min(rs.entsize, 4096)), rs.type == Self.SHT_RELA ? 3 * ws : 2 * ws)
                for i in 0..<(Int(rs.size) / ent) {
                    let o = Int(rs.offset) + i * ent
                    let place = f.word(o)
                    let info = f.word(o + ws)
                    let type = f.is64 ? UInt32(truncatingIfNeeded: info) : UInt32(info & 0xff)
                    let si = f.is64 ? Int(info >> 32) : Int(info >> 8)
                    if ObjectRelocator.usesGOTOrigin(arch, type) { needsOrigin = true }
                    let gotpcrel = arch == .x86_64 && (type == 9 || type == 41 || type == 42)
                    guard gotpcrel || ObjectRelocator.needsGOTSlot(arch, type), si > 0, si < syms.count else { continue }
                    if ObjectRelocator.needsGOTSlot(arch, type) { needsOrigin = true }
                    if gotpcrel, type != 9, place >= 2, place < target.size, f.contains(target.offset + place - 2, 2) {
                        // Relaxable forms (mov/call/jmp through the GOT) need no slot.
                        let op = f.u8(Int(target.offset + place - 2)), modrm = f.u8(Int(target.offset + place - 1))
                        if (op == 0x8b && modrm & 0xc7 == 0x05) || (op == 0xff && (modrm == 0x15 || modrm == 0x25)) { continue }
                    }
                    guard let r = resolver.resolve(syms[si]), seen.insert(r.value).inserted else { continue }
                    targets.append(r.value)
                }
            }
            if !targets.isEmpty || needsOrigin {
                cursor = align(cursor, 16)
                let start = cursor
                layout.gotBase = start
                for t in targets {
                    layout.gotAddress[t] = cursor
                    cursor += wordSize
                }
                if targets.isEmpty { cursor += wordSize } // GOT[0] for an origin-only GOT
                objectAreas.append(ObjectArea(name: ".got", address: start, size: cursor - start, kind: .nonLazyPointers, flags: 6))
                loads.append((start, cursor - start, 0, 0, 6, ".got"))
            }
        }
        objectLayout = layout
    }

    /// Applies the relocations of allocated sections to the private mapping (once per mapping),
    /// so instruction and data bytes read by analysis, the decompiler and the native engines hold
    /// relocated values. Pointer-sized absolute relocations in data also become fixups; undefined
    /// symbols become import stubs in the EXTERNAL area; GOT slots become fixups/pointer imports.
    mutating func applyObjectRelocations(imports: inout ImportBuilder) -> [Address: Fixup] {
        guard let layout = objectLayout else { return [:] }
        var fixups: [Address: Fixup] = [:]
        var relocator = ObjectRelocator(f: f, arch: arch, shdrs: shdrs, layout: layout)
        let firstLoad = file.mark("elf-object-relocations")
        for t in shdrs where t.isAlloc && !t.isNoBits && t.size > 0 && t.size < 1 << 32 && f.contains(t.offset, t.size) {
            guard let base = relocatableAddress[t.index] else { continue }
            let tables = relocator.relocationSections(for: t.index)
            guard !tables.isEmpty else { continue }
            let original: [UInt8]
            if firstLoad {
                original = Array(UnsafeRawBufferPointer(rebasing: f.buf[Int(t.offset)..<Int(t.offset + t.size)]))
            } else {
                guard let disk = file.diskBytes(at: Int(t.offset), count: Int(t.size)) else { continue }
                original = disk
            }
            var buf = original
            let dataSection = !t.isExec
            relocator.relaxedPlaces = []
            relocator.pendingTLSCall = false
            for rs in tables {
                for r in relocator.apply(table: rs, to: &buf, base: base) {
                    guard dataSection, r.pointer else { continue }
                    if let ext = r.external {
                        fixups[r.place] = .bind(importIndex: imports.intern(ext), addend: r.addend)
                    } else {
                        fixups[r.place] = .rebase(target: r.target)
                    }
                }
            }
            if firstLoad, buf != original { _ = file.writePrivate(buf, at: Int(t.offset)) }
        }
        // Import stubs for undefined symbols.
        for (name, addr) in layout.externalAddress.sorted(by: { $0.value < $1.value }) {
            _ = imports.intern(name)
            imports.refs.append(ImportRef(name: name, library: nil, address: addr, site: .stub))
        }
        // GOT slots: rebase to local targets, bind (and name) external ones.
        let externalByAddress = Dictionary(layout.externalAddress.map { ($0.value, $0.key) }, uniquingKeysWith: { a, _ in a })
        for (target, slot) in layout.gotAddress {
            if let ext = externalByAddress[target] {
                fixups[slot] = .bind(importIndex: imports.intern(ext), addend: 0)
                imports.refs.append(ImportRef(name: ext, library: nil, address: slot, site: .pointer))
            } else {
                fixups[slot] = .rebase(target: target)
            }
        }
        return fixups
    }

    /// ARM: `TMode` per address range from `$a`/`$t`/`$d` mapping symbols and the Thumb bit of
    /// function symbols, covering every executable section (gaps take the language default).
    func armContextRanges(sections: [Section], defaultThumb: Bool) -> [ContextRange] {
        guard arch == .arm else { return [] }
        // Address → mode; nil keeps the mode in force ($d data inside code). Mapping symbols win
        // over function symbols at the same address.
        var points: [UInt64: UInt32?] = [:]
        var mapping = Set<UInt64>()
        var functionPoints: [(UInt64, UInt32)] = []
        for s in shdrs where s.type == Self.SHT_SYMTAB || s.type == Self.SHT_DYNSYM {
            for sym in readSymbolSection(s) where sym.shndx != 0 && sym.shndx < 0xff00 {
                let raw: UInt64
                if f.type == Self.ET_REL {
                    guard let b = relocatableAddress[Int(sym.shndx)] else { continue }
                    raw = b &+ sym.value
                } else {
                    raw = sym.value &+ slide
                }
                if Self.isARMMappingSymbol(sym.name) {
                    let c = sym.name.utf8.dropFirst().first
                    if c == UInt8(ascii: "a") { points[raw] = .some(0); mapping.insert(raw) }
                    else if c == UInt8(ascii: "t") { points[raw] = .some(1); mapping.insert(raw) }
                    else if c == UInt8(ascii: "d") { if points[raw] == nil { points[raw] = .some(nil) } }
                } else if sym.type == 2 || sym.type == 10 {
                    functionPoints.append((raw & ~1, raw & 1 != 0 ? 1 : 0))
                }
            }
        }
        for (a, m) in functionPoints where !mapping.contains(a) { points[a] = .some(m) }
        // Without any mode information the ranges still cover the code in the default mode, so
        // analysis can record BLX targets that switch mode.
        let sorted = points.sorted { $0.key < $1.key }
        let dflt: UInt32 = defaultThumb ? 1 : 0
        var out: [ContextRange] = []
        // Every executable section is covered by explicit ranges, so a mode switch the engine
        // commits at a branch target stops at the next known boundary.
        for sec in sections where sec.kind == .code || sec.kind == .symbolStubs {
            guard sec.segment != "EXTERNAL" else { continue }
            let lo = sec.address, hi = sec.address &+ sec.size
            var cur = lo
            var mode = dflt
            for (a, m) in sorted where a >= lo && a < hi {
                if a > cur { out.append(ContextRange(name: "TMode", start: cur, end: a, value: mode)) }
                cur = a
                if let m { mode = m }
            }
            if hi > cur { out.append(ContextRange(name: "TMode", start: cur, end: hi, value: mode)) }
        }
        return out
    }
}
