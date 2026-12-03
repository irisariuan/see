import SeeCore
import Synchronization

// MARK: - Abbreviations

struct AttrSpec: Sendable {
    let attr: UInt16
    let form: UInt16
    let implicitConst: Int64
}

struct Abbrev: Sendable {
    let tag: UInt16
    let hasChildren: Bool
    let specs: [AttrSpec]
}

/// One abbreviation table (`.debug_abbrev` at some offset). Codes are usually dense from 1.
final class AbbrevTable: Sendable {
    private let dense: [Abbrev?]
    private let sparse: [UInt64: Abbrev]

    init(section: DWBuf, offset: UInt64) throws(DWARFError) {
        var c = DWCursor(section, offset: Int(offset))
        var dense: [Abbrev?] = [nil]
        var sparse: [UInt64: Abbrev] = [:]
        while true {
            let code = try c.uleb()
            if code == 0 { break }
            let tag = UInt16(truncatingIfNeeded: try c.uleb())
            let children = try c.u8() != 0
            var specs: [AttrSpec] = []
            while true {
                let attr = try c.uleb(), form = try c.uleb()
                if attr == 0 && form == 0 { break }
                let ic: Int64 = form == UInt64(DW.FORM.implicit_const) ? try c.sleb() : 0
                specs.append(AttrSpec(attr: UInt16(truncatingIfNeeded: attr), form: UInt16(truncatingIfNeeded: form), implicitConst: ic))
            }
            let a = Abbrev(tag: tag, hasChildren: children, specs: specs)
            if code == UInt64(dense.count) && code < 1 << 20 { dense.append(a) } else { sparse[code] = a }
        }
        self.dense = dense
        self.sparse = sparse
    }

    @inline(__always) func get(_ code: UInt64) -> Abbrev? {
        code < UInt64(dense.count) ? dense[Int(code)] : sparse[code]
    }
}

// MARK: - Form values

/// A decoded attribute value. A plain struct (no optionals/payload enums) so a DIE's
/// attributes can be reset cheaply between DIEs.
struct FV {
    enum K: UInt8 {
        case none, uint, sint, addr, addrx, strp, lineStrp, strx, inlineStr, ref, sig8, block, exprloc
        case flag, secOffset, loclistx, rnglistx, data16, strpSup
    }
    var k: K = .none
    /// Value, section offset, or start offset of a block/string.
    var a: UInt64 = 0
    /// Block length, or the byte width of a dataN constant (0 for LEB forms).
    var b: UInt64 = 0

    @inline(__always) var isSet: Bool { k != .none }

    /// Constant as unsigned (data, udata, sdata, implicit_const).
    var unsigned: UInt64? {
        switch k {
        case .uint, .sint, .secOffset: a
        default: nil
        }
    }

    /// Constant as signed: dataN values are sign-extended from their width.
    var signed: Int64? {
        switch k {
        case .sint: Int64(bitPattern: a)
        case .uint:
            switch b {
            case 1: Int64(Int8(truncatingIfNeeded: a))
            case 2: Int64(Int16(truncatingIfNeeded: a))
            case 4: Int64(Int32(truncatingIfNeeded: a))
            default: Int64(bitPattern: a)
            }
        default: nil
        }
    }

    var isConstantClass: Bool { k == .uint || k == .sint }
}

/// Bit in a global DIE reference marking `.debug_types` (DWARF 4 type units).
let typesSectionFlag: UInt64 = 1 << 63
/// Bits 48–62 of a global DIE reference tag the file it belongs to when one debug-info object
/// combines several files (split-DWARF `.dwo` files, the object files of a Mach-O debug map).
/// 0 is the main file.
let fileTagShift: UInt64 = 48
let refOffsetMask: UInt64 = (1 << fileTagShift) - 1
/// File tag of the supplementary (`dwz`) file: the highest tag, so it never meets a split or object file's.
let supFileTag: UInt64 = 0x7fff << fileTagShift

// MARK: - Units

/// One unit header in `.debug_info` (or `.debug_types`), plus the base attributes of its root DIE.
struct Unit: Sendable {
    var index: Int
    var section: DWARFSectionKind
    var offset: Int
    var end: Int
    var version: UInt16
    var unitType: UInt8
    var addressSize: Int
    var is64: Bool
    var abbrevOffset: UInt64
    var firstDIE: Int
    var typeSignature: UInt64?
    var typeOffset: UInt64?

    // From the root DIE.
    var rootTag: UInt16 = 0
    var name: String?
    var producer: String?
    var language: UInt64?
    var compDir: String?
    var stmtList: UInt64?
    var baseAddress: UInt64 = 0
    var lowPC: UInt64?
    var highPC: UInt64?
    var rangesValue = FV()
    var strOffsetsBase: UInt64
    var addrBase: UInt64
    var rnglistsBase: UInt64
    var loclistsBase: UInt64
    var dwoName: String?
    /// Split DWARF: the id pairing a skeleton unit with its split unit (DWARF 5 header or
    /// `DW_AT_GNU_dwo_id`).
    var dwoID: UInt64?
    /// `DW_AT_GNU_ranges_base` of a GNU (DWARF 4) skeleton unit.
    var gnuRangesBase: UInt64?
    /// `fileTagShift`-shifted tag of the file this unit belongs to.
    var fileTag: UInt64 = 0

    var offsetSize: Int { is64 ? 8 : 4 }
    var refAddrSize: Int { version <= 2 ? addressSize : offsetSize }
    var sectionFlag: UInt64 { (section == .types ? typesSectionFlag : 0) | fileTag }
    var isSplitUnit: Bool { unitType == DW.UT.split_compile || unitType == DW.UT.split_type }
    var isTypeUnit: Bool { typeSignature != nil }

    func globalRef(_ unitRelative: UInt64) -> UInt64 { (UInt64(offset) &+ unitRelative) | sectionFlag }

    /// Parses the header at `offset`. Returns nil for a zero-length padding unit.
    static func header(section: DWBuf, kind: DWARFSectionKind, offset: Int, index: Int) throws(DWARFError) -> Unit {
        var c = DWCursor(section, offset: offset)
        let (len, is64) = try c.initialLength()
        let afterLength = c.pos
        let end = afterLength + Int(len)
        guard len > 0, end <= section.count else { throw DWARFError("unit at 0x\(String(offset, radix: 16)) overruns its section") }
        let version = try c.u16()
        guard (2...5).contains(version) else { throw DWARFError("unsupported DWARF version \(version) at 0x\(String(offset, radix: 16))") }
        var unitType = DW.UT.compile
        var addrSize = 8
        var abbrev: UInt64 = 0
        var sig: UInt64?
        var typeOff: UInt64?
        var dwoID: UInt64?
        if version >= 5 {
            unitType = try c.u8()
            addrSize = Int(try c.u8())
            abbrev = try c.uint(size: is64 ? 8 : 4)
            switch unitType {
            case DW.UT.type, DW.UT.split_type:
                sig = try c.u64()
                typeOff = try c.uint(size: is64 ? 8 : 4)
            case DW.UT.skeleton, DW.UT.split_compile:
                dwoID = try c.u64()
            default: break
            }
        } else {
            abbrev = try c.uint(size: is64 ? 8 : 4)
            addrSize = Int(try c.u8())
            if kind == .types {
                unitType = DW.UT.type
                sig = try c.u64()
                typeOff = try c.uint(size: is64 ? 8 : 4)
            }
        }
        guard addrSize == 4 || addrSize == 8 || addrSize == 2 else { throw DWARFError("unsupported address size \(addrSize)") }
        // Defaults for DWARF 5 bases when the root DIE omits them (header size of the first
        // contribution). GNU split DWARF 4 string offsets have no header.
        let hdr: UInt64 = is64 ? 16 : 8
        var u = Unit(index: index, section: kind, offset: offset, end: end, version: version, unitType: unitType, addressSize: addrSize,
                     is64: is64, abbrevOffset: abbrev, firstDIE: c.pos, typeSignature: sig, typeOffset: typeOff,
                     strOffsetsBase: version >= 5 ? hdr : 0, addrBase: version >= 5 ? hdr : 0,
                     rnglistsBase: is64 ? 20 : 12, loclistsBase: is64 ? 20 : 12)
        u.dwoID = dwoID
        return u
    }
}

// MARK: - DIE attribute collection

/// The attributes the extractor looks at, decoded for one DIE.
struct DIEInfo {
    var name = FV(), linkageName = FV(), lowPC = FV(), highPC = FV(), ranges = FV(), location = FV(), frameBase = FV()
    var type = FV(), byteSize = FV(), bitSize = FV(), bitOffset = FV(), dataBitOffset = FV(), memberLocation = FV()
    var declFile = FV(), declLine = FV(), constValue = FV(), upperBound = FV(), lowerBound = FV(), count = FV()
    var abstractOrigin = FV(), specification = FV(), encoding = FV(), inline = FV()
    var callFile = FV(), callLine = FV(), callColumn = FV(), entryPC = FV()
    var producer = FV(), language = FV(), compDir = FV(), stmtList = FV()
    var strOffsetsBase = FV(), addrBase = FV(), rnglistsBase = FV(), loclistsBase = FV(), dwoName = FV()
    var containingType = FV(), signature = FV(), accessibility = FV(), dwoID = FV()
    var external = false, declaration = false, artificial = false, enumClass = false
}

extension Unit {
    /// Reads one attribute value.
    @inline(__always)
    func readForm(_ form: UInt16, _ spec: AttrSpec, _ c: inout DWCursor) throws(DWARFError) -> FV {
        switch form {
        case DW.FORM.addr: return FV(k: .addr, a: try c.uint(size: addressSize))
        case DW.FORM.data1: return FV(k: .uint, a: UInt64(try c.u8()), b: 1)
        case DW.FORM.data2: return FV(k: .uint, a: UInt64(try c.u16()), b: 2)
        case DW.FORM.data4: return FV(k: .uint, a: UInt64(try c.u32()), b: 4)
        case DW.FORM.data8: return FV(k: .uint, a: try c.u64(), b: 8)
        case DW.FORM.data16: let p = c.pos; try c.skip(16); return FV(k: .data16, a: UInt64(p), b: 16)
        case DW.FORM.sdata: return FV(k: .sint, a: UInt64(bitPattern: try c.sleb()))
        case DW.FORM.udata: return FV(k: .uint, a: try c.uleb())
        case DW.FORM.string: return FV(k: .inlineStr, a: UInt64(try c.skipCString()))
        case DW.FORM.strp: return FV(k: .strp, a: try c.uint(size: offsetSize))
        case DW.FORM.line_strp: return FV(k: .lineStrp, a: try c.uint(size: offsetSize))
        case DW.FORM.strx, DW.FORM.GNU_str_index: return FV(k: .strx, a: try c.uleb())
        case DW.FORM.strx1: return FV(k: .strx, a: UInt64(try c.u8()))
        case DW.FORM.strx2: return FV(k: .strx, a: UInt64(try c.u16()))
        case DW.FORM.strx3: return FV(k: .strx, a: UInt64(try c.u24()))
        case DW.FORM.strx4: return FV(k: .strx, a: UInt64(try c.u32()))
        case DW.FORM.addrx, DW.FORM.GNU_addr_index: return FV(k: .addrx, a: try c.uleb())
        case DW.FORM.addrx1: return FV(k: .addrx, a: UInt64(try c.u8()))
        case DW.FORM.addrx2: return FV(k: .addrx, a: UInt64(try c.u16()))
        case DW.FORM.addrx3: return FV(k: .addrx, a: UInt64(try c.u24()))
        case DW.FORM.addrx4: return FV(k: .addrx, a: UInt64(try c.u32()))
        case DW.FORM.ref1: return FV(k: .ref, a: globalRef(UInt64(try c.u8())))
        case DW.FORM.ref2: return FV(k: .ref, a: globalRef(UInt64(try c.u16())))
        case DW.FORM.ref4: return FV(k: .ref, a: globalRef(UInt64(try c.u32())))
        case DW.FORM.ref8: return FV(k: .ref, a: globalRef(try c.u64()))
        case DW.FORM.ref_udata: return FV(k: .ref, a: globalRef(try c.uleb()))
        case DW.FORM.ref_addr: return FV(k: .ref, a: try c.uint(size: refAddrSize) | fileTag) // always .debug_info
        case DW.FORM.ref_sig8: return FV(k: .sig8, a: try c.u64())
        // Supplementary (dwz) file: references carry its file tag, strings come from its .debug_str.
        case DW.FORM.ref_sup4: return FV(k: .ref, a: UInt64(try c.u32()) | supFileTag)
        case DW.FORM.ref_sup8: return FV(k: .ref, a: try c.u64() | supFileTag)
        case DW.FORM.GNU_ref_alt: return FV(k: .ref, a: try c.uint(size: offsetSize) | supFileTag)
        case DW.FORM.strp_sup, DW.FORM.GNU_strp_alt: return FV(k: .strpSup, a: try c.uint(size: offsetSize))
        case DW.FORM.block1: let n = Int(try c.u8()); let p = c.pos; try c.skip(n); return FV(k: .block, a: UInt64(p), b: UInt64(n))
        case DW.FORM.block2: let n = Int(try c.u16()); let p = c.pos; try c.skip(n); return FV(k: .block, a: UInt64(p), b: UInt64(n))
        case DW.FORM.block4: let n = Int(try c.u32()); let p = c.pos; try c.skip(n); return FV(k: .block, a: UInt64(p), b: UInt64(n))
        case DW.FORM.block: let n = Int(try c.uleb()); let p = c.pos; try c.skip(n); return FV(k: .block, a: UInt64(p), b: UInt64(n))
        case DW.FORM.exprloc: let n = Int(try c.uleb()); let p = c.pos; try c.skip(n); return FV(k: .exprloc, a: UInt64(p), b: UInt64(n))
        case DW.FORM.flag: return FV(k: .flag, a: UInt64(try c.u8()))
        case DW.FORM.flag_present: return FV(k: .flag, a: 1)
        case DW.FORM.sec_offset: return FV(k: .secOffset, a: try c.uint(size: offsetSize))
        case DW.FORM.implicit_const: return FV(k: .sint, a: UInt64(bitPattern: spec.implicitConst))
        case DW.FORM.loclistx: return FV(k: .loclistx, a: try c.uleb())
        case DW.FORM.rnglistx: return FV(k: .rnglistx, a: try c.uleb())
        case DW.FORM.indirect:
            let f = UInt16(truncatingIfNeeded: try c.uleb())
            return try readForm(f, spec, &c)
        default:
            throw DWARFError("unknown DW_FORM 0x\(String(form, radix: 16)) in unit at 0x\(String(offset, radix: 16))")
        }
    }

    /// Skips one attribute value without decoding it.
    @inline(__always)
    func skipForm(_ form: UInt16, _ c: inout DWCursor) throws(DWARFError) {
        switch form {
        case DW.FORM.flag_present, DW.FORM.implicit_const: return
        case DW.FORM.data1, DW.FORM.ref1, DW.FORM.flag, DW.FORM.strx1, DW.FORM.addrx1: try c.skip(1)
        case DW.FORM.data2, DW.FORM.ref2, DW.FORM.strx2, DW.FORM.addrx2: try c.skip(2)
        case DW.FORM.strx3, DW.FORM.addrx3: try c.skip(3)
        case DW.FORM.data4, DW.FORM.ref4, DW.FORM.strx4, DW.FORM.addrx4, DW.FORM.ref_sup4: try c.skip(4)
        case DW.FORM.data8, DW.FORM.ref8, DW.FORM.ref_sig8, DW.FORM.ref_sup8: try c.skip(8)
        case DW.FORM.data16: try c.skip(16)
        case DW.FORM.addr: try c.skip(addressSize)
        case DW.FORM.strp, DW.FORM.line_strp, DW.FORM.sec_offset, DW.FORM.GNU_ref_alt, DW.FORM.GNU_strp_alt, DW.FORM.strp_sup: try c.skip(offsetSize)
        case DW.FORM.ref_addr: try c.skip(refAddrSize)
        case DW.FORM.sdata, DW.FORM.udata, DW.FORM.ref_udata, DW.FORM.strx, DW.FORM.addrx, DW.FORM.loclistx,
             DW.FORM.rnglistx, DW.FORM.GNU_str_index, DW.FORM.GNU_addr_index:
            _ = try c.uleb()
        case DW.FORM.string: _ = try c.skipCString()
        case DW.FORM.block1: try c.skip(Int(try c.u8()))
        case DW.FORM.block2: try c.skip(Int(try c.u16()))
        case DW.FORM.block4: try c.skip(Int(try c.u32()))
        case DW.FORM.block, DW.FORM.exprloc: try c.skip(Int(try c.uleb()))
        case DW.FORM.indirect: try skipForm(UInt16(truncatingIfNeeded: try c.uleb()), &c)
        default: throw DWARFError("unknown DW_FORM 0x\(String(form, radix: 16)) in unit at 0x\(String(offset, radix: 16))")
        }
    }

    /// Decodes the attributes of one DIE into `d` (the cursor is just past the abbrev code).
    func readAttributes(_ abbrev: Abbrev, _ c: inout DWCursor, into d: inout DIEInfo) throws(DWARFError) {
        for s in abbrev.specs {
            switch s.attr {
            case DW.AT.name: d.name = try readForm(s.form, s, &c)
            case DW.AT.linkage_name, DW.AT.MIPS_linkage_name: d.linkageName = try readForm(s.form, s, &c)
            case DW.AT.low_pc: d.lowPC = try readForm(s.form, s, &c)
            case DW.AT.high_pc: d.highPC = try readForm(s.form, s, &c)
            case DW.AT.ranges: d.ranges = try readForm(s.form, s, &c)
            case DW.AT.location: d.location = try readForm(s.form, s, &c)
            case DW.AT.frame_base: d.frameBase = try readForm(s.form, s, &c)
            case DW.AT.type: d.type = try readForm(s.form, s, &c)
            case DW.AT.byte_size: d.byteSize = try readForm(s.form, s, &c)
            case DW.AT.bit_size: d.bitSize = try readForm(s.form, s, &c)
            case DW.AT.bit_offset: d.bitOffset = try readForm(s.form, s, &c)
            case DW.AT.data_bit_offset: d.dataBitOffset = try readForm(s.form, s, &c)
            case DW.AT.data_member_location: d.memberLocation = try readForm(s.form, s, &c)
            case DW.AT.decl_file: d.declFile = try readForm(s.form, s, &c)
            case DW.AT.decl_line: d.declLine = try readForm(s.form, s, &c)
            case DW.AT.const_value: d.constValue = try readForm(s.form, s, &c)
            case DW.AT.upper_bound: d.upperBound = try readForm(s.form, s, &c)
            case DW.AT.lower_bound: d.lowerBound = try readForm(s.form, s, &c)
            case DW.AT.count: d.count = try readForm(s.form, s, &c)
            case DW.AT.abstract_origin: d.abstractOrigin = try readForm(s.form, s, &c)
            case DW.AT.specification: d.specification = try readForm(s.form, s, &c)
            case DW.AT.encoding: d.encoding = try readForm(s.form, s, &c)
            case DW.AT.inline: d.inline = try readForm(s.form, s, &c)
            case DW.AT.call_file: d.callFile = try readForm(s.form, s, &c)
            case DW.AT.call_line: d.callLine = try readForm(s.form, s, &c)
            case DW.AT.call_column: d.callColumn = try readForm(s.form, s, &c)
            case DW.AT.entry_pc: d.entryPC = try readForm(s.form, s, &c)
            case DW.AT.producer: d.producer = try readForm(s.form, s, &c)
            case DW.AT.language: d.language = try readForm(s.form, s, &c)
            case DW.AT.comp_dir: d.compDir = try readForm(s.form, s, &c)
            case DW.AT.stmt_list: d.stmtList = try readForm(s.form, s, &c)
            case DW.AT.str_offsets_base: d.strOffsetsBase = try readForm(s.form, s, &c)
            case DW.AT.addr_base, DW.AT.GNU_addr_base: d.addrBase = try readForm(s.form, s, &c)
            case DW.AT.rnglists_base, DW.AT.GNU_ranges_base: d.rnglistsBase = try readForm(s.form, s, &c)
            case DW.AT.loclists_base: d.loclistsBase = try readForm(s.form, s, &c)
            case DW.AT.dwo_name, DW.AT.GNU_dwo_name: d.dwoName = try readForm(s.form, s, &c)
            case DW.AT.GNU_dwo_id: d.dwoID = try readForm(s.form, s, &c)
            case DW.AT.containing_type: d.containingType = try readForm(s.form, s, &c)
            case DW.AT.signature: d.signature = try readForm(s.form, s, &c)
            case DW.AT.accessibility: d.accessibility = try readForm(s.form, s, &c)
            case DW.AT.external: d.external = try readForm(s.form, s, &c).a != 0
            case DW.AT.declaration: d.declaration = try readForm(s.form, s, &c).a != 0
            case DW.AT.artificial: d.artificial = try readForm(s.form, s, &c).a != 0
            case DW.AT.enum_class: d.enumClass = try readForm(s.form, s, &c).a != 0
            default: try skipForm(s.form, &c)
            }
        }
    }

    /// Skips all attributes of one DIE.
    @inline(__always)
    func skipAttributes(_ abbrev: Abbrev, _ c: inout DWCursor) throws(DWARFError) {
        for s in abbrev.specs { try skipForm(s.form, &c) }
    }
}
