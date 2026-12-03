import SeeCore
import SeeLoaders
import Foundation
import Synchronization

/// Shared parsing state for one debug-info file: the unit index, cached abbreviation tables
/// and file tables, and the value decoders (strings, addresses, ranges, locations).
final class DWARFContext: @unchecked Sendable {
    let sections: DWARFSections
    let architecture: String
    private(set) var units: [Unit] = []
    /// Offsets of `.debug_info` units (sorted), parallel to `infoUnitIndices`.
    private var infoStarts: [Int] = []
    private var infoUnitIndices: [Int] = []
    private var typesStarts: [Int] = []
    private var typesUnitIndices: [Int] = []
    private(set) var typeSignatures: [UInt64: UInt64] = [:]
    private(set) var diagnostics: [DWARFDiagnostic] = []

    private let abbrevCache = Mutex<[UInt64: AbbrevTable]>([:])
    private let fileCache = Mutex<[Int: [String]]>([:])
    /// `fileTagShift`-shifted tag put on every DIE reference of this file.
    let fileTag: UInt64
    /// Split DWARF: the skeleton units (from the main file) whose split units live here.
    let skeletons: [UInt64: SkeletonUnit]

    /// What a split unit takes from its skeleton in the main file.
    struct SkeletonUnit: Sendable {
        var dwoID: UInt64?
        var dwoName: String?
        var name: String?
        var compDir: String?
        var addrBase: UInt64
        /// `DW_AT_GNU_ranges_base`: added to `DW_AT_ranges` offsets of a GNU split unit.
        var rangesBase: UInt64?
        var lowPC: UInt64?
        var stmtList: UInt64?
        var unitOffset: Int
    }

    /// The supplementary (`dwz`) file's context, which `GNU_ref_alt`/`ref_sup` references and
    /// `GNU_strp_alt`/`strp_sup` strings point into.
    let supplementary: DWARFContext?

    init(sections: DWARFSections, fileTag: UInt64 = 0, skeletons: [UInt64: SkeletonUnit] = [:], supplementary: DWARFContext? = nil) {
        self.sections = sections
        self.fileTag = fileTag
        self.skeletons = skeletons
        self.supplementary = supplementary
        architecture = sections.architecture
        diagnostics = sections.notes.map { DWARFDiagnostic(unitOffset: 0, message: $0) }
        indexUnits()
    }

    /// Skeleton units of this (main) file: units that point at a `.dwo` file.
    var skeletonUnits: [SkeletonUnit] {
        units.compactMap { u in
            guard u.unitType == DW.UT.skeleton || (u.dwoName != nil && !u.isSplitUnit) else { return nil }
            return SkeletonUnit(dwoID: u.dwoID, dwoName: u.dwoName, name: u.name, compDir: u.compDir, addrBase: u.addrBase,
                                rangesBase: u.gnuRangesBase, lowPC: u.lowPC, stmtList: u.stmtList,
                                unitOffset: u.offset)
        }
    }

    /// Adds type-unit signatures found in other files of a split-DWARF package.
    func importSignatures(_ other: [UInt64: UInt64]) {
        typeSignatures.merge(other) { mine, _ in mine }
    }

    // MARK: Unit index

    private func indexUnits() {
        var headers: [Unit] = []
        for kind in [DWARFSectionKind.info, .types] where sections.has(kind) {
            let sec = sections[kind]
            var off = 0
            while off + 4 <= sec.count {
                do {
                    var u = try Unit.header(section: sec, kind: kind, offset: off, index: headers.count)
                    u.fileTag = fileTag
                    headers.append(u)
                    off = u.end
                } catch {
                    diagnostics.append(DWARFDiagnostic(unitOffset: UInt64(off), message: error.message))
                    // Skip the unit if its length is readable; otherwise stop scanning this section.
                    var c = DWCursor(sec, offset: off)
                    guard let (len, _) = try? c.initialLength(), len > 0, c.pos + Int(len) <= sec.count else { break }
                    off = c.pos + Int(len)
                }
            }
        }
        // Root DIEs (names, producers, bases) in parallel.
        let n = headers.count
        let out = UnsafeMutableBufferPointer<Unit>.allocate(capacity: n)
        _ = out.initialize(from: headers)
        let errs = Mutex<[DWARFDiagnostic]>([])
        nonisolated(unsafe) let buf = out
        DispatchQueue.concurrentPerform(iterations: n) { i in
            do { try self.readRoot(&buf[i]) } catch {
                errs.withLock { $0.append(DWARFDiagnostic(unitOffset: UInt64(buf[i].offset), message: error.message)) }
            }
        }
        units = Array(out)
        out.deinitialize()
        out.deallocate()
        diagnostics += errs.withLock { $0 }
        for u in units {
            if u.section == .info { infoStarts.append(u.offset); infoUnitIndices.append(u.index) }
            else { typesStarts.append(u.offset); typesUnitIndices.append(u.index) }
            if let sig = u.typeSignature, let to = u.typeOffset { typeSignatures[sig] = u.globalRef(to) }
        }
    }

    private func readRoot(_ u: inout Unit) throws(DWARFError) {
        let table = try abbrevs(u)
        var c = DWCursor(sections[u.section], from: u.firstDIE, to: u.end)
        let code = try c.uleb()
        guard code != 0, let ab = table.get(code) else { return }
        var d = DIEInfo()
        try u.readAttributes(ab, &c, into: &d)
        u.rootTag = ab.tag
        if let v = d.strOffsetsBase.unsigned { u.strOffsetsBase = v }
        if let v = d.addrBase.unsigned { u.addrBase = v }
        if let v = d.rnglistsBase.unsigned { u.rnglistsBase = v }
        if let v = d.loclistsBase.unsigned { u.loclistsBase = v }
        u.name = string(d.name, u)
        u.producer = string(d.producer, u)
        u.compDir = string(d.compDir, u)
        u.dwoName = string(d.dwoName, u)
        u.language = d.language.unsigned
        u.stmtList = d.stmtList.unsigned
        u.lowPC = address(d.lowPC, u)
        u.baseAddress = u.lowPC ?? 0
        if let lo = u.lowPC { u.highPC = highPC(d.highPC, low: lo, u) }
        u.rangesValue = d.ranges
        if u.dwoID == nil { u.dwoID = d.dwoID.unsigned }
        if u.version < 5 { u.gnuRangesBase = d.rnglistsBase.unsigned }
        // GNU split DWARF 4 marks split units only by living in a .dwo file.
        if sections.isSplit, u.version < 5, u.rootTag == DW.TAG.compile_unit { u.unitType = DW.UT.split_compile }
        if u.isSplitUnit, u.unitType == DW.UT.split_compile, let sk = skeleton(for: u) {
            u.addrBase = sk.addrBase
            if let rb = sk.rangesBase { u.rnglistsBase = rb }
            if u.lowPC == nil, let lo = sk.lowPC { u.lowPC = lo; u.baseAddress = lo }
            if u.compDir == nil { u.compDir = sk.compDir }
            if u.name == nil { u.name = sk.name }
            // Without a .debug_line.dwo, file numbers refer to the skeleton's line table.
            if u.stmtList == nil, sections.borrowed(.line) { u.stmtList = sk.stmtList }
        }
    }

    /// The skeleton of a split unit: by dwo id, or the only one when the file has one unit.
    func skeleton(for u: Unit) -> SkeletonUnit? {
        if let id = u.dwoID, let s = skeletons[id] { return s }
        return skeletons.count == 1 ? skeletons.values.first : nil
    }

    /// The context a unit belongs to: this one, or the supplementary file's.
    @inline(__always) private func owner(_ u: Unit) -> DWARFContext? {
        u.fileTag == fileTag ? nil : (u.fileTag == supFileTag ? supplementary : nil)
    }

    func abbrevs(_ u: Unit) throws(DWARFError) -> AbbrevTable {
        if let o = owner(u) { return try o.abbrevs(u) }
        if let t = abbrevCache.withLock({ $0[u.abbrevOffset] }) { return t }
        let t = try AbbrevTable(section: sections[.abbrev], offset: u.abbrevOffset)
        abbrevCache.withLock { $0[u.abbrevOffset] = t }
        return t
    }

    /// The unit containing a global DIE reference.
    func unit(containing ref: UInt64) -> Unit? {
        let isTypes = ref & typesSectionFlag != 0
        let tag = ref & ~typesSectionFlag & ~refOffsetMask
        if tag == supFileTag, fileTag != supFileTag { return supplementary?.unit(containing: ref) }
        guard tag == fileTag else { return nil }
        let off = Int(ref & refOffsetMask)
        let starts = isTypes ? typesStarts : infoStarts
        let idx = isTypes ? typesUnitIndices : infoUnitIndices
        var lo = 0, hi = starts.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if starts[mid] <= off { lo = mid + 1 } else { hi = mid }
        }
        guard lo > 0 else { return nil }
        let u = units[idx[lo - 1]]
        return off < u.end ? u : nil
    }

    /// Reads the DIE at a global reference: its tag and decoded attributes.
    func readDIE(at ref: UInt64) -> (unit: Unit, tag: UInt16, info: DIEInfo)? {
        guard let u = unit(containing: ref), let table = try? abbrevs(u) else { return nil }
        var c = DWCursor((owner(u)?.sections ?? sections)[u.section], from: Int(ref & refOffsetMask), to: u.end)
        guard let code = try? c.uleb(), code != 0, let ab = table.get(code) else { return nil }
        var d = DIEInfo()
        guard (try? u.readAttributes(ab, &c, into: &d)) != nil else { return nil }
        return (u, ab.tag, d)
    }

    // MARK: Values

    func string(_ v: FV, _ u: Unit) -> String? {
        if let o = owner(u) { return o.string(v, u) }
        switch v.k {
        case .strpSup: return (supplementary?.sections ?? sections).cString(.str, at: v.a)
        case .inlineStr:
            let c = DWCursor(sections[u.section])
            return c.string(at: Int(v.a))
        case .strp: return sections.cString(.str, at: v.a)
        case .lineStrp: return sections.cString(.lineStr, at: v.a)
        case .strx:
            var c = DWCursor(sections[.strOffsets], offset: Int(u.strOffsetsBase + v.a * UInt64(u.offsetSize)))
            guard let off = try? c.uint(size: u.offsetSize) else { return nil }
            return sections.cString(.str, at: off)
        default: return nil
        }
    }

    func addressIndex(_ i: UInt64, _ u: Unit) -> UInt64? {
        var c = DWCursor(sections[.addr], offset: Int(u.addrBase + i * UInt64(u.addressSize)))
        return try? c.uint(size: u.addressSize)
    }

    func address(_ v: FV, _ u: Unit) -> UInt64? {
        switch v.k {
        case .addr: v.a
        case .addrx: addressIndex(v.a, u)
        default: nil
        }
    }

    func highPC(_ v: FV, low: UInt64, _ u: Unit) -> UInt64? {
        if v.isConstantClass { return low &+ v.a }
        return address(v, u)
    }

    func typeID(_ v: FV) -> DWARFTypeID? {
        switch v.k {
        case .ref: DWARFTypeID(rawValue: v.a)
        case .sig8: typeSignatures[v.a].map { DWARFTypeID(rawValue: $0) }
        default: nil
        }
    }

    func ref(_ v: FV) -> UInt64? {
        switch v.k {
        case .ref: v.a
        case .sig8: typeSignatures[v.a]
        default: nil
        }
    }

    /// The code ranges of a DIE (low/high PC or DW_AT_ranges).
    func ranges(_ d: DIEInfo, _ u: Unit) -> [DWARFRange] {
        if let lo = address(d.lowPC, u) {
            if let hi = highPC(d.highPC, low: lo, u), hi > lo { return [DWARFRange(low: lo, high: hi)] }
            if !d.ranges.isSet { return [DWARFRange(low: lo, high: lo)] }
        }
        guard d.ranges.isSet else { return [] }
        return rangeList(d.ranges, u)
    }

    func rangeList(_ v: FV, _ u: Unit) -> [DWARFRange] {
        do {
            switch v.k {
            case .rnglistx:
                let base = u.rnglistsBase
                var c = DWCursor(sections[.rnglists], offset: Int(base + v.a * UInt64(u.offsetSize)))
                let rel = try c.uint(size: u.offsetSize)
                return try rnglist(at: base + rel, u)
            case .secOffset, .uint:
                if u.version >= 5 { return try rnglist(at: v.a, u) }
                // A GNU split unit's offsets are relative to its skeleton's DW_AT_GNU_ranges_base.
                let base: UInt64 = u.isSplitUnit ? u.rnglistsBase : 0
                return try legacyRanges(at: v.a &+ base, u)
            default: return []
            }
        } catch { return [] }
    }

    private func rnglist(at off: UInt64, _ u: Unit) throws(DWARFError) -> [DWARFRange] {
        var c = DWCursor(sections[.rnglists], offset: Int(off))
        var base = u.baseAddress
        var out: [DWARFRange] = []
        for _ in 0..<100_000 {
            let kind = try c.u8()
            switch kind {
            case DW.RLE.end_of_list: return out
            case DW.RLE.base_addressx: base = addressIndex(try c.uleb(), u) ?? 0
            case DW.RLE.startx_endx:
                let s = addressIndex(try c.uleb(), u), e = addressIndex(try c.uleb(), u)
                if let s, let e { out.append(DWARFRange(low: s, high: e)) }
            case DW.RLE.startx_length:
                let s = addressIndex(try c.uleb(), u), l = try c.uleb()
                if let s { out.append(DWARFRange(low: s, high: s &+ l)) }
            case DW.RLE.offset_pair:
                let s = try c.uleb(), e = try c.uleb()
                out.append(DWARFRange(low: base &+ s, high: base &+ e))
            case DW.RLE.base_address: base = try c.uint(size: u.addressSize)
            case DW.RLE.start_end:
                let s = try c.uint(size: u.addressSize), e = try c.uint(size: u.addressSize)
                out.append(DWARFRange(low: s, high: e))
            case DW.RLE.start_length:
                let s = try c.uint(size: u.addressSize), l = try c.uleb()
                out.append(DWARFRange(low: s, high: s &+ l))
            default: throw DWARFError("bad range list entry \(kind)")
            }
        }
        return out
    }

    private func legacyRanges(at off: UInt64, _ u: Unit) throws(DWARFError) -> [DWARFRange] {
        var c = DWCursor(sections[.ranges], offset: Int(off))
        let maxAddr: UInt64 = u.addressSize == 4 ? 0xffff_ffff : .max
        var base = u.baseAddress
        var out: [DWARFRange] = []
        for _ in 0..<100_000 {
            let s = try c.uint(size: u.addressSize), e = try c.uint(size: u.addressSize)
            if s == 0 && e == 0 { break }
            if s == maxAddr { base = e; continue }
            out.append(DWARFRange(low: base &+ s, high: base &+ e))
        }
        return out
    }

    // MARK: Locations

    func location(_ v: FV, _ u: Unit) -> DWARFLocation? {
        switch v.k {
        case .exprloc, .block:
            return expression(sections[u.section], start: Int(v.a), length: Int(v.b), u)
        case .loclistx:
            let base = u.loclistsBase
            var c = DWCursor(sections[.loclists], offset: Int(base + v.a * UInt64(u.offsetSize)))
            guard let rel = try? c.uint(size: u.offsetSize) else { return nil }
            return (try? loclist(at: base + rel, u)).map { .list($0) }
        case .secOffset, .uint:
            if u.version >= 5 { return (try? loclist(at: v.a, u)).map { .list($0) } }
            return (try? legacyLoclist(at: v.a, u)).map { .list($0) }
        default:
            return nil
        }
    }

    /// Decodes a DWARF expression and simplifies or evaluates it (`DWARFExpression`). Only an
    /// expression with an unknown opcode stays raw bytes.
    func expression(_ buf: DWBuf, start: Int, length: Int, _ u: Unit) -> DWARFLocation {
        var c = DWCursor(buf, from: start, to: min(start + length, buf.count))
        let raw = c.bytes(at: start, count: length)
        let arch = architecture
        let x = DWARFExpression.Context(addressSize: u.addressSize, offsetSize: u.offsetSize, version: Int(u.version),
                                        register: { DWARFRegisters.name($0, architecture: arch) },
                                        addressIndex: { self.addressIndex($0, u) })
        guard let ops = DWARFExpression.decode(&c, x) else { return .expression(raw) }
        return DWARFExpression.location(ops)
    }

    private func loclist(at off: UInt64, _ u: Unit) throws(DWARFError) -> [DWARFLocationRange] {
        let sec = sections[.loclists]
        var c = DWCursor(sec, offset: Int(off))
        var base = u.baseAddress
        var out: [DWARFLocationRange] = []
        func expr(_ c: inout DWCursor) throws(DWARFError) -> DWARFLocation {
            let n = Int(try c.uleb()); let p = c.pos; try c.skip(n)
            return expression(sec, start: p, length: n, u)
        }
        for _ in 0..<100_000 {
            let kind = try c.u8()
            switch kind {
            case DW.LLE.end_of_list: return out
            case DW.LLE.base_addressx: base = addressIndex(try c.uleb(), u) ?? 0
            case DW.LLE.startx_endx:
                let s = addressIndex(try c.uleb(), u) ?? 0, e = addressIndex(try c.uleb(), u) ?? 0
                out.append(DWARFLocationRange(range: DWARFRange(low: s, high: e), location: try expr(&c)))
            case DW.LLE.startx_length:
                let s = addressIndex(try c.uleb(), u) ?? 0, l = try c.uleb()
                out.append(DWARFLocationRange(range: DWARFRange(low: s, high: s &+ l), location: try expr(&c)))
            case DW.LLE.offset_pair:
                let s = try c.uleb(), e = try c.uleb()
                out.append(DWARFLocationRange(range: DWARFRange(low: base &+ s, high: base &+ e), location: try expr(&c)))
            case DW.LLE.default_location:
                out.append(DWARFLocationRange(range: nil, location: try expr(&c)))
            case DW.LLE.base_address: base = try c.uint(size: u.addressSize)
            case DW.LLE.start_end:
                let s = try c.uint(size: u.addressSize), e = try c.uint(size: u.addressSize)
                out.append(DWARFLocationRange(range: DWARFRange(low: s, high: e), location: try expr(&c)))
            case DW.LLE.start_length:
                let s = try c.uint(size: u.addressSize), l = try c.uleb()
                out.append(DWARFLocationRange(range: DWARFRange(low: s, high: s &+ l), location: try expr(&c)))
            case DW.LLE.GNU_view_pair: _ = try c.uleb(); _ = try c.uleb()
            default: throw DWARFError("bad location list entry \(kind)")
            }
        }
        return out
    }

    private func legacyLoclist(at off: UInt64, _ u: Unit) throws(DWARFError) -> [DWARFLocationRange] {
        let sec = sections[.loc]
        var c = DWCursor(sec, offset: Int(off))
        let maxAddr: UInt64 = u.addressSize == 4 ? 0xffff_ffff : .max
        var base = u.baseAddress
        var out: [DWARFLocationRange] = []
        if u.isSplitUnit {
            // GNU `.debug_loc.dwo`: kind byte, address indexes, 2-byte expression length.
            for _ in 0..<100_000 {
                let kind = try c.u8()
                var range: DWARFRange?
                switch kind {
                case 0: return out
                case 1: base = addressIndex(try c.uleb(), u) ?? 0; continue
                case 2:
                    let s = addressIndex(try c.uleb(), u) ?? 0, e = addressIndex(try c.uleb(), u) ?? 0
                    range = DWARFRange(low: s, high: e)
                case 3:
                    let s = addressIndex(try c.uleb(), u) ?? 0, l = UInt64(try c.u32())
                    range = DWARFRange(low: s, high: s &+ l)
                case 4:
                    let s = try c.uleb(), e = try c.uleb()
                    range = DWARFRange(low: base &+ s, high: base &+ e)
                default: throw DWARFError("bad split location list entry \(kind)")
                }
                let n = Int(try c.u16()); let p = c.pos; try c.skip(n)
                out.append(DWARFLocationRange(range: range, location: expression(sec, start: p, length: n, u)))
            }
            return out
        }
        for _ in 0..<100_000 {
            let s = try c.uint(size: u.addressSize), e = try c.uint(size: u.addressSize)
            if s == 0 && e == 0 { break }
            if s == maxAddr { base = e; continue }
            let n = Int(try c.u16()); let p = c.pos; try c.skip(n)
            out.append(DWARFLocationRange(range: DWARFRange(low: base &+ s, high: base &+ e), location: expression(sec, start: p, length: n, u)))
        }
        return out
    }

    // MARK: Files

    /// File table of a unit's line program (indexed by DWARF file number).
    func files(_ u: Unit) -> [String] {
        if let o = owner(u) { return o.files(u) }
        if let f = fileCache.withLock({ $0[u.index] }) { return f }
        var files: [String] = []
        // A split unit has no DW_AT_stmt_list: its file names are in `.debug_line.dwo` at 0.
        let stmt = u.stmtList ?? (u.isSplitUnit ? 0 : nil)
        if let off = stmt, sections.has(.line), let h = try? LineProgram.header(sections, offset: off, unit: u) { files = h.files }
        fileCache.withLock { $0[u.index] = files }
        return files
    }

    func fileName(_ v: FV, _ u: Unit, files: [String]? = nil) -> String? {
        guard let i = v.unsigned else { return nil }
        let f = files ?? self.files(u)
        guard i < UInt64(f.count) else { return nil }
        let s = f[Int(i)]
        return s.isEmpty ? nil : s
    }
}

extension Error {
    var message: String {
        if let e = self as? DWARFError { return e.message }
        if let e = self as? SeeError { return e.message }
        return String(describing: self)
    }
}
