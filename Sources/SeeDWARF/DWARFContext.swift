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

    init(sections: DWARFSections) {
        self.sections = sections
        architecture = sections.image.architecture.rawValue
        indexUnits()
    }

    // MARK: Unit index

    private func indexUnits() {
        var headers: [Unit] = []
        for kind in [DWARFSectionKind.info, .types] where sections.has(kind) {
            let sec = sections[kind]
            var off = 0
            while off + 4 <= sec.count {
                do {
                    let u = try Unit.header(section: sec, kind: kind, offset: off, index: headers.count)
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
        var c = DWCursor(sections[u.section], offset: u.firstDIE)
        c = DWCursor(base: c.base, from: u.firstDIE, to: u.end)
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
    }

    func abbrevs(_ u: Unit) throws(DWARFError) -> AbbrevTable {
        if let t = abbrevCache.withLock({ $0[u.abbrevOffset] }) { return t }
        let t = try AbbrevTable(section: sections[.abbrev], offset: u.abbrevOffset)
        abbrevCache.withLock { $0[u.abbrevOffset] = t }
        return t
    }

    /// The unit containing a global DIE reference.
    func unit(containing ref: UInt64) -> Unit? {
        let isTypes = ref & typesSectionFlag != 0
        let off = Int(ref & ~typesSectionFlag)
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
        var c = DWCursor(base: sections[u.section].baseAddress, from: Int(ref & ~typesSectionFlag), to: u.end)
        guard let code = try? c.uleb(), code != 0, let ab = table.get(code) else { return nil }
        var d = DIEInfo()
        guard (try? u.readAttributes(ab, &c, into: &d)) != nil else { return nil }
        return (u, ab.tag, d)
    }

    // MARK: Values

    func string(_ v: FV, _ u: Unit) -> String? {
        switch v.k {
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
                return try legacyRanges(at: v.a, u)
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

    /// Simplifies a DWARF expression into a `DWARFLocation` (single-operation forms only).
    func expression(_ buf: UnsafeRawBufferPointer, start: Int, length: Int, _ u: Unit) -> DWARFLocation {
        var c = DWCursor(base: buf.baseAddress, from: start, to: min(start + length, buf.count))
        let raw = c.bytes(at: start, count: length)
        func reg(_ n: UInt64) -> String? { DWARFRegisters.name(n, architecture: architecture) }
        guard let op = try? c.u8() else { return .expression(raw) }
        var result: DWARFLocation?
        switch op {
        case DW.OP.addr: result = (try? c.uint(size: u.addressSize)).map { .address($0) }
        case DW.OP.addrx, DW.OP.GNU_addr_index: result = (try? c.uleb()).flatMap { addressIndex($0, u) }.map { .address($0) }
        case DW.OP.fbreg: result = (try? c.sleb()).map { .frameOffset($0) }
        case DW.OP.reg0...DW.OP.reg31: result = .register(number: UInt64(op - DW.OP.reg0), name: reg(UInt64(op - DW.OP.reg0)))
        case DW.OP.regx: result = (try? c.uleb()).map { .register(number: $0, name: reg($0)) }
        case DW.OP.breg0...DW.OP.breg31:
            let n = UInt64(op - DW.OP.breg0)
            result = (try? c.sleb()).map { .registerOffset(number: n, name: reg(n), offset: $0) }
        case DW.OP.bregx:
            if let n = try? c.uleb(), let o = try? c.sleb() { result = .registerOffset(number: n, name: reg(n), offset: o) }
        case DW.OP.call_frame_cfa: result = .callFrameCFA
        case DW.OP.lit0...(DW.OP.lit0 + 31), DW.OP.constu, DW.OP.consts:
            var v: Int64?
            if op == DW.OP.constu { v = (try? c.uleb()).map { Int64(bitPattern: $0) } }
            else if op == DW.OP.consts { v = try? c.sleb() }
            else { v = Int64(op - DW.OP.lit0) }
            if let v, (try? c.u8()) == DW.OP.stack_value { result = .constant(v) }
        default: break
        }
        // Only a complete single-op expression is simplified.
        if let result, c.atEnd { return result }
        return .expression(raw)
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
        if let f = fileCache.withLock({ $0[u.index] }) { return f }
        var files: [String] = []
        if let off = u.stmtList, sections.has(.line), let h = try? LineProgram.header(sections, offset: off, unit: u) { files = h.files }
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
