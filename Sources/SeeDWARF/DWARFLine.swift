import SeeCore

/// Header of one line-number program (`.debug_line` contribution).
struct LineHeader {
    var version: UInt16
    var is64: Bool
    var addressSize: Int
    /// File paths indexed by the DWARF file number used in this unit (index 0 is the primary
    /// file in DWARF 5; in DWARF 2–4 it is a placeholder holding the unit name).
    var files: [String]
    var programStart: Int
    var programEnd: Int
    var minInstLength: UInt8
    /// `maximum_operations_per_instruction` (DWARF 4+): more than 1 on VLIW targets, where a row
    /// addresses one operation (`op_index`) inside an instruction bundle.
    var maxOps: UInt8 = 1
    var defaultIsStmt: Bool
    var lineBase: Int8
    var lineRange: UInt8
    var opcodeBase: UInt8
    var standardLengths: [UInt8]
}

/// One raw row of a line program (file is the unit-local file number).
struct RawLineRow {
    var address: UInt64
    var file: UInt32
    var line: UInt32
    var column: UInt16
    var isStmt: Bool
    var endSequence: Bool
    var opIndex: UInt8 = 0
}

enum LineProgram {
    static func join(_ dir: String, _ file: String) -> String {
        if file.hasPrefix("/") || dir.isEmpty { return file }
        return dir.hasSuffix("/") ? dir + file : dir + "/" + file
    }

    static func header(_ sections: DWARFSections, offset: UInt64, unit: Unit) throws(DWARFError) -> LineHeader {
        let sec = sections[.line]
        var c = DWCursor(sec, offset: Int(offset))
        let (len, is64) = try c.initialLength()
        let end = c.pos + Int(len)
        guard end <= sec.count else { throw DWARFError("line program at 0x\(String(offset, radix: 16)) overruns .debug_line") }
        let version = try c.u16()
        guard (2...5).contains(version) else { throw DWARFError("unsupported line table version \(version)") }
        var addrSize = unit.addressSize
        if version >= 5 {
            addrSize = Int(try c.u8())
            _ = try c.u8() // segment selector size
        }
        let headerLength = try c.uint(size: is64 ? 8 : 4)
        let programStart = c.pos + Int(headerLength)
        let minInst = try c.u8()
        let maxOps = version >= 4 ? max(1, try c.u8()) : 1
        let defaultIsStmt = try c.u8() != 0
        let lineBase = try c.i8()
        let lineRange = try c.u8()
        let opcodeBase = try c.u8()
        var std: [UInt8] = []
        if opcodeBase > 0 { for _ in 1..<opcodeBase { std.append(try c.u8()) } }
        let compDir = unit.compDir ?? ""
        var files: [String] = []
        if version >= 5 {
            let dirs = try entries(&c, sections: sections, is64: is64)
            let dirPaths = dirs.map { $0.path }
            let fileEntries = try entries(&c, sections: sections, is64: is64)
            for f in fileEntries {
                var dir = Int(f.dir) < dirPaths.count ? dirPaths[Int(f.dir)] : ""
                if !dir.hasPrefix("/") && f.dir != 0 && !compDir.isEmpty && !dir.isEmpty { dir = join(compDir, dir) }
                if dir.isEmpty { dir = compDir }
                files.append(join(dir, f.path))
            }
        } else {
            var dirs = [compDir]
            while true {
                let s = try c.cString()
                if s.isEmpty { break }
                dirs.append(s.hasPrefix("/") ? s : join(compDir, s))
            }
            files.append(unit.name.map { join(compDir, $0) } ?? "")
            while true {
                let s = try c.cString()
                if s.isEmpty { break }
                let d = Int(try c.uleb())
                _ = try c.uleb(); _ = try c.uleb()
                files.append(join(d < dirs.count ? dirs[d] : compDir, s))
            }
        }
        return LineHeader(version: version, is64: is64, addressSize: addrSize, files: files, programStart: programStart,
                          programEnd: end, minInstLength: minInst, maxOps: maxOps, defaultIsStmt: defaultIsStmt, lineBase: lineBase,
                          lineRange: lineRange, opcodeBase: opcodeBase, standardLengths: std)
    }

    /// DWARF 5 directory/file entry list.
    private static func entries(_ c: inout DWCursor, sections: DWARFSections, is64: Bool) throws(DWARFError) -> [(path: String, dir: UInt64)] {
        let formatCount = Int(try c.u8())
        var format: [(UInt64, UInt64)] = []
        for _ in 0..<formatCount { format.append((try c.uleb(), try c.uleb())) }
        let count = try c.uleb()
        guard count < 10_000_000 else { throw DWARFError("implausible line table entry count") }
        var out: [(String, UInt64)] = []
        out.reserveCapacity(Int(count))
        for _ in 0..<count {
            var path = "", dir: UInt64 = 0
            for (ct, form) in format {
                var str: String?
                var num: UInt64?
                switch UInt16(truncatingIfNeeded: form) {
                case DW.FORM.string: str = try c.cString()
                case DW.FORM.line_strp: str = sections.cString(.lineStr, at: try c.uint(size: is64 ? 8 : 4))
                case DW.FORM.strp: str = sections.cString(.str, at: try c.uint(size: is64 ? 8 : 4))
                case DW.FORM.udata: num = try c.uleb()
                case DW.FORM.data1: num = UInt64(try c.u8())
                case DW.FORM.data2: num = UInt64(try c.u16())
                case DW.FORM.data4: num = UInt64(try c.u32())
                case DW.FORM.data8: num = try c.u64()
                case DW.FORM.data16: try c.skip(16)
                case DW.FORM.block: try c.skip(Int(try c.uleb()))
                default: throw DWARFError("unsupported form 0x\(String(form, radix: 16)) in line table header")
                }
                if ct == DW.LNCT.path, let str { path = str }
                if ct == DW.LNCT.directory_index, let num { dir = num }
            }
            out.append((path, dir))
        }
        return out
    }

    /// Runs the line program and returns its rows in program order.
    static func rows(_ sections: DWARFSections, header h: LineHeader) throws(DWARFError) -> [RawLineRow] {
        var c = DWCursor(sections[.line], from: h.programStart, to: h.programEnd)
        var rows: [RawLineRow] = []
        rows.reserveCapacity(max(16, (h.programEnd - h.programStart) / 2))
        let firstFile: UInt32 = 1
        var addr: UInt64 = 0, file = firstFile, line: UInt32 = 1, col: UInt16 = 0, isStmt = h.defaultIsStmt
        var opIndex: UInt64 = 0
        func reset() { addr = 0; opIndex = 0; file = firstFile; line = 1; col = 0; isStmt = h.defaultIsStmt }
        let minInst = UInt64(h.minInstLength)
        let maxOps = UInt64(max(1, h.maxOps))
        let lineRange = UInt8(max(1, h.lineRange))
        /// Advances by `n` operations: whole instructions when `maxOps` is 1, else bundles + op_index.
        func advance(_ n: UInt64) {
            if maxOps == 1 { addr &+= n &* minInst; return }
            let total = opIndex &+ n
            addr &+= minInst &* (total / maxOps)
            opIndex = total % maxOps
        }
        func row(_ end: Bool = false) -> RawLineRow {
            RawLineRow(address: addr, file: file, line: line, column: col, isStmt: isStmt, endSequence: end, opIndex: UInt8(truncatingIfNeeded: opIndex))
        }
        while !c.atEnd {
            let op = try c.u8()
            if op >= h.opcodeBase {
                let adj = op - h.opcodeBase
                advance(UInt64(adj / lineRange))
                line = UInt32(truncatingIfNeeded: Int64(line) + Int64(h.lineBase) + Int64(adj % lineRange))
                rows.append(row())
                continue
            }
            switch op {
            case 0:
                let len = Int(try c.uleb())
                let start = c.pos
                guard len > 0 else { continue }
                let sub = try c.u8()
                switch sub {
                case DW.LNE.end_sequence:
                    rows.append(row(true))
                    reset()
                case DW.LNE.set_address:
                    addr = try c.uint(size: len - 1 == 4 ? 4 : len - 1 == 2 ? 2 : 8)
                    opIndex = 0
                default: break
                }
                c.pos = start + len
            case DW.LNS.copy:
                rows.append(row())
            case DW.LNS.advance_pc: advance(try c.uleb())
            case DW.LNS.advance_line: line = UInt32(truncatingIfNeeded: Int64(line) &+ (try c.sleb()))
            case DW.LNS.set_file: file = UInt32(truncatingIfNeeded: try c.uleb())
            case DW.LNS.set_column: col = UInt16(truncatingIfNeeded: try c.uleb())
            case DW.LNS.negate_stmt: isStmt.toggle()
            case DW.LNS.set_basic_block, DW.LNS.set_prologue_end, DW.LNS.set_epilogue_begin: break
            case DW.LNS.const_add_pc: advance(UInt64((255 - h.opcodeBase) / lineRange))
            case DW.LNS.fixed_advance_pc: addr &+= UInt64(try c.u16()); opIndex = 0
            case DW.LNS.set_isa: _ = try c.uleb()
            default:
                let n = Int(op) - 1 < h.standardLengths.count ? Int(h.standardLengths[Int(op) - 1]) : 0
                for _ in 0..<n { _ = try c.uleb() }
            }
        }
        return rows
    }
}

/// The merged line table of a debug-info file: address → (file, line, column).
public final class DWARFLineTable: Sendable {
    public struct Row: Sendable, Hashable {
        public var address: UInt64
        /// Index into `files`.
        public var file: UInt32
        public var line: UInt32
        public var column: UInt16
        public var isStatement: Bool
        public var isEndSequence: Bool
        /// Operation within a VLIW instruction bundle (0 elsewhere).
        public var opIndex: UInt8 = 0
    }

    /// Distinct file paths.
    public let files: [String]
    /// Rows sorted by address; at equal addresses end-of-sequence rows come first.
    public let rows: [Row]

    init(files: [String], rows: [Row]) {
        self.files = files
        self.rows = rows
    }

    public var sequenceCount: Int { rows.reduce(0) { $0 + ($1.isEndSequence ? 1 : 0) } }

    /// The source position covering `address`, or nil when no sequence covers it.
    public func lookup(_ address: UInt64) -> DWARFSourceLocation? {
        var lo = 0, hi = rows.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if rows[mid].address <= address { lo = mid + 1 } else { hi = mid }
        }
        guard lo > 0 else { return nil }
        let r = rows[lo - 1]
        if r.isEndSequence { return nil }
        return DWARFSourceLocation(address: r.address, file: files[Int(r.file)], line: Int(r.line), column: Int(r.column), isStatement: r.isStatement,
                                   opIndex: Int(r.opIndex))
    }

    /// Files whose path equals `file` or ends with "/" + `file`.
    public func matchingFiles(_ file: String) -> [Int] {
        let suffix = file.hasPrefix("/") ? file : "/" + file
        return files.indices.filter { files[$0] == file || files[$0].hasSuffix(suffix) }
    }

    /// Start addresses of the statement rows for `file:line` (one per contiguous run).
    public func addresses(file: String, line: Int) -> [UInt64] {
        let ids = Set(matchingFiles(file).map { UInt32($0) })
        guard !ids.isEmpty else { return [] }
        var out: [UInt64] = []
        var prevMatched = false
        for r in rows {
            let m = !r.isEndSequence && ids.contains(r.file) && Int(r.line) == line
            if m && !prevMatched && r.isStatement { out.append(r.address) }
            prevMatched = m
        }
        return Array(Set(out)).sorted()
    }
}
