public import SeeCore
public import SeeLoaders
public import Foundation
import Synchronization

/// A parsed PDB (MSF 7.0): the info stream (GUID, age), the DBI stream (modules, section
/// contributions, section headers), public and global symbols, per-module procedures and data,
/// and the TPI type stream.
///
/// Parsing happens once in `init` and never traps: damaged streams are skipped and reported in
/// `diagnostics`. Stream bytes are read in place from the memory-mapped file.
public final class PDBDebugInfo: Sendable {
    public let origin: PDBOrigin
    public let msf: MSFFile
    /// Base added to RVAs to form `address` fields (the loaded image base; 0 for a bare PDB).
    public let imageBase: UInt64
    /// DBI machine (IMAGE_FILE_MACHINE_*), 0 when there is no DBI stream.
    public let machine: UInt16
    public let modules: [PDBModule]
    public let contributions: [PDBSectionContribution]
    /// Procedures from module streams, sorted by address.
    public let functions: [PDBFunction]
    /// Data symbols (global stream first, then module-local statics), sorted by address.
    public let globals: [PDBGlobal]
    public let publics: [PDBPublic]
    public let types: PDBTypeTable
    /// Thunks (`S_THUNK32`) from module streams, sorted by address.
    public let thunks: [PDBThunk]
    /// `S_CONSTANT` and `S_UDT` records (global stream first, then modules).
    public let constants: [PDBConstant]
    public let userTypes: [PDBUserType]
    /// Source lines of all modules.
    public let lines: PDBLineTable
    /// The info stream's named streams (`/names`, `/LinkInfo`, …) and feature codes.
    public let namedStreams: [String: Int]
    public let features: [UInt32]
    /// Symbol record stream, and the hash tables over it: the global symbol stream's name hash,
    /// the publics stream's name hash and its address map (record offsets sorted by address).
    public let symbolRecordStream: Int?
    public let globalHash: PDBSymbolHash?
    public let publicHash: PDBSymbolHash?
    public let publicAddressMap: [UInt32]
    /// `/DEBUG:FASTLINK`: the PDB has no types or symbols of its own (feature code `MINI`).
    public var isFastLink: Bool { features.contains(0x494e_494d) }
    /// RVA of each section (1-based section index `i` is element `i - 1`).
    public let sectionRVAs: [UInt32]
    public let diagnostics: [String]
    public let parseSeconds: Double
    private let moduleTypeCache = Mutex<[Int: PDBModuleTypes?]>([:])
    private let externalDiagnostics = Mutex<[String]>([])

    /// Parses a PDB file. `imageBase` and `sectionRVAs` come from the binary when one is known;
    /// the PDB's own section header stream wins over `sectionRVAs` when present.
    public init(file: MappedFile, imageBase: UInt64 = 0, sectionRVAs fallbackRVAs: [UInt32] = [],
                binary: PELoader.CodeViewRecord? = nil, defaultPointerSize: Int = 8) throws(SeeError) {
        let start = Date()
        let msf = try MSFFile(file: file)
        self.msf = msf
        self.imageBase = imageBase
        var diags: [String] = []

        // PDB info stream (1): version, signature, age, and a GUID from VC 7.0 (version
        // 20000404) on. Older PDBs (PDB 2.0, VC 4–6) are matched by the 32-bit signature (NB10).
        guard let info = msf.stream(1), info.size >= 12, let version = info.u32(at: 0), let sig = info.u32(at: 4),
              let age = info.u32(at: 8) else {
            throw .malformed("\(file.url.lastPathComponent): PDB info stream is missing or truncated")
        }
        let hasGUID = version >= 20_000_404 && info.size >= 28
        let guid = hasGUID ? PELoader.formatGUID(info.withBytes(at: 12, count: 16, { Array($0) }) ?? []) : String(format: "%08X", sig)

        // DBI stream (3).
        var machine: UInt16 = 0
        var dbiAge: UInt32?
        var modules: [PDBModule] = []
        var contributions: [PDBSectionContribution] = []
        var symRecordStream: Int?
        var globalStream: Int?, publicStream: Int?
        var sectionHeaderStream: Int?
        if let dbi = msf.stream(3), dbi.size >= 24, dbi.i32(at: 0) != -1 || (dbi.u32(at: 4) ?? 0) < 0x1_0000 {
            // Pre-VC 4.1 header (PDB 2.0): u16 global/public/symbol-record streams, then the
            // module (MODI50), section contribution (SC40), section map and file info sizes. Both
            // global and public stream numbers may be 0xffff, so the newer header (signature -1)
            // is told apart by its version word (930803 or later) at offset 4.
            symRecordStream = dbi.u16(at: 4).flatMap { $0 == 0xffff ? nil : Int($0) }
            let modSize = Int(dbi.i32(at: 8) ?? -1), scSize = Int(dbi.i32(at: 12) ?? -1)
            if modSize < 0 || scSize < 0 || 24 + modSize + scSize > dbi.size {
                diags.append("pre-VC 7.0 DBI substream sizes exceed the stream; modules are not read")
            } else {
                modules = Self.parseModules(dbi, from: 24, to: 24 + modSize, headerSize: 48, diagnostics: &diags)
                contributions = Self.parseContributions(dbi, from: 24 + modSize, to: 24 + modSize + scSize, legacy: true)
            }
        } else if let dbi = msf.stream(3), dbi.size >= 64 {
            do {
                dbiAge = dbi.u32(at: 8)
                symRecordStream = dbi.u16(at: 20).flatMap { $0 == 0xffff ? nil : Int($0) }
                globalStream = dbi.u16(at: 12).flatMap { $0 == 0xffff ? nil : Int($0) }
                publicStream = dbi.u16(at: 16).flatMap { $0 == 0xffff ? nil : Int($0) }
                let sizes = [24, 28, 32, 36, 40].map { dbi.i32(at: $0) ?? -1 }
                let optSize = dbi.i32(at: 48) ?? -1, ecSize = dbi.i32(at: 52) ?? -1
                machine = dbi.u16(at: 58) ?? 0
                let all = sizes + [ecSize, optSize]
                if all.contains(where: { $0 < 0 }) || 64 + all.reduce(0, { $0 + Int($1) }) > dbi.size {
                    diags.append("DBI substream sizes exceed the stream; modules and symbols are not read")
                } else {
                    let modStart = 64, modEnd = modStart + Int(sizes[0])
                    modules = Self.detectModules(dbi, from: modStart, to: modEnd, version: dbi.u32(at: 4) ?? 0,
                                                 streamCount: msf.streamCount, diagnostics: &diags)
                    let scStart = modEnd, scEnd = scStart + Int(sizes[1])
                    contributions = Self.parseContributions(dbi, from: scStart, to: scEnd)
                    let optStart = scEnd + Int(sizes[2]) + Int(sizes[3]) + Int(sizes[4]) + Int(ecSize)
                    if optSize >= 12, let s = dbi.u16(at: optStart + 10), s != 0xffff { sectionHeaderStream = Int(s) }
                }
            }
        } else {
            diags.append("no DBI stream (type-only PDB): no modules or symbols")
        }
        self.machine = machine
        symbolRecordStream = symRecordStream
        // Name hashes: the global symbol stream is one GSI hash; the publics stream is a 28-byte
        // header (hash size, address map size, …), the hash, then the address map.
        globalHash = globalStream.flatMap { i in msf.stream(i).flatMap { PDBSymbolHash.parse($0, at: 0, size: $0.size) } }
        var pubHash: PDBSymbolHash?, addrMap: [UInt32] = []
        if let i = publicStream, let ps = msf.stream(i), let cbHash = ps.u32(at: 0).map(Int.init), let cbMap = ps.u32(at: 4).map(Int.init),
           28 + cbHash + cbMap <= ps.size {
            pubHash = PDBSymbolHash.parse(ps, at: 28, size: cbHash)
            addrMap = (0..<cbMap / 4).compactMap { ps.u32(at: 28 + cbHash + 4 * $0) }
        }
        publicHash = pubHash
        publicAddressMap = addrMap
        self.modules = modules

        // Section RVAs: the PDB's copy of the section headers, else the binary's.
        var rvas = fallbackRVAs
        if let idx = sectionHeaderStream, let sh = msf.stream(idx), sh.size >= 40 {
            rvas = (0..<min(sh.size / 40, 96)).compactMap { sh.u32(at: $0 * 40 + 12) }
        }
        sectionRVAs = rvas
        func rva(_ seg: UInt16, _ off: UInt32) -> UInt32? {
            guard seg >= 1, Int(seg) <= rvas.count else { return nil }
            return rvas[Int(seg) - 1] &+ off
        }
        self.contributions = contributions.map { var c = $0; c.rva = rva(c.section, UInt32(bitPattern: c.offset)); return c }

        // Global symbol record stream: publics and global/static data.
        var publics: [PDBPublic] = []
        var globals: [PDBGlobal] = []
        var constants: [PDBConstant] = []
        var userTypes: [PDBUserType] = []
        var unmapped = 0
        if let idx = symRecordStream {
            if let s = msf.stream(idx) {
                s.forEachRecord(from: 0, to: s.size) { kind, _, data in
                    var r = data
                    switch kind {
                    case S.pub32:
                        let flags = r.u32(), off = r.u32(), seg = r.u16()
                        let name = r.cString()
                        guard let v = rva(seg, off) else { unmapped += 1; return true }
                        publics.append(PDBPublic(name: name, address: imageBase &+ UInt64(v), rva: v, isCode: flags & 1 != 0,
                                                 isFunction: flags & 2 != 0, isManaged: flags & 4 != 0, segment: seg, offset: off))
                    case S.gdata32, S.ldata32, S.gtls32, S.ltls32:
                        let type = r.u32(), off = r.u32(), seg = r.u16()
                        let name = r.cString()
                        guard let v = rva(seg, off) else { unmapped += 1; return true }
                        globals.append(PDBGlobal(name: name, address: imageBase &+ UInt64(v), rva: v, typeIndex: type,
                                                 isGlobal: kind == S.gdata32 || kind == S.gtls32, module: nil, segment: seg, offset: off,
                                                 isThreadLocal: kind == S.gtls32 || kind == S.ltls32))
                    case S.constant, S.udt, S.udt_st, S.udt_16t:
                        switch PDBModuleReader.constantOrUDT(kind, &r, module: nil) {
                        case .constant(let c): constants.append(c)
                        case .udt(let u): userTypes.append(u)
                        case nil: break
                        }
                    case S.pub32_16t, S.pub32_st:
                        // _16t: off, seg, u16 type; _ST: u32 flags, off, seg. Names are length-prefixed.
                        let flags: UInt32 = kind == S.pub32_st ? r.u32() : 0
                        let off = r.u32(), seg = r.u16()
                        if kind == S.pub32_16t { _ = r.u16() }
                        let name = r.pascalString()
                        guard let v = rva(seg, off) else { unmapped += 1; return true }
                        publics.append(PDBPublic(name: name, address: imageBase &+ UInt64(v), rva: v, isCode: flags & 1 != 0,
                                                 isFunction: flags & 2 != 0, isManaged: false, segment: seg, offset: off))
                    case S.gdata32_16t, S.ldata32_16t, S.gdata32_st, S.ldata32_st:
                        guard let g = Self.legacyData(kind, &r) else { return true }
                        guard let v = rva(g.seg, g.off) else { unmapped += 1; return true }
                        globals.append(PDBGlobal(name: g.name, address: imageBase &+ UInt64(v), rva: v, typeIndex: g.type,
                                                 isGlobal: kind == S.gdata32_16t || kind == S.gdata32_st, module: nil, segment: g.seg, offset: g.off))
                    default:
                        break
                    }
                    return true
                }
            } else {
                diags.append("symbol record stream \(idx) is missing or lies outside the file")
            }
        }

        // Module streams: procedures with their scopes and variables, thunks, module-local data,
        // constants and UDTs; then the module's C13 subsections or C11 line block.
        let ids = PDBIdTable.parse(msf.stream(4))
        let named = hasGUID ? PDBStringTable.namedStreams(info, from: 28) : (streams: [:], features: [])
        let names = named.streams["/names"].flatMap { PDBStringTable(msf.stream($0)) }
        var functions: [PDBFunction] = []
        var thunks: [PDBThunk] = []
        var lineRows: [PDBLineTable.Row] = []
        var lineFiles: [String] = [], fileIndex: [String: Int] = [:]
        for m in modules {
            guard let idx = m.symbolStream else { continue }
            guard let s = msf.stream(idx) else { diags.append("module \(m.index) (\(m.name)): symbol stream \(idx) is missing"); continue }
            // CV signature 4 (C13), or 1/2 (C7/C11: VC 6 and PDB 2.0 modules).
            guard m.symbolBytes >= 4, let sigCV = s.u32(at: 0), sigCV == 4 || sigCV == 1 || sigCV == 2 else {
                if m.symbolBytes > 0 { diags.append("module \(m.index) (\(m.name)): symbols are not in a CodeView 7–13 format") }
                continue
            }
            var li = ModuleLineInfo()
            let c11Start = m.symbolBytes, c13Start = c11Start + m.c11LineBytes
            if m.c13Bytes > 0 { li.parseC13(s, from: c13Start, to: min(s.size, c13Start + m.c13Bytes), names: names) }
            if m.c11LineBytes > 0 { li.parseC11(s, from: c11Start, to: min(s.size, c13Start)) }
            let reader = PDBModuleReader(module: m.index, machine: machine, imageBase: imageBase, rva: rva, ids: ids, lines: li)
            let syms = reader.read(s, from: 4, to: min(s.size, m.symbolBytes))
            functions += syms.functions
            globals += syms.globals
            thunks += syms.thunks
            constants += syms.constants
            userTypes += syms.userTypes
            unmapped += syms.unmapped
            for row in li.rows {
                guard let v = rva(row.segment, row.offset) else { continue }
                let f = fileIndex[row.file] ?? { lineFiles.append(row.file); fileIndex[row.file] = lineFiles.count - 1; return lineFiles.count - 1 }()
                lineRows.append(PDBLineTable.Row(address: imageBase &+ UInt64(v), rva: v, size: row.size, file: f, line: row.line,
                                                 column: row.column, isStatement: row.isStatement, module: m.index))
            }
        }
        if unmapped > 0 { diags.append("\(unmapped) symbols name a section the binary does not have") }
        self.thunks = thunks.sorted { $0.address < $1.address }
        self.constants = constants
        self.userTypes = userTypes
        lines = PDBLineTable(files: lineFiles, rows: lineRows)
        features = named.features
        namedStreams = named.streams
        // TPI types (VC 4.1+ header, or the PDB 2.0 one with 16-bit type records).
        let ptr = machine == 0x014c ? 4 : machine == 0 ? (msf.isPDB20 ? 4 : defaultPointerSize) : 8
        let types = PDBTypeTable.parse(msf.stream(2), pointerSize: ptr, pdb20: msf.isPDB20, diagnostics: &diags)
        self.types = types

        self.functions = functions.map { Self.assigningParameters($0, types: types) }.sorted { ($0.address, $0.name) < ($1.address, $1.name) }
        self.globals = globals.sorted { ($0.address, $0.name) < ($1.address, $1.name) }
        self.publics = publics.sorted { ($0.address, $0.name) < ($1.address, $1.name) }

        var matches: Bool?
        if let cv = binary {
            if cv.format == "RSDS" {
                matches = cv.guid == guid && (cv.age == age || cv.age == dbiAge)
            } else {
                matches = cv.guid == String(format: "%08X", sig) && (cv.age == age || cv.age == dbiAge)
            }
        }
        origin = PDBOrigin(path: file.url.path, guid: guid, age: age, dbiAge: dbiAge, binaryGUID: binary?.guid, binaryAge: binary?.age,
                           binaryPDBPath: binary?.path, matches: matches)
        diagnostics = diags
        parseSeconds = Date().timeIntervalSince(start)
    }

    // MARK: Loading for a binary

    /// The PDB for a PE `image`: `pdbPath` when given, else the first candidate from
    /// `PDBLocator` that exists. The PDB's GUID and age must match the binary's CodeView (RSDS)
    /// record unless `requireMatch` is false.
    public static func load(for image: LoadedImage, binaryURL: URL? = nil, pdbPath: String? = nil,
                            requireMatch: Bool = true) throws(SeeError) -> PDBDebugInfo {
        guard image.format == .pe else {
            throw .unsupported("PDB debug info applies to PE (Windows) binaries; this is \(image.format.rawValue). Use the dwarf_* tools for Mach-O and ELF.")
        }
        let headers = PELoader.debugHeaders(file: image.file)
        let url = binaryURL ?? image.file.url
        let path: String
        if let pdbPath {
            path = (pdbPath as NSString).expandingTildeInPath
        } else {
            let candidates = PDBLocator.candidates(for: url, codeView: headers?.codeView)
            guard let found = candidates.first(where: { FileManager.default.fileExists(atPath: $0.path) }) else {
                let cv = headers?.codeView.map { " The binary references \($0.path) (GUID \($0.guid), age \($0.age))." } ?? " The binary has no CodeView record."
                throw .notFound("no PDB found for \(url.lastPathComponent) (looked for \(candidates.map(\.path).joined(separator: ", "))).\(cv) Pass pdb_path.")
            }
            path = found.path
        }
        return try open(path: path, for: image, headers: headers, requireMatch: requireMatch)
    }

    /// Parses the PDB at `path` for `image`, checking GUID and age.
    public static func open(path: String, for image: LoadedImage, headers: PELoader.DebugHeaders? = nil,
                            requireMatch: Bool = true) throws(SeeError) -> PDBDebugInfo {
        guard FileManager.default.fileExists(atPath: path) else { throw .notFound("no PDB at \(path)") }
        let h = headers ?? PELoader.debugHeaders(file: image.file)
        let file = try MappedFile(url: URL(fileURLWithPath: path))
        let pdb = try PDBDebugInfo(file: file, imageBase: image.imageBase, sectionRVAs: h?.sectionRVAs ?? [], binary: h?.codeView,
                                   defaultPointerSize: image.architecture.pointerSize)
        if requireMatch {
            guard let cv = h?.codeView else {
                throw .invalidArgument(field: "pdb_path", message: "\(image.file.url.lastPathComponent) has no CodeView record, so \(path) cannot be matched to it; pass allow_mismatch to use it anyway")
            }
            if pdb.origin.matches != true {
                throw .invalidArgument(field: "pdb_path", message: "PDB mismatch: binary expects GUID \(cv.guid) age \(cv.age), \(path) has GUID \(pdb.origin.guid) age \(pdb.origin.age)\(pdb.origin.dbiAge.map { " (DBI age \($0))" } ?? ""); the PDB belongs to a different build")
            }
        }
        return pdb
    }

    // MARK: Queries

    /// The procedure whose range contains `addr`.
    public func function(containing addr: UInt64) -> PDBFunction? {
        var lo = 0, hi = functions.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if functions[mid].address <= addr { lo = mid + 1 } else { hi = mid }
        }
        var i = lo - 1
        while i >= 0, lo - i <= 8 {
            let f = functions[i]
            if addr >= f.address && addr < f.address &+ UInt64(max(f.size, 1)) { return f }
            i -= 1
        }
        return nil
    }

    /// The module whose section contribution covers `rva`.
    public func module(containingRVA rva: UInt32) -> PDBModule? {
        for c in contributions where c.size > 0 {
            if let start = c.rva, rva >= start, rva - start < UInt32(c.size), c.module < modules.count { return modules[c.module] }
        }
        return nil
    }

    /// `S_REGREL32`, `S_BPREL32` and `S_REGISTER` do not say whether they are a parameter. As
    /// debuggers do, the first variables of the procedure (as many as its type has parameters,
    /// plus `this`) are taken as its parameters, unless `S_LOCAL` records already flagged some.
    static func assigningParameters(_ f: PDBFunction, types: PDBTypeTable) -> PDBFunction {
        guard f.parameters.isEmpty, !f.locals.isEmpty, let t = types[f.typeIndex], t.kind == .procedure || t.kind == .memberFunction else { return f }
        var n = t.parameters.count
        if f.locals.first?.name == "this" { n += 1 }
        let k = min(n, f.locals.prefix { $0.flags == 0 }.count)
        guard k > 0 else { return f }
        var out = f
        out.parameters = f.locals.prefix(k).map { var v = $0; v.isParameter = true; return v }
        out.locals = Array(f.locals.dropFirst(k))
        return out
    }

    /// The types module `module`'s symbols refer to: the PDB's own TPI, or for a
    /// `/DEBUG:FASTLINK` PDB, the types in the module's object file (or the type-server PDB it
    /// names). Loaded on first use and cached. Nil when a FASTLINK module's types cannot be found;
    /// `externalTypeDiagnostics` says why.
    public func moduleTypes(_ module: Int) -> PDBModuleTypes? {
        guard isFastLink || types.count == 0, module >= 0, module < modules.count else {
            return PDBModuleTypes(types: types, ids: PDBIdTable(), source: origin.path)
        }
        if let cached = moduleTypeCache.withLock({ $0[module] }) { return cached }
        var diags: [String] = []
        let t = PDBExternalTypes.load(module: modules[module], pdbPath: origin.path, pointerSize: types.pointerSize, diagnostics: &diags)
        moduleTypeCache.withLock { $0[module] = .some(t) }
        externalDiagnostics.withLock { $0 += diags }
        return t
    }

    /// Why FASTLINK module types could not be loaded (filled by `moduleTypes`).
    public var externalTypeDiagnostics: [String] { externalDiagnostics.withLock { $0 } }

    /// File, line and column of `address`, and the procedure containing it.
    public func sourceLocation(for address: UInt64) -> (file: String, line: Int, column: Int?, function: PDBFunction?)? {
        guard let r = lines.lookup(address), r.file < lines.files.count else { return nil }
        return (lines.files[r.file], r.line, r.column, function(containing: address))
    }

    // MARK: DBI substreams

    /// Data symbol of the `_16t` (off, seg, u16 type) or `_ST` (u32 type, off, seg) forms, with a
    /// length-prefixed name.
    static func legacyData(_ kind: UInt16, _ r: inout RecordReader) -> (name: String, type: UInt32, off: UInt32, seg: UInt16)? {
        if kind == S.gdata32_16t || kind == S.ldata32_16t {
            let off = r.u32(), seg = r.u16(), type = UInt32(r.u16())
            return (r.pascalString(), type, off, seg)
        }
        let type = r.u32(), off = r.u32(), seg = r.u16()
        return (r.pascalString(), type, off, seg)
    }

    /// DBI module records of the layout that parses the module substream exactly, trying them in
    /// the order the DBI version suggests: VC 7.0+ (19990903) `MODI` first, VC 6.0 (19970606) the
    /// 56-byte record, VC 4.1–5.0 (930803, 19960307) `MODI50` first. A layout fits when its records
    /// end exactly at the substream end and every symbol stream exists.
    static func detectModules(_ s: MSFStream, from start: Int, to end: Int, version: UInt32, streamCount: Int,
                              diagnostics: inout [String]) -> [PDBModule] {
        let order = version >= 19_990_903 ? [64, 56, 48] : version >= 19_970_606 ? [56, 64, 48] : [48, 56, 64]
        for size in order {
            var d: [String] = []
            var consumed = 0
            let mods = parseModules(s, from: start, to: end, headerSize: size, consumed: &consumed, diagnostics: &d)
            if consumed == end, !mods.isEmpty, mods.allSatisfy({ ($0.symbolStream ?? 0) < streamCount }) {
                diagnostics += d
                return mods
            }
        }
        var consumed = 0
        return parseModules(s, from: start, to: end, headerSize: order[0], consumed: &consumed, diagnostics: &diagnostics)
    }

    /// DBI module records: `headerSize` 64 (MODI, VC 7.0+), 56 (VC 6.0: 28-byte SC, no EC
    /// info) or 48 (MODI50: 20-byte SC40). All keep section, offset and size at 4/8/12; 64 and 56
    /// keep the stream at 34 and the symbol byte count at 36, MODI50 at 26 and 28.
    static func parseModules(_ s: MSFStream, from start: Int, to end: Int, headerSize: Int = 64, diagnostics: inout [String]) -> [PDBModule] {
        var consumed = 0
        return parseModules(s, from: start, to: end, headerSize: headerSize, consumed: &consumed, diagnostics: &diagnostics)
    }

    static func parseModules(_ s: MSFStream, from start: Int, to end: Int, headerSize: Int, consumed: inout Int,
                             diagnostics: inout [String]) -> [PDBModule] {
        var out: [PDBModule] = []
        var off = start
        let legacy = headerSize == 48
        defer { consumed = off }
        while off + headerSize <= end, out.count < 1_000_000 {
            let streamAt = legacy ? 26 : 34, symAt = legacy ? 28 : 36, filesAt = legacy ? 40 : 48
            guard let section = s.u16(at: off + 4), let secOff = s.i32(at: off + 8), let size = s.i32(at: off + 12),
                  let stream = s.u16(at: off + streamAt), let symBytes = s.u32(at: off + symAt), let files = s.u16(at: off + filesAt) else { break }
            let limit = end - (off + headerSize)
            guard let name = s.cString(at: off + headerSize, limit: limit) else { break }
            let objOff = off + headerSize + name.utf8.count + 1
            guard objOff <= end, let obj = s.cString(at: objOff, limit: end - objOff) else {
                diagnostics.append("DBI module \(out.count) record is truncated")
                break
            }
            // C11 line bytes follow the symbol byte count; MODI (VC 7.0+) adds the C13 byte count.
            let c11 = s.u32(at: off + symAt + 4).map(Int.init) ?? 0
            let c13 = headerSize != 64 ? 0 : s.u32(at: off + symAt + 8).map(Int.init) ?? 0
            out.append(PDBModule(index: out.count, name: name, objectFile: obj, symbolStream: stream == 0xffff ? nil : Int(stream),
                                 symbolBytes: Int(symBytes), sourceFileCount: Int(files), section: section, offset: secOff, size: size,
                                 c11LineBytes: c11, c13Bytes: c13))
            off = (objOff + obj.utf8.count + 1 + 3) & ~3
        }
        return out
    }

    static func parseContributions(_ s: MSFStream, from start: Int, to end: Int, legacy: Bool = false) -> [PDBSectionContribution] {
        guard end - start >= 4, let version = s.u32(at: start) else { return [] }
        // SC40 (PDB 2.0, VC 4.1–5.0): 20-byte entries without a version word. V60 (VC 6.0+):
        // 28 bytes; V2 (VC 14): 32 bytes.
        let v60 = 0xeffe_0000 &+ 19_970_605 as UInt32, v2 = 0xeffe_0000 &+ 20_140_516 as UInt32
        let legacy = legacy || (version != v60 && version != v2)
        let entry = legacy ? 20 : version == v2 ? 32 : 28
        var out: [PDBSectionContribution] = []
        var off = legacy ? start : start + 4
        while off + entry <= end, out.count < 5_000_000 {
            guard let sec = s.u16(at: off), let o = s.i32(at: off + 4), let size = s.i32(at: off + 8),
                  let chars = s.u32(at: off + 12), let mod = s.u16(at: off + 16) else { break }
            out.append(PDBSectionContribution(section: sec, offset: o, size: size, characteristics: chars, module: Int(mod), rva: nil))
            off += entry
        }
        return out
    }
}

/// Finds the PDB for a PE binary.
public enum PDBLocator {
    /// Candidate PDB files, most likely first: the CodeView file name next to the binary,
    /// `<binary name>.pdb` next to it, a symbol-store layout (`<name>.pdb/<GUID><age>/<name>.pdb`)
    /// next to it, and the recorded CodeView path itself when it is a local absolute path.
    /// `symbolStores` are the symbol caches searched last (default: `SymbolCache.searchDirectories`).
    public static func candidates(for binary: URL, codeView: PELoader.CodeViewRecord?,
                                  symbolStores: [URL] = SymbolCache.searchDirectories) -> [URL] {
        let dir = binary.deletingLastPathComponent()
        var out: [URL] = []
        func add(_ u: URL) { if !out.contains(u) { out.append(u) } }
        if let cv = codeView, !cv.path.isEmpty {
            let name = cv.path.split(whereSeparator: { $0 == "\\" || $0 == "/" }).last.map(String.init) ?? cv.path
            add(dir.appendingPathComponent(name))
            add(dir.appendingPathComponent(binary.deletingPathExtension().lastPathComponent + ".pdb"))
            if cv.format == "RSDS" {
                let key = cv.guid.replacingOccurrences(of: "-", with: "") + String(cv.age, radix: 16, uppercase: true)
                add(dir.appendingPathComponent(name).appendingPathComponent(key).appendingPathComponent(name))
            }
            if cv.path.hasPrefix("/") { add(URL(fileURLWithPath: cv.path)) }
            // PDBs fetched from symbol servers (fetch_symbols / Settings ▸ Symbols).
            if let request = SymbolRequest.pdb(codeView: cv) {
                for store in symbolStores { add(SymbolCache.path(for: request, in: store)) }
            }
        } else {
            add(dir.appendingPathComponent(binary.deletingPathExtension().lastPathComponent + ".pdb"))
        }
        return out
    }
}
