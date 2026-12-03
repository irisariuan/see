public import SeeCore
public import SeeLoaders
public import Foundation
import Synchronization

/// Parsed DWARF for one binary (from the binary itself or from its dSYM).
///
/// Loading is lazy: `init` only indexes the unit headers and root DIEs. The first call to
/// `functions`, `globals` or `typeGraph` walks every unit's DIE tree once, in parallel, and
/// caches the result; the first line query parses all line programs (also in parallel).
/// Thread-safe.
public final class DWARFDebugInfo: Sendable {
    public let origin: DWARFOrigin
    /// Image whose sections hold the DWARF (the dSYM image when loaded from a dSYM).
    public let debugImage: LoadedImage
    /// The main file's context (the first object file for a debug map).
    let ctx: DWARFContext
    /// Every file contributing DWARF: the main file, split-DWARF files, debug-map objects.
    let parts: [DWARFPart]
    private let loadDiagnostics: [DWARFDiagnostic]

    private struct Parsed: Sendable {
        var functions: [DWARFFunction]
        var globals: [DWARFGlobal]
        var types: DWARFTypeGraph
        var diagnostics: [DWARFDiagnostic]
        var elapsed: Double
    }
    private let parsed = Mutex<Parsed?>(nil)
    private let lines = Mutex<DWARFLineTable?>(nil)
    private let functionIndex = Mutex<[(low: UInt64, high: UInt64, index: Int)]?>(nil)

    /// Wraps an image that has DWARF sections. Returns nil when it has no `debug_info`.
    /// Split-DWARF skeleton units are completed from their `.dwo` files (or `<binary>.dwp`),
    /// looked up from `binaryURL` (default: the image's own path) and the units' `DW_AT_comp_dir`.
    public init?(image: LoadedImage, origin: DWARFOrigin? = nil, binaryURL: URL? = nil) {
        let s = DWARFSections(image: image)
        guard s.has(.info) else { return nil }
        debugImage = image
        var diags: [DWARFDiagnostic] = []
        let sup = DWARFSplitLoader.loadSupplementary(for: s, diagnostics: &diags)
        ctx = DWARFContext(sections: s, supplementary: sup)
        let split = DWARFSplitLoader.load(main: ctx, binaryURL: binaryURL ?? image.file.url, firstTag: 1, diagnostics: &diags)
        let supPart = sup.map { [DWARFPart(ctx: $0, kind: .supplementary, addressMap: nil)] } ?? []
        parts = [DWARFPart(ctx: ctx, kind: .main, addressMap: nil)] + split + supPart
        loadDiagnostics = diags
        var o = origin ?? DWARFOrigin(kind: .embedded, path: image.file.url.path, uuid: image.uuid, binaryUUID: image.uuid, uuidMatch: nil)
        let extra = split + supPart
        if !extra.isEmpty { o.additionalFiles = Array(Set(extra.map { $0.ctx.sections.path })).sorted() }
        self.origin = o
    }

    /// Debug info from a Mach-O binary's debug map: the DWARF of the object files its `N_OSO`
    /// stabs name, with addresses moved to where the linker put each symbol. Nil when the
    /// binary has no debug map or none of its objects can be read.
    public init?(debugMapFor image: LoadedImage) {
        guard let map = MachODebugMap(image: image) else { return nil }
        var parts: [DWARFPart] = []
        var diags: [DWARFDiagnostic] = []
        var files: [String] = []
        for (i, o) in map.objects.enumerated() {
            let obj: LoadedImage
            do { obj = try MachODebugMap.loadObject(o.path, architecture: image.architecture) } catch {
                diags.append(DWARFDiagnostic(unitOffset: 0, message: "debug map object \(o.path): \(error.message)"))
                continue
            }
            let s = DWARFSections(image: obj)
            guard s.has(.info) else { continue }
            let c = DWARFContext(sections: s, fileTag: UInt64(i + 1) << fileTagShift)
            parts.append(DWARFPart(ctx: c, kind: .object, addressMap: MachODebugMap.addressMap(o, object: obj)))
            files.append(o.path)
        }
        guard let first = parts.first else { return nil }
        debugImage = image
        ctx = first.ctx
        self.parts = parts
        loadDiagnostics = diags
        origin = DWARFOrigin(kind: .debugMap, path: image.file.url.path, uuid: image.uuid, binaryUUID: image.uuid, uuidMatch: nil,
                             additionalFiles: files)
    }

    /// Debug info for `image`: an explicit `dsymPath` first, then DWARF embedded in the binary,
    /// then a dSYM next to `binaryURL` (`<binary>.dSYM`, or `<App>.app.dSYM` for bundles).
    /// The dSYM's UUID must match the binary's unless `requireUUIDMatch` is false.
    public static func load(for image: LoadedImage, binaryURL: URL? = nil, dsymPath: String? = nil,
                            requireUUIDMatch: Bool = true) throws(SeeError) -> DWARFDebugInfo {
        if let dsymPath {
            return try loadDSYM(path: dsymPath, for: image, requireUUIDMatch: requireUUIDMatch)
        }
        if let d = DWARFDebugInfo(image: image) { return d }
        let url = binaryURL ?? image.file.url
        let candidates = DSYMLocator.candidates(for: url)
        let all = candidates + DSYMLocator.separateDebugCandidates(for: image)
        for c in all where FileManager.default.fileExists(atPath: c.path) {
            return try loadDSYM(path: c.path, for: image, requireUUIDMatch: requireUUIDMatch)
        }
        if let d = DWARFDebugInfo(debugMapFor: image) { return d }
        throw .notFound("no DWARF debug info: \(url.lastPathComponent) has no debug_info section and no dSYM was found (looked for \(all.map { $0.path }.joined(separator: ", "))). Build with -g, run dsymutil, fetch it with fetch_symbols (ELF build id), or pass dsym_path.")
    }

    /// Loads a dSYM bundle (or the DWARF file inside one) for `image`, checking the UUID.
    public static func loadDSYM(path: String, for image: LoadedImage, requireUUIDMatch: Bool = true) throws(SeeError) -> DWARFDebugInfo {
        let file = try DSYMLocator.dwarfFile(in: URL(fileURLWithPath: (path as NSString).expandingTildeInPath), binaryName: image.file.url.lastPathComponent)
        let dimg = try Loader.load(url: file, options: LoadOptions(architecture: image.architecture))
        let match: Bool? = (image.uuid != nil && dimg.uuid != nil) ? image.uuid == dimg.uuid : nil
        if match == false && requireUUIDMatch {
            throw .invalidArgument(field: "dsym_path", message: "UUID mismatch: binary \(image.uuid ?? "?") vs dSYM \(dimg.uuid ?? "?") (\(file.path)); the dSYM belongs to a different build")
        }
        let origin = DWARFOrigin(kind: .dsym, path: file.path, uuid: dimg.uuid, binaryUUID: image.uuid, uuidMatch: match)
        guard let d = DWARFDebugInfo(image: dimg, origin: origin) else {
            throw .notFound("\(file.path) has no debug_info section")
        }
        return d
    }

    // MARK: Units

    /// Section names present (normalized, e.g. "debug_info").
    public var sectionNames: [String] { ctx.sections.kinds.map(\.rawValue) }

    public func sectionSize(_ kind: DWARFSectionKind) -> Int { ctx.sections.size(kind) }

    public var units: [DWARFUnitInfo] {
        parts.flatMap { part in part.ctx.units.map { (part, $0) } }.map { part, u in
            let kind: String
            switch u.unitType {
            case DW.UT.compile: kind = "compile"
            case DW.UT.type: kind = "type"
            case DW.UT.partial: kind = "partial"
            case DW.UT.skeleton: kind = "skeleton"
            case DW.UT.split_compile: kind = "split_compile"
            case DW.UT.split_type: kind = "split_type"
            default: kind = "unit_\(u.unitType)"
            }
            return DWARFUnitInfo(offset: UInt64(u.offset), length: UInt64(u.end - u.offset), version: Int(u.version), kind: kind,
                                 addressSize: u.addressSize, is64BitFormat: u.is64, name: u.name, producer: u.producer,
                                 language: u.language.map(DW.languageName), compDir: u.compDir,
                                 lowPC: u.lowPC.flatMap { lo in part.addressMap.map { $0.translate(lo) } ?? lo }.map { $0 &+ debugImage.addressSlide },
                                 section: u.section.rawValue + (part.ctx.sections.isSplit ? ".dwo" : ""),
                                 file: part.kind == .main ? nil : part.ctx.sections.path)
        }
    }

    /// Problems found while indexing (and, once parsed, while walking units).
    public var diagnostics: [DWARFDiagnostic] {
        loadDiagnostics + parts.flatMap(\.ctx.diagnostics) + (parsed.withLock { $0?.diagnostics } ?? [])
    }

    /// Debug sections that were stored compressed (`.zdebug_*` or `SHF_COMPRESSED`).
    public var compressedSections: [String] { ctx.sections.compressed.map(\.rawValue) }

    // MARK: Model

    private func parse() -> Parsed {
        if let p = parsed.withLock({ $0 }) { return p }
        let start = Date()
        let parts = self.parts
        let units: [(part: Int, unit: Unit)] = parts.indices.flatMap { p in parts[p].ctx.units.map { (p, $0) } }
        let n = units.count
        let out = UnsafeMutableBufferPointer<UnitResult>.allocate(capacity: n)
        out.initialize(repeating: UnitResult())
        nonisolated(unsafe) let buf = out
        DispatchQueue.concurrentPerform(iterations: n) { i in
            let part = parts[units[i].part]
            var x = UnitExtractor(ctx: part.ctx, unit: units[i].unit)
            var r = x.run()
            if let map = part.addressMap { r.remap(map) }
            buf[i] = r
        }
        var functions: [DWARFFunction] = [], chains: [[UInt64]] = []
        var globals: [DWARFGlobal] = [], gchains: [[UInt64]] = []
        var types: [DWARFType] = []
        var declScopes: [UInt64: String] = [:]
        var aliases: [UInt64: DWARFTypeID] = [:]
        var legacy: [(type: Int, member: Int, bitOffset: UInt64)] = []
        var diags: [DWARFDiagnostic] = []
        for i in 0..<n {
            let r = buf[i]
            functions += r.functions; chains += r.functionChains
            globals += r.globals; gchains += r.globalChains
            let base = types.count
            types += r.types
            legacy += r.legacyBitfields.map { (base + $0.type, $0.member, $0.bitOffset) }
            declScopes.merge(r.declScopes) { a, _ in a }
            aliases.merge(r.aliases) { a, _ in a }
            diags += r.diagnostics
        }
        out.deinitialize()
        out.deallocate()

        // Qualified names of out-of-line definitions come from their in-class declarations.
        if !declScopes.isEmpty {
            for i in functions.indices where functions[i].qualifiedName == nil {
                if let q = chains[i].lazy.compactMap({ declScopes[$0] }).first { functions[i].qualifiedName = q }
            }
            for i in globals.indices where globals[i].qualifiedName == nil {
                if let q = gchains[i].lazy.compactMap({ declScopes[$0] }).first { globals[i].qualifiedName = q }
            }
        }
        // Type-unit stand-ins point at the real type.
        if !aliases.isEmpty {
            func fix(_ t: DWARFTypeID?) -> DWARFTypeID? { t.map { aliases[$0.rawValue] ?? $0 } }
            for i in types.indices {
                types[i].target = fix(types[i].target)
                types[i].containingType = fix(types[i].containingType)
                for j in types[i].members.indices { types[i].members[j].type = fix(types[i].members[j].type) }
                for j in types[i].parameters.indices { types[i].parameters[j] = fix(types[i].parameters[j]) }
            }
            for i in functions.indices {
                functions[i].returnType = fix(functions[i].returnType)
                for j in functions[i].parameters.indices { functions[i].parameters[j].type = fix(functions[i].parameters[j].type) }
                for j in functions[i].locals.indices { functions[i].locals[j].type = fix(functions[i].locals[j].type) }
            }
            for i in globals.indices { globals[i].type = fix(globals[i].type) }
        }
        var graph = DWARFTypeGraph(types: types)
        // DWARF 2/3 bitfields without an explicit storage size use the member type's size.
        if !legacy.isEmpty {
            for (t, m, bo) in legacy {
                let mem = types[t].members[m]
                guard let bs = mem.bitSize, let storage = graph.size(of: mem.type) else { continue }
                types[t].members[m].bitOffset = (mem.byteOffset ?? 0) * 8 + storage * 8 - bo - bs
            }
            graph = DWARFTypeGraph(types: types)
        }
        let slide = debugImage.addressSlide
        if slide != 0 {
            functions = functions.compactMap { $0.mappingAddresses { a, _ in a &+ slide } }
            for i in globals.indices { globals[i].address &+= slide }
        }
        functions.sort { ($0.entry ?? .max, $0.dieOffset) < ($1.entry ?? .max, $1.dieOffset) }
        globals.sort { ($0.address, $0.dieOffset) < ($1.address, $1.dieOffset) }
        let p = Parsed(functions: functions, globals: globals, types: graph, diagnostics: diags, elapsed: Date().timeIntervalSince(start))
        return parsed.withLock { s in
            if let existing = s { return existing }
            s = p
            return p
        }
    }

    /// All functions with code, sorted by entry address.
    public var functions: [DWARFFunction] { parse().functions }
    /// All variables with a static address, sorted by address.
    public var globals: [DWARFGlobal] { parse().globals }
    public var typeGraph: DWARFTypeGraph { parse().types }
    /// Seconds the DIE walk took (0 until parsed).
    public var parseSeconds: Double { parsed.withLock { $0?.elapsed } ?? 0 }
    public var isParsed: Bool { parsed.withLock { $0 != nil } }

    /// Forces the DIE walk now (e.g. on a background queue).
    public func parseAll() { _ = parse() }

    /// The function whose ranges contain `address` (innermost/smallest when nested).
    public func function(containing address: UInt64) -> DWARFFunction? {
        let fns = functions
        let idx: [(low: UInt64, high: UInt64, index: Int)] = functionIndex.withLock { cache in
            if let c = cache { return c }
            var out: [(UInt64, UInt64, Int)] = []
            for (i, f) in fns.enumerated() { for r in f.ranges where r.high > r.low { out.append((r.low, r.high, i)) } }
            out.sort { $0.0 < $1.0 }
            let c = out.map { (low: $0.0, high: $0.1, index: $0.2) }
            cache = c
            return c
        }
        var lo = 0, hi = idx.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if idx[mid].low <= address { lo = mid + 1 } else { hi = mid }
        }
        var best: (size: UInt64, index: Int)?
        var i = lo - 1
        var steps = 0
        while i >= 0, steps < 64 {
            let e = idx[i]
            if address < e.high, best == nil || e.high - e.low < best!.size { best = (e.high - e.low, e.index) }
            i -= 1; steps += 1
        }
        return best.map { fns[$0.index] }
    }

    // MARK: Lines

    /// The merged line table (parsed on first use).
    public var lineTable: DWARFLineTable {
        if let t = lines.withLock({ $0 }) { return t }
        // Split units have no line program of their own: their skeletons' is in the main file.
        let parts = self.parts.filter { $0.kind == .main || $0.kind == .object }
        let units: [(part: DWARFPart, unit: Unit)] = parts.flatMap { p in
            p.ctx.units.filter { $0.stmtList != nil && !$0.isTypeUnit }.map { (p, $0) }
        }
        let n = units.count
        let out = UnsafeMutableBufferPointer<(files: [String], rows: [RawLineRow])>.allocate(capacity: n)
        out.initialize(repeating: ([], []))
        nonisolated(unsafe) let buf = out
        DispatchQueue.concurrentPerform(iterations: n) { i in
            let (part, u) = units[i]
            let ctx = part.ctx
            guard ctx.sections.has(.line), let h = try? LineProgram.header(ctx.sections, offset: u.stmtList!, unit: u) else { return }
            var rows = (try? LineProgram.rows(ctx.sections, header: h)) ?? []
            if let map = part.addressMap { rows = map.translate(rows) }
            buf[i] = (h.files, rows)
        }
        var files: [String] = []
        var fileIDs: [String: UInt32] = [:]
        var rows: [DWARFLineTable.Row] = []
        rows.reserveCapacity((0..<n).reduce(0) { $0 + buf[$1].rows.count })
        for i in 0..<n {
            let (fs, rs) = buf[i]
            var map = [UInt32](repeating: 0, count: fs.count)
            for (j, f) in fs.enumerated() {
                if let id = fileIDs[f] { map[j] = id } else {
                    let id = UInt32(files.count)
                    files.append(f); fileIDs[f] = id; map[j] = id
                }
            }
            if !rs.isEmpty && fileIDs["?"] == nil { fileIDs["?"] = UInt32(files.count); files.append("?") }
            let unknown = fileIDs["?"] ?? 0
            for r in rs {
                rows.append(DWARFLineTable.Row(address: r.address &+ debugImage.addressSlide,
                                               file: Int(r.file) < map.count ? map[Int(r.file)] : unknown,
                                               line: r.line, column: r.column, isStatement: r.isStmt, isEndSequence: r.endSequence, opIndex: r.opIndex))
            }
        }
        out.deinitialize()
        out.deallocate()
        rows.sort { a, b in a.address != b.address ? a.address < b.address : (a.isEndSequence && !b.isEndSequence) }
        let table = DWARFLineTable(files: files, rows: rows)
        return lines.withLock { s in
            if let e = s { return e }
            s = table
            return table
        }
    }

    /// address → file:line:column.
    public func sourceLocation(for address: UInt64) -> DWARFSourceLocation? { lineTable.lookup(address) }

    /// file:line → statement addresses. `file` may be a full path or a path suffix ("main.c").
    public func addresses(file: String, line: Int) -> [UInt64] { lineTable.addresses(file: file, line: line) }
}
