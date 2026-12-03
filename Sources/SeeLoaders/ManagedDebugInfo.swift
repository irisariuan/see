public import SeeCore
public import Foundation
import Compression
import Synchronization

/// Debug information for the managed methods of a .NET assembly: local variable names, sequence
/// points (IL offset → source line) and source documents. Read from a Portable PDB — tables in
/// the assembly's own metadata, an embedded PDB (debug directory entry 17), or a standalone `.pdb`
/// next to the assembly — or from a Windows PDB through the reader SeePDB registers
/// (`ManagedDebugInfo.registerWindowsPDBReader`). Keys are MethodDef rows.
public struct ManagedDebugInfo: Sendable {
    public struct SequencePoint: Sendable, Hashable, Codable {
        public var ilOffset: Int
        public var document: String
        public var startLine: Int
        public var startColumn: Int
        public var endLine: Int
        public var endColumn: Int
        /// Hidden sequence points (compiler-generated code) have line 0xFEEFEE.
        public var isHidden: Bool { startLine == Self.hiddenLine }
        public static let hiddenLine = 0xFEEFEE
    }

    public struct Local: Sendable, Hashable, Codable {
        /// Slot in the method's local signature.
        public var index: Int
        public var name: String
        /// Compiler-generated (DebuggerHidden attribute).
        public var isHidden: Bool
        /// IL range of the scope that declares it.
        public var scopeStart: Int
        public var scopeEnd: Int

        public init(index: Int, name: String, isHidden: Bool, scopeStart: Int, scopeEnd: Int) {
            self.index = index; self.name = name; self.isHidden = isHidden; self.scopeStart = scopeStart; self.scopeEnd = scopeEnd
        }
    }

    /// Where the information came from ("embedded Portable PDB", "Portable PDB /path", …).
    public var source: String
    public var documents: [String]
    public var sequencePoints: [Int: [SequencePoint]]
    public var locals: [Int: [Local]]
    /// Async/iterator `MoveNext` MethodDef row → the method that starts it.
    public var stateMachineKickoff: [Int: Int]

    public init(source: String, documents: [String] = [], sequencePoints: [Int: [SequencePoint]] = [:],
                locals: [Int: [Local]] = [:], stateMachineKickoff: [Int: Int] = [:]) {
        self.source = source; self.documents = documents; self.sequencePoints = sequencePoints
        self.locals = locals; self.stateMachineKickoff = stateMachineKickoff
    }

    public var isEmpty: Bool { sequencePoints.isEmpty && locals.isEmpty }

    /// Name of local `index` of a method; with `ilOffset`, the innermost scope covering it wins.
    public func localName(method row: Int, index: Int, ilOffset: Int? = nil) -> String? {
        let all = (locals[row] ?? []).filter { $0.index == index }
        if let il = ilOffset, let inScope = all.filter({ $0.scopeStart <= il && il < $0.scopeEnd })
            .min(by: { $0.scopeEnd - $0.scopeStart < $1.scopeEnd - $1.scopeStart }) { return inScope.name }
        return all.min(by: { $0.scopeEnd - $0.scopeStart > $1.scopeEnd - $1.scopeStart })?.name
    }

    /// The visible sequence point covering `ilOffset` (the last one starting at or before it).
    public func sequencePoint(method row: Int, ilOffset: Int) -> SequencePoint? {
        guard let points = sequencePoints[row] else { return nil }
        var best: SequencePoint?
        for p in points where p.ilOffset <= ilOffset { best = p }
        return best.flatMap { $0.isHidden ? nil : $0 }
    }

    // MARK: Windows PDB reader (registered by SeePDB)

    public typealias WindowsPDBReader = @Sendable (_ pdb: URL, _ image: LoadedImage) -> ManagedDebugInfo?
    private static let windowsReader = Mutex<WindowsPDBReader?>(nil)

    /// SeePDB registers its MSF reader so `LoadedImage.managedDebugInfo` can use Windows PDBs.
    public static func registerWindowsPDBReader(_ reader: @escaping WindowsPDBReader) {
        windowsReader.withLock { $0 = reader }
    }

    static var windowsPDBReader: WindowsPDBReader? { windowsReader.withLock { $0 } }
}

// MARK: - Locating

extension ManagedDebugInfo {
    /// Debug info for a .NET image, first found of: Portable PDB tables in its metadata, an
    /// embedded Portable PDB (debug directory type 17), then a `.pdb` next to the file named by
    /// the CodeView record or after the assembly — Portable, or Windows when SeePDB registered
    /// its reader.
    static func locate(for image: LoadedImage) -> ManagedDebugInfo? {
        if let t = image.clr?.debugTables, !t.isEmpty { return t }
        let entries = image.peDebugDirectory()
        for e in entries where e.type == 17 && e.rva != 0 && e.size >= 8 {
            guard let raw = image.bytes(at: image.imageBase + UInt64(e.rva), count: Int(e.size)) else { continue }
            if let pdb = try? inflateEmbedded(Array(raw)), let info = try? portablePDB(pdb, source: "embedded Portable PDB") { return info }
        }
        for url in candidates(for: image) {
            if let info = try? load(pdb: url, for: image) { return info }
        }
        return nil
    }

    /// `.pdb` files next to the image: the CodeView file name, then `<assembly>.pdb`.
    static func candidates(for image: LoadedImage) -> [URL] {
        let dir = image.file.url.deletingLastPathComponent()
        var out: [URL] = []
        if let cv = PELoader.debugHeaders(file: image.file)?.codeView?.path, !cv.isEmpty {
            let name = cv.split(whereSeparator: { $0 == "\\" || $0 == "/" }).last.map(String.init) ?? cv
            out.append(dir.appendingPathComponent(name))
        }
        out.append(image.file.url.deletingPathExtension().appendingPathExtension("pdb"))
        var seen = Set<URL>()
        return out.filter { seen.insert($0.standardizedFileURL).inserted && FileManager.default.fileExists(atPath: $0.path) }
    }

    /// Reads a `.pdb` for `image`: a Portable PDB (`BSJB`), or a Windows PDB (MSF 7.0) through
    /// the registered SeePDB reader.
    public static func load(pdb url: URL, for image: LoadedImage) throws(SeeError) -> ManagedDebugInfo {
        let data: Data
        do { data = try Data(contentsOf: url, options: .alwaysMapped) } catch { throw .io("\(url.path): \(error.localizedDescription)") }
        let bytes = [UInt8](data)
        if bytes.count >= 4, bytes[0] == 0x42, bytes[1] == 0x53, bytes[2] == 0x4A, bytes[3] == 0x42 {
            return try portablePDB(bytes, source: "Portable PDB \(url.path)")
        }
        if bytes.starts(with: Array("Microsoft C/C++ MSF 7.00".utf8)) {
            guard let reader = windowsPDBReader else { throw .capabilityUnavailable("no Windows PDB reader is registered") }
            guard let info = reader(url, image) else { throw .malformed("\(url.path) has no managed debug symbols") }
            return info
        }
        throw .unsupported("\(url.path) is neither a Portable PDB nor a Windows PDB")
    }
}

// MARK: - Portable PDB

extension ManagedDebugInfo {
    /// Heap readers over a metadata blob's `#Strings`, `#Blob` and `#GUID` streams.
    struct Heaps {
        let strings: [UInt8], blobs: [UInt8], guids: [UInt8]

        func str(_ i: Int) -> String {
            guard i >= 0, i < strings.count else { return "" }
            var e = i
            while e < strings.count, strings[e] != 0 { e += 1 }
            return String(decoding: strings[i..<e], as: UTF8.self)
        }

        func blob(_ i: Int) -> ArraySlice<UInt8> {
            guard i > 0, i < blobs.count else { return [] }
            var o = i
            guard let n = CLIMetadata.compressed(blobs, &o), o + n <= blobs.count else { return [] }
            return blobs[o..<(o + n)]
        }

        func guid(_ i: Int) -> [UInt8]? {
            guard i >= 1, i * 16 <= guids.count else { return nil }
            return Array(guids[((i - 1) * 16)..<(i * 16)])
        }
    }

    /// Parses a standalone Portable PDB (the bytes of a `.pdb` file starting with `BSJB`, or a
    /// decompressed embedded PDB).
    public static func portablePDB(_ buf: [UInt8], source: String) throws(SeeError) -> ManagedDebugInfo {
        let root = try CLIMetadata.parseRoot(buf)
        func stream(_ name: String) -> [UInt8] {
            guard let s = root.streams.first(where: { $0.name == name }) else { return [] }
            return Array(buf[s.offset..<(s.offset + s.size)])
        }
        // #Pdb: 20-byte id, entry point, referenced type-system tables and their row counts.
        let pdb = stream("#Pdb")
        guard pdb.count >= 32 else { throw .malformed("Portable PDB has no #Pdb stream") }
        var mask: UInt64 = 0
        for i in 0..<8 { mask |= UInt64(pdb[24 + i]) << (8 * UInt64(i)) }
        var typeRows = [Int](repeating: 0, count: 0x30)
        var o = 32
        for id in 0..<0x30 where mask & (1 << UInt64(id)) != 0 {
            guard o + 4 <= pdb.count else { throw .malformed("#Pdb stream row counts are truncated") }
            typeRows[id] = Int(pdb[o]) | Int(pdb[o + 1]) << 8 | Int(pdb[o + 2]) << 16 | Int(pdb[o + 3]) << 24
            o += 4
        }
        guard let ts = root.streams.first(where: { $0.name == "#~" || $0.name == "#-" }) else {
            throw .malformed("Portable PDB has no #~ table stream")
        }
        let tables = try TableStream(Array(buf[ts.offset..<(ts.offset + ts.size)]), uncompressed: ts.name == "#-",
                                     forceBigIndexes: root.streams.contains { $0.name == "#JTD" }, typeSystemRows: typeRows)
        let heaps = Heaps(strings: stream("#Strings"), blobs: stream("#Blob"), guids: stream("#GUID"))
        return decode(tables: tables, heaps: heaps, source: source)
    }

    /// Decodes the Portable PDB tables (0x30–0x37) of a table stream.
    static func decode(tables: TableStream, heaps: Heaps, source: String) -> ManagedDebugInfo {
        var info = ManagedDebugInfo(source: source)
        // Documents: the name blob is a separator byte, then blob indexes of UTF-8 parts.
        for i in tables.rowRange(0x30) {
            let b = heaps.blob(tables.row(0x30, i)[0])
            guard let sep = b.first else { info.documents.append(""); continue }
            var o = b.startIndex + 1
            var parts: [String] = []
            while o < b.endIndex, let part = CLIMetadata.compressed(b, &o) {
                parts.append(String(decoding: heaps.blob(part), as: UTF8.self))
            }
            info.documents.append(parts.joined(separator: sep == 0 ? "" : String(UnicodeScalar(sep))))
        }
        func document(_ row: Int) -> String { row >= 1 && row <= info.documents.count ? info.documents[row - 1] : "" }
        // Sequence points, one MethodDebugInformation row per MethodDef row.
        for i in tables.rowRange(0x31) {
            let r = tables.row(0x31, i)
            let points = sequencePoints(heaps.blob(r[1]), document: r[0], name: document)
            if !points.isEmpty { info.sequencePoints[i] = points }
        }
        // Local scopes: each owns the LocalVariable run up to the next scope's list.
        let nVars = tables.rows[0x33]
        let scopes = tables.rowRange(0x32).map { tables.row(0x32, $0) }
        for (k, s) in scopes.enumerated() {
            let end = k + 1 < scopes.count ? scopes[k + 1][2] : nVars + 1
            let lo = max(1, s[2]), hi = min(max(lo, end), nVars + 1)
            for v in lo..<hi {
                let r = tables.row(0x33, v)
                info.locals[s[0], default: []].append(Local(index: r[1], name: heaps.str(r[2]), isHidden: r[0] & 1 != 0,
                                                            scopeStart: s[4], scopeEnd: s[4] + s[5]))
            }
        }
        for i in tables.rowRange(0x36) {
            let r = tables.row(0x36, i)
            info.stateMachineKickoff[r[0]] = r[1]
        }
        return info
    }

    /// The sequence point blob (Portable PDB spec, "SequencePoints Blob").
    static func sequencePoints(_ b: ArraySlice<UInt8>, document initial: Int, name: (Int) -> String) -> [SequencePoint] {
        var o = b.startIndex
        var out: [SequencePoint] = []
        guard CLIMetadata.compressed(b, &o) != nil else { return [] } // local signature
        var doc = initial
        if doc == 0 { doc = CLIMetadata.compressed(b, &o) ?? 0 }
        var il = 0, first = true, line = 0, column = 0, seenVisible = false
        while o < b.endIndex, out.count < 100_000 {
            guard let dIL = CLIMetadata.compressed(b, &o) else { break }
            if !first && dIL == 0 {
                guard let d = CLIMetadata.compressed(b, &o) else { break }
                doc = d
                continue
            }
            il = first ? dIL : il + dIL
            first = false
            guard let dLines = CLIMetadata.compressed(b, &o),
                  let dCols = dLines == 0 ? CLIMetadata.compressed(b, &o) : signedCompressed(b, &o) else { break }
            if dLines == 0 && dCols == 0 {
                out.append(SequencePoint(ilOffset: il, document: name(doc), startLine: SequencePoint.hiddenLine, startColumn: 0,
                                         endLine: SequencePoint.hiddenLine, endColumn: 0))
                continue
            }
            if seenVisible {
                guard let dl = signedCompressed(b, &o), let dc = signedCompressed(b, &o) else { break }
                line += dl; column += dc
            } else {
                guard let l = CLIMetadata.compressed(b, &o), let c = CLIMetadata.compressed(b, &o) else { break }
                line = l; column = c
            }
            seenVisible = true
            out.append(SequencePoint(ilOffset: il, document: name(doc), startLine: line, startColumn: column,
                                     endLine: line + dLines, endColumn: column + dCols))
        }
        return out
    }

    /// ECMA-335 II.23.2 compressed signed integer (sign bit rotated into bit 0).
    static func signedCompressed(_ b: ArraySlice<UInt8>, _ o: inout Int) -> Int? {
        let start = o
        guard let u = CLIMetadata.compressed(b, &o) else { return nil }
        let v = u >> 1, negative = u & 1 != 0
        switch o - start {
        case 1: return negative ? v - 0x40 : v
        case 2: return negative ? v - 0x2000 : v
        default: return negative ? v - 0x1000_0000 : v
        }
    }

    /// Inflates an embedded Portable PDB (debug directory entry 17: `MPDB`, uncompressed size,
    /// raw DEFLATE data).
    public static func inflateEmbedded(_ data: [UInt8]) throws(SeeError) -> [UInt8] {
        guard data.count >= 8, data[0] == 0x4D, data[1] == 0x50, data[2] == 0x44, data[3] == 0x42 else {
            throw .malformed("embedded Portable PDB has no MPDB signature")
        }
        let size = Int(data[4]) | Int(data[5]) << 8 | Int(data[6]) << 16 | Int(data[7]) << 24
        guard size > 0, size < 512 << 20 else { throw .malformed("embedded Portable PDB size \(size)") }
        var out = [UInt8](repeating: 0, count: size)
        let src = Array(data[8...])
        let n = src.withUnsafeBufferPointer { s in
            out.withUnsafeMutableBufferPointer { d in
                compression_decode_buffer(d.baseAddress!, d.count, s.baseAddress!, s.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard n == size else { throw .malformed("could not inflate the embedded Portable PDB (\(n) of \(size) bytes)") }
        return out
    }
}
