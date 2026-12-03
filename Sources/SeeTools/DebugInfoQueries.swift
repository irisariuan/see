public import SeeCore
import SeeAnalysis
import SeeLoaders
import SeeDWARF
import SeePDB
import Foundation

/// Typed, synchronous access to a session's debug information for the app (the inspector,
/// listing annotations and the "Apply Debug Info" banner). It shares the per-binary DWARF cache
/// with the `dwarf_*` tools but does not go through the tool registry, so UI lookups never show
/// up as agent activity. Every call parses or reads files on first use: call it off the main
/// actor.
///
/// Symbol sources other than DWARF (PDB) plug in here: `SymbolSource.Kind` names them and
/// `locate`/`summary` are the places to add them.
public enum DebugInfoQueries {
    /// Where a session's symbols can come from.
    public struct SymbolSource: Sendable, Hashable {
        public enum Kind: String, Sendable { case embeddedDWARF = "embedded", dsym, pdb, goPclntab = "go-pclntab" }
        public var kind: Kind
        /// File the symbols are read from (the binary itself for embedded DWARF).
        public var path: String
        public init(kind: Kind, path: String) {
            self.kind = kind
            self.path = path
        }
    }

    public struct Summary: Sendable, Hashable {
        public var source: SymbolSource
        public var uuidMatch: Bool?
        public var unitCount: Int
        public var languages: [String]
    }

    public struct SourceLine: Sendable, Hashable {
        public var file: String
        public var line: Int
        public var column: Int
        /// Address of the line-table row covering the query (equal to the query at line starts).
        public var rowAddress: Address
        public var isStatement: Bool
        public var fileName: String { (file as NSString).lastPathComponent }
    }

    public struct Function: Sendable, Hashable {
        public struct Parameter: Sendable, Hashable {
            public var name: String
            public var type: String
        }
        public var name: String
        public var entry: Address?
        public var declaration: String
        public var returnType: String
        public var parameters: [Parameter]
        public var declFile: String?
        public var declLine: Int?
    }

    public struct ApplyResult: Sendable {
        public var functionsRenamed: Int
        public var globalsRenamed: Int
        public var summary: String
    }

    /// Debug info candidates next to the binary or inside it, most likely first. Only checks
    /// files and section names; parses nothing.
    public static func locate(_ session: Session) -> [SymbolSource] {
        var out: [SymbolSource] = []
        let image = session.image
        if image.sections.contains(where: { $0.name == "__debug_info" || $0.name == ".debug_info" }) {
            out.append(SymbolSource(kind: .embeddedDWARF, path: session.program.url.path))
        }
        for url in DSYMLocator.candidates(for: session.program.url) where FileManager.default.fileExists(atPath: url.path) {
            out.append(SymbolSource(kind: .dsym, path: url.path))
        }
        // ELF separate debug info by build id (the symbol cache, /usr/lib/debug/.build-id).
        if out.isEmpty, let url = DSYMLocator.separateDebugCandidates(for: image).first(where: { FileManager.default.fileExists(atPath: $0.path) }) {
            out.append(SymbolSource(kind: .dsym, path: url.path))
        }
        if out.isEmpty, image.isGo { out.append(SymbolSource(kind: .goPclntab, path: session.program.url.path)) }
        return out
    }

    /// Loads (or reuses) the debug info and summarises it; nil when there is none.
    public static func summary(_ session: Session, dsymPath: String? = nil) -> Summary? {
        guard let info = try? DWARFTools.info(session, dsymPath: dsymPath, allowMismatch: false) else { return goSummary(session) }
        let kind: SymbolSource.Kind = info.origin.kind == .dsym ? .dsym : .embeddedDWARF
        let units = info.units
        return Summary(source: SymbolSource(kind: kind, path: info.origin.path), uuidMatch: info.origin.uuidMatch,
                       unitCount: units.count, languages: Array(Set(units.compactMap(\.language))).sorted())
    }

    /// Validates a user-chosen dSYM bundle or DWARF file.
    public static func validate(_ session: Session, dsymPath: String) throws(SeeError) -> Summary {
        let info = try DWARFTools.info(session, dsymPath: dsymPath, allowMismatch: false)
        let units = info.units
        return Summary(source: SymbolSource(kind: info.origin.kind == .dsym ? .dsym : .embeddedDWARF, path: info.origin.path),
                       uuidMatch: info.origin.uuidMatch, unitCount: units.count,
                       languages: Array(Set(units.compactMap(\.language))).sorted())
    }

    public static func sourceLine(_ session: Session, at address: Address, dsymPath: String? = nil) -> SourceLine? {
        if session.image.format == .pe { return pdbLine(session, at: address, pdbPath: dsymPath) }
        guard let info = try? DWARFTools.info(session, dsymPath: dsymPath, allowMismatch: false) else { return goLine(session, at: address) }
        guard
              let l = info.sourceLocation(for: address) else { return nil }
        return SourceLine(file: l.file, line: l.line, column: l.column, rowAddress: l.address, isStatement: l.isStatement)
    }

    /// Line-table rows for many addresses at once (listing viewport annotations).
    public static func sourceLines(_ session: Session, at addresses: [Address], dsymPath: String? = nil) -> [Address: SourceLine] {
        if session.image.format == .pe {
            var out: [Address: SourceLine] = [:]
            for a in addresses { if let l = pdbLine(session, at: a, pdbPath: dsymPath) { out[a] = l } }
            return out
        }
        guard let info = try? DWARFTools.info(session, dsymPath: dsymPath, allowMismatch: false) else {
            var out: [Address: SourceLine] = [:]
            for a in addresses { if let l = goLine(session, at: a) { out[a] = l } }
            return out
        }
        var out: [Address: SourceLine] = [:]
        for a in addresses {
            if let l = info.sourceLocation(for: a) {
                out[a] = SourceLine(file: l.file, line: l.line, column: l.column, rowAddress: l.address, isStatement: l.isStatement)
            }
        }
        return out
    }

    public static func function(_ session: Session, containing address: Address, dsymPath: String? = nil) -> Function? {
        guard let info = try? DWARFTools.info(session, dsymPath: dsymPath, allowMismatch: false),
              let f = info.function(containing: address) else { return nil }
        let g = info.typeGraph
        let name = f.displayName ?? "?"
        let params = f.parameters.map { Function.Parameter(name: $0.name ?? "", type: g.name(of: $0.type)) }
        let declaration = g.name(of: f.returnType) + " " + name + "("
            + f.parameters.map { g.declaration(of: $0.type, named: $0.name ?? "") }.joined(separator: ", ") + ")"
        return Function(name: name, entry: f.entry, declaration: declaration, returnType: g.name(of: f.returnType),
                        parameters: params, declFile: f.declFile, declLine: f.declLine)
    }

    // MARK: PDB line tables

    /// PE binaries: the line from the PDB's C13/C11 line tables (the PDB must match the binary).
    static func pdbLine(_ session: Session, at address: Address, pdbPath: String?) -> SourceLine? {
        guard let info = try? PDBTools.info(session, pdbPath: pdbPath, allowMismatch: false),
              let row = info.lines.lookup(address), row.file < info.lines.files.count else { return nil }
        return SourceLine(file: info.lines.files[row.file], line: row.line, column: row.column ?? 0, rowAddress: row.address,
                          isStatement: row.isStatement)
    }

    // MARK: Go pclntab line tables

    /// Go binaries without DWARF still carry file/line tables in their pclntab.
    static func goSummary(_ session: Session) -> Summary? {
        guard let go = session.image.go, !go.functions.isEmpty else { return nil }
        return Summary(source: SymbolSource(kind: .goPclntab, path: session.program.url.path), uuidMatch: nil,
                       unitCount: go.fileCount, languages: ["Go"])
    }

    static func goLine(_ session: Session, at address: Address) -> SourceLine? {
        guard let row = session.image.go?.sourceLine(at: address) else { return nil }
        return SourceLine(file: row.file, line: row.line, column: 0, rowAddress: row.address, isStatement: true)
    }

    /// Names unnamed functions and globals from the debug info (undoable edits).
    public static func apply(_ session: Session, dsymPath: String? = nil, lineComments: Bool = false) throws(SeeError) -> ApplyResult {
        if dsymPath == nil, (try? DWARFTools.info(session, dsymPath: nil, allowMismatch: false)) == nil, goSummary(session) != nil {
            return ApplyResult(functionsRenamed: 0, globalsRenamed: 0,
                               summary: "Go function names come from the pclntab and are applied during analysis")
        }
        let info = try DWARFTools.info(session, dsymPath: dsymPath, allowMismatch: false)
        let r = DWARFImporter(info: info).apply(to: session.program, options: DWARFApplyOptions(lineComments: lineComments, maxItems: 0))
        return ApplyResult(functionsRenamed: r.functionsRenamed, globalsRenamed: r.globalsRenamed,
                           summary: "Renamed \(r.functionsRenamed) functions and \(r.globalsRenamed) globals from debug info")
    }
}
