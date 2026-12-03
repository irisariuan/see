public import SeeCore
public import SeeAnalysis
public import Foundation
import SeeTypes

/// Entry points for analysis import/export, shared by the MCP tools, the CLI and the app.
public enum Interop {
    /// Parse a file of another tool into the neutral model (no changes to any program).
    public static func read(_ url: URL, format: InteropFormat? = nil) throws(SeeError) -> InteropAnalysis {
        guard FileManager.default.fileExists(atPath: url.path) else { throw .notFound("no file at \(url.path)") }
        guard let f = format ?? InteropFormat.detect(url) else {
            throw .invalidArgument(field: "format", message: "cannot tell the format of \(url.lastPathComponent); pass one of \(importFormats)")
        }
        guard f.canImport else { throw .invalidArgument(field: "format", message: "\(f.title) can only be exported; importable: \(importFormats)") }
        switch f {
        case .ghidraXML:
            guard let d = try? Data(contentsOf: url) else { throw .io("cannot read \(url.path)") }
            return try GhidraXML.read(d)
        case .idc:
            guard let d = try? Data(contentsOf: url) else { throw .io("cannot read \(url.path)") }
            return IDCScript.read(String(decoding: d, as: UTF8.self))
        case .idaDatabase:
            guard let d = try? Data(contentsOf: url, options: .alwaysMapped) else { throw .io("cannot read \(url.path)") }
            return try IDADatabase.read(d)
        case .binaryNinja:
            return try BinaryNinjaDB.read(url)
        case .idapython, .binExport:
            throw .invalidArgument(field: "format", message: "\(f.title) cannot be imported")
        }
    }

    /// Read `url` and apply it to `program` as one undoable edit.
    public static func importAnalysis(from url: URL, into program: Program, format: InteropFormat? = nil,
                                      options: InteropApplyOptions = .init()) throws(SeeError) -> InteropApplyResult {
        let a = try read(url, format: format)
        return InteropApplier.apply(a, to: program, options: options)
    }

    /// Render `program`'s analysis in `format`.
    public static func render(_ program: Program, format: InteropFormat, allNames: Bool = false) throws(SeeError) -> (data: Data, counts: [String: Int]) {
        guard format.canExport else { throw .invalidArgument(field: "format", message: "\(format.title) can only be imported; exportable: \(exportFormats)") }
        if format == .binExport {
            let (d, s) = BinExport.write(program)
            return (d, ["functions": s.functions, "basic_blocks": s.basicBlocks, "instructions": s.instructions,
                        "flow_edges": s.edges, "call_edges": s.callEdges, "comments": s.comments, "references": s.references])
        }
        let a = InteropCollector.collect(program, format: format, allNames: allNames)
        let counts = ["functions": a.functions.count, "names": a.symbols.count, "comments": a.comments.count,
                      "bookmarks": a.bookmarks.count, "types": a.types.count, "data": a.data.count,
                      "prototypes": a.functions.filter { $0.prototype != nil }.count,
                      "stack_variables": a.stackVariables.count, "locals": a.locals.count, "equates": a.equates.count,
                      "formats": a.operandFormats.count, "colors": a.colors.count, "tags": a.functionTags.count]
        switch format {
        case .idc: return (Data(IDCScript.write(a).utf8), counts)
        case .idapython: return (Data(IDAPythonScript.write(a).utf8), counts)
        case .ghidraXML:
            let archive = TypeArchive.forProgram(program)
            let img = program.image
            let wide = img.architecture.rawValue.contains("64")
            let info = GhidraXML.ProgramInfo(
                name: program.url.lastPathComponent, path: program.url.path, processor: img.languageID.split(separator: ":").first.map(String.init) ?? "",
                endian: img.languageID.contains(":BE:") ? "big" : "little", addressModel: wide ? "64-bit" : "32-bit",
                sections: img.sections.filter { $0.size > 0 }.map { s in
                    (name: s.segment.isEmpty ? s.name : "\(s.segment).\(s.name)", start: s.address, length: s.size,
                     permissions: s.kind == .code || s.kind == .symbolStubs ? "rx" : (s.kind == .cstrings || s.kind == .constData ? "r" : "rw"))
                },
                entryPoints: img.entryPoints.map(\.address))
            return (GhidraXML.write(a, types: InteropCollector.orderedTypes(archive, program: program, extraRoots: InteropCollector.dataTypeRoots(program)), resolver: archive, info: info), counts)
        default:
            throw .invalidArgument(field: "format", message: "unsupported export format")
        }
    }

    public static func exportAnalysis(_ program: Program, to url: URL, format: InteropFormat, allNames: Bool = false) throws(SeeError) -> [String: Int] {
        let (data, counts) = try render(program, format: format, allNames: allNames)
        do { try data.write(to: url, options: .atomic) } catch { throw .io("cannot write \(url.path): \(error.localizedDescription)") }
        return counts
    }

    public static var importFormats: String { InteropFormat.allCases.filter(\.canImport).map(\.rawValue).joined(separator: ", ") }
    public static var exportFormats: String { InteropFormat.allCases.filter(\.canExport).map(\.rawValue).joined(separator: ", ") }
}
