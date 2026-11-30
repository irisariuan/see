import Foundation
import SeeCore
import SeeLoaders
import SeeSleigh
import SeeAnalysis
import SeeDecompiler
import SeeTypes
import SeeTools
import SeePatch
import SeeDiff
import SeeSignatures
import SeeEmulator

/// SeeUI-local async front ends for synchronous engine entry points. Every engine call the UI
/// makes off the main actor goes through here, so when the engine grows native async APIs
/// (`@concurrent` entry points, async engine-pool borrows) only this file changes.
///
/// Each wrapper runs the synchronous call on the global concurrent executor through
/// `Background.run`; none of them can run on, or block, the main actor.
nonisolated enum EngineAsync {
    // MARK: Decompiler

    /// TODO(engine-async): call `Decompiler.decompile` async when it exists.
    static func decompile(_ decompiler: Decompiler, _ address: Address, options: DecompileOptions = .init()) async throws(SeeError) -> DecompiledFunction {
        try await Background.run("decompile") { () throws(SeeError) in try decompiler.decompile(address, options: options) }
    }

    // MARK: SLEIGH (engine pools wait on a semaphore: never borrow one on the main actor)

    /// TODO(engine-async): async `EnginePool.withEngine` borrow.
    static func decode(_ pool: EnginePool, at address: Address, program: Program) async -> Instruction? {
        await Background.run("decode") {
            let start = program.instructionStart(containing: address) ?? address
            return try? pool.withEngine { $0.decode(at: start) }
        }
    }

    static func decode(_ pool: EnginePool, addresses: [Address]) async -> [Instruction?] {
        await Background.run("decodeRows") {
            (try? pool.withEngine { engine in addresses.map { engine.decode(at: $0, text: true, pcode: false) } }) ?? []
        }
    }

    static func describe(_ pool: EnginePool, pcode ops: [PcodeOp]) async -> [String] {
        await Background.run("describePcode") { (try? pool.withEngine { engine in ops.map { engine.describe($0) } }) ?? [] }
    }

    // MARK: Program queries that scale with the binary

    /// TODO(engine-async): `Program.allSymbols` builds the list with one lock round trip per name.
    static func allSymbols(_ program: Program) async -> [NamedAddress] {
        await Background.run("allSymbols") { program.allSymbols() }
    }

    /// TODO(engine-async): the first `resolve` after a rename rebuilds the name index while
    /// holding the program lock.
    static func resolve(_ program: Program, _ text: String) async -> Address? {
        await Background.run("resolve") { program.resolve(text) }
    }

    static func listingIndex(_ program: Program) async -> ListingIndex {
        await Background.run("listingIndex") {
            let arch = program.image.architecture
            return ListingIndex(sections: program.image.codeSections, functions: program.functions(),
                                fixedWidth: arch == .arm64 || arch == .arm64e)
        }
    }

    static func graphLayout(_ f: FunctionInfo, program: Program, charWidth: CGFloat, lineHeight: CGFloat) async -> GraphLayout {
        await Background.run("graphLayout") { GraphLayout.build(f, program: program, charWidth: charWidth, lineHeight: lineHeight) }
    }

    static func swiftMetadata(_ image: LoadedImage) async -> SwiftMetadata {
        await Background.run("swiftMetadata") { image.swift }
    }

    // MARK: Hex

    static func hexClassIndex(_ program: Program) async -> HexClassIndex {
        await Background.run("hexClassIndex") { HexClassIndex.build(program: program) }
    }

    static func hexSearch(_ pattern: HexPattern, image: LoadedImage) async -> [Address] {
        await Background.run("hexSearch") { HexSearch.findAll(pattern, image: image) }
    }

    // MARK: Types

    static func recoverStructure(program: Program, decompiler: Decompiler, function: Address, variable: String) async -> Result<RecoveredStruct, SeeError> {
        await Background.run("recoverStructure") {
            do throws(SeeError) {
                return .success(try StructRecovery.recover(archive: TypeArchive.forProgram(program), decompiler: decompiler,
                                                           function: function, variable: variable))
            } catch { return .failure(error) }
        }
    }

    static func parseC(_ archive: TypeArchive, _ text: String, options: PreprocessorOptions) async -> Result<CDeclarations, CParseError> {
        await Background.run("parseC") {
            do throws(CParseError) { return .success(try archive.parser(options: options).parse(text)) } catch { return .failure(error) }
        }
    }

    // MARK: Diff, patch, signatures, emulator

    /// TODO(engine-async): async loader + analysis.
    static func loadAndAnalyze(_ url: URL, preferring arch: CPUArchitecture) async throws(SeeError) -> Program {
        try await Background.run("loadAndAnalyze") { () throws(SeeError) -> Program in
            // Prefer the slice matching this document; fall back to the default slice.
            let img: LoadedImage
            if let same = try? Loader.load(url: url, options: .init(architecture: arch)) { img = same }
            else { img = try Loader.load(url: url, options: .init()) }
            let p = Program(id: "diff", image: img, url: url)
            Analyzer(program: p).run()
            return p
        }
    }

    static func binaryDiff(_ a: Program, _ b: Program) async -> BinaryDiffResult {
        await Background.run("binaryDiff") { BinaryDiffer.diff(a, b) }
    }

    static func functionDiff(_ pa: Program, _ fa: FunctionInfo, _ pb: Program, _ fb: FunctionInfo) async -> FunctionDiffResult {
        await Background.run("functionDiff") { FunctionDiffer.diff(pa, fa, pb, fb) }
    }

    static func assemble(_ text: String, at address: Address, program: Program) async -> [AssembledInstruction]? {
        await Background.run("assemble") {
            try? Assembler.assemble(text, at: address, architecture: program.image.architecture) { program.resolve($0) }.instructions
        }
    }

    static func exportPatched(_ image: LoadedImage, to url: URL) async throws(SeeError) -> ExportResult {
        try await Background.run("exportPatched") { () throws(SeeError) in try PatchExporter.export(image: image, to: url, overwrite: true) }
    }

    static func openSignatures(_ url: URL) async throws(SeeError) -> SignatureDatabaseInfo {
        try await Background.run("openSignatures") { () throws(SeeError) in try SignatureDatabase(url: url).info() }
    }

    static func createSignatures(_ program: Program, at url: URL, library: String) async throws(SeeError) -> SignatureCreateReport {
        try await Background.run("createSignatures") { () throws(SeeError) in
            let db = try SignatureDatabase(url: url, create: true)
            return SignatureCreator.create(programs: [program], database: db, options: .init(library: library))
        }
    }

    static func applySignatures(_ program: Program, from url: URL, options: SignatureMatchOptions) async throws(SeeError) -> SignatureApplyReport {
        try await Background.run("applySignatures") { () throws(SeeError) in
            let db = try SignatureDatabase(url: url)
            return SignatureMatcher.apply(program: program, database: db, options: options)
        }
    }

    static func emulate(_ program: Program, start: Address, options: EmulatorOptions, arguments: [UInt64]) async throws(SeeError) -> EmulationResult {
        try await Background.run("emulate") { () throws(SeeError) in
            try Emulator.run(program: program, start: start, options: options) { emu throws(SeeError) in emu.arguments = arguments }
        }
    }

    // MARK: Debug info

    /// TODO(engine-async): DWARF/PDB line lookups (may parse the debug info on first use).
    static func sourceLines(_ session: Session?, at addresses: [Address], dsymPath: String?) async -> [Address: DebugInfoQueries.SourceLine] {
        guard let session else { return [:] }
        return await Background.run("sourceLines") { DebugInfoQueries.sourceLines(session, at: addresses, dsymPath: dsymPath) }
    }

    /// TODO(engine-async): parses the DWARF/PDB unit table.
    static func debugSummary(_ session: Session, dsymPath: String? = nil) async -> DebugInfoQueries.Summary? {
        await Background.run("debugSummary") { DebugInfoQueries.summary(session, dsymPath: dsymPath) }
    }

    // MARK: Workspace

    /// Closing flushes the project database (WAL checkpoint): file I/O.
    static func close(_ workspace: Workspace, id: String) async {
        await Background.run("closeSession") { try? workspace.close(id) }
    }
}
