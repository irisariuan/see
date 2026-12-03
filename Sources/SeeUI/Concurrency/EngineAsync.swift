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

/// SeeUI's async front ends for engine entry points. Every engine call the UI makes off the
/// main actor goes through here.
///
/// The decompiler, SLEIGH engine pools and analysis use the engine's native async APIs: they
/// wait for an engine without holding a thread, at `.interactive` priority so the UI jumps
/// ahead of batch work, and cancelling the task stops the wait. The rest run their
/// synchronous call on the global concurrent executor through `Background.run`. Nothing here
/// runs on, or blocks, the main actor.
nonisolated enum EngineAsync {
    // MARK: Decompiler

    /// Interactive priority unless the caller asked for more. Cancelled while waiting for an
    /// engine: throws `.engine("cancelled")` (a decompile already running inside Ghidra still
    /// finishes; its result is cached).
    @concurrent
    static func decompile(_ decompiler: Decompiler, _ address: Address, options: DecompileOptions = .init()) async throws(SeeError) -> DecompiledFunction {
        let state = Background.signposter.beginInterval("decompile", id: Background.signposter.makeSignpostID())
        defer { Background.signposter.endInterval("decompile", state) }
        var o = options
        o.priority = max(o.priority, .interactive)
        return try await decompiler.decompileAsync(address, options: o)
    }

    // MARK: SLEIGH (async, prioritised engine-pool borrows)

    @concurrent
    static func decode(_ pool: EnginePool, at address: Address, program: Program) async -> Instruction? {
        let state = Background.signposter.beginInterval("decode", id: Background.signposter.makeSignpostID())
        defer { Background.signposter.endInterval("decode", state) }
        let start = program.instructionStart(containing: address) ?? address
        return try? await pool.withEngineAsync(priority: .interactive) { $0.decode(at: start) }
    }

    @concurrent
    static func decode(_ pool: EnginePool, addresses: [Address]) async -> [Instruction?] {
        let state = Background.signposter.beginInterval("decodeRows", id: Background.signposter.makeSignpostID())
        defer { Background.signposter.endInterval("decodeRows", state) }
        return (try? await pool.withEngineAsync(priority: .interactive) { engine in
            addresses.map { engine.decode(at: $0, text: true, pcode: false) }
        }) ?? []
    }

    @concurrent
    static func describe(_ pool: EnginePool, pcode ops: [PcodeOp]) async -> [String] {
        let state = Background.signposter.beginInterval("describePcode", id: Background.signposter.makeSignpostID())
        defer { Background.signposter.endInterval("describePcode", state) }
        return (try? await pool.withEngineAsync(priority: .interactive) { engine in ops.map { engine.describe($0) } }) ?? []
    }

    // MARK: Program queries that scale with the binary

    static func allSymbols(_ program: Program) async -> [NamedAddress] {
        await Background.run("allSymbols") { program.allSymbols() }
    }

    /// The name index rebuilds outside the program lock after a rename, so this no longer
    /// blocks other readers; it still costs tens of milliseconds on large binaries.
    static func resolve(_ program: Program, _ text: String) async -> Address? {
        await Background.run("resolve") { program.resolve(text) }
    }

    /// The listing's line index: code sections and mapped data sections, functions, user code
    /// flows and defined data items (headers in `collapsed` hide their members).
    static func listingIndex(_ program: Program, collapsed: Set<Address> = []) async -> ListingIndex {
        await Background.run("listingIndex") {
            let arch = program.image.architecture
            let data = DataItems.forProgram(program)
            let defined = data.items().map { (range: $0.range, lines: data.lines(for: $0, collapsed: collapsed)) }
            // .NET: CIL method bodies show as decoded instructions (DotNetViews.swift).
            let items = ManagedListing.merged(defined, image: program.image)
            return ListingIndex(sections: ListingIndex.sections(of: program.image), functions: program.functions(),
                                fixedWidth: arch == .arm64 || arch == .arm64e,
                                codeFlows: program.userCodeFlows(), items: items,
                                notes: ListingNotes(ListingAnnotations.existing(for: program), exceptions: program.image.exceptionTables.isEmpty ? [:] : ExceptionAnnotations.forProgram(program).notes))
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

    /// Loads off the main actor, then runs the parallel analysis. Cancelling the task stops the
    /// analysis between work chunks and throws `.engine("cancelled")`.
    @concurrent
    static func loadAndAnalyze(_ url: URL, preferring arch: CPUArchitecture) async throws(SeeError) -> Program {
        let p = try await Background.run("loadBinary") { () throws(SeeError) -> Program in
            // Prefer the slice matching this document; fall back to the default slice.
            let img: LoadedImage
            if let same = try? Loader.load(url: url, options: .init(architecture: arch)) { img = same }
            else { img = try Loader.load(url: url, options: .init()) }
            return Program(id: "diff", image: img, url: url)
        }
        do { try await Analyzer(program: p).analyze() } catch { throw .engine("cancelled") }
        return p
    }

    static func binaryDiff(_ a: Program, _ b: Program) async -> BinaryDiffResult {
        await Background.run("binaryDiff") { BinaryDiffer.diff(a, b) }
    }

    static func functionDiff(_ pa: Program, _ fa: FunctionInfo, _ pb: Program, _ fb: FunctionInfo) async -> FunctionDiffResult {
        await Background.run("functionDiff") { FunctionDiffer.diff(pa, fa, pb, fb) }
    }

    static func assemble(_ text: String, at address: Address, program: Program) async -> [AssembledInstruction]? {
        await Background.run("assemble") {
            try? Assembler.assemble(text, at: address, target: AssemblyTarget(image: program.image, at: address)) { program.resolve($0) }.instructions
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

    /// DWARF line lookups (may parse the debug info on first use). DWARF has no async API.
    static func sourceLines(_ session: Session?, at addresses: [Address], dsymPath: String?) async -> [Address: DebugInfoQueries.SourceLine] {
        guard let session else { return [:] }
        return await Background.run("sourceLines") { DebugInfoQueries.sourceLines(session, at: addresses, dsymPath: dsymPath) }
    }

    /// Parses the DWARF unit table (synchronous; DWARF has no async API).
    static func debugSummary(_ session: Session, dsymPath: String? = nil) async -> DebugInfoQueries.Summary? {
        await Background.run("debugSummary") { DebugInfoQueries.summary(session, dsymPath: dsymPath) }
    }

    // MARK: Workspace

    /// Closing flushes the project database (WAL checkpoint): file I/O.
    static func close(_ workspace: Workspace, id: String) async {
        await Background.run("closeSession") { try? workspace.close(id) }
    }
}
