import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeTools

/// The analyzer registry, per-project options, re-runs and their undo.
@Suite(.serialized) struct AnalyzerRegistryTests {
    static func analysed(_ options: AnalysisOptions = .defaults) throws -> Program {
        let p = try ParallelTests.program()
        Analyzer(program: p, options: options).run()
        return p
    }

    @Test func builtinsRunInPipelineOrder() {
        let ids = AnalyzerRegistry.all.map(\.id)
        let builtins = ["symbols", "objc-methods", "metadata-names", "entry-points", "function-starts", "objc-blocks",
                        "imports", "objc-stubs", "disassembly", "constant-references", "noreturn", "strings"]
        #expect(ids.filter(builtins.contains) == builtins)
        #expect(AnalyzerRegistry.all.allSatisfy { !builtins.contains($0.id) || $0.defaultEnabled })
    }

    @Test func orderHonoursAfterAndPriority() {
        func d(_ id: String, _ p: Int, after: [String] = []) -> AnalyzerDescriptor {
            AnalyzerDescriptor(id: id, name: id, summary: "", stage: .late, priority: p, after: after) { _ in }
        }
        let ordered = AnalyzerRegistry.order([d("c", 1, after: ["b"]), d("a", 5), d("b", 9), d("x", 2, after: ["missing"])])
        #expect(ordered.map(\.id) == ["x", "a", "b", "c"])
    }

    @Test func explicitDefaultsMatchThePlainPipeline() throws {
        let reference = ParallelTests.digest(try Self.analysed())
        var o = AnalysisOptions()
        for d in AnalyzerRegistry.all where d.defaultEnabled { o.setEnabled(d.id, true) }
        try o.setValue("noreturn", "iterations", .int(4))
        #expect(o.isDefault)
        #expect(ParallelTests.digest(try Self.analysed(o)) == reference)
    }

    @Test func disabledAnalyzersDoNotRun() throws {
        var o = AnalysisOptions()
        o.setEnabled("strings", false)
        o.setEnabled("noreturn", false)
        let p = try Self.analysed(o)
        #expect(p.strings().isEmpty)
        #expect(p.functions().filter { $0.kind == .normal && $0.isNoReturn }.isEmpty)
        #expect(p.functionCount > 100)
    }

    @Test func optionsValidateAndRoundTrip() throws {
        var o = AnalysisOptions()
        try o.setValue("strings", "min-data-length", .string("8"))
        #expect(o.value("strings", "min-data-length") == .int(8))
        #expect(throws: SeeError.self) { try o.setValue("strings", "min-data-length", .int(0)) }
        #expect(throws: SeeError.self) { try o.setValue("strings", "nope", .int(1)) }
        #expect(throws: SeeError.self) { try o.setValue("nope", "x", .int(1)) }
        try o.apply(assignment: "imports.noreturn-imports=false")
        o.enabled["some-plugin"] = true  // unknown ids survive
        let back = try #require(AnalysisOptions.decode(o.encoded()))
        #expect(back == o)
        try o.setValue("strings", "min-data-length", .int(5))  // back to default: override dropped
        #expect(o.values["strings"] == nil)
    }

    @Test func stringOptionChangesWhatIsFound() throws {
        var o = AnalysisOptions()
        try o.setValue("strings", "min-data-length", .int(40))
        let long = try Self.analysed(o).strings().count
        let normal = try Self.analysed().strings().count
        #expect(long <= normal)
    }

    @Test func reanalyzingUnchangedProgramChangesNothing() async throws {
        let p = try Self.analysed()
        p.apply(.rename(p.functions().first { $0.kind == .normal }!.address, "my_function"))
        let digest = ParallelTests.digest(p)
        let report = await Analyzer(program: p).reanalyze()
        #expect(report.changes.isEmpty)
        #expect(!report.undoable)
        #expect(ParallelTests.digest(p) == digest)
        #expect(p.resolve("my_function") != nil)
    }

    @Test func reanalysisIsOneUndoStep() async throws {
        let p = try Self.analysed()
        let before = ParallelTests.digest(p)
        let strings = p.strings().count
        #expect(strings > 0)
        var o = AnalysisOptions()
        o.setEnabled("strings", false)
        let report = await Analyzer(program: p, options: o).reanalyze()
        #expect(report.undoable)
        #expect(report.changes.strings == strings)
        #expect(p.strings().isEmpty)
        let undoDepth = p.history().undo.count
        p.undo()
        #expect(p.history().undo.count == undoDepth - 1)
        #expect(p.strings().count == strings)
        #expect(ParallelTests.digest(p) == before)
        p.redo()
        #expect(p.strings().isEmpty)
    }

    @Test func oneShotRunsADisabledAnalyzer() async throws {
        var o = AnalysisOptions()
        o.setEnabled("strings", false)
        let p = try Self.analysed(o)
        #expect(p.strings().isEmpty)
        let report = await Analyzer(program: p, options: o, only: ["strings"]).reanalyze()
        #expect(report.analyzers == ["strings"])
        #expect(report.oneShot)
        #expect(p.strings().count == (try Self.analysed()).strings().count)
    }

    @Test func scopedRunRedisassemblesOneFunction() async throws {
        let p = try Self.analysed()
        let digest = ParallelTests.digest(p)
        let f = try #require(p.functions().filter { $0.kind == .normal }.max { $0.instructionCount < $1.instructionCount })
        let report = await Analyzer(program: p, scope: .ranges([f.lowAddress..<f.highAddress])).reanalyze()
        #expect(report.analyzers.contains("disassembly"))
        #expect(!report.analyzers.contains("symbols"))  // seeding analyzers do not support scope
        #expect(report.changes.isEmpty)
        #expect(ParallelTests.digest(p) == digest)
    }

    @Test func userUndefinedFunctionsStayUndefined() async throws {
        let p = try Self.analysed()
        let f = try #require(p.functions().last { $0.kind == .normal })
        p.apply(.undefineFunction(f.address))
        #expect(p.function(at: f.address) == nil)
        _ = await Analyzer(program: p).reanalyze()
        #expect(p.function(at: f.address) == nil)
    }

    @Test func registeredAnalyzerRunsWithItsOptions() async throws {
        let id = "test-late-namer"
        AnalyzerRegistry.register(AnalyzerDescriptor(
            id: id, name: "Test namer", summary: "Names the first normal function.", stage: .late,
            defaultEnabled: false, formats: [.machO],
            options: [.string("prefix", "Prefix", default: "tagged", "Name prefix.")]
        ) { ctx in
            guard let f = ctx.program.functions().first(where: { $0.kind == .normal }) else { return }
            ctx.addNames([NamedAddress(address: f.address, name: ctx.string("prefix") + "_fn", displayName: ctx.string("prefix") + "_fn",
                                       source: .auto, isFunction: true)], replace: true)
            ctx.note("named \(f.address.hex)")
        })
        defer { AnalyzerRegistry.unregister(id) }
        let p = try Self.analysed()
        #expect(p.resolve("tagged_fn") == nil)  // off by default
        var o = AnalysisOptions()
        try o.setValue(id, "prefix", .string("custom"))
        let report = await Analyzer(program: p, options: o, only: [id]).reanalyze()
        #expect(report.notes.count == 1)
        #expect(p.resolve("custom_fn") != nil)
        #expect(report.undoable)
        p.undo()
        #expect(p.resolve("custom_fn") == nil)
    }

    @Test func toolsListSetAndReanalyze() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-analysis-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: dir))
        let id = try #require(try await reg.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120,
                                                                         "disable_analyzers": ["strings"]]).structured["binary_id"]?.stringValue)
        let session = try #require(reg.workspace.session(id))
        #expect(session.program.strings().isEmpty)
        // The open-time override is not saved in the project.
        #expect(!session.hasProjectAnalysisOptions)

        let list = try await reg.call("list_analyzers", arguments: ["binary_id": .string(id)])
        let strings = try #require(list.structured["analyzers"]?.arrayValue?.first { $0["id"] == "strings" })
        #expect(strings["enabled"] == false)
        #expect(strings["options"]?.arrayValue?.isEmpty == false)

        let set = try await reg.call("set_analysis_options", arguments: ["binary_id": .string(id), "enable": ["strings"],
                                                                         "options": ["strings": ["min-data-length": 6]]])
        #expect(set.structured["persisted"] == true)
        #expect(session.hasProjectAnalysisOptions)
        #expect(session.store?.analysisOptions?.value("strings", "min-data-length") == .int(6))

        let run = try await reg.call("reanalyze", arguments: ["binary_id": .string(id)])
        #expect(run.structured["undoable"] == true)
        #expect(!session.program.strings().isEmpty)

        let fn = try #require(session.program.functions().first { $0.kind == .normal })
        let one = try await reg.call("reanalyze", arguments: ["binary_id": .string(id), "scope": "function", "address": .string(fn.address.hex),
                                                              "analyzers": ["noreturn"]])
        #expect(one.structured["one_shot"] == true)

        await #expect(throws: SeeError.self) { try await reg.call("reanalyze", arguments: ["binary_id": .string(id), "analyzers": ["bogus"]]) }
        await #expect(throws: SeeError.self) {
            try await reg.call("set_analysis_options", arguments: ["binary_id": .string(id), "options": ["strings": ["min-data-length": "x"]]])
        }
    }
}
