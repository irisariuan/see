import Testing
import Foundation
import Synchronization
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools
@testable import SeeUI

/// The UI's main actor never runs engine work: view-model operations return at once while the
/// work finishes in the background, superseded jobs are cancelled (latest wins), and edits keep
/// their order and undo semantics. Driven headlessly against real system binaries.
@MainActor
@Suite(.serialized) struct UIResponsivenessTests {
    /// Main-actor budget for one UI operation (the hang detector's threshold).
    static let budget: Duration = .milliseconds(50)

    static let calculator = "/System/Applications/Calculator.app/Contents/MacOS/Calculator"
    static let textEdit = "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit"
    static let workspace = Workspace(projectsDirectory: nil)

    /// An analysed session for a system binary (shared across tests; analysis runs once).
    static func session(_ path: String) async throws -> Session {
        guard FileManager.default.fileExists(atPath: path) else { try Test.cancel("\(path) is not installed") }
        let s = try workspace.open(path: path)
        let status = await workspace.waitForAnalysis(s, timeout: 120)
        try #require(status.isComplete, "analysis of \(path) did not finish")
        return s
    }

    /// A document model whose function rows are loaded.
    static func document(_ path: String) async throws -> DocumentModel {
        let model = DocumentModel(session: try await session(path))
        try await until { model.functionCount > 0 }
        return model
    }

    static func until(timeout: Duration = .seconds(60), _ condition: @MainActor () -> Bool) async throws {
        let deadline = ContinuousClock.now + timeout
        while !condition() {
            try #require(ContinuousClock.now < deadline, "timed out")
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    /// Time a synchronous main-actor call and require it to stay within the budget.
    @discardableResult
    static func prompt<T>(_ what: String, _ body: () throws -> T) rethrows -> T {
        let clock = ContinuousClock()
        let start = clock.now
        let value = try body()
        let elapsed = clock.now - start
        #expect(elapsed < budget, "\(what) blocked the main actor for \(elapsed)")
        return value
    }

    // MARK: Primitives

    @Test func backgroundRunLeavesTheMainThreadAndSeesCancellation() async throws {
        let onMain = await Background.run { pthread_main_np() != 0 }
        #expect(!onMain)

        let started = AsyncStream<Void>.makeStream()
        let task = Task {
            await Background.run { () -> Bool in
                started.continuation.yield()
                let deadline = ContinuousClock.now + .seconds(5)
                while !Task.isCancelled, ContinuousClock.now < deadline { usleep(1_000) }
                return Task.isCancelled
            }
        }
        for await _ in started.stream { break }
        task.cancel()
        #expect(await task.value, "cancelling the caller must reach the background work")
    }

    @Test func latestTaskAppliesOnlyTheNewestJob() async throws {
        let job = LatestTask()
        var applied: [Int] = []
        let sawCancel = Mutex(false)
        job.start { isCurrent in
            let cancelled = await Background.run { () -> Bool in
                let deadline = ContinuousClock.now + .seconds(5)
                while !Task.isCancelled, ContinuousClock.now < deadline { usleep(1_000) }
                return Task.isCancelled
            }
            sawCancel.withLock { $0 = cancelled }
            if isCurrent() { applied.append(1) }
        }
        try await Task.sleep(for: .milliseconds(20))
        job.run({ 2 }, apply: { applied.append($0) })
        await job.wait()
        try await Self.until { sawCancel.withLock { $0 } }
        #expect(applied == [2])
        #expect(!job.isRunning)
    }

    @Test func debouncedJobsCoalesceToTheLastRequest() async throws {
        let job = LatestTask()
        let runs = Mutex(0)
        var applied: [Int] = []
        for i in 0..<8 {
            job.run(debounce: .milliseconds(40), { runs.withLock { $0 += 1 }; return i }, apply: { applied.append($0) })
        }
        await job.wait()
        #expect(applied == [7])
        #expect(runs.withLock { $0 } == 1, "superseded debounced requests must not run")
    }

    @Test func incrementalFilterPublishesPartialsAndStopsWhenCancelled() async throws {
        let items = Array(0..<400_000)
        var partials = 0
        let result = await IncrementalFilter.run(items, chunk: 1_000, interval: .zero, publish: { _ in partials += 1 }) { $0 % 3 == 0 }
        #expect(result?.count == 133_334)
        #expect(partials > 0)

        let task = Task { await IncrementalFilter.run(items, chunk: 10) { _ in usleep(50); return true } }
        try await Task.sleep(for: .milliseconds(20))
        task.cancel()
        #expect(await task.value == nil)
    }

    // MARK: View models on real binaries

    @Test func navigatorFiltersOffMainWithLatestWins() async throws {
        let model = try await Self.document(Self.calculator)
        let nav = model.navigator
        let rev = model.functionsRevision << 32 | model.annotationRevision

        // Symbols: building the list (one lock trip per name) and filtering run in the background.
        let first = NavigatorModel.Request(tab: .symbols, query: "a", revision: rev)
        let second = NavigatorModel.Request(tab: .symbols, query: "calc", revision: rev)
        Self.prompt("symbols request") { nav.request(first) }
        Self.prompt("symbols re-request while typing") { nav.request(second) }
        await nav.wait()
        #expect(nav.completed == second, "the newest query wins")
        #expect(!nav.searching)
        let symbols = try #require(nav.list)
        #expect(symbols.count > 0)
        #expect(symbols.text(symbols.keys).allSatisfy { $0.lowercased().contains("calc") })

        // Strings (with per-string xref counts) and functions.
        let strings = NavigatorModel.Request(tab: .strings, query: "", revision: model.functionsRevision)
        Self.prompt("strings request") { nav.request(strings) }
        await nav.wait()
        #expect(nav.completed == strings)
        #expect(nav.list?.count == model.program.strings().count)

        let functions = NavigatorModel.Request(tab: .functions, query: "init", revision: model.functionsRevision)
        Self.prompt("functions request") { nav.request(functions) }
        await nav.wait()
        #expect(nav.completed == functions)
        let all = model.program.functionAddresses()
        let expected = model.program.names(at: all).enumerated().filter { i, n in model.prettyName(n ?? all[i].hex).lowercased().contains("init") }.count
        #expect(nav.list?.count == expected)

        for tab in [NavigatorTab.imports, .objc] {
            let r = NavigatorModel.Request(tab: tab, query: "", revision: 0)
            Self.prompt("\(tab) request") { nav.request(r) }
            await nav.wait()
            #expect(nav.completed == r)
        }
    }

    @Test func decompilationIsOffMainAndLatestWins() async throws {
        let model = try await Self.document(Self.textEdit)
        let candidates = model.program.functions().filter { $0.kind == .normal && $0.instructionCount > 40 }
        try #require(candidates.count >= 2)
        let (a, b) = (candidates[0].address, candidates[1].address)
        model.session.decompiler.invalidate([a, b])

        Self.prompt("showing pseudocode") { model.pseudocodeAppeared() }
        Self.prompt("navigate to first function") { model.go(to: a) }
        Self.prompt("navigate to second function") { model.go(to: b) }
        #expect(model.decompiling)
        await model.decompileJob.wait()
        try await Self.until { !model.decompiling }
        #expect(model.decompiled?.address == b, "the decompilation for the function left behind must not be shown")
        #expect(model.decompileError == nil)
        model.pseudocodeDisappeared()
    }

    @Test func editsAreQueuedInOrderWithSharedUndo() async throws {
        let model = try await Self.document(Self.calculator)
        let p = model.program
        let target = try #require(model.program.functions().first { $0.kind == .normal }?.address)
        let original = p.name(at: target)

        Self.prompt("rename") { model.rename(target, to: "ui_test_first") }
        Self.prompt("rename again") { model.rename(target, to: "ui_test_second") }
        Self.prompt("undo") { model.undo() }
        Self.prompt("toggle bookmark") { model.toggleBookmark(target) }
        Self.prompt("toggle bookmark again") { model.toggleBookmark(target) }
        await model.edits.drain()
        #expect(p.name(at: target) == "ui_test_first")
        #expect(p.bookmark(at: target) == nil, "two toggles cancel out")

        // The same stack agents use: undo the two bookmark edits, then the first rename.
        model.undo(); model.undo(); model.undo()
        await model.edits.drain()
        #expect(p.name(at: target) == original)
        try await Self.until { model.annotationRevision == p.annotationRevision }
    }

    @Test func metadataIndexAndDebugInfoLoadOffMain() async throws {
        let model = try await Self.document(Self.textEdit)
        Self.prompt("start M6 indexing") { model.startM6() }
        await model.m6.startJob.wait()
        #expect(model.m6.index != nil)
        #expect(model.m6.swift != nil)
    }

    @Test func goToAndAgentCursorResolveOffMain() async throws {
        let model = try await Self.document(Self.calculator)
        let name = try #require(model.program.functions().filter { $0.kind == .normal }.lazy.compactMap { model.program.name(at: $0.address) }.first { !$0.hasPrefix("sub_") })
        // `goTo(text:)` suspends instead of resolving on the main actor.
        let found = await model.goTo(text: name)
        #expect(found)
        #expect(model.selection == model.program.resolve(name))
        let missing = await model.goTo(text: "no_such_symbol_\(UUID().uuidString.prefix(8))")
        #expect(!missing)
    }

    @Test func heavyEngineCallsRunInTheBackground() async throws {
        let model = try await Self.document(Self.textEdit)
        let p = model.program
        let f = try #require(p.functions().first { $0.kind == .normal && $0.blocks.count > 3 })
        let index = await EngineAsync.listingIndex(p)
        #expect(!index.isEmpty)
        let graph = await EngineAsync.graphLayout(f, program: p, charWidth: 7, lineHeight: 14)
        #expect(graph.nodes.count == f.blocks.count)
        let insn = await EngineAsync.decode(model.interactiveEngines, at: f.address, program: p)
        #expect(insn?.address == f.address)
        let hex = await EngineAsync.hexClassIndex(p)
        _ = hex
        let symbols = await EngineAsync.allSymbols(p)
        #expect(!symbols.isEmpty)
    }

    // MARK: Persistence

    @Test func projectStoreWritesInTheBackgroundAndFlushes() throws {
        let image = try Loader.load(url: URL(fileURLWithPath: Self.calculator))
        let url = FileManager.default.temporaryDirectory.appending(path: "see-ui-store-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: url) }
        let base = image.segments.first { $0.name == "__TEXT" }?.vmaddr ?? 0x1_0000_0000
        do {
            let p = Program(id: "store", image: image, url: URL(fileURLWithPath: Self.calculator))
            let store = try ProjectStore(url: url)
            store.attach(to: p)
            Self.prompt("300 edits with persistence attached") {
                for i in 0..<300 { p.apply(.rename(base + UInt64(i) * 4, "persisted_\(i)")) }
                p.apply(.comment(base, "kept"))
            }
            store.flush()
        }
        let q = Program(id: "store2", image: image, url: URL(fileURLWithPath: Self.calculator))
        try ProjectStore(url: url).load(into: q)
        #expect(q.userNames().count == 300)
        #expect(q.comment(at: base) == "kept")
    }

    // MARK: Hang detector

    @Test func hangDetectorReportsABlockedMainThread() async throws {
        HangDetector.start(threshold: .milliseconds(50))
        guard HangDetector.isRunning else { try Test.cancel("hang detector is compiled out of release builds") }
        defer { HangDetector.stop() }
        HangDetector.reset()
        try await Task.sleep(for: .milliseconds(30))
        let clock = ContinuousClock()
        let end = clock.now + .milliseconds(200)
        while clock.now < end {}  // block the main thread
        try await Self.until(timeout: .seconds(5)) { HangDetector.hangs.contains { $0.duration >= .milliseconds(150) } }
        let hang = try #require(HangDetector.hangs.first { $0.duration >= .milliseconds(150) })
        #expect(!hang.stack.isEmpty, "the detector samples the main thread's stack")
    }
}
