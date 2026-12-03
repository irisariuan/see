import Testing
import Foundation
import Synchronization
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools

/// The parallel engine: deterministic output, engine-pool priorities, async entry points.
@Suite(.serialized) struct ParallelTests {
    static let ls = "/bin/ls"

    static func program(_ path: String = ls) throws -> Program {
        let img = try Loader.load(url: URL(fileURLWithPath: path), options: .init(architecture: .arm64e))
        return Program(id: "t", image: img, url: URL(fileURLWithPath: path))
    }

    /// Everything auto-analysis produces, in a canonical order.
    static func digest(_ p: Program) -> [String] {
        var out: [String] = []
        for f in p.functions() {
            let blocks = f.blocks.sorted { $0.start < $1.start }.map { "\($0.start):\($0.lengths):\($0.successors)" }
            let refs = p.xrefs(fromFunction: f).map { "\($0.from)>\($0.to):\($0.kind.rawValue)" }.sorted()
            out.append("\(f.address) \(f.kind) nr=\(f.isNoReturn) ij=\(f.hasIndirectJumps) \(blocks) \(f.callees) \(refs)")
        }
        out += p.strings().map { "s \($0.address) \($0.length) \($0.value)" }
        out += p.allSymbols().map { "n \($0.address) \($0.name)" }
        out.append("xrefs \(p.xrefCount)")
        return out
    }

    @Test func analysisIsDeterministicAndMatchesSerial() throws {
        let serial = try Self.program()
        Analyzer(program: serial, maxWorkers: 1).run()
        let reference = Self.digest(serial)
        #expect(serial.functionCount > 100)
        for _ in 0..<4 {
            let p = try Self.program()
            Analyzer(program: p).run()
            #expect(Self.digest(p) == reference)
        }
    }

    @Test func analysisReportsStageProfile() throws {
        let p = try Self.program()
        let profile = Analyzer(program: p).run()
        #expect(!profile.cancelled)
        // Default-on late analyzers (crypto-constants) add a "late" stage after the fixed pipeline;
        // post-analysis passes other modules register (type libraries) may follow it.
        let names = profile.stages.map(\.name)
        #expect(Array(names.prefix(5)) == ["seed", "descent", "noreturn", "xrefs+strings", "late"])
        #expect(profile.wall > 0 && profile.cpu > 0)
    }

    @Test func cancelledAnalysisStopsAndThrows() async throws {
        let p = try Self.program()
        let task = Task.detached { try await Analyzer(program: p).analyze() }
        task.cancel()
        await #expect(throws: CancellationError.self) { try await task.value }
        #expect(p.status.phase == .failed)
    }

    @Test func chunkedStringScanMatchesWholeSections() throws {
        // A binary with a __cstring section larger than one chunk.
        let img = try Loader.load(url: URL(fileURLWithPath: "/System/Applications/Music.app/Contents/MacOS/Music"), options: .init(architecture: .arm64e))
        #expect(img.sections.contains { $0.kind == .cstrings && Int($0.size) > StringFinder.chunkBytes })
        let whole = img.sections.flatMap { StringFinder.scan($0, image: img) }
        let chunked = StringFinder.find(in: img)
        #expect(chunked == whole)
    }

    @Test func parallelMapKeepsOrder() {
        let out = Parallel.map(count: 10_000, grain: 7) { $0 * 2 }
        #expect(out == (0..<10_000).map { $0 * 2 })
    }

    @Test func enginePoolServesHigherPriorityFirst() throws {
        let p = try Self.program()
        let pool = EnginePool(languageID: p.image.languageID, regions: p.image.regions.map {
            MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable)
        }, owner: nil, maxEngines: 1)
        let order = Mutex<[String]>([])
        let holding = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let group = DispatchGroup()
        DispatchQueue.global().async(group: group) {
            _ = try? pool.withEngine { _ in holding.signal(); release.wait() }
        }
        holding.wait()
        DispatchQueue.global().async(group: group) {
            _ = try? pool.withEngine(priority: .background) { _ in order.withLock { $0.append("background") } }
        }
        while pool.waiterCount < 1 { usleep(1000) }
        DispatchQueue.global().async(group: group) {
            _ = try? pool.withEngine(priority: .interactive) { _ in order.withLock { $0.append("interactive") } }
        }
        while pool.waiterCount < 2 { usleep(1000) }
        #expect(pool.hasWaiters(above: .background))
        release.signal()
        group.wait()
        #expect(order.withLock { $0 } == ["interactive", "background"])
        #expect(pool.engineCount == 1)
    }

    @Test func asyncDecompileMatchesSync() async throws {
        let p = try Self.program()
        Analyzer(program: p).run()
        let fns = Array(p.functions().filter { $0.kind == .normal }.map(\.address).prefix(40))
        let sync = Decompiler(program: p).decompileMany(fns)
        let d = Decompiler(program: p)
        let batch = await d.decompileManyAsync(fns, options: .init(priority: .background))
        #expect(batch.map(\.0) == fns)
        #expect(zip(sync, batch).allSatisfy { a, b in (try? a.1.get().text) == (try? b.1.get().text) })
        var streamed: [Address: String] = [:]
        for await (a, r) in Decompiler(program: p).decompileStream(fns) { streamed[a] = try? r.get().text }
        #expect(streamed.count == fns.count)
        #expect(sync.allSatisfy { streamed[$0.0] == (try? $0.1.get().text) })
        let main = try #require(p.resolve("main"))
        let one = try await d.decompileAsync(main, options: .init(priority: .interactive))
        #expect(one.text.contains("getenv"))
    }

    @Test func workspaceAnalysisIsATaskAndWaitWakesOnCompletion() async throws {
        let ws = Workspace(projectsDirectory: nil)
        let s = try ws.open(path: Self.ls, options: .init(architecture: .arm64e))
        let task = try #require(s.analysisTask)
        let status = await ws.waitForAnalysis(s, timeout: 60)
        #expect(status.phase == .complete)
        let profile = try await task.value
        #expect(!profile.stages.isEmpty)
    }
}
