import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis

/// Auto-analysis decodes AArch64 natively (one SLEIGH engine for fallback instead of one per
/// worker). Its output must be identical to the SLEIGH-only path: same functions, blocks,
/// callees, flags, references, strings and names.
@Suite(.serialized) struct NativeAnalysisTests {
    struct Snapshot: Equatable {
        var functions: [FunctionInfo]
        var xrefs: [XRef]
        var strings: Int
        var names: Int
        var blocks: Int { functions.reduce(0) { $0 + $1.blocks.count } }
    }

    static func analyze(_ path: String, native: Bool) throws -> (Snapshot, Program) {
        let url = URL(fileURLWithPath: path)
        let image = try Loader.load(url: url, options: .init(architecture: .arm64e))
        let p = Program(id: "t", image: image, url: url)
        p.nativeAnalysis = native
        #expect(p.decodesAArch64Natively == native)
        Analyzer(program: p).run()
        let fns = p.functions()
        let refs = fns.flatMap { p.xrefs(fromFunction: $0) }
            .sorted { ($0.from, $0.to, $0.kind.rawValue) < ($1.from, $1.to, $1.kind.rawValue) }
        return (Snapshot(functions: fns, xrefs: refs, strings: p.strings().count, names: p.allSymbols().count), p)
    }

    @Test(arguments: ["/bin/ls", "/usr/lib/dyld"])
    func nativeMatchesSleigh(_ path: String) throws {
        let (sleigh, _) = try Self.analyze(path, native: false)
        let (native, program) = try Self.analyze(path, native: true)
        #expect(native.functions.count == sleigh.functions.count)
        #expect(native.blocks == sleigh.blocks)
        #expect(native.xrefs.count == sleigh.xrefs.count)
        #expect(native.strings == sleigh.strings)
        #expect(native.names == sleigh.names)
        #expect(native.functions == sleigh.functions)
        let missing = Set(sleigh.xrefs).subtracting(native.xrefs), extra = Set(native.xrefs).subtracting(sleigh.xrefs)
        #expect(missing.isEmpty && extra.isEmpty, "missing \(missing.prefix(5)), extra \(extra.prefix(5))")
        #expect(native.functions.count > 100 && native.xrefs.count > 1000)
        // The memory point of native decoding: the pool never grows to one engine per worker.
        #expect(program.engines.engineCount <= 2, "native analysis created \(program.engines.engineCount) engines")
    }

    /// Short borrows from many threads share engines: the pool creates one at a time on demand
    /// instead of one per concurrent borrower.
    @Test func poolGrowsOnDemand() throws {
        let url = URL(fileURLWithPath: "/bin/ls")
        let image = try Loader.load(url: url, options: .init(architecture: .arm64e))
        let regions = image.regions.map { MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable) }
        let pool = EnginePool(languageID: image.languageID, regions: regions, owner: image, maxEngines: 16)
        let entry = try #require(image.entryPoints.first?.address)
        let decoded = Locked(0)
        DispatchQueue.concurrentPerform(iterations: 16) { _ in
            for _ in 0..<50 {
                if (try? pool.withEngine { $0.decode(at: entry, text: false, pcode: true) }) != nil { decoded.withLock { $0 += 1 } }
            }
        }
        #expect(decoded.withLock { $0 } == 800)
        #expect(pool.engineCount < 16, "\(pool.engineCount) engines for 16 threads of short borrows")
        #expect(pool.engineCount >= 1)
    }
}
