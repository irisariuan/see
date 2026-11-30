import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler

/// The largest normal function under 1,500 instructions in Music took 43 s to decompile in
/// Debug builds: libc++'s debug hardening mode re-validated a whole red-black tree on every
/// std::set erase inside Ghidra. With fast hardening it takes ~1.6 s in Debug, ~0.3 s in
/// Release (docs/performance.md). The bound is generous so the parallel suite stays stable.
@Suite(.serialized) struct DecompilerPerformanceTests {
    static let music = "/System/Applications/Music.app/Contents/MacOS/Music"

    @Test(.enabled(if: FileManager.default.fileExists(atPath: music)))
    func largeFunctionDecompilesQuickly() async throws {
        let p = try EngineTests.analysed(Self.music)
        let f = try #require(p.functions().filter { $0.kind == .normal && $0.instructionCount < 1500 }
            .max { ($0.instructionCount, $0.address) < ($1.instructionCount, $1.address) })
        #expect(f.instructionCount > 1000)
        let d = Decompiler(program: p)
        let clock = ContinuousClock()
        let (out, elapsed) = try await TimingLock.timed {
            let start = clock.now
            let r = try await d.decompileAsync(f.address, options: .init(priority: .interactive))
            return (r, clock.now - start)
        }
        print("decompiled \(f.address.hex) (\(f.instructionCount) insns, \(f.blocks.count) blocks) in \(elapsed)")
        #expect(!out.text.isEmpty)
        #expect(elapsed < .seconds(15), "decompile took \(elapsed); was 43 s with libc++ debug hardening")
    }
}
