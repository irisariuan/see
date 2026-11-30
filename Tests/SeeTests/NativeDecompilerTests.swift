import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler

/// Native decompiler spine: every function of /bin/ls decompiles without crashing, output links
/// back to instructions, and the whole run stays fast.
@Suite(.serialized) struct NativeDecompilerTests {
    static let program: Program? = try? EngineTests.analysed()

    @Test func registeredNextToGhidra() throws {
        let p = try #require(Self.program)
        let d = Decompiler(program: p)
        #expect(d.availableBackends.contains("native"))
        #expect(d.backendIdentifier == "ghidra")
    }

    @Test func decompilesMain() throws {
        let p = try #require(Self.program)
        let main = try #require(p.resolve("main"))
        let out = try Decompiler(program: p).decompile(main, options: .init(includeIR: true), backend: "native")
        print(out.text)
        #expect(out.backend == "native")
        #expect(out.lines.first?.text.contains("main") == true)
        #expect(out.lines.count > 10)
        #expect(out.ir?.isEmpty == false)
        // Every statement token carries its instruction address.
        let tokens = out.lines.dropFirst().flatMap(\.tokens).filter { $0.kind != .text }
        #expect(tokens.allSatisfy { $0.address != nil })
        #expect(out.lines.contains { $0.tokens.contains { $0.kind == .function && $0.target != nil } })
    }

    @Test func decompilesEveryFunction() async throws {
        let p = try #require(Self.program)
        let addrs = p.functions().filter { $0.kind == .normal }.map(\.address)
        let d = Decompiler(program: p)
        d.backendIdentifier = "native"
        let clock = ContinuousClock()
        let (results, elapsed) = await TimingLock.timed {
            let t0 = clock.now
            let r = await d.decompileManyAsync(addrs)
            return (r, clock.now - t0)
        }
        let failures = results.filter { if case .failure = $0.1 { true } else { false } }
        print("native: \(addrs.count) functions in \(elapsed), \(failures.count) failures")
        #expect(failures.isEmpty)
        #expect(elapsed < .seconds(30))
    }
}
