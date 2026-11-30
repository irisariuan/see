import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler

/// Dataflow stage of the native decompiler (SSA, simplify, coalesce): flag computations are
/// gone, compares read as compares, and every function of /bin/ls (arm64e and x86_64) still
/// decompiles, fast.
@Suite(.serialized) struct NativeDataflowTests {
    static let arm: Program? = try? EngineTests.analysed()
    static let x86: Program? = try? EngineTests.analysed(arch: .x86_64)

    static func main(_ p: Program) throws -> DecompiledFunction {
        let main = try #require(p.resolve("main"))
        return try Decompiler(program: p).decompile(main, options: .init(includeIR: true), backend: "native")
    }

    @Test func armMainIsReadable() throws {
        let out = try Self.main(try #require(Self.arm))
        let text = out.text
        print(text.split(separator: "\n").prefix(40).joined(separator: "\n"))
        for noise in ["tmpCY", "tmpZR", "tmpNG", "tmpOV", "SBORROW", "SCARRY", "== 0 == ", "x30 = 0x"] {
            #expect(!text.contains(noise), "main still prints \(noise)")
        }
        // cmp w0, #0; b.gt → a signed compare of argc (the structurer may invert it);
        // cmn w0, #1; b.eq → == -1.
        #expect(text.contains("(int32_t)param_1 <= 0") || text.contains("0 < (int32_t)param_1"))
        #expect(text.contains("== -1)"))
        // Constants reach call arguments; temps fold into their use (`x1 = x1 + t23600` is gone).
        #expect(text.contains("setlocale(0, "))
        #expect(text.contains("isatty(1)"))
        #expect(!text.contains("t23600"))
        // Narrow stores read the call result, not an unassigned register.
        #expect(text.contains("= compat_mode("))
        // Pre-SSA spine printed ~1100 lines for main; with the getopt switch's ~40 case bodies
        // recovered it is ~540.
        #expect(out.lines.count < 650)
    }

    @Test func x86MainIsReadable() throws {
        let out = try Self.main(try #require(Self.x86))
        let text = out.text
        for noise in ["SBORROW", "SCARRY", "CF =", "SF =", "OF ="] {
            #expect(!text.contains(noise), "main still prints \(noise)")
        }
        #expect(text.contains("(int32_t)param_1 <= 0") || text.contains("0 < (int32_t)param_1"))
        // `call` no longer pushes a visible return address.
        #expect(!text.contains("= 0x1000009bb;"))
    }

    @Test func versionsCoalesceToRegisterNames() throws {
        for p in [Self.arm, Self.x86].compactMap({ $0 }) {
            let text = try Self.main(p).text
            // No SSA version suffixes leak unless a conflict copy was needed.
            let suffixed = text.split(separator: "\n").filter { $0.range(of: #"\b[xwRE][A-Z0-9]*_[0-9]+\b"#, options: .regularExpression) != nil }
            #expect(suffixed.count <= 2, "\(suffixed)")
        }
    }

    @Test func everyFunctionBothArchitectures() async throws {
        for (label, p) in [("arm64e", Self.arm), ("x86_64", Self.x86)] {
            let p = try #require(p)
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
            var lines = 0
            var flags = 0
            for case .success(let r) in results.map(\.1) {
                lines += r.lines.count
                flags += r.lines.filter { $0.text.contains("tmpCY") || $0.text.contains("tmpZR") }.count
            }
            print("native \(label): \(addrs.count) functions, \(lines) lines in \(elapsed), \(failures.count) failures, \(flags) flag lines")
            #expect(failures.isEmpty)
            #expect(flags == 0)
            #expect(elapsed < .seconds(10))
        }
    }

    /// Per-stage time of the IR passes over every function (single-threaded, lift excluded).
    @Test func passTiming() throws {
        let p = try #require(Self.arm)
        var total: [String: Double] = [:]
        var ops = 0
        for fn in p.functions() where fn.kind == .normal {
            let lifted = try p.engines.withEngine(priority: .normal) { engine in
                NLifter.lift(fn, name: "f", source: SleighInstructionSource(engine: engine))
            }
            ops += lifted.ops.count
            var f = lifted
            let (_, timings) = NPipeline.standard.run(&f)
            for t in timings { total[t.stage, default: 0] += t.seconds }
        }
        let summary = total.sorted { $0.key < $1.key }.map { "\($0.key) \(String(format: "%.1f", $0.value * 1000))ms" }
        print("native passes over \(ops) ops: " + summary.joined(separator: ", "))
        #expect((total["ssa"] ?? 0) + (total["simplify"] ?? 0) + (total["coalesce"] ?? 0) < 2)
    }
}


