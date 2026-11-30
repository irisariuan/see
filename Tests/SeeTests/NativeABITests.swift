import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeSleigh
@testable import SeeLoaders

/// Native decompiler calling conventions, calls, stack frame and variable names, on /bin/ls
/// (arm64e and x86_64 slices).
@Suite(.serialized) struct NativeABITests {
    static let arm: Program? = try? EngineTests.analysed()
    static let x86: Program? = try? EngineTests.analysed(arch: .x86_64)

    static func native(_ p: Program, _ symbol: String, ir: Bool = false) throws -> DecompiledFunction {
        let a = try #require(p.resolve(symbol))
        return try Decompiler(program: p).decompile(a, options: .init(includeIR: ir), backend: "native")
    }

    @Test func conventionTables() throws {
        var arch = NArch(languageID: "AARCH64:LE:64:AppleSilicon:default", pointerSize: 8, constSpace: 0,
                         registerSpace: 4, tempSpace: 2, ramSpace: 3)
        arch.stackPointer = Varnode(space: 4, offset: 8, size: 8)
        let a = try #require(NCallingConvention.for(arch))
        #expect(a.kind == .aapcs64Apple)
        #expect(a.gpr(Varnode(space: 4, offset: 0x4000, size: 4)) == 0)  // w0
        #expect(a.gpr(Varnode(space: 4, offset: 0x40F0, size: 8)) == 30)  // x30
        #expect(a.gpr(Varnode(space: 4, offset: 8, size: 8)) == -1)  // sp
        #expect(a.gprVarnode(7) == Varnode(space: 4, offset: 0x4038, size: 8))

        arch.languageID = "x86:LE:64:default:gcc"
        arch.stackPointer = Varnode(space: 4, offset: 0x20, size: 8)
        let s = try #require(NCallingConvention.for(arch))
        #expect(s.kind == .sysV64)
        #expect(s.argRegisters.map { s.gprVarnode($0).offset } == [0x38, 0x30, 0x10, 0x08, 0x80, 0x88])
        #expect(s.gpr(Varnode(space: 4, offset: 1, size: 1)) == 0)  // AH
        #expect(s.stackArgStart == 8)

        arch.languageID = "x86:LE:64:default:windows"
        let w = try #require(NCallingConvention.for(arch))
        #expect(w.kind == .win64)
        #expect(w.argRegisters == [1, 2, 8, 9])
        #expect(w.stackArgStart == 0x28)

        arch.pointerSize = 4
        #expect(NCallingConvention.for(arch) == nil)
    }

    @Test func mainSignatureAndCalls() throws {
        let p = try #require(Self.arm)
        let out = try Self.native(p, "main", ir: true)
        let text = out.text
        print(text.split(separator: "\n").prefix(40).joined(separator: "\n"))
        let sig = try #require(out.lines.first?.text)
        // argc/argv shape.
        #expect(sig.contains("main(uint32_t param_1, uint64_t param_2)"), "\(sig)")
        #expect(text.contains("exit(1);"))
        #expect(text.contains("isatty(1)"))
        #expect(!text.contains("sp + 0x"))
        // No live return-address writes, no prologue spills.
        let ir = try #require(out.ir)
        let liveLines = ir.split(separator: "\n").filter { !$0.contains(" dead ") }
        #expect(!liveLines.contains { $0.contains(" x30 = ") })
        #expect(!text.contains("local_60 = ") && !text.contains("local_8 = "))  // stp x28,x27 / x29,x30 spills
        // Stack variables and parameters are user-renamable tokens.
        #expect(out.lines.contains { $0.tokens.contains { $0.kind == .variable && $0.text.hasPrefix("local_") } })
        #expect(out.lines.contains { $0.tokens.contains { $0.kind == .parameter && $0.text == "param_1" } })
    }

    @Test func namesAreDeterministic() throws {
        let p = try #require(Self.arm)
        let a = try Self.native(p, "main").text
        let b = try Self.native(p, "main").text
        #expect(a == b)
    }

    @Test func callArgumentsAcrossProgram() async throws {
        let p = try #require(Self.arm)
        let addrs = p.functions().filter { $0.kind == .normal }.map(\.address)
        let d = Decompiler(program: p)
        d.backendIdentifier = "native"
        let results = await d.decompileManyAsync(addrs)
        var texts: [String] = []
        for (_, r) in results { if case .success(let df) = r { texts.append(df.text) } }
        let all = texts.joined(separator: "\n")
        // Calls carry their arguments.
        #expect(all.contains("sysctlbyname("))
        #expect(!all.contains("sysctlbyname()"))
        #expect(!all.contains("exit()"))
        let withParams = texts.filter { $0.split(separator: "\n").first?.contains("param_1") == true }.count
        print("native abi: \(texts.count) functions, \(withParams) with parameters")
        #expect(withParams > texts.count / 4)
    }

    @Test func x86MainAndFrame() throws {
        let p = try #require(Self.x86)
        let out = try Self.native(p, "main", ir: true)
        print(out.text.split(separator: "\n").prefix(30).joined(separator: "\n"))
        let sig = try #require(out.lines.first?.text)
        #expect(sig.contains("param_1") && sig.contains("param_2") && !sig.contains("param_3"), "\(sig)")
        #expect(out.text.contains("exit(") && !out.text.contains("exit()"))
        // push rbp / pushed return addresses / RSP bookkeeping are hidden.
        let ir = try #require(out.ir)
        let liveLines = ir.split(separator: "\n").filter { !$0.contains(" dead ") }
        #expect(!liveLines.contains { $0.contains(" RSP = ") })
        #expect(!liveLines.contains { $0.contains("COPY RBP") && $0.contains("local_") })
    }

    @Test func everyFunctionBothSlices() async throws {
        for p in [Self.arm, Self.x86].compactMap({ $0 }) {
            let addrs = p.functions().filter { $0.kind == .normal }.map(\.address)
            let d = Decompiler(program: p)
            d.backendIdentifier = "native"
            let clock = ContinuousClock()
            let t0 = clock.now
            let results = await d.decompileManyAsync(addrs)
            let elapsed = clock.now - t0
            let failures = results.filter { if case .failure = $0.1 { true } else { false } }
            print("native+abi \(p.image.architecture): \(addrs.count) functions in \(elapsed), \(failures.count) failures")
            #expect(failures.isEmpty)
        }
    }

    @Test func passTiming() throws {
        let p = try #require(Self.arm)
        var totals: [String: Double] = [:]
        let addrs = p.functions().filter { $0.kind == .normal }.map(\.address)
        try p.engines.withEngine(priority: .normal) { engine in
            let src = SleighInstructionSource(engine: engine)
            for a in addrs {
                guard let info = p.function(at: a) else { continue }
                var f = NLifter.lift(info, name: "f", source: src)
                let (_, timings) = NPipeline.standard.run(&f)
                for t in timings { totals[t.stage, default: 0] += t.seconds }
            }
        }
        print("native pass totals over \(addrs.count) functions:",
              totals.sorted { $0.key < $1.key }.map { "\($0.key)=\(String(format: "%.1fms", $0.value * 1000))" }.joined(separator: " "))
        #expect((totals["stack-frame"] ?? 0) + (totals["abi"] ?? 0) < 1.0)
    }
}
