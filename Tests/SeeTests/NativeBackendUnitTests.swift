import Testing
import Foundation
@testable import SeeCore
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler

/// Stand-in for the Ghidra backend: an empty result tagged "ghidra".
struct FakeGhidra: DecompilerBackend {
    var identifier = "ghidra"
    var displayName = "fake"
    func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction {
        DecompiledFunction(address: address, name: "g", backend: "ghidra", lines: [], ir: nil, warnings: ["sync"],
                           dependencies: [], elapsed: 0)
    }
}

struct FakeAsyncGhidra: AsyncDecompilerBackend {
    var identifier = "ghidra"
    var displayName = "fake async"
    func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction {
        DecompiledFunction(address: address, name: "g", backend: "ghidra", lines: [], ir: nil, warnings: ["sync"],
                           dependencies: [], elapsed: 0)
    }
    func decompileAsync(function address: Address, options: DecompileOptions) async throws(SeeError) -> DecompiledFunction {
        DecompiledFunction(address: address, name: "g", backend: "ghidra", lines: [], ir: nil, warnings: ["async"],
                           dependencies: [], elapsed: 0)
    }
}

/// `NativeBackend` entry points, errors and engine paths on /bin/ls.
@Suite struct NativeBackendUnitTests {
    static var ls: Program? { NativeSwitchTests.lsArm }

    @Test func poolPriorities() {
        #expect(NativeBackend.poolPriority(.background) == .background)
        #expect(NativeBackend.poolPriority(.normal) == .normal)
        #expect(NativeBackend.poolPriority(.interactive) == .interactive)
    }

    @Test func asyncDecompileNativelyAndThroughAnEngine() async throws {
        let p = try #require(Self.ls)
        let main = try #require(p.resolve("main"))
        let native = NativeBackend(program: p)
        let a = try await native.decompileAsync(function: main, options: .init())
        #expect(a.backend == "native")
        let sleigh = NativeBackend(program: p)
        sleigh.nativeAArch64 = false
        let (b, _) = try await sleigh.decompileAssessedAsync(function: main, options: .init(priority: .interactive))
        #expect(b.text == a.text)
    }

    @Test func cancelledWhileWaitingForAnEngine() async throws {
        let p = try #require(Self.ls)
        let main = try #require(p.resolve("main"))
        let sleigh = NativeBackend(program: p)
        sleigh.nativeAArch64 = false
        let result = await Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await sleigh.decompileAssessedAsync(function: main, options: .init()).0
        }.result
        guard case .failure(let e) = result, let s = e as? SeeError, case .engine(let m) = s else {
            Issue.record("expected an engine error, got \(result)")
            return
        }
        #expect(m == "cancelled")
    }

    @Test func engineThatFailsToStartIsAnEngineError() async throws {
        let p = try #require(Self.ls)
        let main = try #require(p.resolve("main"))
        let native = NativeBackend(program: p)
        native.nativeAArch64 = false
        native.engines = EnginePool(languageID: "NOT:A:LANGUAGE", regions: [], owner: nil)
        func isEngineError(_ e: any Error) -> Bool {
            if case .engine(let m) = e as? SeeError { m != "cancelled" } else { false }
        }
        #expect { try native.decompileAssessed(function: main, options: .init()) } throws: { isEngineError($0) }
        await #expect { try await native.decompileAssessedAsync(function: main, options: .init()) } throws: { isEngineError($0) }
    }

    @Test func missingAndOversizedFunctions() throws {
        let p = try #require(Self.ls)
        let main = try #require(p.resolve("main"))
        let native = NativeBackend(program: p)
        #expect { try native.decompile(function: 0x1, options: .init()) } throws: { e in
            if case .notFound = e as? SeeError { true } else { false }
        }
        native.maxInstructions = 0
        #expect { try native.decompile(function: main, options: .init()) } throws: { e in
            if case .unsupported = e as? SeeError { true } else { false }
        }
    }

    @Test func functionNamesFallBackToTheAddress() throws {
        let p = try #require(Self.ls)
        let main = try #require(p.resolve("main"))
        #expect(NativeBackend.functionName(p, main) == "main")
        #expect(NativeBackend.functionName(p, 0x1234) == "sub_1234")
    }

    @Test func nativeDecoderNeedsAlignedMappedCode() throws {
        let p = try #require(Self.ls)
        let main = try #require(p.resolve("main"))
        let regs = try #require(try p.engines.withEngine(priority: .normal) { AArch64Registers.shared(engine: $0) })
        let src = AArch64InstructionSource(image: p.image, registers: regs)
        #expect(src.instruction(at: main) != nil)
        #expect(src.instruction(at: main + 2) == nil)
        #expect(src.instruction(at: 0x10) == nil)
    }
}

/// `AutoBackend` fallbacks with a fake Ghidra. In `NativeAutoTests` (serialized) because
/// fallback events are process-wide.
extension NativeAutoTests {
    static func auto(_ ghidra: any DecompilerBackend, complete: Bool = true, maxInstructions: Int = 100_000) throws -> (AutoBackend, Address) {
        let p = try #require(Self.arm)
        let main = try #require(p.resolve("main"))
        // Without SSA the native output is incomplete (reason: architecture).
        let native = complete ? NativeBackend(program: p)
            : NativeBackend(program: p, pipeline: NPipeline(irPasses: [], structurer: FlatStructurer(), astPasses: []))
        native.maxInstructions = maxInstructions
        return (AutoBackend(native: native, ghidra: ghidra, program: p), main)
    }

    @Test func autoFallsBackWithTheReason() async throws {
        for ghidra in [FakeGhidra() as any DecompilerBackend, FakeAsyncGhidra()] {
            let (auto, main) = try Self.auto(ghidra, complete: false)
            let s = try auto.decompile(function: main, options: .init())
            #expect(s.backend == "ghidra")
            #expect(s.warnings.first == "Decompiled with Ghidra: the native decompiler \(NativeFallbackReason.architecture.summary).")
            let a = try await auto.decompileAsync(function: main, options: .init())
            #expect(a.warnings.first == s.warnings.first)
            #expect(a.warnings.last == (ghidra is FakeAsyncGhidra ? "async" : "sync"))
        }
    }

    @Test func autoFallsBackForOversizedFunctionsAndRethrowsMissingOnes() async throws {
        let (auto, main) = try Self.auto(FakeAsyncGhidra(), maxInstructions: 0)
        #expect(try auto.decompile(function: main, options: .init()).warnings.first?.contains("skips functions this large") == true)
        #expect(try await auto.decompileAsync(function: main, options: .init()).backend == "ghidra")
        #expect { try auto.decompile(function: 0x1, options: .init()) } throws: { e in
            if case .notFound = e as? SeeError { true } else { false }
        }
        await #expect { try await auto.decompileAsync(function: 0x1, options: .init()) } throws: { e in
            if case .notFound = e as? SeeError { true } else { false }
        }
    }

    @Test func fallbackTallyCountsAndResets() {
        NativeFallback.note(NativeFallbackEvent(reason: .undecodable, architecture: "test"))
        #expect((NativeFallback.counts()["undecodable"] ?? 0) >= 1)
        NativeFallback.resetCounts()
        #expect(NativeFallback.counts()["undecodable"] == nil)
    }
}
