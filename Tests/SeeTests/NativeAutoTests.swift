import Testing
import Foundation
import Synchronization
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTelemetry
@testable import SeeUI

/// "auto" backend: native where it is complete, Ghidra otherwise, every decision reported.
@Suite(.serialized) struct NativeAutoTests {
    static let arm: Program? = try? EngineTests.analysed()

    @Test func registered() throws {
        let d = Decompiler(program: try #require(Self.arm))
        #expect(d.availableBackends == ["auto", "ghidra", "native"])
        #expect(d.backendIdentifier == "ghidra")  // CLI / MCP default unchanged
    }

    @Test func everyFunctionFallsBackOnlyWithAReason() async throws {
        let p = try #require(Self.arm)
        let events = Mutex<[NativeFallbackEvent]>([])
        NativeFallback.setReporter { e in events.withLock { $0.append(e) } }
        defer { NativeFallback.setReporter(nil) }
        let addrs = p.functions().filter { $0.kind == .normal }.map(\.address)
        let d = Decompiler(program: p)
        let results = await d.decompileManyAsync(addrs, backend: "auto")
        var native = 0, ghidra = 0
        for (_, r) in results {
            let out = try r.get()
            if out.backend == "native" {
                native += 1
                #expect(!out.warnings.contains { $0.hasPrefix("Decompiled with Ghidra") })
            } else {
                ghidra += 1
                #expect(out.backend == "ghidra")
                #expect(out.warnings.first?.hasPrefix("Decompiled with Ghidra: the native decompiler ") == true)
            }
        }
        let seen = events.withLock { $0 }
        #expect(seen.count == addrs.count)
        #expect(seen.filter { $0.reason == nil }.count == native)
        #expect(seen.allSatisfy { $0.architecture == "\(p.image.architecture)" })
        var byReason: [String: Int] = [:]
        for e in seen { byReason[e.reason?.rawValue ?? "native", default: 0] += 1 }
        print("auto /bin/ls: \(native) native, \(ghidra) ghidra fallback: \(byReason.sorted { $0.key < $1.key })")
        #expect(native > 0)
        // Cached: a second request reports nothing new.
        _ = try d.decompile(addrs[0], backend: "auto")
        #expect(events.withLock { $0.count } == addrs.count)
    }

    @Test func reasonsDescribeIncompleteNativeOutput() throws {
        let p = try #require(Self.arm)
        let native = NativeBackend(program: p)
        for f in p.functions() where f.kind == .normal {
            let (out, reason) = try native.decompileAssessed(function: f.address, options: .init())
            if reason == nil {
                #expect(!out.text.contains("unresolved conditional branch"))
                #expect(!out.text.contains("p-code relative branch"))
                #expect(!out.text.contains("goto *"))
            }
        }
    }

    @MainActor @Test func telemetryCountsAndReport() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-auto-telemetry-\(UUID().uuidString)")
        Telemetry.configure(directory: dir)
        defer { try? FileManager.default.removeItem(at: dir) }
        AppDiagnostics.installNativeFallbackReporter()
        defer { NativeFallback.setReporter(nil) }
        let before = Telemetry.sessionCounters()
        NativeFallback.note(NativeFallbackEvent(reason: nil, architecture: "arm64e"))
        NativeFallback.note(NativeFallbackEvent(reason: .internalBranch, architecture: "arm64e"))
        NativeFallback.note(NativeFallbackEvent(reason: .internalBranch, architecture: "arm64e"))
        let c = Telemetry.sessionCounters()
        #expect((c["native_decompile"] ?? 0) - (before["native_decompile"] ?? 0) == 1)
        #expect((c["native_fallback_internal_branch"] ?? 0) - (before["native_fallback_internal_branch"] ?? 0) == 2)
        let records = Telemetry.recentRecords(limit: 1000).filter { $0.kind == "decompile_fallback" }
        #expect(records.count == 1)  // once per reason and architecture per run
        #expect(records.first?.name == "internal_branch")

        let report = NativeFallbackReport(records: [Telemetry.Record(kind: "session", values: ["native_decompile": 7, "native_fallback": 3, "native_fallback_indirect_jump": 3])],
                                          current: ["native_decompile": 1, "native_fallback": 2, "native_fallback_internal_branch": 2])
        #expect(report.native == 8)
        #expect(report.fallbacks == 5)
        #expect(report.byReason.map(\.0) == [.indirectJump, .internalBranch])
        #expect(report.text.contains("Ghidra fallback: 5 (38.5%)"))
        #expect(!report.text.contains("0x"))  // counts and fixed identifiers only
    }
}
