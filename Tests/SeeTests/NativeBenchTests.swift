import Testing
import Foundation
import Darwin
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler

/// Speed/memory gate: the native decompiler must beat Ghidra on wall time and memory over every
/// normal function of real binaries. Each backend gets a fresh `Decompiler` (empty cache) and
/// decompiles everything as one parallel batch, the way decompile-all runs. Native runs first,
/// so anything it leaves resident only raises Ghidra's baseline (the comparison stays
/// conservative). Run: `swift test --filter NativeBench` (docs/native-decompiler.md).
@Suite(.serialized) struct NativeBenchTests {
    static let binaries = ["/bin/ls", "/usr/lib/dyld"]

    struct Stats: CustomStringConvertible {
        var backend: String
        var functions: Int
        var failures: Int
        var wall: Double
        var median: Double
        var p95: Double
        var peakDeltaMB: Double

        var description: String {
            String(format: "| %@ | %d | %d | %.1f | %.2f | %.2f | %.1f |",
                   backend, functions, failures, wall * 1000, median * 1000, p95 * 1000, peakDeltaMB)
        }
    }

    /// Current physical footprint (what Activity Monitor's "Memory" column shows).
    static func footprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
        }
        return kr == KERN_SUCCESS ? info.phys_footprint : 0
    }

    /// Samples the footprint every millisecond while `body` runs; returns the peak rise over the
    /// footprint before it started.
    static func peakDelta<T>(_ body: () async throws -> T) async rethrows -> (T, Double) {
        let base = footprint()
        let peak = Atomic64(base)
        let stop = Atomic64(0)
        let sampler = Thread {
            while stop.value == 0 {
                peak.max(footprint())
                usleep(1000)
            }
        }
        sampler.start()
        let r = try await body()
        peak.max(footprint())
        stop.value = 1
        return (r, Double(peak.value &- min(base, peak.value)) / 1_048_576)
    }

    static func percentile(_ sorted: [Double], _ q: Double) -> Double {
        guard !sorted.isEmpty else { return 0 }
        return sorted[min(sorted.count - 1, Int((Double(sorted.count - 1) * q).rounded()))]
    }

    static func run(_ p: Program, backend: String) async -> Stats {
        let addrs = p.functions().filter { $0.kind == .normal }.map(\.address)
        let d = Decompiler(program: p)
        let clock = ContinuousClock()
        let ((results, wall), mem) = await peakDelta {
            let t0 = clock.now
            let r = await d.decompileManyAsync(addrs, options: .init(priority: .background), backend: backend)
            let e = clock.now - t0
            return (r, Double(e.components.seconds) + Double(e.components.attoseconds) / 1e18)
        }
        var latencies: [Double] = []
        var failures = 0
        for (_, r) in results {
            switch r {
            case .success(let f): latencies.append(f.elapsed)
            case .failure: failures += 1
            }
        }
        latencies.sort()
        return Stats(backend: backend, functions: addrs.count, failures: failures, wall: wall,
                     median: percentile(latencies, 0.5), p95: percentile(latencies, 0.95), peakDeltaMB: mem)
    }

    @Test(arguments: binaries)
    func nativeBeatsGhidra(_ path: String) async throws {
        try #require(FileManager.default.fileExists(atPath: path), "missing \(path)")
        let p = try EngineTests.analysed(path)
        let native = await Self.run(p, backend: "native")
        let ghidra = await Self.run(p, backend: "ghidra")
        print("""
        bench \(path)
        | backend | functions | failed | wall ms | median ms | p95 ms | peak Δ MB |
        |---|---|---|---|---|---|---|
        \(native)
        \(ghidra)
        speedup ×\(String(format: "%.1f", ghidra.wall / max(native.wall, 1e-9)))
        """)
        #expect(native.functions > 0)
        #expect(native.wall < ghidra.wall, "native \(native.wall)s vs ghidra \(ghidra.wall)s")
        #expect(native.peakDeltaMB < ghidra.peakDeltaMB, "native \(native.peakDeltaMB) MB vs ghidra \(ghidra.peakDeltaMB) MB")
    }
}

/// Minimal lock-free UInt64 cell for the sampler thread (Synchronization.Atomic is not
/// Sendable-capturable in a Thread closure without a class box).
final class Atomic64: @unchecked Sendable {
    private let lock = NSLock()
    private var v: UInt64
    init(_ v: UInt64) { self.v = v }
    var value: UInt64 {
        get { lock.lock(); defer { lock.unlock() }; return v }
        set { lock.lock(); v = newValue; lock.unlock() }
    }
    func max(_ x: UInt64) { lock.lock(); if x > v { v = x }; lock.unlock() }
}
