import ArgumentParser
import Foundation
import Darwin
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeSleigh
import SeeDecompiler

/// `see bench`: reproducible engine benchmark (hidden). Times load, every auto-analysis phase,
/// and decompile-all on real binaries, reporting wall time, CPU time and parallel efficiency
/// (CPU ÷ wall ÷ cores). Also prints an analysis fingerprint so runs (and builds) can be
/// checked for identical output. Every stage is also a signpost interval (Instruments:
/// os_signpost, subsystem dev.see).
struct Bench: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "bench",
        abstract: "Benchmark load, auto-analysis and decompilation (development).",
        shouldDisplay: false
    )

    @Argument(help: "Binaries to benchmark (default: Calculator, dyld, Music).") var files: [String] = []
    @Option(help: "Architecture slice for universal binaries.") var arch: String = "arm64e"
    @Option(help: "Repetitions per binary (the best wall time is reported).") var runs: Int = 1
    @Option(help: "Decompile at most this many functions (evenly spaced sample); 0 = all, -1 = skip.") var decompileLimit: Int = 2000
    @Flag(help: "Emit one JSON object per binary.") var json = false
    @Option(help: "Decompiler backend for the decompile stage (ghidra, native, auto; default: the facade default).") var backend: String?
    @Option(help: "Instead of the sample, decompile the largest normal functions under this many instructions, one at a time.") var largestUnder: Int = 0
    @Option(help: "How many functions --largest-under times.") var largestCount: Int = 1
    @Option(help: "Write each --largest-under pseudocode to this directory (to compare builds).") var dumpDir: String?
    @Flag(help: "Also time SLEIGH engine construction (one, then one per core). Off by default: the extra engines inflate max RSS.") var engineCreate = false

    static let defaultFiles = [
        "/System/Applications/Calculator.app/Contents/MacOS/Calculator",
        "/usr/lib/dyld",
        "/System/Applications/Music.app/Contents/MacOS/Music",
    ]

    func run() async throws {
        let cores = ProcessInfo.processInfo.activeProcessorCount
        let pCores = sysctlInt("hw.perflevel0.physicalcpu") ?? cores
        FileHandle.standardError.write(Data("cores: \(cores) active, \(pCores) performance\n".utf8))
        for file in files.isEmpty ? Self.defaultFiles : files {
            var best: BenchResult?
            for _ in 0..<max(1, runs) {
                let r = try await benchOne(file, cores: cores)
                if best == nil || r.total.wall < best!.total.wall { best = r }
            }
            guard let r = best else { continue }
            if json { print(r.json(cores: cores)) } else { print(r.text(cores: cores)) }
        }
    }

    func benchOne(_ path: String, cores: Int) async throws -> BenchResult {
        let url = URL(fileURLWithPath: path)
        var result = BenchResult(path: path)
        let t0 = Sample.now()
        let image: LoadedImage
        do { image = try Loader.load(url: url, options: .init(architecture: CPUArchitecture(rawValue: arch))) } catch { Context.fail(error) }
        let t1 = Sample.now()
        result.stages.append(("load", t1 - t0))

        // Native engine construction (one, then one per core concurrently), when asked for.
        if engineCreate {
            let regions = image.regions.map { MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable) }
            let e0 = Sample.now()
            _ = try? SleighEngine(languageID: image.languageID, regions: regions, owner: image)
            let e1 = Sample.now()
            result.stages.append(("engine.create x1", e1 - e0))
            DispatchQueue.concurrentPerform(iterations: cores) { _ in _ = try? SleighEngine(languageID: image.languageID, regions: regions, owner: image) }
            result.stages.append(("engine.create x\(cores) (parallel)", Sample.now() - e1))
        }

        let program = Program(id: "bench", image: image, url: url)
        // Phase boundaries come from the analyzer's own status reports.
        let marks = Locked<[(AnalysisPhase, Sample)]>([])
        let obs = program.observe { change in
            guard case .analysis(let s) = change else { return }
            marks.withLock { m in if m.last?.0 != s.phase { m.append((s.phase, Sample.now())) } }
        }
        let a0 = Sample.now()
        let profile: AnalysisProfile? = await Task.detached { Analyzer(program: program).run() }.value
        let a1 = Sample.now()
        program.removeObserver(obs)
        let m = marks.withLock { $0 }
        var prev = a0
        var prevPhase = "analysis.start"
        for (phase, t) in m {
            if prevPhase != "analysis.start" || t - prev > Sample() { result.stages.append(("analysis.\(prevPhase)", t - prev)) }
            prev = t
            prevPhase = phase.rawValue
        }
        result.stages.removeAll { $0.0 == "analysis.analysis.start" }
        result.stages.append(("analysis (total)", a1 - a0))
        for s in profile?.stages ?? [] {
            result.stages.append(("  · " + s.name, Sample(wall: s.wall, cpu: s.cpu)))
            for (k, v) in s.detail.sorted(by: { $0.key < $1.key }) { result.stages.append(("      " + k + " (wall)", Sample(wall: v, cpu: 0))) }
        }
        result.functions = program.functionCount
        result.xrefs = program.xrefCount
        result.strings = program.strings().count
        result.fingerprint = Fingerprint.of(program)

        if largestUnder > 0 {
            let picks = program.functions().filter { $0.kind == .normal && $0.instructionCount < largestUnder }
                .sorted { ($0.instructionCount, $0.address) > ($1.instructionCount, $1.address) }.prefix(max(1, largestCount))
            let d = Decompiler(program: program)
            try d.validateBackend(backend)
            for f in picks {
                let s0 = Sample.now()
                let r: Result<DecompiledFunction, SeeError>
                do { r = .success(try await d.decompileAsync(f.address, options: .init(priority: .interactive), backend: backend)) } catch { r = .failure(error) }
                let dt = Sample.now() - s0
                result.stages.append(("decompile \(f.address.hex) (\(f.instructionCount) insns, \(f.blocks.count) blocks)", dt))
                if let dumpDir, case .success(let out) = r {
                    try? FileManager.default.createDirectory(atPath: dumpDir, withIntermediateDirectories: true)
                    try? out.text.write(toFile: dumpDir + "/" + f.address.hex + ".c", atomically: true, encoding: .utf8)
                }
            }
        } else if decompileLimit >= 0 {
            let all = program.functions().filter { $0.kind == .normal }.map(\.address)
            var sample = all
            if decompileLimit > 0, all.count > decompileLimit {
                let step = Double(all.count) / Double(decompileLimit)
                sample = (0..<decompileLimit).map { all[Int(Double($0) * step)] }
            }
            let d = Decompiler(program: program)
            try d.validateBackend(backend)
            let d0 = Sample.now()
            let results = await d.decompileManyAsync(sample, options: .init(priority: .background), backend: backend)
            let d1 = Sample.now()
            result.stages.append(("decompile (\(sample.count) fns)", d1 - d0))
            result.decompiled = sample.count
            result.decompileFailures = results.filter { if case .failure = $0.1 { true } else { false } }.count
            var lat = results.compactMap { r -> Double? in if case .success(let f) = r.1 { f.elapsed } else { nil } }
            lat.sort()
            if !lat.isEmpty { result.medianDecompileMs = lat[lat.count / 2] * 1000; result.p99DecompileMs = lat[min(lat.count - 1, lat.count * 99 / 100)] * 1000 }
        }
        result.total = Sample.now() - t0
        return result
    }
}

/// Wall and CPU (user+system, all threads) time.
struct Sample: Comparable {
    var wall: Double = 0
    var cpu: Double = 0
    static func now() -> Sample {
        var ru = rusage()
        getrusage(RUSAGE_SELF, &ru)
        let cpu = Double(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) + Double(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1e6
        return Sample(wall: Double(DispatchTime.now().uptimeNanoseconds) / 1e9, cpu: cpu)
    }
    static func - (a: Sample, b: Sample) -> Sample { Sample(wall: a.wall - b.wall, cpu: a.cpu - b.cpu) }
    static func < (a: Sample, b: Sample) -> Bool { a.wall < b.wall }
}

struct BenchResult {
    var path: String
    var stages: [(String, Sample)] = []
    var total = Sample()
    var functions = 0, xrefs = 0, strings = 0, decompiled = 0, decompileFailures = 0
    var medianDecompileMs = 0.0, p99DecompileMs = 0.0
    var fingerprint = ""

    func text(cores: Int) -> String {
        var out = "\(path)\n  functions \(functions)  xrefs \(xrefs)  strings \(strings)  fingerprint \(fingerprint)\n"
        out += "  " + pad("stage", 28) + pad("wall s", 10) + pad("cpu s", 10) + "cpu/wall  efficiency\n"
        for (name, s) in stages + [("total", total)] {
            let par = s.wall > 0 ? s.cpu / s.wall : 0
            out += "  " + pad(name, 28) + pad(String(format: "%.3f", s.wall), 10) + pad(String(format: "%.3f", s.cpu), 10)
                + pad(String(format: "%.2f", par), 10) + String(format: "%.0f%%", 100 * par / Double(cores)) + "\n"
        }
        if decompiled > 0 {
            out += String(format: "  decompile: %d failures, median %.1f ms, p99 %.1f ms per function\n", decompileFailures, medianDecompileMs, p99DecompileMs)
        }
        return out
    }

    func json(cores: Int) -> String {
        var obj: [String: Any] = ["path": path, "functions": functions, "xrefs": xrefs, "strings": strings, "fingerprint": fingerprint,
                                  "cores": cores, "decompiled": decompiled, "decompile_failures": decompileFailures,
                                  "median_decompile_ms": medianDecompileMs, "p99_decompile_ms": p99DecompileMs]
        obj["stages"] = (stages + [("total", total)]).map { ["stage": $0.0, "wall": $0.1.wall, "cpu": $0.1.cpu] }
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }
}

/// Order-independent digest of everything auto-analysis produces: functions (blocks, callees,
/// flags), references and names. Equal fingerprints mean identical analysis output.
enum Fingerprint {
    static func of(_ p: Program) -> String {
        var h: UInt64 = 0xcbf2_9ce4_8422_2325
        func mix(_ v: UInt64) { h = (h ^ v) &* 0x100_0000_01b3 }
        func mix(_ s: String) { for b in s.utf8 { mix(UInt64(b)) }; mix(0xff) }
        for f in p.functions() {
            mix(f.address); mix(f.kind.rawValue); mix(f.isNoReturn ? 1 : 0); mix(f.hasIndirectJumps ? 1 : 0)
            for b in f.blocks.sorted(by: { $0.start < $1.start }) {
                mix(b.start); for l in b.lengths { mix(UInt64(l)) }; for s in b.successors { mix(s) }
            }
            for c in f.callees { mix(c) }
            let refs = p.xrefs(fromFunction: f).sorted { ($0.from, $0.to, $0.kind.rawValue) < ($1.from, $1.to, $1.kind.rawValue) }
            for r in refs { mix(r.from); mix(r.to); mix(r.kind.rawValue) }
        }
        for s in p.strings() { mix(s.address); mix(UInt64(s.length)) }
        for n in p.allSymbols() { mix(n.address); mix(n.name) }
        return String(h, radix: 16)
    }
}

func sysctlInt(_ name: String) -> Int? {
    var v: Int32 = 0
    var size = MemoryLayout<Int32>.size
    return sysctlbyname(name, &v, &size, nil, 0) == 0 ? Int(v) : nil
}

/// `see bench-decompile`: decompile every normal function with one backend in this process and
/// print one JSON line (wall time, per-function latency, peak footprint rise). Hidden; the
/// native-vs-Ghidra bench runs it once per backend so each measurement has a process of its own.
struct BenchDecompile: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "bench-decompile",
        abstract: "Decompile all functions with one backend and report time and memory (development).",
        shouldDisplay: false
    )

    @Argument(help: "Binary to decompile.") var file: String
    @Option(help: "Architecture slice for universal binaries.") var arch: String = "arm64e"
    @Option(help: "Decompiler backend (native, ghidra, auto).") var backend: String = "native"

    static func footprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
        }
        return kr == KERN_SUCCESS ? info.phys_footprint : 0
    }

    func run() async throws {
        let url = URL(fileURLWithPath: file)
        let image: LoadedImage
        do { image = try Loader.load(url: url, options: .init(architecture: CPUArchitecture(rawValue: arch))) } catch { Context.fail(error) }
        let program = Program(id: "bench", image: image, url: url)
        Analyzer(program: program).run()
        let addrs = program.functions().filter { $0.kind == .normal }.map(\.address)
        let d = Decompiler(program: program)

        let base = Self.footprint()
        let peak = Locked<UInt64>(base)
        let stop = Locked(false)
        let sampler = Thread {
            while !stop.withLock({ $0 }) {
                let f = Self.footprint()
                peak.withLock { $0 = max($0, f) }
                usleep(1000)
            }
        }
        sampler.start()
        let t0 = Sample.now()
        let results = await d.decompileManyAsync(addrs, options: .init(priority: .background), backend: backend)
        let wall = Sample.now() - t0
        let last = Self.footprint()
        peak.withLock { $0 = max($0, last) }
        stop.withLock { $0 = true }

        var latencies: [Double] = []
        var failures = 0
        for (_, r) in results {
            switch r {
            case .success(let f): latencies.append(f.elapsed)
            case .failure: failures += 1
            }
        }
        latencies.sort()
        func pct(_ q: Double) -> Double {
            latencies.isEmpty ? 0 : latencies[min(latencies.count - 1, Int((Double(latencies.count - 1) * q).rounded()))]
        }
        let p = peak.withLock { $0 }
        let mb = Double(p &- min(base, p)) / 1_048_576
        // auto: native coverage and fallback reasons (fixed identifiers only).
        var coverage = ""
        if backend == "auto" {
            let counts = NativeFallback.counts()
            let total = max(1, counts.values.reduce(0, +))
            let reasons = counts.sorted { $0.key < $1.key }.map { #""\#($0.key)":\#($0.value)"# }.joined(separator: ",")
            coverage = #","nativeShare":\#(Double(counts["native"] ?? 0) / Double(total)),"decisions":{\#(reasons)}"#
        }
        print(#"{"backend":"\#(backend)","functions":\#(addrs.count),"failures":\#(failures),"wall":\#(wall.wall),"median":\#(pct(0.5)),"p95":\#(pct(0.95)),"peakDeltaMB":\#(mb)\#(coverage)}"#)
    }
}
