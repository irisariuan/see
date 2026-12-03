public import Foundation
public import SeeCore
public import SeeAnalysis

// Persisting a session's trace buffer, coverage, call graph, step records and log, so they
// outlive the session (debug_trace action=save / load, and the archive written on release).

/// Everything a debug session recorded, with See's static addresses resolved at save time so
/// it can be read without a live session.
public struct DebugArchive: Codable, Sendable {
    public static let currentVersion = 1
    public var version: Int
    public var created: Double
    public var debugId: String
    public var binaryId: String?
    public var targetPath: String?
    /// Module name used by the modoff export.
    public var module: String?
    public var imageBase: Hex?
    public var slide: Int64?
    public var events: [TraceEvent]
    /// Events dropped from the ring buffer before saving.
    public var droppedEvents: Int
    public var coverage: [CoverageEntry]
    public var functions: [FunctionCoverage]
    public var callGraph: [CallGraphEdge]
    /// Raw call edges: [return address, callee, calls] (runtime).
    public var edges: [[UInt64]]
    public var records: [DebugStepRecord]
    public var log: [DebugLogEntry]
    /// Runtime address → "module`symbol" for addresses outside the binary.
    public var symbols: [String: String]

    public var isEmpty: Bool { events.isEmpty && coverage.isEmpty && records.isEmpty && log.isEmpty && edges.isEmpty }

    public func encoded(pretty: Bool = false) throws(SeeError) -> Data {
        let enc = JSONEncoder()
        enc.keyEncodingStrategy = .convertToSnakeCase
        enc.outputFormatting = pretty ? [.prettyPrinted, .sortedKeys] : [.sortedKeys]
        do { return try enc.encode(self) } catch { throw .io("cannot encode the debug archive: \(error)") }
    }

    public static func decode(_ data: Data) throws(SeeError) -> DebugArchive {
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        do {
            let a = try dec.decode(DebugArchive.self, from: data)
            guard a.version <= currentVersion else { throw SeeError.invalidArgument(field: "path", message: "archive version \(a.version) is newer than this See") }
            return a
        } catch let e as SeeError {
            throw e
        } catch {
            throw .invalidArgument(field: "path", message: "not a See debug archive: \(error)")
        }
    }

    public func write(to url: URL) throws(SeeError) {
        let data = try encoded()
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        do { try data.write(to: url, options: .atomic) } catch { throw .io("cannot write \(url.path): \(error.localizedDescription)") }
    }

    public static func read(from url: URL) throws(SeeError) -> DebugArchive {
        let data: Data
        do { data = try Data(contentsOf: url) } catch { throw .io("cannot read \(url.path): \(error.localizedDescription)") }
        return try decode(data)
    }

    /// Static addresses (inside the binary) the archive covers.
    public var staticCoverage: Set<UInt64> { Set(coverage.compactMap { $0.staticAddress?.value }) }

    /// Per-function coverage recomputed against a program (for example after re-analysis).
    public func functionCoverage(in program: Program) -> [FunctionCoverage] {
        var functions: [UInt64: (name: String, insns: Int, hit: Int, hits: Int)] = [:]
        for c in coverage {
            guard let s = c.staticAddress?.value, let f = program.function(containing: s) else { continue }
            var e = functions[f.address] ?? (program.label(for: f.address), f.instructionCount, 0, 0)
            e.hit += 1
            e.hits += c.hits
            functions[f.address] = e
        }
        return functions.map { FunctionCoverage(address: Hex($0.key), name: $0.value.name, instructionsHit: $0.value.hit,
                                                instructions: $0.value.insns, hits: $0.value.hits) }
            .sorted { $0.address.value < $1.address.value }
    }

    /// Default location for archives of sessions without a project:
    /// ~/Library/Application Support/See/DebugArchives.
    public static var defaultDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        return base.appendingPathComponent("See/DebugArchives", isDirectory: true)
    }

    /// A file name for this archive: "<module>-<debug id>-<yyyyMMdd-HHmmss>.seetrace.json".
    public var suggestedFileName: String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyyMMdd-HHmmss"
        let stamp = f.string(from: Date(timeIntervalSince1970: created))
        let mod = (module ?? "process").replacingOccurrences(of: "/", with: "_")
        return "\(mod)-\(debugId)-\(stamp).seetrace.json"
    }
}

extension DebugSession {
    /// True when the session recorded anything worth keeping.
    public var hasRecordedData: Bool {
        pro.trace.total > 0 || !pro.trace.coverage.isEmpty || !pro.records.isEmpty || !pro.log.isEmpty || !pro.callEdges.isEmpty
    }

    /// Snapshot of the trace buffer, coverage, call graph, step records and log.
    public func makeArchive() -> DebugArchive {
        let events = traceEvents(offset: 0, limit: Int.max).events
        let cov = coverage(includeEntries: true, limit: Int.max)
        let module = binding.map { $0.program.url.lastPathComponent } ?? targetPath.map { URL(fileURLWithPath: $0).lastPathComponent }
        return DebugArchive(
            version: DebugArchive.currentVersion, created: Date().timeIntervalSince1970, debugId: id,
            binaryId: binding?.binaryID, targetPath: targetPath, module: module,
            imageBase: binding.map { Hex($0.program.image.imageBase) }, slide: slide,
            events: events, droppedEvents: pro.trace.dropped, coverage: cov.entries ?? [], functions: cov.functions,
            callGraph: callGraph(limit: Int.max),
            edges: pro.callEdges.map { [$0.key.ret, $0.key.callee, UInt64($0.value)] }.sorted { ($0[0], $0[1]) < ($1[0], $1[1]) },
            records: pro.records, log: pro.log,
            symbols: Dictionary(uniqueKeysWithValues: pro.symbols.map { (Hex($0.key).description, $0.value) }))
    }

    /// Merge an archive's coverage, events and call edges into this session. Addresses inside
    /// the binary are re-slid to this process; others keep their runtime value. Step records
    /// belong to the process that made them, and the log keeps its own sequence numbers, so
    /// neither is imported (both stay readable from the archive).
    @discardableResult
    public func importArchive(_ a: DebugArchive) -> (addresses: Int, events: Int) {
        func rt(_ runtime: UInt64, _ stat: UInt64?) -> UInt64 {
            if let stat, let r = try? toRuntime(stat) { return r }
            return runtime
        }
        var added = 0
        for c in a.coverage {
            let r = rt(c.runtime.value, c.staticAddress?.value)
            if pro.trace.coverage[r] == nil { added += 1 }
            pro.trace.coverage[r, default: 0] += c.hits
        }
        for e in a.events {
            pro.trace.append(RawEvent(kind: e.kind, pc: rt(e.pc.value, e.staticAddress?.value),
                                      target: e.target.map { rt($0.value, e.targetStatic?.value) } ?? 0, thread: e.threadId ?? 0))
        }
        let oldSlide = a.slide.map { UInt64(bitPattern: $0) }
        let base = a.imageBase?.value
        func reslide(_ v: UInt64) -> UInt64 {
            guard let oldSlide, let base else { return v }
            let s = v &- oldSlide
            guard s >= base, binding?.program.function(containing: s) != nil else { return v }
            return rt(v, s)
        }
        for e in a.edges where e.count == 3 {
            pro.callEdges[CallKey(ret: reslide(e[0]), callee: reslide(e[1])), default: 0] += Int(e[2])
        }
        for (k, v) in a.symbols { if let h = Hex(parsing: k) { pro.symbols[h.value] = v } }
        return (added, a.events.count)
    }
}
