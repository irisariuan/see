public import Foundation
import Synchronization
import Darwin

/// Local-only diagnostics for See: performance measurements, warnings and crash reports.
///
/// Everything is written under `~/Library/Application Support/See/Diagnostics` and never
/// leaves the Mac. Records hold timings, counts, fixed identifiers and redacted framework
/// messages only — never anything from the binaries being analysed (no paths, names,
/// strings, addresses or code). Recording can be turned off (`isEnabled`), and `deleteAll`
/// removes everything.
public enum Telemetry {
    /// One stored record (a line of `events.jsonl`).
    public struct Record: Codable, Sendable, Hashable {
        public var date: Date
        /// `launch`, `session`, `analysis`, `decompile_error`, `hang`, `warning`, `crash`,
        /// `diagnostic`, `metrics`.
        public var kind: String
        /// A fixed identifier (stage, warning kind, exception type) or redacted text.
        public var name: String?
        public var values: [String: Double]
        public var tags: [String: String]
        public init(date: Date = Date(), kind: String, name: String? = nil, values: [String: Double] = [:], tags: [String: String] = [:]) {
            self.date = date; self.kind = kind; self.name = name; self.values = values; self.tags = tags
        }
    }

    /// Latency distribution of one measured operation in this run.
    public struct Distribution: Codable, Sendable, Hashable {
        public var count: Int
        public var p50: Double, p90: Double, p99: Double, max: Double
    }

    static let enabledKey = "telemetryEnabled"
    static let store = Store()

    // MARK: Lifecycle

    /// Recording on/off (default on). Turning it off stops new records; existing files stay
    /// until `deleteAll`.
    public static var isEnabled: Bool {
        get { UserDefaults.standard.object(forKey: enabledKey) as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: enabledKey) }
    }

    /// Diagnostics folder. Tests may point it elsewhere with `configure(directory:)`.
    public static var directory: URL { store.directory }

    /// Point recording at `directory` and turn it on (tests). The CLI, MCP server and tests
    /// never record unless they call this; the app calls `startForApp`.
    public static func configure(directory: URL) {
        store.setDirectory(directory)
        store.active.withLock { $0 = true }
    }

    /// Recording happens only in the app (after `startForApp`) or after `configure`, and only
    /// while `isEnabled`.
    static var isRecording: Bool { isEnabled && store.active.withLock { $0 } }

    /// Start recording for the app: records the launch, imports new crash reports, subscribes
    /// to MetricKit and starts capturing framework warnings from stderr.
    public static func startForApp() {
        guard isEnabled else { return }
        store.active.withLock { $0 = true }
        var values: [String: Double] = [:]
        if let ms = ProcessClock.millisecondsSinceProcessStart() { values["launch_ms"] = ms }
        record(Record(kind: "launch", values: values, tags: Environment.tags))
        store.queue.async {
            let n = CrashReports.importSystemReports(into: store)
            if n > 0 { store.noteImported(n) }
        }
        MetricKitReceiver.start()
        StderrWarnings.start()
    }

    /// Write this run's summary (latencies, hangs, warnings, memory, CPU). Call at quit.
    public static func endSession() {
        guard isRecording else { return }
        var r = Record(kind: "session", values: ProcessClock.resourceUsage(), tags: Environment.tags)
        let (dists, counters) = store.sessionSnapshot()
        for (name, d) in dists {
            r.values["\(name)_count"] = Double(d.count)
            r.values["\(name)_p50_ms"] = d.p50 * 1000
            r.values["\(name)_p90_ms"] = d.p90 * 1000
            r.values["\(name)_p99_ms"] = d.p99 * 1000
            r.values["\(name)_max_ms"] = d.max * 1000
        }
        for (name, n) in counters { r.values[name] = Double(n) }
        record(r)
        store.queue.sync {}
    }

    // MARK: Recording

    public static func record(_ r: Record) {
        guard isRecording else { return }
        store.append(r)
    }

    /// Add one sample of an operation's duration (seconds), e.g. `decompile`.
    public static func measure(_ name: String, seconds: Double) {
        guard isRecording else { return }
        store.addSample(name, seconds)
    }

    /// Store `r` once per run per `key` (later repeats are only counted by the caller).
    public static func recordOnce(_ r: Record, key: String) {
        guard isRecording else { return }
        if store.firstOccurrence("once|" + key) { store.append(r) }
    }

    /// This run's counters so far (session summary values before `endSession`).
    public static func sessionCounters() -> [String: Int] {
        guard isRecording else { return [:] }
        return store.sessionSnapshot().1
    }

    /// Count an occurrence for the session summary.
    public static func count(_ name: String, by n: Int = 1) {
        guard isRecording else { return }
        store.increment(name, by: n)
    }

    /// A warning: `kind` is a fixed identifier chosen by See's code; `detail` is redacted.
    /// Repeats of the same kind and detail are counted, not stored again, within a run.
    public static func warning(_ kind: String, detail: String? = nil) {
        guard isRecording else { return }
        let d = detail.map { TelemetrySanitizer.redact($0) }
        store.increment("warnings")
        if store.firstOccurrence("\(kind)|\(d ?? "")") {
            store.append(Record(kind: "warning", name: kind, tags: d.map { ["detail": $0] } ?? [:]))
        }
    }

    /// A main-thread hang. `site` is the first frame in See's code (a symbol of See's own
    /// binary), when sampled.
    public static func hang(milliseconds: Double, site: String?) {
        guard isRecording else { return }
        store.addSample("main_thread_hang", milliseconds / 1000)
        if milliseconds >= 250 {
            store.append(Record(kind: "hang", values: ["duration_ms": milliseconds],
                                tags: site.map { ["site": TelemetrySanitizer.redact($0)] } ?? [:]))
        }
    }

    // MARK: Reading (Settings → Diagnostics)

    public struct Summary: Sendable {
        public var launches = 0
        public var crashes = 0
        public var hangs = 0
        public var warnings = 0
        public var bytes = 0
        public var lastCrash: Date?
    }

    /// Most recent records, newest first.
    public static func recentRecords(limit: Int = 200) -> [Record] {
        store.queue.sync { Array(store.readAll().suffix(limit).reversed()) }
    }

    public static func summary() -> Summary {
        store.queue.sync {
            var s = Summary()
            for r in store.readAll() {
                switch r.kind {
                case "launch": s.launches += 1
                case "crash": s.crashes += 1; s.lastCrash = max(s.lastCrash ?? r.date, r.date)
                case "hang": s.hangs += 1
                case "warning": s.warnings += 1
                default: break
                }
            }
            s.bytes = store.totalBytes()
            return s
        }
    }

    /// Copy the diagnostics folder to `url` (a new folder).
    public static func export(to url: URL) throws {
        try store.queue.sync {
            try FileManager.default.copyItem(at: store.directory, to: url)
        }
    }

    /// Remove every stored record, crash report and MetricKit payload.
    public static func deleteAll() {
        store.queue.sync { store.removeAll() }
    }
}

// MARK: - Store

extension Telemetry {
    final class Store: @unchecked Sendable {
        let queue = DispatchQueue(label: "dev.see.telemetry", qos: .utility)
        private struct Session {
            var samples: [String: [Double]] = [:]
            var counters: [String: Int] = [:]
            var seen: Set<String> = []
        }
        private let session = Mutex(Session())
        let active = Mutex(false)
        private let dir = Mutex<URL>(Store.defaultDirectory)
        static let maxSamples = 4096
        static let maxFileBytes = 2_000_000

        static var defaultDirectory: URL {
            let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: NSHomeDirectory()).appending(path: "Library/Application Support")
            return base.appending(path: "See/Diagnostics", directoryHint: .isDirectory)
        }

        var directory: URL { dir.withLock { $0 } }
        func setDirectory(_ url: URL) { queue.sync { dir.withLock { $0 = url } }; session.withLock { $0 = Session() } }
        var eventsURL: URL { directory.appending(path: "events.jsonl") }
        var crashesURL: URL { directory.appending(path: "crashes", directoryHint: .isDirectory) }
        var diagnosticsURL: URL { directory.appending(path: "diagnostics", directoryHint: .isDirectory) }

        func ensureDirectories() {
            for d in [directory, crashesURL, diagnosticsURL] {
                try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
            }
        }

        // Session aggregates
        func addSample(_ name: String, _ v: Double) {
            session.withLock { s in
                var a = s.samples[name, default: []]
                if a.count < Store.maxSamples { a.append(v) } else { a[Int.random(in: 0..<a.count)] = v }
                s.samples[name] = a
            }
        }
        func increment(_ name: String, by n: Int = 1) { session.withLock { $0.counters[name, default: 0] += n } }
        func firstOccurrence(_ key: String) -> Bool { session.withLock { $0.seen.insert(key).inserted } }
        func noteImported(_ n: Int) { increment("crash_reports_imported", by: n) }

        func sessionSnapshot() -> ([String: Distribution], [String: Int]) {
            session.withLock { s in
                (s.samples.compactMapValues(Store.distribution), s.counters)
            }
        }

        static func distribution(_ samples: [Double]) -> Distribution? {
            guard !samples.isEmpty else { return nil }
            let a = samples.sorted()
            func q(_ p: Double) -> Double { a[min(a.count - 1, Int((Double(a.count - 1) * p).rounded()))] }
            return Distribution(count: a.count, p50: q(0.5), p90: q(0.9), p99: q(0.99), max: a[a.count - 1])
        }

        // Files
        static let encoder: JSONEncoder = {
            let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; e.outputFormatting = [.sortedKeys]; return e
        }()
        static let decoder: JSONDecoder = { let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d }()

        func append(_ r: Record) {
            queue.async { [self] in
                ensureDirectories()
                guard var line = try? Store.encoder.encode(r) else { return }
                line.append(0x0A)
                let url = eventsURL
                rotateIfNeeded(url)
                if let h = try? FileHandle(forWritingTo: url) {
                    defer { try? h.close() }
                    _ = try? h.seekToEnd()
                    try? h.write(contentsOf: line)
                } else {
                    try? line.write(to: url)
                }
            }
        }

        private func rotateIfNeeded(_ url: URL) {
            guard let size = (try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? Int,
                  size > Store.maxFileBytes else { return }
            let old = url.deletingPathExtension().appendingPathExtension("1.jsonl")
            try? FileManager.default.removeItem(at: old)
            try? FileManager.default.moveItem(at: url, to: old)
        }

        /// Call on `queue`.
        func readAll() -> [Record] {
            let old = eventsURL.deletingPathExtension().appendingPathExtension("1.jsonl")
            var out: [Record] = []
            for url in [old, eventsURL] {
                guard let data = try? Data(contentsOf: url) else { continue }
                for line in data.split(separator: 0x0A) {
                    if let r = try? Store.decoder.decode(Record.self, from: Data(line)) { out.append(r) }
                }
            }
            return out
        }

        /// Call on `queue`.
        func totalBytes() -> Int {
            guard let e = FileManager.default.enumerator(at: directory, includingPropertiesForKeys: [.fileSizeKey]) else { return 0 }
            var n = 0
            for case let u as URL in e { n += (try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0 }
            return n
        }

        /// Call on `queue`.
        func removeAll() {
            // Keep the record of which system crash reports were already imported, so deleted
            // reports are not imported again.
            let keep = directory.appending(path: CrashReports.importedListName)
            let kept = try? Data(contentsOf: keep)
            try? FileManager.default.removeItem(at: directory)
            ensureDirectories()
            if let kept { try? kept.write(to: keep) }
            session.withLock { $0 = Session() }
        }

        /// Write a JSON file into `crashes/` or `diagnostics/`. Call on `queue`.
        func writeJSON(_ object: Any, name: String, crash: Bool) {
            if let data = Store.json(object) { writeData(data, name: name, crash: crash) }
        }

        static func json(_ object: Any) -> Data? {
            try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        }

        /// Call on `queue`.
        func writeData(_ data: Data, name: String, crash: Bool) {
            ensureDirectories()
            let safe = name.map { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" ? $0 : "_" }
            try? data.write(to: (crash ? crashesURL : diagnosticsURL).appending(path: String(safe) + ".json"))
        }
    }
}

// MARK: - Environment and process clocks

enum Environment {
    /// App version, OS version and hardware class: no user or machine identifiers.
    static let tags: [String: String] = {
        var t: [String: String] = [:]
        let info = Bundle.main.infoDictionary ?? [:]
        t["app_version"] = info["CFBundleShortVersionString"] as? String ?? "dev"
        t["app_build"] = info["CFBundleVersion"] as? String ?? "0"
        let v = ProcessInfo.processInfo.operatingSystemVersion
        t["os"] = "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        t["hw"] = sysctlString("hw.model") ?? "?"
        t["cores"] = String(ProcessInfo.processInfo.activeProcessorCount)
        t["memory_gb"] = String(Int((Double(ProcessInfo.processInfo.physicalMemory) / 1_073_741_824).rounded()))
        #if DEBUG
        t["config"] = "debug"
        #else
        t["config"] = "release"
        #endif
        return t
    }()

    static func sysctlString(_ name: String) -> String? {
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return nil }
        var buf = [CChar](repeating: 0, count: size)
        guard sysctlbyname(name, &buf, &size, nil, 0) == 0 else { return nil }
        return String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

enum ProcessClock {
    /// Milliseconds since this process started (launch time when called at launch).
    static func millisecondsSinceProcessStart() -> Double? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0 else { return nil }
        let tv = info.kp_proc.p_un.__p_starttime
        let start = Double(tv.tv_sec) + Double(tv.tv_usec) / 1_000_000
        return (Date().timeIntervalSince1970 - start) * 1000
    }

    /// CPU seconds and peak memory of this run.
    static func resourceUsage() -> [String: Double] {
        var u = rusage()
        getrusage(RUSAGE_SELF, &u)
        let cpu = Double(u.ru_utime.tv_sec) + Double(u.ru_utime.tv_usec) / 1e6 + Double(u.ru_stime.tv_sec) + Double(u.ru_stime.tv_usec) / 1e6
        var out = ["cpu_seconds": cpu]
        if let ms = millisecondsSinceProcessStart() { out["run_seconds"] = ms / 1000 }
        var ri = rusage_info_v4()
        let ok = withUnsafeMutablePointer(to: &ri) { p in
            p.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(getpid(), RUSAGE_INFO_V4, $0) }
        }
        if ok == 0 {
            out["peak_memory_mb"] = Double(ri.ri_lifetime_max_phys_footprint) / 1_048_576
            out["memory_mb"] = Double(ri.ri_phys_footprint) / 1_048_576
        }
        return out
    }
}
