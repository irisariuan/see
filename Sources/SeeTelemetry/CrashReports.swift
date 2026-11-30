import Foundation
#if canImport(MetricKit)
@preconcurrency import MetricKit
#endif

/// Imports the system's crash reports for See (`~/Library/Logs/DiagnosticReports/See-*.ips`)
/// into the diagnostics folder, sanitized: no device identifiers, no app-specific messages
/// (a `fatalError` message may quote a name from the analysed binary; only its file:line is
/// kept), no memory-region descriptions (they can name mapped files), and every path outside
/// the system and See's bundle redacted.
enum CrashReports {
    static let importedListName = "imported-crash-reports.json"
    static let processNames: Set<String> = ["See"]
    static let bundleIDs: Set<String> = ["dev.see.app"]
    /// Keys removed from report bodies.
    static let droppedKeys: Set<String> = [
        "asi", "vmRegionInfo", "vmSummary", "crashReporterKey", "deviceIdentifierForVendor",
        "sleepWakeUUID", "bootSessionUUID", "userID", "sharedCache", "trialInfo", "ktriageinfo",
        "extMods", "reportNotes",
    ]

    static var systemReportDirectories: [URL] {
        let logs = URL(fileURLWithPath: NSHomeDirectory()).appending(path: "Library/Logs/DiagnosticReports", directoryHint: .isDirectory)
        return [logs, logs.appending(path: "Retired", directoryHint: .isDirectory)]
    }

    /// Import reports not seen before (last 30 days). Returns how many were imported.
    /// Call on the store's queue.
    @discardableResult
    static func importSystemReports(into store: Telemetry.Store, from directories: [URL]? = nil) -> Int {
        let listURL = store.directory.appending(path: importedListName)
        var imported = Set((try? JSONDecoder().decode([String].self, from: Data(contentsOf: listURL))) ?? [])
        let cutoff = Date().addingTimeInterval(-30 * 86_400)
        var count = 0
        for dir in directories ?? systemReportDirectories {
            guard let files = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.contentModificationDateKey]) else { continue }
            for url in files where url.pathExtension == "ips" && processNames.contains(where: { url.lastPathComponent.hasPrefix($0 + "-") }) {
                let name = url.lastPathComponent
                guard !imported.contains(name),
                      let date = try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate, date > cutoff,
                      let text = try? String(contentsOf: url, encoding: .utf8) else { continue }
                imported.insert(name)
                guard let report = parseIPS(text), isSee(report.header) else { continue }
                let clean = sanitize(report)
                store.writeJSON(clean, name: url.deletingPathExtension().lastPathComponent, crash: true)
                store.append(summaryRecord(clean, date: date, source: "system"))
                count += 1
            }
        }
        store.ensureDirectories()
        if let data = try? JSONEncoder().encode(imported.sorted()) { try? data.write(to: listURL) }
        return count
    }

    struct IPS { var header: [String: Any]; var body: [String: Any] }

    /// `.ips` files are a one-line JSON header followed by a JSON body.
    static func parseIPS(_ text: String) -> IPS? {
        guard let nl = text.firstIndex(of: "\n") else { return nil }
        guard let h = try? JSONSerialization.jsonObject(with: Data(text[..<nl].utf8)) as? [String: Any],
              let b = try? JSONSerialization.jsonObject(with: Data(text[text.index(after: nl)...].utf8)) as? [String: Any] else { return nil }
        return IPS(header: h, body: b)
    }

    static func isSee(_ header: [String: Any]) -> Bool {
        if let id = header["bundleID"] as? String { return bundleIDs.contains(id) }
        return (header["app_name"] as? String).map(processNames.contains) ?? false
    }

    static func sanitize(_ r: IPS) -> [String: Any] {
        var body = TelemetrySanitizer.sanitizeJSON(r.body, dropping: droppedKeys) as? [String: Any] ?? [:]
        if let asi = r.body["asi"] as? [String: Any] { body["fatalErrorLocation"] = fatalErrorLocations(asi) }
        let header = TelemetrySanitizer.sanitizeJSON(r.header, dropping: ["incident_id", "crashReporterKey", "slice_uuid", "share_with_app_devs"])
        return ["header": header, "report": body]
    }

    /// From app-specific crash info, keep only `File.swift:123: Fatal error` locations.
    static func fatalErrorLocations(_ asi: [String: Any]) -> [String] {
        var out: [String] = []
        let re = try! NSRegularExpression(pattern: #"([\w/.+-]+\.swift:\d+): (Fatal error|Precondition failed|Assertion failed)"#)
        func scan(_ v: Any) {
            if let s = v as? String {
                let ns = s as NSString
                for m in re.matches(in: s, range: NSRange(location: 0, length: ns.length)) {
                    let file = (ns.substring(with: m.range(at: 1)) as NSString).lastPathComponent
                    out.append("\(file): \(ns.substring(with: m.range(at: 2)))")
                }
            } else if let a = v as? [Any] { a.forEach(scan) } else if let d = v as? [String: Any] { d.values.forEach(scan) }
        }
        scan(asi)
        return out
    }

    /// One `crash` record: exception type, signal, termination, and the first frame in See's
    /// own code on the crashed thread.
    static func summaryRecord(_ clean: [String: Any], date: Date, source: String) -> Telemetry.Record {
        let body = clean["report"] as? [String: Any] ?? [:]
        let header = clean["header"] as? [String: Any] ?? [:]
        var tags: [String: String] = ["source": source]
        let exception = body["exception"] as? [String: Any]
        if let t = exception?["type"] as? String { tags["exception"] = t }
        if let s = exception?["signal"] as? String { tags["signal"] = s }
        if let term = body["termination"] as? [String: Any], let ind = term["indicator"] as? String { tags["termination"] = ind }
        if let v = header["app_version"] as? String { tags["app_version"] = v }
        if let os = header["os_version"] as? String { tags["os"] = os }
        if let loc = (body["fatalErrorLocation"] as? [String])?.first { tags["fatal_error"] = loc }
        if let site = crashedSite(body) { tags["site"] = site }
        return Telemetry.Record(date: date, kind: "crash", name: tags["exception"] ?? "crash", tags: tags)
    }

    static func crashedSite(_ body: [String: Any]) -> String? {
        guard let threads = body["threads"] as? [[String: Any]],
              let crashed = threads.first(where: { ($0["triggered"] as? Bool) == true }),
              let frames = crashed["frames"] as? [[String: Any]] else { return nil }
        let images = body["usedImages"] as? [[String: Any]] ?? []
        func imageName(_ f: [String: Any]) -> String? {
            guard let i = f["imageIndex"] as? Int, i < images.count else { return nil }
            return images[i]["name"] as? String
        }
        let own = frames.first { f in
            guard let n = imageName(f) else { return false }
            return n == "See" || n.hasPrefix("See") || n.hasPrefix("libSee")
        } ?? frames.first
        guard let f = own else { return nil }
        return [imageName(f), f["symbol"] as? String].compactMap { $0 }.joined(separator: " ")
    }
}

// MARK: - MetricKit

/// Receives MetricKit's daily metric payloads (launch time, hang time, CPU, memory, disk) and
/// diagnostic payloads (crashes, hangs, CPU and disk-write exceptions) and stores them
/// sanitized. MetricKit delivers what the system collected for See since the last delivery.
enum MetricKitReceiver {
    #if canImport(MetricKit)
    nonisolated(unsafe) private static var subscriber: Subscriber?

    static func start() {
        guard subscriber == nil else { return }
        let s = Subscriber()
        subscriber = s
        MXMetricManager.shared.add(s)
    }

    /// Exception messages can quote target content; keep only the format string and class.
    static let droppedKeys: Set<String> = ["composedMessage", "arguments", "virtualMemoryRegionInfo", "signpostData"]

    final class Subscriber: NSObject, MXMetricManagerSubscriber {
        func didReceive(_ payloads: [MXMetricPayload]) {
            guard Telemetry.isRecording else { return }
            let store = Telemetry.store
            for p in payloads {
                guard let obj = try? JSONSerialization.jsonObject(with: p.jsonRepresentation()) else { continue }
                let clean = TelemetrySanitizer.sanitizeJSON(obj, dropping: MetricKitReceiver.droppedKeys)
                let stamp = ISO8601DateFormatter().string(from: p.timeStampEnd)
                if let data = Telemetry.Store.json(clean) { store.queue.async { store.writeData(data, name: "metrics-\(stamp)", crash: false) } }
                store.append(Telemetry.Record(date: p.timeStampEnd, kind: "metrics", name: "metrickit",
                                              tags: ["app_version": p.latestApplicationVersion]))
            }
        }

        func didReceive(_ payloads: [MXDiagnosticPayload]) {
            guard Telemetry.isRecording else { return }
            let store = Telemetry.store
            for p in payloads {
                guard let obj = try? JSONSerialization.jsonObject(with: p.jsonRepresentation()) else { continue }
                let clean = TelemetrySanitizer.sanitizeJSON(obj, dropping: MetricKitReceiver.droppedKeys)
                let stamp = ISO8601DateFormatter().string(from: p.timeStampEnd)
                let crashes = p.crashDiagnostics ?? []
                let isCrash = !crashes.isEmpty
                if let data = Telemetry.Store.json(clean) { store.queue.async { store.writeData(data, name: "diagnostic-\(stamp)", crash: isCrash) } }
                for c in crashes {
                    var tags: [String: String] = ["source": "metrickit", "app_version": c.applicationVersion]
                    if let t = c.exceptionType { tags["exception_type"] = t.stringValue }
                    if let s = c.signal { tags["signal"] = s.stringValue }
                    if let r = c.terminationReason { tags["termination"] = TelemetrySanitizer.redact(r) }
                    store.append(Telemetry.Record(date: p.timeStampEnd, kind: "crash", name: "metrickit", tags: tags))
                }
                for h in p.hangDiagnostics ?? [] {
                    store.append(Telemetry.Record(date: p.timeStampEnd, kind: "diagnostic", name: "hang",
                                                  values: ["duration_ms": h.hangDuration.converted(to: .milliseconds).value]))
                }
                for _ in p.cpuExceptionDiagnostics ?? [] {
                    store.append(Telemetry.Record(date: p.timeStampEnd, kind: "diagnostic", name: "cpu_exception"))
                }
                for _ in p.diskWriteExceptionDiagnostics ?? [] {
                    store.append(Telemetry.Record(date: p.timeStampEnd, kind: "diagnostic", name: "disk_write_exception"))
                }
            }
        }
    }
    #else
    static func start() {}
    #endif
}
