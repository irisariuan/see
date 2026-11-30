import Testing
import Foundation
@testable import SeeTelemetry

@Suite(.serialized) struct TelemetryTests {
    static func tempDir() -> URL {
        let d = FileManager.default.temporaryDirectory.appending(path: "see-telemetry-\(UUID().uuidString)", directoryHint: .isDirectory)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    static func flush() { Telemetry.store.queue.sync {} }

    @Test func sanitizerRemovesTargetContent() {
        let s = TelemetrySanitizer.redact("Failed to load /Users/me/Secret/app.bin at 0x100003f20 named 'licenseCheck' (uuid 12345678-1234-1234-1234-1234567890AB)")
        #expect(!s.contains("Secret") && !s.contains("app.bin") && !s.contains("licenseCheck") && !s.contains("100003f20") && !s.contains("12345678"))
        #expect(s.contains("<path>") && s.contains("<addr>") && s.contains("<text>") && s.contains("<uuid>"))
        #expect(TelemetrySanitizer.redact("/System/Library/Frameworks/AppKit.framework/AppKit").contains("AppKit.framework"))
        #expect(TelemetrySanitizer.redact(String(repeating: "x", count: 1000)).count <= 301)
        // Crash JSON keeps hex numbers (exception codes) but still redacts paths.
        let j = TelemetrySanitizer.sanitizeJSON(["codes": "0x0000000000000001", "path": "/Users/me/x.bin", "drop": "y"], dropping: ["drop"]) as? [String: Any]
        #expect(j?["codes"] as? String == "0x0000000000000001")
        #expect(j?["path"] as? String == "<path>")
        #expect(j?["drop"] == nil)
    }

    @Test func stderrLinesBecomeWarningsOnlyWhenTheyReadAsWarnings() {
        let line = "2026-11-30 14:04:46.952 See[22015:17981405] WARNING: Application performed a reentrant operation in its NSTableView delegate."
        #expect(StderrWarnings.warningMessage(line) == "WARNING: Application performed a reentrant operation in its NSTableView delegate.")
        #expect(StderrWarnings.warningMessage("2026-11-30 14:04:46.952 See[1:2] opened a window") == nil)
        #expect(StderrWarnings.warningMessage("") == nil)
    }

    @Test func recordsSummariesAndDelete() throws {
        let dir = Self.tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        Telemetry.configure(directory: dir)
        Telemetry.record(.init(kind: "launch", values: ["launch_ms": 420]))
        Telemetry.warning("framework", detail: "WARNING: thing at 0x1234567 in '/Users/me/a.bin'")
        Telemetry.warning("framework", detail: "WARNING: thing at 0x7654321 in '/Users/me/b.bin'")  // same after redaction
        Telemetry.hang(milliseconds: 400, site: "SeeUI DocumentModel.go(to:)")
        Telemetry.hang(milliseconds: 80, site: nil)  // below the record threshold: sampled only
        for ms in [10.0, 20, 30, 40, 1000] { Telemetry.measure("decompile", seconds: ms / 1000) }
        Telemetry.endSession()
        Self.flush()

        let s = Telemetry.summary()
        #expect(s.launches == 1 && s.hangs == 1 && s.warnings == 1 && s.crashes == 0 && s.bytes > 0)
        let records = Telemetry.recentRecords()
        let warning = try #require(records.first { $0.kind == "warning" })
        #expect(warning.tags["detail"] == "WARNING: thing at <addr> in <text>")
        let session = try #require(records.first { $0.kind == "session" })
        #expect(session.values["decompile_count"] == 5)
        #expect(session.values["decompile_p50_ms"] == 30)
        #expect(session.values["decompile_max_ms"] == 1000)
        #expect(session.values["warnings"] == 2)
        #expect(session.values["cpu_seconds"] != nil)
        #expect(session.tags["os"] != nil && session.tags["hw"] != nil)
        // Nothing target-derived anywhere in the file.
        let text = try String(contentsOf: dir.appending(path: "events.jsonl"), encoding: .utf8)
        #expect(!text.contains("/Users/") && !text.contains("a.bin"))

        Telemetry.deleteAll()
        #expect(Telemetry.summary().launches == 0)
    }

    @Test func disabledRecordsNothing() {
        let dir = Self.tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        Telemetry.configure(directory: dir)
        let was = UserDefaults.standard.object(forKey: Telemetry.enabledKey)
        Telemetry.isEnabled = false
        defer { UserDefaults.standard.set(was, forKey: Telemetry.enabledKey) }
        Telemetry.record(.init(kind: "launch"))
        Telemetry.warning("framework", detail: "x")
        Self.flush()
        #expect(!FileManager.default.fileExists(atPath: dir.appending(path: "events.jsonl").path))
    }

    @Test func importsSystemCrashReportsSanitizedAndOnce() throws {
        let dir = Self.tempDir(), reports = Self.tempDir()
        defer { try? FileManager.default.removeItem(at: dir); try? FileManager.default.removeItem(at: reports) }
        Telemetry.configure(directory: dir)
        let header = #"{"app_name":"See","bundleID":"dev.see.app","app_version":"0.1.0","os_version":"macOS 27.2","incident_id":"ABC","slice_uuid":"X"}"#
        let body: [String: Any] = [
            "procPath": NSHomeDirectory() + "/Coding/see/See.app/Contents/MacOS/See",
            "crashReporterKey": "device-unique",
            "exception": ["type": "EXC_BREAKPOINT", "signal": "SIGTRAP", "codes": "0x0000000000000001, 0x00000001a2b3c4d5"],
            "termination": ["indicator": "Trace/BPT trap: 5"],
            "asi": ["libswiftCore.dylib": ["SeeUI/DocumentModel.swift:120: Fatal error: no function named licenseCheck"]],
            "vmRegionInfo": "mapped file /Users/me/Secret/app.bin",
            "usedImages": [["name": "See", "path": "/Users/me/See.app/Contents/MacOS/See"], ["name": "libswiftCore.dylib", "path": "/usr/lib/swift/libswiftCore.dylib"]],
            "threads": [["triggered": true, "frames": [["imageIndex": 1, "symbol": "_assertionFailure"], ["imageIndex": 0, "symbol": "DocumentModel.go(to:)"]]]],
        ]
        let bodyText = String(decoding: try JSONSerialization.data(withJSONObject: body), as: UTF8.self)
        try (header + "\n" + bodyText).write(to: reports.appending(path: "See-2026-11-30-140000.ips"), atomically: true, encoding: .utf8)
        try (header.replacingOccurrences(of: "dev.see.app", with: "com.other") + "\n{}").write(to: reports.appending(path: "See-2026-11-30-150000.ips"), atomically: true, encoding: .utf8)
        try "not a report".write(to: reports.appending(path: "Other-2026-11-30.ips"), atomically: true, encoding: .utf8)

        let n = Telemetry.store.queue.sync { CrashReports.importSystemReports(into: Telemetry.store, from: [reports]) }
        #expect(n == 1)
        #expect(Telemetry.store.queue.sync { CrashReports.importSystemReports(into: Telemetry.store, from: [reports]) } == 0)
        Self.flush()

        let saved = try String(contentsOf: dir.appending(path: "crashes/See-2026-11-30-140000.json"), encoding: .utf8)
        for secret in ["licenseCheck", "Secret", "app.bin", "device-unique", "ABC", NSHomeDirectory()] { #expect(!saved.contains(secret), "\(secret) leaked") }
        #expect(saved.contains("DocumentModel.swift:120: Fatal error"))
        #expect(saved.contains("0x00000001a2b3c4d5"))
        #expect(saved.contains("/usr/lib/swift/libswiftCore.dylib"))

        let crash = try #require(Telemetry.recentRecords().first { $0.kind == "crash" })
        #expect(crash.tags["exception"] == "EXC_BREAKPOINT")
        #expect(crash.tags["fatal_error"] == "DocumentModel.swift:120: Fatal error")
        #expect(crash.tags["site"] == "See DocumentModel.go(to:)")
        #expect(Telemetry.summary().crashes == 1)

        // Deleting keeps the imported list, so the report is not imported again.
        Telemetry.deleteAll()
        #expect(Telemetry.store.queue.sync { CrashReports.importSystemReports(into: Telemetry.store, from: [reports]) } == 0)
    }

    @Test func percentiles() throws {
        let d = try #require(Telemetry.Store.distribution((1...100).map(Double.init)))
        #expect(d.count == 100 && d.max == 100)
        #expect(abs(d.p50 - 50.5) <= 1 && abs(d.p90 - 90) <= 1 && abs(d.p99 - 99) <= 1)
        #expect(Telemetry.Store.distribution([]) == nil)
    }
}
