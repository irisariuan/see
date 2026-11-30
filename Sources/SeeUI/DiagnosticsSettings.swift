import SwiftUI
import AppKit
import SeeTelemetry

/// App entry points for local diagnostics (the app target links SeeUI only).
public enum AppDiagnostics {
    /// Call first in `applicationDidFinishLaunching`.
    @MainActor public static func start() {
        Telemetry.startForApp()
        HangDetector.startForApp()
    }

    /// Call in `applicationWillTerminate`: writes this run's summary.
    public static func end() { Telemetry.endSession() }
}

/// Settings → Diagnostics: what is recorded, the recorded counts, recent records, and
/// reveal / export / delete. Everything stays on this Mac.
struct DiagnosticsSettings: View {
    @AppStorage("telemetryEnabled") private var enabled = true
    @State private var summary: Telemetry.Summary?
    @State private var records: [Telemetry.Record] = []
    @State private var confirmDelete = false

    var body: some View {
        Form {
            Section {
                Toggle("Record performance, warnings and crash reports", isOn: $enabled)
                Text("Diagnostics stay on this Mac. See records timings, counts, warning kinds and crash reports for itself, with the app version, macOS version and hardware model. It never records anything from the binaries you open: no file names or paths, symbols, strings, addresses or code. Changes take effect at next launch.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("Recorded") {
                if let s = summary {
                    LabeledContent("Launches", value: "\(s.launches)")
                    LabeledContent("Crashes", value: s.lastCrash.map { "\(s.crashes) · last \($0.formatted(date: .abbreviated, time: .shortened))" } ?? "\(s.crashes)")
                    LabeledContent("Main-thread hangs over 250 ms", value: "\(s.hangs)")
                    LabeledContent("Distinct warnings", value: "\(s.warnings)")
                    LabeledContent("Size on disk", value: ByteCountFormatter.string(fromByteCount: Int64(s.bytes), countStyle: .file))
                } else {
                    ProgressView().controlSize(.small)
                }
                HStack {
                    Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([Telemetry.directory]) }
                    Button("Export…", action: export)
                    Spacer()
                    Button("Delete All…", role: .destructive) { confirmDelete = true }
                }
            }
            Section("Recent") {
                if records.isEmpty { Text("Nothing recorded yet.").foregroundStyle(.secondary) }
                ForEach(Array(records.prefix(40).enumerated()), id: \.offset) { _, r in
                    HStack(alignment: .firstTextBaseline) {
                        Image(systemName: Self.symbol(r.kind)).foregroundStyle(Self.tint(r.kind)).frame(width: 16)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(Self.title(r)).lineLimit(2)
                            Text(r.date.formatted(date: .abbreviated, time: .standard)).font(.caption).foregroundStyle(.tertiary)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .task { await reload() }
        .confirmationDialog("Delete all diagnostics?", isPresented: $confirmDelete) {
            Button("Delete All", role: .destructive) {
                Task {
                    await Background.run("deleteDiagnostics") { Telemetry.deleteAll() }
                    await reload()
                }
            }
        } message: {
            Text("Removes every recorded measurement, warning and crash report. This cannot be undone.")
        }
    }

    private func reload() async {
        let (s, r) = await Background.run("loadDiagnostics") { (Telemetry.summary(), Telemetry.recentRecords(limit: 200)) }
        summary = s
        records = r
    }

    private func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "See Diagnostics \(Date().formatted(.iso8601.year().month().day()))"
        panel.message = "Export a copy of See's diagnostics folder."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task {
            let error: String? = await Background.run("exportDiagnostics") {
                do { try Telemetry.export(to: url); return nil } catch { return error.localizedDescription }
            }
            if let error {
                let alert = NSAlert()
                alert.messageText = "Could Not Export Diagnostics"
                alert.informativeText = error
                alert.runModal()
            }
        }
    }

    static func symbol(_ kind: String) -> String {
        switch kind {
        case "crash": "exclamationmark.octagon"
        case "hang": "hourglass"
        case "warning": "exclamationmark.triangle"
        case "analysis": "cpu"
        case "launch": "power"
        case "session": "chart.bar"
        default: "doc.text"
        }
    }

    static func tint(_ kind: String) -> Color {
        switch kind {
        case "crash": .red
        case "hang", "warning": .orange
        default: .secondary
        }
    }

    static func title(_ r: Telemetry.Record) -> String {
        func ms(_ k: String) -> String { r.values[k].map { String(format: "%.0f ms", $0) } ?? "?" }
        switch r.kind {
        case "launch": return "Launch · \(ms("launch_ms"))"
        case "session":
            let n = Int(r.values["decompile_count"] ?? 0)
            let mem = r.values["peak_memory_mb"].map { String(format: "%.0f MB peak", $0) } ?? ""
            return "Session · \(n) decompiles\(n > 0 ? ", p90 \(ms("decompile_p90_ms"))" : "") · \(mem)"
        case "analysis":
            let wall = r.values["wall_s"].map { String(format: "%.2f s", $0) } ?? "?"
            return "Analysis · \(r.tags["format"] ?? "") \(r.tags["arch"] ?? "") · \(r.tags["functions"] ?? "") functions · \(wall)"
        case "hang": return "Main thread busy \(ms("duration_ms"))\(r.tags["site"].map { " · \($0)" } ?? "")"
        case "warning": return "\(r.name ?? "warning"): \(r.tags["detail"] ?? "")"
        case "crash":
            let parts = [r.tags["exception"] ?? r.tags["exception_type"], r.tags["signal"], r.tags["fatal_error"], r.tags["site"]].compactMap { $0 }
            return "Crash · " + (parts.isEmpty ? "details in the crashes folder" : parts.joined(separator: " · "))
        case "diagnostic": return "MetricKit · \(r.name ?? "")"
        case "metrics": return "MetricKit daily metrics"
        default: return r.kind
        }
    }
}
