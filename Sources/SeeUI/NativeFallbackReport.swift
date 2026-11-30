import Foundation
import SeeTelemetry
import SeeDecompiler

/// Native-vs-Ghidra totals across recorded sessions plus the current run, from the
/// `native_decompile` / `native_fallback_<reason>` session counters.
struct NativeFallbackReport: Equatable {
    var native = 0
    var fallbacks = 0
    /// Fallback count per reason (nil = an identifier this build does not know), largest first.
    var byReason: [(NativeFallbackReason?, Int)] = []
    var sessions = 0

    static func == (a: Self, b: Self) -> Bool { a.text == b.text }

    init() {}

    init(records: [Telemetry.Record], current: [String: Int]) {
        var counts: [String: Double] = [:]
        for r in records where r.kind == "session" {
            var any = false
            for (k, v) in r.values where k == "native_decompile" || k.hasPrefix("native_fallback") {
                counts[k, default: 0] += v
                any = true
            }
            if any { sessions += 1 }
        }
        for (k, v) in current where k == "native_decompile" || k.hasPrefix("native_fallback") { counts[k, default: 0] += Double(v) }
        native = Int(counts["native_decompile"] ?? 0)
        fallbacks = Int(counts["native_fallback"] ?? 0)
        var reasons: [String: Int] = [:]
        for (k, v) in counts where k.hasPrefix("native_fallback_") { reasons[String(k.dropFirst("native_fallback_".count)), default: 0] += Int(v) }
        byReason = reasons.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }
            .map { (NativeFallbackReason(rawValue: $0.key), $0.value) }
    }

    /// Plain-text report (Copy Report): counts and reasons only.
    var text: String {
        let total = native + fallbacks
        func pct(_ n: Int) -> String { total == 0 ? "0%" : String(format: "%.1f%%", Double(n) * 100 / Double(total)) }
        var s = "See native decompiler report\n"
        s += "Automatic decompilations: \(total) (sessions recorded: \(sessions), plus this run)\n"
        s += "Native: \(native) (\(pct(native)))\n"
        s += "Ghidra fallback: \(fallbacks) (\(pct(fallbacks)))\n"
        for (r, n) in byReason {
            s += "  \(r?.rawValue ?? "other"): \(n) (\(pct(n))) - native \(r?.summary ?? "unknown reason")\n"
        }
        return s
    }
}
