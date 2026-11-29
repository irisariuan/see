public import os

/// Signpost intervals for every pipeline stage (open, load, analyze, decompile). View in Instruments.
public enum Trace {
    public static let log = OSLog(subsystem: "dev.see", category: .pointsOfInterest)
    public static let signposter = OSSignposter(logHandle: log)

    @inlinable
    public static func interval<R, E: Error>(_ name: StaticString, _ body: () throws(E) -> R) throws(E) -> R {
        let state = signposter.beginInterval(name)
        defer { signposter.endInterval(name, state) }
        return try body()
    }
}
