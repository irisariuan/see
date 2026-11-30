import Foundation
import Darwin

/// Captures warnings that frameworks print to stderr (for example AppKit's "reentrant
/// operation in its NSTableView delegate") as `warning` records of kind `framework`.
///
/// stderr is passed through unchanged: a pipe replaces fd 2, and a reader thread copies every
/// byte to the original stderr before looking at it. Only lines that read as warnings or
/// errors are recorded, redacted (paths, addresses and quoted text removed), and each distinct
/// message once per run (repeats are counted).
enum StderrWarnings {
    nonisolated(unsafe) private static var started = false
    static let keywords = ["warning", "error", "fail", "unable", "deprecated", "assert", "invalid", "violation"]

    static func start() {
        guard !started else { return }
        started = true
        var fds: [Int32] = [0, 0]
        guard pipe(&fds) == 0 else { return }
        let original = dup(STDERR_FILENO)
        guard original >= 0, dup2(fds[1], STDERR_FILENO) >= 0 else { return }
        close(fds[1])
        let reader = fds[0]
        let t = Thread {
            var pending = Data()
            var buf = [UInt8](repeating: 0, count: 8192)
            while true {
                let n = read(reader, &buf, buf.count)
                if n <= 0 { break }
                buf.withUnsafeBufferPointer { p in
                    var off = 0
                    while off < n {
                        let w = write(original, p.baseAddress! + off, n - off)
                        if w <= 0 { break }
                        off += w
                    }
                }
                pending.append(contentsOf: buf[0..<n])
                while let nl = pending.firstIndex(of: 0x0A) {
                    let line = String(decoding: pending[pending.startIndex..<nl], as: UTF8.self)
                    pending.removeSubrange(pending.startIndex...nl)
                    if let message = warningMessage(line) { Telemetry.warning("framework", detail: message) }
                }
                if pending.count > 16_384 { pending.removeAll() }
            }
        }
        t.name = "dev.see.telemetry.stderr"
        t.qualityOfService = .utility
        t.start()
    }

    /// The message of a stderr line when it reads as a warning: the NSLog prefix
    /// (`date time Process[pid:tid] `) is removed. Nil for anything else.
    static func warningMessage(_ line: String) -> String? {
        var s = Substring(line).trimmingCharacters(in: .whitespaces)[...]
        if let r = s.range(of: #"^\d{4}-\d{2}-\d{2} [\d:.+]+ \S+\[\d+:[0-9a-fx]+\] "#, options: .regularExpression) {
            s = s[r.upperBound...]
        }
        guard !s.isEmpty else { return nil }
        let lower = s.lowercased()
        guard keywords.contains(where: lower.contains) else { return nil }
        return String(s)
    }
}
