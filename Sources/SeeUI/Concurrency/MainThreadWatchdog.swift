import Foundation
import os
import Darwin
import Synchronization
import SeeTelemetry

/// Main-thread hang detector.
///
/// A watchdog thread pings the main queue. When a ping stays unanswered for longer than
/// `threshold`, it logs the hang with its duration to the `dev.see.app` / `Hang` log, keeps it
/// in `hangs` and reports it to `Telemetry` (local diagnostics).
///
/// Debug builds poll every 5 ms with a 50 ms threshold and sample the main thread's stack
/// (SIGUSR2 + `backtrace`). Release builds poll every 50 ms with a 250 ms threshold, sample
/// the stack only once a hang passes 1 s (rare, so its cost doesn't matter), and run only while
/// diagnostics recording is on. Stacks hold See's own symbols, never target content. Set
/// `SEE_HANG_DETECTOR=0` to turn it off, `SEE_HANG_MS` to change the threshold.
public nonisolated enum HangDetector {
    nonisolated public struct Hang: Sendable, CustomStringConvertible {
        public var duration: Duration
        /// Symbolicated frames of the main thread, sampled while it was busy (innermost first).
        public var stack: [String]
        /// First frame inside See's own modules: where to look.
        public var site: String? {
            // Debug app builds put See's code in `See.debug.dylib`; SwiftPM builds in per-module images.
            stack.first { f in ["See.debug.dylib", "SeeUI", "SeeTools", "SeeAnalysis", "SeeDecompiler", "See "].contains { f.contains($0) } }
        }
        public var description: String {
            "main thread busy \(duration.formatted(.units(allowed: [.milliseconds]))) at \(site ?? stack.first ?? "?")"
        }
    }

    /// Start the detector for the app (honours SEE_HANG_DETECTOR / SEE_HANG_MS). Release
    /// builds run it only while diagnostics recording is on.
    @MainActor public static func startForApp() {
        let env = ProcessInfo.processInfo.environment
        guard env["SEE_HANG_DETECTOR"] != "0" else { return }
        #if DEBUG
        let ms = Int(env["SEE_HANG_MS"] ?? "") ?? 50
        start(threshold: .milliseconds(ms))
        #else
        guard Telemetry.isEnabled else { return }
        let ms = Int(env["SEE_HANG_MS"] ?? "") ?? 250
        start(threshold: .milliseconds(ms), poll: .milliseconds(50))
        #endif
    }

    /// Start (or retune) the detector. Must be called on the main thread.
    @MainActor public static func start(threshold: Duration = .milliseconds(50), poll: Duration = .milliseconds(5)) {
        Watchdog.shared.start(threshold: threshold, poll: poll)
    }

    public static func stop() { Watchdog.shared.stop() }

    /// Hangs recorded since start (or the last `reset`), oldest first.
    public static var hangs: [Hang] { Watchdog.shared.recorded }

    public static func reset() { Watchdog.shared.reset() }

    public static var isRunning: Bool { Watchdog.shared.isRunning }
}

nonisolated private let stackCapacity: Int32 = 96
nonisolated(unsafe) private let stackBuffer = UnsafeMutablePointer<UnsafeMutableRawPointer?>.allocate(capacity: Int(stackCapacity))
nonisolated private let stackDepth = Atomic<Int32>(0)
nonisolated private let stackReady = Atomic<Bool>(false)

/// SIGUSR2 handler, run on the main thread: record its stack into the preallocated buffer.
nonisolated private func sampleHandler(_: Int32) {
    let n = backtrace(stackBuffer, stackCapacity)
    stackDepth.store(n, ordering: .relaxed)
    stackReady.store(true, ordering: .releasing)
}

nonisolated private final class Watchdog: @unchecked Sendable {
    static let shared = Watchdog()
    private let log = Logger(subsystem: "dev.see.app", category: "Hang")
    private let lock = NSLock()
    private var running = false
    private var generation = 0
    private var threshold: Duration = .milliseconds(50)
    private var pollMicroseconds: UInt32 = 5_000
    private var mainThread: pthread_t?
    private var hangs: [HangDetector.Hang] = []
    // Ping state (guarded by lock).
    private var pingSent: ContinuousClock.Instant?
    private var sampled: [String]?
    /// How long the main thread must be busy before its stack is sampled.
    #if DEBUG
    private let sampleAfter: Duration = .zero
    #else
    private let sampleAfter: Duration = .seconds(1)
    #endif

    var isRunning: Bool { lock.withLock { running } }
    var recorded: [HangDetector.Hang] { lock.withLock { hangs } }
    func reset() { lock.withLock { hangs.removeAll() } }

    @MainActor func start(threshold: Duration, poll: Duration) {
        lock.lock()
        self.threshold = threshold
        let (sec, atto) = poll.components
        pollMicroseconds = UInt32(max(1_000, min(1_000_000, sec * 1_000_000 + atto / 1_000_000_000_000)))
        if running { lock.unlock(); return }
        running = true
        generation += 1
        let gen = generation
        mainThread = pthread_self()
        lock.unlock()
        do {
            var action = sigaction()
            action.__sigaction_u.__sa_handler = sampleHandler
            action.sa_flags = SA_RESTART
            sigemptyset(&action.sa_mask)
            sigaction(SIGUSR2, &action, nil)
        }
        let t = Thread { [self] in loop(gen) }
        t.name = "dev.see.hang-watchdog"
        t.qualityOfService = .userInteractive
        t.start()
    }

    func stop() { lock.withLock { running = false; generation += 1 } }

    private func loop(_ gen: Int) {
        let clock = ContinuousClock()
        while true {
            usleep(lock.withLock { pollMicroseconds })
            lock.lock()
            guard running, generation == gen else { lock.unlock(); return }
            if let sent = pingSent {
                let busy = clock.now - sent
                let needSample = busy >= max(threshold, sampleAfter) && sampled == nil
                let thread = mainThread
                lock.unlock()
                if needSample, let thread { sample(thread) }
                continue
            }
            let sent = clock.now
            pingSent = sent
            sampled = nil
            lock.unlock()
            DispatchQueue.main.async { [self] in pong(sent: sent, clock: clock) }
        }
    }

    private func pong(sent: ContinuousClock.Instant, clock: ContinuousClock) {
        let busy = clock.now - sent
        lock.lock()
        pingSent = nil
        let stack = sampled
        sampled = nil
        let report = busy >= threshold
        var hang: HangDetector.Hang?
        if report {
            let h = HangDetector.Hang(duration: busy, stack: stack ?? [])
            hangs.append(h)
            if hangs.count > 200 { hangs.removeFirst(hangs.count - 200) }
            hang = h
        }
        lock.unlock()
        if let hang {
            log.error("\(hang.description, privacy: .public)\n\(hang.stack.prefix(24).joined(separator: "\n"), privacy: .public)")
            let (sec, atto) = hang.duration.components
            Telemetry.hang(milliseconds: Double(sec) * 1000 + Double(atto) / 1e15, site: (hang.site ?? hang.stack.first).map(Self.symbol))  // innermost frame when no See frame was on the stack
        }
    }

    /// `backtrace_symbols` line → module and symbol (`SeeUI  $s5SeeUI...`), without the frame
    /// number and address.
    static func symbol(_ frame: String) -> String {
        let parts = frame.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 4 else { return frame }
        let symbol = parts[3...].prefix { $0 != "+" }.joined(separator: " ")
        return "\(parts[1]) \(symbol)"
    }

    private func sample(_ thread: pthread_t) {
        stackReady.store(false, ordering: .relaxed)
        guard pthread_kill(thread, SIGUSR2) == 0 else { return }
        var waited = 0
        while !stackReady.load(ordering: .acquiring), waited < 50 { usleep(1_000); waited += 1 }
        var frames: [String] = []
        if stackReady.load(ordering: .acquiring) {
            let n = stackDepth.load(ordering: .relaxed)
            if let symbols = backtrace_symbols(stackBuffer, n) {
                for i in 0..<Int(n) { if let s = symbols[i] { frames.append(String(cString: s)) } }
                free(symbols)
            }
            // Skip the handler and signal trampoline frames.
            if let i = frames.firstIndex(where: { $0.contains("_sigtramp") }) { frames.removeFirst(i + 1) }
        }
        lock.withLock { if pingSent != nil, sampled == nil { sampled = frames } }
    }
}
