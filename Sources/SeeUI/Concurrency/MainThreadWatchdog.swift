import Foundation
import os
#if DEBUG
import Darwin
import Synchronization
#endif

/// Debug-only main-thread hang detector.
///
/// A watchdog thread pings the main queue every few milliseconds. When a ping stays
/// unanswered for longer than `threshold` (50 ms by default), it samples the main thread's
/// stack (SIGUSR2 + `backtrace`), and when the main thread comes back it logs the hang with
/// its duration and stack to the `dev.see.app` / `Hang` log and keeps it in `hangs`.
///
/// The app starts it in Debug builds (`startForApp`); set `SEE_HANG_DETECTOR=0` to turn it
/// off, `SEE_HANG_MS` to change the threshold. In Release builds every entry point is a no-op.
public nonisolated enum HangDetector {
    nonisolated public struct Hang: Sendable, CustomStringConvertible {
        public var duration: Duration
        /// Symbolicated frames of the main thread, sampled while it was busy (innermost first).
        public var stack: [String]
        /// First frame inside See's own modules: where to look.
        public var site: String? {
            stack.first { $0.contains("SeeUI") || $0.contains("SeeTools") || $0.contains("SeeAnalysis") || $0.contains("SeeDecompiler") || $0.contains("See ") }
        }
        public var description: String {
            "main thread busy \(duration.formatted(.units(allowed: [.milliseconds]))) at \(site ?? stack.first ?? "?")"
        }
    }

    /// Start the detector for the app (Debug builds only; honours SEE_HANG_DETECTOR / SEE_HANG_MS).
    @MainActor public static func startForApp() {
        #if DEBUG
        let env = ProcessInfo.processInfo.environment
        guard env["SEE_HANG_DETECTOR"] != "0" else { return }
        let ms = Int(env["SEE_HANG_MS"] ?? "") ?? 50
        start(threshold: .milliseconds(ms))
        #endif
    }

    /// Start (or retune) the detector. Must be called on the main thread.
    @MainActor public static func start(threshold: Duration = .milliseconds(50)) {
        #if DEBUG
        Watchdog.shared.start(threshold: threshold)
        #endif
    }

    public static func stop() {
        #if DEBUG
        Watchdog.shared.stop()
        #endif
    }

    /// Hangs recorded since start (or the last `reset`), oldest first.
    public static var hangs: [Hang] {
        #if DEBUG
        Watchdog.shared.recorded
        #else
        []
        #endif
    }

    public static func reset() {
        #if DEBUG
        Watchdog.shared.reset()
        #endif
    }

    public static var isRunning: Bool {
        #if DEBUG
        Watchdog.shared.isRunning
        #else
        false
        #endif
    }
}

#if DEBUG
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
    private var mainThread: pthread_t?
    private var hangs: [HangDetector.Hang] = []
    // Ping state (guarded by lock).
    private var pingSent: ContinuousClock.Instant?
    private var sampled: [String]?

    var isRunning: Bool { lock.withLock { running } }
    var recorded: [HangDetector.Hang] { lock.withLock { hangs } }
    func reset() { lock.withLock { hangs.removeAll() } }

    @MainActor func start(threshold: Duration) {
        lock.lock()
        self.threshold = threshold
        if running { lock.unlock(); return }
        running = true
        generation += 1
        let gen = generation
        mainThread = pthread_self()
        lock.unlock()
        var action = sigaction()
        action.__sigaction_u.__sa_handler = sampleHandler
        action.sa_flags = SA_RESTART
        sigemptyset(&action.sa_mask)
        sigaction(SIGUSR2, &action, nil)
        let t = Thread { [self] in loop(gen) }
        t.name = "dev.see.hang-watchdog"
        t.qualityOfService = .userInteractive
        t.start()
    }

    func stop() { lock.withLock { running = false; generation += 1 } }

    private func loop(_ gen: Int) {
        let clock = ContinuousClock()
        while true {
            usleep(5_000)
            lock.lock()
            guard running, generation == gen else { lock.unlock(); return }
            if let sent = pingSent {
                let busy = clock.now - sent
                let needSample = busy >= threshold && sampled == nil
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
        }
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
                // Skip the handler and signal trampoline frames.
                for i in 0..<Int(n) { if let s = symbols[i] { frames.append(String(cString: s)) } }
                free(symbols)
            }
            if let i = frames.firstIndex(where: { $0.contains("_sigtramp") }) { frames.removeFirst(i + 1) }
        }
        lock.withLock { if pingSent != nil, sampled == nil { sampled = frames } }
    }
}
#endif
