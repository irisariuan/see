import Foundation
import os

/// The UI's one way to get work off the main actor.
///
/// - `Background.run` runs synchronous engine work on the global concurrent executor. It is a
///   structured call: cancelling the calling task is visible to the work (`Task.isCancelled`),
///   unlike `Task.detached`, which loses it.
/// - `LatestTask` owns a view model's in-flight job: starting a new one cancels the previous
///   one, and only the latest job may apply its result (latest wins).
/// - `EditQueue` applies program edits in order on a background queue, so the main actor never
///   waits on persistence, re-analysis or engine locks after an edit.
/// - `IncrementalFilter` filters large lists off the main actor and publishes partial results.
nonisolated enum Background {
    static let signposter = OSSignposter(subsystem: "dev.see.app", category: "UIBackground")

    /// Run `work` on the global concurrent executor, never on the main actor. Each call is an
    /// `os_signpost` interval named `name` (Instruments: Points of Interest / UIBackground).
    @concurrent
    static func run<T: Sendable, E: Error>(_ name: StaticString = "work",
                                           _ work: @Sendable () throws(E) -> T) async throws(E) -> T {
        let state = signposter.beginInterval(name, id: signposter.makeSignpostID())
        defer { signposter.endInterval(name, state) }
        return try work()
    }
}

/// One cancellable job slot owned by a view model. `start` cancels the job in flight; a job
/// asks `isCurrent()` before publishing, so a stale result is never applied.
@MainActor
final class LatestTask {
    private var task: Task<Void, Never>?
    private(set) var generation = 0

    /// True while a job started here has not finished or been superseded.
    var isRunning: Bool { task != nil }

    deinit { task?.cancel() }

    func cancel() {
        task?.cancel()
        task = nil
        generation &+= 1
    }

    /// Start `operation` after an optional debounce, cancelling the previous job.
    func start(debounce: Duration? = nil, priority: TaskPriority? = nil,
               _ operation: @escaping @MainActor (_ isCurrent: @escaping @MainActor @Sendable () -> Bool) async -> Void) {
        task?.cancel()
        generation &+= 1
        let gen = generation
        task = Task(priority: priority) { [weak self] in
            if let debounce {
                try? await Task.sleep(for: debounce)
                if Task.isCancelled { return }
            }
            await operation { [weak self] in !Task.isCancelled && self?.generation == gen }
            if let self, self.generation == gen { self.task = nil }
        }
    }

    /// Compute `work` off the main actor, then `apply` its result on the main actor if this is
    /// still the latest job.
    func run<T: Sendable>(name: StaticString = "work", debounce: Duration? = nil, priority: TaskPriority = .userInitiated,
                          _ work: @escaping @Sendable () -> T, apply: @escaping @MainActor (T) -> Void) {
        start(debounce: debounce, priority: priority) { isCurrent in
            let value = await Background.run(name, work)
            guard isCurrent() else { return }
            apply(value)
        }
    }

    /// Wait for the job in flight (tests and teardown).
    func wait() async {
        while let t = task {
            await t.value
            if task == t { break }
        }
    }
}

/// Program edits from the UI, applied in FIFO order on one background queue. Order matters:
/// the program's undo stack (shared with attached agents) sees exactly the sequence the user
/// made. Edit observers (persistence, decompiler invalidation, re-analysis after a patch) run
/// on this queue, not on the main actor.
nonisolated final class EditQueue: Sendable {
    private let queue: DispatchQueue

    init(label: String) {
        queue = DispatchQueue(label: label, qos: .userInitiated)
    }

    /// Enqueue `work` and return immediately.
    func async(_ name: StaticString = "edit", _ work: @escaping @Sendable () -> Void) {
        queue.async {
            let state = Background.signposter.beginInterval(name, id: Background.signposter.makeSignpostID())
            work()
            Background.signposter.endInterval(name, state)
        }
    }

    /// Enqueue `work` and await its result (after every edit enqueued before it).
    func perform<T: Sendable>(_ name: StaticString = "edit", _ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { (c: CheckedContinuation<T, Never>) in
            async(name) { c.resume(returning: work()) }
        }
    }

    /// Wait until every edit enqueued so far has been applied.
    func drain() async { await perform("drain") { () } }

    /// Blocking drain, for app termination only (the process is about to exit).
    func drainBlocking() { queue.sync {} }
}

/// Filters large arrays off the main actor in chunks, checking for cancellation between chunks
/// and publishing the running result so long lists fill in progressively.
nonisolated enum IncrementalFilter {
    /// Returns the full result, or nil when the task was cancelled. `publish` receives partial
    /// results at most every `interval` (never the final result: the caller applies that).
    @concurrent
    static func run<T: Sendable>(_ items: [T], chunk: Int = 4096, limit: Int = .max,
                                 interval: Duration = .milliseconds(60),
                                 publish: (@MainActor @Sendable ([T]) -> Void)? = nil,
                                 _ include: @Sendable (T) -> Bool) async -> [T]? {
        let state = Background.signposter.beginInterval("filter", id: Background.signposter.makeSignpostID())
        defer { Background.signposter.endInterval("filter", state) }
        var out: [T] = []
        let clock = ContinuousClock()
        var lastPublish = clock.now
        var start = 0
        while start < items.count {
            if Task.isCancelled { return nil }
            let end = min(items.count, start + chunk)
            for i in start..<end where include(items[i]) {
                out.append(items[i])
                if out.count >= limit { return out }
            }
            start = end
            if let publish, start < items.count, clock.now - lastPublish >= interval {
                lastPublish = clock.now
                let partial = out
                await MainActor.run { publish(partial) }
            }
        }
        return Task.isCancelled ? nil : out
    }
}
