public import Foundation
import Synchronization

/// Core counts and work distribution shared by the analysis, decompiler and loader pipelines.
public enum Parallel {
    /// Cores the scheduler may use (performance + efficiency).
    public static let activeCores: Int = ProcessInfo.processInfo.activeProcessorCount

    /// Performance cores (`hw.perflevel0.logicalcpu`), or all cores on symmetric machines.
    public static let performanceCores: Int = {
        var v: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctlbyname("hw.perflevel0.logicalcpu", &v, &size, nil, 0) == 0, v > 0 else { return activeCores }
        return Int(v)
    }()

    /// Workers for CPU-bound batch work: every active core (`SEE_WORKERS` overrides). Work is
    /// handed out in small dynamic chunks, so slower efficiency cores simply take fewer chunks
    /// instead of stretching the tail.
    public static let batchWorkers: Int = {
        if let s = ProcessInfo.processInfo.environment["SEE_WORKERS"], let n = Int(s), n > 0 { return n }
        return activeCores
    }()

    /// Run `body(worker)` on `workers` threads concurrently and wait for all of them.
    public static func run(workers: Int, _ body: (Int) -> Void) {
        let n = max(1, workers)
        if n == 1 { body(0); return }
        DispatchQueue.concurrentPerform(iterations: n, execute: body)
    }

    /// Parallel map over `count` items with dynamic chunking; results keep input order.
    public static func map<T>(count: Int, workers: Int = batchWorkers, grain: Int = 1, _ transform: (Int) -> T) -> [T] {
        guard count > 0 else { return [] }
        let slots = ResultSlots<T>(count: count)
        let queue = WorkQueue(count: count, grain: grain)
        run(workers: min(workers, (count + grain - 1) / grain)) { _ in
            while let r = queue.claim() { for i in r { slots[i] = transform(i) } }
        }
        return slots.collect()
    }
}

/// Lock-free dynamic work distribution: workers claim `grain`-sized index ranges from a shared
/// atomic cursor until the range is exhausted (handles skewed item costs without static splits).
public final class WorkQueue: Sendable {
    private let cursor = Atomic<Int>(0)
    public let count: Int
    public let grain: Int

    public init(count: Int, grain: Int = 1) {
        self.count = count
        self.grain = max(1, grain)
    }

    public func claim() -> Range<Int>? {
        let lo = cursor.wrappingAdd(grain, ordering: .relaxed).oldValue
        guard lo < count else { return nil }
        return lo..<min(count, lo + grain)
    }

    public var isExhausted: Bool { cursor.load(ordering: .relaxed) >= count }
}

/// Fixed-size output buffer that concurrent workers fill at distinct indices without locking.
public final class ResultSlots<T>: @unchecked Sendable {
    private let base: UnsafeMutablePointer<T?>
    public let count: Int

    public init(count: Int) {
        self.count = count
        base = .allocate(capacity: max(1, count))
        base.initialize(repeating: nil, count: count)
    }

    deinit {
        base.deinitialize(count: count)
        base.deallocate()
    }

    /// Each index must be written by at most one worker.
    public subscript(i: Int) -> T? {
        get { base[i] }
        set { base[i] = newValue }
    }

    /// Filled slots in index order.
    public func collect() -> [T] {
        var out: [T] = []
        out.reserveCapacity(count)
        for i in 0..<count { if let v = base[i] { out.append(v) } }
        return out
    }
}
