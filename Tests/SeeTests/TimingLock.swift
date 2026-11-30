/// Keeps timing-gated tests from overlapping CPU-heavy ones (the native-vs-Ghidra bench, whose
/// child processes saturate every core; whole-binary sweeps). Heavy tests hold it exclusively;
/// tests that assert on wall time hold it shared (they still run alongside each other and
/// everything else).
actor TimingLock {
    static let shared = TimingLock()

    private var readers = 0
    private var writer = false
    private var waiting: [(exclusive: Bool, resume: CheckedContinuation<Void, Never>)] = []

    private func acquire(exclusive: Bool) async {
        if canEnter(exclusive) { enter(exclusive); return }
        await withCheckedContinuation { waiting.append((exclusive, $0)) }
    }

    private func canEnter(_ exclusive: Bool) -> Bool {
        exclusive ? !writer && readers == 0 : !writer && !waiting.contains { $0.exclusive }
    }

    private func enter(_ exclusive: Bool) {
        if exclusive { writer = true } else { readers += 1 }
    }

    private func release(exclusive: Bool) {
        if exclusive { writer = false } else { readers -= 1 }
        // Wake in order: a waiting writer first once free, otherwise every reader up to the
        // next writer.
        while let next = waiting.first {
            let ok = next.exclusive ? !writer && readers == 0 : !writer
            guard ok else { break }
            waiting.removeFirst()
            enter(next.exclusive)
            next.resume.resume()
            if next.exclusive { break }
        }
    }

    static func exclusive<T>(_ body: () async throws -> T) async rethrows -> T {
        await shared.acquire(exclusive: true)
        do { let r = try await body(); await shared.release(exclusive: true); return r }
        catch { await shared.release(exclusive: true); throw error }
    }

    static func timed<T>(_ body: () async throws -> T) async rethrows -> T {
        await shared.acquire(exclusive: false)
        do { let r = try await body(); await shared.release(exclusive: false); return r }
        catch { await shared.release(exclusive: false); throw error }
    }
}
