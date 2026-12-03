public import Foundation

/// The parser and the tree walkers recurse once per nesting level. Minified bundles nest deeply
/// (long `a?b:c?d:…` chains, IIFEs inside IIFEs), deeper than the 512 KiB stacks of secondary and
/// cooperative-pool threads, so heavy work runs on a dedicated thread with a large stack.
public enum JSStack {
    public static let stackSize = 256 << 20

    /// Run `body` on a large-stack thread and wait for it.
    public static func run<T: Sendable>(_ body: @escaping @Sendable () -> T) -> T {
        let box = ResultBox<T>()
        let done = DispatchSemaphore(value: 0)
        let t = Thread {
            box.value = body()
            done.signal()
        }
        t.stackSize = stackSize
        t.qualityOfService = .userInitiated
        t.start()
        done.wait()
        return box.value!
    }

    /// Async variant: suspends instead of blocking the caller's thread.
    public static func run<T: Sendable>(_ body: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { (k: CheckedContinuation<T, Never>) in
            let t = Thread { k.resume(returning: body()) }
            t.stackSize = stackSize
            t.qualityOfService = .userInitiated
            t.start()
        }
    }

    final class ResultBox<T>: @unchecked Sendable { var value: T? }
}
