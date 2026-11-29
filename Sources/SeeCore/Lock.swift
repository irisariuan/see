import Synchronization

/// Small helpers around `Mutex` for state shared between analysis workers and the UI.
public final class Locked<Value: ~Copyable>: @unchecked Sendable {
    private let mutex: Mutex<Value>
    public init(_ value: consuming sending Value) { mutex = Mutex(value) }
    public func withLock<R, E: Error>(_ body: (inout sending Value) throws(E) -> sending R) throws(E) -> sending R {
        try mutex.withLock(body)
    }
}

/// Fixed-capacity LRU cache, safe for concurrent use.
public final class LRUCache<Key: Hashable & Sendable, Value: Sendable>: Sendable {
    private struct State {
        var map: [Key: (value: Value, tick: UInt64)] = [:]
        var tick: UInt64 = 0
    }
    private let state = Mutex(State())
    public let capacity: Int

    public init(capacity: Int) { self.capacity = max(1, capacity) }

    public func get(_ key: Key) -> Value? {
        state.withLock { s in
            guard let e = s.map[key] else { return nil }
            s.tick &+= 1
            s.map[key] = (e.value, s.tick)
            return e.value
        }
    }

    public func set(_ key: Key, _ value: Value) {
        state.withLock { s in
            s.tick &+= 1
            s.map[key] = (value, s.tick)
            if s.map.count > capacity {
                // Evict the oldest ~10% in one pass to amortise the scan.
                let drop = max(1, capacity / 10)
                let victims = s.map.sorted { $0.value.tick < $1.value.tick }.prefix(drop).map(\.key)
                for k in victims { s.map.removeValue(forKey: k) }
            }
        }
    }

    public func remove(_ key: Key) { state.withLock { _ = $0.map.removeValue(forKey: key) } }
    public func removeAll(where predicate: (Key) -> Bool) {
        state.withLock { s in s.map = s.map.filter { !predicate($0.key) } }
    }
    public func removeAll() { state.withLock { $0.map.removeAll() } }
    public var count: Int { state.withLock { $0.map.count } }
}
