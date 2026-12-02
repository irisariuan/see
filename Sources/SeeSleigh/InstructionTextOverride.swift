public import SeeCore
import Synchronization

/// Per-image replacement of SLEIGH instruction text. Managed bytecode (JVM, Dalvik) refers to
/// constant-pool and table indices that SLEIGH can only print as numbers; the loader knows the
/// names and registers a provider here. Every engine whose `owner` is that image uses it.
public enum InstructionTextOverride {
    /// Mnemonic and operand text for the instruction at an address, or nil to keep SLEIGH's.
    public typealias Provider = @Sendable (Address) -> (mnemonic: String, operands: String)?

    private final class Entry: @unchecked Sendable {
        weak var owner: AnyObject?
        let provider: Provider
        init(owner: AnyObject, provider: @escaping Provider) { self.owner = owner; self.provider = provider }
    }

    private static let table = Mutex<[ObjectIdentifier: Entry]>([:])

    /// Register `provider` for engines owned by `owner` (a `LoadedImage`). Call before engines
    /// are created for it.
    public static func register(owner: AnyObject, _ provider: @escaping Provider) {
        table.withLock { t in
            t = t.filter { $0.value.owner != nil }
            t[ObjectIdentifier(owner)] = Entry(owner: owner, provider: provider)
        }
    }

    static func provider(for owner: AnyObject?) -> Provider? {
        guard let owner else { return nil }
        return table.withLock { t in
            guard let e = t[ObjectIdentifier(owner)], e.owner === owner else { return nil }
            return e.provider
        }
    }
}
