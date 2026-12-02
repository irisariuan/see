public import SeeCore
public import SeeAnalysis
import Synchronization

/// Supplies user decompiler overrides (split/merge variables, union fields, call-site
/// prototypes, function flags) to the Ghidra engines. Implemented by
/// `SeeTypes.DecompilerOverrides`; SeeDecompiler stays unaware of the override model.
public protocol DecompilerOverrideProvider: AnyObject, Sendable {
    /// Bumped on every override change; part of the engine sync key.
    var overrideRevision: Int { get }
    /// Push the overrides into one engine (a `SeeSleigh.SleighEngine`), after names and types.
    /// Called while the engine is borrowed whenever the sync key changed.
    func syncOverrides(into engine: AnyObject)
    /// True when decompiling `function` must honour an override only the Ghidra backend
    /// implements; other backends then fall back to Ghidra for that function.
    func requiresGhidra(_ function: Address) -> Bool
    /// Tidy a finished decompilation (e.g. drop engine notes the overrides cause by design).
    func adjust(_ result: inout DecompiledFunction)
}

extension DecompilerOverrideProvider {
    public func adjust(_ result: inout DecompiledFunction) {}
}

/// Registry linking programs to their override provider.
public enum DecompilerOverrideHooks {
    private struct Entry: @unchecked Sendable {
        weak var program: Program?
        weak var provider: (any DecompilerOverrideProvider)?
    }
    private static let providers = Mutex<[ObjectIdentifier: Entry]>([:])

    public static func register(_ provider: any DecompilerOverrideProvider, for program: Program) {
        providers.withLock { p in
            p = p.filter { $0.value.program != nil }
            p[ObjectIdentifier(program)] = Entry(program: program, provider: provider)
        }
    }

    public static func provider(for program: Program) -> (any DecompilerOverrideProvider)? {
        providers.withLock { p in
            guard let e = p[ObjectIdentifier(program)], e.program === program else { return nil }
            return e.provider
        }
    }
}
