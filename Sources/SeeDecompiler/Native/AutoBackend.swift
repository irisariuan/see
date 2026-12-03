public import SeeCore
public import SeeAnalysis
import Foundation
import Synchronization

/// Why a function was decompiled by Ghidra instead of the native decompiler. Fixed identifiers
/// only: safe to record in local diagnostics (nothing from the binary).
public enum NativeFallbackReason: String, Sendable, Codable, CaseIterable, Hashable {
    /// No calling convention / dataflow support for this target.
    case architecture
    /// Function over the native size limit.
    case tooLarge = "too_large"
    /// Dataflow skipped (SSA limits).
    case dataflowLimit = "dataflow_limit"
    /// An instruction SLEIGH could not decode.
    case undecodable
    /// An instruction whose internal p-code branches could not be flattened (a loop inside the
    /// instruction, e.g. x86 `rep`). csel/ccmp/cmov forms are flattened and stay native.
    case internalBranch = "internal_branch"
    /// A table-shaped computed jump that was not recovered as a switch (traps and indirect tail
    /// calls are handled natively).
    case indirectJump = "indirect_jump"
    /// Register naming could not be made consistent.
    case staleNames = "stale_names"
    /// The native decompiler failed.
    case error

    public var summary: String {
        switch self {
        case .architecture: "does not support this architecture yet"
        case .tooLarge: "skips functions this large"
        case .dataflowLimit: "skipped dataflow analysis (size limit)"
        case .undecodable: "could not decode an instruction"
        case .internalBranch: "does not structure instructions with internal loops (x86 rep, …) yet"
        case .indirectJump: "could not recover this jump table"
        case .staleNames: "could not keep register names consistent"
        case .error: "failed on this function"
        }
    }

    /// What, if anything, makes this native output incomplete.
    static func assess(_ f: NFunction, _ body: [NStmt]) -> NativeFallbackReason? {
        if NCallingConvention.for(f.arch) == nil { return .architecture }
        var dataflow = false, decode = false, branch = false, stale = false
        for w in f.warnings {
            if w.hasPrefix("dataflow skipped") { dataflow = true }
            else if w.hasPrefix("cannot decode") { decode = true }
            else if w.hasPrefix("p-code relative branch") { branch = true }
            else if w.hasPrefix("phi input not current") { stale = true }
        }
        if !f.isSSA { return dataflow ? .dataflowLimit : .architecture }
        if decode { return .undecodable }
        if branch { return .internalBranch }
        if containsIndirectJump(body) { return .indirectJump }
        if stale { return .staleNames }
        return nil
    }

    static func containsIndirectJump(_ body: [NStmt]) -> Bool {
        for s in body {
            switch s {
            case .gotoIndirect: return true
            case .if(_, let a, let b): if containsIndirectJump(a) || containsIndirectJump(b) { return true }
            case .while(_, let a), .doWhile(let a, _), .loop(let a): if containsIndirectJump(a) { return true }
            case .switch(_, let cs, let d):
                if containsIndirectJump(d) || cs.contains(where: { containsIndirectJump($0.body) }) { return true }
            default: break
            }
        }
        return false
    }
}

/// One "auto" decompilation: which backend produced it and, for Ghidra, why.
public struct NativeFallbackEvent: Sendable {
    /// nil = the native output was used.
    public var reason: NativeFallbackReason?
    /// Target family ("arm64", "x86_64", …).
    public var architecture: String
}

/// Where fallbacks are reported (the app forwards them to local diagnostics) and an
/// in-process tally for reports.
public enum NativeFallback {
    private static let reporter = Mutex<(@Sendable (NativeFallbackEvent) -> Void)?>(nil)
    private static let tally = Mutex<[String: Int]>([:])

    /// Install the sink for fallback events (one per process; replaces the previous one).
    public static func setReporter(_ r: (@Sendable (NativeFallbackEvent) -> Void)?) { reporter.withLock { $0 = r } }

    static func note(_ e: NativeFallbackEvent) {
        tally.withLock { $0[e.reason?.rawValue ?? "native", default: 0] += 1 }
        let r = reporter.withLock { $0 }
        r?(e)
    }

    /// Counts this run: "native" plus one entry per fallback reason.
    public static func counts() -> [String: Int] { tally.withLock { $0 } }
    public static func resetCounts() { tally.withLock { $0 = [:] } }
}

/// The native decompiler where it handles the function completely, Ghidra otherwise. The
/// result says which one produced it (`backend`); a Ghidra result starts its warnings with the
/// reason, and every decision is reported through `NativeFallback`.
public final class AutoBackend: AsyncDecompilerBackend, @unchecked Sendable {
    public let identifier = "auto"
    public let displayName = "Native, Ghidra fallback"
    public let native: NativeBackend
    public let ghidra: any DecompilerBackend
    let architecture: String

    public init(native: NativeBackend, ghidra: any DecompilerBackend, program: Program) {
        self.native = native
        self.ghidra = ghidra
        architecture = "\(program.image.architecture)"
    }

    static func reason(for error: SeeError) -> NativeFallbackReason? {
        switch error {
        case .notFound, .invalidArgument, .analysisPending: nil   // Ghidra would fail the same way
        case .engine(let m) where m == "cancelled": nil
        case .unsupported: .tooLarge
        default: .error
        }
    }

    public func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction {
        let reason: NativeFallbackReason
        do {
            let (r, why) = try native.decompileAssessed(function: address, options: options)
            guard let why else { return used(r) }
            if !options.deobfuscation.isEmpty { return keptForDeobfuscation(r, why) }
            reason = why
        } catch {
            guard let why = Self.reason(for: error) else { throw error }
            reason = why
        }
        return fellBack(try ghidra.decompile(function: address, options: options), reason)
    }

    public func decompileAsync(function address: Address, options: DecompileOptions) async throws(SeeError) -> DecompiledFunction {
        let reason: NativeFallbackReason
        do {
            let (r, why) = try await native.decompileAssessedAsync(function: address, options: options)
            guard let why else { return used(r) }
            if !options.deobfuscation.isEmpty { return keptForDeobfuscation(r, why) }
            reason = why
        } catch {
            guard let why = Self.reason(for: error) else { throw error }
            reason = why
        }
        let g: DecompiledFunction
        if let a = ghidra as? any AsyncDecompilerBackend {
            g = try await a.decompileAsync(function: address, options: options)
        } else {
            g = try ghidra.decompile(function: address, options: options)
        }
        return fellBack(g, reason)
    }

    private func used(_ r: DecompiledFunction) -> DecompiledFunction {
        NativeFallback.note(NativeFallbackEvent(reason: nil, architecture: architecture))
        return r
    }

    /// Deobfuscation passes run only natively, so a native result that would normally fall back
    /// is kept (with the reason as a warning) instead of a Ghidra result without the passes.
    private func keptForDeobfuscation(_ r: DecompiledFunction, _ reason: NativeFallbackReason) -> DecompiledFunction {
        NativeFallback.note(NativeFallbackEvent(reason: nil, architecture: architecture))
        var out = r
        out.warnings.insert("Kept the native output because deobfuscation passes run only in the native decompiler; it may be incomplete: the native decompiler \(reason.summary).", at: 0)
        return out
    }

    private func fellBack(_ g: DecompiledFunction, _ reason: NativeFallbackReason) -> DecompiledFunction {
        NativeFallback.note(NativeFallbackEvent(reason: reason, architecture: architecture))
        var out = g
        out.warnings.insert("Decompiled with Ghidra: the native decompiler \(reason.summary).", at: 0)
        return out
    }
}
