public import SeeCore
public import SeeAnalysis
import Foundation

/// Per-function features of one program, exposed for other correlators (Version Tracking).
/// Extract once per program, then look functions up by entry address.
public struct FunctionFingerprints: Sendable {
    let features: ProgramFeatures

    /// Masked byte hash (relocatable operands masked) and instruction count, the
    /// `exact_hash` key of the diff matcher. Nil for functions with no decoded instructions.
    public func instructionHash(at address: Address) -> (hash: UInt64, instructions: Int)? {
        guard let i = features.index[address] else { return nil }
        let f = features.functions[i]
        guard f.instructionCount > 0 else { return nil }
        return (f.maskedHash, f.instructionCount)
    }

    public func blockCount(at address: Address) -> Int? { features.index[address].map { features.functions[$0].blockCount } }

    /// Feature similarity (0…1) of a function here and one in `other`, the same score the diff
    /// matcher reports; exactly 1 only for identical functions.
    public func similarity(_ a: Address, _ other: FunctionFingerprints, _ b: Address) -> Double? {
        guard let i = features.index[a], let j = other.features.index[b] else { return nil }
        let x = features.functions[i], y = other.features.functions[j]
        if x.isIdentical(to: y) { return 1 }
        let cross = Matcher.family(features.arch) != Matcher.family(other.features.arch)
        return min(0.99, Similarity.score(x, y, crossArch: cross))
    }

    /// Extract fingerprints for every function of `program` (parallel; analysis should be complete).
    public static func extract(_ program: Program) -> FunctionFingerprints {
        FunctionFingerprints(features: FeatureExtractor.extract(program))
    }
}
