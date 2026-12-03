public import SeeSleigh
import Synchronization

// Hook for a bit-precise prover of opaque predicates (installed by SeeTools with the SeeSymbolic
// bit-blasting solver; SeeDecompiler does not depend on SeeSymbolic). `OpaquePredicatePass`
// asks it about conditions the built-in analyses (known bits, ranges, modular enumeration)
// could not decide.

/// A side-effect-free p-code expression tree over unknown values, for the predicate prover.
public indirect enum NPredicateTerm: Hashable, Sendable {
    /// An unknown value (an SSA value the tree does not look through), `size` bytes.
    case symbol(Int, size: Int32)
    case constant(UInt64, size: Int32)
    /// A p-code op whose output is `size` bytes. SUBPIECE's byte offset is a `.constant` input.
    case op(PcodeOpcode, [NPredicateTerm], size: Int32)

    public var size: Int32 {
        switch self {
        case .symbol(_, let s), .constant(_, let s), .op(_, _, let s): s
        }
    }

    /// Bit-blasting cost: multiplications, divisions and remainders by a non-constant (or any
    /// division), weighted by width in bytes.
    public var blastCost: Int {
        switch self {
        case .symbol, .constant: return 0
        case .op(let o, let xs, let s):
            let kids = xs.reduce(0) { $0 + $1.blastCost }
            switch o {
            case .intMult:
                if xs.contains(where: { if case .constant = $0 { true } else { false } }) { return kids }
                return kids + Int(s)
            case .intDiv, .intRem, .intSDiv, .intSRem: return kids + 2 * Int(s)
            default: return kids
            }
        }
    }

    /// Number of op nodes.
    public var opCount: Int {
        switch self {
        case .symbol, .constant: 0
        case .op(_, let xs, _): xs.reduce(1) { $0 + $1.opCount }
        }
    }
}

public enum NPredicateSolver {
    /// Decides whether `condition` (non-zero = true) has the same value for every assignment
    /// of its symbols: `true` / `false` when it always does, nil when it does not or the
    /// prover gave up.
    public typealias Prover = @Sendable (_ condition: NPredicateTerm) -> Bool?

    private static let prover = Mutex<Prover?>(nil)

    /// Installs the prover (one per process; replaces the previous one, nil removes it).
    public static func install(_ p: Prover?) { prover.withLock { $0 = p } }

    static var current: Prover? { prover.withLock { $0 } }

    /// Opcodes the term builder looks through.
    static func supported(_ o: PcodeOpcode) -> Bool {
        switch o {
        case .copy, .intAdd, .intSub, .intMult, .int2Comp, .intNegate, .intAnd, .intOr, .intXor,
             .intLeft, .intRight, .intSRight, .intZext, .intSext, .subpiece, .intDiv, .intRem, .intSDiv, .intSRem,
             .intEqual, .intNotEqual, .intLess, .intLessEqual, .intSLess, .intSLessEqual,
             .boolNegate, .boolAnd, .boolOr, .boolXor:
            true
        default: false
        }
    }
}
