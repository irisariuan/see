public import SeeCore
public import SeeLoaders
import Foundation

/// Function signatures in the spirit of Ghidra's FunctionID (FID) and IDA's FLIRT, written
/// natively in Swift. A function body is reduced to two relocation-independent 64-bit hashes:
///
/// - **full hash**: a structural hash of the function's p-code. Opcodes, register operands and
///   operand sizes are kept; every constant, memory address and temporary is masked. It finds
///   candidates even when immediates differ slightly in meaning but not in shape.
/// - **specific hash**: a hash of the instruction encodings with relocatable fields zeroed (branch
///   and call targets, ADRP pages and page offsets, PC-relative literals, absolute addresses),
///   plus intra-function branch targets as offsets from the entry. It keeps every other
///   immediate, so it separates functions that share a shape.
///
/// Size, instruction count and the names of called functions travel with the hashes and break
/// ties between small or identical bodies.
public enum SeeSignaturesModule {
    /// On-disk format version stored in `.seesig` files.
    public static let formatVersion = 1
    public static let fileExtension = "seesig"
}

/// Architecture family used to keep hashes from different instruction sets apart.
/// arm64 and arm64e share encodings, so they share signatures.
public enum SignatureArchitecture {
    public static func family(_ arch: CPUArchitecture) -> String {
        switch arch {
        case .arm64, .arm64e: "arm64"
        case .x86_64: "x86_64"
        case .x86: "x86"
        case .arm: "arm"
        default: arch.rawValue
        }
    }
}

/// The relocation-independent fingerprint of one function in one program.
public struct FunctionHash: Sendable, Hashable, Codable {
    public var address: Address
    public var fullHash: UInt64
    public var specificHash: UInt64
    /// Bytes covered by the function's basic blocks.
    public var size: Int
    public var instructionCount: Int
    /// Number of distinct direct callees (named or not).
    public var calleeCount: Int
    /// Callee addresses (for overlaying names learned during matching).
    public var callees: [Address]
    /// Names of callees that have a real (non-automatic) name, sorted.
    public var calleeNames: [String]
    /// Full hashes of the callees that were hashed in the same pass, sorted and unique
    /// ("child hashes", as in Ghidra FID). Filled by `FunctionHasher.hashAll`.
    public var calleeHashes: [UInt64] = []
    /// Instructions with at least one relocatable field masked.
    public var maskedInstructions: Int

    public var fullHashHex: String { String(format: "%016llx", fullHash) }
    public var specificHashHex: String { String(format: "%016llx", specificHash) }
}

/// One stored signature (one row of a `.seesig` database).
public struct FunctionSignature: Sendable, Hashable, Codable {
    public var name: String
    public var fullHash: UInt64
    public var specificHash: UInt64
    public var size: Int
    public var instructionCount: Int
    public var calleeCount: Int
    public var calleeNames: [String]
    /// Full hashes of the callees (sorted, unique). Disambiguates bodies that differ only in
    /// which (unnamed) functions they call.
    public var calleeHashes: [UInt64]
    public var library: String
    public var version: String
    public var architecture: String
    /// The same hashes are stored under more than one name.
    public var ambiguous: Bool

    public init(name: String, fullHash: UInt64, specificHash: UInt64, size: Int, instructionCount: Int, calleeCount: Int,
                calleeNames: [String], calleeHashes: [UInt64] = [], library: String, version: String, architecture: String,
                ambiguous: Bool = false) {
        self.calleeHashes = calleeHashes
        self.name = name
        self.fullHash = fullHash
        self.specificHash = specificHash
        self.size = size
        self.instructionCount = instructionCount
        self.calleeCount = calleeCount
        self.calleeNames = calleeNames
        self.library = library
        self.version = version
        self.architecture = architecture
        self.ambiguous = ambiguous
    }
}

/// 64-bit FNV-1a with a final avalanche (splitmix64). Allocation-free; used in hot loops.
struct Hash64 {
    var state: UInt64 = 0xcbf2_9ce4_8422_2325

    @inline(__always) mutating func byte(_ b: UInt8) {
        state ^= UInt64(b)
        state &*= 0x0000_0100_0000_01b3
    }

    @inline(__always) mutating func word(_ v: UInt64, bytes: Int = 8) {
        var x = v
        for _ in 0..<bytes { byte(UInt8(truncatingIfNeeded: x)); x >>= 8 }
    }

    var value: UInt64 {
        var z = state &+ 0x9e37_79b9_7f4a_7c15
        z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
        z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
        return z ^ (z >> 31)
    }
}

/// Names that analysis generates automatically; never stored as signatures.
public enum AutoName {
    public static func isAutomatic(_ name: String) -> Bool {
        let n = name.hasPrefix("_") ? String(name.dropFirst()) : name
        for p in ["sub_", "FUN_", "func_", "loc_", "j_sub_", "thunk_FUN_", "LAB_"] where n.hasPrefix(p) { return true }
        return false
    }
}
