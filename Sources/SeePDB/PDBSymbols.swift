import SeeCore
import Foundation

/// Where a local variable or parameter lives.
public indirect enum PDBLocation: Sendable, Hashable, Codable, CustomStringConvertible {
    /// `S_REGREL32` / `S_DEFRANGE_REGISTER_REL`: memory at register + offset.
    case registerRelative(register: UInt16, name: String?, offset: Int32)
    /// `S_BPREL32` / `S_DEFRANGE_FRAMEPOINTER_REL`: memory at the function's frame pointer + offset.
    case framePointerRelative(offset: Int32)
    /// `S_REGISTER` / `S_DEFRANGE_REGISTER`: the value is in a register.
    case register(UInt16, name: String?)
    /// `S_DEFRANGE_SUBFIELD_REGISTER`: part of the value (at `parentOffset` bytes) is in a register.
    case subfieldRegister(UInt16, name: String?, parentOffset: UInt32)
    /// `S_LOCAL` + `S_DEFRANGE*`: a different location for each address range.
    case ranges([PDBRangedLocation])
    /// `S_LOCAL` with no range, or flagged optimized out.
    case optimizedOut

    public var description: String {
        func reg(_ n: UInt16, _ name: String?) -> String { name ?? "reg\(n)" }
        func off(_ o: Int32) -> String { o < 0 ? "-0x\(String(-Int64(o), radix: 16))" : "+0x\(String(o, radix: 16))" }
        switch self {
        case .registerRelative(let r, let n, let o): return "[\(reg(r, n))\(off(o))]"
        case .framePointerRelative(let o): return "[frame\(off(o))]"
        case .register(let r, let n): return reg(r, n)
        case .subfieldRegister(let r, let n, let p): return "\(reg(r, n)) (bytes +\(p))"
        case .ranges(let rs): return rs.count == 1 ? "\(rs[0].location) in \(rs[0].rangeText)" : "\(rs.count) ranges"
        case .optimizedOut: return "optimized out"
        }
    }
}

/// One `S_DEFRANGE*` record: a location valid from `start` for `length` bytes, minus `gaps`.
public struct PDBRangedLocation: Sendable, Hashable, Codable {
    public var start: UInt64
    public var length: UInt32
    /// Gaps as (offset from `start`, length).
    public var gaps: [PDBRangeGap]
    public var location: PDBLocation

    var rangeText: String { "0x\(String(start, radix: 16))-0x\(String(start &+ UInt64(length), radix: 16))" }
}

public struct PDBRangeGap: Sendable, Hashable, Codable {
    public var offset: UInt16
    public var length: UInt16
}

/// A parameter or local variable of a procedure, block or inline site.
public struct PDBVariable: Sendable, Hashable, Codable {
    public var name: String
    public var typeIndex: UInt32
    public var isParameter: Bool
    public var location: PDBLocation
    /// `S_LOCAL` flags (address taken, compiler generated, aggregate, …); 0 for the older records.
    public var flags: UInt16
}

/// A lexical block (`S_BLOCK32`) inside a procedure, with its own locals.
public struct PDBBlock: Sendable, Hashable, Codable {
    public var name: String?
    public var address: UInt64
    public var size: UInt32
    /// 1 for a block directly inside the procedure.
    public var depth: Int
    public var locals: [PDBVariable]
}

/// An inlined call (`S_INLINESITE` / `S_INLINESITE2`) inside a procedure.
public struct PDBInlineSite: Sendable, Hashable, Codable {
    /// Name of the inlined function (from the IPI `LF_FUNC_ID` / `LF_MFUNC_ID`).
    public var name: String
    /// IPI id of the inlined function, and its function type.
    public var inlinee: UInt32
    public var typeIndex: UInt32
    /// Code ranges, from the binary annotations: (address, size).
    public var ranges: [PDBAddressRange]
    /// Source file and first line of the inlined function (`DEBUG_S_INLINEELINES`), when present.
    public var file: String?
    public var line: Int?
    /// 1 for a call inlined directly into the procedure.
    public var depth: Int
    public var parameters: [PDBVariable]
    public var locals: [PDBVariable]
}

public struct PDBAddressRange: Sendable, Hashable, Codable {
    public var address: UInt64
    public var size: UInt32
}

/// An `S_THUNK32` record: incremental-linking, adjustor, vcall or PCODE thunk.
public struct PDBThunk: Sendable, Hashable, Codable {
    public enum Kind: String, Sendable, Codable { case noType = "no_type", adjustor, vcall, pcode, load, trampolineIncremental = "trampoline_incremental", trampolineBranchIsland = "trampoline_branch_island", other }
    public var name: String
    public var address: UInt64
    public var rva: UInt32
    public var size: UInt16
    public var kind: Kind
    /// Adjustor thunks: the `this` adjustment and the target name.
    public var adjustment: Int16?
    public var target: String?
    public var module: Int
}

/// An `S_CONSTANT` record (enumerators of anonymous enums, `const` globals folded by the compiler, …).
public struct PDBConstant: Sendable, Hashable, Codable {
    public var name: String
    public var typeIndex: UInt32
    public var value: Int64
    /// Module index, nil for the global symbol stream.
    public var module: Int?
}

/// An `S_UDT` record: a typedef or the name a struct/enum/class is known by.
public struct PDBUserType: Sendable, Hashable, Codable {
    public var name: String
    public var typeIndex: UInt32
    public var module: Int?
}

/// CodeView register numbers (CV_REG_*, CV_AMD64_*, CV_ARM64_*, CV_ARM_*) for the machines PDBs describe.
public enum PDBRegisters {
    static let x86 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"] // 17...24
    static let amd64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"] // 328...343

    /// Name of register `n` for `machine` (IMAGE_FILE_MACHINE_*), nil when unknown.
    public static func name(_ n: UInt16, machine: UInt16) -> String? {
        let i = Int(n)
        switch machine {
        case 0x01c0, 0x01c2, 0x01c4: // ARM, Thumb, ARMNT
            if (10...22).contains(i) { return "r\(i - 10)" }
            return [23: "sp", 24: "lr", 25: "pc", 26: "cpsr"][i]
        case 0xaa64: // ARM64
            if (50...78).contains(i) { return "x\(i - 50)" }
            if (10...40).contains(i) { return "w\(i - 10)" }
            return [79: "fp", 80: "lr", 81: "sp", 82: "xzr", 83: "nzcv"][i]
        default: // x86 and x64 share the 8/16/32-bit numbers
            if (17...24).contains(i) { return x86[i - 17] }
            if (1...8).contains(i) { return ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"][i - 1] }
            if (9...16).contains(i) { return ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"][i - 9] }
            if i == 33 { return "eip" }
            if (154...161).contains(i) { return "xmm\(i - 154)" }
            if (252...259).contains(i) { return "xmm\(i - 244)" }
            if (328...343).contains(i) { return amd64[i - 328] }
            if (344...351).contains(i) { return "r\(i - 336)d" }
            if i == 33 || i == 0x21 { return "eip" }
            return nil
        }
    }

    /// The register `S_FRAMEPROC` encodes as the local (bits 14–15) or parameter (16–17) base:
    /// 1 = stack pointer, 2 = frame pointer, 3 = r13 (x64) / ebx (x86).
    static func frameBase(_ code: UInt32, machine: UInt16) -> String? {
        let x64 = machine == 0x8664
        switch code {
        case 1: return machine == 0xaa64 ? "sp" : x64 ? "rsp" : "esp"
        case 2: return machine == 0xaa64 ? "fp" : x64 ? "rbp" : "ebp"
        case 3: return machine == 0xaa64 ? "x19" : x64 ? "r13" : "ebx"
        default: return nil
        }
    }
}
