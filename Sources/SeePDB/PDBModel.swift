import SeeCore
import Foundation

/// CodeView symbol record kinds.
enum S {
    static let end: UInt16 = 0x0006
    static let constant: UInt16 = 0x1107, udt: UInt16 = 0x1108
    static let ldata32: UInt16 = 0x110c, gdata32: UInt16 = 0x110d, pub32: UInt16 = 0x110e
    static let lproc32: UInt16 = 0x110f, gproc32: UInt16 = 0x1110
    static let lprocID: UInt16 = 0x1146, gprocID: UInt16 = 0x1147
    static let procref: UInt16 = 0x1125, lprocref: UInt16 = 0x1127
    static let ltls32: UInt16 = 0x1112, gtls32: UInt16 = 0x1113, ltls32_st: UInt16 = 0x100e, gtls32_st: UInt16 = 0x100f
    static let udt_st: UInt16 = 0x1003, udt_16t: UInt16 = 0x0004, constant_st: UInt16 = 0x1002
    static let block32: UInt16 = 0x1103, thunk32: UInt16 = 0x1102, frameproc: UInt16 = 0x1012
    static let register: UInt16 = 0x1106, bprel32: UInt16 = 0x110b, regrel32: UInt16 = 0x1111, local: UInt16 = 0x113e
    static let defrange: UInt16 = 0x113f, defrangeSubfield: UInt16 = 0x1140, defrangeRegister: UInt16 = 0x1141
    static let defrangeFramePointerRel: UInt16 = 0x1142, defrangeSubfieldRegister: UInt16 = 0x1143
    static let defrangeFramePointerRelFullScope: UInt16 = 0x1144, defrangeRegisterRel: UInt16 = 0x1145
    static let inlinesite: UInt16 = 0x114d, inlinesiteEnd: UInt16 = 0x114e, procIDEnd: UInt16 = 0x114f, inlinesite2: UInt16 = 0x115d
    // 16-bit type index forms (PDB 2.0 / VC 4.x) and length-prefixed-name forms (VC 5–6).
    static let ldata32_16t: UInt16 = 0x0201, gdata32_16t: UInt16 = 0x0202, pub32_16t: UInt16 = 0x0203
    static let lproc32_16t: UInt16 = 0x0204, gproc32_16t: UInt16 = 0x0205
    static let ldata32_st: UInt16 = 0x1007, gdata32_st: UInt16 = 0x1008, pub32_st: UInt16 = 0x1009
    static let lproc32_st: UInt16 = 0x100a, gproc32_st: UInt16 = 0x100b
}

/// A function from a module's S_GPROC32 / S_LPROC32 (or their _ID forms).
public struct PDBFunction: Sendable, Hashable, Codable {
    public var name: String
    /// Load address (image base + RVA; the RVA itself when no image is attached).
    public var address: UInt64
    public var rva: UInt32
    public var size: UInt32
    /// TPI index of the function type (LF_PROCEDURE / LF_MFUNCTION), 0 when unknown.
    public var typeIndex: UInt32
    /// `S_*PROC32_ID`: the function id, when the PDB's own IPI cannot resolve it (/DEBUG:FASTLINK:
    /// it is resolved in the module's object file or type server, see `moduleTypes`).
    public var functionID: UInt32? = nil
    /// S_GPROC32 (external linkage) vs S_LPROC32 (static).
    public var isGlobal: Bool
    /// Index into `PDBDebugInfo.modules`.
    public var module: Int
    public var segment: UInt16
    public var offset: UInt32
    /// Locals and parameters directly in the procedure's scope (`S_REGREL32`, `S_BPREL32`,
    /// `S_REGISTER`, `S_LOCAL` + `S_DEFRANGE*`).
    public var parameters: [PDBVariable] = []
    public var locals: [PDBVariable] = []
    public var blocks: [PDBBlock] = []
    public var inlineSites: [PDBInlineSite] = []
    /// `S_FRAMEPROC`: frame size and the registers that address locals and parameters.
    public var frameSize: UInt32?
    public var localBase: String?
    public var parameterBase: String?
}

/// A data symbol: S_GDATA32 / S_LDATA32 from the global stream or a module.
public struct PDBGlobal: Sendable, Hashable, Codable {
    public var name: String
    public var address: UInt64
    public var rva: UInt32
    public var typeIndex: UInt32
    public var isGlobal: Bool
    /// Module index for module-local data, nil for the global symbol stream.
    public var module: Int?
    public var segment: UInt16
    public var offset: UInt32
    /// `S_GTHREAD32` / `S_LTHREAD32`: thread-local; `address` is in the TLS template (`.tls`).
    public var isThreadLocal = false
}

/// An S_PUB32 public symbol (decorated linker name).
public struct PDBPublic: Sendable, Hashable, Codable {
    public var name: String
    public var address: UInt64
    public var rva: UInt32
    public var isCode: Bool
    public var isFunction: Bool
    public var isManaged: Bool
    public var segment: UInt16
    public var offset: UInt32
}

/// One DBI module (object file / compiland).
public struct PDBModule: Sendable, Hashable, Codable {
    public var index: Int
    public var name: String
    public var objectFile: String
    public var symbolStream: Int?
    public var symbolBytes: Int
    public var sourceFileCount: Int
    /// First section contribution recorded in the module header.
    public var section: UInt16
    public var offset: Int32
    public var size: Int32
    /// Bytes of C11 line numbers and of C13 debug subsections after the symbols in the module stream.
    public var c11LineBytes: Int = 0
    public var c13Bytes: Int = 0
}

/// One DBI section contribution: which module produced a range of a section.
public struct PDBSectionContribution: Sendable, Hashable, Codable {
    public var section: UInt16
    public var offset: Int32
    public var size: Int32
    public var characteristics: UInt32
    public var module: Int
    public var rva: UInt32?
}

/// Where the PDB came from and whether it belongs to the binary.
public struct PDBOrigin: Sendable, Codable, Hashable {
    public var path: String
    /// PDB info stream GUID (formatted like `LoadedImage.uuid`).
    public var guid: String
    public var age: UInt32
    /// DBI stream age (what debuggers compare with the CodeView age).
    public var dbiAge: UInt32?
    /// CodeView record of the binary, when there is one.
    public var binaryGUID: String?
    public var binaryAge: UInt32?
    public var binaryPDBPath: String?
    /// true/false when the binary has an RSDS record; nil otherwise.
    public var matches: Bool?
}

/// Undecorates the simple MSVC and C name decorations of public symbols.
public enum PDBNames {
    /// `?name@Scope@@…` → `Scope::name`; `_name@8` / `@name@8` (stdcall / fastcall) → `name`;
    /// `_name` (x86 cdecl) → `name` when `stripUnderscore`. Special names (`??0`, `??_7`, …) and
    /// anything unrecognised are returned unchanged.
    public static func undecorate(_ name: String, stripUnderscore: Bool = false) -> String {
        if name.hasPrefix("?") {
            guard !name.hasPrefix("??"), let end = name.range(of: "@@") else { return name }
            let parts = name[name.index(after: name.startIndex)..<end.lowerBound].split(separator: "@", omittingEmptySubsequences: false)
            guard !parts.isEmpty, parts.allSatisfy({ !$0.isEmpty && !$0.contains("?") && !$0.first!.isNumber }) else { return name }
            return parts.reversed().joined(separator: "::")
        }
        if (name.hasPrefix("_") || name.hasPrefix("@")), let at = name.lastIndex(of: "@"), at != name.startIndex,
           !name[name.index(after: at)...].isEmpty, name[name.index(after: at)...].allSatisfy(\.isNumber) {
            return String(name[name.index(after: name.startIndex)..<at])
        }
        if stripUnderscore, name.hasPrefix("_"), name.count > 1, !name.hasPrefix("__") { return String(name.dropFirst()) }
        return name
    }
}
