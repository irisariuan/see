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
    /// S_GPROC32 (external linkage) vs S_LPROC32 (static).
    public var isGlobal: Bool
    /// Index into `PDBDebugInfo.modules`.
    public var module: Int
    public var segment: UInt16
    public var offset: UInt32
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
