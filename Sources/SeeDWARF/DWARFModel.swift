// The engine-neutral public model extracted from DWARF. Plain Sendable/Codable values.
// Nothing here depends on the decompiler or on SeeTypes; types are referenced by
// `DWARFTypeID` and live in a `DWARFTypeGraph`.

/// Stable identifier of a type: the section offset of its defining DIE (bit 63 set for
/// `.debug_types`). Stable for a given file across runs; different files give different IDs.
public struct DWARFTypeID: RawRepresentable, Hashable, Comparable, Sendable, Codable, CustomStringConvertible {
    public let rawValue: UInt64
    public init(rawValue: UInt64) { self.rawValue = rawValue }
    public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
    /// "t0x1a2b" (with "types:" prefix for `.debug_types`).
    public var description: String {
        rawValue & (1 << 63) != 0 ? "t:types:0x" + String(rawValue & ~(1 << 63), radix: 16) : "t0x" + String(rawValue, radix: 16)
    }
    /// Parses `description` back.
    public init?(string: String) {
        if string.hasPrefix("t:types:0x"), let v = UInt64(string.dropFirst(10), radix: 16) { rawValue = v | (1 << 63); return }
        var s = Substring(string)
        if s.hasPrefix("t") { s = s.dropFirst() }
        if s.hasPrefix("0x") { s = s.dropFirst(2) }
        guard let v = UInt64(s, radix: 16) else { return nil }
        rawValue = v
    }
}

/// A half-open address range `[low, high)`.
public struct DWARFRange: Sendable, Codable, Hashable {
    public var low: UInt64
    public var high: UInt64
    public init(low: UInt64, high: UInt64) { self.low = low; self.high = high }
    public func contains(_ a: UInt64) -> Bool { a >= low && a < high }
    public var size: UInt64 { high &- low }
}

/// Where a variable lives. Only simple expressions are decoded; anything else keeps its bytes.
public indirect enum DWARFLocation: Sendable, Codable, Hashable, CustomStringConvertible {
    /// `DW_OP_fbreg`: offset from the function's frame base.
    case frameOffset(Int64)
    /// `DW_OP_regN` / `DW_OP_regx`: the value is in a register.
    case register(number: UInt64, name: String?)
    /// `DW_OP_bregN` / `DW_OP_bregx`: memory at register + offset.
    case registerOffset(number: UInt64, name: String?, offset: Int64)
    /// `DW_OP_addr` / `DW_OP_addrx`: a static address.
    case address(UInt64)
    /// A constant value (`DW_OP_constu`/`lit` + `DW_OP_stack_value`).
    case constant(Int64)
    /// The canonical frame address (`DW_OP_call_frame_cfa`), typical for frame bases.
    case callFrameCFA
    /// A location list: different locations over different PC ranges.
    case list([DWARFLocationRange])
    /// An expression See does not simplify (raw bytes).
    case expression([UInt8])

    public var description: String {
        switch self {
        case .frameOffset(let o): "fbreg\(o >= 0 ? "+" : "")\(o)"
        case .register(let n, let name): name ?? "reg\(n)"
        case .registerOffset(let n, let name, let o): "[\(name ?? "reg\(n)")\(o >= 0 ? "+" : "")\(o)]"
        case .address(let a): "0x" + String(a, radix: 16)
        case .constant(let v): "const \(v)"
        case .callFrameCFA: "cfa"
        case .list(let l): "list(\(l.count) ranges)"
        case .expression(let b): "expr(" + b.map { String(format: "%02x", $0) }.joined() + ")"
        }
    }
}

public struct DWARFLocationRange: Sendable, Codable, Hashable {
    /// PC range the location is valid for (nil bounds = default location).
    public var range: DWARFRange?
    public var location: DWARFLocation
}

/// A parameter or local variable.
public struct DWARFVariable: Sendable, Codable, Hashable {
    public var name: String?
    public var type: DWARFTypeID?
    public var location: DWARFLocation?
    public var declFile: String?
    public var declLine: Int?
    public var isArtificial: Bool
    /// Lexical-block nesting inside the function (0 = function scope).
    public var scopeDepth: Int
    /// Section offset of the DIE.
    public var dieOffset: UInt64
}

/// A summary of one inlined call inside a function.
public struct DWARFInlinedCall: Sendable, Codable, Hashable {
    public var name: String?
    public var ranges: [DWARFRange]
    public var callFile: String?
    public var callLine: Int?
    /// Nesting depth (1 = inlined directly into the function).
    public var depth: Int
    /// DIE of the abstract (inlined) subprogram.
    public var origin: UInt64?
}

/// A function with code (`DW_TAG_subprogram` with a PC range).
public struct DWARFFunction: Sendable, Codable, Hashable {
    public var name: String?
    public var linkageName: String?
    /// Name qualified by enclosing namespaces/classes ("ns::Class::method"), when any.
    public var qualifiedName: String?
    /// Address ranges. A function with low/high PC has exactly one.
    public var ranges: [DWARFRange]
    /// Entry address (low PC, entry PC, or the lowest range start).
    public var entry: UInt64?
    public var declFile: String?
    public var declLine: Int?
    public var returnType: DWARFTypeID?
    public var parameters: [DWARFVariable]
    public var locals: [DWARFVariable]
    public var inlinedCalls: [DWARFInlinedCall]
    public var frameBase: DWARFLocation?
    public var isExternal: Bool
    public var isArtificial: Bool
    /// Section offset of the compile unit and of the DIE.
    public var unitOffset: UInt64
    public var dieOffset: UInt64

    /// Best name for display/import: qualified name, then name, then linkage name.
    public var displayName: String? { qualifiedName ?? name ?? linkageName }
    public var lowPC: UInt64? { ranges.map(\.low).min() }
    public var highPC: UInt64? { ranges.map(\.high).max() }
    public func contains(_ a: UInt64) -> Bool { ranges.contains { $0.contains(a) } }
}

/// A variable with a static address (globals, file statics, function statics).
public struct DWARFGlobal: Sendable, Codable, Hashable {
    public var name: String?
    public var linkageName: String?
    public var qualifiedName: String?
    public var address: UInt64
    public var type: DWARFTypeID?
    public var declFile: String?
    public var declLine: Int?
    public var isExternal: Bool
    /// Name of the enclosing function for function-scope statics.
    public var enclosingFunction: String?
    public var unitOffset: UInt64
    public var dieOffset: UInt64

    public var displayName: String? { qualifiedName ?? name ?? linkageName }
}

/// One compile/type unit.
public struct DWARFUnitInfo: Sendable, Codable, Hashable {
    public var offset: UInt64
    public var length: UInt64
    public var version: Int
    /// "compile", "type", "partial", "skeleton", "split_compile", "split_type".
    public var kind: String
    public var addressSize: Int
    public var is64BitFormat: Bool
    public var name: String?
    public var producer: String?
    public var language: String?
    public var compDir: String?
    public var lowPC: UInt64?
    public var section: String
}

/// A resolved source position.
public struct DWARFSourceLocation: Sendable, Codable, Hashable {
    /// Address of the line-table row that covers the query.
    public var address: UInt64
    public var file: String
    public var line: Int
    public var column: Int
    public var isStatement: Bool
}

/// Where the debug info came from.
public struct DWARFOrigin: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable { case embedded, dsym }
    public var kind: Kind
    /// File the sections were read from (the binary itself, or the dSYM's DWARF file).
    public var path: String
    /// UUID of the file holding the DWARF.
    public var uuid: String?
    /// UUID of the analysed binary.
    public var binaryUUID: String?
    /// true/false when both UUIDs are known; nil otherwise.
    public var uuidMatch: Bool?
}

/// Errors found while parsing (the reader skips the damaged unit and keeps going).
public struct DWARFDiagnostic: Sendable, Codable, Hashable {
    public var unitOffset: UInt64
    public var message: String
}
