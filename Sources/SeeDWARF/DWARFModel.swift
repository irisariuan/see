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

/// Where a variable lives. Common one-operation expressions get their own case; any other
/// expression is decoded and evaluated symbolically (`computed`), split into `pieces`, or
/// marked `optimizedOut`. Only an expression with an unknown opcode keeps its raw bytes.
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
    /// An expression with an opcode See does not know (raw bytes).
    case expression([UInt8])
    /// Any other expression, decoded into operations and rendered by symbolic evaluation
    /// (`[[rbp-8]+16]`, `value(rdi+1)`, `entry(rdi)`, `tls(0x10)`).
    case computed(DWARFComputedLocation)
    /// A value assembled from pieces (`DW_OP_piece` / `DW_OP_bit_piece`), each with its own location.
    case pieces([DWARFLocationPiece])
    /// The value is known directly (`DW_OP_implicit_value`).
    case implicitValue([UInt8])
    /// The variable has no location here (an empty expression): optimized out.
    case optimizedOut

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
        case .computed(let c): c.description
        case .pieces(let p): "{" + p.map(\.description).joined(separator: ", ") + "}"
        case .implicitValue(let b): "value(0x" + b.map { String(format: "%02x", $0) }.joined() + ")"
        case .optimizedOut: "<optimized out>"
        }
    }

    /// The location with every static address moved by `f` (nil drops a list entry or piece
    /// location, and turns a plain address into `optimizedOut`). `f`'s second argument is true
    /// for the exclusive end of a range.
    public func mappingAddresses(_ f: (UInt64, Bool) -> UInt64?) -> DWARFLocation {
        switch self {
        case .address(let a): return f(a, false).map { .address($0) } ?? .optimizedOut
        case .list(let entries):
            return .list(entries.compactMap { e in
                var range = e.range
                if let r = e.range {
                    guard let lo = f(r.low, false), let hi = f(r.high, true) else { return nil }
                    range = DWARFRange(low: lo, high: hi)
                }
                return DWARFLocationRange(range: range, location: e.location.mappingAddresses(f))
            })
        case .pieces(let p):
            return .pieces(p.map { var q = $0; q.location = $0.location?.mappingAddresses(f); return q })
        case .computed(var c):
            for i in c.operations.indices where c.operations[i].code == DW.OP.addr {
                if let a = c.operations[i].operands.first, let m = f(a, false) { c.operations[i].operands[0] = m }
            }
            return .computed(c)
        default: return self
        }
    }
}

/// One decoded DWARF expression operation.
public struct DWARFExpressionOp: Sendable, Codable, Hashable {
    /// The `DW_OP_*` code (`DW_OP_addrx` / `DW_OP_constx` are resolved to `DW_OP_addr` / `DW_OP_constu`).
    public var code: UInt8
    public var operands: [UInt64]
    /// Register name for register operations, when known.
    public var register: String?
    /// Sub-expression of `DW_OP_entry_value`.
    public var subexpression: [DWARFExpressionOp]?
    /// Bytes of `DW_OP_implicit_value` / `DW_OP_const_type`.
    public var bytes: [UInt8]?

    public init(code: UInt8, operands: [UInt64] = [], register: String? = nil, subexpression: [DWARFExpressionOp]? = nil, bytes: [UInt8]? = nil) {
        self.code = code
        self.operands = operands
        self.register = register
        self.subexpression = subexpression
        self.bytes = bytes
    }

    /// The operation spelled like `DW_OP_breg7 +8`.
    public var name: String { DWARFExpression.opName(self) }
}

/// A location expression evaluated symbolically.
public struct DWARFComputedLocation: Sendable, Codable, Hashable, CustomStringConvertible {
    public var operations: [DWARFExpressionOp]
    public init(operations: [DWARFExpressionOp]) { self.operations = operations }
    /// The evaluation: the computed address (`isValue` false) or value (`isValue` true).
    public var rendered: (text: String, isValue: Bool) { DWARFExpression.render(operations) }
    /// `[address]` for a memory location, `value(…)` for a computed value.
    public var description: String {
        let r = rendered
        return r.isValue ? "value(\(r.text))" : "[\(r.text)]"
    }
    /// The operations as DWARF assembly: `DW_OP_breg6 -24, DW_OP_deref`.
    public var assembly: String { operations.map(\.name).joined(separator: ", ") }
}

/// One piece of a composite location.
public struct DWARFLocationPiece: Sendable, Codable, Hashable, CustomStringConvertible {
    public var sizeInBits: UInt64
    /// Bit offset within the source location (`DW_OP_bit_piece`).
    public var bitOffset: UInt64?
    /// nil: this part of the value is optimized out.
    public var location: DWARFLocation?
    public var description: String {
        let size = sizeInBits % 8 == 0 ? "\(sizeInBits / 8)B" : "\(sizeInBits)b"
        return "\(size): \(location?.description ?? "<optimized out>")"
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

/// One inlined call inside a function (`DW_TAG_inlined_subroutine`), with the inlined copy's
/// own parameters and locals (named and typed through their abstract origins).
public struct DWARFInlinedCall: Sendable, Codable, Hashable {
    public var name: String?
    public var ranges: [DWARFRange]
    public var callFile: String?
    public var callLine: Int?
    /// Nesting depth (1 = inlined directly into the function).
    public var depth: Int
    /// DIE of the abstract (inlined) subprogram.
    public var origin: UInt64?
    /// `DW_AT_entry_pc`, or the lowest range start.
    public var entry: UInt64? = nil
    public var callColumn: Int? = nil
    /// Parameters of the inlined copy (`DW_TAG_formal_parameter` children).
    public var parameters: [DWARFVariable] = []
    /// Locals of the inlined copy, including those in its lexical blocks.
    public var locals: [DWARFVariable] = []
    /// Section offset of the DIE.
    public var dieOffset: UInt64? = nil
}

extension DWARFVariable {
    func mappingAddresses(_ f: (UInt64, Bool) -> UInt64?) -> DWARFVariable {
        var v = self
        v.location = location?.mappingAddresses(f)
        return v
    }
}

extension DWARFRange {
    func mapping(_ f: (UInt64, Bool) -> UInt64?) -> DWARFRange? {
        guard let lo = f(low, false), let hi = f(high, true) else { return nil }
        return DWARFRange(low: lo, high: hi)
    }
}

extension DWARFFunction {
    /// The function with every address moved by `f`; nil when its entry does not map.
    func mappingAddresses(_ f: (UInt64, Bool) -> UInt64?) -> DWARFFunction? {
        var g = self
        if let e = entry {
            guard let m = f(e, false) else { return nil }
            g.entry = m
        }
        g.ranges = ranges.compactMap { $0.mapping(f) }
        if g.entry == nil && g.ranges.isEmpty && !ranges.isEmpty { return nil }
        g.frameBase = frameBase?.mappingAddresses(f)
        g.parameters = parameters.map { $0.mappingAddresses(f) }
        g.locals = locals.map { $0.mappingAddresses(f) }
        g.inlinedCalls = inlinedCalls.map { c in
            var d = c
            d.ranges = c.ranges.compactMap { $0.mapping(f) }
            d.entry = c.entry.flatMap { f($0, false) }
            d.parameters = c.parameters.map { $0.mappingAddresses(f) }
            d.locals = c.locals.map { $0.mappingAddresses(f) }
            return d
        }
        return g
    }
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
    /// File holding the unit when it is not the main one (a `.dwo`/`.dwp` or debug-map object).
    public var file: String? = nil
}

/// A resolved source position.
public struct DWARFSourceLocation: Sendable, Codable, Hashable {
    /// Address of the line-table row that covers the query.
    public var address: UInt64
    public var file: String
    public var line: Int
    public var column: Int
    public var isStatement: Bool
    /// VLIW: the operation within the instruction bundle at `address`.
    public var opIndex: Int = 0
}

/// Where the debug info came from.
public struct DWARFOrigin: Sendable, Codable, Hashable {
    /// `debugMap`: the object files named by a Mach-O binary's `N_OSO` stabs.
    public enum Kind: String, Sendable, Codable { case embedded, dsym, debugMap = "debug_map" }
    public var kind: Kind
    /// File the sections were read from (the binary itself, or the dSYM's DWARF file).
    public var path: String
    /// UUID of the file holding the DWARF.
    public var uuid: String?
    /// UUID of the analysed binary.
    public var binaryUUID: String?
    /// true/false when both UUIDs are known; nil otherwise.
    public var uuidMatch: Bool?
    /// Other files read: split-DWARF `.dwo`/`.dwp` files, or the debug map's object files.
    public var additionalFiles: [String]? = nil
}

/// Errors found while parsing (the reader skips the damaged unit and keeps going).
public struct DWARFDiagnostic: Sendable, Codable, Hashable {
    public var unitOffset: UInt64
    public var message: String
}
