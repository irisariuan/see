public import SeeCore

// Properties, events, custom attributes, generic parameters (with constraints) and manifest
// resources of a .NET assembly: the PropertyMap/Property, EventMap/Event, MethodSemantics,
// CustomAttribute, GenericParam/GenericParamConstraint and ManifestResource tables.

extension CLIMetadata {
    public struct Property: Sendable, Hashable {
        public var row: Int
        public var flags: UInt16
        public var name: String
        public var type: String
        /// Indexer parameter types (empty for ordinary properties).
        public var parameters: [String]
        public var hasThis: Bool
        /// Declaring TypeDef row.
        public var owner: Int?
        /// MethodDef rows from MethodSemantics.
        public var getter: Int?
        public var setter: Int?
        public var others: [Int] = []
        public var token: UInt32 { 0x1700_0000 | UInt32(row) }
    }

    public struct Event: Sendable, Hashable {
        public var row: Int
        public var flags: UInt16
        public var name: String
        /// Delegate type.
        public var type: String
        public var owner: Int?
        public var adder: Int?
        public var remover: Int?
        public var raiser: Int?
        public var others: [Int] = []
        public var token: UInt32 { 0x1400_0000 | UInt32(row) }
    }

    public struct NamedArgument: Sendable, Hashable, Codable {
        /// True for a field, false for a property.
        public var isField: Bool
        public var name: String
        public var type: String
        public var value: String
    }

    public struct CustomAttribute: Sendable, Hashable {
        public var row: Int
        /// Token of the attributed item (0x20000001 for the assembly, 0x00000001 for the module).
        public var parent: UInt32
        /// Attribute type full name (`System.ObsoleteAttribute`).
        public var type: String
        /// Constructor token (MethodDef or MemberRef).
        public var constructor: UInt32
        /// Fixed (constructor) arguments as C# literals.
        public var arguments: [String]
        public var named: [NamedArgument]
        /// Set when the value blob could not be fully decoded.
        public var error: String?
        public var token: UInt32 { 0x0C00_0000 | UInt32(row) }

        /// `[Obsolete("x", Flag = true)]`-style text with the full type name.
        public var text: String {
            let args = arguments + named.map { "\($0.name) = \($0.value)" }
            let short = type.hasSuffix("Attribute") && type.count > 9 ? String(type.dropLast(9)) : type
            return "[\(short)\(args.isEmpty ? "" : "(" + args.joined(separator: ", ") + ")")]"
        }
    }

    public struct GenericParam: Sendable, Hashable {
        public var row: Int
        /// Position in the owner's parameter list (`!n` / `!!n`).
        public var number: Int
        public var flags: UInt16
        public var name: String
        /// Owner token: TypeDef (0x02…) or MethodDef (0x06…).
        public var owner: UInt32
        /// Type constraints (base class and interfaces).
        public var constraints: [String]
        public var token: UInt32 { 0x2A00_0000 | UInt32(row) }
        /// "out" (covariant), "in" (contravariant) or nil.
        public var variance: String? { flags & 3 == 1 ? "out" : flags & 3 == 2 ? "in" : nil }
        /// Every constraint in C# order: `class`/`struct`, types, `new()`.
        public var allConstraints: [String] {
            var out: [String] = []
            if flags & 0x8 != 0 { out.append("struct") } else if flags & 0x4 != 0 { out.append("class") }
            out += constraints.filter { !(flags & 0x8 != 0 && $0 == "System.ValueType") }
            if flags & 0x10 != 0, flags & 0x8 == 0 { out.append("new()") }
            return out
        }
    }

    public struct ManifestResource: Sendable, Hashable {
        public var row: Int
        public var name: String
        /// Offset in the CLI resources directory (embedded) or in the linked file.
        public var offset: UInt32
        public var flags: UInt32
        /// Nil for a resource embedded in this file; else the file or assembly reference it lives in.
        public var implementation: String?
        public var isPublic: Bool { flags & 7 == 1 }
        public var isEmbedded: Bool { implementation == nil }
    }

    // MARK: Lookups

    public func properties(ofType row: Int) -> [Property] { properties.filter { $0.owner == row } }
    public func events(ofType row: Int) -> [Event] { events.filter { $0.owner == row } }
    public func customAttributes(of token: UInt32) -> [CustomAttribute] { customAttributes.filter { $0.parent == token } }
    public func genericParams(of token: UInt32) -> [GenericParam] { genericParams.filter { $0.owner == token }.sorted { $0.number < $1.number } }

    /// Readable name of a metadata item that can carry custom attributes.
    public func itemName(_ token: UInt32) -> String {
        let row = Int(token & 0xffffff)
        switch token >> 24 {
        case 0x00: return "module \(moduleName)"
        case 0x20: return "assembly \(assembly?.name ?? "")"
        case 0x02: return typeDef(row)?.fullName ?? badToken(token)
        case 0x06: return method(row).map(methodName) ?? badToken(token)
        case 0x04: return field(row).map(fieldName) ?? badToken(token)
        case 0x17:
            guard row >= 1, row <= properties.count else { return badToken(token) }
            let p = properties[row - 1]
            return "\(p.owner.flatMap { typeDef($0)?.fullName } ?? "?")::\(p.name)"
        case 0x14:
            guard row >= 1, row <= events.count else { return badToken(token) }
            let e = events[row - 1]
            return "\(e.owner.flatMap { typeDef($0)?.fullName } ?? "?")::\(e.name)"
        case 0x2A:
            guard row >= 1, row <= genericParams.count else { return badToken(token) }
            return "generic parameter \(genericParams[row - 1].name) of \(itemName(genericParams[row - 1].owner))"
        case 0x08: return "parameter row \(row)"
        default: return tokenName(token)
        }
    }
}

/// Decoding of the member tables, run once from `CLIMetadata.init`.
struct MemberTables {
    var properties: [CLIMetadata.Property] = []
    var events: [CLIMetadata.Event] = []
    var customAttributes: [CLIMetadata.CustomAttribute] = []
    var genericParams: [CLIMetadata.GenericParam] = []
    var resources: [CLIMetadata.ManifestResource] = []

    static let hasCustomAttributeTables = [0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14,
                                           0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B]

    static func decode(tables: TableStream, str: (Int) -> String, blob: (Int) -> ArraySlice<UInt8>, decoder: SigDecoder,
                       typeDefs: [CLIMetadata.TypeDef], methods: [CLIMetadata.MethodDef], memberRefs: [CLIMetadata.MemberRef],
                       fields: [CLIMetadata.Field], externalEnums: ((String) -> String?)? = nil) -> MemberTables {
        var out = MemberTables()

        // Properties: PropertyMap gives each type's first property; runs end at the next map row
        // (list indexes go through PropertyPtr/EventPtr when present).
        func ownerRanges(map: Int, list: Int) -> [Int: Int] {
            let rows = tables.rowRange(map).map { tables.row(map, $0) }.sorted { $0[1] < $1[1] }
            var owner: [Int: Int] = [:]
            for (k, r) in rows.enumerated() where r[1] >= 1 {
                for p in tables.list(list, from: r[1], to: k + 1 < rows.count ? rows[k + 1][1] : nil) { owner[p] = r[0] }
            }
            return owner
        }
        let propOwner = ownerRanges(map: 0x15, list: 0x17)
        out.properties = tables.rowRange(0x17).map { i in
            let r = tables.row(0x17, i)
            var d = decoder
            let sig = d.propertySig(blob(r[2]))
            return CLIMetadata.Property(row: i, flags: UInt16(r[0]), name: str(r[1]), type: sig.type, parameters: sig.parameters,
                                        hasThis: sig.hasThis, owner: propOwner[i])
        }
        let eventOwner = ownerRanges(map: 0x12, list: 0x14)
        out.events = tables.rowRange(0x14).map { i in
            let r = tables.row(0x14, i)
            var d = decoder
            return CLIMetadata.Event(row: i, flags: UInt16(r[0]), name: str(r[1]), type: r[2] == 0 ? "?" : d.typeDefOrRef(r[2]), owner: eventOwner[i])
        }
        // MethodSemantics: accessors of properties and events.
        for i in tables.rowRange(0x18) {
            let r = tables.row(0x18, i)
            let sem = r[0], method = r[1], (tag, idx) = (r[2] & 1, r[2] >> 1)
            if tag == 1, idx >= 1, idx <= out.properties.count {
                if sem & 0x2 != 0 { out.properties[idx - 1].getter = method }
                else if sem & 0x1 != 0 { out.properties[idx - 1].setter = method }
                else { out.properties[idx - 1].others.append(method) }
            } else if tag == 0, idx >= 1, idx <= out.events.count {
                if sem & 0x8 != 0 { out.events[idx - 1].adder = method }
                else if sem & 0x10 != 0 { out.events[idx - 1].remover = method }
                else if sem & 0x20 != 0 { out.events[idx - 1].raiser = method }
                else { out.events[idx - 1].others.append(method) }
            }
        }

        // Generic parameters and their constraints.
        var constraints: [Int: [String]] = [:]
        for i in tables.rowRange(0x2C) {
            let r = tables.row(0x2C, i)
            var d = decoder
            constraints[r[0], default: []].append(d.typeDefOrRef(r[1]))
        }
        out.genericParams = tables.rowRange(0x2A).map { i in
            let r = tables.row(0x2A, i)
            let (tag, idx) = (r[2] & 1, r[2] >> 1)
            return CLIMetadata.GenericParam(row: i, number: r[0], flags: UInt16(r[1]), name: str(r[3]),
                                            owner: (tag == 0 ? 0x0200_0000 : 0x0600_0000) | UInt32(idx), constraints: constraints[i] ?? [])
        }

        // Custom attributes.
        var enums: [String: String] = [:]
        for t in typeDefs where t.kind == "enum" {
            if let f = t.fields.compactMap({ $0 >= 1 && $0 <= fields.count ? fields[$0 - 1] : nil }).first(where: { !$0.isStatic }) {
                enums[t.fullName] = f.type
            }
        }
        out.customAttributes = tables.rowRange(0x0C).map { i in
            let r = tables.row(0x0C, i)
            let (ptag, pidx) = (r[0] & 31, r[0] >> 5)
            let ptable = ptag < hasCustomAttributeTables.count ? hasCustomAttributeTables[ptag] : 0xFF
            let parent = UInt32(ptable) << 24 | UInt32(pidx)
            let (ctag, cidx) = (r[1] & 7, r[1] >> 3)
            var type = "?", ctor: UInt32 = 0
            var sig = CLIMetadata.MethodSignature.unknown
            if ctag == 2, cidx >= 1, cidx <= methods.count {
                let m = methods[cidx - 1]
                type = m.owner.map { typeDefs[$0 - 1].fullName } ?? "<Module>"
                ctor = m.token; sig = m.signature
            } else if ctag == 3, cidx >= 1, cidx <= memberRefs.count {
                let m = memberRefs[cidx - 1]
                type = m.parent; ctor = m.token; sig = m.signature ?? .unknown
            }
            var reader = AttributeBlob(bytes: blob(r[2]), enums: enums, external: externalEnums)
            let (args, named, error) = reader.decode(parameters: sig.parameters)
            return CLIMetadata.CustomAttribute(row: i, parent: parent, type: type, constructor: ctor, arguments: args, named: named, error: error)
        }

        // Manifest resources.
        out.resources = tables.rowRange(0x28).map { i in
            let r = tables.row(0x28, i)
            let (tag, idx) = (r[3] & 3, r[3] >> 2)
            var impl: String?
            if idx != 0 {
                switch tag {
                case 0: impl = "file " + (idx <= tables.rows[0x26] ? str(tables.row(0x26, idx)[1]) : "?")
                case 1: impl = "assembly " + (idx <= tables.rows[0x23] ? str(tables.row(0x23, idx)[6]) : "?")
                default: impl = "exported type \(idx)"
                }
            }
            return CLIMetadata.ManifestResource(row: i, name: str(r[2]), offset: UInt32(r[0]), flags: UInt32(r[1]), implementation: impl)
        }
        return out
    }
}

/// Custom attribute value blob (ECMA-335 II.23.3): prolog 0x0001, fixed arguments typed by the
/// constructor signature, then named field/property arguments. Values render as C# literals.
struct AttributeBlob {
    let bytes: ArraySlice<UInt8>
    let enums: [String: String]
    /// Underlying types of enums from other assemblies (nil: assume `int`).
    let external: ((String) -> String?)?
    var o: Int

    init(bytes: ArraySlice<UInt8>, enums: [String: String], external: ((String) -> String?)? = nil) {
        self.bytes = bytes; self.enums = enums; self.external = external; o = bytes.startIndex
    }

    struct Truncated: Error {}

    mutating func take(_ n: Int) throws(Truncated) -> UInt64 {
        guard o + n <= bytes.endIndex else { throw Truncated() }
        defer { o += n }
        return (0..<n).reduce(UInt64(0)) { $0 | UInt64(bytes[o + $1]) << (8 * UInt64($1)) }
    }

    mutating func serString() throws(Truncated) -> String? {
        guard o < bytes.endIndex else { throw Truncated() }
        if bytes[o] == 0xFF { o += 1; return nil }
        guard let n = CLIMetadata.compressed(bytes, &o), o + n <= bytes.endIndex else { throw Truncated() }
        defer { o += n }
        return String(decoding: bytes[o..<(o + n)], as: UTF8.self)
    }

    mutating func decode(parameters: [String]) -> ([String], [CLIMetadata.NamedArgument], String?) {
        var args: [String] = [], named: [CLIMetadata.NamedArgument] = []
        guard !bytes.isEmpty else { return (parameters.isEmpty ? [] : parameters.map { _ in "?" }, [], parameters.isEmpty ? nil : "empty value blob") }
        do throws(Truncated) {
            guard try take(2) == 1 else { return ([], [], "bad prolog") }
            for p in parameters { args.append(try value(p)) }
            guard o < bytes.endIndex else { return (args, named, nil) }
            let n = Int(try take(2))
            for _ in 0..<min(n, 256) {
                let kind = try take(1)
                let type = try elementType()
                let name = try serString() ?? ""
                named.append(.init(isField: kind == 0x53, name: name, type: type, value: try value(type)))
            }
            return (args, named, nil)
        } catch {
            return (args, named, "value blob is truncated")
        }
    }

    /// FieldOrPropType (II.23.3) to a type name `value(_:)` understands.
    mutating func elementType() throws(Truncated) -> String {
        let e = UInt8(try take(1))
        if let p = SigDecoder.primitives[e] { return p }
        switch e {
        case 0x50: return "System.Type"
        case 0x51: return "object"
        case 0x55:
            let n = try serString() ?? "?"
            return n.split(separator: ",").first.map { String($0).trimmingCharacters(in: .whitespaces) } ?? n
        case 0x1D: return try elementType() + "[]"
        default: return String(format: "<elem 0x%02x>", e)
        }
    }

    mutating func value(_ type: String) throws(Truncated) -> String {
        switch type {
        case "bool": return try take(1) != 0 ? "true" : "false"
        case "char":
            let c = UInt16(try take(2))
            return Unicode.Scalar(c).map { "'\(Character($0))'" } ?? "'\\u\(String(c, radix: 16))'"
        case "sbyte": return "\(Int8(truncatingIfNeeded: try take(1)))"
        case "byte": return "\(try take(1))"
        case "short": return "\(Int16(truncatingIfNeeded: try take(2)))"
        case "ushort": return "\(try take(2))"
        case "int": return "\(Int32(truncatingIfNeeded: try take(4)))"
        case "uint": return "\(try take(4))"
        case "long": return "\(Int64(bitPattern: try take(8)))"
        case "ulong": return "\(try take(8))"
        case "float": return "\(Float(bitPattern: UInt32(try take(4))))f"
        case "double": return "\(Double(bitPattern: try take(8)))"
        case "string": return try serString().map(CLIMetadata.quote) ?? "null"
        case "System.Type": return try serString().map { "typeof(\($0.split(separator: ",").first.map(String.init) ?? $0))" } ?? "null"
        case "object": return try value(try elementType())
        default:
            if type.hasSuffix("[]") {
                let n = try take(4)
                if n == 0xFFFF_FFFF { return "null" }
                let elem = String(type.dropLast(2))
                var items: [String] = []
                for _ in 0..<min(Int(n), 4096) { items.append(try value(elem)) }
                return "new \(elem)[] { \(items.joined(separator: ", ")) }"
            }
            if type.hasPrefix("<elem") { throw Truncated() }
            // Enum: defined here, or found in another assembly by the resolver; else int32.
            return "(\(type))\(try value(enums[type] ?? external?(type) ?? "int"))"
        }
    }
}
