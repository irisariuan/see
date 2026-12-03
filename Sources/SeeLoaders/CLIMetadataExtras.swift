public import SeeCore

// Constant values, marshalling descriptors (FieldMarshal), security declarations (DeclSecurity),
// File and ExportedType rows of a .NET assembly.

extension CLIMetadata {
    /// A Constant row: the literal value of a field, parameter default or property default.
    public struct Constant: Sendable, Hashable {
        /// Field (0x04…), Param (0x08…) or Property (0x17…) token.
        public var parent: UInt32
        /// Element type name (`int`, `string`, `null` for a null reference).
        public var type: String
        /// C# literal (`42`, `"text"`, `null`, `1.5f`).
        public var value: String
    }

    /// A FieldMarshal row: how a field or parameter is marshalled to native code.
    public struct Marshal: Sendable, Hashable {
        /// Field (0x04…) or Param (0x08…) token.
        public var parent: UInt32
        /// `MarshalAs(UnmanagedType.LPWStr)`-style text.
        public var text: String
    }

    /// A DeclSecurity row: a declarative security attribute set.
    public struct SecurityDeclaration: Sendable, Hashable {
        /// TypeDef, MethodDef or Assembly token.
        public var parent: UInt32
        /// `Demand`, `LinkDemand`, `RequestMinimum`, …
        public var action: String
        /// Permission attributes (`[System.Security.Permissions.SecurityPermission(Flags = …)]`),
        /// or the XML permission set of pre-2.0 assemblies.
        public var permissions: [String]
    }

    /// A File row: another file of a multi-file assembly.
    public struct FileRef: Sendable, Hashable {
        public var name: String
        public var containsMetadata: Bool
        public var hash: String
    }

    /// An ExportedType row: a type in another module of this assembly, or forwarded to another assembly.
    public struct ExportedType: Sendable, Hashable {
        public var fullName: String
        public var flags: UInt32
        /// "assembly X", "file X" or "exported type Outer".
        public var implementation: String
        /// The assembly a forwarder sends the type to (nil for types in other modules).
        public var forwardedTo: String?
        public var isForwarder: Bool { flags & 0x0020_0000 != 0 }
    }

    public func constant(of token: UInt32) -> Constant? { constants.first { $0.parent == token } }
    public func marshal(of token: UInt32) -> Marshal? { marshals.first { $0.parent == token } }
    public func securityDeclarations(of token: UInt32) -> [SecurityDeclaration] { securityDeclarations.filter { $0.parent == token } }

    /// Param row token for parameter `sequence` (0 = return value) of a method, when it has a row.
    public func paramToken(method: MethodDef, sequence: Int) -> UInt32? {
        method.params.first { $0.sequence == sequence }.map { 0x0800_0000 | UInt32($0.row) }
    }
}

/// Decoding of the extra tables, run once from `CLIMetadata.init`.
struct ExtraTables {
    var constants: [CLIMetadata.Constant] = []
    var marshals: [CLIMetadata.Marshal] = []
    var security: [CLIMetadata.SecurityDeclaration] = []
    var files: [CLIMetadata.FileRef] = []
    var exportedTypes: [CLIMetadata.ExportedType] = []

    static func decode(tables: TableStream, str: (Int) -> String, blob: (Int) -> ArraySlice<UInt8>,
                       assemblyRefs: [CLIMetadata.AssemblyIdentity]) -> ExtraTables {
        var out = ExtraTables()
        func token(_ coded: Int, bits: Int, _ ids: [Int]) -> UInt32 {
            let tag = coded & ((1 << bits) - 1), idx = coded >> bits
            return tag < ids.count ? UInt32(ids[tag]) << 24 | UInt32(idx) : 0
        }
        out.constants = tables.rowRange(0x0B).map { i in
            let r = tables.row(0x0B, i)
            let (type, value) = constantValue(UInt8(r[0] & 0xff), blob(r[2]))
            return CLIMetadata.Constant(parent: token(r[1], bits: 2, [0x04, 0x08, 0x17]), type: type, value: value)
        }
        out.marshals = tables.rowRange(0x0D).map { i in
            let r = tables.row(0x0D, i)
            return CLIMetadata.Marshal(parent: token(r[0], bits: 1, [0x04, 0x08]), text: marshalText(blob(r[1])))
        }
        out.security = tables.rowRange(0x0E).map { i in
            let r = tables.row(0x0E, i)
            return CLIMetadata.SecurityDeclaration(parent: token(r[1], bits: 2, [0x02, 0x06, 0x20]), action: securityAction(r[0]),
                                                   permissions: permissionSet(blob(r[2])))
        }
        out.files = tables.rowRange(0x26).map { i in
            let r = tables.row(0x26, i)
            return CLIMetadata.FileRef(name: str(r[1]), containsMetadata: r[0] & 1 == 0, hash: blob(r[2]).map { String(format: "%02x", $0) }.joined())
        }
        let raw = tables.rowRange(0x27).map { tables.row(0x27, $0) }
        func etName(_ i: Int, depth: Int = 0) -> String {
            guard i >= 1, i <= raw.count, depth < 16 else { return "?" }
            let r = raw[i - 1]
            let local = (str(r[3]).isEmpty ? "" : str(r[3]) + ".") + str(r[2])
            return r[4] & 3 == 2 ? etName(r[4] >> 2, depth: depth + 1) + "/" + str(r[2]) : local
        }
        out.exportedTypes = raw.enumerated().map { k, r in
            let (tag, idx) = (r[4] & 3, r[4] >> 2)
            var impl = "?", forwarded: String?
            switch tag {
            case 0: impl = "file " + (idx >= 1 && idx <= tables.rows[0x26] ? str(tables.row(0x26, idx)[1]) : "?")
            case 1:
                let name = idx >= 1 && idx <= assemblyRefs.count ? assemblyRefs[idx - 1].name : "?"
                impl = "assembly " + name
                forwarded = name
            default: impl = "exported type " + etName(idx)
            }
            return CLIMetadata.ExportedType(fullName: etName(k + 1), flags: UInt32(r[0]), implementation: impl,
                                            forwardedTo: r[0] & 0x0020_0000 != 0 ? forwarded : nil)
        }
        return out
    }

    // MARK: Constant

    static func constantValue(_ e: UInt8, _ b: ArraySlice<UInt8>) -> (String, String) {
        func le(_ n: Int) -> UInt64? {
            guard b.count >= n else { return nil }
            return (0..<n).reduce(UInt64(0)) { $0 | UInt64(b[b.startIndex + $1]) << (8 * UInt64($1)) }
        }
        let bad = "<bad constant>"
        switch e {
        case 0x02: return ("bool", le(1).map { $0 != 0 ? "true" : "false" } ?? bad)
        case 0x03: return ("char", le(2).map { c in Unicode.Scalar(UInt16(c)).map { "'\(Character($0))'" } ?? "'\\u\(String(c, radix: 16))'" } ?? bad)
        case 0x04: return ("sbyte", le(1).map { "\(Int8(truncatingIfNeeded: $0))" } ?? bad)
        case 0x05: return ("byte", le(1).map { "\($0)" } ?? bad)
        case 0x06: return ("short", le(2).map { "\(Int16(truncatingIfNeeded: $0))" } ?? bad)
        case 0x07: return ("ushort", le(2).map { "\($0)" } ?? bad)
        case 0x08: return ("int", le(4).map { "\(Int32(truncatingIfNeeded: $0))" } ?? bad)
        case 0x09: return ("uint", le(4).map { "\($0)u" } ?? bad)
        case 0x0A: return ("long", le(8).map { "\(Int64(bitPattern: $0))L" } ?? bad)
        case 0x0B: return ("ulong", le(8).map { "\($0)UL" } ?? bad)
        case 0x0C: return ("float", le(4).map { "\(Float(bitPattern: UInt32($0)))f" } ?? bad)
        case 0x0D: return ("double", le(8).map { "\(Double(bitPattern: $0))" } ?? bad)
        case 0x0E:
            let units = stride(from: b.startIndex, to: b.startIndex + (b.count & ~1), by: 2).map { UInt16(b[$0]) | UInt16(b[$0 + 1]) << 8 }
            return ("string", CLIMetadata.quote(String(decoding: units, as: UTF16.self)))
        case 0x12: return ("null", "null")
        default: return (String(format: "<elem 0x%02x>", e), bad)
        }
    }

    // MARK: FieldMarshal

    static let nativeTypes: [UInt8: String] = [
        0x02: "Bool", 0x03: "I1", 0x04: "U1", 0x05: "I2", 0x06: "U2", 0x07: "I4", 0x08: "U4", 0x09: "I8", 0x0A: "U8",
        0x0B: "R4", 0x0C: "R8", 0x0F: "Currency", 0x13: "BStr", 0x14: "LPStr", 0x15: "LPWStr", 0x16: "LPTStr",
        0x17: "ByValTStr", 0x19: "IUnknown", 0x1A: "IDispatch", 0x1B: "Struct", 0x1C: "Interface", 0x1D: "SafeArray",
        0x1E: "ByValArray", 0x1F: "SysInt", 0x20: "SysUInt", 0x22: "VBByRefStr", 0x23: "AnsiBStr", 0x24: "TBStr",
        0x25: "VariantBool", 0x26: "FunctionPtr", 0x28: "AsAny", 0x2A: "LPArray", 0x2B: "LPStruct",
        0x2C: "CustomMarshaler", 0x2D: "Error", 0x2E: "IInspectable", 0x2F: "HString", 0x30: "LPUTF8Str",
    ]

    /// Native type blob (ECMA-335 II.23.4) as `MarshalAs(UnmanagedType.X, …)`.
    static func marshalText(_ b: ArraySlice<UInt8>) -> String {
        guard let first = b.first else { return "MarshalAs(?)" }
        var o = b.startIndex + 1
        func name(_ t: UInt8) -> String { "UnmanagedType." + (nativeTypes[t] ?? String(format: "0x%02x", t)) }
        var parts = [name(first)]
        switch first {
        case 0x17, 0x1E:
            if let n = CLIMetadata.compressed(b, &o) { parts.append("SizeConst = \(n)") }
            if first == 0x1E, o < b.endIndex, b[o] != 0x50 { parts.append("ArraySubType = " + name(b[o])) }
        case 0x2A:
            if o < b.endIndex, b[o] != 0x50 { parts.append("ArraySubType = " + name(b[o])) }
            o += 1
            if let p = CLIMetadata.compressed(b, &o) { parts.append("SizeParamIndex = \(p)") }
            if let n = CLIMetadata.compressed(b, &o), n > 0 { parts.append("SizeConst = \(n)") }
        case 0x1D:
            if o < b.endIndex { parts.append(String(format: "SafeArraySubType = (VarEnum)%d", b[o])) }
        case 0x2C:
            var strings: [String] = []
            for _ in 0..<4 {
                guard let n = CLIMetadata.compressed(b, &o), o + n <= b.endIndex else { break }
                strings.append(String(decoding: b[o..<(o + n)], as: UTF8.self))
                o += n
            }
            if strings.count > 2, !strings[2].isEmpty { parts.append("MarshalType = " + CLIMetadata.quote(strings[2])) }
            if strings.count > 3, !strings[3].isEmpty { parts.append("MarshalCookie = " + CLIMetadata.quote(strings[3])) }
        default: break
        }
        return "MarshalAs(" + parts.joined(separator: ", ") + ")"
    }

    // MARK: DeclSecurity

    static func securityAction(_ a: Int) -> String {
        let names = [1: "Request", 2: "Demand", 3: "Assert", 4: "Deny", 5: "PermitOnly", 6: "LinkDemand", 7: "InheritanceDemand",
                     8: "RequestMinimum", 9: "RequestOptional", 10: "RequestRefuse", 11: "PreJitGrant", 12: "PreJitDeny",
                     13: "NonCasDemand", 14: "NonCasLinkDemand", 15: "NonCasInheritance"]
        return names[a] ?? "action \(a)"
    }

    /// Permission set blob: the 2.0 binary form (`.`, count, then per attribute its type name and
    /// named arguments) or a UTF-16 XML permission set.
    static func permissionSet(_ b: ArraySlice<UInt8>) -> [String] {
        guard let first = b.first else { return [] }
        guard first == 0x2E else {
            let units = stride(from: b.startIndex, to: b.startIndex + (b.count & ~1), by: 2).map { UInt16(b[$0]) | UInt16(b[$0 + 1]) << 8 }
            return [String(decoding: units, as: UTF16.self)]
        }
        var o = b.startIndex + 1
        var out: [String] = []
        let count = CLIMetadata.compressed(b, &o) ?? 0
        for _ in 0..<min(count, 256) {
            guard let tn = CLIMetadata.compressed(b, &o), o + tn <= b.endIndex else { break }
            let type = String(decoding: b[o..<(o + tn)], as: UTF8.self).split(separator: ",").first.map(String.init) ?? "?"
            o += tn
            guard let len = CLIMetadata.compressed(b, &o), o + len <= b.endIndex else { break }
            var p = o
            let props = b[o..<(o + len)]
            o += len
            let n = CLIMetadata.compressed(props, &p) ?? 0
            // Same named-argument encoding as a custom attribute blob after its prolog and count.
            let fake = [0x01, 0x00, UInt8(n & 0xff), UInt8(n >> 8 & 0xff)] + Array(props[p...])
            var reader = AttributeBlob(bytes: fake[...], enums: [:])
            let (_, named, _) = reader.decode(parameters: [])
            let short = type.hasSuffix("Attribute") ? String(type.dropLast(9)) : type
            out.append("[\(short)" + (named.isEmpty ? "" : "(" + named.map { "\($0.name) = \($0.value)" }.joined(separator: ", ") + ")") + "]")
        }
        return out
    }
}
