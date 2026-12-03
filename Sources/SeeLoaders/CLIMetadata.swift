public import SeeCore

/// ECMA-335 metadata of a .NET assembly: the CLI header (PE data directory 14), the metadata
/// root and its streams (`#~`/`#-`, `#Strings`, `#US`, `#Blob`, `#GUID`) and the tables a
/// disassembler needs, with signatures decoded to readable C#-style type names. Every table's
/// row size is computed so any table layout parses; the main tables (Module, TypeRef, TypeDef,
/// Field, MethodDef, Param, MemberRef, TypeSpec, MethodSpec, StandAloneSig, ModuleRef, ImplMap,
/// NestedClass, Assembly, AssemblyRef, Property, Event, MethodSemantics, CustomAttribute,
/// GenericParam, GenericParamConstraint, ManifestResource) are decoded into rows.
/// Method bodies are read on demand from the image (`CILMethodBody`).
public final class CLIMetadata: Sendable {
    // MARK: Model

    public struct Header: Sendable, Codable, Hashable {
        public var runtimeVersion: String
        public var flags: UInt32
        public var entryPointToken: UInt32
        public var metadataRVA: UInt32
        public var metadataSize: UInt32
        public var resourcesRVA: UInt32
        public var resourcesSize: UInt32
        public var strongNameRVA: UInt32
        public var strongNameSize: UInt32
        public var vtableFixupsRVA: UInt32
        public var vtableFixupsSize: UInt32

        public var ilOnly: Bool { flags & 0x1 != 0 }
        public var requires32Bit: Bool { flags & 0x2 != 0 }
        public var strongNameSigned: Bool { flags & 0x8 != 0 }
        public var nativeEntryPoint: Bool { flags & 0x10 != 0 }
        public var prefers32Bit: Bool { flags & 0x20000 != 0 }
        public var flagNames: [String] {
            var out: [String] = []
            if ilOnly { out.append("ILONLY") }
            if requires32Bit { out.append("32BITREQUIRED") }
            if strongNameSigned { out.append("STRONGNAMESIGNED") }
            if nativeEntryPoint { out.append("NATIVE_ENTRYPOINT") }
            if flags & 0x10000 != 0 { out.append("TRACKDEBUGDATA") }
            if prefers32Bit { out.append("32BITPREFERRED") }
            return out
        }
    }

    public struct Stream: Sendable, Codable, Hashable {
        public var name: String
        public var offset: Int
        public var size: Int
    }

    public struct AssemblyIdentity: Sendable, Codable, Hashable {
        public var name: String
        public var version: String
        public var culture: String
        public var publicKeyOrToken: String
        public var flags: UInt32
        public var displayName: String {
            "\(name), Version=\(version), Culture=\(culture.isEmpty ? "neutral" : culture), PublicKeyToken=\(publicKeyOrToken.isEmpty ? "null" : publicKeyOrToken)"
        }
    }

    public struct TypeRef: Sendable, Hashable {
        public var name: String
        public var namespace: String
        /// Assembly, module or enclosing type this reference resolves through.
        public var scope: String
        public var fullName: String
    }

    public struct TypeDef: Sendable, Hashable {
        /// 1-based row in the TypeDef table.
        public var row: Int
        public var flags: UInt32
        public var name: String
        public var namespace: String
        public var extends: String?
        /// Index of the enclosing type (1-based TypeDef row) for nested types.
        public var enclosing: Int?
        /// Field and MethodDef rows of the type (through FieldPtr/MethodPtr when present).
        public var fields: [Int]
        public var methods: [Int]
        public var fullName: String
        public var token: UInt32 { 0x0200_0000 | UInt32(row) }

        public var kind: String {
            if flags & 0x20 != 0 { return "interface" }
            if extends == "System.Enum" { return "enum" }
            if extends == "System.ValueType" { return "struct" }
            if extends == "System.MulticastDelegate" { return "delegate" }
            return "class"
        }
        public var visibility: String {
            ["private", "public", "nested public", "nested private", "nested family", "nested assembly",
             "nested famandassem", "nested famorassem"][Int(flags & 0x7)]
        }
    }

    public struct Field: Sendable, Hashable {
        public var row: Int
        public var flags: UInt16
        public var name: String
        public var type: String
        public var owner: Int?
        public var isStatic: Bool { flags & 0x10 != 0 }
        public var token: UInt32 { 0x0400_0000 | UInt32(row) }
    }

    public struct Param: Sendable, Hashable {
        public var flags: UInt16
        public var sequence: Int
        public var name: String
        /// 1-based Param row (0 when unknown).
        public var row: Int = 0
    }

    public struct MethodDef: Sendable, Hashable {
        public var row: Int
        public var rva: UInt32
        public var implFlags: UInt16
        public var flags: UInt16
        public var name: String
        public var signature: MethodSignature
        public var params: [Param]
        public var owner: Int?
        /// P/Invoke target ("user32.dll!MessageBoxW") from ImplMap.
        public var pinvoke: String?
        public var token: UInt32 { 0x0600_0000 | UInt32(row) }
        public var isStatic: Bool { flags & 0x10 != 0 }
        public var isAbstract: Bool { flags & 0x400 != 0 }
        /// CodeTypeMask: 0 IL, 1 native, 3 runtime.
        public var codeType: UInt16 { implFlags & 0x3 }
        public var isIL: Bool { codeType == 0 && rva != 0 }
        public var isNative: Bool { codeType == 1 && rva != 0 }
        public var isPInvoke: Bool { flags & 0x2000 != 0 }
    }

    public struct MemberRef: Sendable, Hashable {
        public var row: Int
        public var parent: String
        public var name: String
        public var isField: Bool
        /// Field type, or nil for methods.
        public var fieldType: String?
        public var signature: MethodSignature?
        public var token: UInt32 { 0x0A00_0000 | UInt32(row) }
    }

    public struct MethodSignature: Sendable, Hashable {
        public var hasThis: Bool
        public var callingConvention: UInt8
        public var genericParameters: Int
        public var returnType: String
        public var parameters: [String]
        public static let unknown = MethodSignature(hasThis: false, callingConvention: 0, genericParameters: 0, returnType: "?", parameters: [])
        public var parameterList: String { "(" + parameters.joined(separator: ", ") + ")" }
    }

    public struct UserString: Sendable, Codable, Hashable {
        /// Offset in the #US heap; the ldstr token is 0x70000000 | offset.
        public var offset: Int
        public var value: String
        public var token: UInt32 { 0x7000_0000 | UInt32(offset) }
    }

    public let header: Header
    public let versionString: String
    public let streams: [Stream]
    /// Row counts by table id (0x00…0x3F); zero for absent tables.
    public let rowCounts: [Int]
    public let moduleName: String
    public let mvid: String?
    public let assembly: AssemblyIdentity?
    public let assemblyRefs: [AssemblyIdentity]
    public let moduleRefs: [String]
    public let typeRefs: [TypeRef]
    public let typeDefs: [TypeDef]
    public let fields: [Field]
    public let methods: [MethodDef]
    public let memberRefs: [MemberRef]
    public let typeSpecs: [String]
    /// MethodSpec rows: (generic method text, instantiation).
    public let methodSpecs: [(method: String, instantiation: String)]
    /// StandAloneSig rows decoded (local variable lists or call-site signatures).
    public let standAloneSigs: [String]
    /// StandAloneSig rows that are local-variable signatures: the local types (nil for others).
    public let standAloneLocals: [[String]?]
    /// StandAloneSig rows that are call-site signatures (calli), nil for others.
    public let standAloneMethods: [MethodSignature?]
    /// MethodSpec rows: the generic method's token (MethodDef 0x06… or MemberRef 0x0A…).
    public let methodSpecParents: [UInt32]
    /// Properties, events, custom attributes, generic parameters and manifest resources
    /// (`CLIMetadataMembers.swift`).
    public let properties: [Property]
    public let events: [Event]
    public let customAttributes: [CustomAttribute]
    public let genericParams: [GenericParam]
    public let manifestResources: [ManifestResource]
    /// Debug info from Portable PDB tables (0x30–0x37) in this metadata, nil when there are none.
    public let debugTables: ManagedDebugInfo?
    /// Constant, FieldMarshal, DeclSecurity, File and ExportedType rows (`CLIMetadataExtras.swift`).
    public let constants: [Constant]
    public let marshals: [Marshal]
    public let securityDeclarations: [SecurityDeclaration]
    public let files: [FileRef]
    public let exportedTypes: [ExportedType]
    let userStringHeap: [UInt8]

    public static let tableNames: [Int: String] = [
        0x00: "Module", 0x01: "TypeRef", 0x02: "TypeDef", 0x03: "FieldPtr", 0x04: "Field", 0x05: "MethodPtr",
        0x06: "MethodDef", 0x07: "ParamPtr", 0x08: "Param", 0x09: "InterfaceImpl", 0x0A: "MemberRef", 0x0B: "Constant",
        0x0C: "CustomAttribute", 0x0D: "FieldMarshal", 0x0E: "DeclSecurity", 0x0F: "ClassLayout", 0x10: "FieldLayout",
        0x11: "StandAloneSig", 0x12: "EventMap", 0x13: "EventPtr", 0x14: "Event", 0x15: "PropertyMap", 0x16: "PropertyPtr",
        0x17: "Property", 0x18: "MethodSemantics", 0x19: "MethodImpl", 0x1A: "ModuleRef", 0x1B: "TypeSpec", 0x1C: "ImplMap",
        0x1D: "FieldRVA", 0x1E: "EncLog", 0x1F: "EncMap", 0x20: "Assembly", 0x21: "AssemblyProcessor", 0x22: "AssemblyOS",
        0x23: "AssemblyRef", 0x24: "AssemblyRefProcessor", 0x25: "AssemblyRefOS", 0x26: "File", 0x27: "ExportedType",
        0x28: "ManifestResource", 0x29: "NestedClass", 0x2A: "GenericParam", 0x2B: "MethodSpec", 0x2C: "GenericParamConstraint",
        0x30: "Document", 0x31: "MethodDebugInformation", 0x32: "LocalScope", 0x33: "LocalVariable", 0x34: "LocalConstant",
        0x35: "ImportScope", 0x36: "StateMachineMethod", 0x37: "CustomDebugInformation",
    ]

    // MARK: Names

    public func typeDef(_ row: Int) -> TypeDef? { row >= 1 && row <= typeDefs.count ? typeDefs[row - 1] : nil }
    public func method(_ row: Int) -> MethodDef? { row >= 1 && row <= methods.count ? methods[row - 1] : nil }
    public func field(_ row: Int) -> Field? { row >= 1 && row <= fields.count ? fields[row - 1] : nil }

    /// `Namespace.Type::Method(int, string)`.
    public func methodName(_ m: MethodDef) -> String {
        let owner = m.owner.flatMap { typeDef($0)?.fullName } ?? "<Module>"
        let generic = m.signature.genericParameters > 0 ? "<" + (0..<m.signature.genericParameters).map { "!!\($0)" }.joined(separator: ",") + ">" : ""
        return "\(owner)::\(m.name)\(generic)\(m.signature.parameterList)"
    }

    public func fieldName(_ f: Field) -> String {
        "\(f.owner.flatMap { typeDef($0)?.fullName } ?? "<Module>")::\(f.name)"
    }

    /// Text for a metadata token (method, field, type, member reference, method spec, string, signature).
    public func tokenName(_ token: UInt32) -> String {
        let row = Int(token & 0x00ff_ffff)
        switch token >> 24 {
        case 0x01: return row >= 1 && row <= typeRefs.count ? typeRefs[row - 1].fullName : badToken(token)
        case 0x02: return typeDef(row)?.fullName ?? badToken(token)
        case 0x04: return field(row).map { "\($0.type) \(fieldName($0))" } ?? badToken(token)
        case 0x06: return method(row).map { "\($0.signature.returnType) \(methodName($0))" } ?? badToken(token)
        case 0x0A:
            guard row >= 1 && row <= memberRefs.count else { return badToken(token) }
            return memberRefText(memberRefs[row - 1])
        case 0x11: return row >= 1 && row <= standAloneSigs.count ? standAloneSigs[row - 1] : badToken(token)
        case 0x1B: return row >= 1 && row <= typeSpecs.count ? typeSpecs[row - 1] : badToken(token)
        case 0x2B:
            guard row >= 1 && row <= methodSpecs.count else { return badToken(token) }
            return methodSpecs[row - 1].method + methodSpecs[row - 1].instantiation
        case 0x70: return userString(at: row).map { Self.quote($0) } ?? badToken(token)
        default: return badToken(token)
        }
    }

    func memberRefText(_ r: MemberRef) -> String {
        if r.isField { return "\(r.fieldType ?? "?") \(r.parent)::\(r.name)" }
        let sig = r.signature ?? .unknown
        let generic = sig.genericParameters > 0 ? "<" + (0..<sig.genericParameters).map { "!!\($0)" }.joined(separator: ",") + ">" : ""
        return "\(sig.returnType) \(r.parent)::\(r.name)\(generic)\(sig.parameterList)"
    }

    /// Readable name for a call target without the return type (`System.Console::WriteLine(string)`).
    public func memberName(_ token: UInt32) -> String {
        let row = Int(token & 0x00ff_ffff)
        switch token >> 24 {
        case 0x06: return method(row).map(methodName) ?? badToken(token)
        case 0x04: return field(row).map(fieldName) ?? badToken(token)
        case 0x0A:
            guard row >= 1 && row <= memberRefs.count else { return badToken(token) }
            let r = memberRefs[row - 1]
            return r.isField ? "\(r.parent)::\(r.name)" : "\(r.parent)::\(r.name)\((r.signature ?? .unknown).parameterList)"
        default: return tokenName(token)
        }
    }

    func badToken(_ t: UInt32) -> String { String(format: "<token 0x%08x>", t) }

    static func quote(_ s: String) -> String {
        var out = "\""
        for c in s.unicodeScalars {
            switch c {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\0": out += "\\0"
            default:
                if c.value < 0x20 { out += String(format: "\\u%04x", c.value) } else { out.unicodeScalars.append(c) }
            }
        }
        return out + "\""
    }

    // MARK: User strings

    public func userString(at offset: Int) -> String? {
        guard offset > 0, offset < userStringHeap.count else { return nil }
        var o = offset
        guard let len = Self.compressed(userStringHeap, &o), o + len <= userStringHeap.count else { return nil }
        let units = stride(from: o, to: o + (max(0, len - 1) & ~1), by: 2).map {
            UInt16(userStringHeap[$0]) | UInt16(userStringHeap[$0 + 1]) << 8
        }
        return String(decoding: units, as: UTF16.self)
    }

    /// Every string in the #US heap, in heap order.
    public func userStrings() -> [UserString] {
        var out: [UserString] = []
        var o = 1
        while o < userStringHeap.count {
            let start = o
            guard let len = Self.compressed(userStringHeap, &o) else { break }
            if len == 0 { if o == start { break }; continue }
            if o + len > userStringHeap.count { break }
            if let s = userString(at: start) { out.append(UserString(offset: start, value: s)) }
            o += len
        }
        return out
    }

    // MARK: Parsing

    /// Underlying type of an enum defined in another assembly: (type name, candidate assembly
    /// names, most likely first) → `short`, `long`, … or nil when unknown.
    public typealias EnumResolver = @Sendable (String, [String]) -> String?

    /// `metadata` is the bytes at the header's metadata RVA. `enumResolver` finds enums of other
    /// assemblies for custom attribute values (`CLIAssemblyResolver`); without one they are `int`.
    public init(header: Header, metadata buf: [UInt8], enumResolver: EnumResolver? = nil) throws(SeeError) {
        self.header = header
        let root = try Self.parseRoot(buf)
        versionString = root.version
        let streams = root.streams
        self.streams = streams
        func heap(_ names: String...) -> [UInt8] {
            guard let s = streams.first(where: { names.contains($0.name) }) else { return [] }
            return Array(buf[s.offset..<(s.offset + s.size)])
        }
        let strings = heap("#Strings"), blobs = heap("#Blob"), guids = heap("#GUID")
        userStringHeap = heap("#US")
        guard let ts = streams.first(where: { $0.name == "#~" || $0.name == "#-" }) else {
            throw .malformed("CLI metadata has no #~ table stream")
        }
        let t = Array(buf[ts.offset..<(ts.offset + ts.size)])
        let tables = try TableStream(t, uncompressed: ts.name == "#-", forceBigIndexes: streams.contains { $0.name == "#JTD" })
        rowCounts = tables.rows

        // Heap readers.
        func str(_ i: Int) -> String {
            guard i >= 0, i < strings.count else { return "" }
            var e = i
            while e < strings.count, strings[e] != 0 { e += 1 }
            return String(decoding: strings[i..<e], as: UTF8.self)
        }
        func blob(_ i: Int) -> ArraySlice<UInt8> {
            guard i > 0, i < blobs.count else { return [] }
            var o = i
            guard let n = Self.compressed(blobs, &o), o + n <= blobs.count else { return [] }
            return blobs[o..<(o + n)]
        }
        func guid(_ i: Int) -> String? {
            guard i >= 1, i * 16 <= guids.count else { return nil }
            return Self.formatGUID(Array(guids[((i - 1) * 16)..<(i * 16)]))
        }
        func hex(_ b: ArraySlice<UInt8>) -> String { b.map { String(format: "%02x", $0) }.joined() }

        // Module
        if tables.rows[0x00] > 0 {
            let r = tables.row(0x00, 1)
            moduleName = str(r[1]); mvid = guid(r[2])
        } else { moduleName = ""; mvid = nil }

        // References first: TypeRef names resolve through AssemblyRef/ModuleRef/TypeRef.
        var arefs: [AssemblyIdentity] = []
        for i in tables.rowRange(0x23) {
            let r = tables.row(0x23, i)
            arefs.append(AssemblyIdentity(name: str(r[6]), version: "\(r[0]).\(r[1]).\(r[2]).\(r[3])", culture: str(r[7]),
                                          publicKeyOrToken: hex(blob(r[5])), flags: UInt32(r[4])))
        }
        assemblyRefs = arefs
        if tables.rows[0x20] > 0 {
            let r = tables.row(0x20, 1)
            var key = hex(blob(r[6]))
            if key.count > 64 { key = String(key.prefix(16)) + "…" }
            assembly = AssemblyIdentity(name: str(r[7]), version: "\(r[1]).\(r[2]).\(r[3]).\(r[4])", culture: str(r[8]),
                                        publicKeyOrToken: key, flags: UInt32(r[5]))
        } else { assembly = nil }
        let moduleRefs = tables.rowRange(0x1A).map { str(tables.row(0x1A, $0)[0]) }
        self.moduleRefs = moduleRefs

        var trefs: [TypeRef] = []
        let trRaw = tables.rowRange(0x01).map { tables.row(0x01, $0) }
        func trName(_ i: Int, depth: Int = 0) -> String {
            guard i >= 1, i <= trRaw.count, depth < 32 else { return "?" }
            let r = trRaw[i - 1]
            let (tag, idx) = (r[0] & 3, r[0] >> 2)
            let local = (str(r[2]).isEmpty ? "" : str(r[2]) + ".") + str(r[1])
            if tag == 3 { return trName(idx, depth: depth + 1) + "/" + str(r[1]) }
            return local
        }
        for (i, r) in trRaw.enumerated() {
            let (tag, idx) = (r[0] & 3, r[0] >> 2)
            let scope: String
            switch tag {
            case 0: scope = moduleName
            case 1: scope = idx >= 1 && idx <= moduleRefs.count ? moduleRefs[idx - 1] : ""
            case 2: scope = idx >= 1 && idx <= arefs.count ? arefs[idx - 1].name : ""
            default: scope = trName(idx)
            }
            trefs.append(TypeRef(name: str(r[1]), namespace: str(r[2]), scope: scope, fullName: trName(i + 1)))
        }
        typeRefs = trefs

        // TypeDefs: names, nesting, member ranges.
        let tdRaw = tables.rowRange(0x02).map { tables.row(0x02, $0) }
        var enclosing: [Int: Int] = [:]
        for i in tables.rowRange(0x29) {
            let r = tables.row(0x29, i)
            enclosing[r[0]] = r[1]
        }
        func tdName(_ i: Int, depth: Int = 0) -> String {
            guard i >= 1, i <= tdRaw.count, depth < 32 else { return "?" }
            let r = tdRaw[i - 1]
            if let e = enclosing[i] { return tdName(e, depth: depth + 1) + "/" + str(r[1]) }
            return (str(r[2]).isEmpty ? "" : str(r[2]) + ".") + str(r[1])
        }
        let tdNames = (0..<tdRaw.count).map { tdName($0 + 1) }
        let trNames = trefs.map(\.fullName)

        // TypeSpec blobs decode against the names above; decode lazily-recursive via a decoder.
        let tsBlobs = tables.rowRange(0x1B).map { blob(tables.row(0x1B, $0)[0]) }
        var decoder = SigDecoder(typeDefNames: tdNames, typeRefNames: trNames, typeSpecBlobs: tsBlobs)
        let typeSpecs = tsBlobs.map { b in var d = decoder; var o = b.startIndex; return d.type(b, &o) }
        self.typeSpecs = typeSpecs
        decoder.typeSpecNames = typeSpecs

        var tdefs: [TypeDef] = []
        for (i, r) in tdRaw.enumerated() {
            let next = i + 1 < tdRaw.count ? tdRaw[i + 1] : nil
            let ext = r[3]
            let extends: String? = ext == 0 ? nil : decoder.typeDefOrRef(ext)
            tdefs.append(TypeDef(row: i + 1, flags: UInt32(r[0]), name: str(r[1]), namespace: str(r[2]), extends: extends,
                                 enclosing: enclosing[i + 1],
                                 fields: tables.list(0x04, from: r[4], to: next?[4]),
                                 methods: tables.list(0x06, from: r[5], to: next?[5]),
                                 fullName: tdNames[i]))
        }
        typeDefs = tdefs
        var fieldOwner: [Int: Int] = [:], methodOwner: [Int: Int] = [:]
        for td in tdefs {
            for f in td.fields { fieldOwner[f] = td.row }
            for m in td.methods { methodOwner[m] = td.row }
        }

        fields = tables.rowRange(0x04).map { i in
            let r = tables.row(0x04, i)
            let b = blob(r[2])
            var d = decoder
            return Field(row: i, flags: UInt16(r[0]), name: str(r[1]), type: d.fieldType(b), owner: fieldOwner[i])
        }

        let params: [Param] = tables.rowRange(0x08).map { i in
            let r = tables.row(0x08, i)
            return Param(flags: UInt16(r[0]), sequence: r[1], name: str(r[2]), row: i)
        }
        var pinvoke: [Int: String] = [:]
        for i in tables.rowRange(0x1C) {
            let r = tables.row(0x1C, i)
            guard r[1] & 1 == 1 else { continue } // MemberForwarded: MethodDef
            let scope = r[3] >= 1 && r[3] <= moduleRefs.count ? moduleRefs[r[3] - 1] : "?"
            pinvoke[r[1] >> 1] = "\(scope)!\(str(r[2]))"
        }
        let mdRaw = tables.rowRange(0x06).map { tables.row(0x06, $0) }
        var mdefs: [MethodDef] = []
        // A method's ParamList runs to the next method's in list order (MethodPtr order when present).
        var paramEnd: [Int: Int] = [:]
        let methodOrder = tables.list(0x06, from: 1, to: nil)
        for (k, row) in methodOrder.enumerated() where k + 1 < methodOrder.count {
            if row <= mdRaw.count, methodOrder[k + 1] <= mdRaw.count { paramEnd[row] = mdRaw[methodOrder[k + 1] - 1][5] }
        }
        for (i, r) in mdRaw.enumerated() {
            var d = decoder
            let paramRows = tables.list(0x08, from: r[5], to: paramEnd[i + 1])
            mdefs.append(MethodDef(row: i + 1, rva: UInt32(r[0]), implFlags: UInt16(r[1]), flags: UInt16(r[2]), name: str(r[3]),
                                   signature: d.methodSig(blob(r[4])), params: paramRows.map { params[$0 - 1] },
                                   owner: methodOwner[i + 1], pinvoke: pinvoke[i + 1]))
        }
        methods = mdefs

        let mdNames = mdefs.map { m in (m.owner.map { tdNames[$0 - 1] } ?? "<Module>") + "::" + m.name }
        let memberRefs: [MemberRef] = tables.rowRange(0x0A).map { i in
            let r = tables.row(0x0A, i)
            let (tag, idx) = (r[0] & 7, r[0] >> 3)
            let parent: String
            switch tag {
            case 0: parent = idx >= 1 && idx <= tdNames.count ? tdNames[idx - 1] : "?"
            case 1: parent = idx >= 1 && idx <= trNames.count ? trNames[idx - 1] : "?"
            case 2: parent = idx >= 1 && idx <= moduleRefs.count ? "[\(moduleRefs[idx - 1])]" : "?"
            case 3: parent = idx >= 1 && idx <= mdNames.count ? mdNames[idx - 1] : "?"
            case 4: parent = idx >= 1 && idx <= typeSpecs.count ? typeSpecs[idx - 1] : "?"
            default: parent = "?"
            }
            let b = blob(r[2])
            var d = decoder
            if b.first == 0x06 {
                return MemberRef(row: i, parent: parent, name: str(r[1]), isField: true, fieldType: d.fieldType(b), signature: nil)
            }
            return MemberRef(row: i, parent: parent, name: str(r[1]), isField: false, fieldType: nil, signature: d.methodSig(b))
        }
        self.memberRefs = memberRefs
        let mrNames = memberRefs.map { "\($0.parent)::\($0.name)" }
        methodSpecParents = tables.rowRange(0x2B).map { i in
            let c = tables.row(0x2B, i)[0]
            return (c & 1 == 0 ? 0x0600_0000 : 0x0A00_0000) | UInt32(c >> 1)
        }
        methodSpecs = tables.rowRange(0x2B).map { i in
            let r = tables.row(0x2B, i)
            let (tag, idx) = (r[0] & 1, r[0] >> 1)
            let m = tag == 0 ? (idx >= 1 && idx <= mdNames.count ? mdNames[idx - 1] : "?") : (idx >= 1 && idx <= mrNames.count ? mrNames[idx - 1] : "?")
            var d = decoder
            let b = blob(r[1])
            var o = b.startIndex
            var inst = ""
            if o < b.endIndex, b[o] == 0x0A {
                o += 1
                let n = Self.compressed(b, &o) ?? 0
                inst = "<" + (0..<min(n, 64)).map { _ in d.type(b, &o) }.joined(separator: ", ") + ">"
            }
            return (m, inst)
        }
        standAloneSigs = tables.rowRange(0x11).map { i in
            var d = decoder
            return d.standAlone(blob(tables.row(0x11, i)[0]))
        }
        standAloneLocals = tables.rowRange(0x11).map { i in
            var d = decoder
            return d.localTypes(blob(tables.row(0x11, i)[0]))
        }
        standAloneMethods = tables.rowRange(0x11).map { i in
            let b = blob(tables.row(0x11, i)[0])
            guard let f = b.first, f != 0x07, f != 0x06 else { return nil }
            var d = decoder
            return d.methodSig(b)
        }
        // Portable PDB tables stored in the assembly's own table stream.
        debugTables = (0x30...0x37).contains { tables.rows[$0] > 0 }
            ? ManagedDebugInfo.decode(tables: tables, heaps: .init(strings: strings, blobs: blobs, guids: guids),
                                      source: "Portable PDB tables in the assembly metadata")
            : nil
        let extras = ExtraTables.decode(tables: tables, str: str, blob: blob, assemblyRefs: arefs)
        constants = extras.constants; marshals = extras.marshals; securityDeclarations = extras.security
        files = extras.files; exportedTypes = extras.exportedTypes
        // Enum types of other assemblies: the TypeRef's assembly first, then every reference.
        let external: ((String) -> String?)? = enumResolver.map { resolve in
            { type in
                let name = type.replacingOccurrences(of: "+", with: "/")
                let scoped = trefs.filter { $0.fullName == name }.map(\.scope)
                return resolve(name, scoped + arefs.map(\.name).filter { !scoped.contains($0) })
            }
        }
        let members = MemberTables.decode(tables: tables, str: str, blob: blob, decoder: decoder, typeDefs: tdefs, methods: mdefs,
                                          memberRefs: memberRefs, fields: fields, externalEnums: external)
        properties = members.properties
        events = members.events
        customAttributes = members.customAttributes
        genericParams = members.genericParams
        manifestResources = members.resources
    }

    /// The metadata root (`BSJB`, ECMA-335 II.24.2.1): version string and stream headers.
    /// Shared by assemblies and Portable PDBs.
    static func parseRoot(_ buf: [UInt8]) throws(SeeError) -> (version: String, streams: [Stream]) {
        func u16(_ o: Int) throws(SeeError) -> Int {
            guard o >= 0, o + 2 <= buf.count else { throw .malformed("metadata read at \(o) past \(buf.count) bytes") }
            return Int(buf[o]) | Int(buf[o + 1]) << 8
        }
        func u32(_ o: Int) throws(SeeError) -> Int { let lo = try u16(o); return try lo | u16(o + 2) << 16 }
        guard buf.count >= 16, try u32(0) == 0x424A_5342 else { throw .malformed("CLI metadata root has no BSJB signature") }
        let vlen = try u32(12)
        guard vlen < 256, 16 + vlen <= buf.count else { throw .malformed("metadata version string length \(vlen)") }
        let version = String(decoding: buf[16..<(16 + vlen)].prefix { $0 != 0 }, as: UTF8.self)
        var o = 16 + ((vlen + 3) & ~3)
        let nstreams = try u16(o + 2)
        o += 4
        var streams: [Stream] = []
        for _ in 0..<nstreams {
            let off = try u32(o), size = try u32(o + 4)
            o += 8
            var name = ""
            while o < buf.count, buf[o] != 0, name.count < 32 { name.append(Character(UnicodeScalar(buf[o]))); o += 1 }
            o = (o + 1 + 3) & ~3
            guard off <= buf.count else { throw .malformed("metadata stream \(name) at \(off) is outside the metadata") }
            streams.append(Stream(name: name, offset: off, size: min(size, buf.count - off)))
        }
        return (version, streams)
    }

    static func formatGUID(_ g: [UInt8]) -> String {
        guard g.count == 16 else { return "" }
        func le(_ r: Range<Int>) -> String { r.reversed().map { String(format: "%02x", g[$0]) }.joined() }
        func be(_ r: Range<Int>) -> String { r.map { String(format: "%02x", g[$0]) }.joined() }
        return "\(le(0..<4))-\(le(4..<6))-\(le(6..<8))-\(be(8..<10))-\(be(10..<16))"
    }

    /// ECMA-335 II.23.2 compressed unsigned integer.
    static func compressed<C: RandomAccessCollection>(_ b: C, _ o: inout C.Index) -> Int? where C.Element == UInt8, C.Index == Int {
        guard o < b.endIndex else { return nil }
        let b0 = Int(b[o])
        if b0 & 0x80 == 0 { o += 1; return b0 }
        if b0 & 0xC0 == 0x80 {
            guard o + 1 < b.endIndex else { return nil }
            defer { o += 2 }
            return (b0 & 0x3F) << 8 | Int(b[o + 1])
        }
        if b0 & 0xE0 == 0xC0 {
            guard o + 3 < b.endIndex else { return nil }
            defer { o += 4 }
            return (b0 & 0x1F) << 24 | Int(b[o + 1]) << 16 | Int(b[o + 2]) << 8 | Int(b[o + 3])
        }
        return nil
    }
}

// MARK: - Table stream

/// The `#~` stream: row counts and per-table column layouts, so any row of any table can be read.
struct TableStream {
    enum Col {
        case fixed(Int)
        case string, guid, blob
        case table(Int)
        case coded(bits: Int, tables: [Int])
    }

    static let typeDefOrRef = Col.coded(bits: 2, tables: [0x02, 0x01, 0x1B])
    static let hasConstant = Col.coded(bits: 2, tables: [0x04, 0x08, 0x17])
    static let hasCustomAttribute = Col.coded(bits: 5, tables: [0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14,
                                                                 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B])
    static let hasFieldMarshal = Col.coded(bits: 1, tables: [0x04, 0x08])
    static let hasDeclSecurity = Col.coded(bits: 2, tables: [0x02, 0x06, 0x20])
    static let memberRefParent = Col.coded(bits: 3, tables: [0x02, 0x01, 0x1A, 0x06, 0x1B])
    static let hasSemantics = Col.coded(bits: 1, tables: [0x14, 0x17])
    static let methodDefOrRef = Col.coded(bits: 1, tables: [0x06, 0x0A])
    static let memberForwarded = Col.coded(bits: 1, tables: [0x04, 0x06])
    static let implementation = Col.coded(bits: 2, tables: [0x26, 0x23, 0x27])
    static let customAttributeType = Col.coded(bits: 3, tables: [0x06, 0x0A])
    static let resolutionScope = Col.coded(bits: 2, tables: [0x00, 0x1A, 0x23, 0x01])
    static let typeOrMethodDef = Col.coded(bits: 1, tables: [0x02, 0x06])
    static let hasCustomDebugInformation = Col.coded(bits: 5, tables: [0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14,
                                                                        0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
                                                                        0x30, 0x32, 0x33, 0x34, 0x35])

    static let schema: [Int: [Col]] = [
        0x00: [.fixed(2), .string, .guid, .guid, .guid],
        0x01: [resolutionScope, .string, .string],
        0x02: [.fixed(4), .string, .string, typeDefOrRef, .table(0x04), .table(0x06)],
        0x03: [.table(0x04)],
        0x04: [.fixed(2), .string, .blob],
        0x05: [.table(0x06)],
        0x06: [.fixed(4), .fixed(2), .fixed(2), .string, .blob, .table(0x08)],
        0x07: [.table(0x08)],
        0x08: [.fixed(2), .fixed(2), .string],
        0x09: [.table(0x02), typeDefOrRef],
        0x0A: [memberRefParent, .string, .blob],
        0x0B: [.fixed(2), hasConstant, .blob],
        0x0C: [hasCustomAttribute, customAttributeType, .blob],
        0x0D: [hasFieldMarshal, .blob],
        0x0E: [.fixed(2), hasDeclSecurity, .blob],
        0x0F: [.fixed(2), .fixed(4), .table(0x02)],
        0x10: [.fixed(4), .table(0x04)],
        0x11: [.blob],
        0x12: [.table(0x02), .table(0x14)],
        0x13: [.table(0x14)],
        0x14: [.fixed(2), .string, typeDefOrRef],
        0x15: [.table(0x02), .table(0x17)],
        0x16: [.table(0x17)],
        0x17: [.fixed(2), .string, .blob],
        0x18: [.fixed(2), .table(0x06), hasSemantics],
        0x19: [.table(0x02), methodDefOrRef, methodDefOrRef],
        0x1A: [.string],
        0x1B: [.blob],
        0x1C: [.fixed(2), memberForwarded, .string, .table(0x1A)],
        0x1D: [.fixed(4), .table(0x04)],
        0x1E: [.fixed(4), .fixed(4)],
        0x1F: [.fixed(4)],
        0x20: [.fixed(4), .fixed(2), .fixed(2), .fixed(2), .fixed(2), .fixed(4), .blob, .string, .string],
        0x21: [.fixed(4)],
        0x22: [.fixed(4), .fixed(4), .fixed(4)],
        0x23: [.fixed(2), .fixed(2), .fixed(2), .fixed(2), .fixed(4), .blob, .string, .string, .blob],
        0x24: [.fixed(4), .table(0x23)],
        0x25: [.fixed(4), .fixed(4), .fixed(4), .table(0x23)],
        0x26: [.fixed(4), .string, .blob],
        0x27: [.fixed(4), .fixed(4), .string, .string, implementation],
        0x28: [.fixed(4), .fixed(4), .string, implementation],
        0x29: [.table(0x02), .table(0x02)],
        0x2A: [.fixed(2), .fixed(2), typeOrMethodDef, .string],
        0x2B: [methodDefOrRef, .blob],
        0x2C: [.table(0x2A), typeDefOrRef],
        // Portable PDB tables (Portable PDB v1.0 spec).
        0x30: [.blob, .guid, .blob, .guid],                                              // Document
        0x31: [.table(0x30), .blob],                                                     // MethodDebugInformation
        0x32: [.table(0x06), .table(0x35), .table(0x33), .table(0x34), .fixed(4), .fixed(4)], // LocalScope
        0x33: [.fixed(2), .fixed(2), .string],                                           // LocalVariable
        0x34: [.string, .blob],                                                          // LocalConstant
        0x35: [.table(0x35), .blob],                                                     // ImportScope
        0x36: [.table(0x06), .table(0x06)],                                              // StateMachineMethod
        0x37: [hasCustomDebugInformation, .guid, .blob],                                 // CustomDebugInformation
    ]

    let data: [UInt8]
    var rows = [Int](repeating: 0, count: 64)
    var widths: [Int: [Int]] = [:]
    var rowSize = [Int](repeating: 0, count: 64)
    var tableOffset = [Int](repeating: 0, count: 64)

    /// `forceBigIndexes`: every heap and table index is 4 bytes (a `#JTD` stream is present).
    /// `typeSystemRows`: row counts of the type-system tables (0x00–0x2C) a standalone Portable
    /// PDB indexes into (from its `#Pdb` stream); nil uses this stream's own counts.
    init(_ t: [UInt8], uncompressed: Bool, forceBigIndexes: Bool = false, typeSystemRows: [Int]? = nil) throws(SeeError) {
        data = t
        guard t.count >= 24 else { throw .malformed("#~ stream is \(t.count) bytes") }
        let heapSizes = t[6]
        var valid: UInt64 = 0
        for i in 0..<8 { valid |= UInt64(t[8 + i]) << (8 * UInt64(i)) }
        var o = 24
        for id in 0..<64 where valid & (1 << UInt64(id)) != 0 {
            guard o + 4 <= t.count else { throw .malformed("#~ row counts run past the stream") }
            rows[id] = Int(t[o]) | Int(t[o + 1]) << 8 | Int(t[o + 2]) << 16 | Int(t[o + 3]) << 24
            o += 4
            if Self.schema[id] == nil, rows[id] > 0 {
                throw .unsupported("metadata table 0x\(String(id, radix: 16)) (\(rows[id]) rows) is not an ECMA-335 assembly table")
            }
        }
        if heapSizes & 0x40 != 0 { o += 4 } // extra data
        let big = forceBigIndexes
        let strW = big || heapSizes & 1 != 0 ? 4 : 2, guidW = big || heapSizes & 2 != 0 ? 4 : 2, blobW = big || heapSizes & 4 != 0 ? 4 : 2
        var counts = rows
        if let ts = typeSystemRows { for id in 0..<min(0x30, ts.count) { counts[id] = ts[id] } }
        func width(_ c: Col) -> Int {
            switch c {
            case .fixed(let n): return n
            case .string: return strW
            case .guid: return guidW
            case .blob: return blobW
            case .table(let id): return big || counts[id] >= 0x10000 ? 4 : 2
            case .coded(let bits, let tables):
                let maxRows = tables.map { counts[$0] }.max() ?? 0
                return !big && maxRows < (1 << (16 - bits)) ? 2 : 4
            }
        }
        for id in 0..<0x38 {
            guard let cols = Self.schema[id] else { continue }
            let w = cols.map(width)
            widths[id] = w
            rowSize[id] = w.reduce(0, +)
            tableOffset[id] = o
            o += rowSize[id] * rows[id]
        }
        guard o <= t.count else { throw .malformed("#~ tables (\(o) bytes) run past the stream (\(t.count) bytes)") }
        _ = uncompressed
    }

    func rowRange(_ id: Int) -> [Int] { rows[id] <= 0 ? [] : Array(1...rows[id]) }

    /// The Ptr table that indirects lists into `target` in uncompressed (`#-`) metadata.
    static let pointerTables: [Int: Int] = [0x04: 0x03, 0x06: 0x05, 0x08: 0x07, 0x14: 0x13, 0x17: 0x16]

    /// Physical rows of `target` (Field, MethodDef, Param, Event, Property) for the list that
    /// starts at `start` and ends before `end` (1-based list indexes, `end` nil: to the end of the
    /// list). When the Ptr table (FieldPtr, MethodPtr, …) has rows, list indexes go through it.
    func list(_ target: Int, from start: Int, to end: Int?) -> [Int] {
        let ptr = Self.pointerTables[target] ?? -1
        let viaPtr = ptr >= 0 && rows[ptr] > 0
        let n = viaPtr ? rows[ptr] : rows[target]
        let lo = max(1, min(start, n + 1)), hi = max(lo, min(end ?? n + 1, n + 1))
        guard viaPtr else { return Array(lo..<hi) }
        return (lo..<hi).compactMap { row(ptr, $0).first }.filter { $0 >= 1 && $0 <= rows[target] }
    }

    /// Column values of 1-based `row` (heap offsets and raw coded indices).
    func row(_ id: Int, _ row: Int) -> [Int] {
        guard let w = widths[id], row >= 1, row <= rows[id] else { return [] }
        var o = tableOffset[id] + (row - 1) * rowSize[id]
        var out: [Int] = []
        out.reserveCapacity(w.count)
        for n in w {
            var v = 0
            for i in 0..<n { v |= Int(data[o + i]) << (8 * i) }
            out.append(v)
            o += n
        }
        return out
    }
}
