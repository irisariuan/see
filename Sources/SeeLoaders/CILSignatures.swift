import SeeCore

/// Decodes ECMA-335 signature blobs (II.23.2) to C#-style text: `int`, `string[]`,
/// `System.Collections.Generic.List<int>`, `!0` / `!!0` for generic parameters.
struct SigDecoder {
    var typeDefNames: [String]
    var typeRefNames: [String]
    var typeSpecBlobs: [ArraySlice<UInt8>]
    var typeSpecNames: [String] = []
    var depth = 0

    init(typeDefNames: [String], typeRefNames: [String], typeSpecBlobs: [ArraySlice<UInt8>]) {
        self.typeDefNames = typeDefNames
        self.typeRefNames = typeRefNames
        self.typeSpecBlobs = typeSpecBlobs
    }

    static let primitives: [UInt8: String] = [
        0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "sbyte", 0x05: "byte", 0x06: "short", 0x07: "ushort",
        0x08: "int", 0x09: "uint", 0x0A: "long", 0x0B: "ulong", 0x0C: "float", 0x0D: "double", 0x0E: "string",
        0x16: "typedref", 0x18: "nint", 0x19: "nuint", 0x1C: "object",
    ]

    /// Coded TypeDefOrRef (tag in the low 2 bits), as in signatures and TypeDef.Extends.
    mutating func typeDefOrRef(_ coded: Int) -> String {
        let (tag, idx) = (coded & 3, coded >> 2)
        switch tag {
        case 0: return idx >= 1 && idx <= typeDefNames.count ? typeDefNames[idx - 1] : "?"
        case 1: return idx >= 1 && idx <= typeRefNames.count ? typeRefNames[idx - 1] : "?"
        case 2:
            guard idx >= 1 && idx <= typeSpecBlobs.count else { return "?" }
            if idx <= typeSpecNames.count { return typeSpecNames[idx - 1] }
            guard depth < 16 else { return "?" }
            depth += 1
            defer { depth -= 1 }
            let b = typeSpecBlobs[idx - 1]
            var o = b.startIndex
            return type(b, &o)
        default: return "?"
        }
    }

    mutating func type(_ b: ArraySlice<UInt8>, _ o: inout Int) -> String {
        guard o < b.endIndex, depth < 64 else { return "?" }
        let e = b[o]
        o += 1
        if let p = Self.primitives[e] { return p }
        depth += 1
        defer { depth -= 1 }
        switch e {
        case 0x0F: return type(b, &o) + "*"
        case 0x10: return type(b, &o) + "&"
        case 0x11, 0x12: return typeDefOrRef(CLIMetadata.compressed(b, &o) ?? 0)
        case 0x13: return "!\(CLIMetadata.compressed(b, &o) ?? 0)"
        case 0x1E: return "!!\(CLIMetadata.compressed(b, &o) ?? 0)"
        case 0x14:
            let elem = type(b, &o)
            let rank = CLIMetadata.compressed(b, &o) ?? 1
            let nsizes = CLIMetadata.compressed(b, &o) ?? 0
            for _ in 0..<min(nsizes, 32) { _ = CLIMetadata.compressed(b, &o) }
            let nlo = CLIMetadata.compressed(b, &o) ?? 0
            for _ in 0..<min(nlo, 32) { _ = CLIMetadata.compressed(b, &o) }
            return elem + "[" + String(repeating: ",", count: max(0, min(rank, 32) - 1)) + "]"
        case 0x15:
            guard o < b.endIndex else { return "?" }
            o += 1 // CLASS or VALUETYPE
            let generic = typeDefOrRef(CLIMetadata.compressed(b, &o) ?? 0)
            let n = CLIMetadata.compressed(b, &o) ?? 0
            let args = (0..<min(n, 64)).map { _ in type(b, &o) }
            let base = generic.firstIndex(of: "`").map { String(generic[..<$0]) } ?? generic
            return base + "<" + args.joined(separator: ", ") + ">"
        case 0x1B:
            let sig = methodSig(b, &o)
            return "method \(sig.returnType) *\(sig.parameterList)"
        case 0x1D: return type(b, &o) + "[]"
        case 0x1F, 0x20:
            let mod = typeDefOrRef(CLIMetadata.compressed(b, &o) ?? 0)
            let rest = type(b, &o)
            return e == 0x1F ? "\(rest) modreq(\(mod))" : (mod.hasSuffix("IsVolatile") ? "volatile \(rest)" : rest)
        case 0x45: return type(b, &o) + " pinned"
        case 0x41: return "..." // sentinel; caller reads the type after it
        default: return String(format: "<elem 0x%02x>", e)
        }
    }

    mutating func fieldType(_ b: ArraySlice<UInt8>) -> String {
        var o = b.startIndex
        guard o < b.endIndex, b[o] == 0x06 else { return "?" }
        o += 1
        return type(b, &o)
    }

    mutating func methodSig(_ b: ArraySlice<UInt8>) -> CLIMetadata.MethodSignature {
        var o = b.startIndex
        return methodSig(b, &o)
    }

    mutating func methodSig(_ b: ArraySlice<UInt8>, _ o: inout Int) -> CLIMetadata.MethodSignature {
        guard o < b.endIndex else { return .unknown }
        let cc = b[o]
        o += 1
        let gen = cc & 0x10 != 0 ? CLIMetadata.compressed(b, &o) ?? 0 : 0
        let n = CLIMetadata.compressed(b, &o) ?? 0
        let ret = type(b, &o)
        var params: [String] = []
        for _ in 0..<min(n, 256) {
            if o < b.endIndex, b[o] == 0x41 { o += 1; params.append("...") }
            params.append(type(b, &o))
        }
        return .init(hasThis: cc & 0x20 != 0, callingConvention: cc & 0x0F, genericParameters: gen, returnType: ret, parameters: params)
    }

    /// Local types of a LOCAL_SIG blob (0x07), nil for other signatures.
    mutating func localTypes(_ b: ArraySlice<UInt8>) -> [String]? {
        var o = b.startIndex
        guard o < b.endIndex, b[o] == 0x07 else { return nil }
        o += 1
        let n = CLIMetadata.compressed(b, &o) ?? 0
        return (0..<min(n, 4096)).map { _ in type(b, &o) }
    }

    /// PropertySig (II.23.2.5): 0x08 (| HASTHIS), parameter count, type, parameter types.
    mutating func propertySig(_ b: ArraySlice<UInt8>) -> (hasThis: Bool, type: String, parameters: [String]) {
        var o = b.startIndex
        guard o < b.endIndex, b[o] & 0x0F == 0x08 else { return (false, "?", []) }
        let hasThis = b[o] & 0x20 != 0
        o += 1
        let n = CLIMetadata.compressed(b, &o) ?? 0
        let t = type(b, &o)
        return (hasThis, t, (0..<min(n, 256)).map { _ in type(b, &o) })
    }

    /// StandAloneSig: local variables (`locals(int, string)`) or a call-site signature (calli).
    mutating func standAlone(_ b: ArraySlice<UInt8>) -> String {
        var o = b.startIndex
        guard o < b.endIndex else { return "?" }
        if b[o] == 0x07 {
            o += 1
            let n = CLIMetadata.compressed(b, &o) ?? 0
            return "locals(" + (0..<min(n, 4096)).map { _ in type(b, &o) }.joined(separator: ", ") + ")"
        }
        if b[o] == 0x06 { return fieldType(b) }
        let s = methodSig(b, &o)
        return "\(s.hasThis ? "instance " : "")\(s.returnType) \(s.parameterList)"
    }
}
