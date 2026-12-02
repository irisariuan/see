import SeeCore
import SeeLoaders
import SeeTypes
import Foundation

/// Turns recovered Go type descriptors into C declarations for the type archive. Layouts are
/// exact: every struct is packed with explicit padding to the Go field offsets and size.
/// Go strings, slices and interfaces become `GoString`, `GoSlice`, `GoIface` and `GoEface`.
struct GoTypeImport {
    let go: GoBinaryInfo
    let byAddress: [Address: GoType]
    private var emitted: [String: String] = [:]
    private var order: [String] = []
    private var inProgress = Set<Address>()

    init(go: GoBinaryInfo) {
        self.go = go
        self.byAddress = Dictionary(go.types.map { ($0.address, $0) }, uniquingKeysWith: { a, _ in a })
    }

    var intType: String { go.pointerSize == 8 ? "int64_t" : "int32_t" }

    var prelude: String {
        """
        typedef struct GoString { uint8_t *ptr; \(intType) len; } GoString;
        typedef struct GoSlice { void *ptr; \(intType) len; \(intType) cap; } GoSlice;
        typedef struct GoIface { void *tab; void *data; } GoIface;
        typedef struct GoEface { void *type; void *data; } GoEface;

        """
    }

    /// C identifier for a Go type name (`main.Point` → `main_Point`).
    static func cName(_ goName: String) -> String {
        var out = ""
        for c in goName.unicodeScalars {
            if (c.value >= 0x30 && c.value <= 0x39) || (c.value >= 0x41 && c.value <= 0x5a) || (c.value >= 0x61 && c.value <= 0x7a) || c == "_" {
                out.unicodeScalars.append(c)
            } else if !out.hasSuffix("_") {
                out += "_"
            }
        }
        while out.hasSuffix("_") && out.count > 1 { out.removeLast() }
        if let f = out.unicodeScalars.first, f.value >= 0x30 && f.value <= 0x39 { out = "_" + out }
        return out.isEmpty ? "anon" : out
    }

    func structName(_ t: GoType) -> String {
        t.named ? Self.cName(t.name) : "go_anon_" + String(t.address, radix: 16)
    }

    /// C type (and array suffix) for a field of Go type at `a`.
    mutating func cType(_ a: Address) -> (base: String, suffix: String) {
        guard let t = byAddress[a] else { return ("void *", "") }
        switch t.kind {
        case .bool: return ("bool", "")
        case .int: return (intType, "")
        case .uint, .uintptr: return (go.pointerSize == 8 ? "uint64_t" : "uint32_t", "")
        case .int8: return ("int8_t", "")
        case .int16: return ("int16_t", "")
        case .int32: return ("int32_t", "")
        case .int64: return ("int64_t", "")
        case .uint8: return ("uint8_t", "")
        case .uint16: return ("uint16_t", "")
        case .uint32: return ("uint32_t", "")
        case .uint64: return ("uint64_t", "")
        case .float32: return ("float", "")
        case .float64: return ("double", "")
        case .complex64: return ("uint64_t", "")
        case .complex128: return ("uint64_t", "[2]")
        case .string: return ("GoString", "")
        case .slice: return ("GoSlice", "")
        case .interface: return (t.methods.isEmpty ? "GoEface" : "GoIface", "")
        case .map, .chan, .func, .unsafePointer, .invalid: return ("void *", "")
        case .pointer:
            if let e = t.elem, let et = byAddress[e], et.kind == .struct {
                return ("struct " + emitStruct(et) + " *", "")
            }
            if let e = t.elem {
                let (b, s) = cType(e)
                if s.isEmpty, !b.hasSuffix("*") || b == "void *" { return (b == "void *" ? "void **" : b + " *", "") }
            }
            return ("void *", "")
        case .array:
            guard let e = t.elem, let n = t.length else { return ("uint8_t", "[\(t.size)]") }
            let (b, s) = cType(e)
            return (b, "[\(n)]" + s)
        case .struct:
            return ("struct " + emitStruct(t), "")
        }
    }

    /// Emits a struct (and what it depends on) and returns its C name.
    @discardableResult
    mutating func emitStruct(_ t: GoType) -> String {
        let name = structName(t)
        if emitted[name] != nil || inProgress.contains(t.address) { return name }
        inProgress.insert(t.address)
        defer { inProgress.remove(t.address) }
        var body = ""
        var offset: UInt64 = 0
        var pad = 0
        var usedNames = Set<String>()
        for f in t.fields.sorted(by: { $0.offset < $1.offset }) {
            let fsize = byAddress[f.type]?.size ?? UInt64(go.pointerSize)
            if fsize == 0 { continue }
            if f.offset > offset {
                body += "    uint8_t _pad\(pad)[\(f.offset - offset)];\n"
                pad += 1
            } else if f.offset < offset {
                continue
            }
            let (base, suffix) = cType(f.type)
            var fname = Self.cName(f.name == "_" ? "_blank\(pad)" : f.name)
            while usedNames.contains(fname) { fname += "_" }
            usedNames.insert(fname)
            body += "    \(base) \(fname)\(suffix);\n"
            offset = f.offset + fsize
        }
        if t.size > offset { body += "    uint8_t _pad\(pad)[\(t.size - offset)];\n" }
        if body.isEmpty { body = "    uint8_t _empty[1];\n" }
        let comment = t.named ? "/* Go: \(t.name) */\n" : ""
        emitted[name] = comment + "struct \(name) {\n" + body + "};\n"
        order.append(name)
        return name
    }

    /// C source for the selected struct types (all named structs when `names` is empty).
    mutating func cSource(names: [String]) -> String {
        let wanted = Set(names)
        for t in go.types where t.kind == .struct && t.named && (wanted.isEmpty || wanted.contains(t.name)) {
            emitStruct(t)
        }
        return "#pragma pack(push, 1)\n" + prelude + order.compactMap { emitted[$0] }.joined(separator: "\n") + "#pragma pack(pop)\n"
    }

    var structCount: Int { order.count }
}
