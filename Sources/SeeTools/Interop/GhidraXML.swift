public import SeeCore
public import Foundation
public import SeeTypes

/// Ghidra's XML exporter format (`File → Export Program… → XML`), read and written.
///
/// Read: SYMBOL_TABLE, FUNCTIONS (name, TYPEINFO_CMT prototype, ADDRESS_RANGE, function
/// comments), COMMENTS (all five kinds), BOOKMARKS, DATATYPES (STRUCTURE, UNION, ENUM,
/// TYPE_DEF, FUNCTION_DEF) and DATA (DEFINED_DATA). Written: the same sections, plus
/// PROCESSOR, MEMORY_MAP (section headers only) and PROGRAM_ENTRY_POINTS.
public enum GhidraXML {
    // MARK: Reading

    public static func read(_ data: Data) throws(SeeError) -> InteropAnalysis {
        let reader = Reader()
        let parser = XMLParser(data: data)
        parser.delegate = reader
        parser.shouldResolveExternalEntities = false
        guard parser.parse() else {
            throw .invalidArgument(field: "path", message: "not a Ghidra XML file: \(parser.parserError?.localizedDescription ?? "parse error")")
        }
        guard reader.sawProgram else { throw .invalidArgument(field: "path", message: "no <PROGRAM> element: not a Ghidra XML export") }
        return reader.finish()
    }

    /// `ram:00401000`, `00401000`, `0x401000` → address (the space prefix is dropped).
    static func address(_ text: String?) -> Address? {
        guard var t = text?.trimmingCharacters(in: .whitespaces), !t.isEmpty else { return nil }
        if let colon = t.lastIndex(of: ":") { t = String(t[t.index(after: colon)...]) }
        if t.lowercased().hasPrefix("0x") { t = String(t.dropFirst(2)) }
        return UInt64(t, radix: 16)
    }

    /// SIZE/OFFSET/VALUE attributes: `0x10` or decimal.
    static func number(_ text: String?) -> Int64? {
        guard let t = text?.trimmingCharacters(in: .whitespaces), !t.isEmpty else { return nil }
        if t.lowercased().hasPrefix("0x") { return UInt64(t.dropFirst(2), radix: 16).map { Int64(bitPattern: $0) } }
        if t.lowercased().hasPrefix("-0x") { return Int64(t.dropFirst(3), radix: 16).map { -$0 } }
        return Int64(t)
    }

    /// Ghidra builtin type names → C type names See's parser knows.
    static let builtinToC: [String: String] = [
        "byte": "uint8_t", "sbyte": "int8_t", "word": "uint16_t", "sword": "int16_t", "dword": "uint32_t", "sdword": "int32_t",
        "qword": "uint64_t", "sqword": "int64_t", "uchar": "unsigned char", "schar": "signed char", "ushort": "unsigned short",
        "uint": "unsigned int", "ulong": "unsigned long", "longlong": "long long", "ulonglong": "unsigned long long",
        "undefined": "uint8_t", "undefined1": "uint8_t", "undefined2": "uint16_t", "undefined4": "uint32_t", "undefined8": "uint64_t",
        "pointer": "void *", "pointer32": "void *", "pointer64": "void *", "wchar_t": "wchar_t", "wchar16": "uint16_t", "wchar32": "uint32_t",
        "string": "char", "TerminatedCString": "char", "unicode": "uint16_t", "TerminatedUnicode": "uint16_t", "char16_t": "uint16_t",
        "float10": "long double", "longdouble": "long double", "int3": "int32_t", "uint3": "uint32_t", "int5": "int64_t", "int6": "int64_t",
        "int7": "int64_t", "uint5": "uint64_t", "uint6": "uint64_t", "uint7": "uint64_t", "ImageBaseOffset32": "uint32_t", "ImageBaseOffset64": "uint64_t",
        "IBO32": "uint32_t", "IBO64": "uint64_t", "undefined3": "uint32_t", "undefined5": "uint64_t", "undefined6": "uint64_t", "undefined7": "uint64_t",
    ]

    /// Rewrite every Ghidra builtin name in a type or prototype string (`undefined8 * p`).
    static func toC(_ text: String) -> String {
        var out = ""
        var word = ""
        func flush() {
            if !word.isEmpty { out += builtinToC[word] ?? word; word = "" }
        }
        for ch in text {
            if ch.isLetter || ch.isNumber || ch == "_" { word.append(ch) } else { flush(); out.append(ch) }
        }
        flush()
        return out
    }

    /// Names tools give stack slots by default (`local_18`, `uStack_18`, `param_3`, `var_8`, `arg_4`).
    static func isDefaultStackName(_ n: String) -> Bool {
        if StackFrames.offset(ofDecompilerName: n) != nil { return true }
        for p in ["param_", "var_", "arg_"] where n.hasPrefix(p) {
            if n.dropFirst(p.count).allSatisfy(\.isHexDigit), n.count > p.count { return true }
        }
        return false
    }

    /// A C type for a Ghidra data type name: handles `T *`, `T[4]` and builtin names.
    static func cType(_ name: String) -> String { toC(name) }

    private final class Reader: NSObject, XMLParserDelegate {
        var sawProgram = false
        var out = InteropAnalysis(format: .ghidraXML)
        var text = ""
        var stack: [(String, [String: String])] = []
        /// The type being read (STRUCTURE/UNION/ENUM/FUNCTION_DEF) and its pieces.
        var typeName: String?, typeKind = "", typeSize = 0
        var members: [(offset: Int, size: Int, type: String, name: String)] = []
        var enumValues: [(String, Int64)] = []
        var funcDefReturn = "void", funcDefParams: [(String, String)] = []
        /// The function being read.
        var function: InteropAnalysis.Function?
        var commentAddress: Address?, commentType = ""
        /// The EQUATE being read (EQUATE_REFERENCE children inherit its name and value).
        var equate: (name: String, value: UInt64)?
        /// The STACK_VAR being read (its REGULAR_CMT becomes the variable comment).
        var stackVar: InteropAnalysis.StackVariable?
        /// PROGRAM_TREES: folder path, the current fragment and the address ranges of each tree path.
        var treeName: String?, folders: [String] = [], fragment: String?
        var fragments: [(path: [String], ranges: [(Address, Address)])] = []
        var ignoredReferences = 0, registerVariables = 0
        var sectionNames = Set<String>()

        func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?, attributes a: [String: String] = [:]) {
            stack.append((name, a))
            text = ""
            switch name {
            case "PROGRAM":
                sawProgram = true
                out.programName = a["NAME"]
                out.imageBase = GhidraXML.address(a["IMAGE_BASE"])
            case "STRUCTURE", "UNION":
                typeName = a["NAME"]; typeKind = name; typeSize = Int(GhidraXML.number(a["SIZE"]) ?? 0); members = []
            case "MEMBER" where typeName != nil:
                members.append((Int(GhidraXML.number(a["OFFSET"]) ?? 0), Int(GhidraXML.number(a["SIZE"]) ?? 0), a["DATATYPE"] ?? "byte", a["NAME"] ?? ""))
            case "ENUM":
                typeName = a["NAME"]; typeKind = name; typeSize = Int(GhidraXML.number(a["SIZE"]) ?? 4); enumValues = []
            case "ENUM_ENTRY" where typeName != nil:
                enumValues.append((a["NAME"] ?? "E\(enumValues.count)", GhidraXML.number(a["VALUE"]) ?? 0))
            case "TYPE_DEF":
                if let n = a["NAME"], let t = a["DATATYPE"], n != t { out.types.append("typedef \(GhidraXML.declaration(t, n));") }
            case "FUNCTION_DEF":
                typeName = a["NAME"]; typeKind = name; funcDefReturn = "void"; funcDefParams = []
            case "RETURN_TYPE":
                if typeKind == "FUNCTION_DEF", typeName != nil { funcDefReturn = a["DATATYPE"] ?? "void" }
            case "PARAMETER" where typeKind == "FUNCTION_DEF" && typeName != nil:
                funcDefParams.append((a["DATATYPE"] ?? "int", a["NAME"] ?? ""))
            case "DEFINED_DATA":
                if let addr = GhidraXML.address(a["ADDRESS"]), let t = a["DATATYPE"] {
                    let size = GhidraXML.number(a["SIZE"]).map(Int.init)
                    out.data.append(GhidraXML.dataDefinition(addr, t, size: size))
                }
            case "SYMBOL":
                if let addr = GhidraXML.address(a["ADDRESS"]), let n = a["NAME"], !n.isEmpty, a["PRIMARY"] != "n" {
                    let ns = a["NAMESPACE"] ?? ""
                    out.symbols.append(.init(address: addr, name: ns.isEmpty || ns == "Global" ? n : "\(ns.replacingOccurrences(of: "::", with: "::"))::\(n)"))
                }
            case "FUNCTION":
                if let addr = GhidraXML.address(a["ENTRY_POINT"]) { function = .init(address: addr, name: a["NAME"]) }
            case "ADDRESS_RANGE" where fragment != nil:
                if let s = GhidraXML.address(a["START"]), let e = GhidraXML.address(a["END"]), e >= s, let i = fragments.indices.last {
                    fragments[i].ranges.append((s, e))
                }
            case "ADDRESS_RANGE":
                if function != nil, let s = GhidraXML.address(a["START"]), s == function?.address, let e = GhidraXML.address(a["END"]) { function?.end = e + 1 }
            case "STACK_VAR" where function != nil:
                if let off = GhidraXML.number(a["STACK_PTR_OFFSET"]), let f = function {
                    let t = a["DATATYPE"].map(GhidraXML.cType).flatMap { $0.hasPrefix("undefined") ? nil : $0 }
                    stackVar = .init(function: f.address, offset: off, name: a["NAME"], type: t,
                                     size: GhidraXML.number(a["SIZE"]).map(Int.init))
                }
            case "REGISTER_VAR" where function != nil:
                registerVariables += 1
            case "EQUATE":
                if let n = a["NAME"], let v = GhidraXML.number(a["VALUE"]) { equate = (n, UInt64(bitPattern: v)) }
            case "EQUATE_REFERENCE":
                guard let addr = GhidraXML.address(a["ADDRESS"]) else { break }
                let op = Int(GhidraXML.number(a["OPERAND_INDEX"]) ?? 0)
                let name = a["NAME"] ?? equate?.name
                let value = GhidraXML.number(a["VALUE"]).map { UInt64(bitPattern: $0) } ?? equate?.value
                if let name { out.equates.append(.init(address: addr, operand: max(0, op), name: name, value: value)) }
            case "MEMORY_REFERENCE", "STACK_REFERENCE", "EXT_LIBRARY_REFERENCE", "REGISTER_REFERENCE":
                ignoredReferences += 1
            case "PROPERTY":
                if let n = a["NAME"] {
                    let v = a["VALUE"] ?? ""
                    out.properties[n] = v
                    let key = n.lowercased()
                    if key.hasSuffix("executable md5"), v.count == 32 { out.inputMD5 = v.lowercased() }
                    if key.hasSuffix("executable sha256"), v.count == 64 { out.inputSHA256 = v.lowercased() }
                }
            case "MEMORY_SECTION":
                if let n = a["NAME"] { sectionNames.insert(n) }
            case "TREE":
                treeName = a["NAME"]; folders = []
            case "FOLDER" where treeName != nil:
                folders.append(a["NAME"] ?? "")
            case "FRAGMENT" where treeName != nil:
                fragment = a["NAME"] ?? ""
                fragments.append((folders + [fragment ?? ""], []))
            case "COMMENT":
                commentAddress = GhidraXML.address(a["ADDRESS"]); commentType = a["TYPE"] ?? "end-of-line"
            case "BOOKMARK":
                if let addr = GhidraXML.address(a["ADDRESS"]) {
                    let category = a["CATEGORY"].flatMap { $0.isEmpty ? nil : $0 } ?? a["TYPE"]
                    out.bookmarks.append(.init(address: addr, category: category, note: a["DESCRIPTION"] ?? ""))
                }
            default: break
            }
        }

        func parser(_ parser: XMLParser, foundCharacters string: String) { text += string }

        func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
            defer { _ = stack.popLast(); text = "" }
            let body = text.trimmingCharacters(in: .whitespacesAndNewlines)
            switch name {
            case "STRUCTURE", "UNION":
                if let n = typeName { out.types.append(GhidraXML.structDeclaration(name: n, union: name == "UNION", size: typeSize, members: members)) }
                typeName = nil; typeKind = ""
            case "ENUM":
                if let n = typeName {
                    let items = enumValues.map { "    \($0.0) = \($0.1)" }.joined(separator: ",\n")
                    let base = typeSize == 4 ? "" : " : " + (typeSize == 1 ? "uint8_t" : typeSize == 2 ? "uint16_t" : "uint64_t")
                    out.types.append("enum \(n)\(base) {\n\(items)\n};")
                }
                typeName = nil; typeKind = ""
            case "FUNCTION_DEF":
                if let n = typeName {
                    let params = funcDefParams.isEmpty ? "void" : funcDefParams.map { GhidraXML.declaration($0.0, $0.1) }.joined(separator: ", ")
                    out.types.append("typedef \(GhidraXML.cType(funcDefReturn)) \(n)(\(params));")
                }
                typeName = nil; typeKind = ""
            case "TYPEINFO_CMT":
                if function != nil, !body.isEmpty { function?.prototype = GhidraXML.toC(body) }
            case "REGULAR_CMT" where stackVar != nil:
                if !body.isEmpty { stackVar?.comment = body }
            case "STACK_VAR":
                // Ghidra lists every slot; default names with no type or comment add nothing.
                if var v = stackVar {
                    if let n = v.name, GhidraXML.isDefaultStackName(n) { v.name = nil }
                    if v.name != nil || v.type != nil || v.comment != nil { out.stackVariables.append(v) }
                }
                stackVar = nil
            case "EQUATE":
                equate = nil
            case "TREE":
                treeName = nil
            case "FOLDER" where treeName != nil:
                _ = folders.popLast()
            case "FRAGMENT":
                fragment = nil
            case "REGULAR_CMT", "REPEATABLE_CMT":
                if let f = function, !body.isEmpty {
                    out.comments.append(.init(address: f.address, kind: name == "REGULAR_CMT" ? .plate : .repeatable, text: body))
                }
            case "FUNCTION":
                if let f = function { out.functions.append(f) }
                function = nil
            case "COMMENT":
                if let a = commentAddress, !body.isEmpty {
                    let kind: InteropCommentKind = switch commentType {
                    case "pre": .pre
                    case "post": .post
                    case "plate": .plate
                    case "repeatable": .repeatable
                    default: .regular
                    }
                    out.comments.append(.init(address: a, kind: kind, text: text.trimmingCharacters(in: .newlines)))
                }
                commentAddress = nil
            default: break
            }
        }

        func finish() -> InteropAnalysis {
            // Function names live in FUNCTIONS; drop duplicate symbol rows for them.
            let fnames = Dictionary(out.functions.compactMap { f in f.name.map { (f.address, $0) } }, uniquingKeysWith: { a, _ in a })
            out.symbols.removeAll { fnames[$0.address] == $0.name }
            // Program trees → function tags: each function inside a fragment gets the fragment's
            // folder path as a tag (the fragment name when it sits at the root). Ghidra's default
            // fragments (one per memory block, at the root) carry no information and are skipped.
            var tags: [Address: [String]] = [:]
            for f in fragments {
                let folderPath = f.path.dropLast().filter { !$0.isEmpty }
                let leaf = f.path.last ?? ""
                if folderPath.isEmpty, leaf.isEmpty || leaf.hasPrefix(".") || sectionNames.contains(leaf) { continue }
                let tag = folderPath.isEmpty ? leaf : folderPath.joined(separator: "/")
                for fn in out.functions where f.ranges.contains(where: { fn.address >= $0.0 && fn.address <= $0.1 }) {
                    tags[fn.address, default: []].append(tag)
                }
            }
            out.functionTags = tags.sorted { $0.key < $1.key }.map { .init(address: $0.key, tags: $0.value) }
            if ignoredReferences > 0 {
                out.warnings.append("\(ignoredReferences) MARKUP reference(s) not imported: See derives memory, stack and library references from the code")
            }
            if registerVariables > 0 {
                out.warnings.append("\(registerVariables) register variable(s) not imported: Ghidra XML records no first-use address, so they cannot be matched to decompiler locals")
            }
            return out
        }
    }

    /// `T name` with arrays/pointers in the right place: `char[16]` + `buf` → `char buf[16]`.
    static func declaration(_ ghidraType: String, _ name: String) -> String {
        var t = cType(ghidraType).trimmingCharacters(in: .whitespaces)
        var dims = ""
        while t.hasSuffix("]"), let open = t.lastIndex(of: "[") {
            dims = String(t[open...]) + dims
            t = String(t[..<open]).trimmingCharacters(in: .whitespaces)
        }
        return name.isEmpty ? t + dims : "\(t) \(name)\(dims)"
    }

    /// A packed C struct with explicit padding, so offsets and size match Ghidra's layout.
    static func structDeclaration(name: String, union: Bool, size: Int, members: [(offset: Int, size: Int, type: String, name: String)]) -> String {
        var lines: [String] = []
        var cursor = 0
        var used = Set<String>()
        for (i, m) in members.sorted(by: { $0.offset < $1.offset }).enumerated() {
            if !union, m.offset < cursor { continue }  // overlapping (bitfields): skipped
            if !union, m.offset > cursor { lines.append("    uint8_t _pad_\(String(cursor, radix: 16))[\(m.offset - cursor)];") }
            var n = m.name.isEmpty ? "field_\(String(m.offset, radix: 16))" : InteropText.sanitizedName(m.name)
            if !used.insert(n).inserted { n += "_\(i)"; used.insert(n) }
            lines.append("    \(declaration(m.type, n));")
            cursor = max(cursor, m.offset + m.size)
        }
        if !union, size > cursor { lines.append("    uint8_t _pad_\(String(cursor, radix: 16))[\(size - cursor)];") }
        if union, lines.isEmpty { lines.append("    uint8_t _bytes[\(max(size, 1))];") }
        return "\(union ? "union" : "struct") \(name) {\n\(lines.joined(separator: "\n"))\n} __attribute__((packed));"
    }

    /// DEFINED_DATA type → a See data definition.
    static func dataDefinition(_ addr: Address, _ type: String, size: Int?) -> InteropAnalysis.DataDefinition {
        switch type {
        case "string", "TerminatedCString", "char[]": return .init(address: addr, type: "string", size: size)
        case "unicode", "TerminatedUnicode": return .init(address: addr, type: "utf16", size: size)
        case "pointer", "pointer32", "pointer64", "addr": return .init(address: addr, type: "pointer", size: size)
        case "byte", "undefined", "undefined1", "uchar": return .init(address: addr, type: "byte", size: size)
        case "word", "undefined2", "ushort": return .init(address: addr, type: "word", size: size)
        case "dword", "undefined4", "uint": return .init(address: addr, type: "dword", size: size)
        case "qword", "undefined8", "ulonglong": return .init(address: addr, type: "qword", size: size)
        case "float": return .init(address: addr, type: "float", size: size)
        case "double": return .init(address: addr, type: "double", size: size)
        default: break
        }
        var t = type
        if t.hasSuffix("]"), let open = t.lastIndex(of: "["), let n = Int(t[t.index(after: open)..<t.index(before: t.endIndex)]) {
            t = String(t[..<open])
            let base = dataDefinition(addr, t, size: nil)
            if base.type == "string" || t == "char" { return .init(address: addr, type: "string", size: size) }
            return .init(address: addr, type: base.type, count: n, size: size)
        }
        return .init(address: addr, type: cType(t), size: size)
    }

    // MARK: Writing

    /// Ghidra name for a See type.
    static func ghidraName(_ t: TypeRef, _ resolver: (any TypeResolver)?) -> String {
        switch t {
        case .void: return "void"
        case .bool: return "bool"
        case .char: return "char"
        case .int(let size, let signed):
            switch size {
            case 1: return signed ? "sbyte" : "byte"
            case 2: return signed ? "short" : "ushort"
            case 4: return signed ? "int" : "uint"
            case 8: return signed ? "longlong" : "ulonglong"
            default: return "undefined\(size)"
            }
        case .float(let size): return size == 4 ? "float" : size == 8 ? "double" : "float\(size)"
        case .undefined(let size): return size == 1 ? "undefined" : "undefined\(size)"
        case .pointer(let p): return ghidraName(p, resolver) + " *"
        case .array(let e, let n): return ghidraName(e, resolver) + "[\(n)]"
        case .named(let n): return n
        case .function: return "void"
        case .qualified(let base, _): return ghidraName(base, resolver)
        }
    }

    /// C type text → Ghidra data type path text (`struct foo *` → `foo *`, `uint32_t` → `uint`).
    static func ghidraTypeText(_ c: String) -> String {
        let cToGhidra: [String: String] = [
            "uint8_t": "byte", "int8_t": "sbyte", "uint16_t": "ushort", "int16_t": "short", "uint32_t": "uint", "int32_t": "int",
            "uint64_t": "ulonglong", "int64_t": "longlong", "unsigned char": "uchar", "signed char": "schar", "unsigned short": "ushort",
            "unsigned int": "uint", "unsigned": "uint", "unsigned long": "ulong", "long long": "longlong", "unsigned long long": "ulonglong",
            "_Bool": "bool",
        ]
        var t = c.trimmingCharacters(in: .whitespaces)
        for kw in ["struct ", "union ", "enum ", "const ", "volatile "] { t = t.replacingOccurrences(of: kw, with: "") }
        var suffix = ""
        while let last = t.last, last == "*" || last == " " || last == "]" {
            if last == "]", let open = t.lastIndex(of: "[") { suffix = String(t[open...]) + suffix; t = String(t[..<open]); continue }
            suffix = (last == "*" ? "*" : "") + suffix
            t.removeLast()
        }
        let base = cToGhidra[t] ?? t
        let stars = suffix.filter { $0 == "*" }.count
        let dims = suffix.filter { $0 != "*" }
        return base + (stars > 0 ? " " + String(repeating: "*", count: stars) : "") + dims
    }

    static func attr(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\n", with: "&#xA;")
    }

    static func xmlText(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
    }

    static func hex(_ a: UInt64) -> String { String(a, radix: 16, uppercase: true) }
    static func hexSize(_ n: Int) -> String { "0x" + String(n, radix: 16) }

    public struct ProgramInfo: Sendable {
        public var name: String
        public var path: String
        public var processor: String
        public var endian: String
        public var addressModel: String
        public var sections: [(name: String, start: Address, length: UInt64, permissions: String)]
        public var entryPoints: [Address]
        public init(name: String, path: String, processor: String, endian: String = "little", addressModel: String = "64-bit",
                    sections: [(name: String, start: Address, length: UInt64, permissions: String)] = [], entryPoints: [Address] = []) {
            self.name = name; self.path = path; self.processor = processor; self.endian = endian
            self.addressModel = addressModel; self.sections = sections; self.entryPoints = entryPoints
        }
    }

    public static func write(_ a: InteropAnalysis, types: [TypeDefinition], resolver: (any TypeResolver)?, info: ProgramInfo) -> Data {
        var x = "<?xml version=\"1.0\" standalone=\"yes\"?>\n<?program_dtd version=\"1\"?>\n"
        x += "<PROGRAM NAME=\"\(attr(info.name))\" EXE_PATH=\"\(attr(info.path))\" EXE_FORMAT=\"\" IMAGE_BASE=\"\(hex(a.imageBase ?? 0))\">\n"
        x += "    <INFO_SOURCE TOOL=\"See\" USER=\"\" FILE=\"\(attr(info.path))\" TIMESTAMP=\"\(ISO8601DateFormatter().string(from: Date()))\" />\n"
        x += "    <PROCESSOR NAME=\"\(attr(info.processor))\" ENDIAN=\"\(info.endian)\" ADDRESS_MODEL=\"\(info.addressModel)\" />\n"

        x += "    <DATATYPES>\n"
        func size(_ t: TypeRef) -> Int { (try? resolver?.size(of: t)) ?? 0 }
        for d in types {
            let n = attr(d.name)
            switch d.body {
            case .structure(let l), .union(let l):
                let tag = d.kind == .union ? "UNION" : "STRUCTURE"
                x += "        <\(tag) NAME=\"\(n)\" NAMESPACE=\"/\" SIZE=\"\(hexSize(l.size))\">\n"
                for m in l.members where !m.isBitfield {
                    x += "            <MEMBER OFFSET=\"\(hexSize(m.offset))\" DATATYPE=\"\(attr(ghidraName(m.type, resolver)))\" DATATYPE_NAMESPACE=\"/\" NAME=\"\(attr(m.name))\" SIZE=\"\(hexSize(size(m.type)))\" />\n"
                }
                x += "        </\(tag)>\n"
            case .enumeration(let e):
                x += "        <ENUM NAME=\"\(n)\" NAMESPACE=\"/\" SIZE=\"\(hexSize(e.size))\">\n"
                for v in e.values { x += "            <ENUM_ENTRY NAME=\"\(attr(v.name))\" VALUE=\"0x\(String(UInt64(bitPattern: v.value), radix: 16))\" />\n" }
                x += "        </ENUM>\n"
            case .typedef(let t):
                x += "        <TYPE_DEF NAME=\"\(n)\" NAMESPACE=\"/\" DATATYPE=\"\(attr(ghidraName(t, resolver)))\" DATATYPE_NAMESPACE=\"/\" />\n"
            case .function(let f):
                x += "        <FUNCTION_DEF NAME=\"\(n)\" NAMESPACE=\"/\">\n"
                x += "            <RETURN_TYPE DATATYPE=\"\(attr(ghidraName(f.returnType, resolver)))\" DATATYPE_NAMESPACE=\"/\" SIZE=\"\(hexSize(size(f.returnType)))\" />\n"
                for (i, p) in f.parameters.enumerated() {
                    x += "            <PARAMETER ORDINAL=\"\(hexSize(i))\" DATATYPE=\"\(attr(ghidraName(p.type, resolver)))\" DATATYPE_NAMESPACE=\"/\" NAME=\"\(attr(p.name ?? "param_\(i + 1)"))\" SIZE=\"\(hexSize(size(p.type)))\" />\n"
                }
                x += "        </FUNCTION_DEF>\n"
            }
        }
        x += "    </DATATYPES>\n"

        x += "    <MEMORY_MAP>\n"
        for s in info.sections {
            x += "        <MEMORY_SECTION NAME=\"\(attr(s.name))\" START_ADDR=\"\(hex(s.start))\" LENGTH=\"0x\(String(s.length, radix: 16))\" PERMISSIONS=\"\(s.permissions)\" />\n"
        }
        x += "    </MEMORY_MAP>\n"

        x += "    <DATA>\n"
        for d in a.data {
            let t: String
            switch d.type {
            case "string": t = "string"
            case "utf16": t = "unicode"
            case "pointer": t = "pointer"
            default: t = d.count.map { "\(d.type)[\($0)]" } ?? d.type
            }
            x += "        <DEFINED_DATA ADDRESS=\"\(hex(d.address))\" DATATYPE=\"\(attr(t))\" DATATYPE_NAMESPACE=\"/\" SIZE=\"\(hexSize(d.size ?? 0))\" />\n"
        }
        x += "    </DATA>\n"

        x += "    <EQUATES>\n        <EQUATE_GROUP>\n"
        var equateValues: [String: UInt64] = [:]
        for e in a.equates { if let n = e.name, let v = e.value, equateValues[n] == nil { equateValues[n] = v } }
        for (n, v) in equateValues.sorted(by: { $0.key < $1.key }) {
            x += "            <EQUATE NAME=\"\(attr(n))\" VALUE=\"0x\(String(v, radix: 16))\" />\n"
        }
        x += "        </EQUATE_GROUP>\n    </EQUATES>\n"

        x += "    <COMMENTS>\n"
        for c in a.comments {
            let type = c.kind == .regular ? "end-of-line" : c.kind.rawValue
            x += "        <COMMENT ADDRESS=\"\(hex(c.address))\" TYPE=\"\(type)\">\(xmlText(c.text))</COMMENT>\n"
        }
        x += "    </COMMENTS>\n"

        if a.inputMD5 != nil || a.inputSHA256 != nil {
            x += "    <PROPERTIES>\n"
            if let m = a.inputMD5 { x += "        <PROPERTY NAME=\"Program Information.Executable MD5\" TYPE=\"string\" VALUE=\"\(m)\" />\n" }
            if let s = a.inputSHA256 { x += "        <PROPERTY NAME=\"Program Information.Executable SHA256\" TYPE=\"string\" VALUE=\"\(s)\" />\n" }
            x += "    </PROPERTIES>\n"
        }

        x += "    <BOOKMARKS>\n"
        for b in a.bookmarks {
            x += "        <BOOKMARK ADDRESS=\"\(hex(b.address))\" TYPE=\"Note\" CATEGORY=\"\(attr(b.category ?? ""))\" DESCRIPTION=\"\(attr(b.note))\" />\n"
        }
        x += "    </BOOKMARKS>\n"

        if !a.functionTags.isEmpty {
            // One fragment per tagged function (named after it), listed under a folder per tag.
            let fnByAddress = Dictionary(a.functions.map { ($0.address, $0) }, uniquingKeysWith: { f, _ in f })
            var byTag: [String: [Address]] = [:]
            for t in a.functionTags { for tag in t.tags { byTag[tag, default: []].append(t.address) } }
            x += "    <PROGRAM_TREES>\n        <TREE NAME=\"See Function Tags\">\n"
            for (tag, addrs) in byTag.sorted(by: { $0.key < $1.key }) {
                x += "            <FOLDER NAME=\"\(attr(tag))\">\n"
                for addr in addrs.sorted() {
                    let f = fnByAddress[addr]
                    let end = f?.end.map { $0 > addr ? $0 - 1 : addr } ?? addr
                    let name = f?.name.map(InteropText.sanitizedName) ?? "FUN_\(hex(addr))"
                    x += "                <FRAGMENT NAME=\"\(attr(name))\">\n"
                    x += "                    <ADDRESS_RANGE START=\"\(hex(addr))\" END=\"\(hex(end))\" />\n"
                    x += "                </FRAGMENT>\n"
                }
                x += "            </FOLDER>\n"
            }
            x += "        </TREE>\n    </PROGRAM_TREES>\n"
        }

        x += "    <PROGRAM_ENTRY_POINTS>\n"
        for e in info.entryPoints { x += "        <PROGRAM_ENTRY_POINT ADDRESS=\"\(hex(e))\" />\n" }
        x += "    </PROGRAM_ENTRY_POINTS>\n"

        x += "    <SYMBOL_TABLE>\n"
        for s in a.symbols {
            x += "        <SYMBOL ADDRESS=\"\(hex(s.address))\" NAME=\"\(attr(InteropText.sanitizedName(s.name)))\" NAMESPACE=\"\" TYPE=\"global\" SOURCE_TYPE=\"USER_DEFINED\" PRIMARY=\"y\" />\n"
        }
        for f in a.functions {
            guard let n = f.name else { continue }
            x += "        <SYMBOL ADDRESS=\"\(hex(f.address))\" NAME=\"\(attr(InteropText.sanitizedName(n)))\" NAMESPACE=\"\" TYPE=\"global\" SOURCE_TYPE=\"USER_DEFINED\" PRIMARY=\"y\" />\n"
        }
        x += "    </SYMBOL_TABLE>\n"

        x += "    <MARKUP>\n"
        for e in a.equates {
            guard let n = e.name else { continue }
            let v = e.value.map { " VALUE=\"0x\(String($0, radix: 16))\"" } ?? ""
            x += "        <EQUATE_REFERENCE ADDRESS=\"\(hex(e.address))\" OPERAND_INDEX=\"\(e.operand)\" NAME=\"\(attr(n))\"\(v) />\n"
        }
        x += "    </MARKUP>\n"

        let frames = Dictionary(grouping: a.stackVariables, by: \.function)
        x += "    <FUNCTIONS>\n"
        for f in a.functions {
            let n = f.name.map { " NAME=\"\(attr(InteropText.sanitizedName($0)))\"" } ?? ""
            x += "        <FUNCTION ENTRY_POINT=\"\(hex(f.address))\"\(n) LIBRARY_FUNCTION=\"n\">\n"
            if let e = f.end, e > f.address { x += "            <ADDRESS_RANGE START=\"\(hex(f.address))\" END=\"\(hex(e - 1))\" />\n" }
            if let p = f.prototype { x += "            <TYPEINFO_CMT>\(xmlText(p))</TYPEINFO_CMT>\n" }
            if let vars = frames[f.address], !vars.isEmpty {
                x += "            <STACK_FRAME>\n"
                for v in vars.sorted(by: { $0.offset < $1.offset }) {
                    let off = v.offset < 0 ? "-0x" + String(UInt64(-v.offset), radix: 16) : "0x" + String(UInt64(v.offset), radix: 16)
                    let name = v.name ?? StackFrames.decompilerName(offset: v.offset)
                    let type = v.type.map(ghidraTypeText) ?? "undefined\(v.size ?? 1)"
                    x += "                <STACK_VAR STACK_PTR_OFFSET=\"\(off)\" NAME=\"\(attr(name))\" DATATYPE=\"\(attr(type))\" DATATYPE_NAMESPACE=\"/\" SIZE=\"\(hexSize(v.size ?? 1))\""
                    if let c = v.comment {
                        x += ">\n                    <REGULAR_CMT>\(xmlText(c))</REGULAR_CMT>\n                </STACK_VAR>\n"
                    } else {
                        x += " />\n"
                    }
                }
                x += "            </STACK_FRAME>\n"
            }
            x += "        </FUNCTION>\n"
        }
        x += "    </FUNCTIONS>\n"
        x += "</PROGRAM>\n"
        return Data(x.utf8)
    }
}
