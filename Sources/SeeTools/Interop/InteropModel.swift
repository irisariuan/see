public import SeeCore
public import Foundation

// Analysis interchange with other reverse-engineering tools (docs/interop.md).
//
// Every importer parses its format into `InteropAnalysis`, a tool-neutral bag of names,
// comments, bookmarks, C types, prototypes and data definitions; `InteropApplier` applies it to
// a session as one undoable edit. Every exporter renders an `InteropAnalysis` gathered from a
// session by `InteropCollector` (BinExport additionally reads the session's functions).

/// Analysis formats See reads or writes.
public enum InteropFormat: String, Sendable, CaseIterable, Codable {
    /// Ghidra's XML exporter format (`<PROGRAM>`).
    case ghidraXML = "ghidra_xml"
    /// An IDC script (IDA's `File → Produce file → Dump database to IDC file`, or See's export).
    case idc
    /// An IDAPython script (export only).
    case idapython
    /// An IDA database (`.idb` / `.i64`, import only).
    case idaDatabase = "ida_db"
    /// A Binary Ninja database (`.bndb`, import only).
    case binaryNinja = "bndb"
    /// BinExport v2 protobuf, as read by BinDiff (export only).
    case binExport = "binexport"

    public var canImport: Bool { [.ghidraXML, .idc, .idaDatabase, .binaryNinja].contains(self) }
    public var canExport: Bool { [.ghidraXML, .idc, .idapython, .binExport].contains(self) }

    public var fileExtension: String {
        switch self {
        case .ghidraXML: "xml"
        case .idc: "idc"
        case .idapython: "py"
        case .idaDatabase: "i64"
        case .binaryNinja: "bndb"
        case .binExport: "BinExport"
        }
    }

    public var title: String {
        switch self {
        case .ghidraXML: "Ghidra XML"
        case .idc: "IDC script"
        case .idapython: "IDAPython script"
        case .idaDatabase: "IDA database"
        case .binaryNinja: "Binary Ninja database"
        case .binExport: "BinExport (BinDiff)"
        }
    }

    /// Guess a file's format from its extension and first bytes.
    public static func detect(_ url: URL) -> InteropFormat? {
        let head = (try? FileHandle(forReadingFrom: url)).flatMap { h -> Data? in
            defer { try? h.close() }
            return try? h.read(upToCount: 512)
        } ?? Data()
        let magic = String(decoding: head.prefix(16), as: UTF8.self)
        if magic.hasPrefix("IDA0") || magic.hasPrefix("IDA1") || magic.hasPrefix("IDA2") { return .idaDatabase }
        if magic.hasPrefix("SQLite format 3") { return .binaryNinja }
        switch url.pathExtension.lowercased() {
        case "idb", "i64": return .idaDatabase
        case "bndb": return .binaryNinja
        case "idc": return .idc
        case "py": return .idapython
        case "binexport": return .binExport
        case "xml": return .ghidraXML
        default: break
        }
        let text = String(decoding: head, as: UTF8.self)
        if text.contains("<PROGRAM") || text.hasPrefix("<?xml") { return .ghidraXML }
        if text.contains("#include <idc.idc>") || text.contains("static main") { return .idc }
        return nil
    }
}

/// Comment kinds shared by the formats (See's `CommentKind` minus `inline`).
public enum InteropCommentKind: String, Sendable, Codable, CaseIterable {
    case regular, repeatable, pre, post, plate
}

/// Tool-neutral analysis: what importers produce and exporters consume. Addresses are in the
/// source tool's address space; `imageBase` (when known) lets the applier rebase them.
public struct InteropAnalysis: Sendable, Equatable {
    public struct Function: Sendable, Equatable {
        public var address: Address
        public var name: String?
        /// C prototype, e.g. `int main(int argc, char **argv)`.
        public var prototype: String?
        /// End address (exclusive) when the source knows it.
        public var end: Address?
        public init(address: Address, name: String? = nil, prototype: String? = nil, end: Address? = nil) {
            self.address = address; self.name = name; self.prototype = prototype; self.end = end
        }
    }
    public struct Symbol: Sendable, Equatable {
        public var address: Address
        public var name: String
        public init(address: Address, name: String) { self.address = address; self.name = name }
    }
    public struct Comment: Sendable, Equatable {
        public var address: Address
        public var kind: InteropCommentKind
        public var text: String
        public init(address: Address, kind: InteropCommentKind, text: String) { self.address = address; self.kind = kind; self.text = text }
    }
    public struct Bookmark: Sendable, Equatable {
        public var address: Address
        public var category: String?
        public var note: String
        public init(address: Address, category: String? = nil, note: String) { self.address = address; self.category = category; self.note = note }
    }
    public struct DataDefinition: Sendable, Equatable {
        public var address: Address
        /// A See data keyword (byte, word, dword, qword, float, double, pointer, string, utf16)
        /// or a C type name.
        public var type: String
        /// Array element count, when the source defines an array of `type`.
        public var count: Int?
        public var name: String?
        /// Total byte size, when known (exporters need it for strings and structs).
        public var size: Int?
        public init(address: Address, type: String, count: Int? = nil, name: String? = nil, size: Int? = nil) {
            self.address = address; self.type = type; self.count = count; self.name = name; self.size = size
        }
    }

    /// A stack frame member, by offset from the stack pointer at function entry (locals are
    /// negative; the convention of See, Ghidra's STACK_PTR_OFFSET and both decompilers).
    public struct StackVariable: Sendable, Equatable {
        public var function: Address
        public var offset: Int64
        public var name: String?
        /// C type text.
        public var type: String?
        public var size: Int?
        public var comment: String?
        public init(function: Address, offset: Int64, name: String? = nil, type: String? = nil, size: Int? = nil, comment: String? = nil) {
            self.function = function; self.offset = offset; self.name = name; self.type = type; self.size = size; self.comment = comment
        }
    }
    /// A decompiler local that is not a stack slot (a register variable), keyed by the
    /// decompiler's own name. Only meaningful between tools that share a decompiler (See ↔ See).
    public struct LocalVariable: Sendable, Equatable {
        public var function: Address
        public var original: String
        public var name: String?
        public var type: String?
        public init(function: Address, original: String, name: String? = nil, type: String? = nil) {
            self.function = function; self.original = original; self.name = name; self.type = type
        }
    }
    /// A named constant on an operand. `value` nil means "the operand's constant"; `enumName`
    /// names the enum the source picked the member from (IDA's `op_enum`), resolved on apply.
    public struct OperandEquate: Sendable, Equatable {
        public var address: Address
        public var operand: Int
        public var name: String?
        public var value: UInt64?
        public var enumName: String?
        public init(address: Address, operand: Int, name: String? = nil, value: UInt64? = nil, enumName: String? = nil) {
            self.address = address; self.operand = operand; self.name = name; self.value = value; self.enumName = enumName
        }
    }
    /// How an operand's constant is displayed (`OperandFormat` raw value: hex, decimal, …).
    public struct OperandDisplay: Sendable, Equatable {
        public var address: Address
        public var operand: Int
        public var format: String
        public init(address: Address, operand: Int, format: String) { self.address = address; self.operand = operand; self.format = format }
    }
    /// A highlight colour (a `HighlightPalette` name) on an address or a whole function.
    public struct Color: Sendable, Equatable {
        public var address: Address
        public var color: String
        public var function: Bool
        public init(address: Address, color: String, function: Bool = false) { self.address = address; self.color = color; self.function = function }
    }
    /// Tags (or program-tree folders) of the function at `address`.
    public struct FunctionTag: Sendable, Equatable {
        public var address: Address
        public var tags: [String]
        public init(address: Address, tags: [String]) { self.address = address; self.tags = tags }
    }

    /// Format the analysis came from (or is going to).
    public var format: InteropFormat
    /// Image base the addresses are relative to, when the source records one.
    public var imageBase: Address?
    /// Program name / input file name recorded by the source.
    public var programName: String?
    public var functions: [Function] = []
    /// Names of non-function addresses (and function names when the source keeps them apart).
    public var symbols: [Symbol] = []
    public var comments: [Comment] = []
    public var bookmarks: [Bookmark] = []
    /// C declarations of types (structs, unions, enums, typedefs), one per entry, in
    /// dependency order when the source provides it.
    public var types: [String] = []
    public var data: [DataDefinition] = []
    public var stackVariables: [StackVariable] = []
    public var locals: [LocalVariable] = []
    public var equates: [OperandEquate] = []
    public var operandFormats: [OperandDisplay] = []
    public var colors: [Color] = []
    public var functionTags: [FunctionTag] = []
    /// Program properties recorded by the source (Ghidra PROPERTIES, IDA root node values).
    public var properties: [String: String] = [:]
    /// Hashes of the input file recorded by the source (lowercase hex), checked on apply.
    public var inputMD5: String?
    public var inputSHA256: String?
    /// Things the importer could not read (reported to the user, never fatal).
    public var warnings: [String] = []

    public init(format: InteropFormat, imageBase: Address? = nil, programName: String? = nil) {
        self.format = format
        self.imageBase = imageBase
        self.programName = programName
    }

    public var isEmpty: Bool {
        functions.isEmpty && symbols.isEmpty && comments.isEmpty && bookmarks.isEmpty && types.isEmpty && data.isEmpty
            && stackVariables.isEmpty && locals.isEmpty && equates.isEmpty && operandFormats.isEmpty && colors.isEmpty && functionTags.isEmpty
    }

    /// Every address shifted by `delta` (wrapping, so a negative delta works too).
    public func rebased(by delta: UInt64) -> InteropAnalysis {
        guard delta != 0 else { return self }
        var r = self
        r.functions = functions.map { var f = $0; f.address &+= delta; f.end = f.end.map { $0 &+ delta }; return f }
        r.symbols = symbols.map { var s = $0; s.address &+= delta; return s }
        r.comments = comments.map { var c = $0; c.address &+= delta; return c }
        r.bookmarks = bookmarks.map { var b = $0; b.address &+= delta; return b }
        r.data = data.map { var d = $0; d.address &+= delta; return d }
        r.stackVariables = stackVariables.map { var v = $0; v.function &+= delta; return v }
        r.locals = locals.map { var v = $0; v.function &+= delta; return v }
        r.equates = equates.map { var e = $0; e.address &+= delta; return e }
        r.operandFormats = operandFormats.map { var o = $0; o.address &+= delta; return o }
        r.colors = colors.map { var c = $0; c.address &+= delta; return c }
        r.functionTags = functionTags.map { var t = $0; t.address &+= delta; return t }
        r.imageBase = imageBase.map { $0 &+ delta }
        return r
    }
}

/// Small helpers shared by the readers and writers.
enum InteropText {
    /// `0x1234`, `1234h`, `0X1234` or decimal.
    static func parseInteger(_ text: some StringProtocol) -> UInt64? {
        var t = text.trimmingCharacters(in: .whitespaces)
        if t.hasSuffix("L") || t.hasSuffix("l") { t.removeLast() }
        if t.hasSuffix("u") || t.hasSuffix("U") { t.removeLast() }
        if t.lowercased().hasPrefix("0x") { return UInt64(t.dropFirst(2), radix: 16) }
        if t.lowercased().hasSuffix("h") { return UInt64(t.dropLast(), radix: 16) }
        if t.hasPrefix("-"), let v = Int64(t) { return UInt64(bitPattern: v) }
        return UInt64(t)
    }

    static func hex(_ a: Address) -> String { "0x" + String(a, radix: 16, uppercase: true) }

    /// A C/IDC/Python double-quoted string literal.
    static func quoted(_ s: String) -> String {
        var out = "\""
        for ch in s.unicodeScalars {
            switch ch {
            case "\\": out += "\\\\"
            case "\"": out += "\\\""
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if ch.value < 0x20 { out += String(format: "\\x%02x", ch.value) } else { out.unicodeScalars.append(ch) }
            }
        }
        return out + "\""
    }

    /// Undo `quoted` (also accepts `\xNN`, `\0`, and octal escapes).
    static func unquote(_ literal: some StringProtocol) -> String {
        var s = Substring(literal)
        if s.hasPrefix("\""), s.hasSuffix("\""), s.count >= 2 { s = s.dropFirst().dropLast() }
        var bytes: [UInt8] = []
        var it = Array(s.utf8)[...]
        while let c = it.popFirst() {
            guard c == UInt8(ascii: "\\"), let e = it.popFirst() else { bytes.append(c); continue }
            switch e {
            case UInt8(ascii: "n"): bytes.append(10)
            case UInt8(ascii: "r"): bytes.append(13)
            case UInt8(ascii: "t"): bytes.append(9)
            case UInt8(ascii: "x"):
                var v = 0, n = 0
                while n < 2, let d = it.first, let h = Int(String(UnicodeScalar(d)), radix: 16) { v = v * 16 + h; it.removeFirst(); n += 1 }
                bytes.append(UInt8(v & 0xFF))
            case UInt8(ascii: "0")...UInt8(ascii: "7"):
                var v = Int(e - UInt8(ascii: "0")), n = 1
                while n < 3, let d = it.first, d >= UInt8(ascii: "0"), d <= UInt8(ascii: "7") { v = v * 8 + Int(d - UInt8(ascii: "0")); it.removeFirst(); n += 1 }
                bytes.append(UInt8(v & 0xFF))
            default: bytes.append(e)
            }
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// RGB (0xRRGGBB) of each highlight palette name, light enough to read text over.
    static let paletteRGB: [String: UInt32] = [
        "red": 0xFF_B3B3, "orange": 0xFF_D9A6, "yellow": 0xFF_F5A6, "green": 0xBF_F0BF,
        "blue": 0xB3_D4FF, "purple": 0xDD_C2FF, "gray": 0xD9_D9D9,
    ]

    /// The palette name nearest to an RGB colour.
    static func paletteName(rgb: UInt32) -> String {
        func parts(_ c: UInt32) -> (Int, Int, Int) { (Int(c >> 16 & 0xFF), Int(c >> 8 & 0xFF), Int(c & 0xFF)) }
        let (r, g, b) = parts(rgb)
        // Unsaturated colours are gray whatever their brightness.
        if max(r, g, b) - min(r, g, b) < 24 { return "gray" }
        return paletteRGB.min { x, y in
            let (xr, xg, xb) = parts(x.value), (yr, yg, yb) = parts(y.value)
            let dx = (xr - r) * (xr - r) + (xg - g) * (xg - g) + (xb - b) * (xb - b)
            let dy = (yr - r) * (yr - r) + (yg - g) * (yg - g) + (yb - b) * (yb - b)
            return dx != dy ? dx < dy : x.key < y.key
        }?.key ?? "gray"
    }

    /// IDA stores colours as 0xBBGGRR.
    static func idaColor(_ name: String) -> UInt32? {
        guard let c = paletteRGB[name] else { return nil }
        return (c & 0xFF) << 16 | (c & 0xFF00) | (c >> 16 & 0xFF)
    }

    static func paletteName(idaColor bgr: UInt32) -> String {
        paletteName(rgb: (bgr & 0xFF) << 16 | (bgr & 0xFF00) | (bgr >> 16 & 0xFF))
    }

    /// A name usable by IDA/Ghidra: invalid characters become `_`.
    static func sanitizedName(_ s: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_$?@.:<>~"))
        let mapped = String(s.unicodeScalars.map { allowed.contains($0) && $0.isASCII ? Character($0) : "_" })
        return mapped.isEmpty ? "_" : mapped
    }
}
