public import Foundation
public import SeeCore

/// A type library (`.seetil`): C types, function prototypes, global variable types and integer
/// constants (enum values and `#define`s) of one library or API family, keyed by the modules
/// that export them (`libSystem.B.dylib`, `libc.so.6`, `kernel32.dll`, …).
///
/// Layouts are computed when the library is built, so a library holds one variant per target
/// (data model and predefined macros): `arm64`, `x86_64`, `i386`, `armv7`. Loading picks the
/// variant for the binary's architecture.
///
/// On disk: the magic `SEETIL`, a format version byte, a compression byte (0 = none,
/// 1 = LZFSE) and the JSON encoding of this structure. Plain JSON (starting with `{`) is accepted
/// too, for hand-written or inspected files.
public struct TypeLibraryFile: Sendable, Codable, Hashable {
    public static let formatVersion = 1
    public static let fileExtension = "seetil"
    static let magic: [UInt8] = Array("SEETIL".utf8)

    public enum Platform: String, Sendable, Codable, Hashable, CaseIterable {
        case macos, linux, windows, any
    }

    public struct Constant: Sendable, Codable, Hashable {
        public var name: String
        public var value: Int64
        public init(name: String, value: Int64) {
            self.name = name
            self.value = value
        }
    }

    public struct Global: Sendable, Codable, Hashable {
        public var name: String
        public var type: TypeRef
        public init(name: String, type: TypeRef) {
            self.name = name
            self.type = type
        }
    }

    public struct Variant: Sendable, Codable, Hashable {
        /// `PreprocessorOptions.Target` raw value.
        public var target: String
        public var dataModel: DataModel
        /// Types in definition order.
        public var types: [TypeDefinition]
        /// Prototypes, each with `name` set.
        public var functions: [FunctionPrototype]
        public var globals: [Global]
        public var constants: [Constant]
        public init(target: String, dataModel: DataModel, types: [TypeDefinition] = [], functions: [FunctionPrototype] = [],
                    globals: [Global] = [], constants: [Constant] = []) {
            self.target = target
            self.dataModel = dataModel
            self.types = types
            self.functions = functions
            self.globals = globals
            self.constants = constants
        }
    }

    public var version: Int
    /// Short identifier, e.g. "libc", "corefoundation", "kernel32".
    public var name: String
    public var title: String
    public var platform: Platform
    /// Modules that export the library's functions (install names, sonames, DLL names).
    public var modules: [String]
    /// Where the declarations came from ("macOS SDK 26.0", "See (hand-written)", a header list).
    public var source: String
    public var generator: String
    public var variants: [Variant]

    public init(name: String, title: String, platform: Platform, modules: [String], source: String,
                generator: String = "see til \(TypeLibraryFile.formatVersion)", variants: [Variant]) {
        version = Self.formatVersion
        self.name = name
        self.title = title
        self.platform = platform
        self.modules = modules
        self.source = source
        self.generator = generator
        self.variants = variants
    }

    /// The variant for a target, else one with the same pointer size.
    public func variant(for target: PreprocessorOptions.Target) -> Variant? {
        variants.first { $0.target == target.rawValue } ?? variants.first { $0.dataModel.pointerSize == target.pointerSize }
    }

    // MARK: Encoding

    public func encoded(compressed: Bool = true) throws(SeeError) -> Data {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        let json: Data
        do { json = try enc.encode(self) } catch { throw .engine("cannot encode type library: \(error)") }
        var out = Data(Self.magic)
        out.append(UInt8(Self.formatVersion))
        if compressed, let z = try? (json as NSData).compressed(using: .lzfse) as Data {
            out.append(1)
            out.append(z)
        } else {
            out.append(0)
            out.append(json)
        }
        return out
    }

    public static func decode(_ data: Data) throws(SeeError) -> TypeLibraryFile {
        var json = data
        if data.first == UInt8(ascii: "{") {
            json = data
        } else {
            guard data.count >= 8, Array(data.prefix(6)) == magic else {
                throw .invalidArgument(field: "file", message: "not a See type library (.seetil)")
            }
            let version = Int(data[data.startIndex + 6])
            guard version <= formatVersion else {
                throw .invalidArgument(field: "file", message: "type library format \(version) is newer than this See (\(formatVersion))")
            }
            let body = data.subdata(in: (data.startIndex + 8)..<data.endIndex)
            switch data[data.startIndex + 7] {
            case 0: json = body
            case 1:
                do { json = try (body as NSData).decompressed(using: .lzfse) as Data } catch {
                    throw .invalidArgument(field: "file", message: "corrupt type library: \(error.localizedDescription)")
                }
            default: throw .invalidArgument(field: "file", message: "unknown type library compression")
            }
        }
        do { return try JSONDecoder().decode(TypeLibraryFile.self, from: json) } catch {
            throw .invalidArgument(field: "file", message: "corrupt type library: \(error)")
        }
    }

    public static func read(from url: URL) throws(SeeError) -> TypeLibraryFile {
        let data: Data
        do { data = try Data(contentsOf: url) } catch { throw .io("cannot read \(url.path): \(error.localizedDescription)") }
        return try decode(data)
    }

    public func write(to url: URL, compressed: Bool = true) throws(SeeError) {
        let data = try encoded(compressed: compressed)
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url, options: .atomic)
        } catch { throw .io("cannot write \(url.path): \(error.localizedDescription)") }
    }
}

/// One loaded variant, indexed for lookups.
public final class LoadedTypeLibrary: @unchecked Sendable {
    public let file: TypeLibraryFile
    public let variant: TypeLibraryFile.Variant
    public let types: [String: TypeDefinition]
    public let functions: [String: FunctionPrototype]
    public let globals: [String: TypeRef]
    public let constants: [String: Int64]

    public var name: String { file.name }

    public init(file: TypeLibraryFile, variant: TypeLibraryFile.Variant) {
        self.file = file
        self.variant = variant
        var t: [String: TypeDefinition] = [:]
        for var d in variant.types {
            d.origin = .library
            t[d.name] = d
        }
        types = t
        var f: [String: FunctionPrototype] = [:]
        for p in variant.functions { if let n = p.name, f[n] == nil { f[n] = p } }
        functions = f
        globals = Dictionary(variant.globals.map { ($0.name, $0.type) }, uniquingKeysWith: { a, _ in a })
        constants = Dictionary(variant.constants.map { ($0.name, $0.value) }, uniquingKeysWith: { a, _ in a })
    }

    /// The prototype for an imported symbol name, undoing linker decorations: Mach-O's leading
    /// underscore and `$VARIANT` suffixes (`_fts_open$INODE64`), ELF symbol versions
    /// (`printf@GLIBC_2.2.5`), PE import prefixes (`__imp_`) and stdcall decoration (`_Sleep@4`).
    public func prototype(forImport name: String) -> FunctionPrototype? {
        for candidate in Self.candidates(forImport: name) {
            if let p = functions[candidate] { return p }
        }
        return nil
    }

    static func candidates(forImport name: String) -> [String] {
        var n = Substring(name)
        if n.hasPrefix("__imp_") { n = n.dropFirst(6) }
        if let at = n.firstIndex(of: "$") { n = n[..<at] }
        if let at = n.firstIndex(of: "@"), at != n.startIndex {
            let suffix = n[n.index(after: at)...]
            // ELF versions (@GLIBC_2.2.5, @@GLIBC_2.34) or stdcall byte counts (@12).
            if suffix.first == "@" || suffix.allSatisfy({ $0.isNumber }) || suffix.contains(where: { $0.isLetter }) { n = n[..<at] }
        }
        var out = [String(n)]
        if n.hasPrefix("_") { out.append(String(n.dropFirst())) }
        if n.hasPrefix("__") { out.append(String(n.dropFirst(2))) }
        return out
    }
}
