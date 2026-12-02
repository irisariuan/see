public import SeeCore
public import SeeAnalysis
public import SeeDecompiler
public import Foundation
import SeeTypes

/// Whole-program C export: one header (base typedefs, the type archive's types in dependency
/// order, globals and every function prototype) and one source file (global definitions and
/// every function body). The bodies are decompiler output, so the result is "compilable-ish":
/// names are made C identifiers and types are declared, but pseudocode idioms (CONCAT44,
/// SUB84, unaff_x19, …) still need hand fixes.
public enum CExport {
    public struct Result: Sendable {
        public var header: String
        public var source: String
        public var functions: Int
        public var failed: [(address: Address, error: String)]
        public var types: Int
        public var globals: Int
    }

    /// Typedefs for the names Ghidra's printer uses for its base types.
    static let baseTypedefs = """
    #undef _FORTIFY_SOURCE
    #define _FORTIFY_SOURCE 0
    #include <stddef.h>
    #include <stdint.h>
    #include <stdio.h>
    #include <sys/types.h>
    typedef unsigned char undefined;
    typedef unsigned char undefined1;
    typedef unsigned short undefined2;
    typedef unsigned int undefined3;
    typedef unsigned int undefined4;
    typedef unsigned long long undefined5;
    typedef unsigned long long undefined6;
    typedef unsigned long long undefined7;
    typedef unsigned long long undefined8;
    typedef struct { unsigned char b[16]; } undefined16;
    typedef unsigned char byte;
    typedef unsigned short word;
    typedef unsigned int dword;
    typedef unsigned long long qword;
    typedef unsigned char uchar;
    typedef unsigned short ushort;
    typedef unsigned int uint;
    typedef unsigned long ulong;
    typedef long long longlong;
    typedef unsigned long long ulonglong;
    typedef unsigned char uint1;
    typedef unsigned short uint2;
    typedef unsigned int uint4;
    typedef unsigned long long uint8;
    typedef signed char int1;
    typedef short int2;
    typedef int int4;
    typedef long long int8;
    typedef long double float10;
    typedef void code;
    typedef struct { unsigned char b[3]; } unkbyte3;
    typedef struct { unsigned char b[5]; } unkbyte5;
    typedef struct { unsigned char b[6]; } unkbyte6;
    typedef struct { unsigned char b[7]; } unkbyte7;
    typedef struct { unsigned char b[9]; } unkbyte9;
    typedef struct { unsigned char b[10]; } unkbyte10;
    typedef struct { unsigned char b[11]; } unkbyte11;
    typedef struct { unsigned char b[12]; } unkbyte12;
    typedef struct { unsigned char b[13]; } unkbyte13;
    typedef struct { unsigned char b[14]; } unkbyte14;
    typedef struct { unsigned char b[15]; } unkbyte15;
    typedef struct { unsigned char b[16]; } unkbyte16;
    #if !defined(__cplusplus) && (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 202311L)
    typedef _Bool bool;
    #define true 1
    #define false 0
    #endif
    """

    /// Export every normal function (or `functions`). Decompiles in parallel with `backend`.
    public static func export(session s: Session, functions: [Address]? = nil, backend: String? = nil,
                              headerName: String = "program.h") async -> Result {
        let p = s.program
        let archive = TypeArchive.forProgram(p)
        let fns = functions ?? p.functions().filter { $0.kind == .normal }.map(\.address)
        let results = await s.decompiler.decompileManyAsync(fns, options: .init(priority: .background), backend: backend)

        // C identifiers for every function and global name the output uses.
        var names = CNames()
        for f in p.functions() { _ = names.name(for: f.address, raw: p.name(at: f.address) ?? "sub_\(String(f.address, radix: 16))") }

        var bodies: [(Address, String)] = []
        var failed: [(Address, String)] = []
        var prototypes: [Address: String] = [:]
        var referenced = References()
        // Library structs C only knows by tag (`struct stat`); `_t` names and capitalised ones
        // (regex_t, FTS) are typedefs in the system headers.
        let system = archive.systemHeaderCoverage()
        referenced.structTags = Set(system.types.filter { n in
            guard let d = archive.definition(named: n), d.kind == .struct || d.kind == .union else { return false }
            return !n.hasSuffix("_t") && n == n.lowercased() && !n.hasPrefix("_")
        })
        for (a, r) in results {
            switch r {
            case .success(let d):
                let text = render(d, names: &names, program: p, references: &referenced)
                bodies.append((a, text))
                // `main` needs no prototype, and the decompiler's guess at its parameters is
                // rarely one C accepts for main.
                if let sig = signatureLine(text), names.name(for: a, raw: "") != "main" { prototypes[a] = sig + ";" }
            case .failure(let e): failed.append((a, e.message))
            }
        }
        // Names the loaded SDK type libraries cover come from their system headers.
        func fromHeaders(_ a: Address) -> Bool {
            guard let f = p.function(at: a), f.kind != .normal else { return false }
            let raw = f.importName ?? p.name(at: a) ?? ""
            return system.functions.contains(raw) || (raw.hasPrefix("_") && system.functions.contains(String(raw.dropFirst())))
        }
        // Signatures from the archive win (they are what the user declared).
        for (a, proto) in archive.signatures() where !fromHeaders(a) {
            var f = proto
            f.callingConvention = nil
            prototypes[a] = CRender.prototype(f, name: names.name(for: a, raw: p.name(at: a) ?? ""), resolver: archive) + ";"
        }
        // Imports and stubs the bodies call: declare them when a prototype is known.
        for f in p.functions() where f.kind != .normal && prototypes[f.address] == nil && !fromHeaders(f.address) {
            let raw = f.importName ?? p.name(at: f.address) ?? ""
            if let proto = archive.library.prototype(forImport: raw) {
                var g = proto
                g.callingConvention = nil
                prototypes[f.address] = CRender.prototype(g, name: names.name(for: f.address, raw: p.name(at: f.address) ?? raw), resolver: archive) + ";"
            }
        }

        // Types: everything the archive defines plus what its signatures/globals/locals use.
        var roots = Set(archive.userTypes().map(\.name))
        for (_, f) in archive.signatures() { roots.formUnion(f.referencedNames) }
        for (_, g) in archive.globals() { roots.formUnion(g.type.referencedNames) }
        for (_, m) in archive.allLocalTypes() { for t in m.values { roots.formUnion(t.referencedNames) } }
        let typeNames = archive.closure(of: roots)
        let ordered = orderTypes(typeNames.subtracting(system.types), archive: archive)

        var h = "/* \(headerName): generated by See from \(p.url.lastPathComponent). Decompiler output; expect hand fixes. */\n"
        let guardName = "SEE_" + headerName.uppercased().map { $0.isLetter || $0.isNumber ? $0 : "_" }.map(String.init).joined()
        h += "#ifndef \(guardName)\n#define \(guardName)\n\n"
        h += baseTypedefs + "\n"
        if !system.headers.isEmpty {
            h += "/* System headers the type libraries were generated from */\n"
            for header in system.headers { h += "#if __has_include(<\(header)>)\n#include <\(header)>\n#endif\n" }
        }
        h += "\n"
        if !ordered.isEmpty {
            h += "/* Types */\n"
            for d in ordered where d.kind == .struct || d.kind == .union {
                h += "\(d.kind == .union ? "union" : "struct") \(d.name);\n"
            }
            h += "\n"
            for d in ordered { h += CRender.definition(d, resolver: archive) + "\n\n" }
        }
        let globals = archive.globals().sorted { $0.key < $1.key }
        if !globals.isEmpty {
            h += "/* Globals */\n"
            for (a, g) in globals {
                let n = names.name(for: a, raw: g.name ?? p.name(at: a) ?? "g_\(String(a, radix: 16))")
                h += "extern " + CRender.declaration(g.type, name: n, resolver: archive) + ";  /* \(a.hex) */\n"
            }
            h += "\n"
        }
        // Memory the bodies name that the archive has no global for: the type is unknown, so
        // declare the 8-byte default (pseudocode usually casts these at the use).
        let undeclared = referenced.globals.subtracting(globals.map(\.key)).sorted()
        if !undeclared.isEmpty {
            h += "/* Referenced memory without a declared type */\n"
            for a in undeclared { h += "extern undefined8 \(names.name(for: a, raw: ""));  /* \(a.hex) */\n" }
            h += "\n"
        }
        h += "/* Functions */\n"
        for (a, proto) in prototypes.sorted(by: { $0.key < $1.key }) { h += proto + "  /* \(a.hex) */\n" }
        let unknown = referenced.functions.subtracting(prototypes.keys).sorted()
        if !unknown.isEmpty {
            h += "/* Called without a known prototype */\n"
            for a in unknown { h += "undefined8 \(names.name(for: a, raw: ""))();  /* \(a.hex) */\n" }
        }
        h += "\n#endif /* \(guardName) */\n"

        var c = "/* Generated by See from \(p.url.lastPathComponent): \(bodies.count) functions"
        c += failed.isEmpty ? ". */\n" : ", \(failed.count) failed (listed at the end). */\n"
        c += "#include \"\(headerName)\"\n\n"
        if !globals.isEmpty {
            for (a, g) in globals {
                let n = names.name(for: a, raw: g.name ?? p.name(at: a) ?? "g_\(String(a, radix: 16))")
                c += CRender.declaration(g.type, name: n, resolver: archive) + ";\n"
            }
            c += "\n"
        }
        for (a, text) in bodies.sorted(by: { $0.0 < $1.0 }) {
            c += "/* \(a.hex) */\n" + text + "\n\n"
        }
        if !failed.isEmpty {
            c += "/* Not decompiled:\n"
            for (a, e) in failed.sorted(by: { $0.0 < $1.0 }) { c += " * \(a.hex): \(e.replacingOccurrences(of: "*/", with: "* /"))\n" }
            c += " */\n"
        }
        return Result(header: h, source: c, functions: bodies.count, failed: failed, types: ordered.count, globals: globals.count)
    }

    /// Write `<path>` and the header next to it (`out.c` → `out.h`).
    public static func write(_ r: Result, to path: URL) throws(SeeError) {
        let header = path.deletingPathExtension().appendingPathExtension("h")
        do {
            try r.source.write(to: path, atomically: true, encoding: .utf8)
            try r.header.write(to: header, atomically: true, encoding: .utf8)
        } catch { throw .io("cannot write \(path.path): \(error.localizedDescription)") }
    }

    public static func headerName(for path: URL) -> String { path.deletingPathExtension().appendingPathExtension("h").lastPathComponent }

    /// Function text with function and global names made C identifiers.
    struct References {
        var functions: Set<Address> = []
        var globals: Set<Address> = []
        var structTags: Set<String> = []
    }

    static func render(_ d: DecompiledFunction, names: inout CNames, program p: Program) -> String {
        var r = References()
        return render(d, names: &names, program: p, references: &r)
    }

    static func render(_ d: DecompiledFunction, names: inout CNames, program p: Program, references: inout References) -> String {
        let text = d.lines.map { line in
            var previous = ""
            return String(repeating: " ", count: line.indent) + line.tokens.map { t -> String in
                defer { if !t.text.allSatisfy(\.isWhitespace) { previous = t.text } }
                switch t.kind {
                case .type where references.structTags.contains(t.text) && previous != "struct" && previous != "union":
                    return "struct " + t.text
                case .function, .global:
                    if let a = t.target {
                        if t.kind == .function { references.functions.insert(a) } else { references.globals.insert(a) }
                        return names.name(for: a, raw: t.text)
                    }
                    return CNames.sanitize(t.text)
                default: return t.text
                }
            }.joined()
        }.joined(separator: "\n")
        return fixArrayReturn(text)
    }

    /// Ghidra prints a register-pair return as `undefined  [16] f(…)`, which is not C; use the
    /// matching `undefinedN` typedef.
    static func fixArrayReturn(_ text: String) -> String {
        text.split(separator: "\n", omittingEmptySubsequences: false).map { line -> String in
            let l = String(line)
            guard let m = l.range(of: "^undefined\\s*\\[(1|2|4|8|16)\\]\\s+", options: .regularExpression) else { return l }
            let size = l[m].filter(\.isNumber)
            return "undefined\(size) " + l[m.upperBound...]
        }.joined(separator: "\n")
    }

    /// The function's signature: the text before the first "{" (Ghidra prints it on one line).
    public static func signatureLine(_ text: String) -> String? {
        guard let brace = text.firstIndex(of: "{") else { return nil }
        let head = text[..<brace].split(separator: "\n").filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("/*") && !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }
        let sig = head.joined(separator: " ").trimmingCharacters(in: .whitespacesAndNewlines)
        return sig.isEmpty || !sig.contains("(") ? nil : sig
    }

    /// Definitions in an order where by-value uses come after their definition.
    static func orderTypes(_ names: Set<String>, archive: TypeArchive) -> [TypeDefinition] {
        var out: [TypeDefinition] = []
        var state: [String: Int] = [:]  // 1 visiting, 2 done
        func valueDeps(_ t: TypeRef) -> [String] {
            switch t {
            case .named(let n): return [n]
            case .array(let e, _): return valueDeps(e)
            case .qualified(let i, _): return valueDeps(i)
            default: return []
            }
        }
        func visit(_ n: String) {
            guard state[n] == nil, let d = archive.definition(named: n) else { return }
            state[n] = 1
            switch d.body {
            case .structure(let l), .union(let l): for m in l.members { valueDeps(m.type).forEach(visit) }
            case .typedef(let t): valueDeps(t).forEach(visit)
            default: break
            }
            state[n] = 2
            out.append(d)
        }
        names.sorted().forEach(visit)
        return out
    }
}

/// Unique C identifiers for program names (`-[Foo bar:]` → `_Foo_bar_`).
struct CNames {
    private var byAddress: [Address: String] = [:]
    private var used: Set<String> = []

    mutating func name(for a: Address, raw: String) -> String {
        if let n = byAddress[a] { return n }
        var n = Self.sanitize(raw)
        if n.isEmpty { n = "sub_\(String(a, radix: 16))" }
        // Identifiers starting with "_" are reserved, and Mach-O symbols such as `_exit` (a
        // GOT slot) clash with the C library's declarations.
        if n.hasPrefix("_") { n = "see" + n }
        if used.contains(n) { n += "_\(String(a, radix: 16))" }
        used.insert(n)
        byAddress[a] = n
        return n
    }

    static func sanitize(_ s: String) -> String {
        if let f = s.first, f.isASCII, f.isLetter || f == "_", s.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") }) { return s }
        var out = String(s.map { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") ? $0 : "_" })
        while out.contains("__") { out = out.replacingOccurrences(of: "__", with: "_") }
        if let f = out.first, f.isNumber { out = "_" + out }
        return out
    }
}
