import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTypes

/// The type features that close docs/types.md and docs/type-libraries.md limitations:
/// qualifiers in output, `restrict`, per-target `va_list` and data models, library equates.
@Suite(.serialized) struct TypeLimitsTests {
    // MARK: Qualifiers

    @Test func restrictIsModelledAndPrinted() throws {
        let a = TypeArchive(dataModel: .lp64)
        let p = try a.parsePrototype("void *memcpy(void *restrict dst, const void *__restrict src, size_t n)")
        #expect(p.parameters[0].type == TypeRef.pointer(.void).qualified(.restrict))
        #expect(p.parameters[1].type == TypeRef.pointer(TypeRef.void.qualified(.const)).qualified(.restrict))
        #expect(CRender.prototype(p, name: "memcpy", resolver: a) == "void *memcpy(void *restrict dst, const void *restrict src, size_t n)")
        // Round trip, and the engine gets it stripped.
        #expect(try a.parsePrototype(CRender.prototype(p, name: "memcpy", resolver: a)) == p)
        #expect(p.parameters[1].type.strippingQualifiers == .pointer(.void))
    }

    @Test func qualifierShapes() {
        let cc = TypeRef.pointer(TypeRef.char.qualified(.const))
        #expect(QualifierRendering.shape(of: cc) == .init(base: .const, stars: [[]]))
        let cp = TypeRef.pointer(.char).qualified(.const)
        #expect(QualifierRendering.shape(of: cp) == .init(base: [], stars: [.const]))
        let pp = TypeRef.pointer(TypeRef.pointer(TypeRef.int(size: 4, signed: true).qualified(.volatile)).qualified(.const))
        #expect(QualifierRendering.shape(of: pp) == .init(base: .volatile, stars: [.const, []]))
        #expect(QualifierRendering.shape(of: .array(.char, count: 4)) == nil)
    }

    @Test func qualifierRewriteOfDeclarationTokens() {
        func toks(_ parts: [(CodeTokenKind, String)]) -> [CodeToken] { parts.map { CodeToken(kind: $0.0, text: $0.1) } }
        let line = CodeLine(indent: 2, tokens: toks([(.type, "char"), (.text, " "), (.text, "*"), (.variable, "pcVar1"), (.text, ";")]))
        var f = DecompiledFunction(address: 0x1000, name: "f", backend: "ghidra", lines: [line], ir: nil, warnings: [], dependencies: [], elapsed: 0)
        let header = CodeLine(indent: 0, tokens: toks([(.type, "int"), (.text, " "), (.function, "f"), (.text, "("), (.type, "char"), (.text, " "),
                                                         (.text, "*"), (.parameter, "s"), (.text, ","), (.type, "int"), (.text, " "), (.parameter, "n"), (.text, ")")]))
        f.lines.insert(header, at: 0)
        let ctx = QualifierRendering.Context(variables: [
            "pcVar1": TypeRef.pointer(.char).qualified(.const),
            "s": .pointer(TypeRef.char.qualified(.const)),
            "n": TypeRef.int(size: 4, signed: true).qualified(.volatile),
        ])
        QualifierRendering.apply(&f, context: ctx)
        #expect(f.lines[0].text == "int f(const char *s,volatile int n)", "\(f.lines[0].text)")
        #expect(f.lines[1].text == "  char *const pcVar1;", "\(f.lines[1].text)")
        // A use (not a declaration) is left alone.
        var g = DecompiledFunction(address: 0x1000, name: "f", backend: "ghidra",
                                   lines: [CodeLine(indent: 0, tokens: toks([(.variable, "pcVar1"), (.text, " = "), (.parameter, "s"), (.text, ";")]))],
                                   ir: nil, warnings: [], dependencies: [], elapsed: 0)
        QualifierRendering.apply(&g, context: ctx)
        #expect(g.lines[0].text == "pcVar1 = s;")
    }

    @Test func decompiledSignatureShowsConst() throws {
        let (p, sym) = try TypeTests.symbols()
        let d = Decompiler(program: p)
        let a = TypeArchive.forProgram(p)
        try a.setSignature(a.parsePrototype("size_t measure(const char *s)"), at: sym["measure"]!)
        let text = try d.decompile(sym["measure"]!).text
        #expect(text.contains("const char *s"), "\(text)")
    }

    // MARK: va_list and data models

    @Test func vaListFollowsTheTarget() throws {
        let sysv = TypeArchive(dataModel: .forTarget(architecture: "x86_64", os: .linux))
        let d = try sysv.parser.parse("typedef __builtin_va_list va_list; struct holder { int n; va_list ap; }; int vf(const char *f, va_list ap);")
        let holder = try #require(d.types.first { $0.name == "holder" }?.layout)
        #expect(holder.size == 32 && holder.members[1].offset == 8, "\(holder)")
        // As a parameter the one-element array decays to a pointer.
        #expect(d.functions[0].parameters[1].type == .named("va_list"))
        let tag = try #require(d.types.first { $0.name == "__va_list_tag" }?.layout)
        #expect(tag.size == 24)

        let a64 = TypeArchive(dataModel: .forTarget(architecture: "aarch64", os: .linux))
        let e = try a64.parser.parse("struct h { __builtin_va_list ap; };")
        #expect(e.types.first { $0.name == "h" }?.layout?.size == 32)

        let darwin = TypeArchive(dataModel: .forTarget(architecture: "arm64", os: .darwin))
        #expect(try darwin.parser.parseTypeName("__builtin_va_list") == .pointer(.char))
        let win = TypeArchive(dataModel: .forTarget(architecture: "x86_64", os: .windows))
        #expect(try win.parser.parseTypeName("__builtin_va_list") == .pointer(.char))
    }

    @Test func windowsDataModelIsLLP64() throws {
        let dm = DataModel.forTarget(architecture: "x86_64", os: .windows)
        #expect(dm.pointerSize == 8 && dm.longSize == 4 && dm.wcharSize == 2)
        let a = TypeArchive(dataModel: dm)
        #expect(try a.size(of: a.parseType("long")) == 4)
        #expect(try a.size(of: a.parseType("wchar_t")) == 2)
        #expect(TypeLibraryBuilder.dataModel(platform: .windows, target: .x86_64) == dm)
    }

    // MARK: Library equates

    @Test func libraryConstantExpressions() {
        let c: [String: Int64] = ["O_RDONLY": 0, "O_WRONLY": 1, "O_RDWR": 2, "O_ACCMODE": 3, "O_CREAT": 0x40, "O_TRUNC": 0x200,
                                  "PROT_READ": 1, "PROT_WRITE": 2, "MAP_PRIVATE": 2, "SEEK_END": 2]
        let open = ConstantFamily(function: "open", argument: 1, prefixes: ["O_"], flags: true)
        #expect(LibraryEquates.expression(for: 0x241, constants: c, family: open) == "O_WRONLY | O_CREAT | O_TRUNC")
        #expect(LibraryEquates.expression(for: 0, constants: c, family: open) == "O_RDONLY")
        #expect(LibraryEquates.expression(for: 3, constants: c, family: open) == "O_WRONLY | O_RDWR" || LibraryEquates.expression(for: 3, constants: c, family: open) == "O_ACCMODE")
        #expect(LibraryEquates.expression(for: 0x1000, constants: c, family: open) == nil)
        let seek = ConstantFamily(function: "lseek", argument: 2, prefixes: ["SEEK_"])
        #expect(LibraryEquates.expression(for: 2, constants: c, family: seek) == "SEEK_END")
        #expect(LibraryEquates.normalize("_open$NOCANCEL") == "open")
        #expect(LibraryEquates.normalize("__imp_VirtualAlloc") == "VirtualAlloc")
    }

    @Test func libraryEquatesRewriteCallArguments() {
        func toks(_ parts: [(CodeTokenKind, String)]) -> [CodeToken] { parts.map { CodeToken(kind: $0.0, text: $0.1) } }
        let line = CodeLine(indent: 0, tokens: toks([(.variable, "iVar1"), (.text, " = "), (.function, "_open"), (.text, "("), (.parameter, "path"),
                                                       (.text, ","), (.constant, "0x241"), (.text, ")"), (.text, ";")]))
        var f = DecompiledFunction(address: 0, name: "f", backend: "ghidra", lines: [line], ir: nil, warnings: [], dependencies: [], elapsed: 0)
        let fams = Dictionary(grouping: ConstantFamily.builtin, by: \.function)
        LibraryEquates.apply(&f, families: fams, constants: ["O_WRONLY": 1, "O_CREAT": 0x40, "O_TRUNC": 0x200])
        #expect(f.text == "iVar1 = _open(path,O_WRONLY | O_CREAT | O_TRUNC);", "\(f.text)")
    }
}
