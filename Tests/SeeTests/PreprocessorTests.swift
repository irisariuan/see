import Testing
import Foundation
@testable import SeeTypes

/// The C preprocessor in front of CParser, const/volatile qualifiers, and parsing real Darwin
/// SDK headers.
struct PreprocessorTests {
    static func pp(_ source: String, _ options: PreprocessorOptions = PreprocessorOptions()) throws -> String {
        try Preprocessor.run(source, options: options).text
    }

    /// Token text with all whitespace removed (for comparing against the C standard's examples).
    static func squeezed(_ source: String, _ options: PreprocessorOptions = PreprocessorOptions()) throws -> String {
        try Preprocessor.run(source, options: options).tokens.map(\.text).joined()
    }

    static func tempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-pp-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static func write(_ text: String, _ dir: URL, _ name: String) throws {
        let url = dir.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try text.write(to: url, atomically: true, encoding: .utf8)
    }

    // MARK: Macros

    @Test func objectAndFunctionLikeMacros() throws {
        let defs = """
        #define N 4
        #define ADD(a, b) ((a) + (b))
        #define STR(x) #x
        #define XSTR(x) STR(x)
        #define CAT(a, b) a ## b
        #define LOG(fmt, ...) printf(fmt, ## __VA_ARGS__)
        #define OPT(x, ...) f(x __VA_OPT__(,) __VA_ARGS__)
        #define NAMED(args...) g(args)
        #define EMPTY
        #define LPAREN (

        """
        #expect(try Self.pp(defs + "ADD(N, 2)") == "( ( 4 ) + ( 2 ) )")
        #expect(try Self.pp(defs + #"STR(a  +  "b\n")"#) == #""a + \"b\\n\"""#)
        #expect(try Self.pp(defs + "XSTR(N) STR(N)") == #""4" "N""#)
        #expect(try Self.pp(defs + "CAT(var, 1) CAT(, x) CAT(x, ) CAT(<, <=)") == "var1 x x <<=")
        #expect(try Self.pp(defs + #"LOG("x") LOG("x", 1, 2)"#) == #"printf ( "x" ) printf ( "x" , 1 , 2 )"#)
        #expect(try Self.pp(defs + "OPT(1) OPT(1, 2, 3)") == "f ( 1 ) f ( 1 , 2 , 3 )")
        #expect(try Self.pp(defs + "NAMED(1, 2) NAMED()") == "g ( 1 , 2 ) g ( )")
        #expect(try Self.pp(defs + "ADD EMPTY N") == "ADD 4")  // function-like name without '('
        #expect(try Self.pp(defs + "ADD(\n  1,\n  2)") == "( ( 1 ) + ( 2 ) )")  // arguments across lines
        #expect(try Self.pp(defs + "ADD((1, 2), [3])") == "( ( ( 1 , 2 ) ) + ( [ 3 ] ) )")
        #expect(try Self.pp("#define X 1\n#undef X\nX") == "X")
        #expect(try Self.pp("#define L __LINE__\nint a = L;\nint b = __LINE__;") == "int a = 2 ; int b = 3 ;")
        #expect {
            try Self.pp(defs + "ADD(1)")
        } throws: { ($0 as? CParseError)?.message.contains("requires 2 arguments") == true }
    }

    @Test func selfReferenceFollowsRescanRules() throws {
        #expect(try Self.pp("#define foo foo + 1\nfoo") == "foo + 1")
        #expect(try Self.pp("#define a b\n#define b a\na b") == "a b")
        #expect(try Self.pp("#define f(x) g(x)\n#define g(x) f(x)\nf(1)") == "f ( 1 )")
        // C11 6.10.3.5, examples 3 and 4.
        let example3 = """
        #define x 3
        #define f(a) f(x * (a))
        #undef x
        #define x 2
        #define g f
        #define z z[0]
        #define h g(~
        #define m(a) a(w)
        #define w 0,1
        #define t(a) a
        #define p() int
        #define q(x) x
        #define r(x,y) x ## y
        #define str(x) # x
        f(y+1) + f(f(z)) % t(t(g)(0) + t)(1);
        g(x+(3,4)-w) | h 5) & m
        (f)^m(m);
        p() i[q()] = { q(1), r(2,3), r(4,), r(,5), r(,) };
        char c[2][6] = { str(hello), str() };
        """
        let expected = """
        f(2 * (y+1)) + f(2 * (f(2 * (z[0])))) % f(2 * (0)) + t(1);
        f(2 * (2+(3,4)-0,1)) | f(2 * (~ 5)) & f(2 * (0,1))^m(0,1);
        int i[] = { 1, 23, 4, 5, };
        char c[2][6] = { "hello", "" };
        """
        #expect(try Self.squeezed(example3) == expected.filter { !$0.isWhitespace })
        let example4 = """
        #define str(s) # s
        #define xstr(s) str(s)
        #define INCFILE(n) vers ## n
        #define glue(a, b) a ## b
        #define xglue(a, b) glue(a, b)
        #define HIGHLOW "hello"
        #define LOW LOW ", world"
        glue(HIGH, LOW);
        xglue(HIGH, LOW)
        xstr(INCFILE(2).h)
        """
        #expect(try Self.pp(example4) == #""hello" ; "hello" ", world" "vers2.h""#)
    }

    // MARK: Conditionals

    @Test func conditionalsAndBuiltinQueries() throws {
        let src = """
        #define A 2
        #if A > 1 && defined(A) && !defined B
        yes1
        #elif 1
        no1
        #endif
        #ifdef B
        no2
        #elif A == 2
        yes2
        #else
        no3
        #endif
        #ifndef B
        #  if 0
        no4
        #  else
        yes3
        #  endif
        #endif
        #if -1 > 0u
        yes4
        #endif
        #if (1 ? 2 : (1/0)) == 2 && (0 && 1/0) == 0
        yes5
        #endif
        #if __has_feature(nullability) && !__has_feature(bogus_feature) && __has_attribute(packed)
        yes6
        #endif
        #if defined(__has_include) && __has_builtin(__is_target_arch) && __is_target_arch(arm64) && __is_target_os(macos)
        yes7
        #endif
        #if defined(__APPLE__) && defined(__MACH__) && __LP64__ && defined(__arm64__) && !defined(__x86_64__) && __clang__
        yes8
        #endif
        #if 'ab' == 0x6162 && UNDEFINED_IDENT == 0
        yes9
        #endif
        """
        let got = try Self.pp(src)
        #expect(got == "yes1 yes2 yes3 yes4 yes5 yes6 yes7 yes8 yes9", "\(got)")
        let x86 = PreprocessorOptions(target: .x86_64)
        #expect(try Self.pp("#if defined(__x86_64__) && !defined(__arm64__) && __is_target_arch(x86_64)\nx\n#endif", x86) == "x")
        let i386 = PreprocessorOptions(target: .i386, defines: ["FOO=3", "BAR"], undefines: ["__i386__"])
        #expect(try Self.pp("#if !defined(__LP64__) && FOO == 3 && BAR && !defined(__i386__)\nx\n#endif", i386) == "x")
        #expect {
            try Self.pp("#if 1\nx\n")
        } throws: { ($0 as? CParseError).map { $0.line == 1 && $0.message.contains("unterminated") } ?? false }
        #expect(throws: CParseError.self) { try Self.pp("#endif") }
        #expect(throws: CParseError.self) { try Self.pp("#if 1 +\n#endif") }
    }

    // MARK: Includes

    @Test func includesGuardsOnceAndNext() throws {
        let dir = try Self.tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let inc1 = dir.appendingPathComponent("inc1"), inc2 = dir.appendingPathComponent("inc2")
        try Self.write("#ifndef A_H\n#define A_H\nint a;\n#endif\n", inc1, "a.h")
        try Self.write("#pragma once\nint b;\n", inc1, "b.h")
        try Self.write("#include \"c2.h\"\nint c;\n", inc1, "sub/c.h")   // relative to sub/
        try Self.write("int c2;\n", inc1, "sub/c2.h")
        try Self.write("int first_n;\n#include_next <n.h>\n", inc1, "n.h")
        try Self.write("int second_n;\n", inc2, "n.h")
        let opts = PreprocessorOptions(includePaths: [inc1.path, inc2.path])
        let src = """
        #include <a.h>
        #include "a.h"
        #include <b.h>
        #import <b.h>
        #include <sub/c.h>
        #define HDR <n.h>
        #include HDR
        #if __has_include(<a.h>) && !__has_include("nope.h") && __has_include(<stdbool.h>)
        int has;
        #endif
        #include <stdbool.h>
        bool flag = true;
        """
        let out = try Preprocessor.run(src, options: opts)
        #expect(out.text == "int a ; int b ; int c2 ; int c ; int first_n ; int second_n ; int has ; _Bool flag = 1 ;")
        #expect(out.includedFiles.filter { $0.hasSuffix("/a.h") }.count == 1)
        // Missing includes: a warning by default, an error on request.
        let missing = try Preprocessor.run("#include <no_such_header.h>\nint x;")
        #expect(missing.text == "int x ;" && missing.warnings.first?.contains("no_such_header.h") == true)
        #expect {
            try Preprocessor.run("\n#include <no_such_header.h>", options: PreprocessorOptions(missingIncludesAreErrors: true))
        } throws: { ($0 as? CParseError).map { $0.line == 2 && $0.message.contains("not found") } ?? false }
    }

    // MARK: Diagnostics

    @Test func errorDirectiveAndLineMapping() throws {
        #expect {
            try Self.pp("int a;\n#if 1\n  #error bad thing here\n#endif")
        } throws: { e in
            guard let e = e as? CParseError else { return false }
            return e.line == 3 && e.column == 4 && e.message == "#error bad thing here" && e.file == nil
        }
        // In an included header: the header's path, line and column.
        let dir = try Self.tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try Self.write("struct ok { int a; };\n\nstruct bad { int a; mystery_t b; };\n", dir, "bad.h")
        try Self.write("// line 1\n#error from header\n", dir, "err.h")
        let a = TypeArchive(dataModel: .lp64)
        let opts = PreprocessorOptions(includePaths: [dir.path])
        #expect {
            try a.parser(options: opts).parse("int x;\n#include <bad.h>\n")
        } throws: { e in
            guard let e = e as? CParseError else { return false }
            return e.file?.hasSuffix("/bad.h") == true && e.line == 3 && e.column == 21 && e.message.contains("mystery_t")
        }
        #expect {
            try a.parser(options: opts).parse("#include \"err.h\"")
        } throws: { e in
            guard let e = e as? CParseError else { return false }
            return e.file?.hasSuffix("/err.h") == true && e.line == 2 && e.column == 2 && "\(e)".hasSuffix("err.h:2:2: #error from header")
        }
        // #line renumbers and renames.
        #expect(try Self.pp("#line 100 \"foo.c\"\nint x = __LINE__; const char *f = __FILE__;") == #"int x = 100 ; const char * f = "foo.c" ;"#)
        #expect {
            try a.parser.parse("int ok;\n#line 40 \"gen.c\"\nstruct s { int a }; ")
        } throws: { ($0 as? CParseError).map { $0.file == "gen.c" && $0.line == 40 } ?? false }
        // Named main source.
        #expect {
            try a.parser(options: PreprocessorOptions(fileName: "main.h")).parse("\n\nstruct { nope_t x; } y;")
        } throws: { ($0 as? CParseError).map { "\($0)".hasPrefix("main.h:3:") } ?? false }
        // Macro expansions report the invocation's location.
        #expect {
            try a.parser.parse("#define BAD struct q { unknown_t m; };\nint ok;\n   BAD")
        } throws: { ($0 as? CParseError).map { $0.line == 3 && $0.column == 4 } ?? false }
    }

    // MARK: Parser tolerance

    @Test func parserAcceptsHeaderIdioms() throws {
        let a = TypeArchive(dataModel: .lp64)
        let d = try a.parser.parse("""
        #define __API __attribute__((availability(macos,introduced=10.0))) __attribute__((visibility("default")))
        #define ALIAS(x) __asm("_" #x "$DARWIN_EXTSN")
        _Static_assert(sizeof(int) == 4, "int");
        typedef __SIZE_TYPE__ my_size_t;
        typedef __builtin_va_list my_va_list;
        struct rec { unsigned a : 3, : 0; _Atomic(int) n; int *_Nullable p; char *__restrict q; _Static_assert(1, ""); };
        static __inline__ __attribute__((__always_inline__)) int helper(int x) { return x << 1; }
        extern int fancy(const char *__restrict __format, ...) __API ALIAS(fancy) __attribute__((__format__(__printf__, 1, 2)));
        void (*signal(int, void (*)(int)))(int);
        int execv(const char *path, char *const argv[__restrict]);
        enum __attribute__((enum_extensibility(open))) : unsigned char { OPT_A = 1 << 0, OPT_B = 'b' };
        struct with_offset { char c; int arr[4]; long tail[(__builtin_offsetof(struct rec, n) + 4) / 4]; };
        #pragma pack(push, 4)
        struct packed4 { char c; long l; };
        #pragma pack(pop)
        struct natural { char c; long l; };
        #pragma mark - ignored pragma
        #pragma clang diagnostic push
        """)
        let byName = Dictionary(uniqueKeysWithValues: d.types.map { ($0.name, $0) })
        #expect(byName["my_size_t"]?.body == .typedef(.int(size: 8, signed: false)))
        let rec = try #require(byName["rec"]?.layout)
        #expect(rec.members.map(\.name).contains("n") && rec.members.first { $0.name == "n" }?.offset == 4)
        #expect(d.functions.map(\.name) == ["helper", "fancy", "signal", "execv"])
        #expect(d.functions[1].variadic)
        guard case .pointer(.function(let handler)) = d.functions[2].returnType else { Issue.record("signal"); return }
        #expect(handler.parameters.count == 1)
        #expect(d.functions[3].parameters[1].type == .pointer(.qualified(.pointer(.char), .const)))
        #expect(byName["with_offset"]?.layout?.members.last?.type == .array(.int(size: 8, signed: true), count: 2))
        #expect(byName["packed4"]?.layout?.size == 12 && byName["packed4"]?.layout?.members[1].offset == 4)
        #expect(byName["natural"]?.layout?.size == 16)
    }

    // MARK: const / volatile

    @Test func qualifiersParsePrintAndPersist() throws {
        let a = TypeArchive(dataModel: .lp64)
        try a.define(cSource: """
        struct point { int x; int y; };
        typedef const struct point *cpoint_t;
        struct regs { volatile unsigned status; const int id; char *const name; const volatile unsigned char *const volatile port; };
        """)
        let regs = try #require(a.definition(named: "regs")?.layout)
        #expect(regs.members[0].type == .qualified(.int(size: 4, signed: false), .volatile))
        #expect(regs.members[1].type == .qualified(.int(size: 4, signed: true), .const))
        #expect(regs.members[2].type == .qualified(.pointer(.char), .const))
        #expect(regs.members[3].type == .qualified(.pointer(.qualified(.int(size: 1, signed: false), [.const, .volatile])), [.const, .volatile]))
        #expect(regs.size == 24)  // qualifiers do not change layout
        #expect(a.definition(named: "cpoint_t")?.body == .typedef(.pointer(.qualified(.named("point"), .const))))
        // Printing.
        #expect(a.describe(regs.members[2].type) == "char *const")
        #expect(a.describe(regs.members[3].type) == "const volatile uint8_t *const volatile")
        #expect(CRender.declaration(try a.parseType("const char *const *"), name: "argv", resolver: a) == "const char *const *argv")
        #expect(CRender.declaration(try a.parseType("int (*const)(const void *)"), name: "cb", resolver: a) == "int (*const cb)(const void *)")
        #expect(CRender.declaration(try a.parseType("const int[4]"), name: "t", resolver: a) == "const int t[4]")
        let proto = try a.parsePrototype("const char *strchr(const char *s, int c)")
        #expect(CRender.prototype(proto, name: "strchr", resolver: a) == "const char *strchr(const char *s, int c)")
        let c = try #require(a.cDeclaration(of: "regs"))
        #expect(c.contains("volatile unsigned int status;") && c.contains("char *const name;"), "\(c)")
        // The printed C parses back to the same types.
        let back = try CParser(resolver: a).parse(c).types.first { $0.name == "regs" }
        #expect(back?.layout?.members.map(\.type) == regs.members.map(\.type))
        // Canonical form and the engine boundary.
        #expect(TypeRef.char.qualified(.const).qualified(.volatile) == .qualified(.char, [.const, .volatile]))
        #expect(TypeRef.array(.char, count: 2).qualified(.const) == .array(.qualified(.char, .const), count: 2))
        #expect(regs.members[3].type.strippingQualifiers == .pointer(.int(size: 1, signed: false)))
        #expect(try a.size(of: .qualified(.named("point"), .const)) == 8)
        #expect(regs.members[2].type.isPointer)
    }

    @Test func qualifiersRoundTripThroughArchiveRows() throws {
        let a = TypeArchive(dataModel: .lp64)
        try a.define(cSource: "struct dev { const volatile int reg; const char *name; };")
        try a.setSignature(a.parsePrototype("int dev_open(const struct dev *d, const char *const path)"), at: 0x1000)
        try a.setGlobalType(try a.parseType("const struct dev"), at: 0x2000)
        try a.setLocalType(try a.parseType("volatile int *"), function: 0x1000, variable: "local_8")
        let rows = a.rows()
        let b = TypeArchive(dataModel: .lp64)
        b.restore(rows: rows)
        #expect(b.definition(named: "dev") == a.definition(named: "dev"))
        #expect(b.signature(at: 0x1000) == a.signature(at: 0x1000))
        #expect(b.signature(at: 0x1000)?.parameters[1].type == .qualified(.pointer(.qualified(.char, .const)), .const))
        #expect(b.globalType(at: 0x2000)?.type == .qualified(.named("dev"), .const))
        #expect(b.localTypes(function: 0x1000)["local_8"] == .pointer(.qualified(.int(size: 4, signed: true), .volatile)))
        // Archives written before qualifiers existed decode unchanged (no qualifiers).
        var old = TypeArchiveRows()
        old.types = [("legacy", #"{"body":{"structure":{"_0":{"alignment":8,"members":[{"name":"s","offset":0,"type":{"pointer":{"_0":{"char":{}}}}}],"packed":false,"size":8}}},"name":"legacy","origin":"user"}"#)]
        old.signatures = [(0x3000, #"{"parameters":[{"name":"s","type":{"pointer":{"_0":{"char":{}}}}}],"returnType":{"named":{"_0":"size_t"}},"variadic":false}"#)]
        let c = TypeArchive(dataModel: .lp64)
        c.restore(rows: old)
        #expect(c.definition(named: "legacy")?.layout?.members.first?.type == .pointer(.char))
        #expect(c.signature(at: 0x3000)?.parameters.first?.type == .pointer(.char))
        // Rows written by the current encoder for an old-style type are unchanged in shape.
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        #expect(String(decoding: try enc.encode(TypeRef.pointer(.char)), as: UTF8.self) == #"{"pointer":{"_0":{"char":{}}}}"#)
    }

    // MARK: Real SDK headers

    static func sdkOptions() throws -> PreprocessorOptions {
        guard DarwinSDK.path() != nil else { try Test.cancel("no macOS SDK (xcrun --show-sdk-path failed)") }
        return PreprocessorOptions(target: .arm64, useSDK: true, missingIncludesAreErrors: true)
    }

    @Test(arguments: ["stdio.h", "sys/stat.h", "pthread.h", "mach/mach.h"])
    func parsesDarwinSDKHeader(_ header: String) throws {
        let opts = try Self.sdkOptions()
        let a = TypeArchive(dataModel: .lp64)
        let d = try a.parser(options: opts).parse("#include <\(header)>\n")
        let types = Dictionary(d.types.map { ($0.name, $0) }, uniquingKeysWith: { _, b in b })
        let functions = Set(d.functions.compactMap(\.name))
        let scope = ParsedTypes(base: a, types: types)
        switch header {
        case "stdio.h":
            #expect(try scope.size(of: .named("__sFILE")) == 152)
            #expect(types["FILE"] != nil && types["fpos_t"] != nil)
            #expect(functions.isSuperset(of: ["fopen", "printf", "fread", "snprintf", "getc"]))
            let fopen = try #require(d.functions.first { $0.name == "fopen" })
            #expect(CRender.prototype(fopen, name: "fopen", resolver: scope).hasPrefix("FILE *fopen(const char *"))
        case "sys/stat.h":
            #expect(try scope.size(of: .named("stat")) == 144)
            let st = try #require(types["stat"]?.layout)
            #expect(st.members.first { $0.name == "st_size" }?.offset == 96)
            #expect(functions.isSuperset(of: ["stat", "fstat", "lstat", "chmod", "mkdir"]))
        case "pthread.h":
            #expect(try scope.size(of: .named("pthread_mutex_t")) == 64)
            #expect(try scope.size(of: .named("pthread_attr_t")) == 64)
            #expect(functions.isSuperset(of: ["pthread_create", "pthread_join", "pthread_mutex_lock"]))
            let create = try #require(d.functions.first { $0.name == "pthread_create" })
            #expect(create.parameters.count == 4)
        default:
            #expect(try scope.size(of: .named("mach_msg_header_t")) == 24)
            #expect(try scope.size(of: .named("mach_msg_port_descriptor_t")) == 12)
            #expect(functions.isSuperset(of: ["mach_msg", "task_info", "vm_allocate", "mach_port_allocate"]))
        }
        #expect(d.types.count > 20)
    }

    /// A resolver over parsed types (falling back to the archive and builtins).
    struct ParsedTypes: TypeResolver {
        let base: TypeArchive
        let types: [String: TypeDefinition]
        var dataModel: DataModel { base.dataModel }
        func definition(named name: String) -> TypeDefinition? { types[name] ?? base.definition(named: name) }
    }

    @Test func sdkHeadersThroughTheArchive() throws {
        var opts = try Self.sdkOptions()
        opts.missingIncludesAreErrors = false
        let a = TypeArchive(dataModel: .lp64)
        let r = try a.define(cSource: "#include <sys/stat.h>\n#include <stdio.h>\n", applyPrototypes: false, preprocessor: opts)
        #expect(r.defined.contains("stat") || r.replaced.contains("stat"))
        #expect(try a.size(of: .named("stat")) == 144)
        #expect(r.unmatchedPrototypes.contains("fopen"))
    }
}
