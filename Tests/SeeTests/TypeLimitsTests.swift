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

    // MARK: Objective-C

    @Test func parsesObjectiveCInterfaces() throws {
        let a = TypeArchive(dataModel: .lp64)
        var opts = a.preprocessorOptions
        opts.language = .objectiveC
        let d = try a.parser(options: opts).parse("""
        #ifdef __OBJC__
        @class NSString;
        @protocol Shape <NSObject>
        - (double)area;
        @optional
        - (void)scaleBy:(double)factor;
        @end
        @interface Base { Class isa; }
        + (instancetype)new;
        @end
        @interface Circle : Base <Shape> {
        @private
            double _radius;
            int _flags;
        }
        @property (nonatomic, readonly) double radius;
        @property (nonatomic, copy, nullable) NSString *name;
        @property (getter=isVisible) BOOL visible;
        - (instancetype)initWithRadius:(double)r center:(id<Shape>)c;
        - (void)log:(NSString *)fmt, ...;
        + (Circle *)unit;
        @end
        @interface Circle (Drawing)
        - (void)drawInContext:(void *)ctx;
        @end
        @implementation Circle
        - (double)area { return 3.14 * _radius * _radius; }
        @end
        #endif
        """)
        let circle = try #require(d.types.first { $0.name == "Circle" }?.layout)
        #expect(circle.members.map(\.name) == ["super", "_radius", "_flags"], "\(circle)")
        #expect(circle.members[1].offset == 8 && circle.size == 24)
        let names = Set(d.functions.compactMap(\.name))
        for n in ["-[Circle initWithRadius:center:]", "-[Circle log:]", "+[Circle unit]", "-[Circle radius]", "-[Circle name]",
                  "-[Circle setName:]", "-[Circle isVisible]", "-[Circle setVisible:]", "-[Circle drawInContext:]", "+[Base new]"] {
            #expect(names.contains(n), "missing \(n): \(names.sorted())")
        }
        #expect(!names.contains("-[Circle setRadius:]"))  // readonly
        let initM = try #require(d.functions.first { $0.name == "-[Circle initWithRadius:center:]" })
        #expect(initM.returnType == .pointer(.named("Circle")))
        #expect(initM.parameters.map(\.name) == ["self", "_cmd", "r", "c"])
        #expect(initM.parameters[0].type == .pointer(.named("Circle")) && initM.parameters[2].type == .float(size: 8))
        #expect(d.functions.first { $0.name == "-[Circle log:]" }?.variadic == true)
        let proto = try #require(d.objcInterfaces.first { $0.isProtocol })
        #expect(proto.name == "Shape" && proto.methods.count == 2)
        #expect(d.objcInterfaces.contains { $0.category == "Drawing" })
    }

    // MARK: C++

    @Test func parsesCXXClassesInheritanceAndVtables() throws {
        let a = TypeArchive(dataModel: .lp64)
        var opts = a.preprocessorOptions
        opts.language = .cplusplus
        let d = try a.parser(options: opts).parse("""
        namespace gfx {
        struct Point { int x, y; };
        class Shape {
        public:
            Shape();
            virtual ~Shape();
            virtual double area() const = 0;
            virtual void move(const Point &by);
            static int count();
        protected:
            Point origin;
        };
        class Named { public: virtual const char *name() const { return "n"; } private: char tag[4]; };
        class Circle : public Shape, public Named {
        public:
            explicit Circle(double r = 1.0) : radius(r) {}
            double area() const override;
            void move(const Point &by) override;
            void grow(double f, int times = 2);
            typedef double scalar;
        private:
            scalar radius;
        };
        }
        template <typename T, int N = 4>
        struct Buffer { T items[N]; int used; T *first() { return items; } };
        struct Holder { Buffer<short> small; Buffer<gfx::Point, 2> pts; };
        double gfx::Circle::area() const { return radius; }
        """)
        let byName = Dictionary(uniqueKeysWithValues: d.types.map { ($0.name, $0) })
        let shape = try #require(byName["gfx::Shape"]?.layout)
        #expect(shape.members.map(\.name) == ["_vptr", "origin"] && shape.size == 16, "\(shape)")
        let vtbl = try #require(byName["gfx::Shape_vtbl"]?.layout)
        #expect(vtbl.members.map(\.name) == ["_Shape", "_Shape_deleting", "area", "move"], "\(vtbl.members.map(\.name))")
        let circle = try #require(byName["gfx::Circle"]?.layout)
        #expect(circle.members.map(\.name) == ["super_gfx__Shape", "super_gfx__Named", "radius"], "\(circle)")
        #expect(circle.members.map(\.offset) == [0, 16, 32] && circle.size == 40, "\(circle)")
        // Circle's vtable extends the primary base's, with overrides retyped to Circle.
        let cv = try #require(byName["gfx::Circle_vtbl"]?.layout)
        #expect(cv.members.map(\.name) == ["_Shape", "_Shape_deleting", "area", "move"])
        if case .pointer(.function(let f)) = cv.members[2].type {
            #expect(f.parameters.first?.type == .pointer(TypeRef.named("gfx::Circle").qualified(.const)))
        } else { Issue.record("area slot is not a function pointer") }
        let fnames = Set(d.functions.compactMap(\.name))
        for n in ["gfx::Shape::Shape", "gfx::Shape::~Shape", "gfx::Shape::count", "gfx::Circle::grow", "gfx::Circle::Circle", "gfx::Named::name"] {
            #expect(fnames.contains(n), "missing \(n): \(fnames.sorted())")
        }
        let grow = try #require(d.functions.first { $0.name == "gfx::Circle::grow" })
        #expect(grow.parameters.map(\.name) == ["this", "f", "times"])
        #expect(d.functions.first { $0.name == "gfx::Shape::count" }?.parameters.isEmpty == true)
        #expect(d.functions.filter { $0.name == "gfx::Circle::area" }.count == 1)  // out-of-line definition does not duplicate
        #expect(byName["gfx::Circle::scalar"] != nil)
        // Templates instantiated on use.
        let small = try #require(byName["Buffer<short, 4>"]?.layout)
        #expect(small.size == 12 && small.members.map(\.name) == ["items", "used"])
        let pts = try #require(byName["Buffer<gfx::Point, 2>"]?.layout)
        #expect(pts.size == 20)
        #expect(byName["Holder"]?.layout?.size == 32)
        #expect(d.cxxClasses.first { $0.name == "gfx::Circle" }?.bases == ["gfx::Shape", "gfx::Named"])
    }

    @Test func cxxIsDetectedWithoutTheOption() throws {
        let a = TypeArchive(dataModel: .lp64)
        let d = try a.parser.parse("namespace n { class A { int v; public: int get() const; }; }")
        #expect(d.types.contains { $0.name == "n::A" })
        #expect(d.functions.first?.name == "n::A::get")
        // Plain C keeps `class` as an ordinary identifier.
        let c = try a.parser.parse("struct s { int class; };")
        #expect(c.types.first?.layout?.members.first?.name == "class")
    }

    // MARK: Variables keyed by storage

    @Test func variableTypesSurviveRenamesThroughStorage() throws {
        let (p, sym) = try TypeTests.symbols()
        let d = Decompiler(program: p)
        let a = TypeArchive.forProgram(p)
        let f = sym["measure"]!
        let before = try d.decompile(f)
        let locals = before.lines.flatMap(\.tokens).filter { $0.kind == .variable }.map(\.baseName)
        let v = try #require(locals.first, "no local in \(before.text)")
        try a.setLocalType(.pointer(.named("FILE")), function: f, variable: v)
        let typed = try d.decompile(f).text
        #expect(typed.contains("FILE *") && !before.text.contains("FILE *"), "\(typed)")
        let key = try #require(a.localStorage(function: f, variable: v), "storage not learned")
        // Pretend a code change renamed the variable: the stored name no longer exists.
        a.state.withLock { s in
            let t = s.locals[f]?.removeValue(forKey: v)
            s.locals[f]?["renamedAway"] = t
            let k = s.localStorage[f]?.removeValue(forKey: v)
            s.localStorage[f]?["renamedAway"] = k
            s.revision += 1
        }
        DecompilerTypeHooks.typesChanged(p, addresses: [f])
        let again = try d.decompile(f).text
        #expect(again.contains("FILE *"), "\(again)")
        #expect(a.lastSyncIssues.contains { $0.contains("is now \(v)") && $0.contains(key.description) }, "\(a.lastSyncIssues)")
    }

    // MARK: Retyping to another size

    @Test func registerVariablesCanChangeSize() throws {
        let (p, sym) = try TypeTests.symbols()
        let d = Decompiler(program: p)
        let a = TypeArchive.forProgram(p)
        // Narrow: an 8-byte register variable as a 4-byte int.
        let m = sym["measure"]!
        let before = try d.decompile(m).text
        let v = try #require(try d.decompile(m).lines.flatMap(\.tokens).first { $0.kind == .variable }?.baseName)
        try a.setLocalType(.int(size: 4, signed: true), function: m, variable: v)
        let narrowed = try d.decompile(m).text
        #expect(narrowed.contains("int32_t \(v);") && a.lastSyncIssues.isEmpty, "\(narrowed) \(a.lastSyncIssues)")
        // Widen: a 4-byte float register variable as a double.
        let f = sym["fill_rec"]!
        let fv = try #require(try d.decompile(f).lines.flatMap(\.tokens).first { $0.kind == .variable }?.baseName)
        try a.setLocalType(.float(size: 8), function: f, variable: fv)
        let widened = try d.decompile(f).text
        #expect(widened.contains("double \(fv)") && a.lastSyncIssues.isEmpty, "\(widened) \(a.lastSyncIssues)")
        // Undo puts the decompiler's own variable back.
        p.undo(); p.undo()
        #expect(try d.decompile(m).text == before)
    }

    // MARK: Struct recovery through memory and callers

    static let recoverySource = """
    #include <stdlib.h>
    struct ctx { int a; int pad; long b; int c; };
    struct ctx *g_ctx;
    __attribute__((noinline)) void set_ctx(struct ctx *p) { p->a = 1; g_ctx = p; }
    __attribute__((noinline)) long use_ctx(void) { return g_ctx->b + g_ctx->c; }
    __attribute__((noinline)) int peek(struct ctx *p) { return p->a; }
    __attribute__((noinline)) int caller(struct ctx *q) { q->c = 7; return peek(q) + (int)q->b; }
    int main(int argc, char **argv) { struct ctx *c = malloc(sizeof *c); set_ctx(c); caller(c); return (int)use_ctx(); }
    """

    static func compile(_ source: String) throws -> Program {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-tl-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let c = dir.appendingPathComponent("r.c"), bin = dir.appendingPathComponent("r")
        try source.write(to: c, atomically: true, encoding: .utf8)
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        proc.arguments = ["clang", "-O1", "-arch", "arm64", "-o", bin.path, c.path]
        proc.standardError = FileHandle.nullDevice
        try proc.run(); proc.waitUntilExit()
        guard proc.terminationStatus == 0 else { try Test.cancel("xcrun clang is unavailable") }
        return try TypeTests.program(bin)
    }

    @Test func structRecoveryFollowsGlobalsAndCallers() throws {
        let p = try Self.compile(Self.recoverySource)
        let a = TypeArchive.forProgram(p)
        let d = Decompiler(program: p)
        let setCtx = try #require(p.resolve("set_ctx")), peek = try #require(p.resolve("peek"))
        let viaGlobal = try StructRecovery.recover(archive: a, decompiler: d, function: setCtx, variable: "param_1")
        let offs = Set(viaGlobal.definition.layout?.members.map(\.offset) ?? [])
        #expect(offs.isSuperset(of: [0, 8, 16]), "\(viaGlobal.definition) \(viaGlobal.accesses)")
        let alone = try StructRecovery.recover(archive: a, decompiler: d, function: setCtx, variable: "param_1", followGlobals: false)
        #expect(alone.definition.layout?.members.map(\.offset) == [0])
        let viaCallers = try StructRecovery.recover(archive: a, decompiler: d, function: peek, variable: "param_1")
        let co = Set(viaCallers.definition.layout?.members.map(\.offset) ?? [])
        #expect(co.isSuperset(of: [0, 8, 16]), "\(viaCallers.definition) \(viaCallers.accesses)")
        #expect(viaCallers.accesses.contains { $0.function != peek })
    }

    // MARK: Builtin prototype discovery

    @Test func builtinPrototypesAreDiscoverable() throws {
        let (p, _) = try TypeTests.symbols()
        let a = TypeArchive.forProgram(p)
        let all = a.knownPrototypes(matching: "strlen")
        let strlen = try #require(all.first { $0.name == "strlen" })
        #expect(strlen.source == "builtin" || !strlen.source.isEmpty)
        #expect(!strlen.importAddresses.isEmpty, "the fixture imports strlen")
        let imported = a.knownPrototypes(onlyImported: true)
        #expect(imported.contains { $0.name == "printf" } && imported.allSatisfy { !$0.importAddresses.isEmpty })
        #expect(a.knownPrototypes().count > imported.count)
    }

    // MARK: Bundled Windows, Objective-C and C++ libraries

    static func bundledVariant(_ name: String, target: String) throws -> TypeLibraryFile.Variant {
        let entry = try #require(TypeLibraryCatalog.recipeEntries.first { $0.name == name }, "no library \(name)")
        let recipe = try #require(entry.recipe)
        let (lib, report) = try TypeLibraryBuilder.build(recipe)
        #expect(report.skipped.isEmpty, "\(name): \(report.skipped.prefix(5))")
        return try #require(lib.variants.first { $0.target == target })
    }

    @Test func windowsLibrariesCoverMoreDLLsAndTheCRT() throws {
        for (name, fn) in [("shell32", "ShellExecuteW"), ("ole32", "CoCreateInstance"), ("gdi32", "BitBlt"),
                           ("wininet", "InternetOpenUrlW"), ("crypt32", "BCryptEncrypt"), ("version", "VerQueryValueW"),
                           ("msvcrt", "strcpy_s")] {
            let v = try Self.bundledVariant(name, target: "x86_64")
            #expect(v.functions.contains { $0.name == fn }, "\(name) lacks \(fn)")
            #expect(v.dataModel.longSize == 4, "\(name) is not LLP64")
        }
        let crt = try Self.bundledVariant("msvcrt", target: "x86_64")
        #expect(crt.functions.contains { $0.name == "__stdio_common_vfprintf" })
        #expect(crt.constants.contains { $0.name == "_O_CREAT" && $0.value == 0x100 })
        let entry = try #require(TypeLibraryCatalog.recipeEntries.first { $0.name == "msvcrt" })
        #expect(entry.modules.map(TypeLibraryCatalog.moduleKey).contains("api-ms-win-crt-stdio-l1-1-0"))
    }

    @Test func foundationLibraryHasObjCClassesAndMethods() throws {
        let v = try Self.bundledVariant("foundation", target: "arm64")
        #expect(v.types.contains { $0.name == "NSObject" })
        #expect(v.types.contains { $0.name == "NSString" })
        #expect(v.functions.contains { $0.name == "-[NSString length]" })
        #expect(v.functions.contains { $0.name == "+[NSString stringWithFormat:]" && $0.variadic })
        #expect(v.functions.contains { $0.name == "-[NSFileManager removeItemAtPath:error:]" })
        #expect(v.functions.contains { $0.name == "NSLog" })
        #expect(v.constants.contains { $0.name == "NSUTF8StringEncoding" && $0.value == 4 })
    }

    @Test func cxxABILibraryHasRuntimeAndRTTI() throws {
        let v = try Self.bundledVariant("cxxabi", target: "arm64")
        for fn in ["__cxa_throw", "__cxa_allocate_exception", "__dynamic_cast", "_Znwm", "_ZdlPv", "__cxa_guard_acquire"] {
            #expect(v.functions.contains { $0.name == fn }, "missing \(fn)")
        }
        let names = Set(v.types.map(\.name))
        #expect(names.contains("std::type_info") && names.contains("std::exception"))
        #expect(names.contains("__cxxabiv1::__si_class_type_info"))
        #expect(names.contains { $0.hasSuffix("_vtbl") })
    }
}
