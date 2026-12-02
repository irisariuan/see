import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools
@testable import SeeTypes
@testable import SeeUI

/// C++ class recovery: Itanium RTTI and vtables from binaries clang builds at test time (a
/// linked Mach-O, the same stripped, and an ELF relocatable object), MSVC RTTI from a PE built
/// byte by byte (no lld-link here), and both demanglers.
@Suite(.serialized) struct CXXTests {
    static let source = """
    namespace ns {
    struct Base { virtual ~Base(); virtual int f(int); virtual int g() = 0; int x = 1; };
    struct Other { virtual void h(); long y = 2; };
    struct Derived : Base { ~Derived() override; int g() override; virtual void k(); };
    struct Multi : Derived, Other { int g() override; void h() override; };
    struct VBase { virtual void v(); int z = 3; };
    struct Left : virtual VBase { virtual void l(); };
    struct Right : virtual VBase { virtual void r(); };
    struct Diamond : Left, Right { void v() override; };
    template <typename T> struct Box : Base { int g() override; };
    template <typename T> int Box<T>::g() { return sizeof(T); }
    Base::~Base() {}
    int Base::f(int a) { return a + x + g(); }
    void Other::h() { y++; }
    Derived::~Derived() {}
    int Derived::g() { return 7; }
    void Derived::k() { x = 9; }
    int Multi::g() { return 8; }
    void Multi::h() { y += 3; }
    void VBase::v() { z++; }
    void Left::l() {}
    void Right::r() {}
    void Diamond::v() { z += 2; }
    template struct Box<double>;
    }
    extern "C" int callG(ns::Base *b) { return b->g() + b->f(2); }
    int main(int argc, char **) {
        ns::Base *objs[] = { new ns::Derived, new ns::Multi, new ns::Box<double> };
        ns::Diamond *d = new ns::Diamond;
        d->v();
        int s = 0;
        for (auto *o : objs) s += callG(o);
        return s + argc;
    }
    """

    static func compile(_ args: [String], output: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-cxx-tests-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let src = dir.appendingPathComponent("fixture.cpp")
        try source.write(to: src, atomically: true, encoding: .utf8)
        let out = dir.appendingPathComponent(output)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang++", "-std=c++17", "-O1", "-fno-inline"] + args + [src.path, "-o", out.path]
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.engine("clang++ failed: \(args)") }
        return out
    }

    static func run(_ tool: String, _ args: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = [tool] + args
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.engine("\(tool) failed") }
    }

    static let clangAvailable: Bool = (try? compile(["-c"], output: "probe.o")) != nil

    static func checkHierarchy(_ m: CXXMetadata, file: String) {
        let names = Set(m.classes.map(\.name))
        for n in ["ns::Base", "ns::Other", "ns::Derived", "ns::Multi", "ns::VBase", "ns::Left", "ns::Right", "ns::Diamond", "ns::Box<double>"] {
            #expect(names.contains(n), "\(file): missing \(n) in \(names.sorted())")
        }
        let base = m.classNamed("ns::Base")
        #expect(base?.typeInfoKind == "__class_type_info")
        #expect(base?.primaryVTable?.slots.count == 4, "\(file): Base slots \(base?.primaryVTable?.slots.count ?? -1)")  // D1, D0, f, g
        #expect(base?.primaryVTable?.slots.contains { $0.isPure } == true)
        let derived = m.classNamed("ns::Derived")
        #expect(derived?.typeInfoKind == "__si_class_type_info")
        #expect(derived?.bases.map(\.name) == ["ns::Base"])
        #expect(derived?.primaryVTable?.slots.count == 5)
        let multi = m.classNamed("ns::Multi")
        #expect(multi?.typeInfoKind == "__vmi_class_type_info")
        #expect(multi?.bases.map(\.name) == ["ns::Derived", "ns::Other"])
        #expect(multi?.bases.last?.offset == 16)
        #expect(multi?.vtables.contains { $0.kind == .secondary && $0.subobjectOffset == 16 && $0.baseName == "ns::Other" } == true)
        let left = m.classNamed("ns::Left")
        #expect(left?.bases.first?.isVirtual == true)
        let diamond = m.classNamed("ns::Diamond")
        #expect(diamond?.bases.map(\.name) == ["ns::Left", "ns::Right"])
        #expect((diamond?.vtables.count ?? 0) >= 3)
    }

    @Test(.enabled(if: CXXTests.clangAvailable)) func machOItanium() throws {
        let url = try Self.compile([], output: "fixture-macho")
        let image = try Loader.load(url: url)
        let m = CXXMetadata.parse(image)
        #expect(m.abi == .itanium)
        Self.checkHierarchy(m, file: "mach-o")
        // Methods by symbol and structors.
        let derived = m.classNamed("ns::Derived")!
        #expect(derived.structors.contains { $0.structorKind == "D0" })
        #expect(derived.methods.contains { $0.name == "ns::Derived::k()" && $0.vtableIndex == 4 })
    }

    @Test(.enabled(if: CXXTests.clangAvailable)) func machOStripped() throws {
        let url = try Self.compile([], output: "fixture-stripped")
        try Self.run("strip", [url.path])
        let image = try Loader.load(url: url)
        let m = CXXMetadata.parse(image)
        Self.checkHierarchy(m, file: "stripped")
    }

    @Test(.enabled(if: CXXTests.clangAvailable)) func elfObject() throws {
        let url = try Self.compile(["-c", "-target", "x86_64-unknown-linux-gnu", "-fPIC"], output: "fixture-elf.o")
        let image = try Loader.load(url: url)
        #expect(image.format == .elf)
        let m = CXXMetadata.parse(image)
        Self.checkHierarchy(m, file: "elf")
    }

    // MARK: Analysis, decompiler, tools

    @Test(.enabled(if: CXXTests.clangAvailable)) func analysisDecompilerAndTools() async throws {
        let url = try Self.compile([], output: "fixture-tools")
        try Self.run("strip", [url.path])
        let image = try Loader.load(url: url)
        let p = Program(id: "cxx", image: image, url: url)
        Analyzer(program: p).run()
        // Stripped: virtual functions named by class and slot, vtables and typeinfo named.
        let base = try #require(CXXMetadata.of(image).classNamed("ns::Base"))
        let f = try #require(base.primaryVTable?.slots.first { $0.index == 2 }?.target)
        #expect(p.name(at: f) == "ns::Base::vfunc_2")
        #expect(p.name(at: base.typeInfo) == "typeinfo for ns::Base")
        #expect(p.name(at: base.primaryVTable!.start) == "vtable for ns::Base")
        // Types and the decompiler: `this` is typed and the pure virtual g() reads by name.
        let archive = TypeArchive.forProgram(p)
        #expect(archive.definition(named: "ns::Base")?.layout?.members.first?.name == "vptr")
        #expect(archive.definition(named: "ns::Base_vtbl")?.layout?.members.map(\.name).contains("g") == true)
        let d = Decompiler(program: p)
        let out = try d.decompile(f)
        #expect(out.text.contains("ns::Base *"), "\(out.text)")
        #expect(out.text.contains("->vptr->g)"), "\(out.text)")

        // Navigator tree: roots are classes without local bases; derived classes nest.
        let tree = CXXNavigator.tree(CXXMetadata.of(image), query: "", name: { p.name(at: $0) })
        let baseNode = try #require(tree.roots.first { $0.row.title == "ns::Base" })
        #expect(baseNode.children.contains { $0.row.title == "ns::Derived" })
        #expect(baseNode.children.contains { $0.row.title == "vtable" && $0.children.count == 4 })
        #expect(!tree.roots.contains { $0.row.title == "ns::Multi" })
        #expect(CXXNavigator.tree(CXXMetadata.of(image), query: "multi", name: { _ in nil }).roots.map(\.row.title) == ["ns::Multi"])

        // Tools through the registry.
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await reg.call("open_binary", arguments: ["path": .string(url.path), "wait_seconds": 60])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let list = try await reg.call("cpp_classes", arguments: ["binary_id": .string(id), "base": "ns::Base"])
        let names = try #require(list.structured["classes"]?.arrayValue).compactMap { $0["name"]?.stringValue }
        #expect(Set(names) == ["ns::Derived", "ns::Box<double>"])
        let cls = try await reg.call("cpp_class", arguments: ["binary_id": .string(id), "name": "ns::Multi"])
        #expect(cls.structured["vtables"]?.arrayValue?.count == 2)
        #expect(cls.structured["bases"]?.arrayValue?.last?["offset"]?.intValue == 16)
        let at = try await reg.call("cpp_vtable_at", arguments: ["binary_id": .string(id), "address": .string(f.hex)])
        #expect(at.structured["roles"]?.arrayValue?.contains { $0["class"]?.stringValue == "ns::Base" && $0["kind"]?.stringValue == "virtual_function" } == true)
        #expect(at.summary.contains("slot 2"))
    }

    // MARK: Demangling

    @Test func itaniumNames() {
        #expect(CXXNames.demangleItaniumType("N2ns3BoxIdEE") == "ns::Box<double>")
        #expect(CXXNames.demangleItaniumType("St9exception") == "std::exception")
        #expect(CXXNames.itaniumStructorKind("__ZN2ns7DerivedD0Ev") == "D0")
        #expect(CXXNames.itaniumStructorKind("_ZN3FooC2ERKS_") == "C2")
        #expect(CXXNames.itaniumStructorKind("_ZN3FooC1B5cxx11Ev") == "C1")
        #expect(CXXNames.itaniumStructorKind("_ZN3Foo3barEv") == nil)
        let parts = CXXNames.split("ns::Box<std::pair<int, int>>::operator()(int) const")
        #expect(parts?.owner == "ns::Box<std::pair<int, int>>")
        #expect(parts?.member == "operator()")
        #expect(parts?.signature == "(int) const")
        #expect(CXXNames.split("(anonymous namespace)::Foo::bar()")?.owner == "(anonymous namespace)::Foo")
        #expect(CXXNames.split("ns::Foo::operator<(ns::Foo const&)")?.member == "operator<")
        #expect(CXXNames.fieldName("operator==") == "operator_eq")
        #expect(CXXNames.fieldName("~Widget") == "dtor_Widget")
    }

    @Test func msvcNames() {
        #expect(MSVCDemangler.demangle("?bar@Foo@@QEAAHH@Z") == "public: int __cdecl Foo::bar(int)")
        #expect(MSVCDemangler.shortName("?bar@Foo@@QEAAHH@Z") == "Foo::bar(int)")
        #expect(MSVCDemangler.shortName("?baz@Foo@@QEBAXXZ") == "Foo::baz(void) const")
        #expect(MSVCDemangler.shortName("??0Foo@ns@@QEAA@XZ") == "ns::Foo::Foo(void)")
        #expect(MSVCDemangler.demangle("??1Foo@@UEAA@XZ") == "public: virtual __cdecl Foo::~Foo(void)")
        #expect(MSVCDemangler.shortName("??_7C@ns@@6B@") == "ns::C::`vftable'")
        #expect(MSVCDemangler.shortName("??_7C@ns@@6BX@@@") == "ns::C::`vftable'{for `X'}")
        #expect(MSVCDemangler.shortName("??_R4C@ns@@6B@") == "ns::C::`RTTI Complete Object Locator'")
        #expect(MSVCDemangler.shortName("??_GFoo@@UEAAPEAXI@Z") == "Foo::`scalar deleting destructor'(unsigned int)")
        #expect(MSVCDemangler.shortName("??8Foo@@QEBA_NAEBV0@@Z") == "Foo::operator==(class Foo const &) const")
        #expect(MSVCDemangler.demangle("?f@@YAXPEBDAEAH@Z") == "void __cdecl f(char const *,int &)")
        #expect(MSVCDemangler.shortName("?g@@YAXPEAUS@@0@Z") == "g(struct S *,struct S *)")
        #expect(MSVCDemangler.shortName("?h@@YAXP6AHH@Z@Z") == "h(int (__cdecl *)(int))")
        #expect(MSVCDemangler.typeDescriptorName(".?AVWidget@ns@@") == "ns::Widget")
        #expect(MSVCDemangler.typeDescriptorName(".?AV?$vector@HV?$allocator@H@std@@@std@@") == "std::vector<int,class std::allocator<int> >")
        #expect(MSVCDemangler.typeDescriptorName(".?AU?$Box@$0BA@@@") == "Box<16>")
        #expect(MSVCDemangler.typeDescriptorName(".?AVFoo@?A0x1234abcd@@") == "`anonymous namespace'::Foo")
        #expect(MSVCDemangler.demangle("?x@@3HA") == "int x")
        #expect(MSVCDemangler.demangle("not mangled") == nil)
        #expect(Demangler.displayName("?bar@Foo@@QEAAHH@Z") == "Foo::bar(int)")
    }

    // MARK: MSVC RTTI (PE built byte by byte)

    /// x64 PE with classes `A`, `ns::B : A`, `X` and `ns::C : ns::B, X`: Type Descriptors, Base
    /// Class Descriptors/Arrays, Class Hierarchy Descriptors, Complete Object Locators and
    /// vftables laid out the way MSVC emits them (image-relative references, COL self RVA).
    static func msvcPE() -> [UInt8] {
        let base = PETests.base64
        var text = PETests.Bytes(0x100)
        for o in stride(from: 0, to: 0x100, by: 0x10) { text.u8(o, 0xc3) }  // ret
        var rd = PETests.Bytes(0x1000)
        var cur = 0
        func alloc(_ n: Int, align: Int = 8) -> Int { cur = (cur + align - 1) & ~(align - 1); defer { cur += n }; return cur }
        func rva(_ off: Int) -> UInt32 { UInt32(0x2000 + off) }
        func td(_ name: String) -> Int { let o = alloc(16 + name.utf8.count + 1); rd.str(o + 16, name); return o }
        func hierarchy(_ attrs: UInt32, _ entries: [(td: Int, contained: UInt32, mdisp: UInt32)]) -> Int {
            let chd = alloc(16, align: 4)
            let bcds = entries.map { e -> Int in
                let o = alloc(28, align: 4)
                rd.u32(o, rva(e.td)); rd.u32(o + 4, e.contained); rd.u32(o + 8, e.mdisp); rd.u32(o + 12, 0xffff_ffff)
                rd.u32(o + 20, 0x40); rd.u32(o + 24, rva(chd))
                return o
            }
            let bca = alloc(4 * bcds.count, align: 4)
            for (k, b) in bcds.enumerated() { rd.u32(bca + 4 * k, rva(b)) }
            rd.u32(chd + 4, attrs); rd.u32(chd + 8, UInt32(bcds.count)); rd.u32(chd + 12, rva(bca))
            return chd
        }
        func vftable(td: Int, chd: Int, offset: UInt32, _ fns: [Int]) {
            let col = alloc(24, align: 4)
            rd.u32(col, 1); rd.u32(col + 4, offset); rd.u32(col + 12, rva(td)); rd.u32(col + 16, rva(chd)); rd.u32(col + 20, rva(col))
            let v = alloc(8 + 8 * fns.count)
            rd.u64(v, base + UInt64(rva(col)))
            for (k, f) in fns.enumerated() { rd.u64(v + 8 + 8 * k, base + 0x1000 + UInt64(f)) }
        }
        let tdA = td(".?AVA@@"), tdB = td(".?AVB@ns@@"), tdX = td(".?AVX@@"), tdC = td(".?AVC@ns@@")
        let chdA = hierarchy(0, [(tdA, 0, 0)])
        let chdB = hierarchy(0, [(tdB, 1, 0), (tdA, 0, 0)])
        let chdX = hierarchy(0, [(tdX, 0, 0)])
        let chdC = hierarchy(1, [(tdC, 3, 0), (tdB, 1, 0), (tdA, 0, 0), (tdX, 0, 16)])
        vftable(td: tdA, chd: chdA, offset: 0, [0x00, 0x10])
        vftable(td: tdB, chd: chdB, offset: 0, [0x00, 0x20])
        vftable(td: tdX, chd: chdX, offset: 0, [0x30])
        vftable(td: tdC, chd: chdC, offset: 0, [0x00, 0x40, 0x50])
        vftable(td: tdC, chd: chdC, offset: 16, [0x60])
        return PETests.makePE(machine: 0x8664, is64: true, base: base, characteristics: 0x22, subsystem: 3, entry: 0x1000,
                              sections: [PETests.Sec(name: ".text", rva: 0x1000, vsize: 0x100, chars: PETests.codeChars, data: text),
                                         PETests.Sec(name: ".rdata", rva: 0x2000, vsize: 0x1000, chars: PETests.rdataChars, data: rd)],
                              dirs: [:])
    }

    @Test func msvcRTTI() throws {
        let url = try PETests.write(Self.msvcPE(), "cxx")
        defer { try? FileManager.default.removeItem(at: url) }
        let image = try Loader.load(url: url)
        let m = CXXMetadata.parse(image)
        #expect(m.abi == .msvc)
        #expect(Set(m.classes.map(\.name)) == ["A", "ns::B", "X", "ns::C"])
        let c = try #require(m.classNamed("ns::C"))
        #expect(c.mangledName == ".?AVC@ns@@")
        #expect(c.bases.map(\.name) == ["ns::B", "X"])
        #expect(c.bases.last?.offset == 16)
        #expect(c.flags == 1)
        #expect(c.vtables.count == 2)
        #expect(c.primaryVTable?.slots.map(\.target) == [0x1000, 0x1040, 0x1050].map { PETests.base64 + $0 })
        let sec = try #require(c.vtables.first { $0.kind == .secondary })
        #expect(sec.subobjectOffset == 16 && sec.baseName == "X" && sec.slots.count == 1)
        #expect(m.classNamed("ns::B")?.bases.map(\.name) == ["A"])

        let p = Program(id: "msvc", image: image, url: url)
        Analyzer(program: p).run()
        #expect(p.name(at: PETests.base64 + 0x1040) == "ns::C::vfunc_1")
        #expect(p.name(at: PETests.base64 + 0x1010) == "A::vfunc_1")
        #expect(p.name(at: PETests.base64 + 0x1060) == "ns::C::vfunc_16_0")
        #expect(p.name(at: c.primaryVTable!.addressPoint) == "ns::C::`vftable'")
        #expect(p.name(at: c.primaryVTable!.completeObjectLocator!) == "ns::C::`RTTI Complete Object Locator'")
        let archive = TypeArchive.forProgram(p)
        #expect(archive.definition(named: "ns::C")?.layout?.members.map(\.name) == ["vptr", "vptr_16"])
        #expect(archive.cxxAutomaticTypes().thisTypes[PETests.base64 + 0x1040] == .pointer(.named("ns::C")))
    }
}

