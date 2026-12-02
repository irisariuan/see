import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis

/// Objective-C / C blocks: global literals in data, stack literals built in a frame, and clang's
/// `__<function>_block_invoke[_N]` naming recovered on stripped builds. The fixture is compiled
/// with and without symbols; the unstripped build's own symbols are the expected names.
@Suite(.serialized) struct BlockTests {
    static let cSource = """
    #include <dispatch/dispatch.h>
    #include <stdio.h>
    static void (^g)(void) = ^{ puts("global"); };
    void run(void (^b)(void));
    int helper(int x) {
      run(^{ printf("a %d\\n", x); });
      run(^{ printf("b %d\\n", x + 1); run(^{ printf("nested %d\\n", x); }); });
      return x;
    }
    int main(int c, char **v) {
      g(); run(^{ puts("noncapture"); }); helper(c);
      dispatch_async(dispatch_get_main_queue(), ^{ printf("%d\\n", c); });
      return 0;
    }
    """
    static let runSource = "void run(void (^b)(void)) { b(); }\n"
    static let objcSource = """
    #import <Foundation/Foundation.h>
    void run(void (^b)(void));
    @interface Foo : NSObject @end
    @implementation Foo
    - (void)barWith:(int)x { run(^{ NSLog(@"%d", x); }); run(^{ NSLog(@"%d", x + 1); }); }
    @end
    int main(void) { [[Foo new] barWith:3]; return 0; }
    """

    /// (unstripped, stripped) pairs: C at -O0, C at -O2, Objective-C at -O1.
    static let fixtures: Result<[(full: String, stripped: String)], any Error> = Result {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-blocks-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let c = dir.appendingPathComponent("b.c"), r = dir.appendingPathComponent("r.c"), m = dir.appendingPathComponent("o.m")
        try cSource.write(to: c, atomically: true, encoding: .utf8)
        try runSource.write(to: r, atomically: true, encoding: .utf8)
        try objcSource.write(to: m, atomically: true, encoding: .utf8)
        var out: [(String, String)] = []
        for (name, args) in [("c0", ["-O0", c.path, r.path]), ("c2", ["-O2", c.path, r.path]),
                             ("m1", ["-O1", "-fobjc-arc", "-framework", "Foundation", m.path, r.path])] {
            let full = dir.appendingPathComponent(name).path, stripped = full + "_stripped"
            try MetadataTests.run(["clang", "-arch", "arm64"] + args + ["-o", full])
            try FileManager.default.copyItem(atPath: full, toPath: stripped)
            try MetadataTests.run(["strip", stripped])
            out.append((full, stripped))
        }
        return out
    }

    static func fixture() throws -> [(full: String, stripped: String)] {
        switch fixtures {
        case .success(let f): return f
        case .failure(let e): try Test.cancel("cannot build fixtures: \(e)")
        }
    }

    @Test func strippedBuildsRecoverClangInvokeNames() throws {
        for (full, stripped) in try Self.fixture() {
            let fullSymbols = try MetadataTests.load(full).symbols
            let byName = Dictionary(fullSymbols.map { (Demangler.stripUnderscore($0.name), $0.address) }, uniquingKeysWith: { a, _ in a })
            let p = try MetadataTests.analysed(stripped)
            // Clang's name, with the enclosing function renamed to whatever the stripped build calls it
            // (`__helper_block_invoke_2` → `__sub_100000500_block_invoke_2`; ObjC methods keep their names).
            let expected = fullSymbols.map { (address: $0.address, name: Demangler.stripUnderscore($0.name)) }
                .filter { $0.name.contains("_block_invoke") }
                .map { e -> (address: Address, name: String) in
                    guard let b = Blocks.invokeBase(e.name), let a = byName[b], let now = p.name(at: a) else { return e }
                    return (e.address, "__" + Blocks.base(forEnclosingName: now) + e.name.dropFirst(2 + b.count))
                }
            #expect(!expected.isEmpty)
            for e in expected {
                #expect(p.function(at: e.address) != nil, "\(stripped): no function at \(e.name)")
                let got = p.name(at: e.address)
                if e.name.hasPrefix("__") {
                    #expect(got == e.name, "\(stripped) @\(String(e.address, radix: 16)): \(got ?? "nil") vs \(e.name)")
                } else {
                    // `static … g = ^{…}` is named after the variable; no code references it, so
                    // the enclosing function is unknown.
                    #expect(got == "__block_invoke_\(String(e.address, radix: 16))")
                }
            }
        }
    }

    @Test func globalLiteralsAndDescriptorsAreNamed() throws {
        let (full, stripped) = try Self.fixture()[1]
        let image = try MetadataTests.load(stripped)
        let globals = Blocks.globalLiterals(in: image)
        let literalSymbols = try MetadataTests.load(full).symbols.filter { $0.name.contains("block_literal_global") }
        #expect(Set(globals.map(\.address)) == Set(literalSymbols.map(\.address)))
        let p = try MetadataTests.analysed(stripped)
        for g in globals {
            #expect(p.name(at: g.address)?.hasPrefix("__block_literal_global_") == true)
            let d = try #require(g.descriptor)
            #expect(p.name(at: d)?.hasPrefix("__block_descriptor_") == true)
        }
        // Stack block descriptors too: helper's first block (strip keeps addresses).
        let syms = try MetadataTests.load(full).symbols
        let helper = try #require(syms.first { $0.name == "_helper" }).address
        let invoke = try #require(syms.first { $0.name == "___helper_block_invoke" }).address
        let isaSlots = Set(Blocks.boundSlots(image, "NSConcreteStackBlock"))
        let sites = Blocks.stackSites(image: image, function: try #require(p.function(at: helper)), isaSlots: isaSlots)
        #expect(sites.count == 2)
        let first = try #require(sites.first { $0.invoke == invoke })
        let helperName = try #require(p.name(at: helper))
        #expect(p.name(at: try #require(first.descriptor)) == "__block_descriptor_\(helperName)_block_invoke")
    }

    @Test func symbolAndUserNamesAreNeverReplaced() throws {
        let (full, _) = try Self.fixture()[1]
        let p = try MetadataTests.analysed(full)
        for s in p.image.symbols where s.name.contains("_block_invoke") {
            #expect(p.symbol(at: s.address)?.source == .symbolTable)
        }
    }

    // MARK: Naming rules

    @Test func baseNames() {
        #expect(Blocks.base(forEnclosingName: "main") == "main")
        #expect(Blocks.base(forEnclosingName: "-[Foo barWith:]") == "15-[Foo barWith:]")
        #expect(Blocks.base(forEnclosingName: "__main_block_invoke_2") == "main")
        #expect(Blocks.base(forEnclosingName: "__15-[Foo barWith:]_block_invoke") == "15-[Foo barWith:]")
        #expect(Blocks.invokeBase("__main_block_invoke_x") == nil)
        #expect(Blocks.invokeBase("main_block_invoke") == nil)
    }

    @Test func numberingNestingAndExistingNames() {
        typealias O = Blocks.Occurrence
        let occ = [
            O(enclosing: 0x100, site: 0x110, invoke: 0x500, descriptor: nil, literal: nil),
            O(enclosing: 0x100, site: 0x120, invoke: 0x600, descriptor: nil, literal: nil),
            O(enclosing: 0x600, site: 0x610, invoke: 0x700, descriptor: nil, literal: nil), // nested in the 2nd
            O(enclosing: 0x200, site: 0x210, invoke: 0x800, descriptor: nil, literal: nil),
            O(enclosing: 0x200, site: 0x220, invoke: 0x900, descriptor: nil, literal: nil),  // already named
            O(enclosing: nil, site: 0x3000, invoke: 0xA00, descriptor: nil, literal: 0x3000),
        ]
        let existing: [Address: String] = [0x100: "helper", 0x200: "-[Foo bar]", 0x900: "keepMe"]
        let names = Blocks.assignNames(occ, existingName: { existing[$0] }, functionName: { "sub_\(String($0, radix: 16))" },
                                       isTaken: { $0 == "__helper_block_invoke_3" })
        #expect(names[0x500] == "__helper_block_invoke")
        #expect(names[0x600] == "__helper_block_invoke_2")
        #expect(names[0x700] == "__helper_block_invoke_4") // _3 is taken elsewhere
        #expect(names[0x800] == "__10-[Foo bar]_block_invoke")
        #expect(names[0x900] == nil)
        #expect(names[0xA00] == "__block_invoke_a00")
    }
}
