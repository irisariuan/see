import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeTools

/// The native YARA engine: parser, string forms, conditions, modules and bundled rules.
@Suite struct YARATests {
    static func scan(_ rules: String, _ data: [UInt8]) throws -> YARAScanResult {
        let compiled = try YARARules.compile(rules)
        return data.withUnsafeBytes { YARAScanner.scan(compiled, target: .buffer($0)) }
    }
    static func matched(_ rules: String, _ data: [UInt8]) throws -> [String] {
        try scan(rules, data).matches.map(\.rule)
    }
    static func bytes(_ s: String) -> [UInt8] { Array(s.utf8) }

    @Test func textStringsAndModifiers() throws {
        let data = Self.bytes("xx Hello World yy ") + Array("wide".utf8).flatMap { [$0, 0] } + Self.bytes(" helloworld")
        let rules = """
        rule plain { strings: $a = "Hello" condition: $a }
        rule nocase { strings: $a = "HELLO" nocase condition: #a == 2 }
        rule wide { strings: $a = "wide" wide condition: $a }
        rule wideMissing { strings: $a = "wide" condition: $a }
        rule fullword { strings: $a = "hello" nocase fullword condition: #a == 1 and @a[1] == 3 }
        rule absent { strings: $a = "nope" condition: $a }
        """
        #expect(try Self.matched(rules, data) == ["plain", "nocase", "wide", "fullword"])
    }

    @Test func xorAndBase64() throws {
        let secret = Self.bytes("This program cannot")
        var data = Self.bytes("....")
        data += secret.map { $0 ^ 0x5a }
        data += Self.bytes("..")
        data += Self.bytes("VGhpcyBwcm9ncmFtIGNhbm5vd")
        let rules = """
        rule x { strings: $a = "This program cannot" xor condition: $a }
        rule xr { strings: $a = "This program cannot" xor(0x50-0x5f) condition: $a }
        rule xo { strings: $a = "This program cannot" xor(1-0x20) condition: $a }
        rule b { strings: $a = "This program cannot" base64 condition: $a }
        """
        #expect(try Self.matched(rules, data) == ["x", "xr", "b"])
        // YARA's documented base64 forms.
        let v = YARAStrings.base64Variants(secret, alphabet: YARAStrings.base64Standard).map { String(decoding: $0, as: UTF8.self) }
        #expect(v == ["VGhpcyBwcm9ncmFtIGNhbm5vd", "RoaXMgcHJvZ3JhbSBjYW5ub3", "UaGlzIHByb2dyYW0gY2Fubm90"])
    }

    @Test func hexStrings() throws {
        let data: [UInt8] = [0x00, 0x4d, 0x5a, 0x90, 0x00, 0x03, 0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0xee, 0x31]
        let rules = """
        rule exact { strings: $h = { 4D 5A 90 00 } condition: $h at 1 }
        rule wild { strings: $h = { 4D ?? 90 ?0 03 } condition: $h }
        rule nib { strings: $h = { 4? 5A } condition: $h }
        rule jump { strings: $h = { 5A [2-4] AA BB } condition: !h[1] == 6 }
        rule unbounded { strings: $h = { 4D [-] 44 } condition: $h }
        rule alt { strings: $h = { AA BB ( CC DD | EE FF ) 11 } condition: $h }
        rule nested { strings: $h = { 22 ( 33 ( 44 | 55 ) | 66 ) EE } condition: $h }
        rule notbyte { strings: $h = { EE ~30 } condition: $h }
        rule notmatch { strings: $h = { EE ~31 } condition: $h }
        """
        #expect(try Self.matched(rules, data) == ["exact", "wild", "nib", "jump", "unbounded", "alt", "nested", "notbyte"])
    }

    @Test func regularExpressions() throws {
        let data = Self.bytes("id=12345; name=Alice; MAIL=bob@example.com\nend")
        let rules = #"""
        rule digits { strings: $r = /id=[0-9]{3,}/ condition: !r[1] == 8 }
        rule cls { strings: $r = /name=[A-Z][a-z]+;/ condition: $r }
        rule nocaseRe { strings: $r = /mail=\w+@\w+\.com/i condition: $r }
        rule alt { strings: $r = /(foo|bob)@/ condition: $r }
        rule dot { strings: $r = /com.end/ condition: $r }
        rule dotall { strings: $r = /com.end/s condition: $r }
        rule boundary { strings: $r = /\bAlice\b/ condition: $r }
        rule lazy { strings: $r = /id=.*?;/ condition: !r[1] == 9 }
        rule hexesc { strings: $r = /\x41lice/ condition: $r }
        """#
        #expect(try Self.matched(rules, data) == ["digits", "cls", "nocaseRe", "alt", "dotall", "boundary", "lazy", "hexesc"])
    }

    @Test func conditionsCountsOffsetsAndSets() throws {
        let data = Self.bytes("AAAA") + [0x78, 0x56, 0x34, 0x12] + Self.bytes("abc abc abc xyz") + [UInt8](repeating: 0, count: 8)
        let rules = """
        rule counts { strings: $a = "abc" condition: #a == 3 and #a in (0..12) == 2 }
        rule offsets { strings: $a = "abc" condition: @a[2] - @a[1] == 4 and @a == 8 and !a == 3 }
        rule at_in { strings: $a = "abc" $x = "xyz" condition: $a at 12 and $x in (15..30) }
        rule ints { condition: uint32(4) == 0x12345678 and uint16be(4) == 0x7856 and int8(0) == 65 and uint32be(4) == 0x78563412 }
        rule size { condition: filesize == 31 and filesize < 1KB }
        rule arith { condition: (7 \\ 2) == 3 and 7 % 4 == 3 and (1 << 4 | 1) == 17 and (0xff & ~0x0f) == 0xf0 and -3 + 5 == 2 }
        rule of1 { strings: $a = "abc" $b = "zzz" $c = "xyz" condition: 2 of them and any of ($a, $b) and not all of them }
        rule of2 { strings: $a1 = "abc" $a2 = "xyz" $b = "q" condition: all of ($a*) and none of ($b) and 50% of them }
        rule of_in { strings: $a = "abc" $x = "xyz" condition: all of them in (8..30) and any of them at 8 }
        rule forof { strings: $a = "abc" $x = "xyz" condition: for all of them : ( # >= 1 and @ > 7 ) }
        rule forin { strings: $a = "abc" condition: for all i in (1..#a) : ( @a[i] >= 8 ) and for any i in (1, 2, 3) : ( i == 2 ) }
        rule forcount { strings: $a = "abc" condition: for 2 i in (1..#a) : ( @a[i] > 10 ) }
        rule strops { condition: "hello world" contains "lo w" and "Hello" icontains "ELL" and "abc" startswith "ab" and "abc" iendswith "BC" and "x" iequals "X" }
        rule matchop { condition: "version 1.2.3" matches /[0-9]+\\.[0-9]+/ }
        rule undefinedIsFalse { strings: $a = "abc" condition: @a[9] == 0 }
        rule notUndefined { strings: $a = "abc" condition: not defined @a[9] }
        rule refs { condition: counts and offsets }
        rule absent_rule_never { condition: false }
        rule ruleset { condition: 2 of (counts, of1, absent_rule_never) }
        """
        let got = try Self.matched(rules, data)
        #expect(got == ["counts", "offsets", "at_in", "ints", "size", "arith", "of1", "of2", "of_in", "forof", "forin",
                        "forcount", "strops", "matchop", "notUndefined", "refs", "ruleset"])
    }

    @Test func ruleSetForwardReferenceFails() {
        #expect(throws: YARAError.self) { try YARARules.compile("rule a { condition: b } rule b { condition: true }") }
    }

    @Test func privateAndGlobalRules() throws {
        let data = Self.bytes("magic")
        let rules = """
        private rule helper { strings: $m = "magic" condition: $m }
        rule user { condition: helper }
        global rule gate { condition: filesize > 100 }
        """
        // The global rule fails, so every rule in the namespace is false.
        #expect(try Self.matched(rules, data).isEmpty)
        let ungated = try Self.matched(rules.replacingOccurrences(of: "filesize > 100", with: "filesize > 1"), data)
        #expect(ungated == ["user", "gate"])
    }

    @Test func metaTagsAndPrivateStrings() throws {
        let r = try Self.scan("""
        rule t : tagA tagB {
            meta:
                author = "me"
                score = 7
                ok = true
            strings:
                $pub = "abc"
                $hid = "def" private
                $ = "ghi"
            condition: all of them
        }
        """, Self.bytes("abc def ghi"))
        let m = try #require(r.matches.first)
        #expect(m.tags == ["tagA", "tagB"])
        #expect(m.meta.map(\.key) == ["author", "score", "ok"])
        #expect(m.meta[1].value == "7")
        #expect(m.strings.map(\.identifier) == ["$pub", "$"])
        #expect(m.strings[0].data == Self.bytes("abc"))
    }

    @Test func compileErrorsCarryLines() {
        let cases = [
            "rule a { condition: $x }",
            "rule a { strings: $a = \"x\" condition: $b }",
            "rule a {\n strings: $a = { 4D [-] }\n condition: $a }",
            "rule a { condition: pe.is_pe == 1 }",
            "rule a { condition: true } rule a { condition: true }",
            "rule a { strings: $a = /abc(/ condition: $a }",
            "rule a { strings: $a = { 4D } xor condition: $a }",
            "include \"x.yar\"",
        ]
        for c in cases {
            #expect(throws: YARAError.self, "\(c)") { try YARARules.compile(c) }
        }
        do { _ = try YARARules.compile("rule a {\n\n condition: $nope }") } catch {
            #expect(error.line == 3)
        }
    }

    @Test func mathModule() throws {
        let zeros = [UInt8](repeating: 0, count: 256)
        let all = (0..<256).map { UInt8($0) }
        let rules = """
        import "math"
        rule flat { condition: math.entropy(0, 256) < 0.01 }
        rule full { condition: math.entropy(256, 256) > 7.99 and math.mean(256, 256) > 127.0 and math.count(0, 0, 256) == 256 }
        rule str { condition: math.entropy("aaaa") == 0.0 and math.min(3, 4) == 3 and math.in_range(2.5, 2.0, 3.0) }
        """
        #expect(try Self.matched(rules, zeros + all) == ["flat", "full", "str"])
    }

    /// A minimal PE32+ header: 2 sections, entry point in .text.
    static func tinyPE() -> [UInt8] {
        var b = [UInt8](repeating: 0, count: 0x400)
        func put(_ o: Int, _ v: UInt64, _ n: Int) { for k in 0..<n { b[o + k] = UInt8(truncatingIfNeeded: v >> UInt64(8 * k)) } }
        put(0, 0x5a4d, 2)
        put(0x3c, 0x80, 4)
        put(0x80, 0x4550, 4)
        put(0x84, 0x8664, 2)              // machine
        put(0x86, 2, 2)                   // sections
        put(0x88, 0x5f00_0000, 4)         // timestamp
        put(0x94, 0xf0, 2)                // optional header size
        put(0x96, 0x2022, 2)              // characteristics: DLL | EXECUTABLE | LARGE_ADDRESS_AWARE
        let opt = 0x98
        put(opt, 0x20b, 2)
        put(opt + 16, 0x1010, 4)          // entry RVA
        put(opt + 24, 0x1_4000_0000, 8)   // image base
        put(opt + 68, 3, 2)               // subsystem CUI
        var sec = opt + 0xf0
        for (name, va, off) in [(".text", 0x1000, 0x200), (".UPX1", 0x2000, 0x300)] {
            for (k, c) in name.utf8.enumerated() { b[sec + k] = c }
            put(sec + 8, 0x100, 4); put(sec + 12, UInt64(va), 4); put(sec + 16, 0x100, 4); put(sec + 20, UInt64(off), 4)
            put(sec + 36, 0x6000_0020, 4)
            sec += 40
        }
        b[0x210] = 0xcc
        return b
    }

    @Test func peModule() throws {
        let rules = """
        import "pe"
        rule header { condition: pe.is_pe == 1 and pe.machine == pe.MACHINE_AMD64 and pe.number_of_sections == 2 and pe.is_64bit() and pe.is_dll() }
        rule ep { condition: pe.entry_point == 0x210 and uint8(pe.entry_point) == 0xcc and pe.entry_point_raw == 0x1010 }
        rule sections { condition: for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == ".UPX1" and pe.sections[i].raw_data_offset == 0x300) }
        rule iter { condition: for any s in pe.sections : (s.name == ".text" and s.characteristics & pe.SECTION_CNT_CODE != 0) }
        rule index { condition: pe.section_index(".UPX1") == 1 and pe.subsystem == pe.SUBSYSTEM_WINDOWS_CUI and pe.image_base == 0x140000000 }
        rule notElf { condition: pe.timestamp == 0x5f000000 }
        """
        #expect(try Self.matched(rules, Self.tinyPE()) == ["header", "ep", "sections", "iter", "index", "notElf"])
        #expect(try Self.matched("import \"pe\" rule r { condition: pe.is_pe == 1 }", Self.bytes("not a pe")).isEmpty)
    }

    @Test func bundledRulesCompileAndMatch() throws {
        let all = try YARARules.compile(try YARABundledRules.sources([]))
        #expect(all.count > 30)
        var data = Self.tinyPE()
        data += Self.bytes("GCC: (GNU) 12.2.0\0")
        let names = data.withUnsafeBytes { YARAScanner.scan(all, target: .buffer($0)).matches.map(\.rule) }
        #expect(names.contains("UPX") == false)
        #expect(names.contains("GCC"))
        #expect(throws: YARAError.self) { try YARABundledRules.sources(["nope"]) }
    }

    @Test func scanSystemBinaryBySectionAndFile() throws {
        let p = try ParallelTests.program()
        Analyzer(program: p).run()
        let rules = try YARARules.compile(#"""
        rule macho { condition: uint32(0) == 0xfeedfacf or uint32(0) == 0xcafebabe or uint32be(0) == 0xcafebabe }
        rule usage { strings: $u = "usage:" ascii condition: $u }
        """#)
        let file = YARAImageScan.scan(rules, image: p.image)
        #expect(file.matches.map(\.rule).contains("macho"))
        let usage = try #require(file.hits.first { $0.rule == "usage" })
        #expect(usage.address != nil)
        let sections = YARAImageScan.scan(rules, image: p.image, request: .init(mode: .sections))
        let s = try #require(sections.hits.first { $0.rule == "usage" })
        #expect(s.address == usage.address)
        #expect(s.fileOffset == usage.fileOffset)
        #expect(s.section?.contains("cstring") == true)
    }

    @Test func toolsScanAnOpenBinary() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let id = try #require(try await reg.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
            .structured["binary_id"]?.stringValue)
        let rules = #"rule usage : demo { meta: description = "usage text" strings: $u = "usage:" condition: $u and uint32(0x100000000) == 0xfeedfacf }"#
        let out = try await reg.call("yara_scan", arguments: ["binary_id": .string(id), "rules": .string(rules), "mode": "sections"])
        #expect(out.structured["matches"]?.arrayValue?.first?["rule"] == "usage")
        let hit = try #require(out.structured["hits"]?.arrayValue?.first)
        #expect(hit["section"]?.stringValue?.contains("cstring") == true)
        #expect(hit["data_text"] == "usage:")
        #expect(out.untrustedContent)
        // Compile errors are argument errors.
        await #expect(throws: SeeError.self) { try await reg.call("yara_scan", arguments: ["binary_id": .string(id), "rules": "rule {"]) }
        let bundled = try await reg.call("yara_scan", arguments: ["binary_id": .string(id), "bundled": ["all"]])
        #expect(bundled.structured["rules_evaluated"]?.intValue ?? 0 > 30)
        let list = try await reg.call("yara_scan", arguments: ["list_bundled": true])
        #expect(list.structured["bundled"]?.arrayValue?.count == YARABundledRules.sets.count)
        let crypto = try await reg.call("find_crypto", arguments: ["binary_id": .string(id), "apply": false])
        #expect(crypto.structured["count"]?.intValue != nil)
    }
}
