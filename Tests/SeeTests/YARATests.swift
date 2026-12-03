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

    /// A PE32+ with a Rich header, an import table, an export table, a version resource and an
    /// Authenticode certificate table holding one self-signed certificate.
    static func fullPE() -> [UInt8] {
        var b = [UInt8](repeating: 0, count: 0x800)
        func put(_ o: Int, _ v: UInt64, _ n: Int) { for k in 0..<n { b[o + k] = UInt8(truncatingIfNeeded: v >> UInt64(8 * k)) } }
        func str(_ o: Int, _ s: String) { for (k, c) in s.utf8.enumerated() { b[o + k] = c } }
        put(0, 0x5a4d, 2)
        put(0x3c, 0x80, 4)
        // Rich header at 0x40: DanS, 3 zero dwords, one entry (toolid 0x0105, version 30729, count 7), Rich, key.
        let key: UInt64 = 0x1122_3344
        put(0x40, 0x536e_6144 ^ key, 4); put(0x44, key, 4); put(0x48, key, 4); put(0x4c, key, 4)
        put(0x50, (0x0105 << 16 | 30729) ^ key, 4); put(0x54, 7 ^ key, 4)
        put(0x58, 0x6863_6952, 4); put(0x5c, key, 4)
        put(0x80, 0x4550, 4)
        put(0x84, 0x8664, 2)
        put(0x86, 3, 2)
        put(0x94, 0xf0, 2)
        put(0x96, 0x2022, 2)
        let opt = 0x98
        put(opt, 0x20b, 2)
        put(opt + 16, 0x1010, 4)
        put(opt + 108, 16, 4)                                  // NumberOfRvaAndSizes
        let dd = opt + 112
        put(dd + 0, 0x2000, 4); put(dd + 4, 0x80, 4)          // export
        put(dd + 8, 0x1020, 4); put(dd + 12, 0x40, 4)         // import
        put(dd + 16, 0x3000, 4); put(dd + 20, 0x200, 4)       // resource
        put(dd + 32, 0x600, 4); put(dd + 36, 0x200, 4)        // security (file offset)
        var sec = opt + 0xf0
        for (name, va, off, size) in [(".text", 0x1000, 0x200, 0x100), (".edata", 0x2000, 0x300, 0x100), (".rsrc", 0x3000, 0x400, 0x200)] {
            str(sec, name)
            put(sec + 8, UInt64(size), 4); put(sec + 12, UInt64(va), 4); put(sec + 16, UInt64(size), 4); put(sec + 20, UInt64(off), 4)
            sec += 40
        }
        // Imports (rva 0x1020 = off 0x220): KERNEL32.dll!VirtualAlloc and ordinal 5.
        put(0x220, 0x1060, 4); put(0x22c, 0x1080, 4); put(0x230, 0x1060, 4)
        put(0x260, 0x1090, 8); put(0x268, 1 << 63 | 5, 8)
        str(0x280, "KERNEL32.dll"); str(0x292, "VirtualAlloc")
        // Exports (rva 0x2000 = off 0x300): DoThing = ordinal 2, plus unnamed ordinal 1.
        put(0x30c, 0x2050, 4); put(0x310, 1, 4); put(0x314, 2, 4); put(0x318, 1, 4)
        put(0x31c, 0x2030, 4); put(0x320, 0x2040, 4); put(0x324, 0x2048, 4)
        put(0x330, 0x1010, 4); put(0x334, 0x1011, 4)
        put(0x340, 0x2060, 4); put(0x348, 1, 2)
        str(0x350, "tiny.dll"); str(0x360, "DoThing")
        // Resources (rva 0x3000 = off 0x400): type 16 → id 1 → lang 0x409 → data entry.
        let r = 0x400
        put(r + 4, 0x5f00_0000, 4); put(r + 14, 1, 2); put(r + 16, 16, 4); put(r + 20, 0x8000_0018, 4)
        put(r + 0x18 + 14, 1, 2); put(r + 0x18 + 16, 1, 4); put(r + 0x18 + 20, 0x8000_0030, 4)
        put(r + 0x30 + 14, 1, 2); put(r + 0x30 + 16, 0x409, 4); put(r + 0x30 + 20, 0x48, 4)
        let vi = Self.versionInfo(["CompanyName": "See Corp", "OriginalFilename": "tiny.dll"])
        put(r + 0x48, 0x3060, 4); put(r + 0x4c, UInt64(vi.count), 4)
        for (k, x) in vi.enumerated() { b[r + 0x60 + k] = x }
        // WIN_CERTIFICATE at 0x600.
        let p7 = Self.hexBytes(Self.signerPKCS7)
        put(0x600, UInt64(8 + p7.count), 4); put(0x604, 0x200, 2); put(0x606, 2, 2)
        for (k, x) in p7.enumerated() { b[0x608 + k] = x }
        return b
    }

    static func hexBytes(_ s: String) -> [UInt8] {
        var out: [UInt8] = []
        var it = s.makeIterator()
        while let a = it.next(), let c = it.next() { out.append(UInt8(String([a, c]), radix: 16)!) }
        return out
    }

    /// VS_VERSIONINFO with a StringFileInfo/040904b0 table holding `strings`.
    static func versionInfo(_ strings: [String: String]) -> [UInt8] {
        func w(_ s: String) -> [UInt8] { (Array(s.utf16) + [0]).flatMap { [UInt8($0 & 0xff), UInt8($0 >> 8)] } }
        func pad(_ b: inout [UInt8]) { while b.count % 4 != 0 { b.append(0) } }
        func block(_ key: String, value: [UInt8], valueLen: Int, type: Int, children: [[UInt8]]) -> [UInt8] {
            var b = [UInt8](repeating: 0, count: 6) + w(key)
            pad(&b)
            b += value
            for c in children { pad(&b); b += c }
            b[0] = UInt8(b.count & 0xff); b[1] = UInt8(b.count >> 8)
            b[2] = UInt8(valueLen & 0xff); b[3] = UInt8(valueLen >> 8); b[4] = UInt8(type)
            return b
        }
        let strs = strings.sorted { $0.key < $1.key }.map { k, v in block(k, value: w(v), valueLen: v.utf16.count + 1, type: 1, children: []) }
        let table = block("040904b0", value: [], valueLen: 0, type: 1, children: strs)
        let sfi = block("StringFileInfo", value: [], valueLen: 0, type: 1, children: [table])
        let fixed = [UInt8](repeating: 0, count: 52)
        return block("VS_VERSION_INFO", value: fixed, valueLen: 52, type: 0, children: [sfi])
    }

    /// PKCS#7 SignedData with one self-signed EC certificate: /C=US/O=See Test/CN=See Signer,
    /// serial 0x1234, valid 2026-12-03 06:43:50 UTC for ten years.
    static let signerPKCS7 = "308201bb06092a864886f70d010702a08201ac308201a80201013100300b06092a864886f70d010701a08201903082018c30820132a00302010202021234300a06082a8648ce3d0403023035310b30090603550406130255533111300f060355040a0c0853656520546573743113301106035504030c0a536565205369676e6572301e170d3236313230333036343335305a170d3336313133303036343335305a3035310b30090603550406130255533111300f060355040a0c0853656520546573743113301106035504030c0a536565205369676e65723059301306072a8648ce3d020106082a8648ce3d030107034200043f2ad7b8624bf8d4243d524ee07266fb0ad3ec785ab99a630dc21c6d4474fd6608c8937651fd0b4162c4cb2e27078f6cfbff325684314ba70402665e558416cba3323030301d0603551d0e04160414cd816e518975c40a920a4a2a8f3b46e151f8f51e300f0603551d130101ff040530030101ff300a06082a8648ce3d040302034800304502205214e96a1c66f811ae4fd0f32f78ed334fa07fc3553e86dd5e0b08df7335f307022100ea5ce0ede5dd83e9d160e144790b1e27a077f8acd5c707cea8746274f1373edd3100"

    @Test func peModuleResourcesSignaturesAndHashes() throws {
        let rules = #"""
        import "pe"
        rule imphash { condition: pe.imphash() == "4f2bb14ce062cdf4b1ae2215a3b72505" }
        rule importsRegex { condition: pe.imports(/kernel32/i, /^Virtual/) == 1 and pe.imports("kernel32.dll", 5) and pe.imports(/kernel/i) == 2 }
        rule exportsIndex { condition: pe.exports_index("DoThing") == 1 and pe.exports_index(1) == 0 and pe.exports_index(/Thing$/) == 1 and pe.exports(2) and pe.dll_name == "tiny.dll" }
        rule rich { condition: pe.rich_signature.key == 0x11223344 and pe.rich_signature.version(30729) == 7 and pe.rich_signature.toolid(0x105, 30729) == 7 and pe.rich_signature.offset == 0x40 and pe.rich_signature.clear_data startswith "DanS" }
        rule res { condition: pe.number_of_resources == 1 and pe.resources[0].type == pe.RESOURCE_TYPE_VERSION and pe.resources[0].language == 0x409 and pe.resource_timestamp == 0x5f000000 }
        rule version { condition: pe.version_info["CompanyName"] == "See Corp" and pe.version_info["OriginalFilename"] == "tiny.dll" and pe.number_of_version_infos == 2 }
        rule signed { condition: pe.number_of_signatures == 1 and pe.signatures[0].subject == "/C=US/O=See Test/CN=See Signer" and pe.signatures[0].serial == "12:34" and pe.signatures[0].not_before == 1796280230 and pe.signatures[0].valid_on(1800000000) and pe.signatures[0].thumbprint == "b04e5874387a9f60cda73b62aa35e2df578cdfee" and pe.signatures[0].algorithm == "ecdsa-with-SHA256" }
        rule dirs { condition: pe.number_of_rva_and_sizes == 16 and pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE].virtual_address == 0x3000 }
        """#
        #expect(try Self.matched(rules, Self.fullPE()) == ["imphash", "importsRegex", "exportsIndex", "rich", "res", "version", "signed", "dirs"])
    }

    /// ELF64 with a .symtab (main, a global function), .strtab and .dynamic (DT_NEEDED, DT_NULL).
    static func tinyELF() -> [UInt8] {
        var b = [UInt8](repeating: 0, count: 0x400)
        func put(_ o: Int, _ v: UInt64, _ n: Int) { for k in 0..<n { b[o + k] = UInt8(truncatingIfNeeded: v >> UInt64(8 * k)) } }
        func str(_ o: Int, _ s: String) { for (k, c) in s.utf8.enumerated() { b[o + k] = c } }
        put(0, 0x464c_457f, 4); b[4] = 2; b[5] = 1; b[6] = 1
        put(16, 2, 2); put(18, 62, 2)
        put(40, 0x200, 8); put(58, 64, 2); put(60, 5, 2); put(62, 4, 2)
        put(0x100 + 24, 1, 4); b[0x100 + 28] = 0x12; put(0x100 + 30, 1, 2); put(0x100 + 32, 0x401000, 8); put(0x100 + 40, 0x20, 8)
        str(0x141, "main")
        put(0x160, 1, 8); put(0x168, 1, 8)
        str(0x181, ".symtab"); str(0x189, ".strtab"); str(0x191, ".dynamic"); str(0x19a, ".shstrtab")
        func sh(_ i: Int, name: Int, type: Int, off: Int, size: Int, link: Int = 0, ent: Int = 0) {
            let o = 0x200 + i * 64
            put(o, UInt64(name), 4); put(o + 4, UInt64(type), 4); put(o + 24, UInt64(off), 8); put(o + 32, UInt64(size), 8)
            put(o + 40, UInt64(link), 4); put(o + 56, UInt64(ent), 8)
        }
        sh(1, name: 1, type: 2, off: 0x100, size: 48, link: 2, ent: 24)
        sh(2, name: 9, type: 3, off: 0x140, size: 6)
        sh(3, name: 17, type: 6, off: 0x160, size: 32, ent: 16)
        sh(4, name: 26, type: 3, off: 0x180, size: 0x24)
        return b
    }

    @Test func elfModuleSymbolsAndDynamic() throws {
        let rules = """
        import "elf"
        rule symtab { condition: elf.symtab_entries == 2 and for any s in elf.symtab : (s.name == "main" and s.type == elf.STT_FUNC and s.bind == elf.STB_GLOBAL and s.value == 0x401000 and s.size == 0x20) }
        rule dynamic { condition: elf.dynamic_section_entries == 2 and elf.dynamic[0].type == elf.DT_NEEDED and elf.dynamic[1].type == elf.DT_NULL }
        rule noDynsym { condition: elf.dynsym_entries == 0 }
        """
        #expect(try Self.matched(rules, Self.tinyELF()) == ["symtab", "dynamic", "noDynsym"])
    }

    @Test func atomPrefilterMatchesFirstByteDispatch() throws {
        var data = [UInt8](repeating: 0x41, count: 5000)
        let planted: [UInt8] = Self.bytes("..MZ") + [0x90, 0x00] + Self.bytes("..Hello there..hello THERE..")
        for (k, x) in planted.enumerated() { data[1000 + k] = x }
        let rules = """
        rule lead { strings: $a = { ?? ?? 4D 5A 90 00 } condition: #a == 1 and @a[1] == 1000 }
        rule mid { strings: $a = { 2E [1] 48 65 6C 6C 6F } condition: $a }
        rule nc { strings: $a = "hello there" nocase condition: #a == 2 }
        rule re { strings: $a = /.ello (th|TH)(ere|ERE)/ condition: #a == 2 }
        rule many { strings: $a = "AAAA" condition: #a > 4000 }
        """
        let compiled = try YARARules.compile(rules)
        var plain = YARAScanner.Options(); plain.disableAtoms = true
        let a = data.withUnsafeBytes { YARAScanner.scan(compiled, target: .buffer($0)) }
        let b = data.withUnsafeBytes { YARAScanner.scan(compiled, target: .buffer($0), options: plain) }
        #expect(a.matches.map(\.rule) == ["lead", "mid", "nc", "re", "many"])
        #expect(a.matches.map(\.rule) == b.matches.map(\.rule))
        #expect(a.matches.map(\.strings.count) == b.matches.map(\.strings.count))
        // Atoms: a fixed-offset literal inside the pattern, case variants for nocase.
        let lead = try BytePattern(try HexParser.parse("?? ?? 4D 5A 90 00"))
        #expect(lead.atom?.offset == 2)
        #expect(lead.atom?.variants == [[0x4d, 0x5a, 0x90, 0x00]])
        let nc = try BytePattern(.literal(Self.bytes("ab"), nocase: true))
        #expect(nc.atom?.variants.count == 4)
    }

    @Test func countsAreExactPastTheReportCap() throws {
        let data = [UInt8](repeating: 0x61, count: 3000)
        let compiled = try YARARules.compile("rule r { strings: $a = \"aa\" condition: #a == 2999 and @a[2999] == 2998 and #a in (0..99) == 100 }")
        var o = YARAScanner.Options(); o.maxMatchesPerString = 10
        let r = data.withUnsafeBytes { YARAScanner.scan(compiled, target: .buffer($0), options: o) }
        #expect(r.matches.map(\.rule) == ["r"])
        #expect(r.matches.first?.strings.count == 10)
        #expect(r.warnings.contains { $0.contains("2999 matches, first 10 reported") })
    }

    @Test func includeResolvesNextToTheRuleFile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-yara-inc-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("sub"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try "rule inner { strings: $a = \"magic\" condition: $a }".write(to: dir.appendingPathComponent("sub/inner.yar"), atomically: true, encoding: .utf8)
        try "include \"inner.yar\"\nrule mid { condition: inner }".write(to: dir.appendingPathComponent("sub/mid.yar"), atomically: true, encoding: .utf8)
        let main = dir.appendingPathComponent("main.yar")
        let src = "include \"sub/mid.yar\"\nrule outer { condition: mid and inner }"
        try src.write(to: main, atomically: true, encoding: .utf8)
        let rules = try YARARules.compile([("main", src)], files: ["main": main])
        let got = Self.bytes("..magic..").withUnsafeBytes { YARAScanner.scan(rules, target: .buffer($0)).matches.map(\.rule) }
        #expect(got == ["inner", "mid", "outer"])
        // Cycles and missing files are compile errors.
        try "include \"../main.yar\"".write(to: dir.appendingPathComponent("sub/inner.yar"), atomically: true, encoding: .utf8)
        #expect(throws: YARAError.self) { try YARARules.compile([("main", src)], files: ["main": main]) }
        #expect(throws: YARAError.self) { try YARARules.compile([("x", "include \"nope.yar\"")], files: ["x": main]) }
    }

    @Test func strictRejectsUnusedStrings() throws {
        let src = "rule r { strings: $a = \"x\" $b = \"y\" condition: $a }"
        #expect(throws: YARAError.self) { try YARARules.compile([("n", src)], strict: true) }
        _ = try YARARules.compile(src)
        for ok in ["rule r { strings: $a = \"x\" $b = \"y\" condition: any of them }",
                   "rule r { strings: $a1 = \"x\" $a2 = \"y\" condition: all of ($a*) }",
                   "rule r { strings: $a = \"x\" $b = \"y\" condition: #a > 0 and @b[1] > 0 }"] {
            _ = try YARARules.compile([("n", ok)], strict: true)
        }
    }

    @Test func sectionsModeJoinsAdjacentSections() throws {
        let p = try ParallelTests.program()
        // Find two address-adjacent sections and plant nothing: a string split across the boundary
        // is matched by reading the last bytes of one and the first of the next.
        let secs = p.image.sections.sorted { $0.address < $1.address }
        guard let i = secs.indices.dropLast().first(where: { k in
            secs[k].range.upperBound == secs[k + 1].address && secs[k].kind != .zeroFill && secs[k + 1].kind != .zeroFill
                && p.image.bytes(at: secs[k].range.upperBound - 2, count: 2) != nil && p.image.bytes(at: secs[k + 1].address, count: 2) != nil
        }) else { return }
        let tail = Array(p.image.bytes(at: secs[i].range.upperBound - 2, count: 2)!)
        let head = Array(p.image.bytes(at: secs[i + 1].address, count: 2)!)
        let hex = (tail + head).map { String(format: "%02X", $0) }.joined(separator: " ")
        let rules = try YARARules.compile("rule span { strings: $a = { \(hex) } condition: for any k in (1..#a) : (@a[k] == \(secs[i].range.upperBound - 2)) }")
        let r = YARAImageScan.scan(rules, image: p.image, request: .init(mode: .sections))
        #expect(r.matches.map(\.rule) == ["span"])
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
