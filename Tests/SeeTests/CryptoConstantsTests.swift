import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeTools

/// FindCrypt-style crypto constant detection.
@Suite struct CryptoConstantsTests {
    @Test func generatedTablesMatchPublishedValues() {
        let s = CryptoSignatures.self
        #expect(s.aesSbox.prefix(4) == [0x63, 0x7c, 0x77, 0x7b] && s.aesSbox[255] == 0x16)
        #expect(s.aesInverseSbox.prefix(4) == [0x52, 0x09, 0x6a, 0xd5])
        #expect(s.aesTe0[0] == 0xc663_63a5 && s.aesTe0[255] == 0x2c16_163a)
        #expect(s.aesTd0[0] == 0x51f4_a750)
        #expect(s.sha256K.first == 0x428a_2f98 && s.sha256K.last == 0xc671_78f2)
        #expect(s.sha256IV == [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19])
        #expect(s.sha512K.first == 0x428a_2f98_d728_ae22 && s.sha512K.last == 0x6c44_198c_4a47_5817)
        #expect(s.sha512IV.first == 0x6a09_e667_f3bc_c908)
        #expect(s.sha384IV.first == 0xcbbb_9d5d_c105_9ed8)
        #expect(s.sha224IV.first == 0xc105_9ed8)
        #expect(s.md5T.first == 0xd76a_a478 && s.md5T.last == 0xeb86_d391)
        #expect(s.crc32Table[1] == 0x7707_3096 && s.crc32Table[255] == 0x2d02_ef8d)
        #expect(s.crc32cTable[1] == 0xf26b_8303)
        #expect(s.crc32NormalTable[1] == 0x04c1_1db7)
        // Every DES S-box row is a permutation of 0…15.
        for box in s.desSboxes {
            for row in 0..<4 { #expect(Set(box[(row * 16)..<(row * 16 + 16)]) == Set(0..<16)) }
        }
    }

    /// π's hexadecimal digits by the Bailey–Borwein–Plouffe formula, to check the Blowfish words.
    static func piHexDigit(_ n: Int) -> UInt32 {
        func series(_ j: Int) -> Double {
            var s = 0.0
            for k in 0...n {
                let den = 8 * k + j
                var r = 1, b = 16 % den, e = n - k
                while e > 0 { if e & 1 == 1 { r = r * b % den }; b = b * b % den; e >>= 1 }
                s += Double(r) / Double(den)
                s -= floor(s)
            }
            var k = n + 1
            while true {
                let t = pow(16.0, Double(n - k)) / Double(8 * k + j)
                if t < 1e-17 { break }
                s += t
                k += 1
            }
            return s - floor(s)
        }
        var x = 4 * series(1) - 2 * series(4) - series(5) - series(6)
        x -= floor(x)
        return UInt32(x * 16)
    }

    @Test func blowfishWordsArePiDigits() {
        let words = CryptoSignatures.blowfishP + CryptoSignatures.blowfishS1Start
        for (w, word) in words.enumerated() {
            var v: UInt32 = 0
            for d in 0..<8 { v = v << 4 | Self.piHexDigit(w * 8 + d) }
            #expect(v == word, "word \(w)")
        }
    }

    static func scan(_ bytes: [UInt8], code: Bool = false, options: CryptoScanner.Options = .init()) -> [CryptoHit] {
        bytes.withUnsafeBytes { b in
            CryptoScanner.scan(regions: [.init(address: 0x1000, bytes: b, isCode: code, section: "test")], options: options)
        }
    }

    @Test func findsTablesInData() {
        func le(_ w: [UInt32]) -> [UInt8] { w.flatMap { withUnsafeBytes(of: $0.littleEndian) { Array($0) } } }
        func be(_ w: [UInt64]) -> [UInt8] { w.flatMap { withUnsafeBytes(of: $0.bigEndian) { Array($0) } } }
        var data = [UInt8](repeating: 0, count: 64)
        let sboxAt = data.count
        data += CryptoSignatures.aesSbox
        data += [UInt8](repeating: 0xff, count: 3)
        let crcAt = data.count
        data += le(CryptoSignatures.crc32Table)
        let shaAt = data.count
        data += be(CryptoSignatures.sha512K)
        data += Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)
        data += CryptoSignatures.desSboxes[2]
        let hits = Self.scan(data)
        let byName = Dictionary(hits.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
        #expect(byName["AES_Sbox"]?.address == 0x1000 + UInt64(sboxAt))
        #expect(byName["CRC32_Table"]?.address == 0x1000 + UInt64(crcAt))
        #expect(byName["CRC32_Table"]?.endianness == "little")
        #expect(byName["SHA512_K"]?.address == 0x1000 + UInt64(shaAt))
        #expect(byName["SHA512_K"]?.endianness == "big")
        #expect(byName["Base64_Alphabet"] != nil)
        #expect(byName["DES_S3"] != nil)
        #expect(byName["AES_InvSbox"] == nil)
        #expect(hits.allSatisfy { $0.kind == "table" })
    }

    @Test func scatteredConstantsOnlyInCode() {
        // x86-style `mov dword [rdi+n], imm32` sequences for an MD5/SHA-1 init function.
        var code: [UInt8] = [0x55, 0x48, 0x89, 0xe5]
        for (k, v) in CryptoSignatures.sha1IV.enumerated() {
            code += [0xc7, 0x47, UInt8(k * 4)] + withUnsafeBytes(of: v.littleEndian) { Array($0) }
        }
        code += [0x5d, 0xc3]
        let inCode = Self.scan(code, code: true).map(\.name)
        #expect(inCode.contains("SHA1_IV_imm"))
        #expect(inCode.contains("MD5_IV_imm"))
        #expect(Self.scan(code, code: false).isEmpty)
        // The TEA delta is low confidence: off unless asked for.
        let tea: [UInt8] = [0xb8] + withUnsafeBytes(of: UInt32(0x9e37_79b9).littleEndian) { Array($0) }
        #expect(Self.scan(tea, code: true).isEmpty)
        var opts = CryptoScanner.Options()
        opts.lowConfidence = true
        #expect(Self.scan(tea, code: true, options: opts).map(\.name) == ["TEA_Delta"])
    }

    @Test func analyzerIsRegisteredAndAppliesLabelsAndBookmarks() throws {
        let d = try #require(AnalyzerRegistry.analyzer(CryptoAnalysis.analyzerID))
        #expect(d.stage == .late && d.defaultEnabled)
        let p = try ParallelTests.program()
        Analyzer(program: p).run()
        // A table hit at a mapped data address, applied as the analyzer would.
        let cstr = try #require(p.image.sections.first { $0.kind == .cstrings })
        let hit = CryptoHit(address: cstr.address, fileOffset: nil, name: "AES_Sbox", algorithm: "AES", summary: "AES forward S-box",
                            size: 256, endianness: "byte", kind: "table", confidence: "high", section: cstr.fullName)
        let before = p.symbol(at: cstr.address)
        let r = CryptoAnalysis.apply([hit], to: p, recordUndo: true)
        #expect(r.bookmarks == 1)
        let bm = try #require(p.bookmark(at: cstr.address))
        #expect(bm.tags == ["crypto"])
        #expect(bm.note.contains("AES"))
        if before == nil { #expect(p.name(at: cstr.address) == "AES_Sbox") }
        // Applying again adds nothing.
        #expect(CryptoAnalysis.apply([hit], to: p).bookmarks == 0)
        p.undo()
        #expect(p.bookmark(at: cstr.address) == nil)
    }

    @Test func scanningARealBinaryIsCleanAndFast() throws {
        let p = try ParallelTests.program()
        let t0 = Date()
        let hits = CryptoAnalysis.scan(p)
        #expect(Date().timeIntervalSince(t0) < 5)
        // `ls` has no crypto tables; anything found must be well-formed.
        for h in hits { #expect(p.image.isMapped(h.address)) }
    }
}
