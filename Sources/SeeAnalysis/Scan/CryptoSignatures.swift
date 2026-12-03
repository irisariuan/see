import Foundation

/// One known crypto/hash/compression constant or table (FindCrypt-style signature).
///
/// Most tables are generated from their mathematical definition (AES from GF(2⁸), CRC from the
/// polynomial, SHA-2 from prime roots, MD5 from sines) rather than typed in, so a typo cannot
/// make a signature silently miss. See docs/analysis.md "Crypto constants".
public struct CryptoSignature: Sendable, Hashable {
    public enum Pattern: Sendable, Hashable {
        /// A byte table, matched exactly.
        case bytes([UInt8])
        /// A table of 16-, 32- or 64-bit words, matched in little- and big-endian byte order.
        case words16([UInt16])
        case words32([UInt32])
        case words64([UInt64])
        /// 32-bit constants that code loads as immediates or from a literal pool: every one must
        /// occur (little-endian) in executable bytes within `window` bytes of the first.
        case scattered32([UInt32], window: Int)
    }

    public enum Confidence: String, Sendable, Codable, Hashable { case high, medium, low }

    /// Label given to the hit (`AES_Sbox`).
    public var name: String
    /// Algorithm family (`AES`, `SHA-256`, `CRC32`).
    public var algorithm: String
    public var summary: String
    public var pattern: Pattern
    public var confidence: Confidence

    public init(_ name: String, _ algorithm: String, _ summary: String, _ pattern: Pattern, confidence: Confidence = .high) {
        self.name = name
        self.algorithm = algorithm
        self.summary = summary
        self.pattern = pattern
        self.confidence = confidence
    }

    /// Size in bytes of one occurrence (0 for scattered constants).
    public var size: Int {
        switch pattern {
        case .bytes(let b): b.count
        case .words16(let w): w.count * 2
        case .words32(let w): w.count * 4
        case .words64(let w): w.count * 8
        case .scattered32: 0
        }
    }
}

/// The built-in signature set and the generators behind it.
public enum CryptoSignatures {
    public static let all: [CryptoSignature] = build()

    // MARK: AES

    static func gmul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        var a = a, b = b, p: UInt8 = 0
        while b != 0 {
            if b & 1 != 0 { p ^= a }
            let hi = a & 0x80
            a <<= 1
            if hi != 0 { a ^= 0x1b }
            b >>= 1
        }
        return p
    }

    public static let aesSbox: [UInt8] = {
        var inv = [UInt8](repeating: 0, count: 256)
        for x in 1..<256 {
            for y in 1..<256 where gmul(UInt8(x), UInt8(y)) == 1 { inv[x] = UInt8(y); break }
        }
        func rotl(_ v: UInt8, _ n: UInt8) -> UInt8 { (v << n) | (v >> (8 - n)) }
        return inv.map { b in b ^ rotl(b, 1) ^ rotl(b, 2) ^ rotl(b, 3) ^ rotl(b, 4) ^ 0x63 }
    }()

    public static let aesInverseSbox: [UInt8] = {
        var out = [UInt8](repeating: 0, count: 256)
        for (i, s) in aesSbox.enumerated() { out[Int(s)] = UInt8(i) }
        return out
    }()

    /// OpenSSL-style Te0 (S·[02,01,01,03]) and Td0 (S⁻¹·[0e,09,0d,0b]); Te1…3 / Td1…3 are byte rotations.
    public static let aesTe0: [UInt32] = aesSbox.map { s in
        UInt32(gmul(s, 2)) << 24 | UInt32(s) << 16 | UInt32(s) << 8 | UInt32(gmul(s, 3))
    }
    public static let aesTd0: [UInt32] = aesInverseSbox.map { s in
        UInt32(gmul(s, 0x0e)) << 24 | UInt32(gmul(s, 0x09)) << 16 | UInt32(gmul(s, 0x0d)) << 8 | UInt32(gmul(s, 0x0b))
    }
    static func rotr(_ t: [UInt32], _ n: UInt32) -> [UInt32] { t.map { ($0 >> n) | ($0 << (32 - n)) } }

    // MARK: Prime roots (SHA-2)

    static let primes: [UInt64] = {
        var out: [UInt64] = []
        var n: UInt64 = 2
        while out.count < 80 {
            if !out.contains(where: { n % $0 == 0 }) { out.append(n) }
            n += 1
        }
        return out
    }()

    /// The first `bits` bits of the fractional part of p^(1/k), exactly (integer root of
    /// p·2^(k·bits) with a tiny bignum, so no floating-point rounding is involved).
    static func fractionalRoot(_ p: UInt64, k: Int, bits: Int) -> UInt64 {
        let target = Big(p).shifted(left: k * bits)
        var y: UInt128 = 0
        for bit in stride(from: bits + 8, through: 0, by: -1) {
            let c = y | (UInt128(1) << UInt128(bit))
            var pow = Big(c)
            for _ in 1..<k { pow = pow * Big(c) }
            if pow <= target { y = c }
        }
        let mask: UInt128 = bits == 64 ? UInt128(UInt64.max) : (UInt128(1) << UInt128(bits)) - 1
        return UInt64(y & mask)
    }

    /// Little-endian 32-bit-limb unsigned integer, just enough for `fractionalRoot`.
    struct Big: Comparable {
        var limbs: [UInt32]
        init(_ v: UInt64) { limbs = [UInt32(truncatingIfNeeded: v), UInt32(truncatingIfNeeded: v >> 32)]; trim() }
        init(_ v: UInt128) {
            limbs = (0..<4).map { UInt32(truncatingIfNeeded: v >> UInt128($0 * 32)) }
            trim()
        }
        init(limbs: [UInt32]) { self.limbs = limbs; trim() }
        mutating func trim() { while limbs.count > 1, limbs.last == 0 { limbs.removeLast() } }
        func shifted(left n: Int) -> Big {
            var out = [UInt32](repeating: 0, count: n / 32) + limbs + [0]
            let s = n % 32
            if s > 0 {
                var carry: UInt32 = 0
                for i in (n / 32)..<out.count {
                    let v = out[i]
                    out[i] = (v << UInt32(s)) | carry
                    carry = v >> UInt32(32 - s)
                }
            }
            return Big(limbs: out)
        }
        static func * (a: Big, b: Big) -> Big {
            var out = [UInt64](repeating: 0, count: a.limbs.count + b.limbs.count + 1)
            for (i, x) in a.limbs.enumerated() {
                var carry: UInt64 = 0
                for (j, y) in b.limbs.enumerated() {
                    let t = out[i + j] + UInt64(x) * UInt64(y) + carry
                    out[i + j] = t & 0xffff_ffff
                    carry = t >> 32
                }
                var k = i + b.limbs.count
                while carry != 0 {
                    let t = out[k] + carry
                    out[k] = t & 0xffff_ffff
                    carry = t >> 32
                    k += 1
                }
            }
            return Big(limbs: out.map { UInt32($0) })
        }
        static func < (a: Big, b: Big) -> Bool {
            if a.limbs.count != b.limbs.count { return a.limbs.count < b.limbs.count }
            for i in stride(from: a.limbs.count - 1, through: 0, by: -1) where a.limbs[i] != b.limbs[i] {
                return a.limbs[i] < b.limbs[i]
            }
            return false
        }
    }

    public static let sha256K: [UInt32] = primes.prefix(64).map { UInt32(fractionalRoot($0, k: 3, bits: 32)) }
    public static let sha256IV: [UInt32] = primes.prefix(8).map { UInt32(fractionalRoot($0, k: 2, bits: 32)) }
    public static let sha512K: [UInt64] = primes.prefix(80).map { fractionalRoot($0, k: 3, bits: 64) }
    public static let sha512IV: [UInt64] = primes.prefix(8).map { fractionalRoot($0, k: 2, bits: 64) }
    public static let sha384IV: [UInt64] = primes.dropFirst(8).prefix(8).map { fractionalRoot($0, k: 2, bits: 64) }
    /// SHA-224's IV is the low half of SHA-384's.
    public static let sha224IV: [UInt32] = sha384IV.map { UInt32(truncatingIfNeeded: $0) }

    // MARK: MD5, SHA-1

    public static let md5T: [UInt32] = (1...64).map { UInt32(floor(abs(sin(Double($0))) * 4_294_967_296.0)) }
    public static let md5IV: [UInt32] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476]
    public static let sha1IV: [UInt32] = md5IV + [0xc3d2_e1f0]
    public static let sha1K: [UInt32] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6]

    // MARK: CRC

    static func crcTableReflected(_ poly: UInt32) -> [UInt32] {
        (0..<256).map { n in
            var c = UInt32(n)
            for _ in 0..<8 { c = c & 1 != 0 ? poly ^ (c >> 1) : c >> 1 }
            return c
        }
    }
    static func crcTableNormal(_ poly: UInt32) -> [UInt32] {
        (0..<256).map { n in
            var c = UInt32(n) << 24
            for _ in 0..<8 { c = c & 0x8000_0000 != 0 ? (c << 1) ^ poly : c << 1 }
            return c
        }
    }
    public static let crc32Table = crcTableReflected(0xedb8_8320)
    public static let crc32cTable = crcTableReflected(0x82f6_3b78)
    public static let crc32NormalTable = crcTableNormal(0x04c1_1db7)

    // MARK: DES

    /// FIPS 46-3 S-boxes S1…S8, 4 rows of 16.
    public static let desSboxes: [[UInt8]] = [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
         4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
         0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
         13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
         10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
         4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
         9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
         1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
         7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ]

    // MARK: Blowfish

    /// Blowfish P-array: the hexadecimal digits of π after the point.
    public static let blowfishP: [UInt32] = [
        0x243f_6a88, 0x85a3_08d3, 0x1319_8a2e, 0x0370_7344, 0xa409_3822, 0x299f_31d0, 0x082e_fa98, 0xec4e_6c89, 0x4528_21e6,
        0x38d0_1377, 0xbe54_66cf, 0x34e9_0c6c, 0xc0ac_29b7, 0xc97c_50dd, 0x3f84_d5b5, 0xb547_0917, 0x9216_d5d9, 0x8979_fb1b,
    ]
    /// The first words of S-box 1 (they continue π's digits).
    public static let blowfishS1Start: [UInt32] = [0xd131_0ba6, 0x98df_b5ac, 0x2ffd_72db, 0xd01a_dfb7, 0xb8e1_afed, 0x6a26_7e96]

    // MARK: Encodings and compression

    public static let base64Alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)
    public static let base64URLAlphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)
    /// zlib inftrees.c length and distance base tables (without their trailing zeros).
    public static let zlibLengthBase: [UInt16] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
    public static let zlibDistanceBase: [UInt16] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
                                                     1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577]
    /// Order of code-length code lengths in a dynamic deflate block (RFC 1951 §3.2.7).
    public static let deflateCodeLengthOrder: [UInt16] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

    // MARK: Set

    static func build() -> [CryptoSignature] {
        var s: [CryptoSignature] = [
            .init("AES_Sbox", "AES", "AES forward S-box", .bytes(aesSbox)),
            .init("AES_InvSbox", "AES", "AES inverse S-box", .bytes(aesInverseSbox)),
            .init("AES_Te0", "AES", "AES encryption T-table Te0", .words32(aesTe0)),
            .init("AES_Te1", "AES", "AES encryption T-table Te1", .words32(rotr(aesTe0, 8))),
            .init("AES_Te2", "AES", "AES encryption T-table Te2", .words32(rotr(aesTe0, 16))),
            .init("AES_Te3", "AES", "AES encryption T-table Te3", .words32(rotr(aesTe0, 24))),
            .init("AES_Td0", "AES", "AES decryption T-table Td0", .words32(aesTd0)),
            .init("AES_Td1", "AES", "AES decryption T-table Td1", .words32(rotr(aesTd0, 8))),
            .init("AES_Td2", "AES", "AES decryption T-table Td2", .words32(rotr(aesTd0, 16))),
            .init("AES_Td3", "AES", "AES decryption T-table Td3", .words32(rotr(aesTd0, 24))),
            .init("AES_Rcon", "AES", "AES key-schedule round constants", .words32([1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36].map { UInt32($0) << 24 }),
                  confidence: .medium),
        ]
        for (i, box) in desSboxes.enumerated() {
            s.append(.init("DES_S\(i + 1)", "DES", "DES S-box S\(i + 1) (bytes)", .bytes(box)))
            s.append(.init("DES_S\(i + 1)_32", "DES", "DES S-box S\(i + 1) (32-bit entries)", .words32(box.map(UInt32.init))))
        }
        s += [
            .init("SHA256_K", "SHA-256", "SHA-224/256 round constants", .words32(sha256K)),
            .init("SHA256_IV", "SHA-256", "SHA-256 initial hash value", .words32(sha256IV)),
            .init("SHA224_IV", "SHA-224", "SHA-224 initial hash value", .words32(sha224IV)),
            .init("SHA512_K", "SHA-512", "SHA-384/512 round constants", .words64(sha512K)),
            .init("SHA512_IV", "SHA-512", "SHA-512 initial hash value", .words64(sha512IV)),
            .init("SHA384_IV", "SHA-384", "SHA-384 initial hash value", .words64(sha384IV)),
            .init("SHA1_IV", "SHA-1", "SHA-1 initial hash value", .words32(sha1IV)),
            .init("MD5_T", "MD5", "MD5 sine table T[1…64]", .words32(md5T)),
            .init("MD5_IV", "MD5", "MD5/MD4 initial state (also the start of SHA-1's)", .words32(md5IV), confidence: .medium),
            .init("SHA256_IV_imm", "SHA-256", "SHA-256 initial hash value loaded by code", .scattered32(sha256IV, window: 160)),
            .init("SHA1_IV_imm", "SHA-1", "SHA-1 initial hash value loaded by code", .scattered32(sha1IV, window: 128)),
            .init("MD5_IV_imm", "MD5", "MD5/MD4 initial state loaded by code", .scattered32(md5IV, window: 96), confidence: .medium),
            .init("SHA1_K_imm", "SHA-1", "SHA-1 round constants in code", .scattered32(sha1K, window: 4096), confidence: .medium),
            .init("CRC32_Table", "CRC32", "CRC-32 (IEEE 802.3, reflected 0xEDB88320) table", .words32(crc32Table)),
            .init("CRC32C_Table", "CRC32C", "CRC-32C (Castagnoli, reflected 0x82F63B78) table", .words32(crc32cTable)),
            .init("CRC32_MSB_Table", "CRC32", "CRC-32 MSB-first (0x04C11DB7, bzip2/MPEG-2) table", .words32(crc32NormalTable)),
            .init("ChaCha_Sigma", "ChaCha/Salsa20", "\"expand 32-byte k\" constant", .bytes(Array("expand 32-byte k".utf8))),
            .init("ChaCha_Tau", "ChaCha/Salsa20", "\"expand 16-byte k\" constant", .bytes(Array("expand 16-byte k".utf8))),
            .init("ChaCha_Sigma_imm", "ChaCha/Salsa20", "\"expand 32-byte k\" words loaded by code",
                  .scattered32([0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574], window: 128)),
            .init("Blowfish_P", "Blowfish", "Blowfish P-array initial value", .words32(blowfishP)),
            .init("Blowfish_S1", "Blowfish", "Blowfish S-box 1 (start)", .words32(blowfishS1Start)),
            .init("RC5_RC6_PQ", "RC5/RC6", "RC5/RC6 key-schedule magic P32/Q32", .scattered32([0xb7e1_5163, 0x9e37_79b9], window: 256), confidence: .medium),
            .init("TEA_Delta", "TEA/XTEA", "TEA/XTEA delta 0x9E3779B9 (also golden-ratio hashing)", .scattered32([0x9e37_79b9], window: 0), confidence: .low),
            .init("TEA_DecryptSum", "TEA", "TEA decryption start sum 0xC6EF3720 (delta·32)", .scattered32([0xc6ef_3720], window: 0), confidence: .low),
            .init("Base64_Alphabet", "Base64", "Base64 alphabet", .bytes(base64Alphabet)),
            .init("Base64URL_Alphabet", "Base64", "Base64url alphabet", .bytes(base64URLAlphabet)),
            .init("zlib_LengthBase", "zlib", "Deflate length base table (inftrees.c lbase)", .words16(zlibLengthBase)),
            .init("zlib_DistanceBase", "zlib", "Deflate distance base table (inftrees.c dbase)", .words16(zlibDistanceBase)),
            .init("zlib_LengthBase_32", "zlib", "Deflate length base table (32-bit entries)", .words32(zlibLengthBase.map(UInt32.init))),
            .init("zlib_DistanceBase_32", "zlib", "Deflate distance base table (32-bit entries)", .words32(zlibDistanceBase.map(UInt32.init))),
            .init("Deflate_CLOrder", "zlib", "Deflate code-length code order", .words16(deflateCodeLengthOrder), confidence: .medium),
            .init("Deflate_CLOrder_8", "zlib", "Deflate code-length code order (bytes)", .bytes(deflateCodeLengthOrder.map { UInt8($0) }), confidence: .medium),
        ]
        return s
    }
}
