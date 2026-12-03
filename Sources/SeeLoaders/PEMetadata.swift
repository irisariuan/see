public import SeeCore
import Foundation

// PE metadata beyond what loading needs: resources (.rsrc), the load-config directory (CFG and
// SEH tables, CHPE/ARM64EC metadata), bound imports, delay imports, TLS callbacks and the Rich
// header. Read on demand from the mapped file (`PELoader.metadata(file:)`); the loader also uses
// the load-config tables to seed function starts and name well-known slots.

/// Decoded PE metadata (docs/pe.md).
public struct PEMetadata: Sendable, Hashable, Codable {
    public struct RichEntry: Sendable, Hashable, Codable {
        public var productID: UInt16
        public var build: UInt16
        public var count: UInt32
        /// Tool name for well-known product ids (`Utc1900_CPP`, `Linker1400`, …), else nil.
        public var product: String?
    }
    public struct RichHeader: Sendable, Hashable, Codable {
        public var key: UInt32
        public var checksumValid: Bool
        public var entries: [RichEntry]
    }
    public struct BoundImport: Sendable, Hashable, Codable {
        public var dll: String
        public var timeDateStamp: UInt32
        public var forwarders: [String]
    }
    public struct DelayImport: Sendable, Hashable, Codable {
        public var dll: String
        public var moduleHandle: Address?
        public var iat: Address
        public var count: Int
    }
    public struct LoadConfig: Sendable, Hashable, Codable {
        public var size: UInt32
        public var timeDateStamp: UInt32
        public var securityCookie: Address?
        /// SafeSEH handler table (i386 only).
        public var seHandlers: [Address]
        public var guardFlags: UInt32
        public var guardCFCheckFunctionPointer: Address?
        public var guardCFDispatchFunctionPointer: Address?
        public var guardCFFunctions: [Address]
        /// Per-entry flags of the CFG function table (`IMAGE_GUARD_FLAG_FID_*`), parallel to `guardCFFunctions` when present.
        public var guardCFFunctionFlags: [UInt8]
        public var guardAddressTakenIATEntries: [Address]
        public var guardLongJumpTargets: [Address]
        public var guardEHContinuationTargets: [Address]
        public var guardXFGCheckFunctionPointer: Address?
        public var guardXFGDispatchFunctionPointer: Address?
        public var dynamicValueRelocTable: Address?
        public var chpeMetadata: Address?
        public var volatileMetadata: Address?
        public var enclaveConfiguration: Address?
        /// Names of the `IMAGE_GUARD_*` bits set in `guardFlags`.
        public var guardFlagNames: [String]
    }
    /// ARM64EC / ARM64X hybrid metadata (`IMAGE_ARM64EC_METADATA`, from `CHPEMetadataPointer`).
    public struct Hybrid: Sendable, Hashable, Codable {
        public struct CodeRange: Sendable, Hashable, Codable {
            public enum Kind: String, Sendable, Codable { case arm64, arm64ec, x64 }
            public var start: Address
            public var end: Address
            public var kind: Kind
        }
        /// "ARM64EC" (AMD64 machine with ARM64EC code) or "ARM64X" (ARM64 machine with a hybrid view).
        public var kind: String
        public var version: UInt32
        public var codeRanges: [CodeRange]
        /// `__os_arm64x_dispatch_*` pointer slots, the auxiliary IAT and other named fields.
        public var fields: [String: Address]
        /// Code-range → entry-point thunks (`CodeRangesToEntryPoints`).
        public var entryPoints: [Address: Address]
        /// Redirection metadata: ARM64EC function → x64 exit thunk.
        public var redirections: [Address: Address]
    }
    public struct Resource: Sendable, Hashable, Codable {
        public var type: String
        public var name: String
        public var language: UInt32
        public var address: Address
        public var size: UInt32
        public var codePage: UInt32
    }
    public struct Icon: Sendable, Hashable, Codable {
        public var group: String
        public var id: UInt16
        public var width: Int
        public var height: Int
        public var bitCount: UInt16
        public var size: UInt32
    }
    public struct VersionInfo: Sendable, Hashable, Codable {
        public var fileVersion: String?
        public var productVersion: String?
        public var fileFlags: UInt32
        public var fileOS: UInt32
        public var fileType: UInt32
        /// StringFileInfo values (`CompanyName`, `FileDescription`, `OriginalFilename`, …) of the first table.
        public var strings: [String: String]
        /// The StringFileInfo table key (`040904B0`: language and code page).
        public var stringTable: String?
        /// VarFileInfo `Translation` pairs (language, code page).
        public var translations: [UInt32]
    }

    /// One WIN_CERTIFICATE of the security directory (directory 4, a file offset).
    public struct Certificate: Sendable, Hashable, Codable {
        public var fileOffset: Int
        public var length: UInt32
        public var revision: UInt16
        /// 1 X.509, 2 PKCS#7 SignedData (Authenticode), 3 reserved, 4 TS stack signed.
        public var type: UInt16
    }

    public var machine: UInt16
    public var timeDateStamp: UInt32
    public var checksum: UInt32
    public var dllCharacteristics: UInt16
    public var rich: RichHeader?
    public var boundImports: [BoundImport] = []
    public var delayImports: [DelayImport] = []
    public var tlsCallbacks: [Address] = []
    public var certificates: [Certificate] = []
    public var loadConfig: LoadConfig?
    public var hybrid: Hybrid?
    public var resources: [Resource] = []
    public var version: VersionInfo?
    public var manifest: String?
    /// RT_STRING entries: string id → text.
    public var strings: [UInt32: String] = [:]
    public var icons: [Icon] = []
    /// RT_MESSAGETABLE entries: message id → text.
    public var messages: [UInt32: String] = [:]

    /// Names of the `IMAGE_DLLCHARACTERISTICS_*` bits set (ASLR, NX, CFG, …).
    public var dllCharacteristicNames: [String] {
        let names: [(UInt16, String)] = [(0x20, "HIGH_ENTROPY_VA"), (0x40, "DYNAMIC_BASE"), (0x80, "FORCE_INTEGRITY"), (0x100, "NX_COMPAT"),
                                         (0x200, "NO_ISOLATION"), (0x400, "NO_SEH"), (0x800, "NO_BIND"), (0x1000, "APPCONTAINER"),
                                         (0x2000, "WDM_DRIVER"), (0x4000, "GUARD_CF"), (0x8000, "TERMINAL_SERVER_AWARE")]
        return names.filter { dllCharacteristics & $0.0 != 0 }.map(\.1)
    }
}

extension PELoader {
    static let dirResource = 2, dirLoadConfig = 10, dirBoundImport = 11

    /// Headers re-read for metadata decoding.
    struct Headers {
        var view: PEView
        var dirs: [(rva: UInt32, size: UInt32)]
        var machine: UInt16
        var peOffset: Int
        var timeDateStamp: UInt32
        var checksum: UInt32
        var dllCharacteristics: UInt16
    }

    static func headers(_ buf: UnsafeRawBufferPointer) -> Headers? {
        let r = ByteReader(buf)
        guard (try? r.peek(UInt16.self, at: 0)) == 0x5a4d, let lfanew = try? r.peek(UInt32.self, at: 0x3c) else { return nil }
        let peOff = Int(lfanew)
        guard peOff >= 4, peOff <= buf.count - 24, (try? r.peek(UInt32.self, at: peOff)) == 0x0000_4550 else { return nil }
        let coff = peOff + 4
        guard let machine = try? r.peek(UInt16.self, at: coff), let nsects = try? r.peek(UInt16.self, at: coff + 2),
              let stamp = try? r.peek(UInt32.self, at: coff + 4), let optSize = try? r.peek(UInt16.self, at: coff + 16),
              optSize >= 96, let magic = try? r.peek(UInt16.self, at: coff + 20), magic == 0x20b || magic == 0x10b else { return nil }
        let opt = coff + 20, is64 = magic == 0x20b
        let base: Address? = is64 ? try? r.peek(UInt64.self, at: opt + 24) : (try? r.peek(UInt32.self, at: opt + 28)).map { Address($0) }
        guard let base, let fileAlignment = try? r.peek(UInt32.self, at: opt + 36),
              let sizeOfHeaders = try? r.peek(UInt32.self, at: opt + 60),
              let checksum = try? r.peek(UInt32.self, at: opt + 64), let dllChars = try? r.peek(UInt16.self, at: opt + 70) else { return nil }
        let ndirOff = opt + (is64 ? 108 : 92)
        var dirs = [(rva: UInt32, size: UInt32)](repeating: (0, 0), count: 16)
        let ndirs = min(16, Int((try? r.peek(UInt32.self, at: ndirOff)) ?? 0))
        for i in 0..<ndirs where ndirOff + 4 + i * 8 + 8 <= opt + Int(optSize) {
            dirs[i] = (((try? r.peek(UInt32.self, at: ndirOff + 4 + i * 8)) ?? 0), ((try? r.peek(UInt32.self, at: ndirOff + 8 + i * 8)) ?? 0))
        }
        let secTable = opt + Int(optSize)
        guard nsects <= 96, secTable + Int(nsects) * 40 <= buf.count else { return nil }
        var raw: [RawSection] = []
        for i in 0..<Int(nsects) {
            let o = secTable + i * 40
            guard let vsize = try? r.peek(UInt32.self, at: o + 8), let va = try? r.peek(UInt32.self, at: o + 12),
                  let rawSize = try? r.peek(UInt32.self, at: o + 16), var rawPtr = try? r.peek(UInt32.self, at: o + 20),
                  let chars = try? r.peek(UInt32.self, at: o + 36) else { return nil }
            if fileAlignment >= 0x200 { rawPtr &= ~0x1ff }
            let virtualSize = vsize != 0 ? vsize : rawSize
            var fileSize = UInt64(chars & scnUninitData != 0 && chars & scnInitData == 0 ? 0 : min(alignUp(rawSize, fileAlignment), virtualSize))
            if rawPtr == 0 { fileSize = 0 }
            fileSize = min(fileSize, UInt64(max(0, buf.count - Int(rawPtr))))
            raw.append(RawSection(name: r.fixedString(at: o, length: 8), rva: va, virtualSize: virtualSize, fileOffset: rawPtr,
                                  fileSize: UInt32(fileSize), characteristics: chars))
        }
        let view = PEView(buf: buf, sections: raw, sizeOfHeaders: sizeOfHeaders, imageBase: base, is64: is64)
        return Headers(view: view, dirs: dirs, machine: machine, peOffset: peOff, timeDateStamp: stamp, checksum: checksum, dllCharacteristics: dllChars)
    }

    /// Decodes the metadata of the PE image in `file` at its preferred image base. nil when the
    /// file is not a PE image.
    public static func metadata(file: MappedFile) -> PEMetadata? {
        metadata(buf: file.bytes)
    }

    static func metadata(buf: UnsafeRawBufferPointer) -> PEMetadata? {
        guard let h = headers(buf) else { return nil }
        var m = PEMetadata(machine: h.machine, timeDateStamp: h.timeDateStamp, checksum: h.checksum, dllCharacteristics: h.dllCharacteristics)
        m.rich = richHeader(buf, peOffset: h.peOffset)
        m.boundImports = boundImports(buf, h: h)
        m.delayImports = delayImports(h)
        m.tlsCallbacks = tlsCallbacks(h)
        m.certificates = certificates(buf, h: h)
        m.loadConfig = loadConfig(h)
        m.hybrid = hybrid(h, loadConfig: m.loadConfig)
        decodeResources(h, into: &m)
        return m
    }

    // MARK: Rich header

    /// The `Rich` header between the DOS stub and the PE header: (product id, build, count)
    /// records XOR-ed with a key that is also a checksum of the DOS header and the records.
    static func richHeader(_ buf: UnsafeRawBufferPointer, peOffset: Int) -> PEMetadata.RichHeader? {
        func u32(_ o: Int) -> UInt32 { buf.loadUnaligned(fromByteOffset: o, as: UInt32.self).littleEndian }
        let limit = min(peOffset, buf.count) - 8
        guard limit >= 0x40 else { return nil }
        var richAt: Int?
        var o = limit
        while o >= 0x40 {
            if u32(o) == 0x6863_6952 { richAt = o; break } // "Rich"
            o -= 4
        }
        guard let rich = richAt else { return nil }
        let key = u32(rich + 4)
        var dans: Int?
        o = rich - 4
        while o >= 0x40 {
            if u32(o) ^ key == 0x536e_6144 { dans = o; break } // "DanS"
            o -= 4
        }
        guard let start = dans, start + 16 <= rich else { return nil }
        var entries: [PEMetadata.RichEntry] = []
        var p = start + 16
        while p + 8 <= rich {
            let comp = u32(p) ^ key, count = u32(p + 4) ^ key
            let id = UInt16(comp >> 16), build = UInt16(comp & 0xffff)
            entries.append(.init(productID: id, build: build, count: count, product: richProductName(id)))
            p += 8
        }
        // Checksum: the offset of DanS, plus every byte before it rotated by its offset (e_lfanew
        // skipped), plus each record rotated by its count.
        func rol(_ v: UInt32, _ n: UInt32) -> UInt32 { let s = n & 31; return s == 0 ? v : (v << s) | (v >> (32 - s)) }
        var sum = UInt32(start)
        for i in 0..<start where !(0x3c...0x3f).contains(i) { sum = sum &+ rol(UInt32(buf[i]), UInt32(i)) }
        for e in entries { sum = sum &+ rol(UInt32(e.productID) << 16 | UInt32(e.build), e.count) }
        return .init(key: key, checksumValid: sum == key, entries: entries)
    }

    /// Well-known Rich product ids (from the MSVC toolchain's `prodid` table).
    static func richProductName(_ id: UInt16) -> String? {
        switch id {
        case 0x0001: "Import0"
        case 0x0002: "Linker510"
        case 0x0004: "Linker600"
        case 0x005d: "Utc1310_C"
        case 0x005e: "Utc1310_CPP"
        case 0x0078: "Linker800"
        case 0x0083: "Utc1400_C"
        case 0x0084: "Utc1400_CPP"
        case 0x0091: "Linker900"
        case 0x0093: "Import900"
        case 0x0095: "Utc1500_C"
        case 0x0096: "Utc1500_CPP"
        case 0x009a: "Cvtres900"
        case 0x009d: "Linker1000"
        case 0x009e: "Masm1000"
        case 0x00aa: "Utc1600_C"
        case 0x00ab: "Utc1600_CPP"
        case 0x00c7: "Linker1100"
        case 0x00ce: "Utc1700_C"
        case 0x00cf: "Utc1700_CPP"
        case 0x00d2: "Linker1200"
        case 0x00dc: "Utc1800_C"
        case 0x00dd: "Utc1800_CPP"
        case 0x00ff: "Cvtres1400"
        case 0x0101: "Export1400"
        case 0x0102: "Linker1400"
        case 0x0103: "Masm1400"
        case 0x0104: "Utc1900_C"
        case 0x0105: "Utc1900_CPP"
        case 0x0106: "Utc1900_C_LTCG"
        case 0x0107: "Utc1900_CPP_LTCG"
        default: nil
        }
    }

    // MARK: Imports, TLS

    /// IMAGE_BOUND_IMPORT_DESCRIPTORs (data directory 11; usually in the headers).
    static func boundImports(_ buf: UnsafeRawBufferPointer, h: Headers) -> [PEMetadata.BoundImport] {
        let d = h.dirs[dirBoundImport]
        guard d.rva != 0, d.size >= 8, let base = h.view.offset(rva: d.rva) else { return [] }
        let end = min(buf.count, base + Int(d.size))
        func u16(_ o: Int) -> UInt16 { buf.loadUnaligned(fromByteOffset: o, as: UInt16.self).littleEndian }
        func u32(_ o: Int) -> UInt32 { buf.loadUnaligned(fromByteOffset: o, as: UInt32.self).littleEndian }
        func name(_ off: UInt16) -> String { ByteReader(buf).cString(at: base + Int(off), limit: 256) ?? "?" }
        var out: [PEMetadata.BoundImport] = []
        var o = base
        while o + 8 <= end, out.count < 4096 {
            let stamp = u32(o), nameOff = u16(o + 4), nfwd = Int(u16(o + 6))
            if stamp == 0 && nameOff == 0 { break }
            o += 8
            var fwd: [String] = []
            for _ in 0..<nfwd where o + 8 <= end {
                fwd.append(name(u16(o + 4)))
                o += 8
            }
            out.append(.init(dll: name(nameOff), timeDateStamp: stamp, forwarders: fwd))
        }
        return out
    }

    static func delayImports(_ h: Headers) -> [PEMetadata.DelayImport] {
        let v = h.view
        var d = h.dirs[dirDelayImport].rva
        guard d != 0 else { return [] }
        var out: [PEMetadata.DelayImport] = []
        let ptr = UInt32(v.is64 ? 8 : 4)
        for _ in 0..<4096 {
            guard let attrs = v.u32(rva: d), let nameV = v.u32(rva: d + 4), let hmod = v.u32(rva: d + 8),
                  let iatV = v.u32(rva: d + 12), let intV = v.u32(rva: d + 16) else { break }
            if nameV == 0 && iatV == 0 { break }
            let base = attrs & 1 == 0 ? UInt32(truncatingIfNeeded: v.imageBase) : 0
            var n = 0
            let table = intV != 0 ? intV &- base : iatV &- base
            while n < 65536, let e = v.pointer(rva: table &+ UInt32(n) &* ptr), e != 0 { n += 1 }
            out.append(.init(dll: v.cString(rva: nameV &- base) ?? "?", moduleHandle: hmod == 0 ? nil : v.imageBase + Address(hmod &- base),
                             iat: v.imageBase + Address(iatV &- base), count: n))
            d += 32
        }
        return out
    }

    /// The attribute certificate table: 8-aligned WIN_CERTIFICATE records at a file offset.
    static func certificates(_ buf: UnsafeRawBufferPointer, h: Headers) -> [PEMetadata.Certificate] {
        let d = h.dirs[4]
        guard d.rva != 0, d.size >= 8, Int(d.rva) < buf.count else { return [] }
        let end = min(buf.count, Int(d.rva) + Int(d.size))
        var out: [PEMetadata.Certificate] = []
        var o = Int(d.rva)
        while o + 8 <= end, out.count < 64 {
            let len = buf.loadUnaligned(fromByteOffset: o, as: UInt32.self).littleEndian
            guard len >= 8, o + Int(len) <= end else { break }
            out.append(.init(fileOffset: o, length: len, revision: buf.loadUnaligned(fromByteOffset: o + 4, as: UInt16.self).littleEndian,
                             type: buf.loadUnaligned(fromByteOffset: o + 6, as: UInt16.self).littleEndian))
            o += (Int(len) + 7) & ~7
        }
        return out
    }

    static func tlsCallbacks(_ h: Headers) -> [Address] {
        let v = h.view
        guard h.dirs[dirTLS].rva != 0, let cbVA = v.pointer(rva: h.dirs[dirTLS].rva + (v.is64 ? 24 : 12)), cbVA > v.imageBase else { return [] }
        var out: [Address] = []
        let ptr = UInt64(v.is64 ? 8 : 4)
        for i in 0..<UInt64(256) {
            let at = cbVA - v.imageBase + i * ptr
            guard at < UInt64(UInt32.max), let cb = v.pointer(rva: UInt32(at)), cb != 0 else { break }
            out.append(h.machine == machineARMNT ? cb & ~1 : cb)
        }
        return out
    }

    // MARK: Load config

    /// IMAGE_LOAD_CONFIG_DIRECTORY32/64. Fields past the structure's own `Size` are absent.
    static func loadConfig(_ h: Headers) -> PEMetadata.LoadConfig? {
        let v = h.view
        let dir = h.dirs[dirLoadConfig]
        guard dir.rva != 0, let size = v.u32(rva: dir.rva), size >= 0x40 else { return nil }
        let is64 = v.is64
        let ptr: UInt32 = is64 ? 8 : 4
        // Field offsets (64-bit, 32-bit).
        func at(_ o64: UInt32, _ o32: UInt32) -> UInt32 { is64 ? o64 : o32 }
        func field(_ o64: UInt32, _ o32: UInt32) -> UInt64? {
            let o = at(o64, o32)
            guard o + ptr <= size, let x = v.pointer(rva: dir.rva + o), x != 0 else { return nil }
            return x
        }
        func u32(_ o64: UInt32, _ o32: UInt32) -> UInt32? {
            let o = at(o64, o32)
            guard o + 4 <= size else { return nil }
            return v.u32(rva: dir.rva + o)
        }
        let guardFlags = u32(0x90, 0x58) ?? 0
        let stride = 4 + Int((guardFlags >> 28) & 0xf)
        /// A table of RVAs (with `stride`-byte entries) given by VA and count fields.
        func table(_ va: UInt64?, _ count: UInt64?, stride: Int, flags: inout [UInt8]) -> [Address] {
            guard let va, let count, va > v.imageBase, va - v.imageBase < UInt64(UInt32.max) else { return [] }
            let rva0 = UInt32(va - v.imageBase)
            var out: [Address] = []
            for i in 0..<min(count, 1 << 20) {
                let e = rva0 &+ UInt32(i) &* UInt32(stride)
                guard let rva = v.u32(rva: e) else { break }
                out.append(v.imageBase + Address(h.machine == machineARMNT ? rva & ~1 : rva))
                if stride > 4, let f = v.u8(rva: e + 4) { flags.append(f) }
            }
            return out
        }
        var none: [UInt8] = [], cfFlags: [UInt8] = []
        let seh = is64 ? [] : table(field(0, 0x40), field(0, 0x44), stride: 4, flags: &none)
        let cf = table(field(0x80, 0x50), field(0x88, 0x54), stride: stride, flags: &cfFlags)
        let iat = table(field(0xa0, 0x68), field(0xa8, 0x6c), stride: stride, flags: &none)
        let lj = table(field(0xb0, 0x70), field(0xb8, 0x74), stride: stride, flags: &none)
        let eh = table(field(0x108, 0xa4), field(0x110, 0xa8), stride: stride, flags: &none)
        let flagNames: [(UInt32, String)] = [
            (0x100, "CF_INSTRUMENTED"), (0x200, "CFW_INSTRUMENTED"), (0x400, "CF_FUNCTION_TABLE_PRESENT"), (0x800, "SECURITY_COOKIE_UNUSED"),
            (0x1000, "PROTECT_DELAYLOAD_IAT"), (0x2000, "DELAYLOAD_IAT_IN_ITS_OWN_SECTION"), (0x4000, "CF_EXPORT_SUPPRESSION_INFO_PRESENT"),
            (0x8000, "CF_ENABLE_EXPORT_SUPPRESSION"), (0x10000, "CF_LONGJUMP_TABLE_PRESENT"), (0x20000, "RF_INSTRUMENTED"),
            (0x40000, "RF_ENABLE"), (0x80000, "RF_STRICT"), (0x100000, "RETPOLINE_PRESENT"), (0x400000, "EH_CONTINUATION_TABLE_PRESENT"),
            (0x800000, "XFG_ENABLED"), (0x1000000, "CASTGUARD_PRESENT"), (0x2000000, "MEMCPY_PRESENT"),
        ]
        return .init(size: size, timeDateStamp: v.u32(rva: dir.rva + 4) ?? 0, securityCookie: field(0x58, 0x3c), seHandlers: seh,
                     guardFlags: guardFlags, guardCFCheckFunctionPointer: field(0x70, 0x48), guardCFDispatchFunctionPointer: field(0x78, 0x4c),
                     guardCFFunctions: cf, guardCFFunctionFlags: cfFlags, guardAddressTakenIATEntries: iat, guardLongJumpTargets: lj,
                     guardEHContinuationTargets: eh, guardXFGCheckFunctionPointer: field(0x118, 0xb0),
                     guardXFGDispatchFunctionPointer: field(0x120, 0xb4), dynamicValueRelocTable: field(0xc0, 0x78),
                     chpeMetadata: field(0xc8, 0x7c), volatileMetadata: field(0x100, 0xa0), enclaveConfiguration: field(0xf8, 0x9c),
                     guardFlagNames: flagNames.filter { guardFlags & $0.0 != 0 }.map(\.1))
    }

    // MARK: ARM64EC / ARM64X

    /// `IMAGE_ARM64EC_METADATA` at the load config's `CHPEMetadataPointer`: the code map (ranges
    /// of ARM64, ARM64EC and x64 code), entry-point and redirection tables and the dispatch slots.
    static func hybrid(_ h: Headers, loadConfig lc: PEMetadata.LoadConfig?) -> PEMetadata.Hybrid? {
        guard h.machine == machineAMD64 || h.machine == machineARM64, let va = lc?.chpeMetadata, va > h.view.imageBase else { return nil }
        let v = h.view
        let m = UInt32(truncatingIfNeeded: va - v.imageBase)
        guard let version = v.u32(rva: m), let codeMap = v.u32(rva: m + 4), let codeMapCount = v.u32(rva: m + 8) else { return nil }
        var ranges: [PEMetadata.Hybrid.CodeRange] = []
        for i in 0..<min(codeMapCount, 1 << 16) {
            guard let start = v.u32(rva: codeMap + i * 8), let length = v.u32(rva: codeMap + i * 8 + 4) else { break }
            let kind: PEMetadata.Hybrid.CodeRange.Kind = switch start & 3 { case 0: .arm64; case 1: .arm64ec; default: .x64 }
            let s = v.imageBase + Address(start & ~3)
            ranges.append(.init(start: s, end: s + Address(length), kind: kind))
        }
        let names = ["CodeRangesToEntryPoints", "RedirectionMetadata", "__os_arm64x_dispatch_call_no_redirect", "__os_arm64x_dispatch_ret",
                     "__os_arm64x_dispatch_call", "__os_arm64x_dispatch_icall", "__os_arm64x_dispatch_icall_cfg", "AlternateEntryPoint",
                     "AuxiliaryIAT", "CodeRangesToEntryPointsCount", "RedirectionMetadataCount", "GetX64InformationFunctionPointer",
                     "SetX64InformationFunctionPointer", "ExtraRFETable", "ExtraRFETableSize", "__os_arm64x_dispatch_fptr", "AuxiliaryIATCopy"]
        var raw: [String: UInt32] = [:]
        for (k, n) in names.enumerated() { if let x = v.u32(rva: m + 12 + UInt32(k) * 4), x != 0 { raw[n] = x } }
        var fields: [String: Address] = [:]
        for (n, x) in raw where !n.hasSuffix("Count") && n != "ExtraRFETableSize" { fields[n] = v.imageBase + Address(x) }
        var entries: [Address: Address] = [:]
        if let t = raw["CodeRangesToEntryPoints"], let n = raw["CodeRangesToEntryPointsCount"] {
            for i in 0..<min(n, 1 << 16) {
                guard let s = v.u32(rva: t + i * 12), let ep = v.u32(rva: t + i * 12 + 8) else { break }
                entries[v.imageBase + Address(s)] = v.imageBase + Address(ep)
            }
        }
        var redirections: [Address: Address] = [:]
        if let t = raw["RedirectionMetadata"], let n = raw["RedirectionMetadataCount"] {
            for i in 0..<min(n, 1 << 16) {
                guard let src = v.u32(rva: t + i * 8), let dst = v.u32(rva: t + i * 8 + 4) else { break }
                redirections[v.imageBase + Address(src)] = v.imageBase + Address(dst)
            }
        }
        return .init(kind: h.machine == machineAMD64 ? "ARM64EC" : "ARM64X", version: version, codeRanges: ranges, fields: fields,
                     entryPoints: entries, redirections: redirections)
    }

    // MARK: Resources

    static func resourceTypeName(_ id: UInt32) -> String {
        switch id {
        case 1: "CURSOR"; case 2: "BITMAP"; case 3: "ICON"; case 4: "MENU"; case 5: "DIALOG"; case 6: "STRING"
        case 7: "FONTDIR"; case 8: "FONT"; case 9: "ACCELERATOR"; case 10: "RCDATA"; case 11: "MESSAGETABLE"
        case 12: "GROUP_CURSOR"; case 14: "GROUP_ICON"; case 16: "VERSION"; case 17: "DLGINCLUDE"; case 19: "PLUGPLAY"
        case 20: "VXD"; case 21: "ANICURSOR"; case 22: "ANIICON"; case 23: "HTML"; case 24: "MANIFEST"
        default: "#\(id)"
        }
    }

    /// Walks the three-level resource tree (type → name → language) and decodes version info,
    /// manifests, string tables, message tables and icon groups.
    static func decodeResources(_ h: Headers, into m: inout PEMetadata) {
        let v = h.view
        let root = h.dirs[dirResource].rva
        guard root != 0 else { return }
        func name(_ e: UInt32, numeric: inout UInt32?) -> String {
            if e & 0x8000_0000 != 0 {
                let o = root &+ (e & 0x7fff_ffff)
                guard let len = v.u16(rva: o) else { return "?" }
                var units: [UInt16] = []
                for i in 0..<UInt32(min(len, 512)) { units.append(v.u16(rva: o + 2 + i * 2) ?? 0) }
                return String(decoding: units, as: UTF16.self)
            }
            numeric = e
            return "#\(e)"
        }
        func entries(_ dir: UInt32) -> [(name: UInt32, target: UInt32)] {
            guard let named = v.u16(rva: dir + 12), let ids = v.u16(rva: dir + 14) else { return [] }
            return (0..<min(Int(named) + Int(ids), 4096)).compactMap { i in
                let e = dir + 16 + UInt32(i) * 8
                guard let n = v.u32(rva: e), let t = v.u32(rva: e + 4) else { return nil }
                return (n, t)
            }
        }
        var visited = Set<UInt32>()
        for (tn, tt) in entries(root) where tt & 0x8000_0000 != 0 {
            var typeID: UInt32?
            let typeName = name(tn, numeric: &typeID)
            let type = typeID.map(resourceTypeName) ?? typeName
            let nameDir = root &+ (tt & 0x7fff_ffff)
            guard visited.insert(nameDir).inserted else { continue }
            for (nn, nt) in entries(nameDir) {
                var nameID: UInt32?
                let resName = name(nn, numeric: &nameID)
                // Leaves either directly under the name (malformed but seen) or per language.
                var leaves: [(UInt32, UInt32)] = []
                if nt & 0x8000_0000 != 0 {
                    let langDir = root &+ (nt & 0x7fff_ffff)
                    guard visited.insert(langDir).inserted else { continue }
                    leaves = entries(langDir).filter { $0.target & 0x8000_0000 == 0 }.map { ($0.name, $0.target) }
                } else {
                    leaves = [(0, nt)]
                }
                for (lang, leaf) in leaves {
                    let d = root &+ leaf
                    guard let rva = v.u32(rva: d), let size = v.u32(rva: d + 4), let cp = v.u32(rva: d + 8) else { continue }
                    m.resources.append(.init(type: type, name: resName, language: lang, address: v.imageBase + Address(rva), size: size, codePage: cp))
                    guard let off = v.offset(rva: rva), size > 0, off + Int(size) <= v.buf.count else { continue }
                    let bytes = UnsafeRawBufferPointer(rebasing: v.buf[off..<(off + Int(size))])
                    switch typeID {
                    case 16: if m.version == nil { m.version = versionInfo(bytes) }
                    case 24: if m.manifest == nil { m.manifest = manifestText(bytes) }
                    case 6: if let n = nameID, n > 0 { stringTable(bytes, block: n, into: &m.strings) }
                    case 11: messageTable(bytes, into: &m.messages)
                    case 14: m.icons += iconGroup(bytes, group: resName)
                    default: break
                    }
                }
            }
        }
    }

    static func manifestText(_ b: UnsafeRawBufferPointer) -> String? {
        var bytes = Array(b)
        if bytes.starts(with: [0xef, 0xbb, 0xbf]) { bytes.removeFirst(3) }
        if bytes.starts(with: [0xff, 0xfe]) {
            let units = stride(from: 2, to: bytes.count - 1, by: 2).map { UInt16(bytes[$0]) | UInt16(bytes[$0 + 1]) << 8 }
            return String(decoding: units, as: UTF16.self)
        }
        while bytes.last == 0 { bytes.removeLast() }
        return String(bytes: bytes, encoding: .utf8) ?? String(decoding: bytes, as: UTF8.self)
    }

    /// RT_STRING block `n` holds strings `(n − 1) × 16 … (n − 1) × 16 + 15`, each a length-prefixed UTF-16 string.
    static func stringTable(_ b: UnsafeRawBufferPointer, block: UInt32, into out: inout [UInt32: String]) {
        var o = 0
        for i in 0..<UInt32(16) {
            guard o + 2 <= b.count else { break }
            let len = Int(b.loadUnaligned(fromByteOffset: o, as: UInt16.self).littleEndian)
            o += 2
            guard o + len * 2 <= b.count else { break }
            if len > 0 {
                let units = (0..<len).map { b.loadUnaligned(fromByteOffset: o + $0 * 2, as: UInt16.self).littleEndian }
                out[(block - 1) * 16 + i] = String(decoding: units, as: UTF16.self)
            }
            o += len * 2
        }
    }

    /// MESSAGE_RESOURCE_DATA: blocks of (low id, high id, offset); entries (length, flags, text),
    /// UTF-16 when flags bit 0 is set, otherwise ANSI.
    static func messageTable(_ b: UnsafeRawBufferPointer, into out: inout [UInt32: String]) {
        func u16(_ o: Int) -> UInt16 { b.loadUnaligned(fromByteOffset: o, as: UInt16.self).littleEndian }
        func u32(_ o: Int) -> UInt32 { b.loadUnaligned(fromByteOffset: o, as: UInt32.self).littleEndian }
        guard b.count >= 4 else { return }
        let blocks = min(Int(u32(0)), 4096)
        for k in 0..<blocks {
            let bo = 4 + k * 12
            guard bo + 12 <= b.count else { break }
            let low = u32(bo), high = u32(bo + 4)
            var o = Int(u32(bo + 8))
            guard high >= low, high - low < 1 << 16 else { continue }
            for id in low...high {
                guard o + 4 <= b.count else { break }
                let len = Int(u16(o)), flags = u16(o + 2)
                guard len >= 4, o + len <= b.count else { break }
                let text: String
                if flags & 1 != 0 {
                    text = String(decoding: stride(from: o + 4, to: o + len - 1, by: 2).map { u16($0) }, as: UTF16.self)
                } else {
                    text = String(decoding: Array(b[(o + 4)..<(o + len)]), as: UTF8.self)
                }
                out[id] = text.trimmingCharacters(in: CharacterSet(charactersIn: "\0\r\n"))
                o += len
            }
        }
    }

    /// GRPICONDIR: (reserved, type, count) then 14-byte entries ending in the RT_ICON id.
    static func iconGroup(_ b: UnsafeRawBufferPointer, group: String) -> [PEMetadata.Icon] {
        guard b.count >= 6 else { return [] }
        let count = Int(b.loadUnaligned(fromByteOffset: 4, as: UInt16.self).littleEndian)
        return (0..<min(count, 256)).compactMap { i in
            let o = 6 + i * 14
            guard o + 14 <= b.count else { return nil }
            let w = Int(b[o]), hgt = Int(b[o + 1])
            return .init(group: group, id: b.loadUnaligned(fromByteOffset: o + 12, as: UInt16.self).littleEndian,
                         width: w == 0 ? 256 : w, height: hgt == 0 ? 256 : hgt,
                         bitCount: b.loadUnaligned(fromByteOffset: o + 6, as: UInt16.self).littleEndian,
                         size: b.loadUnaligned(fromByteOffset: o + 8, as: UInt32.self).littleEndian)
        }
    }

    /// VS_VERSIONINFO: a tree of (wLength, wValueLength, wType, key, padding, value, children)
    /// blocks holding VS_FIXEDFILEINFO, StringFileInfo and VarFileInfo.
    static func versionInfo(_ b: UnsafeRawBufferPointer) -> PEMetadata.VersionInfo? {
        struct Block { var key: String; var value: Range<Int>; var children: Range<Int>; var isText: Bool }
        func u16(_ o: Int) -> UInt16 { b.loadUnaligned(fromByteOffset: o, as: UInt16.self).littleEndian }
        func u32(_ o: Int) -> UInt32 { b.loadUnaligned(fromByteOffset: o, as: UInt32.self).littleEndian }
        func align4(_ o: Int) -> Int { (o + 3) & ~3 }
        func block(at o: Int, end: Int) -> Block? {
            guard o + 6 <= end else { return nil }
            let len = Int(u16(o)), valueLen = Int(u16(o + 2)), type = u16(o + 4)
            guard len >= 6, o + len <= end else { return nil }
            var k = o + 6
            var units: [UInt16] = []
            while k + 2 <= o + len, u16(k) != 0 { units.append(u16(k)); k += 2 }
            k = align4(k + 2)
            let valueBytes = type == 1 ? valueLen * 2 : valueLen
            let valueEnd = min(o + len, k + valueBytes)
            return Block(key: String(decoding: units, as: UTF16.self), value: k..<max(k, valueEnd),
                         children: min(o + len, align4(valueEnd))..<(o + len), isText: type == 1)
        }
        func children(_ r: Range<Int>) -> [Block] {
            var out: [Block] = []
            var o = r.lowerBound
            while o < r.upperBound, let c = block(at: o, end: r.upperBound) {
                out.append(c)
                o = align4(o + Int(u16(o)))
                if out.count > 4096 { break }
            }
            return out
        }
        guard let top = block(at: 0, end: b.count), top.key == "VS_VERSION_INFO" else { return nil }
        var info = PEMetadata.VersionInfo(fileFlags: 0, fileOS: 0, fileType: 0, strings: [:], translations: [])
        if top.value.count >= 52, u32(top.value.lowerBound) == 0xfeef_04bd {
            let f = top.value.lowerBound
            func ver(_ ms: UInt32, _ ls: UInt32) -> String { "\(ms >> 16).\(ms & 0xffff).\(ls >> 16).\(ls & 0xffff)" }
            info.fileVersion = ver(u32(f + 8), u32(f + 12))
            info.productVersion = ver(u32(f + 16), u32(f + 20))
            info.fileFlags = u32(f + 24) & u32(f + 28)
            info.fileOS = u32(f + 32)
            info.fileType = u32(f + 36)
        }
        for c in children(top.children) {
            if c.key == "StringFileInfo" {
                for table in children(c.children) {
                    if info.stringTable == nil { info.stringTable = table.key }
                    guard info.stringTable == table.key else { continue }
                    for s in children(table.children) {
                        var units: [UInt16] = []
                        var o = s.value.lowerBound
                        while o + 2 <= s.value.upperBound, u16(o) != 0 { units.append(u16(o)); o += 2 }
                        info.strings[s.key] = String(decoding: units, as: UTF16.self)
                    }
                }
            } else if c.key == "VarFileInfo" {
                for t in children(c.children) where t.key == "Translation" {
                    var o = t.value.lowerBound
                    while o + 4 <= t.value.upperBound { info.translations.append(UInt32(u16(o)) << 16 | UInt32(u16(o + 2))); o += 4 }
                }
            }
        }
        return info
    }
}
