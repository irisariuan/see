import SeeCore
import SeeLoaders
import Foundation

/// Finds string literals: C-string sections (split on NUL), ObjC name sections, CFString
/// constants, UTF-16 literals, and printable runs in read-only data. Large NUL-separated sections
/// are split into NUL-aligned chunks so one big `__cstring` does not serialise the scan; all
/// pieces scan in parallel and are concatenated in address order.
enum StringFinder {
    /// Bytes per chunk when splitting NUL-separated sections.
    static let chunkBytes = 256 * 1024

    struct Piece {
        var section: Section
        /// Byte range inside the section (whole section for kinds that are not split).
        var range: Range<Int>
    }

    /// What to scan (the `strings` analyzer's options). The defaults are auto-analysis.
    struct Config: Sendable {
        /// Shortest printable run accepted in read-only data (`__const`, `.rodata`).
        var dataMinLength = 5
        var scanConstData = true
        var utf16 = true
        var cfStrings = true
    }

    static func find(in image: LoadedImage, config: Config = Config()) -> [StringLiteral] {
        let sections = image.sections.filter {
            switch $0.kind {
            case .cstrings, .objcMethodNames, .objcClassNames: true
            case .cfStrings: config.cfStrings
            case .utf16Strings: config.utf16
            case .constData: config.scanConstData
            default: false
            }
        }
        var pieces: [Piece] = []
        for sec in sections {
            let size = Int(sec.size)
            switch sec.kind {
            case .cstrings, .objcMethodNames, .objcClassNames, .constData:
                guard size > chunkBytes, let bytes = image.bytes(at: sec.address, count: size) else { fallthrough }
                // Each chunk starts right after a NUL, so no string straddles two chunks.
                var lo = 0
                while lo < size {
                    var hi = min(size, lo + chunkBytes)
                    while hi < size, bytes[hi - 1] != 0 { hi += 1 }
                    pieces.append(Piece(section: sec, range: lo..<hi))
                    lo = hi
                }
            default:
                pieces.append(Piece(section: sec, range: 0..<size))
            }
        }
        let results = Parallel.map(count: pieces.count) { i in scan(pieces[i], image: image, config: config) }
        return results.flatMap { $0 }
    }

    static func scan(_ piece: Piece, image: LoadedImage, config: Config = Config()) -> [StringLiteral] {
        let sec = piece.section
        guard piece.range.count != Int(sec.size) else { return scan(sec, image: image, config: config) }
        guard let all = image.bytes(at: sec.address, count: Int(sec.size)) else { return [] }
        let bytes = UnsafeRawBufferPointer(rebasing: all[piece.range])
        let base = sec.address + UInt64(piece.range.lowerBound)
        let name = sec.fullName
        switch sec.kind {
        case .constData: return cStrings(bytes, base: base, minLength: config.dataMinLength, section: name, requirePrintable: true)
        default: return cStrings(bytes, base: base, minLength: 1, section: name, requirePrintable: false)
        }
    }

    /// Labels for many strings, computed in parallel (same text as `label(for:)`).
    /// Re-read the NUL-separated strings around changed bytes: `range` is widened to the
    /// enclosing NULs inside its section. Returns the window scanned and the strings in it, or
    /// nil when the section holds no C strings (code, UTF-16, CFString, unknown data).
    static func rescan(_ range: Range<Address>, image: LoadedImage, config: Config = Config()) -> (window: Range<Address>, strings: [StringLiteral])? {
        guard let sec = image.section(containing: range.lowerBound) else { return nil }
        switch sec.kind {
        case .cstrings, .objcMethodNames, .objcClassNames: break
        case .constData: guard config.scanConstData else { return nil }
        default: return nil
        }
        let size = Int(sec.size)
        guard let bytes = image.bytes(at: sec.address, count: size) else { return nil }
        var lo = Int(range.lowerBound - sec.address)
        var hi = min(size, Int(min(range.upperBound, sec.address + sec.size) - sec.address))
        while lo > 0, bytes[lo - 1] != 0 { lo -= 1 }
        // Through the next NUL after the range (a NUL written at its end starts a new string).
        while hi < size { hi += 1; if bytes[hi - 1] == 0 { break } }
        let window = sec.address + UInt64(lo)..<sec.address + UInt64(hi)
        let b = UnsafeRawBufferPointer(rebasing: bytes[lo..<hi])
        let found = sec.kind == .constData
            ? cStrings(b, base: window.lowerBound, minLength: config.dataMinLength, section: sec.fullName, requirePrintable: true)
            : cStrings(b, base: window.lowerBound, minLength: 1, section: sec.fullName, requirePrintable: false)
        return (window, found)
    }

    static func labels(for strings: [StringLiteral]) -> [String] {
        Parallel.map(count: strings.count, grain: 512) { label(for: strings[$0]) }
    }

    static func scan(_ sec: Section, image: LoadedImage, config: Config = Config()) -> [StringLiteral] {
        guard sec.size > 0, let bytes = image.bytes(at: sec.address, count: Int(sec.size)) else { return [] }
        let name = sec.fullName
        switch sec.kind {
        case .cstrings, .objcMethodNames, .objcClassNames:
            return cStrings(bytes, base: sec.address, minLength: 1, section: name, requirePrintable: false)
        case .constData:
            return cStrings(bytes, base: sec.address, minLength: config.dataMinLength, section: name, requirePrintable: true)
        case .utf16Strings:
            return utf16Strings(bytes, base: sec.address, section: name)
        case .cfStrings:
            guard image.architecture.pointerSize == 8 else { return [] }
            var out: [StringLiteral] = []
            let count = Int(sec.size) / 32
            for i in 0..<count {
                let entry = sec.address + UInt64(i * 32)
                guard let ptr = image.pointer(at: entry + 16), let len = image.readInteger(UInt64.self, at: entry + 24),
                      let flags = image.readInteger(UInt64.self, at: entry + 8), len < 1 << 20 else { continue }
                let value: String?
                if flags & 0x10 != 0 || flags == 0x7d0 {
                    value = image.bytes(at: ptr, count: Int(len) * 2).map { b in
                        String(decoding: b.bindMemory(to: UInt16.self), as: UTF16.self)
                    }
                } else {
                    value = image.bytes(at: ptr, count: Int(len)).map { String(decoding: $0, as: UTF8.self) }
                }
                if let value { out.append(StringLiteral(address: entry, length: Int(len), encoding: .cfstring, value: value, section: name)) }
            }
            return out
        default:
            return []
        }
    }

    static func cStrings(_ b: UnsafeRawBufferPointer, base: Address, minLength: Int, section: String, requirePrintable: Bool) -> [StringLiteral] {
        var out: [StringLiteral] = []
        var start = 0
        var printable = true
        for i in 0..<b.count {
            let c = b[i]
            if c == 0 {
                let len = i - start
                if len >= minLength && (!requirePrintable || printable) {
                    let s = String(decoding: UnsafeRawBufferPointer(rebasing: b[start..<i]), as: UTF8.self)
                    out.append(StringLiteral(address: base + UInt64(start), length: len, encoding: .utf8, value: s, section: section))
                }
                start = i + 1
                printable = true
            } else if requirePrintable && !(c >= 0x20 && c < 0x7f || c == 0x09 || c == 0x0a || c == 0x0d) {
                printable = false
            }
        }
        return out
    }

    static func utf16Strings(_ b: UnsafeRawBufferPointer, base: Address, section: String) -> [StringLiteral] {
        var out: [StringLiteral] = []
        let units = b.count / 2
        var start = 0
        for i in 0..<units {
            let u = b.loadUnaligned(fromByteOffset: i * 2, as: UInt16.self)
            if u == 0 {
                if i > start {
                    let s = String(decoding: (start..<i).map { b.loadUnaligned(fromByteOffset: $0 * 2, as: UInt16.self) }, as: UTF16.self)
                    out.append(StringLiteral(address: base + UInt64(start * 2), length: (i - start) * 2, encoding: .utf16, value: s, section: section))
                }
                start = i + 1
            }
        }
        return out
    }

    /// Ghidra-style label: s_<sanitized prefix>_<address>.
    static func label(for s: StringLiteral) -> String {
        var t = ""
        for ch in s.value.unicodeScalars.prefix(24) {
            // ASCII alphanumerics (what CharacterSet.alphanumerics ∩ ASCII contains), without the set lookup.
            let v = ch.value
            if (v >= 0x30 && v <= 0x39) || (v >= 0x41 && v <= 0x5a) || (v >= 0x61 && v <= 0x7a) { t.unicodeScalars.append(ch) }
            else if !t.hasSuffix("_") { t += "_" }
        }
        let prefix = s.encoding == .cfstring ? "cf_" : (s.encoding == .utf16 ? "u_" : "s_")
        return prefix + t + "_" + String(s.address, radix: 16)
    }
}
