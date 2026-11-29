import SeeCore
import SeeLoaders
import Foundation

/// Finds string literals: C-string sections (split on NUL), ObjC name sections, CFString
/// constants, UTF-16 literals, and printable runs in read-only data. Sections scan in parallel.
enum StringFinder {
    static func find(in image: LoadedImage) -> [StringLiteral] {
        let sections = image.sections.filter {
            switch $0.kind {
            case .cstrings, .objcMethodNames, .objcClassNames, .cfStrings, .utf16Strings, .constData: true
            default: false
            }
        }
        var results = [[StringLiteral]](repeating: [], count: sections.count)
        results.withUnsafeMutableBufferPointer { out in
            let outPtr = out
            DispatchQueue.concurrentPerform(iterations: sections.count) { i in
                outPtr[i] = scan(sections[i], image: image)
            }
        }
        return results.flatMap { $0 }
    }

    static func scan(_ sec: Section, image: LoadedImage) -> [StringLiteral] {
        guard sec.size > 0, let bytes = image.bytes(at: sec.address, count: Int(sec.size)) else { return [] }
        let name = sec.fullName
        switch sec.kind {
        case .cstrings, .objcMethodNames, .objcClassNames:
            return cStrings(bytes, base: sec.address, minLength: 1, section: name, requirePrintable: false)
        case .constData:
            return cStrings(bytes, base: sec.address, minLength: 5, section: name, requirePrintable: true)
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
            if CharacterSet.alphanumerics.contains(ch) && ch.isASCII { t.unicodeScalars.append(ch) } else if !t.hasSuffix("_") { t += "_" }
        }
        let prefix = s.encoding == .cfstring ? "cf_" : (s.encoding == .utf16 ? "u_" : "s_")
        return prefix + t + "_" + String(s.address, radix: 16)
    }
}
