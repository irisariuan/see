import SeeCore
import SeeLoaders
import Foundation

/// Names, function seeds and string literals from Go and Rust runtime metadata. Called by
/// `Analyzer.run()`: `seed` while seeding (after Swift/Objective-C metadata), `strings` in the
/// strings stage. Symbol-table names always win.
public enum LanguageRecovery {
    static func seed(image: LoadedImage, names: inout [Address: NamedAddress], functionSeeds: inout Set<Address>) {
        func function(_ a: Address, _ name: String) {
            guard image.isExecutable(a) else { return }
            functionSeeds.insert(a)
            if let old = names[a], old.source == .symbolTable || old.source == .user { return }
            names[a] = NamedAddress(address: a, name: name, displayName: name, source: .objc, isFunction: true)
        }
        func data(_ a: Address?, _ name: String, display: String? = nil) {
            guard let a, a != 0, names[a] == nil else { return }
            names[a] = NamedAddress(address: a, name: name, displayName: display ?? name, source: .auto, isFunction: false)
        }

        if let go = image.go {
            for f in go.functions { function(f.entry, f.name) }
            data(go.pclntabAddress, "runtime.pclntab")
            data(go.moduledataAddress, "runtime.firstmoduledata")
            data(go.buildInfoAddress, "runtime.buildinfo")
            for t in go.types { data(t.address, "type:" + t.name) }
            for it in go.itabs { data(it.address, "go:itab." + it.type + "," + it.interface) }
        }
        if let rust = RustMetadata.parse(image) {
            for l in rust.panicLocations {
                let file = (l.file as NSString).lastPathComponent
                data(l.address, "panic_location_\(sanitize(file))_\(l.line)", display: "Location { \(l.file):\(l.line):\(l.column) }")
            }
        }
    }

    static func sanitize(_ s: String) -> String {
        String(s.map { $0.isLetter || $0.isNumber ? $0 : "_" })
    }

    // MARK: Strings

    /// True when `image` holds Go or Rust code, whose strings are `{ptr, len}` slices without NUL.
    static func usesSliceStrings(_ image: LoadedImage) -> Bool {
        image.isGo || RustMetadata.isLikelyRust(image)
    }

    /// Adds length-delimited strings to `found`: exact ones from `{ptr, len}` headers in data,
    /// and code-referenced ones in read-only data whose length runs to the next referenced string,
    /// NUL or unprintable byte. Long NUL-terminated runs that merely concatenate those strings are
    /// replaced by the pieces.
    static func strings(image: LoadedImage, refs: [XRef], found: [StringLiteral]) -> [StringLiteral] {
        guard usesSliceStrings(image) else { return found }
        let ro = image.sections.filter { s in
            s.kind != .code && s.kind != .zeroFill && !s.name.contains("debug") && !s.name.hasSuffix("gopclntab")
                && (s.name.hasSuffix("rodata") || s.name == ".rdata" || s.kind == .cstrings || s.kind == .constData)
        }
        guard !ro.isEmpty else { return found }
        func section(_ a: Address) -> Section? { ro.first { $0.range.contains(a) } }

        var exact: [Address: Int] = [:]
        let headers: [SliceStringHeader] = image.go?.stringHeaders ?? SliceStringScanner.headers(image)
        for h in headers where section(h.data) != nil { exact[h.data] = max(exact[h.data] ?? 0, h.length) }

        var starts = Set(exact.keys)
        for r in refs where r.kind == .read || r.kind == .addressOf || r.kind == .pointer {
            if section(r.to) != nil { starts.insert(r.to) }
        }
        let sorted = starts.sorted()
        // Type descriptors live in rodata too; referenced ones are not strings.
        let typeAddrs = Set(image.go?.types.map(\.address) ?? [])

        var added: [StringLiteral] = []
        for (i, a) in sorted.enumerated() {
            guard let sec = section(a), !typeAddrs.contains(a) else { continue }
            let limit = Int(min(4096, sec.address + sec.size - a))
            let nextStart = i + 1 < sorted.count ? Int(min(UInt64(limit), sorted[i + 1] - a)) : limit
            guard limit > 0, let b = image.bytes(at: a, count: limit) else { continue }
            var len: Int
            if let e = exact[a] {
                len = e
            } else {
                len = 0
                while len < nextStart {
                    let c = b[len]
                    if c == 0 || !(c >= 0x20 && c < 0x7f || c == 0x09 || c == 0x0a || c == 0x0d || c >= 0x80) { break }
                    len += 1
                }
                // Short or letterless runs from code references are more often constants than text.
                guard len >= 3, b[0..<len].contains(where: { ($0 >= 0x41 && $0 <= 0x5a) || ($0 >= 0x61 && $0 <= 0x7a) }) else { continue }
            }
            guard len > 0, len <= b.count else { continue }
            let bytes = UnsafeRawBufferPointer(rebasing: b[0..<len])
            guard let value = String(validating: bytes, as: UTF8.self) else { continue }
            added.append(StringLiteral(address: a, length: len, encoding: .utf8, value: value, section: sec.fullName))
        }
        guard !added.isEmpty else { return found }
        let addedStarts = added.map(\.address)
        let addedSet = Set(addedStarts)
        func containsPiece(_ s: StringLiteral) -> Bool {
            // A found string that strictly contains a recovered piece start is a concatenation.
            var lo = 0, hi = addedStarts.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if addedStarts[mid] <= s.address { lo = mid + 1 } else { hi = mid }
            }
            return lo < addedStarts.count && addedStarts[lo] < s.address + UInt64(s.length)
        }
        var out = found.filter { s in
            guard s.encoding == .utf8, section(s.address) != nil else { return true }
            if addedSet.contains(s.address) { return false }
            return !containsPiece(s)
        }
        out.append(contentsOf: added)
        return out
    }
}

extension RustMetadata {
    /// Cheap check used by the strings stage (symbols or a `/rustc/` path).
    static func isLikelyRust(_ image: LoadedImage) -> Bool {
        for s in image.symbols.prefix(200_000) {
            let n = RustDemangler.normalized(s.name)
            if (n.hasPrefix("_R") || (n.hasPrefix("_ZN") && n.contains("17h"))) && RustDemangler.isRust(n) { return true }
            if n.hasSuffix("rust_begin_unwind") { return true }
        }
        return findCommit(image) != nil
    }
}
