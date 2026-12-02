import Foundation
import Synchronization

/// Native Rust symbol demangling: the legacy scheme (`_ZN…17h<hash>E`, Itanium-shaped with `$LT$`
/// style escapes) and the v0 scheme (`_R…`, RFC 2603). Output matches `rustc-demangle`: the
/// default form keeps the hash (`core::fmt::write::h0123456789abcdef`, `core[a1b2c3]::fmt`),
/// `hideHash` gives its alternate form (`core::fmt::write`).
public enum RustDemangler {
    /// Global display preference used by `Demangler.displayName`. Display names are computed when
    /// a binary is analysed, so a change applies to binaries opened afterwards.
    public static var hideHash: Bool {
        get { hideHashFlag.load(ordering: .relaxed) }
        set { hideHashFlag.store(newValue, ordering: .relaxed) }
    }
    /// Initialised from the `rustHideHash` user default (the app's Settings) or `SEE_RUST_HIDE_HASH=1`.
    private static let hideHashFlag = Atomic<Bool>(
        UserDefaults.standard.bool(forKey: hideHashDefaultsKey) || ProcessInfo.processInfo.environment["SEE_RUST_HIDE_HASH"] == "1")
    public static let hideHashDefaultsKey = "rustHideHash"

    /// The name with a Mach-O leading underscore removed when it hides a Rust prefix.
    static func normalized(_ name: String) -> String {
        if name.hasPrefix("__ZN") || name.hasPrefix("__R") { return String(name.dropFirst()) }
        return name
    }

    /// True for v0 symbols and for legacy symbols that carry the Rust hash or Rust escapes.
    public static func isRust(_ name: String) -> Bool {
        let n = normalized(name)
        if n.hasPrefix("_R"), n.count > 3, let c = n.dropFirst(2).first, c.isASCII, c.isUppercase || c.isNumber { return true }
        if n.hasPrefix("_ZN") { return legacy(n, hideHash: false).map { $0.isRust } ?? false }
        return false
    }

    /// Demangled form, or nil if `name` is not a Rust symbol.
    public static func demangle(_ name: String, hideHash: Bool = RustDemangler.hideHash) -> String? {
        let n = normalized(name)
        if n.hasPrefix("_R") { return v0(n, hideHash: hideHash) }
        if n.hasPrefix("_ZN"), let r = legacy(n, hideHash: hideHash), r.isRust { return r.text }
        return nil
    }

    // MARK: Suffixes

    /// Splits `.llvm.NNN` (dropped, as rustc-demangle does) and other `.suffix` parts (kept).
    static func splitSuffix(_ s: Substring) -> (body: Substring, suffix: String) {
        guard let dot = s.firstIndex(of: ".") else { return (s, "") }
        let rest = s[dot...]
        if rest.hasPrefix(".llvm.") { return (s[..<dot], "") }
        return (s[..<dot], " (" + rest + ")")
    }

    // MARK: Legacy

    static func legacy(_ n: String, hideHash: Bool) -> (text: String, isRust: Bool)? {
        let b = Array(n.utf8.dropFirst(3))
        var i = 0
        var parts: [String] = []
        while i < b.count, b[i] != UInt8(ascii: "E") {
            var len = 0
            guard b[i] >= 0x30, b[i] <= 0x39 else { return nil }
            while i < b.count, b[i] >= 0x30, b[i] <= 0x39 {
                len = len * 10 + Int(b[i] - 0x30)
                guard len < 1 << 20 else { return nil }
                i += 1
            }
            guard len > 0, i + len <= b.count else { return nil }
            parts.append(String(decoding: b[i..<(i + len)], as: UTF8.self))
            i += len
        }
        guard i < b.count, !parts.isEmpty else { return nil }
        let tail = String(decoding: b[(i + 1)...], as: UTF8.self)
        guard tail.isEmpty || tail.hasPrefix(".") else { return nil }
        let suffix = splitSuffix(tail[...]).suffix
        let hasHash: Bool = {
            guard let last = parts.last, last.count == 17, last.first == "h" else { return false }
            return last.dropFirst().allSatisfy(\.isHexDigit)
        }()
        var escapes = false
        var out: [String] = []
        for (k, p) in parts.enumerated() {
            if hasHash, hideHash, k == parts.count - 1 { break }
            guard let d = decodeLegacyIdent(p, escapes: &escapes) else { return nil }
            out.append(d)
        }
        return (out.joined(separator: "::") + suffix, hasHash || escapes)
    }

    static let legacyEscapes: [String: String] = [
        "SP": "@", "BP": "*", "RF": "&", "LT": "<", "GT": ">", "LP": "(", "RP": ")", "C": ",",
    ]

    static func decodeLegacyIdent(_ s: String, escapes: inout Bool) -> String? {
        var rest = Substring(s)
        if rest.hasPrefix("_$") { rest = rest.dropFirst() }
        var out = ""
        while let c = rest.first {
            if c == "$" {
                guard let end = rest.dropFirst().firstIndex(of: "$") else { return nil }
                let code = String(rest[rest.index(after: rest.startIndex)..<end])
                if let e = legacyEscapes[code] {
                    out += e
                } else if code.hasPrefix("u"), let v = UInt32(code.dropFirst(), radix: 16), let sc = Unicode.Scalar(v) {
                    out.unicodeScalars.append(sc)
                } else {
                    return nil
                }
                escapes = true
                rest = rest[rest.index(after: end)...]
            } else if c == ".", rest.hasPrefix("..") {
                out += "::"
                rest = rest.dropFirst(2)
            } else {
                out.append(c)
                rest = rest.dropFirst()
            }
        }
        return out
    }

    // MARK: v0

    static func v0(_ n: String, hideHash: Bool) -> String? {
        let (body, suffix) = splitSuffix(n.dropFirst(2)[...])
        var p = V0Parser(bytes: Array(body.utf8), hideHash: hideHash)
        // Optional encoding version (decimal), unused.
        if let c = p.peek, c >= 0x30, c <= 0x39 { return nil }
        guard let path = p.path(valueContext: true) else { return nil }
        // Instantiating crate (ignored when printing, as rustc-demangle does).
        if p.pos < p.bytes.count, p.peek.map({ $0 >= 0x41 && $0 <= 0x5a }) == true {
            let saved = p.pos
            if p.path(valueContext: false) == nil { p.pos = saved }
        }
        // Anything left (Mach-O `$tlv$init` thread-local initialisers, vendor suffixes) stays raw.
        let rest = p.pos < p.bytes.count ? String(decoding: p.bytes[p.pos...], as: UTF8.self) : ""
        return path + rest + suffix
    }

    struct V0Parser {
        let bytes: [UInt8]
        let hideHash: Bool
        var pos = 0
        var depth = 0
        /// Lifetimes bound by enclosing binders (for `'a`, `'b` names).
        var boundLifetimes = 0

        init(bytes: [UInt8], hideHash: Bool) {
            self.bytes = bytes
            self.hideHash = hideHash
        }

        var peek: UInt8? { pos < bytes.count ? bytes[pos] : nil }

        mutating func eat(_ c: Character) -> Bool {
            if peek == c.asciiValue { pos += 1; return true }
            return false
        }

        mutating func next() -> UInt8? {
            guard pos < bytes.count else { return nil }
            defer { pos += 1 }
            return bytes[pos]
        }

        mutating func base62() -> UInt64? {
            if eat("_") { return 0 }
            var x: UInt64 = 0
            while let c = next() {
                if c == UInt8(ascii: "_") { return x.addingReportingOverflow(1).overflow ? nil : x + 1 }
                let d: UInt64
                switch c {
                case 0x30...0x39: d = UInt64(c - 0x30)
                case 0x61...0x7a: d = UInt64(c - 0x61) + 10
                case 0x41...0x5a: d = UInt64(c - 0x41) + 36
                default: return nil
                }
                let (m, o1) = x.multipliedReportingOverflow(by: 62)
                let (s, o2) = m.addingReportingOverflow(d)
                guard !o1, !o2 else { return nil }
                x = s
            }
            return nil
        }

        mutating func optInteger62(_ tag: Character) -> UInt64? {
            guard eat(tag) else { return 0 }
            return base62().map { $0 + 1 }
        }

        mutating func disambiguator() -> UInt64? { optInteger62("s") }

        mutating func decimal() -> Int? {
            guard let c = peek, c >= 0x30, c <= 0x39 else { return nil }
            if c == 0x30 { pos += 1; return 0 }
            var x = 0
            while let c = peek, c >= 0x30, c <= 0x39 {
                x = x * 10 + Int(c - 0x30)
                guard x < 1 << 24 else { return nil }
                pos += 1
            }
            return x
        }

        mutating func ident() -> (text: String, isPunycode: Bool)? {
            let puny = eat("u")
            guard let len = decimal() else { return nil }
            _ = eat("_")
            guard pos + len <= bytes.count else { return nil }
            let raw = Array(bytes[pos..<(pos + len)])
            pos += len
            if puny {
                // The last '_' separates the ASCII prefix from the deltas.
                var ascii: [UInt8] = []
                var deltas = raw[...]
                if let u = raw.lastIndex(of: UInt8(ascii: "_")) {
                    ascii = Array(raw[..<u])
                    deltas = raw[(u + 1)...]
                }
                guard let d = Punycode.decode(ascii: ascii, deltas: Array(deltas)) else { return nil }
                return (d, true)
            }
            return (String(decoding: raw, as: UTF8.self), false)
        }

        /// Runs `body` at a back-referenced position and returns to the current one.
        mutating func backref<T>(_ body: (inout V0Parser) -> T?) -> T? {
            guard let target = base62(), target < UInt64(pos) else { return nil }
            let saved = pos
            pos = Int(target)
            let r = body(&self)
            pos = saved
            return r
        }

        mutating func guarded<T>(_ body: (inout V0Parser) -> T?) -> T? {
            depth += 1
            defer { depth -= 1 }
            guard depth < 300 else { return nil }
            return body(&self)
        }

        mutating func path(valueContext: Bool) -> String? {
            guarded { $0.pathInner(valueContext: valueContext) }
        }

        private mutating func pathInner(valueContext: Bool) -> String? {
            guard let tag = next() else { return nil }
            switch tag {
            case UInt8(ascii: "C"):
                guard let dis = disambiguator(), let id = ident() else { return nil }
                if hideHash { return id.text }
                return id.text + "[" + String(dis, radix: 16) + "]"
            case UInt8(ascii: "N"):
                guard let ns = next(), let prefix = path(valueContext: valueContext),
                      let dis = disambiguator(), let id = ident() else { return nil }
                if ns >= 0x41, ns <= 0x5a {
                    let kind: String
                    switch ns {
                    case UInt8(ascii: "C"): kind = "closure"
                    case UInt8(ascii: "S"): kind = "shim"
                    default: kind = String(UnicodeScalar(ns))
                    }
                    let name = id.text.isEmpty ? "" : ":" + id.text
                    return prefix + "::{" + kind + name + "#" + String(dis) + "}"
                }
                return id.text.isEmpty ? prefix : prefix + "::" + id.text
            case UInt8(ascii: "M"):
                guard disambiguator() != nil, path(valueContext: false) != nil, let t = type() else { return nil }
                return "<" + t + ">"
            case UInt8(ascii: "X"):
                guard disambiguator() != nil, path(valueContext: false) != nil, let t = type(),
                      let tr = path(valueContext: false) else { return nil }
                return "<" + t + " as " + tr + ">"
            case UInt8(ascii: "Y"):
                guard let t = type(), let tr = path(valueContext: false) else { return nil }
                return "<" + t + " as " + tr + ">"
            case UInt8(ascii: "I"):
                guard let p = path(valueContext: valueContext) else { return nil }
                var args: [String] = []
                while !eat("E") {
                    guard let a = genericArg() else { return nil }
                    args.append(a)
                }
                return p + (valueContext ? "::<" : "<") + args.joined(separator: ", ") + ">"
            case UInt8(ascii: "B"):
                return backref { $0.path(valueContext: valueContext) }
            default:
                return nil
            }
        }

        mutating func genericArg() -> String? {
            if eat("L") {
                guard let l = base62() else { return nil }
                return lifetime(l)
            }
            if eat("K") { return const() }
            return type()
        }

        func lifetime(_ l: UInt64) -> String {
            if l == 0 { return "'_" }
            let depth = Int64(boundLifetimes) - Int64(l)
            guard depth >= 0 else { return "'_" }
            if depth < 26 { return "'" + String(UnicodeScalar(UInt8(97 + depth))) }
            return "'_" + String(depth)
        }

        static func basic(_ c: UInt8) -> String? {
            switch c {
            case UInt8(ascii: "a"): "i8"
            case UInt8(ascii: "b"): "bool"
            case UInt8(ascii: "c"): "char"
            case UInt8(ascii: "d"): "f64"
            case UInt8(ascii: "e"): "str"
            case UInt8(ascii: "f"): "f32"
            case UInt8(ascii: "h"): "u8"
            case UInt8(ascii: "i"): "isize"
            case UInt8(ascii: "j"): "usize"
            case UInt8(ascii: "l"): "i32"
            case UInt8(ascii: "m"): "u32"
            case UInt8(ascii: "n"): "i128"
            case UInt8(ascii: "o"): "u128"
            case UInt8(ascii: "s"): "i16"
            case UInt8(ascii: "t"): "u16"
            case UInt8(ascii: "u"): "()"
            case UInt8(ascii: "v"): "..."
            case UInt8(ascii: "x"): "i64"
            case UInt8(ascii: "y"): "u64"
            case UInt8(ascii: "z"): "!"
            case UInt8(ascii: "p"): "_"
            default: nil
            }
        }

        mutating func type() -> String? { guarded { $0.typeInner() } }

        private mutating func binder() -> Int? {
            guard let n = optInteger62("G"), n < 1 << 16 else { return nil }
            return Int(n)
        }

        private mutating func typeInner() -> String? {
            guard let c = peek else { return nil }
            if let b = Self.basic(c) { pos += 1; return b }
            pos += 1
            switch c {
            case UInt8(ascii: "R"), UInt8(ascii: "Q"):
                var s = c == UInt8(ascii: "R") ? "&" : "&mut "
                if eat("L") {
                    guard let l = base62() else { return nil }
                    if l != 0 { s = (c == UInt8(ascii: "R") ? "&" : "&") + lifetime(l) + (c == UInt8(ascii: "R") ? " " : " mut ") }
                }
                guard let t = type() else { return nil }
                return s + t
            case UInt8(ascii: "P"):
                return type().map { "*const " + $0 }
            case UInt8(ascii: "O"):
                return type().map { "*mut " + $0 }
            case UInt8(ascii: "A"):
                guard let t = type(), let n = const() else { return nil }
                return "[" + t + "; " + n + "]"
            case UInt8(ascii: "S"):
                return type().map { "[" + $0 + "]" }
            case UInt8(ascii: "T"):
                var ts: [String] = []
                while !eat("E") {
                    guard let t = type() else { return nil }
                    ts.append(t)
                }
                return "(" + ts.joined(separator: ", ") + (ts.count == 1 ? ",)" : ")")
            case UInt8(ascii: "F"):
                guard let bound = binder() else { return nil }
                let saved = boundLifetimes
                boundLifetimes += bound
                defer { boundLifetimes = saved }
                var s = ""
                if bound > 0 { s += "for<" + (0..<bound).map { lifetime(UInt64(bound - $0)) }.reversed().joined(separator: ", ") + "> " }
                if eat("U") { s += "unsafe " }
                if eat("K") {
                    if eat("C") { s += "extern \"C\" " }
                    else {
                        guard let abi = ident() else { return nil }
                        s += "extern \"" + abi.text.replacingOccurrences(of: "_", with: "-") + "\" "
                    }
                }
                var params: [String] = []
                while !eat("E") {
                    guard let t = type() else { return nil }
                    params.append(t)
                }
                guard let ret = type() else { return nil }
                s += "fn(" + params.joined(separator: ", ") + ")"
                if ret != "()" { s += " -> " + ret }
                return s
            case UInt8(ascii: "D"):
                guard let bound = binder() else { return nil }
                let saved = boundLifetimes
                boundLifetimes += bound
                defer { boundLifetimes = saved }
                var traits: [String] = []
                while !eat("E") {
                    guard let tr = dynTrait() else { return nil }
                    traits.append(tr)
                }
                guard eat("L"), let l = base62() else { return nil }
                var s = "dyn "
                if bound > 0 { s += "for<" + (0..<bound).map { lifetime(UInt64(bound - $0)) }.reversed().joined(separator: ", ") + "> " }
                s += traits.joined(separator: " + ")
                if l != 0 { s += " + " + lifetime(l) }
                return s
            case UInt8(ascii: "B"):
                return backref { $0.type() }
            default:
                pos -= 1
                return path(valueContext: false)
            }
        }

        private mutating func dynTrait() -> String? {
            // A path whose generic args may be followed by associated type bindings.
            guard var p = pathMaybeOpenGeneric() else { return nil }
            var bindings: [String] = []
            while eat("p") {
                guard let name = ident(), let t = type() else { return nil }
                bindings.append(name.text + " = " + t)
            }
            if !bindings.isEmpty {
                if p.open { p.text += ", " + bindings.joined(separator: ", ") + ">" }
                else { p.text += "<" + bindings.joined(separator: ", ") + ">" }
            } else if p.open {
                p.text += ">"
            }
            return p.text
        }

        /// A path in type context; when it ends with generic args the closing `>` is left off.
        private mutating func pathMaybeOpenGeneric() -> (text: String, open: Bool)? {
            if eat("I") {
                guard let p = path(valueContext: false) else { return nil }
                var args: [String] = []
                while !eat("E") {
                    guard let a = genericArg() else { return nil }
                    args.append(a)
                }
                return (p + "<" + args.joined(separator: ", "), true)
            }
            if eat("B") {
                return backref { $0.pathMaybeOpenGeneric() }
            }
            return path(valueContext: false).map { ($0, false) }
        }

        mutating func const() -> String? { guarded { $0.constInner() } }

        private mutating func constInner() -> String? {
            if eat("B") { return backref { $0.const() } }
            guard let t = next() else { return nil }
            if t == UInt8(ascii: "p") { return "_" }
            let neg = eat("n")
            var hex = ""
            while let c = next() {
                if c == UInt8(ascii: "_") { break }
                guard (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) else { return nil }
                hex.append(Character(UnicodeScalar(c)))
            }
            switch t {
            case UInt8(ascii: "b"):
                switch hex { case "0": return "false"; case "1": return "true"; default: return nil }
            case UInt8(ascii: "c"):
                guard let v = UInt32(hex, radix: 16), let sc = Unicode.Scalar(v) else { return nil }
                return "'" + String(Character(sc)).debugDescription.dropFirst().dropLast() + "'"
            case UInt8(ascii: "e"):
                // String constant: UTF-8 bytes as hex pairs.
                guard hex.count % 2 == 0 else { return nil }
                var bytes: [UInt8] = []
                var i = hex.startIndex
                while i < hex.endIndex {
                    let j = hex.index(i, offsetBy: 2)
                    guard let b = UInt8(hex[i..<j], radix: 16) else { return nil }
                    bytes.append(b)
                    i = j
                }
                return String(decoding: bytes, as: UTF8.self).debugDescription
            case UInt8(ascii: "a"), UInt8(ascii: "s"), UInt8(ascii: "l"), UInt8(ascii: "x"), UInt8(ascii: "n"), UInt8(ascii: "i"),
                 UInt8(ascii: "h"), UInt8(ascii: "t"), UInt8(ascii: "m"), UInt8(ascii: "y"), UInt8(ascii: "o"), UInt8(ascii: "j"):
                let value: String
                if hex.isEmpty { value = "0" }
                else if hex.count <= 16, let v = UInt64(hex, radix: 16) { value = String(v) }
                else { value = "0x" + hex }
                return (neg ? "-" : "") + value
            default:
                return nil
            }
        }
    }
}

/// RFC 3492 Punycode decoding (as used by Rust v0 identifiers).
enum Punycode {
    static func decode(ascii: [UInt8], deltas: [UInt8]) -> String? {
        var out: [UInt32] = ascii.map(UInt32.init)
        let base: UInt32 = 36, tmin: UInt32 = 1, tmax: UInt32 = 26, skew: UInt32 = 38, damp: UInt32 = 700
        var n: UInt32 = 128, i: UInt32 = 0, bias: UInt32 = 72
        var p = 0
        var first = true
        func adapt(_ delta: UInt32, _ numPoints: UInt32, _ first: Bool) -> UInt32 {
            var d = first ? delta / damp : delta / 2
            d += d / numPoints
            var k: UInt32 = 0
            while d > ((base - tmin) * tmax) / 2 { d /= base - tmin; k += base }
            return k + (base - tmin + 1) * d / (d + skew)
        }
        while p < deltas.count {
            let oldi = i
            var w: UInt32 = 1
            var k = base
            while true {
                guard p < deltas.count else { return nil }
                let c = deltas[p]; p += 1
                let digit: UInt32
                switch c {
                case 0x61...0x7a: digit = UInt32(c - 0x61)
                case 0x30...0x39: digit = UInt32(c - 0x30) + 26
                default: return nil
                }
                let (m, o) = digit.multipliedReportingOverflow(by: w)
                guard !o else { return nil }
                let (s, o2) = i.addingReportingOverflow(m)
                guard !o2 else { return nil }
                i = s
                let t = k <= bias ? tmin : (k >= bias + tmax ? tmax : k - bias)
                if digit < t { break }
                let (w2, o3) = w.multipliedReportingOverflow(by: base - t)
                guard !o3 else { return nil }
                w = w2
                k += base
            }
            let count = UInt32(out.count + 1)
            bias = adapt(i - oldi, count, first)
            first = false
            n += i / count
            i %= count
            guard n < 0x110000 else { return nil }
            out.insert(n, at: Int(i))
            i += 1
        }
        var s = ""
        for v in out {
            guard let sc = Unicode.Scalar(v) else { return nil }
            s.unicodeScalars.append(sc)
        }
        return s
    }
}
