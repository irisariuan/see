import Foundation

/// Turns a reflection mangled name that contains symbolic references into a mangling that
/// `swift_demangle` accepts.
///
/// A symbolic reference occupies exactly one substitution slot, but any textual mangling of a
/// named type adds at least two (its identifier and the type), which would shift every later
/// back-reference (`AA`, `AB`, ...). So every distinct referenced name becomes an identifier
/// in a prologue at the start (`14SEE_main.Token`), each reference becomes `So` + a
/// back-reference to that identifier + the kind (`SoAAO`, one new slot, like the original), and
/// every original back-reference index is shifted by the prologue length. The demangler prints
/// the prologue identifiers first; `SwiftDemangle.typeName` strips them and the marker.
enum SymbolicMangling {
    enum Piece: Equatable { case char(UInt8), ref(name: String, suffix: Character) }

    static func rewrite(_ pieces: [Piece]) -> String {
        var names: [String] = []
        var slot: [String: Int] = [:]
        for case .ref(let n, _) in pieces where slot[n] == nil {
            slot[n] = names.count
            names.append(n)
        }
        let shift = names.count
        var out = ""
        for n in names { let id = SwiftDemangle.marker + n; out += "\(id.utf8.count)\(id)" }

        var i = 0
        func ch(_ k: Int = 0) -> UInt8? {
            guard i + k < pieces.count, case .char(let c) = pieces[i + k] else { return nil }
            return c
        }
        func copy() { if let c = ch() { out.unicodeScalars.append(UnicodeScalar(c)) }; i += 1 }
        func isDigit(_ c: UInt8?) -> Bool { c.map { $0 >= 0x30 && $0 <= 0x39 } ?? false }
        func isLower(_ c: UInt8?) -> Bool { c.map { $0 >= 0x61 && $0 <= 0x7a } ?? false }
        func isUpper(_ c: UInt8?) -> Bool { c.map { $0 >= 0x41 && $0 <= 0x5a } ?? false }
        func readNatural() -> Int? {
            guard isDigit(ch()) else { return nil }
            var n = 0
            while let c = ch(), isDigit(c) { n = n * 10 + Int(c - 0x30); i += 1 }
            return n
        }
        func copyNatural() { while isDigit(ch()) { copy() } }
        func copyIndex() { copyNatural(); if ch() == 0x5f { copy() } }
        /// Copies an identifier body of `n` literal chars; false if a reference is inside.
        func copyChars(_ n: Int) -> Bool {
            for _ in 0..<n { guard ch() != nil else { return false }; copy() }
            return true
        }
        func final(_ k: Int) -> String {
            k < 26 ? String(UnicodeScalar(UInt8(65 + k))) : k == 26 ? "_" : "\(k - 27)_"
        }

        while i < pieces.count {
            if case .ref(let n, let suffix) = pieces[i] {
                out += "SoA" + final(slot[n]!) + String(suffix)
                i += 1
                continue
            }
            let c = ch()!
            switch c {
            case 0x31...0x39: // identifier
                let n = readNatural()!
                out += String(n)
                guard copyChars(n) else { return fallback(pieces) }
            case 0x30: // identifier with word substitutions ("0...") or punycode ("00...")
                copy()
                if ch() == 0x30 {
                    copy()
                    guard let n = readNatural() else { return fallback(pieces) }
                    out += String(n)
                    guard copyChars(n) else { return fallback(pieces) }
                } else {
                    var words = true
                    repeat {
                        while words, let l = ch(), isLower(l) || isUpper(l) {
                            copy()
                            if isUpper(l) { words = false }
                        }
                        if ch() == 0x30 { copy(); break }
                        guard let n = readNatural() else { return fallback(pieces) }
                        out += String(n)
                        guard copyChars(n) else { return fallback(pieces) }
                    } while words
                }
            case 0x41: // 'A' substitution(s): shift every index past the prologue
                i += 1
                var repeatCount = -1
                loop: while true {
                    guard let d = ch() else { return fallback(pieces) }
                    if isLower(d) {
                        for _ in 0..<max(1, repeatCount) { out += "A" + final(Int(d - 0x61) + shift) }
                        repeatCount = -1
                        i += 1
                    } else if isUpper(d) {
                        for _ in 0..<max(1, repeatCount) { out += "A" + final(Int(d - 0x41) + shift) }
                        i += 1
                        break loop
                    } else if d == 0x5f {
                        out += "A" + final(repeatCount + 27 + shift)
                        i += 1
                        break loop
                    } else if let n = readNatural() {
                        repeatCount = n
                    } else {
                        return fallback(pieces)
                    }
                }
            case 0x53: // 'S' [repeat] standard substitution; "Sc" + char for concurrency types
                copy()
                copyNatural()
                let x = ch()
                copy()
                if x == 0x63 { copy() }
            case 0x71: // 'q' generic parameter: q [d INDEX] INDEX
                copy()
                if ch() == 0x64 { copy(); copyIndex() }
                copyIndex()
            case 0x51: // 'Q' associated type path
                copy()
                let x = ch()
                copy()
                if x == 0x79 { copyIndex() } else if x == 0x59 { copyIndex(); copyIndex() }
            case 0x42: // 'B' builtin: Bi32_, Bf64_, Bv4...
                copy()
                let x = ch()
                copy()
                if x == 0x69 || x == 0x66 || x == 0x76 { copyNatural(); if ch() == 0x5f { copy() } }
            case 0x58, 0x59: // two-character operators
                copy(); copy()
            default:
                copy()
            }
        }
        return out
    }

    /// Plain textual expansion (back-references may then be off, demangling can fail).
    static func fallback(_ pieces: [Piece]) -> String {
        var s = ""
        for p in pieces {
            switch p {
            case .char(let c): s.unicodeScalars.append(UnicodeScalar(c))
            case .ref(let n, let k): let id = SwiftDemangle.marker + n; s += "So\(id.utf8.count)\(id)\(k)"
            }
        }
        return s
    }

    /// Concatenated prologue identifier texts at the start of a rewritten mangling ("" if none).
    static func prologueText(_ mangled: String) -> String {
        var out = ""
        var u = Substring(mangled).utf8[...]
        while let f = u.first, f >= 0x31, f <= 0x39 {
            var n = 0
            var j = u.startIndex
            while j < u.endIndex, u[j] >= 0x30, u[j] <= 0x39 { n = n * 10 + Int(u[j] - 0x30); j = u.index(after: j) }
            guard u.distance(from: j, to: u.endIndex) >= n else { break }
            let end = u.index(j, offsetBy: n)
            let text = String(decoding: u[j..<end], as: UTF8.self)
            guard text.hasPrefix(SwiftDemangle.marker) else { break }
            out += text
            u = u[end...]
        }
        return out
    }
}

/// Swift's punycode variant (swift/lib/Basic/Punycode.cpp): digits `a`-`z` then `A`-`J`, `_` as
/// the delimiter, and ASCII characters that are not valid in a symbol (anything but letters,
/// digits, `_` and `$`) mapped to `0xD800 + c` before encoding.
enum SwiftPunycode {
    private static let base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128

    private static func digit(_ d: Int) -> Character {
        Character(UnicodeScalar(UInt8(d < 26 ? 0x61 + d : 0x41 + d - 26)))
    }

    private static func adapt(_ delta: Int, _ numPoints: Int, _ first: Bool) -> Int {
        var delta = first ? delta / damp : delta / 2
        delta += delta / numPoints
        var k = 0
        while delta > ((base - tmin) * tmax) / 2 {
            delta /= base - tmin
            k += base
        }
        return k + ((base - tmin + 1) * delta) / (delta + skew)
    }

    static func encode(_ s: String) -> String? {
        let input: [Int] = s.unicodeScalars.map { u in
            let v = Int(u.value)
            if v < 0x80, !(u.properties.isAlphabetic || (0x30...0x39).contains(v) || v == 0x5f || v == 0x24) { return 0xD800 + v }
            return v
        }
        var out = ""
        var h = 0
        for c in input where c < 0x80 {
            out.append(Character(UnicodeScalar(UInt8(c))))
            h += 1
        }
        let b = h
        if b > 0 { out.append("_") }
        var n = initialN, delta = 0, bias = initialBias
        while h < input.count {
            guard let m = input.filter({ $0 >= n }).min() else { return nil }
            delta += (m - n) * (h + 1)
            n = m
            for c in input {
                if c < n { delta += 1 }
                if c == n {
                    var q = delta
                    var k = base
                    while true {
                        let t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias
                        if q < t { break }
                        out.append(digit(t + (q - t) % (base - t)))
                        q = (q - t) / (base - t)
                        k += base
                    }
                    out.append(digit(q))
                    bias = adapt(delta, h + 1, h == b)
                    delta = 0
                    h += 1
                }
            }
            delta += 1
            n += 1
        }
        return out
    }
}
