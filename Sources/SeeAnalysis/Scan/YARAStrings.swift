import Foundation

/// One way a string can occur in the data (a modifier variant), compiled to a byte pattern.
struct YARAStringMatcher: Sendable {
    var pattern: BytePattern
    /// fullword: the match must not touch alphanumeric characters (wide: alphanumeric + 00).
    var fullword: Bool
    var wide: Bool
}

struct YARACompiledString: Sendable {
    var id: String
    var isPrivate: Bool
    var matchers: [YARAStringMatcher]
    /// Longest a match may be (bounds regex and hex jumps).
    var window: Int
}

enum YARAStrings {
    static let base64Standard = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)
    /// Longest match of a regex or a hex string with jumps (YARA bounds these too).
    static let matchWindow = 4096

    static func widen(_ b: [UInt8]) -> [UInt8] { b.flatMap { [$0, 0] } }

    static func base64(_ data: [UInt8], alphabet: [UInt8]) -> [UInt8] {
        var out: [UInt8] = []
        var i = 0
        while i < data.count {
            let b0 = data[i], b1 = i + 1 < data.count ? data[i + 1] : 0, b2 = i + 2 < data.count ? data[i + 2] : 0
            out.append(alphabet[Int(b0 >> 2)])
            out.append(alphabet[Int((b0 & 3) << 4 | b1 >> 4)])
            out.append(i + 1 < data.count ? alphabet[Int((b1 & 0xf) << 2 | b2 >> 6)] : UInt8(ascii: "="))
            out.append(i + 2 < data.count ? alphabet[Int(b2 & 0x3f)] : UInt8(ascii: "="))
            i += 3
        }
        return out
    }

    /// The three base64 forms of `s` at offsets 0, 1, 2 inside a larger encoded stream, with the
    /// characters that depend on unknown neighbouring bytes removed (YARA's algorithm).
    static func base64Variants(_ s: [UInt8], alphabet: [UInt8]) -> [[UInt8]] {
        var out: [[UInt8]] = []
        for shift in 0..<3 {
            let input = [UInt8](repeating: 0, count: shift) + s
            var enc = base64(input, alphabet: alphabet)
            while enc.last == UInt8(ascii: "=") { enc.removeLast() }
            let lead = [0, 2, 3][shift]
            let trail = [0, 1, 1][input.count % 3]
            guard enc.count > lead + trail else { continue }
            out.append(Array(enc[lead..<(enc.count - trail)]))
        }
        return out
    }

    static func compile(_ d: YARAStringDef) throws(YARAError) -> YARACompiledString {
        let m = d.modifiers
        var matchers: [YARAStringMatcher] = []
        func add(_ n: PNode, wide: Bool) throws(YARAError) {
            do {
                matchers.append(YARAStringMatcher(pattern: try BytePattern(n), fullword: m.fullword, wide: wide))
            } catch {
                throw YARAError("\(d.id): \(error.message)", line: d.line)
            }
        }
        let wantAscii = m.ascii || !m.wide
        switch d.kind {
        case .hex(let n):
            try add(n, wide: false)
        case .regex(let src, let i, let s):
            let n: PNode
            do { n = try RegexParser.parse(src, nocase: i || m.nocase, dotall: s) } catch { throw YARAError("\(d.id): \(error.message)", line: d.line) }
            if wantAscii { try add(n, wide: false) }
            if m.wide { try add(n.widened, wide: true) }
        case .text(let t):
            if m.base64 != nil || m.base64wide != nil {
                var seen = Set<[UInt8]>()
                if let a = m.base64 { for v in base64Variants(t, alphabet: a) where seen.insert(v).inserted { try add(.literal(v), wide: false) } }
                if let a = m.base64wide {
                    for v in base64Variants(t, alphabet: a) where seen.insert(widen(v)).inserted { try add(.literal(widen(v)), wide: true) }
                }
            } else {
                var forms: [(sets: [ByteSet], wide: Bool)] = []
                let base = t.map { m.nocase ? ByteSet.single($0).caseFolded : ByteSet.single($0) }
                if wantAscii { forms.append((base, false)) }
                if m.wide { forms.append((base.flatMap { [$0, ByteSet.single(0)] }, true)) }
                let keys = m.xor ?? 0...0
                for f in forms {
                    for k in keys {
                        let sets = k == 0 ? f.sets : f.sets.map { s in
                            var o = ByteSet()
                            for b in 0...255 where s.contains(UInt8(b)) { o.insert(UInt8(b) ^ UInt8(k)) }
                            return o
                        }
                        try add(.seq(sets.map { .set($0) }), wide: f.wide)
                    }
                }
            }
        }
        return YARACompiledString(id: d.id, isPrivate: m.isPrivate, matchers: matchers, window: matchWindow)
    }
}
