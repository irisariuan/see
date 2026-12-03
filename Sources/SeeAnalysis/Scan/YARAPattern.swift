import Foundation

/// A compile error in YARA source, with the 1-based line it was found on.
public struct YARAError: Error, Sendable, CustomStringConvertible, Equatable {
    public var message: String
    public var line: Int
    public init(_ message: String, line: Int = 0) {
        self.message = message
        self.line = line
    }
    public var description: String { line > 0 ? "line \(line): \(message)" : message }
}

// MARK: Byte sets

/// 256-bit set of byte values.
struct ByteSet: Hashable, Sendable {
    var w0: UInt64 = 0, w1: UInt64 = 0, w2: UInt64 = 0, w3: UInt64 = 0

    static let all = ByteSet(w0: .max, w1: .max, w2: .max, w3: .max)
    static func single(_ b: UInt8) -> ByteSet { var s = ByteSet(); s.insert(b); return s }

    @inline(__always) func contains(_ b: UInt8) -> Bool {
        let bit = UInt64(1) << UInt64(b & 63)
        switch b >> 6 {
        case 0: return w0 & bit != 0
        case 1: return w1 & bit != 0
        case 2: return w2 & bit != 0
        default: return w3 & bit != 0
        }
    }
    mutating func insert(_ b: UInt8) {
        let bit = UInt64(1) << UInt64(b & 63)
        switch b >> 6 {
        case 0: w0 |= bit
        case 1: w1 |= bit
        case 2: w2 |= bit
        default: w3 |= bit
        }
    }
    mutating func formUnion(_ o: ByteSet) { w0 |= o.w0; w1 |= o.w1; w2 |= o.w2; w3 |= o.w3 }
    var inverted: ByteSet { ByteSet(w0: ~w0, w1: ~w1, w2: ~w2, w3: ~w3) }
    var count: Int { w0.nonzeroBitCount + w1.nonzeroBitCount + w2.nonzeroBitCount + w3.nonzeroBitCount }
    var isAll: Bool { self == .all }
    var single: UInt8? {
        guard count == 1 else { return nil }
        for b in 0...255 where contains(UInt8(b)) { return UInt8(b) }
        return nil
    }
    /// Add the other case of every ASCII letter in the set.
    var caseFolded: ByteSet {
        var s = self
        for b in UInt8(ascii: "A")...UInt8(ascii: "Z") where contains(b) || contains(b | 0x20) { s.insert(b); s.insert(b | 0x20) }
        return s
    }
    static func range(_ lo: UInt8, _ hi: UInt8) -> ByteSet {
        var s = ByteSet()
        if lo <= hi { for b in lo...hi { s.insert(b) } }
        return s
    }
    static let digits = range(0x30, 0x39)
    static let word: ByteSet = { var s = range(0x30, 0x39); s.formUnion(range(0x41, 0x5a)); s.formUnion(range(0x61, 0x7a)); s.insert(0x5f); return s }()
    static let space: ByteSet = { var s = ByteSet(); for b: UInt8 in [0x20, 0x09, 0x0a, 0x0b, 0x0c, 0x0d] { s.insert(b) }; return s }()
}

// MARK: Pattern tree

/// Common tree for text, hex and regular-expression strings.
indirect enum PNode: Hashable, Sendable {
    case set(ByteSet)
    case seq([PNode])
    case alt([PNode])
    case rep(PNode, min: Int, max: Int?, greedy: Bool)
    /// Hex jump `[min-max]`: any bytes.
    case jump(min: Int, max: Int?)
    case bol, eol, wordBoundary, notWordBoundary

    static func literal(_ bytes: [UInt8], nocase: Bool = false) -> PNode {
        .seq(bytes.map { .set(nocase ? ByteSet.single($0).caseFolded : .single($0)) })
    }

    /// UTF-16LE form: a zero byte after every consumed byte.
    var widened: PNode {
        switch self {
        case .set: .seq([self, .set(.single(0))])
        case .seq(let l): .seq(l.map(\.widened))
        case .alt(let l): .alt(l.map(\.widened))
        case .rep(let n, let lo, let hi, let g): .rep(n.widened, min: lo, max: hi, greedy: g)
        case .jump(let lo, let hi): .jump(min: lo * 2, max: hi.map { $0 * 2 })
        default: self
        }
    }
}

// MARK: Regex parser (YARA's byte-oriented dialect)

struct RegexParser {
    let src: [UInt8]
    var i = 0
    let nocase: Bool
    let dotall: Bool

    init(_ source: String, nocase: Bool, dotall: Bool) {
        src = Array(source.utf8)
        self.nocase = nocase
        self.dotall = dotall
    }

    static func parse(_ source: String, nocase: Bool, dotall: Bool) throws(YARAError) -> PNode {
        var p = RegexParser(source, nocase: nocase, dotall: dotall)
        let n = try p.alternation()
        guard p.i == p.src.count else { throw YARAError("regex /\(source)/: unexpected '\(Character(UnicodeScalar(p.src[p.i])))'") }
        return n
    }

    var peek: UInt8? { i < src.count ? src[i] : nil }

    mutating func alternation() throws(YARAError) -> PNode {
        var alts = [try sequence()]
        while peek == UInt8(ascii: "|") { i += 1; alts.append(try sequence()) }
        return alts.count == 1 ? alts[0] : .alt(alts)
    }

    mutating func sequence() throws(YARAError) -> PNode {
        var items: [PNode] = []
        while let c = peek, c != UInt8(ascii: "|"), c != UInt8(ascii: ")") {
            var atom = try self.atom()
            while let q = peek {
                var lo = 0, hi: Int? = nil
                if q == UInt8(ascii: "*") { i += 1 }
                else if q == UInt8(ascii: "+") { i += 1; lo = 1 }
                else if q == UInt8(ascii: "?") { i += 1; hi = 1 }
                else if q == UInt8(ascii: "{"), let (a, b, len) = braces() { i += len; lo = a; hi = b }
                else { break }
                var greedy = true
                if peek == UInt8(ascii: "?") { i += 1; greedy = false }
                if let hi, hi < lo { throw YARAError("regex: bad repeat range {\(lo),\(hi)}") }
                atom = .rep(atom, min: lo, max: hi, greedy: greedy)
            }
            items.append(atom)
        }
        return items.count == 1 ? items[0] : .seq(items)
    }

    /// `{n}`, `{n,}`, `{,m}`, `{n,m}` at `i`: (min, max, length) or nil when it is a literal brace.
    func braces() -> (Int, Int?, Int)? {
        var j = i + 1
        func num() -> Int? {
            var v: Int? = nil
            while j < src.count, src[j] >= 0x30, src[j] <= 0x39 { v = (v ?? 0) * 10 + Int(src[j] - 0x30); j += 1 }
            return v
        }
        let a = num()
        if j < src.count, src[j] == UInt8(ascii: "}") { return a.map { ($0, $0, j - i + 1) } }
        guard j < src.count, src[j] == UInt8(ascii: ",") else { return nil }
        j += 1
        let b = num()
        guard j < src.count, src[j] == UInt8(ascii: "}"), a != nil || b != nil else { return nil }
        return (a ?? 0, b, j - i + 1)
    }

    func set(_ s: ByteSet) -> PNode { .set(nocase ? s.caseFolded : s) }

    mutating func atom() throws(YARAError) -> PNode {
        let c = src[i]
        i += 1
        switch c {
        case UInt8(ascii: "("):
            if src.count > i + 1, src[i] == UInt8(ascii: "?"), src[i + 1] == UInt8(ascii: ":") { i += 2 }
            let n = try alternation()
            guard peek == UInt8(ascii: ")") else { throw YARAError("regex: missing ')'") }
            i += 1
            return n
        case UInt8(ascii: "."):
            return .set(dotall ? .all : ByteSet.single(0x0a).inverted)
        case UInt8(ascii: "^"): return .bol
        case UInt8(ascii: "$"): return .eol
        case UInt8(ascii: "["): return set(try charClass())
        case UInt8(ascii: "\\"):
            guard let e = peek else { throw YARAError("regex: trailing backslash") }
            i += 1
            switch e {
            case UInt8(ascii: "b"): return .wordBoundary
            case UInt8(ascii: "B"): return .notWordBoundary
            default: return set(try escape(e))
            }
        default:
            return set(.single(c))
        }
    }

    /// An escape after `\` (not \b/\B), as a set.
    mutating func escape(_ e: UInt8) throws(YARAError) -> ByteSet {
        switch e {
        case UInt8(ascii: "d"): return .digits
        case UInt8(ascii: "D"): return ByteSet.digits.inverted
        case UInt8(ascii: "w"): return .word
        case UInt8(ascii: "W"): return ByteSet.word.inverted
        case UInt8(ascii: "s"): return .space
        case UInt8(ascii: "S"): return ByteSet.space.inverted
        case UInt8(ascii: "n"): return .single(0x0a)
        case UInt8(ascii: "r"): return .single(0x0d)
        case UInt8(ascii: "t"): return .single(0x09)
        case UInt8(ascii: "f"): return .single(0x0c)
        case UInt8(ascii: "v"): return .single(0x0b)
        case UInt8(ascii: "a"): return .single(0x07)
        case UInt8(ascii: "0"): return .single(0)
        case UInt8(ascii: "x"):
            guard i + 2 <= src.count, let v = UInt8(String(decoding: src[i..<(i + 2)], as: UTF8.self), radix: 16) else {
                throw YARAError("regex: bad \\x escape")
            }
            i += 2
            return .single(v)
        default: return .single(e)
        }
    }

    mutating func charClass() throws(YARAError) -> ByteSet {
        var s = ByteSet()
        var negate = false
        if peek == UInt8(ascii: "^") { negate = true; i += 1 }
        var first = true
        while true {
            guard let c = peek else { throw YARAError("regex: missing ']'") }
            if c == UInt8(ascii: "]") && !first { i += 1; break }
            first = false
            i += 1
            var lo: ByteSet
            var single: UInt8?
            if c == UInt8(ascii: "\\") {
                guard let e = peek else { throw YARAError("regex: trailing backslash") }
                i += 1
                lo = try escape(e)
                single = lo.single
                if e == UInt8(ascii: "b") { lo = .single(0x08); single = 0x08 }
            } else {
                lo = .single(c)
                single = c
            }
            if let a = single, peek == UInt8(ascii: "-"), i + 1 < src.count, src[i + 1] != UInt8(ascii: "]") {
                i += 1
                var b = src[i]
                i += 1
                if b == UInt8(ascii: "\\"), let e = peek {
                    i += 1
                    guard let v = try escape(e).single else { throw YARAError("regex: bad class range") }
                    b = v
                }
                guard a <= b else { throw YARAError("regex: bad class range") }
                s.formUnion(.range(a, b))
            } else {
                s.formUnion(lo)
            }
        }
        return negate ? s.inverted : s
    }
}

// MARK: Hex strings

enum HexParser {
    /// Parse the text between `{` and `}` of a hex string.
    static func parse(_ text: String) throws(YARAError) -> PNode {
        // Strip comments.
        var t = ""
        var s = Substring(text)
        while !s.isEmpty {
            if s.hasPrefix("//") { s = s.drop { $0 != "\n" } }
            else if s.hasPrefix("/*") {
                guard let r = s.range(of: "*/") else { throw YARAError("hex string: unterminated comment") }
                s = s[r.upperBound...]
            } else { t.append(s.removeFirst()) }
        }
        let chars = Array(t.utf8).filter { !($0 == 0x20 || $0 == 0x09 || $0 == 0x0a || $0 == 0x0d) }
        var i = 0
        let n = try sequence(chars, &i, depth: 0)
        guard i == chars.count else { throw YARAError("hex string: unexpected '\(Character(UnicodeScalar(chars[i])))'") }
        guard case .seq(let items) = n, !items.isEmpty else { throw YARAError("hex string: empty") }
        if case .jump = items.first! { throw YARAError("hex string: cannot start with a jump") }
        if case .jump = items.last! { throw YARAError("hex string: cannot end with a jump") }
        return n
    }

    static func nibble(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: c - 0x30
        case 0x41...0x46: c - 0x41 + 10
        case 0x61...0x66: c - 0x61 + 10
        default: nil
        }
    }

    static func sequence(_ c: [UInt8], _ i: inout Int, depth: Int) throws(YARAError) -> PNode {
        var items: [PNode] = []
        while i < c.count {
            let ch = c[i]
            if ch == UInt8(ascii: "|") || ch == UInt8(ascii: ")") { break }
            if ch == UInt8(ascii: "(") {
                i += 1
                var alts = [try sequence(c, &i, depth: depth + 1)]
                while i < c.count, c[i] == UInt8(ascii: "|") { i += 1; alts.append(try sequence(c, &i, depth: depth + 1)) }
                guard i < c.count, c[i] == UInt8(ascii: ")") else { throw YARAError("hex string: missing ')'") }
                i += 1
                items.append(.alt(alts))
            } else if ch == UInt8(ascii: "[") {
                guard let close = c[i...].firstIndex(of: UInt8(ascii: "]")) else { throw YARAError("hex string: missing ']'") }
                let body = String(decoding: c[(i + 1)..<close], as: UTF8.self)
                i = close + 1
                let parts = body.split(separator: "-", omittingEmptySubsequences: false).map { String($0) }
                let lo: Int, hi: Int?
                if parts.count == 1 {
                    guard let v = Int(parts[0]) else { throw YARAError("hex string: bad jump [\(body)]") }
                    lo = v; hi = v
                } else if parts.count == 2 {
                    lo = parts[0].isEmpty ? 0 : (Int(parts[0]) ?? -1)
                    hi = parts[1].isEmpty ? nil : Int(parts[1])
                    if lo < 0 || (!parts[1].isEmpty && hi == nil) { throw YARAError("hex string: bad jump [\(body)]") }
                    if let hi, hi < lo { throw YARAError("hex string: bad jump [\(body)]") }
                } else { throw YARAError("hex string: bad jump [\(body)]") }
                if depth > 0, hi == nil { throw YARAError("hex string: unbounded jumps are not allowed inside alternatives") }
                items.append(.jump(min: lo, max: hi))
            } else {
                var negate = false
                if ch == UInt8(ascii: "~") { negate = true; i += 1 }
                guard i + 1 < c.count else { throw YARAError("hex string: incomplete byte") }
                let a = c[i], b = c[i + 1]
                i += 2
                var set = ByteSet()
                let q = UInt8(ascii: "?")
                if a == q && b == q {
                    if negate { throw YARAError("hex string: ~?? is not allowed") }
                    set = .all
                } else if a == q, let lo = nibble(b) {
                    for hi in 0..<16 { set.insert(UInt8(hi << 4) | lo) }
                } else if b == q, let hi = nibble(a) {
                    for lo in 0..<16 { set.insert(hi << 4 | UInt8(lo)) }
                } else if let hi = nibble(a), let lo = nibble(b) {
                    set.insert(hi << 4 | lo)
                } else {
                    throw YARAError("hex string: bad byte '\(Character(UnicodeScalar(a)))\(Character(UnicodeScalar(b)))'")
                }
                items.append(.set(negate ? set.inverted : set))
            }
        }
        return .seq(items)
    }
}

// MARK: Compiled program and backtracking VM

/// A pattern compiled to a small backtracking VM over bytes.
struct BytePattern: Sendable {
    enum Inst: Sendable {
        case byte(UInt8)
        case set(ByteSet)
        case split(Int, Int)
        case jmp(Int)
        /// Skip `min…max` arbitrary bytes (shortest first). max < 0: unbounded.
        case skip(Int, Int)
        case bol, eol, wordBoundary, notWordBoundary
        case match
    }

    var code: [Inst] = []
    /// Exact bytes every match starts with (fast reject).
    var prefix: [UInt8] = []
    /// Bytes a match can start with.
    var firstBytes = ByteSet.all

    static let maxInstructions = 200_000

    init(_ node: PNode) throws(YARAError) {
        try emit(node)
        code.append(.match)
        for inst in code {
            guard case .byte(let b) = inst else { break }
            prefix.append(b)
        }
        firstBytes = first(from: 0, depth: 0)
        atom = Self.extractAtom(code)
    }

    /// Atom for the Aho–Corasick prefilter: up to 4 consecutive bytes at a fixed distance from
    /// the match start, as every byte string the atom can be (case variants, ≤ 16). Taken from the
    /// straight-line head of the program (before any split, jump or variable-length skip).
    var atom: (variants: [[UInt8]], offset: Int)? = nil

    static func extractAtom(_ code: [Inst]) -> (variants: [[UInt8]], offset: Int)? {
        var best: (variants: [[UInt8]], offset: Int, score: Int)?
        var run: [[UInt8]] = [[]], runStart = 0, offset = 0
        func close() {
            guard let len = run.first?.count, len > 0 else { return }
            // Longer atoms are more selective; exact bytes beat case-folded ones.
            let score = len * 4 - (run.count > 1 ? Int(log2(Double(run.count))) : 0)
            if best == nil || score > best!.score { best = (run, runStart, score) }
        }
        loop: for inst in code {
            var choices: [UInt8]?
            switch inst {
            case .byte(let b): choices = [b]
            case .set(let s) where s.count <= 2: choices = (0...255).compactMap { s.contains(UInt8($0)) ? UInt8($0) : nil }
            case .set: choices = nil
            case .skip(let lo, let hi) where lo == hi: close(); run = [[]]; offset += lo; runStart = offset; continue
            default: break loop
            }
            guard let choices, run[0].count < 4, run.count * choices.count <= 16 else {
                close(); run = [[]]
                if choices == nil { offset += 1; runStart = offset; continue }
                // Start a new run at this byte.
                runStart = offset; run = choices!.map { [$0] }; offset += 1; continue
            }
            run = run.flatMap { v in choices.map { v + [$0] } }
            offset += 1
        }
        close()
        guard let best, best.variants[0].count >= 2 else { return nil }
        return (best.variants, best.offset)
    }

    mutating func push(_ i: Inst) throws(YARAError) {
        guard code.count < Self.maxInstructions else { throw YARAError("pattern too large (expand fewer repetitions)") }
        code.append(i)
    }

    mutating func emit(_ n: PNode) throws(YARAError) {
        switch n {
        case .set(let s):
            if let b = s.single { try push(.byte(b)) } else { try push(.set(s)) }
        case .seq(let l):
            for x in l { try emit(x) }
        case .alt(let l):
            guard !l.isEmpty else { return }
            var jumps: [Int] = []
            for (k, x) in l.enumerated() {
                if k < l.count - 1 {
                    let split = code.count
                    try push(.split(split + 1, -1))
                    try emit(x)
                    jumps.append(code.count)
                    try push(.jmp(-1))
                    code[split] = .split(split + 1, code.count)
                } else {
                    try emit(x)
                }
            }
            for j in jumps { code[j] = .jmp(code.count) }
        case .jump(let lo, let hi):
            try push(.skip(lo, hi ?? -1))
        case .rep(let x, let lo, let hi, let greedy):
            if case .set(let s) = x, s.isAll, !greedy {
                try push(.skip(lo, hi ?? -1)); return
            }
            for _ in 0..<lo { try emit(x) }
            if let hi {
                var exits: [Int] = []
                for _ in lo..<hi {
                    exits.append(code.count)
                    try push(.split(-1, -1))
                    try emit(x)
                }
                for e in exits { code[e] = greedy ? .split(e + 1, code.count) : .split(code.count, e + 1) }
            } else {
                let loop = code.count
                try push(.split(-1, -1))
                try emit(x)
                try push(.jmp(loop))
                code[loop] = greedy ? .split(loop + 1, code.count) : .split(code.count, loop + 1)
            }
        case .bol: try push(.bol)
        case .eol: try push(.eol)
        case .wordBoundary: try push(.wordBoundary)
        case .notWordBoundary: try push(.notWordBoundary)
        }
    }

    func first(from pc: Int, depth: Int) -> ByteSet {
        guard depth < 64, pc < code.count else { return .all }
        switch code[pc] {
        case .byte(let b): return .single(b)
        case .set(let s): return s
        case .split(let a, let b):
            var s = first(from: a, depth: depth + 1)
            s.formUnion(first(from: b, depth: depth + 1))
            return s
        case .jmp(let a): return first(from: a, depth: depth + 1)
        case .skip(let lo, _): return lo == 0 ? first(from: pc + 1, depth: depth + 1).union(.all) : .all
        case .bol, .eol, .wordBoundary, .notWordBoundary: return first(from: pc + 1, depth: depth + 1)
        case .match: return .all
        }
    }

    /// Match anchored at `start`; returns the match length. `limit` bounds the match end.
    func match(_ p: UnsafePointer<UInt8>, count n: Int, at start: Int, limit: Int, steps: Int = 1_000_000) -> Int? {
        let end = min(n, limit)
        if !prefix.isEmpty {
            guard start + prefix.count <= end else { return nil }
            for (k, b) in prefix.enumerated() where p[start + k] != b { return nil }
        }
        struct Frame { var pc: Int; var pos: Int; var skip: Int }
        var stack: [Frame] = []
        var pc = prefix.count, pos = start + prefix.count
        var budget = steps
        func isWord(_ i: Int) -> Bool { i >= 0 && i < n && ByteSet.word.contains(p[i]) }
        while true {
            budget -= 1
            if budget < 0 { return nil }
            var fail = false
            switch code[pc] {
            case .byte(let b):
                if pos < end, p[pos] == b { pos += 1; pc += 1 } else { fail = true }
            case .set(let s):
                if pos < end, s.contains(p[pos]) { pos += 1; pc += 1 } else { fail = true }
            case .split(let a, let b):
                stack.append(Frame(pc: b, pos: pos, skip: -1))
                pc = a
            case .jmp(let a):
                pc = a
            case .skip(let lo, let hi):
                let maxLen = hi < 0 ? end - pos : min(hi, end - pos)
                if lo > maxLen { fail = true } else {
                    if lo < maxLen { stack.append(Frame(pc: pc, pos: pos, skip: lo + 1)) }
                    pos += lo
                    pc += 1
                }
            case .bol:
                if pos == 0 { pc += 1 } else { fail = true }
            case .eol:
                if pos == n { pc += 1 } else { fail = true }
            case .wordBoundary:
                if isWord(pos - 1) != isWord(pos) { pc += 1 } else { fail = true }
            case .notWordBoundary:
                if isWord(pos - 1) == isWord(pos) { pc += 1 } else { fail = true }
            case .match:
                return pos - start
            }
            if fail {
                guard let f = stack.popLast() else { return nil }
                if f.skip >= 0 {
                    // Retry a skip with one more byte.
                    guard case .skip(_, let hi) = code[f.pc] else { return nil }
                    let maxLen = hi < 0 ? end - f.pos : min(hi, end - f.pos)
                    if f.skip < maxLen { stack.append(Frame(pc: f.pc, pos: f.pos, skip: f.skip + 1)) }
                    pc = f.pc + 1
                    pos = f.pos + f.skip
                } else {
                    pc = f.pc
                    pos = f.pos
                }
            }
        }
    }
}

extension ByteSet {
    func union(_ o: ByteSet) -> ByteSet { var s = self; s.formUnion(o); return s }
}
