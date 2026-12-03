public import Foundation

// MARK: Compiled rules

/// Compiled YARA rules, ready to scan. Build with `YARARules.compile`.
public struct YARARules: Sendable {
    public let rules: [YARARule]
    let strings: [[YARACompiledString]]
    let regexes: [BytePattern]
    public let imports: Set<String>

    /// Compile rule sources. `namespace` keeps rule names apart (one per file or bundled set).
    /// `files` maps a namespace to its rule file, so `include "x.yar"` resolves next to it (rule
    /// text without a file resolves against the working directory). `strict` rejects a rule whose
    /// strings are not all used in its condition, as YARA does.
    public static func compile(_ sources: [(namespace: String, source: String)], strict: Bool = false,
                               files: [String: URL] = [:]) throws(YARAError) -> YARARules {
        var rules: [YARARule] = []
        var regexSources: [(String, Bool, Bool)] = []
        var imports = Set<String>()
        for (ns, src) in sources {
            var parser = YParser(try YLexer.tokenize(src), namespace: ns, regexes: regexSources,
                                 knownRules: [])
            parser.strict = strict
            parser.fileStack = [files[ns]]
            do { try parser.parseFile() } catch {
                throw YARAError(sources.count > 1 ? "\(ns): \(error.message)" : error.message, line: error.line)
            }
            regexSources = parser.regexes
            rules += parser.rules
            imports.formUnion(parser.imports)
        }
        var strings: [[YARACompiledString]] = []
        for r in rules {
            var list: [YARACompiledString] = []
            for d in r.strings {
                do { list.append(try YARAStrings.compile(d)) } catch {
                    throw YARAError("rule \(r.name): \(error.message)", line: error.line)
                }
            }
            strings.append(list)
        }
        var regexes: [BytePattern] = []
        for (src, i, s) in regexSources {
            regexes.append(try BytePattern(try RegexParser.parse(src, nocase: i, dotall: s)))
        }
        return YARARules(rules: rules, strings: strings, regexes: regexes, imports: imports)
    }

    public static func compile(_ source: String, namespace: String = "default") throws(YARAError) -> YARARules {
        try compile([(namespace, source)])
    }

    public var count: Int { rules.count }
}

// MARK: Scan input and output

/// What a scan reads: blocks of bytes at base offsets (file offsets, or virtual addresses when
/// scanning sections), plus what `filesize`, `entrypoint`, `uint32(…)` and modules see.
public struct YARAScanTarget: @unchecked Sendable {
    public struct Block: @unchecked Sendable {
        public var base: UInt64
        public var bytes: UnsafeRawBufferPointer
        public var name: String
        public init(base: UInt64, bytes: UnsafeRawBufferPointer, name: String) {
            self.base = base
            self.bytes = bytes
            self.name = name
        }
    }
    public var blocks: [Block]
    public var filesize: Int
    public var entryPoint: UInt64?
    /// Reads `count` bytes at an offset in the same space as the block bases (integer functions).
    public var read: @Sendable (UInt64, Int) -> [UInt8]?
    public var moduleInput: YARAModuleInput
    /// Keeps buffers the blocks point into alive (joined or zero-filled ranges).
    public var owner: AnyObject?

    public init(blocks: [Block], filesize: Int, entryPoint: UInt64? = nil, moduleInput: YARAModuleInput,
                read: (@Sendable (UInt64, Int) -> [UInt8]?)? = nil) {
        self.blocks = blocks.sorted { $0.base < $1.base }
        self.filesize = filesize
        self.entryPoint = entryPoint
        self.moduleInput = moduleInput
        let bl = self.blocks
        self.read = read ?? { off, n in
            for b in bl where off >= b.base && off + UInt64(n) <= b.base + UInt64(b.bytes.count) {
                let s = Int(off - b.base)
                return Array(b.bytes[s..<(s + n)])
            }
            return nil
        }
    }

    /// A single buffer scanned as a file (offset 0).
    public static func buffer(_ bytes: UnsafeRawBufferPointer) -> YARAScanTarget {
        YARAScanTarget(blocks: [Block(base: 0, bytes: bytes, name: "file")], filesize: bytes.count,
                       moduleInput: YARAModuleInput(file: YARAByteSource(bytes)))
    }
}

public struct YARAStringHit: Sendable, Codable, Hashable {
    public var identifier: String
    /// Offset in the target's space (file offset or virtual address).
    public var offset: UInt64
    public var length: Int
    /// The first matched bytes (at most 64).
    public var data: [UInt8]
    public var block: String
}

public struct YARARuleMatch: Sendable, Codable, Hashable {
    public struct Meta: Sendable, Codable, Hashable {
        public var key: String
        public var value: String
    }
    public var rule: String
    public var namespace: String
    public var tags: [String]
    public var meta: [Meta]
    public var strings: [YARAStringHit]
}

public struct YARAScanResult: Sendable {
    public var matches: [YARARuleMatch]
    public var warnings: [String]
    public var rulesEvaluated: Int
}

// MARK: Scanner

public enum YARAScanner {
    public struct Options: Sendable {
        /// Matches reported per string. Conditions (`#a`, `@a[i]`, `$a in …`) see every match up
        /// to `trackLimit`, whatever this is.
        public var maxMatchesPerString = 10_000
        /// Report private rules too.
        public var includePrivate = false
        /// Dispatch every string by its first byte instead of through the atom prefilter (tests).
        public var disableAtoms = false
        /// Matches tracked per string for conditions; YARA stops at the same number.
        public static let trackLimit = 1_000_000
        public init() {}
    }

    /// Integer read functions: name → (size, signed, big-endian).
    static let intReaders: [String: (Int, Bool, Bool)] = [
        "int8": (1, true, false), "int16": (2, true, false), "int32": (4, true, false),
        "uint8": (1, false, false), "uint16": (2, false, false), "uint32": (4, false, false),
        "int8be": (1, true, true), "int16be": (2, true, true), "int32be": (4, true, true),
        "uint8be": (1, false, true), "uint16be": (2, false, true), "uint32be": (4, false, true),
    ]

    struct Hit { var offset: UInt64; var length: Int; var block: Int; var local: Int }

    public static func scan(_ rules: YARARules, target: YARAScanTarget, options: Options = Options()) -> YARAScanResult {
        var warnings: [String] = []
        struct Entry { var rule: Int32; var string: Int32; var matcher: Int32 }
        // Matchers with an atom go through the Aho–Corasick prefilter; the rest are dispatched by
        // their first byte.
        var dispatch = [[Entry]](repeating: [], count: 256)
        var ac = AhoCorasick()
        var atomEntries: [(entry: Entry, length: Int, offset: Int)] = []
        for (ri, list) in rules.strings.enumerated() {
            for (si, s) in list.enumerated() {
                for (mi, m) in s.matchers.enumerated() {
                    let e = Entry(rule: Int32(ri), string: Int32(si), matcher: Int32(mi))
                    if let atom = m.pattern.atom, !options.disableAtoms {
                        let id = atomEntries.count
                        atomEntries.append((e, atom.variants[0].count, atom.offset))
                        for v in atom.variants { ac.insert(v, id: Int32(id)) }
                    } else {
                        for b in 0...255 where m.pattern.firstBytes.contains(UInt8(b)) { dispatch[b].append(e) }
                    }
                }
            }
        }
        ac.build()
        var hits: [[[Hit]]] = rules.strings.map { $0.map { _ in [] } }
        var seen: [[Set<UInt64>]] = rules.strings.map { $0.map { _ in [] } }
        var capped = Set<String>()
        func isAlnum(_ b: UInt8) -> Bool { (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) }
        let track = max(options.maxMatchesPerString, Options.trackLimit)

        for (bi, block) in target.blocks.enumerated() {
            let n = block.bytes.count
            guard n > 0, let base = block.bytes.baseAddress else { continue }
            let p = base.assumingMemoryBound(to: UInt8.self)
            func attempt(_ e: Entry, _ i: Int) {
                let ri = Int(e.rule), si = Int(e.string)
                let cs = rules.strings[ri][si]
                let m = cs.matchers[Int(e.matcher)]
                guard hits[ri][si].count < track else {
                    let id = "\(rules.rules[ri].name):\(cs.id)"
                    if capped.insert(id).inserted { warnings.append("\(id): stopped after \(track) matches") }
                    return
                }
                guard let len = m.pattern.match(p, count: n, at: i, limit: i + cs.window) else { return }
                if m.fullword {
                    if m.wide {
                        if i >= 2, isAlnum(p[i - 2]), p[i - 1] == 0 { return }
                        if i + len + 1 < n, isAlnum(p[i + len]), p[i + len + 1] == 0 { return }
                    } else {
                        if i >= 1, isAlnum(p[i - 1]) { return }
                        if i + len < n, isAlnum(p[i + len]) { return }
                    }
                }
                let off = block.base + UInt64(i)
                guard seen[ri][si].insert(off).inserted else { return }
                hits[ri][si].append(Hit(offset: off, length: len, block: bi, local: i))
            }
            var state: Int32 = 0
            let hasAtoms = !atomEntries.isEmpty
            for i in 0..<n {
                if hasAtoms {
                    state = ac.next(state, p[i])
                    for id in ac.outputs(state) {
                        let a = atomEntries[Int(id)]
                        let start = i + 1 - a.length - a.offset
                        if start >= 0 { attempt(a.entry, start) }
                    }
                }
                for e in dispatch[Int(p[i])] { attempt(e, i) }
            }
        }
        for ri in hits.indices { for si in hits[ri].indices where hits[ri][si].count > 1 { hits[ri][si].sort { $0.offset < $1.offset } } }

        let ev = Evaluator(rules: rules, target: target, hits: hits)
        var results = [Bool](repeating: false, count: rules.rules.count)
        // Global rules first: a false global rule makes its whole namespace false.
        var failedNamespaces = Set<String>()
        let order = rules.rules.indices.filter { rules.rules[$0].isGlobal } + rules.rules.indices.filter { !rules.rules[$0].isGlobal }
        for ri in order {
            let r = rules.rules[ri]
            if !r.isGlobal, failedNamespaces.contains(r.namespace) { ev.results[r.namespace + ":" + r.name] = false; continue }
            ev.rule = ri
            let v = ev.eval(r.condition).truthy
            results[ri] = v
            ev.results[r.namespace + ":" + r.name] = v
            if r.isGlobal, !v { failedNamespaces.insert(r.namespace) }
        }
        warnings += ev.warnings

        var matches: [YARARuleMatch] = []
        for (ri, r) in rules.rules.enumerated() where results[ri] && (options.includePrivate || !r.isPrivate) {
            if failedNamespaces.contains(r.namespace) { continue }
            var strs: [YARAStringHit] = []
            for (si, cs) in rules.strings[ri].enumerated() where !cs.isPrivate {
                let block = target.blocks
                let all = hits[ri][si]
                if all.count > options.maxMatchesPerString {
                    warnings.append("\(r.name):\(cs.id): \(all.count) matches, first \(options.maxMatchesPerString) reported")
                }
                for h in all.prefix(options.maxMatchesPerString) {
                    let b = block[h.block].bytes
                    let data = Array(b[h.local..<min(b.count, h.local + min(h.length, 64))])
                    strs.append(YARAStringHit(identifier: cs.id.contains("\u{1}") ? "$" : cs.id, offset: h.offset, length: h.length,
                                              data: data, block: block[h.block].name))
                }
            }
            matches.append(YARARuleMatch(rule: r.name, namespace: r.namespace, tags: r.tags,
                                         meta: r.meta.map { .init(key: $0.key, value: $0.value) }, strings: strs))
        }
        return YARAScanResult(matches: matches, warnings: warnings, rulesEvaluated: rules.rules.count)
    }

    // MARK: Condition evaluation

    final class Evaluator {
        let rules: YARARules
        let target: YARAScanTarget
        let hits: [[[Hit]]]
        var results: [String: Bool] = [:]
        var rule = 0
        var current: [String] = []
        var vars: [[String: YARAValue]] = []
        var modules: [String: YARAModuleValue] = [:]
        var warnings: [String] = []
        var stringIndex: [Int: [String: Int]] = [:]

        init(rules: YARARules, target: YARAScanTarget, hits: [[[Hit]]]) {
            self.rules = rules
            self.target = target
            self.hits = hits
        }

        func hitsFor(_ id: String) -> [Hit] {
            let id = id == "$" ? (current.last ?? id) : id
            if stringIndex[rule] == nil {
                stringIndex[rule] = Dictionary(rules.strings[rule].enumerated().map { ($0.element.id, $0.offset) }, uniquingKeysWith: { a, _ in a })
            }
            guard let si = stringIndex[rule]?[id] else { return [] }
            return hits[rule][si]
        }

        func range(_ r: (YExpr, YExpr)) -> ClosedRange<Int64>? {
            guard let a = eval(r.0).int, let b = eval(r.1).int, a <= b else { return nil }
            return a...b
        }

        func satisfied(_ q: YQuantifier, count: Int, total: Int) -> YARAValue {
            switch q {
            case .all: return .bool(count == total)
            case .any: return .bool(count >= 1)
            case .none: return .bool(count == 0)
            case .count(let e):
                guard let n = eval(e).int else { return .undefined }
                return .bool(count >= n)
            case .percent(let e):
                guard let pct = eval(e).int else { return .undefined }
                return .bool(Int64(count) * 100 >= pct * Int64(total))
            }
        }

        func stringSatisfies(_ id: String, at: YExpr?, inRange: (YExpr, YExpr)?) -> Bool {
            let h = hitsFor(id)
            if let at {
                guard let v = eval(at).int else { return false }
                return h.contains { Int64(bitPattern: $0.offset) == v }
            }
            if let inRange {
                guard let r = range(inRange) else { return false }
                return h.contains { r.contains(Int64(bitPattern: $0.offset)) }
            }
            return !h.isEmpty
        }

        static func convert(_ m: YARAModuleValue?) -> YARAValue {
            switch m {
            case .int(let i)?: .int(i)
            case .double(let d)?: .double(d)
            case .string(let s)?: .string(s)
            case .undefined?, nil: .undefined
            case let other?: .object(other)
            }
        }

        func module(_ name: String) -> YARAModuleValue {
            if let m = modules[name] { return m }
            let m = YARAModules.build(name, target.moduleInput)
            modules[name] = m
            return m
        }

        /// Whether `pat` matches anywhere in `s`.
        static func search(_ pat: BytePattern, _ s: [UInt8]) -> Bool {
            let data = s.isEmpty ? [UInt8(0)] : s
            return data.withUnsafeBufferPointer { buf -> Bool in
                for i in 0...s.count where pat.match(buf.baseAddress!, count: s.count, at: i, limit: s.count) != nil { return true }
                return false
            }
        }

        static func lower(_ b: [UInt8]) -> [UInt8] { b.map { $0 >= 0x41 && $0 <= 0x5a ? $0 | 0x20 : $0 } }
        static func contains(_ h: [UInt8], _ n: [UInt8]) -> Bool {
            guard !n.isEmpty else { return true }
            guard n.count <= h.count else { return false }
            for i in 0...(h.count - n.count) where h[i] == n[0] && Array(h[i..<(i + n.count)]) == n { return true }
            return false
        }

        func eval(_ e: YExpr) -> YARAValue {
            switch e {
            case .bool(let b): return .bool(b)
            case .int(let i): return .int(i)
            case .double(let d): return .double(d)
            case .string(let s): return .string(s)
            case .regex: return .undefined
            case .filesize: return .int(Int64(target.filesize))
            case .entrypoint: return target.entryPoint.map { .int(Int64(bitPattern: $0)) } ?? .undefined
            case .strMatch(let id, let at, let r): return .bool(stringSatisfies(id, at: at, inRange: r))
            case .strCount(let id, let r):
                let h = hitsFor(id)
                guard let r else { return .int(Int64(h.count)) }
                guard let rr = range(r) else { return .undefined }
                return .int(Int64(h.filter { rr.contains(Int64(bitPattern: $0.offset)) }.count))
            case .strOffset(let id, let idx), .strLength(let id, let idx):
                let h = hitsFor(id)
                let i = idx.map { eval($0).int } ?? 1
                guard let i, i >= 1, i <= h.count else { return .undefined }
                if case .strOffset = e { return .int(Int64(bitPattern: h[Int(i) - 1].offset)) }
                return .int(Int64(h[Int(i) - 1].length))
            case .not(let x):
                let v = eval(x)
                return v.isUndefined ? .undefined : .bool(!v.truthy)
            case .defined(let x): return .bool(!eval(x).isUndefined)
            case .and(let a, let b): return .bool(eval(a).truthy && eval(b).truthy)
            case .or(let a, let b): return .bool(eval(a).truthy || eval(b).truthy)
            case .neg(let x):
                switch eval(x) {
                case .int(let i): return .int(0 &- i)
                case .double(let d): return .double(-d)
                default: return .undefined
                }
            case .bitNot(let x):
                guard let i = eval(x).int else { return .undefined }
                return .int(~i)
            case .readInt(let name, let x):
                guard let (size, signed, big) = YARAScanner.intReaders[name], let off = eval(x).int, off >= 0,
                      let b = target.read(UInt64(off), size), b.count == size else { return .undefined }
                var v: UInt64 = 0
                if big { for x in b { v = v << 8 | UInt64(x) } } else { for (k, x) in b.enumerated() { v |= UInt64(x) << UInt64(8 * k) } }
                if signed {
                    let shift = UInt64(64 - size * 8)
                    return .int(Int64(bitPattern: v << shift) >> Int64(shift))
                }
                return .int(Int64(v))
            case .ofStrings(let q, let ids, let at, let r):
                let c = ids.filter { stringSatisfies($0, at: at, inRange: r) }.count
                return satisfied(q, count: c, total: ids.count)
            case .ofRules(let q, let names):
                let ns = rules.rules[rule].namespace
                let c = names.filter { results[ns + ":" + $0] == true }.count
                return satisfied(q, count: c, total: names.count)
            case .forOf(let q, let ids, let body):
                var c = 0
                for id in ids {
                    current.append(id)
                    if eval(body).truthy { c += 1 }
                    current.removeLast()
                }
                return satisfied(q, count: c, total: ids.count)
            case .forIn(let q, let names, let iter, let body):
                var items: [[YARAValue]] = []
                switch iter {
                case .range(let a, let b):
                    guard let lo = eval(a).int, let hi = eval(b).int else { return .undefined }
                    if hi >= lo {
                        guard hi - lo < 1_000_000 else { warnings.append("for…in range too large"); return .undefined }
                        items = (lo...hi).map { [.int($0)] }
                    }
                case .list(let l): items = l.map { [eval($0)] }
                case .expr(let x):
                    switch eval(x) {
                    case .object(.array(let a)): items = a.map { [Self.convert($0)] }
                    case .object(.dictionary(let d)): items = d.sorted { $0.key < $1.key }.map { [.string(Array($0.key.utf8)), Self.convert($0.value)] }
                    default: return .undefined
                    }
                }
                var c = 0
                for item in items {
                    var scope: [String: YARAValue] = [:]
                    for (k, n) in names.enumerated() { scope[n] = k < item.count ? item[k] : .undefined }
                    vars.append(scope)
                    if eval(body).truthy { c += 1 }
                    vars.removeLast()
                }
                return satisfied(q, count: c, total: items.count)
            case .ident(let name):
                for scope in vars.reversed() { if let v = scope[name] { return v } }
                if YARAModules.known.contains(name) { return .object(module(name)) }
                return .bool(results[rules.rules[rule].namespace + ":" + name] ?? false)
            case .member(let x, let f):
                guard case .object(.structure(let d)) = eval(x) else { return .undefined }
                return Self.convert(d[f])
            case .index(let x, let i):
                switch (eval(x), eval(i)) {
                case (.object(.array(let a)), .int(let k)): return k >= 0 && k < a.count ? Self.convert(a[Int(k)]) : .undefined
                case (.object(.dictionary(let d)), .string(let k)): return Self.convert(d[String(decoding: k, as: UTF8.self)])
                default: return .undefined
                }
            case .call(let x, let args):
                guard case .object(.function(let fn)) = eval(x) else { return .undefined }
                return fn(args.map { arg in
                    if case .regex(let i) = arg {
                        let pat = rules.regexes[i]
                        return .matcher { s in Self.search(pat, s) }
                    }
                    return eval(arg)
                })
            case .binary(let op, let a, let b):
                return binary(op, a, b)
            }
        }

        func binary(_ op: String, _ ae: YExpr, _ be: YExpr) -> YARAValue {
            let a = eval(ae)
            if op == "matches" {
                guard case .string(let s) = a, case .regex(let ri) = be else { return .undefined }
                return .bool(Self.search(rules.regexes[ri], s))
            }
            let b = eval(be)
            if a.isUndefined || b.isUndefined { return .undefined }
            switch op {
            case "contains", "icontains", "startswith", "istartswith", "endswith", "iendswith", "iequals":
                guard case .string(var x) = a, case .string(var y) = b else { return .undefined }
                if op.first == "i" { x = Self.lower(x); y = Self.lower(y) }
                switch op {
                case "contains", "icontains": return .bool(Self.contains(x, y))
                case "startswith", "istartswith": return .bool(x.starts(with: y))
                case "endswith", "iendswith": return .bool(x.count >= y.count && Array(x.suffix(y.count)) == y)
                default: return .bool(x == y)
                }
            case "==", "!=", "<", "<=", ">", ">=":
                let cmp: Int?
                switch (a, b) {
                case (.string(let x), .string(let y)): cmp = x == y ? 0 : (x.lexicographicallyPrecedes(y) ? -1 : 1)
                default:
                    if case .double = a, let x = a.double, let y = b.double { cmp = x == y ? 0 : (x < y ? -1 : 1) }
                    else if case .double = b, let x = a.double, let y = b.double { cmp = x == y ? 0 : (x < y ? -1 : 1) }
                    else if let x = a.int, let y = b.int { cmp = x == y ? 0 : (x < y ? -1 : 1) }
                    else { cmp = nil }
                }
                guard let c = cmp else { return .undefined }
                switch op {
                case "==": return .bool(c == 0)
                case "!=": return .bool(c != 0)
                case "<": return .bool(c < 0)
                case "<=": return .bool(c <= 0)
                case ">": return .bool(c > 0)
                default: return .bool(c >= 0)
                }
            case "+", "-", "*", "\\", "%":
                if case .double = a, let x = a.double, let y = b.double { return double(op, x, y) }
                if case .double = b, let x = a.double, let y = b.double { return double(op, x, y) }
                guard let x = a.int, let y = b.int else { return .undefined }
                switch op {
                case "+": return .int(x &+ y)
                case "-": return .int(x &- y)
                case "*": return .int(x &* y)
                case "\\": return y == 0 ? .undefined : .int(x.dividedReportingOverflow(by: y).partialValue)
                default: return y == 0 ? .undefined : .int(x.remainderReportingOverflow(dividingBy: y).partialValue)
                }
            case "&", "|", "^", "<<", ">>":
                guard let x = a.int, let y = b.int else { return .undefined }
                switch op {
                case "&": return .int(x & y)
                case "|": return .int(x | y)
                case "^": return .int(x ^ y)
                case "<<": return y < 0 ? .undefined : .int(y >= 64 ? 0 : x << y)
                default: return y < 0 ? .undefined : .int(y >= 64 ? 0 : Int64(bitPattern: UInt64(bitPattern: x) >> UInt64(y)))
                }
            default:
                return .undefined
            }
        }

        func double(_ op: String, _ x: Double, _ y: Double) -> YARAValue {
            switch op {
            case "+": .double(x + y)
            case "-": .double(x - y)
            case "*": .double(x * y)
            case "\\": y == 0 ? .undefined : .double(x / y)
            default: .undefined
            }
        }
    }
}


// MARK: Aho–Corasick prefilter

/// Byte-level Aho–Corasick automaton over pattern atoms, with a dense transition table.
struct AhoCorasick {
    private var delta: [Int32] = Array(repeating: -1, count: 256)
    private var fail: [Int32] = [0]
    private var out: [[Int32]] = [[]]

    mutating func insert(_ bytes: [UInt8], id: Int32) {
        var s = 0
        for b in bytes {
            let t = Int(delta[s * 256 + Int(b)])
            if t >= 0 { s = t; continue }
            let new = out.count
            delta[s * 256 + Int(b)] = Int32(new)
            delta += Array(repeating: -1, count: 256)
            fail.append(0)
            out.append([])
            s = new
        }
        out[s].append(id)
    }

    /// Fill failure links and complete the transition table (breadth first).
    mutating func build() {
        var queue: [Int] = []
        for b in 0..<256 {
            let t = delta[b]
            if t < 0 { delta[b] = 0 } else { fail[Int(t)] = 0; queue.append(Int(t)) }
        }
        var head = 0
        while head < queue.count {
            let s = queue[head]; head += 1
            out[s] += out[Int(fail[s])]
            for b in 0..<256 {
                let t = delta[s * 256 + b]
                let f = delta[Int(fail[s]) * 256 + b]
                if t < 0 { delta[s * 256 + b] = f } else { fail[Int(t)] = f; queue.append(Int(t)) }
            }
        }
    }

    @inline(__always) func next(_ s: Int32, _ b: UInt8) -> Int32 { delta[Int(s) * 256 + Int(b)] }
    @inline(__always) func outputs(_ s: Int32) -> [Int32] { out[Int(s)] }
    var stateCount: Int { out.count }
}

/// Owned scan buffers, freed when the scan target goes away.
public final class YARAOwnedBuffers: @unchecked Sendable {
    private var buffers: [UnsafeMutableRawBufferPointer] = []
    public init() {}
    /// A zeroed buffer of `count` bytes.
    public func allocate(_ count: Int) -> UnsafeMutableRawBufferPointer {
        let b = UnsafeMutableRawBufferPointer.allocate(byteCount: max(count, 1), alignment: 16)
        b.initializeMemory(as: UInt8.self, repeating: 0)
        buffers.append(b)
        return UnsafeMutableRawBufferPointer(rebasing: b[0..<count])
    }
    deinit { for b in buffers { b.deallocate() } }
}
