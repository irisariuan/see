/// A set of integers: small sets are kept exactly; larger ones as a strided interval
/// `{lo, lo+stride, …, hi}`. Values are in `0 ..< 2^width` for the width they were computed at
/// (stack offsets are signed instead).
public enum NumSet: Hashable, Sendable, CustomStringConvertible {
    case values([Int128])                 // sorted, unique, ≤ maxValues
    case interval(lo: Int128, hi: Int128, stride: Int128)

    public static let maxValues = 64

    public static func const_(_ v: Int128) -> NumSet { .values([v]) }

    static func of(_ xs: some Sequence<Int128>) -> NumSet {
        let s = Array(Set(xs)).sorted()
        if s.count <= maxValues { return .values(s) }
        var g: Int128 = 0
        for x in s.dropFirst() { g = gcd(g, x - s[0]) }
        return .interval(lo: s.first!, hi: s.last!, stride: max(g, 1))
    }

    static func gcd(_ a: Int128, _ b: Int128) -> Int128 {
        var x = a.magnitude, y = b.magnitude
        while y != 0 { (x, y) = (y, x % y) }
        return Int128(x)
    }

    public var lo: Int128 { switch self { case .values(let v): v.first ?? 0; case .interval(let l, _, _): l } }
    public var hi: Int128 { switch self { case .values(let v): v.last ?? 0; case .interval(_, let h, _): h } }
    public var stride: Int128 {
        switch self {
        case .values(let v): v.count < 2 ? 0 : v.dropFirst().reduce(Int128(0)) { Self.gcd($0, $1 - v[0]) }
        case .interval(_, _, let s): s
        }
    }
    public var count: Int128 {
        switch self {
        case .values(let v): Int128(v.count)
        case .interval(let l, let h, let s): s == 0 ? 1 : (h - l) / s + 1
        }
    }
    public var singleton: Int128? { if case .values(let v) = self, v.count == 1 { return v[0] }; return nil }
    public var isEmpty: Bool { if case .values(let v) = self { return v.isEmpty }; return false }

    /// Elements, when there are at most `limit`.
    public func elements(limit: Int) -> [Int128]? {
        switch self {
        case .values(let v): return v.count <= limit ? v : nil
        case .interval(let l, let h, let s):
            guard count <= Int128(limit) else { return nil }
            return Swift.stride(from: l, through: h, by: Int128.Stride(max(s, 1))).map { $0 }
        }
    }

    public func union(_ o: NumSet) -> NumSet {
        if case .values(let a) = self, case .values(let b) = o, a.count + b.count <= Self.maxValues * 2 { return Self.of(a + b) }
        let l = min(lo, o.lo), h = max(hi, o.hi)
        var s = Self.gcd(stride, o.stride)
        s = Self.gcd(s, lo - o.lo)
        return .interval(lo: l, hi: h, stride: l == h ? 0 : max(s, 1))
    }

    /// Intersection with the interval [l, h] (nil when empty).
    public func clamp(_ l: Int128, _ h: Int128) -> NumSet? {
        switch self {
        case .values(let v):
            let r = v.filter { $0 >= l && $0 <= h }
            return r.isEmpty ? nil : .values(r)
        case .interval(let a, let b, let s):
            let st = max(s, 1)
            var nl = max(a, l)
            let off = (nl - a) % st
            if off != 0 { nl += st - off }
            var nh = min(b, h)
            nh -= (nh - a) % st
            if nl > nh { return nil }
            if (nh - nl) / st + 1 <= Int128(Self.maxValues) { return Self.of(Swift.stride(from: nl, through: nh, by: Int128.Stride(st))) }
            return .interval(lo: nl, hi: nh, stride: st)
        }
    }

    /// Element-wise binary op; intervals use `interval` (nil: unknown).
    static func lift(_ a: NumSet, _ b: NumSet, exact: (Int128, Int128) -> Int128?,
                     interval: (NumSet, NumSet) -> NumSet?) -> NumSet? {
        if case .values(let x) = a, case .values(let y) = b, x.count * y.count <= 256 {
            var out: [Int128] = []
            for i in x { for j in y { guard let r = exact(i, j) else { return nil }; out.append(r) } }
            return Self.of(out)
        }
        return interval(a, b)
    }

    public var description: String {
        switch self {
        case .values(let v):
            return "{" + v.prefix(8).map { $0 < 0 ? "-0x" + String($0.magnitude, radix: 16) : "0x" + String($0, radix: 16) }.joined(separator: ", ") + (v.count > 8 ? ", …" : "") + "}"
        case .interval(let l, let h, let s):
            func hx(_ x: Int128) -> String { x < 0 ? "-0x" + String(x.magnitude, radix: 16) : "0x" + String(x, radix: 16) }
            return "\(s > 1 ? "\(s)" : "")[\(hx(l)), \(hx(h))]"
        }
    }
}

/// Abstract value: unknown, a set of numbers, or entry-stack-pointer + a set of offsets.
public enum AbsValue: Hashable, Sendable, CustomStringConvertible {
    case top
    case num(NumSet)
    case stack(NumSet)

    public static func const_(_ v: Int128) -> AbsValue { .num(.const_(v)) }

    public func join(_ o: AbsValue) -> AbsValue {
        switch (self, o) {
        case (.num(let a), .num(let b)): .num(a.union(b))
        case (.stack(let a), .stack(let b)): .stack(a.union(b))
        default: .top
        }
    }

    /// Widening against a previous value: bounds that moved go to the extreme of `width`.
    public func widen(from old: AbsValue, width: Int) -> AbsValue {
        switch (old, self) {
        case (.num(let a), .num(let b)):
            if a == b { return self }
            let maxv = Int128(Expr.mask(min(width, 64)))
            let l = b.lo < a.lo ? 0 : a.lo, h = b.hi > a.hi ? maxv : a.hi
            let s = NumSet.gcd(a.stride, b.stride)
            if l == 0 && h == maxv && s <= 1 { return .top }
            return .num(.interval(lo: l, hi: h, stride: max(s, 1)))
        case (.stack(let a), .stack(let b)):
            if a == b { return self }
            return b.lo < a.lo || b.hi > a.hi ? .top : self
        default: return .top
        }
    }

    public var description: String {
        switch self {
        case .top: "⊤"
        case .num(let n): n.description
        case .stack(let n): "sp0+" + n.description
        }
    }
}

/// Evaluates expressions over abstract values.
struct AbsEvaluator {
    var env: [String: AbsValue]
    /// Refined values for whole sub-expressions (branch conditions on an edge).
    var overrides: [Expr: NumSet] = [:]
    private var memo: [ObjectIdentifier: AbsValue] = [:]

    init(env: [String: AbsValue], overrides: [Expr: NumSet] = [:]) {
        self.env = env
        self.overrides = overrides
    }

    static func signed(_ v: Int128, _ w: Int) -> Int128 { Expr.signed(UInt128(truncatingIfNeeded: v), w) }
    static func wrap(_ v: Int128, _ w: Int) -> Int128 { Int128(UInt128(truncatingIfNeeded: v) & Expr.mask(w)) }

    /// An interval result only when it stays inside [0, 2^w).
    static func fits(_ l: Int128, _ h: Int128, _ s: Int128, _ w: Int) -> NumSet? {
        guard l >= 0, h <= Int128(Expr.mask(min(w, 126))), l <= h else { return nil }
        return l == h ? .const_(l) : .interval(lo: l, hi: h, stride: max(s, 1))
    }

    /// Numbers of a stack-relative value as signed offsets.
    static func signedSet(_ n: NumSet, _ w: Int) -> NumSet? {
        if case .values(let v) = n { return .of(v.map { signed($0, w) }) }
        let half = Int128(1) << Int128(w - 1)
        if n.hi < half { return n }
        if n.lo >= half { return .interval(lo: n.lo - (half << 1), hi: n.hi - (half << 1), stride: n.stride) }
        return nil
    }

    mutating func eval(_ e: Expr) -> AbsValue {
        if let v = memo[ObjectIdentifier(e)] { return v }
        var r = compute(e)
        if let o = overrides[e] {
            switch r {
            case .num(let n): r = n.clamp(o.lo, o.hi).map { n2 in
                if case .values = o, let xs = n2.elements(limit: 4096) { return .num(.of(xs.filter { x in o.elements(limit: 4096)?.contains(x) ?? true })) }
                return .num(n2)
            } ?? .num(o)
            case .top: r = .num(o)
            case .stack: break
            }
        }
        memo[ObjectIdentifier(e)] = r
        return r
    }

    private mutating func compute(_ e: Expr) -> AbsValue {
        let w = e.width
        switch e.op {
        case .const: return .const_(Int128(e.value))
        case .sym: return env[e.name] ?? .top
        default: break
        }
        let a = eval(e.args[0])
        let b: AbsValue = e.args.count > 1 ? eval(e.args[1]) : .top
        switch e.op {
        case .add, .sub:
            let sub = e.op == .sub
            switch (a, b) {
            case (.num(let x), .num(let y)):
                return NumSet.lift(x, y, exact: { Self.wrap(sub ? $0 - $1 : $0 + $1, w) }, interval: { x, y in
                    sub ? Self.fits(x.lo - y.hi, x.hi - y.lo, NumSet.gcd(x.stride, y.stride), w)
                        : Self.fits(x.lo + y.lo, x.hi + y.hi, NumSet.gcd(x.stride, y.stride), w)
                }).map(AbsValue.num) ?? .top
            case (.stack(let x), .num(let y)):
                guard let ys = Self.signedSet(y, w) else { return .top }
                return NumSet.lift(x, ys, exact: { sub ? $0 - $1 : $0 + $1 }, interval: { x, y in
                    sub ? .interval(lo: x.lo - y.hi, hi: x.hi - y.lo, stride: max(NumSet.gcd(x.stride, y.stride), 1))
                        : .interval(lo: x.lo + y.lo, hi: x.hi + y.hi, stride: max(NumSet.gcd(x.stride, y.stride), 1))
                }).map(AbsValue.stack) ?? .top
            case (.num(let x), .stack(let y)) where !sub:
                guard let xs = Self.signedSet(x, w) else { return .top }
                return NumSet.lift(xs, y, exact: { $0 + $1 }, interval: { _, _ in nil }).map(AbsValue.stack) ?? .top
            case (.stack(let x), .stack(let y)) where sub:
                return NumSet.lift(x, y, exact: { Self.wrap($0 - $1, w) }, interval: { _, _ in nil }).map(AbsValue.num) ?? .top
            default: return .top
            }
        case .neg:
            guard case .num(let x) = a else { return .top }
            return NumSet.lift(x, .const_(0), exact: { v, _ in Self.wrap(-v, w) }, interval: { _, _ in nil }).map(AbsValue.num) ?? .top
        case .mul, .and, .or, .xor, .shl, .lshr, .ashr, .udiv, .urem, .sdiv, .srem:
            guard case .num(let x) = a, case .num(let y) = b else {
                // Pointer alignment: (sp0 + k) & ~15 keeps the stack region but loses the offset.
                return .top
            }
            let op = e.op
            let bw = e.args[1].width
            let exact: (Int128, Int128) -> Int128? = { i, j in
                let ui = UInt128(truncatingIfNeeded: i), uj = UInt128(truncatingIfNeeded: j)
                let r: UInt128
                switch op {
                case .mul: r = ui &* uj
                case .and: r = ui & uj
                case .or: r = ui | uj
                case .xor: r = ui ^ uj
                case .shl: r = uj >= UInt128(w) ? 0 : ui << uj
                case .lshr: r = uj >= UInt128(w) ? 0 : ui >> uj
                case .ashr: r = UInt128(bitPattern: Expr.signed(ui, w) >> Int128(min(uj, UInt128(w - 1))))
                case .udiv: guard uj != 0 else { return nil }; r = ui / uj
                case .urem: guard uj != 0 else { return nil }; r = ui % uj
                default: return nil
                }
                _ = bw
                return Int128(r & Expr.mask(w))
            }
            let interval: (NumSet, NumSet) -> NumSet? = { x, y in
                switch op {
                case .mul:
                    guard let k = y.singleton ?? x.singleton, k >= 0 else { return nil }
                    let s = y.singleton != nil ? x : y
                    return Self.fits(s.lo * k, s.hi * k, s.stride * k, w)
                case .shl:
                    guard let k = y.singleton, k >= 0, k < 64 else { return nil }
                    let m = Int128(1) << Int128(k)
                    return Self.fits(x.lo * m, x.hi * m, x.stride * m, w)
                case .lshr:
                    guard let k = y.singleton, k >= 0, k < 126 else { return nil }
                    let m = Int128(1) << Int128(k)
                    let s = x.stride % m == 0 ? x.stride / m : 1
                    return Self.fits(x.lo / m, x.hi / m, s, w)
                case .and:
                    guard let k = y.singleton ?? x.singleton, k >= 0 else { return nil }
                    let other = y.singleton != nil ? x : y
                    // Mask of low bits: keeps a value already under it.
                    if (k & (k + 1)) == 0, other.lo >= 0, other.hi <= k { return other }
                    return Self.fits(0, min(k, other.lo >= 0 ? other.hi : k), 1, w)
                case .urem:
                    guard let k = y.singleton, k > 0 else { return nil }
                    if x.lo >= 0 && x.hi < k { return x }
                    return Self.fits(0, k - 1, 1, w)
                case .udiv:
                    guard let k = y.singleton, k > 0 else { return nil }
                    return Self.fits(x.lo / k, x.hi / k, 1, w)
                default: return nil
                }
            }
            return NumSet.lift(x, y, exact: exact, interval: interval).map(AbsValue.num) ?? .top
        case .not:
            guard case .num(let x) = a else { return .top }
            return NumSet.lift(x, .const_(0), exact: { v, _ in Self.wrap(~v, w) }, interval: { x, _ in
                let m = Int128(Expr.mask(w))
                return Self.fits(m - x.hi, m - x.lo, x.stride, w)
            }).map(AbsValue.num) ?? .top
        case .eq, .ult, .ule, .slt, .sle:
            if case .num(let x) = a, case .num(let y) = b,
               let xs = x.elements(limit: 16), let ys = y.elements(limit: 16) {
                let aw = e.args[0].width
                var results = Set<Int128>()
                for i in xs { for j in ys {
                    let ui = UInt128(truncatingIfNeeded: i), uj = UInt128(truncatingIfNeeded: j)
                    let r: Bool
                    switch e.op {
                    case .eq: r = ui == uj
                    case .ult: r = ui < uj
                    case .ule: r = ui <= uj
                    case .slt: r = Expr.signed(ui, aw) < Expr.signed(uj, aw)
                    default: r = Expr.signed(ui, aw) <= Expr.signed(uj, aw)
                    }
                    results.insert(r ? 1 : 0)
                } }
                return .num(.of(results))
            }
            return .num(.values([0, 1]))
        case .zext:
            if case .num = a { return a }
            return .top
        case .sext:
            guard case .num(let x) = a else { return .top }
            let iw = e.args[0].width
            if let xs = x.elements(limit: NumSet.maxValues) { return .num(.of(xs.map { Self.wrap(Self.signed($0, iw), w) })) }
            return x.hi < (Int128(1) << Int128(iw - 1)) ? a : .top
        case .extract:
            let lo = Int(e.value)
            guard case .num(let x) = a else {
                if case .stack = a, lo == 0, e.width >= 32 { return a }
                return .top
            }
            if let xs = x.elements(limit: NumSet.maxValues) { return .num(.of(xs.map { Self.wrap($0 >> Int128(lo), w) })) }
            if lo == 0, x.lo >= 0, x.hi <= Int128(Expr.mask(min(w, 126))) { return a }
            return .top
        case .concat:
            guard case .num(let x) = a, case .num(let y) = b else { return .top }
            let lw = e.args[1].width
            return NumSet.lift(x, y, exact: { ($0 << Int128(lw)) | $1 }, interval: { x, y in
                x.singleton == 0 ? y : nil
            }).map(AbsValue.num) ?? .top
        case .ite:
            let t = eval(e.args[1]), f = eval(e.args[2])
            if case .num(let c) = a, let cv = c.singleton { return cv != 0 ? t : f }
            return t.join(f)
        default: return .top
        }
    }
}

/// Constraints a branch condition puts on sub-expressions (unsigned intervals), when it holds
/// (`positive`) or fails.
enum Refinement {
    static func refine(_ c: Expr, _ positive: Bool) -> [Expr: (Int128, Int128)] {
        switch c.op {
        case .not: return refine(c.args[0], !positive)
        case .and where c.width == 1:
            let a = refine(c.args[0], positive), b = refine(c.args[1], positive)
            return positive ? meet(a, b) : join(a, b)
        case .or where c.width == 1:
            let a = refine(c.args[0], positive), b = refine(c.args[1], positive)
            return positive ? join(a, b) : meet(a, b)
        case .ult, .ule, .eq:
            let x = c.args[0], y = c.args[1]
            let maxv = Int128(Expr.mask(min(x.width, 126)))
            if let k0 = y.constValue, !x.isConst {
                let k = Int128(k0)
                switch c.op {
                case .ult: return positive ? (k > 0 ? one(x, 0, k - 1) : [:]) : one(x, k, maxv)
                case .ule: return positive ? one(x, 0, k) : (k < maxv ? one(x, k + 1, maxv) : [:])
                default:
                    if positive { return one(x, k, k) }
                    if k == 0 { return one(x, 1, maxv) }
                    if k == maxv { return one(x, 0, maxv - 1) }
                    return [:]
                }
            }
            if let k0 = x.constValue, !y.isConst {
                let k = Int128(k0)
                switch c.op {
                case .ult: return positive ? (k < maxv ? one(y, k + 1, maxv) : [:]) : one(y, 0, k)
                case .ule: return positive ? one(y, k, maxv) : (k > 0 ? one(y, 0, k - 1) : [:])
                default: return positive ? one(y, k, k) : [:]
                }
            }
            return [:]
        default:
            // A bare boolean term: the term is 1 / 0.
            if c.width == 1, !c.isConst { return positive ? one(c, 1, 1) : one(c, 0, 0) }
            return [:]
        }
    }

    static func one(_ e: Expr, _ lo: Int128, _ hi: Int128) -> [Expr: (Int128, Int128)] { [e: (lo, hi)] }

    static func meet(_ a: [Expr: (Int128, Int128)], _ b: [Expr: (Int128, Int128)]) -> [Expr: (Int128, Int128)] {
        var r = a
        for (k, v) in b { r[k] = r[k].map { (max($0.0, v.0), min($0.1, v.1)) } ?? v }
        return r
    }

    static func join(_ a: [Expr: (Int128, Int128)], _ b: [Expr: (Int128, Int128)]) -> [Expr: (Int128, Int128)] {
        var r: [Expr: (Int128, Int128)] = [:]
        for (k, v) in a { if let u = b[k] { r[k] = (min(v.0, u.0), max(v.1, u.1)) } }
        return r
    }
}
