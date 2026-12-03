/// Bit-vector expressions (1–128 bits). Width-1 expressions are booleans. The static
/// constructors fold constants and apply local rewrites, so concrete p-code evaluates to
/// constants and partial-register round trips (extract/concat) collapse.
public final class Expr: Hashable, CustomStringConvertible, @unchecked Sendable {
    public enum Op: UInt8, Sendable {
        case const, sym
        case add, sub, mul, udiv, urem, sdiv, srem
        case and, or, xor, not, neg
        case shl, lshr, ashr
        case eq, ult, ule, slt, sle
        case zext, sext, extract, concat, ite
    }

    public let op: Op
    public let width: Int
    public let args: [Expr]
    /// Constant value (`const`) or low bit (`extract`).
    public let value: UInt128
    /// Symbol name (`sym`).
    public let name: String
    public let depth: Int
    private let hash: Int

    init(_ op: Op, _ width: Int, _ args: [Expr] = [], value: UInt128 = 0, name: String = "") {
        precondition(width >= 1 && width <= 128, "bit-vector width \(width)")
        self.op = op
        self.width = width
        self.args = args
        self.value = value
        self.name = name
        depth = 1 + (args.map(\.depth).max() ?? 0)
        var h = Hasher()
        h.combine(op)
        h.combine(width)
        h.combine(value)
        h.combine(name)
        for a in args { h.combine(a.hash) }
        hash = h.finalize()
    }

    public static func == (a: Expr, b: Expr) -> Bool {
        if a === b { return true }
        return a.hash == b.hash && a.op == b.op && a.width == b.width && a.value == b.value && a.name == b.name && a.args == b.args
    }

    public func hash(into h: inout Hasher) { h.combine(hash) }

    public var isConst: Bool { op == .const }
    public var constValue: UInt128? { op == .const ? value : nil }
    public var isTrue: Bool { op == .const && width == 1 && value == 1 }
    public var isFalse: Bool { op == .const && width == 1 && value == 0 }

    // MARK: Helpers

    @inline(__always) public static func mask(_ w: Int) -> UInt128 { w >= 128 ? .max : (UInt128(1) << UInt128(w)) &- 1 }
    @inline(__always) public static func signed(_ v: UInt128, _ w: Int) -> Int128 {
        if w >= 128 { return Int128(bitPattern: v) }
        let s = UInt128(1) << UInt128(w - 1)
        let m = v & mask(w)
        return (m & s) != 0 ? Int128(bitPattern: m | ~mask(w)) : Int128(m)
    }

    // MARK: Leaves

    public static func const_(_ v: some BinaryInteger, _ w: Int) -> Expr { Expr(.const, w, value: UInt128(truncatingIfNeeded: v) & mask(w)) }
    public static func bool(_ b: Bool) -> Expr { b ? trueExpr : falseExpr }
    public static let trueExpr = Expr(.const, 1, value: 1)
    public static let falseExpr = Expr(.const, 1, value: 0)
    public static func sym(_ name: String, _ w: Int) -> Expr { Expr(.sym, w, name: name) }

    // MARK: Arithmetic

    public static func add(_ a0: Expr, _ b0: Expr) -> Expr {
        var a = a0, b = b0
        if a.isConst && !b.isConst { swap(&a, &b) }
        let w = a.width
        if let x = a.constValue, let y = b.constValue { return const_(x &+ y, w) }
        if b.constValue == 0 { return a }
        // (x + c1) + c2
        if let c2 = b.constValue, a.op == .add, let c1 = a.args[1].constValue { return add(a.args[0], const_(c1 &+ c2, w)) }
        // (x + c) + y → (x + y) + c
        if a.op == .add, a.args[1].isConst, !b.isConst { return add(add(a.args[0], b), a.args[1]) }
        if b.op == .add, b.args[1].isConst { return add(add(a, b.args[0]), b.args[1]) }
        return Expr(.add, w, [a, b])
    }

    public static func sub(_ a: Expr, _ b: Expr) -> Expr {
        if a == b { return const_(0, a.width) }
        if let y = b.constValue { return add(a, const_(0 &- y, a.width)) }
        if let x = a.constValue, x == 0 { return neg(b) }
        // (x + c) - x
        if a.op == .add, a.args[0] == b, a.args[1].isConst { return a.args[1] }
        return Expr(.sub, a.width, [a, b])
    }

    public static func neg(_ a: Expr) -> Expr {
        if let x = a.constValue { return const_(0 &- x, a.width) }
        if a.op == .neg { return a.args[0] }
        return Expr(.neg, a.width, [a])
    }

    public static func mul(_ a0: Expr, _ b0: Expr) -> Expr {
        var a = a0, b = b0
        if a.isConst && !b.isConst { swap(&a, &b) }
        if let x = a.constValue, let y = b.constValue { return const_(x &* y, a.width) }
        if b.constValue == 0 { return b }
        if b.constValue == 1 { return a }
        if let y = b.constValue, y.nonzeroBitCount == 1 { return shl(a, const_(UInt128(y.trailingZeroBitCount), a.width)) }
        // Narrow a widened product: zext(x:n) * zext(y:m) fits in n+m bits.
        let w = a.width
        let na = significantWidth(a), nb = significantWidth(b)
        if na + nb < w, na < w || nb < w {
            let n = na + nb
            return zext(mul(extract(a, 0, n), extract(b, 0, n)), w)
        }
        return Expr(.mul, w, [a, b])
    }

    /// Bits that can be non-zero in `e` (it is a zero-extension of its low `significantWidth` bits).
    static func significantWidth(_ e: Expr) -> Int {
        switch e.op {
        case .const: return max(1, UInt128.bitWidth - e.value.leadingZeroBitCount)
        case .zext: return significantWidth(e.args[0])
        case .and: return min(significantWidth(e.args[0]), significantWidth(e.args[1]))
        default: return e.width
        }
    }

    public static func udiv(_ a: Expr, _ b: Expr) -> Expr {
        let w = a.width
        if let x = a.constValue, let y = b.constValue { return const_(y == 0 ? mask(w) : x / y, w) }
        if b.constValue == 1 { return a }
        if let y = b.constValue, y.nonzeroBitCount == 1 { return lshr(a, const_(UInt128(y.trailingZeroBitCount), w)) }
        return Expr(.udiv, w, [a, b])
    }

    public static func urem(_ a: Expr, _ b: Expr) -> Expr {
        let w = a.width
        if let x = a.constValue, let y = b.constValue { return const_(y == 0 ? x : x % y, w) }
        if let y = b.constValue, y.nonzeroBitCount == 1 { return and(a, const_(y &- 1, w)) }
        return Expr(.urem, w, [a, b])
    }

    public static func sdiv(_ a: Expr, _ b: Expr) -> Expr {
        let w = a.width
        if let x = a.constValue, let y = b.constValue {
            let sx = signed(x, w), sy = signed(y, w)
            if sy == 0 { return const_(sx < 0 ? 1 : mask(w), w) }
            if sy == -1 { return const_(UInt128(bitPattern: 0 &- sx), w) }
            return const_(UInt128(bitPattern: sx / sy), w)
        }
        if b.constValue == 1 { return a }
        return Expr(.sdiv, w, [a, b])
    }

    public static func srem(_ a: Expr, _ b: Expr) -> Expr {
        let w = a.width
        if let x = a.constValue, let y = b.constValue {
            let sx = signed(x, w), sy = signed(y, w)
            if sy == 0 { return a }
            if sy == -1 { return const_(0, w) }
            return const_(UInt128(bitPattern: sx % sy), w)
        }
        return Expr(.srem, w, [a, b])
    }

    // MARK: Bitwise

    public static func and(_ a0: Expr, _ b0: Expr) -> Expr {
        var a = a0, b = b0
        if a.isConst && !b.isConst { swap(&a, &b) }
        let w = a.width
        if let x = a.constValue, let y = b.constValue { return const_(x & y, w) }
        if b.constValue == 0 { return b }
        if b.constValue == mask(w) { return a }
        if a == b { return a }
        if (a.op == .not && a.args[0] == b) || (b.op == .not && b.args[0] == a) { return const_(0, w) }
        // zext(p) & zext(q) for booleans
        if a.op == .zext, b.op == .zext, a.args[0].width == 1, b.args[0].width == 1 { return zext(and(a.args[0], b.args[0]), w) }
        // zext(p) & 1 for booleans
        if a.op == .zext, a.args[0].width == 1, let y = b.constValue { return (y & 1) == 1 ? a : const_(0, w) }
        // (x & c1) & c2
        if let c2 = b.constValue, a.op == .and, let c1 = a.args[1].constValue { return and(a.args[0], const_(c1 & c2, w)) }
        // zext(x) & c where c covers x
        if let c = b.constValue, a.op == .zext, c & mask(a.args[0].width) == mask(a.args[0].width) { return a }
        return Expr(.and, w, [a, b])
    }

    public static func or(_ a0: Expr, _ b0: Expr) -> Expr {
        var a = a0, b = b0
        if a.isConst && !b.isConst { swap(&a, &b) }
        let w = a.width
        if let x = a.constValue, let y = b.constValue { return const_(x | y, w) }
        if b.constValue == 0 { return a }
        if b.constValue == mask(w) { return b }
        if a == b { return a }
        if (a.op == .not && a.args[0] == b) || (b.op == .not && b.args[0] == a) { return const_(mask(w), w) }
        if a.op == .zext, b.op == .zext, a.args[0].width == 1, b.args[0].width == 1 { return zext(or(a.args[0], b.args[0]), w) }
        return Expr(.or, w, [a, b])
    }

    public static func xor(_ a0: Expr, _ b0: Expr) -> Expr {
        var a = a0, b = b0
        if a.isConst && !b.isConst { swap(&a, &b) }
        let w = a.width
        if let x = a.constValue, let y = b.constValue { return const_(x ^ y, w) }
        if b.constValue == 0 { return a }
        if a == b { return const_(0, w) }
        if b.constValue == mask(w) { return not(a) }
        // zext(p) ^ 1 = zext(!p) for booleans
        if a.op == .zext, a.args[0].width == 1, b.constValue == 1 { return zext(not(a.args[0]), w) }
        if a.op == .zext, b.op == .zext, a.args[0].width == 1, b.args[0].width == 1 { return zext(xor(a.args[0], b.args[0]), w) }
        return Expr(.xor, w, [a, b])
    }

    public static func not(_ a: Expr) -> Expr {
        if let x = a.constValue { return const_(~x, a.width) }
        if a.op == .not { return a.args[0] }
        return Expr(.not, a.width, [a])
    }

    // MARK: Shifts (amount of any width)

    private static func amount(_ b: Expr) -> UInt128? { b.constValue }

    /// Shift with an amount wider than the value: amounts past the width give `fill`.
    private static func wideShift(_ a: Expr, _ b0: Expr, fill: Expr, _ f: (Expr, Expr) -> Expr) -> Expr {
        let w = a.width
        return ite(ult(b0, const_(UInt128(w), b0.width)), f(a, extract(b0, 0, w)), fill)
    }

    public static func shl(_ a: Expr, _ b0: Expr) -> Expr {
        let w = a.width
        if b0.width > w, !b0.isConst { return wideShift(a, b0, fill: const_(0, w), shl) }
        let b = b0.width == w ? b0 : (b0.width < w ? zext(b0, w) : extract(b0, 0, w))
        if let s = amount(b0) {
            if s == 0 { return a }
            if s >= UInt128(w) { return const_(0, w) }
            if let x = a.constValue { return const_(x << s, w) }
        }
        return Expr(.shl, w, [a, b])
    }

    public static func lshr(_ a: Expr, _ b0: Expr) -> Expr {
        let w = a.width
        if b0.width > w, !b0.isConst { return wideShift(a, b0, fill: const_(0, w), lshr) }
        let b = b0.width == w ? b0 : (b0.width < w ? zext(b0, w) : extract(b0, 0, w))
        if let s = amount(b0) {
            if s == 0 { return a }
            if s >= UInt128(w) { return const_(0, w) }
            if let x = a.constValue { return const_((x & mask(w)) >> s, w) }
            return zext(extract(a, Int(s), w - Int(s)), w)
        }
        return Expr(.lshr, w, [a, b])
    }

    public static func ashr(_ a: Expr, _ b0: Expr) -> Expr {
        let w = a.width
        if b0.width > w, !b0.isConst { return wideShift(a, b0, fill: ashr(a, const_(UInt128(w - 1), w)), ashr) }
        let b = b0.width == w ? b0 : (b0.width < w ? zext(b0, w) : extract(b0, 0, w))
        if let s = amount(b0) {
            if s == 0 { return a }
            let sh = min(s, UInt128(w - 1))
            if let x = a.constValue { return const_(UInt128(bitPattern: signed(x, w) >> Int128(sh)), w) }
            return sext(extract(a, Int(sh), w - Int(sh)), w)
        }
        return Expr(.ashr, w, [a, b])
    }

    // MARK: Comparisons (width 1)

    public static func eq(_ a0: Expr, _ b0: Expr) -> Expr {
        var a = a0, b = b0
        if a.isConst && !b.isConst { swap(&a, &b) }
        if let x = a.constValue, let y = b.constValue { return bool(x == y) }
        if a == b { return trueExpr }
        if let c = b.constValue {
            let w = a.width
            if w == 1 { return c == 1 ? a : not(a) }
            switch a.op {
            case .add where a.args[1].isConst: return eq(a.args[0], const_(c &- a.args[1].value, w))
            case .xor where a.args[1].isConst: return eq(a.args[0], const_(c ^ a.args[1].value, w))
            case .sub where a.args[0].isConst: return eq(a.args[1], const_(a.args[0].value &- c, w))
            case .neg: return eq(a.args[0], const_(0 &- c, w))
            case .not: return eq(a.args[0], const_(~c, w))
            case .zext:
                let iw = a.args[0].width
                if c > mask(iw) { return falseExpr }
                return eq(a.args[0], const_(c, iw))
            case .sext:
                let iw = a.args[0].width
                let sc = signed(c, w)
                if sc < signed(UInt128(1) << UInt128(iw - 1), iw) || sc > Int128(mask(iw - 1)) { return falseExpr }
                return eq(a.args[0], const_(c, iw))
            case .concat:
                let lw = a.args[1].width
                return and(eq(a.args[0], const_(c >> UInt128(lw), a.args[0].width)), eq(a.args[1], const_(c, lw)))
            case .ite where a.args[1].isConst && a.args[2].isConst:
                let t = a.args[1].value == c, f = a.args[2].value == c
                if t && f { return trueExpr }
                if !t && !f { return falseExpr }
                return t ? a.args[0] : not(a.args[0])
            default: break
            }
        }
        // x - y == 0
        if b.constValue == 0, a.op == .sub { return eq(a.args[0], a.args[1]) }
        return Expr(.eq, 1, [a, b])
    }

    public static func ne(_ a: Expr, _ b: Expr) -> Expr { not(eq(a, b)) }

    /// A cheap unsigned upper bound of `e`.
    public static func upperBound(_ e: Expr) -> UInt128 {
        switch e.op {
        case .const: return e.value
        case .and: return min(upperBound(e.args[0]), upperBound(e.args[1]))
        case .zext: return upperBound(e.args[0])
        case .lshr where e.args[1].isConst: return upperBound(e.args[0]) >> min(e.args[1].value, 127)
        case .urem where e.args[1].isConst && e.args[1].value > 0: return min(upperBound(e.args[0]), e.args[1].value - 1)
        case .ite: return max(upperBound(e.args[1]), upperBound(e.args[2]))
        default: return mask(e.width)
        }
    }

    public static func ult(_ a: Expr, _ b: Expr) -> Expr {
        if let x = a.constValue, let y = b.constValue { return bool(x < y) }
        if let y = b.constValue, upperBound(a) < y { return trueExpr }
        if let x = a.constValue, x >= upperBound(b) { return falseExpr }
        if a == b { return falseExpr }
        if b.constValue == 0 { return falseExpr }
        if a.constValue == mask(a.width) { return falseExpr }
        if b.constValue == 1 { return eq(a, b.width == 1 ? falseExpr : const_(0, a.width)) }
        if a.op == .zext, let c = b.constValue, c > mask(a.args[0].width) { return trueExpr }
        return Expr(.ult, 1, [a, b])
    }

    public static func ule(_ a: Expr, _ b: Expr) -> Expr {
        if let x = a.constValue, let y = b.constValue { return bool(x <= y) }
        if let y = b.constValue, upperBound(a) <= y { return trueExpr }
        if let x = a.constValue, x > upperBound(b) { return falseExpr }
        if a == b { return trueExpr }
        if a.constValue == 0 { return trueExpr }
        if b.constValue == mask(b.width) { return trueExpr }
        if a.op == .zext, let c = b.constValue, c >= mask(a.args[0].width) { return trueExpr }
        return Expr(.ule, 1, [a, b])
    }

    public static func slt(_ a: Expr, _ b: Expr) -> Expr {
        if let x = a.constValue, let y = b.constValue { return bool(signed(x, a.width) < signed(y, a.width)) }
        if a == b { return falseExpr }
        // x < 0 ⇔ sign bit
        if b.constValue == 0 { return extract(a, a.width - 1, 1) }
        return Expr(.slt, 1, [a, b])
    }

    public static func sle(_ a: Expr, _ b: Expr) -> Expr {
        if let x = a.constValue, let y = b.constValue { return bool(signed(x, a.width) <= signed(y, a.width)) }
        if a == b { return trueExpr }
        return Expr(.sle, 1, [a, b])
    }

    // MARK: Width changes

    public static func zext(_ a: Expr, _ w: Int) -> Expr {
        if w == a.width { return a }
        if w < a.width { return extract(a, 0, w) }
        if let x = a.constValue { return const_(x, w) }
        if a.op == .zext { return zext(a.args[0], w) }
        return Expr(.zext, w, [a])
    }

    public static func sext(_ a: Expr, _ w: Int) -> Expr {
        if w == a.width { return a }
        if w < a.width { return extract(a, 0, w) }
        if let x = a.constValue { return const_(UInt128(bitPattern: signed(x, a.width)), w) }
        if a.op == .sext { return sext(a.args[0], w) }
        if a.op == .zext { return zext(a.args[0], w) }
        return Expr(.sext, w, [a])
    }

    /// Bits `lo ..< lo+w` of `a`.
    public static func extract(_ a: Expr, _ lo: Int, _ w: Int) -> Expr {
        precondition(lo >= 0 && lo + w <= a.width, "extract \(lo)+\(w) of \(a.width)")
        if lo == 0 && w == a.width { return a }
        if let x = a.constValue { return const_(x >> UInt128(lo), w) }
        switch a.op {
        case .extract: return extract(a.args[0], Int(a.value) + lo, w)
        case .zext:
            let inner = a.args[0]
            if lo + w <= inner.width { return extract(inner, lo, w) }
            if lo >= inner.width { return const_(0, w) }
            return zext(extract(inner, lo, inner.width - lo), w)
        case .sext:
            let inner = a.args[0]
            if lo + w <= inner.width { return extract(inner, lo, w) }
            if lo < inner.width { return sext(extract(inner, lo, inner.width - lo), w) }
        case .concat:
            let h = a.args[0], l = a.args[1]
            if lo + w <= l.width { return extract(l, lo, w) }
            if lo >= l.width { return extract(h, lo - l.width, w) }
            return concat(extract(h, 0, lo + w - l.width), extract(l, lo, l.width - lo))
        case .and, .or, .xor:
            let x = extract(a.args[0], lo, w), y = extract(a.args[1], lo, w)
            return a.op == .and ? and(x, y) : a.op == .or ? or(x, y) : xor(x, y)
        case .not: return not(extract(a.args[0], lo, w))
        case .add where lo == 0: return add(extract(a.args[0], 0, w), extract(a.args[1], 0, w))
        case .sub where lo == 0: return sub(extract(a.args[0], 0, w), extract(a.args[1], 0, w))
        case .mul where lo == 0: return mul(extract(a.args[0], 0, w), extract(a.args[1], 0, w))
        case .neg where lo == 0: return neg(extract(a.args[0], 0, w))
        case .ite: return ite(a.args[0], extract(a.args[1], lo, w), extract(a.args[2], lo, w))
        case .shl where lo == 0 && a.args[1].isConst: return shl(extract(a.args[0], 0, w), a.args[1])
        default: break
        }
        return Expr(.extract, w, [a], value: UInt128(lo))
    }

    /// `hi` in the upper bits, `lo` in the lower bits.
    public static func concat(_ hi: Expr, _ lo: Expr) -> Expr {
        let w = hi.width + lo.width
        if let x = hi.constValue, let y = lo.constValue { return const_((x << UInt128(lo.width)) | y, w) }
        if hi.constValue == 0 { return zext(lo, w) }
        // extract(x, a, n) ++ extract(x, b, m) with b + m == a
        if hi.op == .extract, lo.op == .extract, hi.args[0] == lo.args[0], Int(lo.value) + lo.width == Int(hi.value) {
            return extract(hi.args[0], Int(lo.value), w)
        }
        // extract(x, n, m) ++ x' where x' = low n bits of x
        if hi.op == .extract, lo.width == Int(hi.value), extract(hi.args[0], 0, lo.width) == lo {
            return extract(hi.args[0], 0, w)
        }
        // hi ++ (m ++ l): merge hi with m
        if lo.op == .concat {
            let merged = concat(hi, lo.args[0])
            if merged.op != .concat { return concat(merged, lo.args[1]) }
        }
        // sign fill: extract(x, top) replicated is sext — leave as is.
        return Expr(.concat, w, [hi, lo])
    }

    public static func ite(_ c: Expr, _ t: Expr, _ f: Expr) -> Expr {
        if c.isTrue { return t }
        if c.isFalse { return f }
        if t == f { return t }
        if t.width == 1, t.isTrue, f.isFalse { return c }
        if t.width == 1, t.isFalse, f.isTrue { return not(c) }
        if c.op == .not { return ite(c.args[0], f, t) }
        return Expr(.ite, t.width, [c, t, f])
    }

    /// `e != 0` as a boolean.
    public static func truth(_ e: Expr) -> Expr { e.width == 1 ? e : not(eq(e, const_(0, e.width))) }

    // MARK: Inspection

    /// Free symbols (name → width).
    public var symbols: [String: Int] {
        var out: [String: Int] = [:]
        var seen = Set<ObjectIdentifier>()
        func walk(_ e: Expr) {
            guard seen.insert(ObjectIdentifier(e)).inserted else { return }
            if e.op == .sym { out[e.name] = e.width }
            for a in e.args { walk(a) }
        }
        walk(self)
        return out
    }

    /// Concrete value under `model` (unknown symbols are 0).
    public func evaluate(_ model: [String: UInt128]) -> UInt128 {
        var memo: [ObjectIdentifier: UInt128] = [:]
        return evaluate(model, &memo)
    }

    func evaluate(_ m: [String: UInt128], _ memo: inout [ObjectIdentifier: UInt128]) -> UInt128 {
        if let v = memo[ObjectIdentifier(self)] { return v }
        let w = width
        func a(_ i: Int) -> UInt128 { args[i].evaluate(m, &memo) }
        let r: UInt128
        switch op {
        case .const: r = value
        case .sym: r = (m[name] ?? 0) & Self.mask(w)
        default:
            // Fold through the constructors on constant arguments.
            let cs = args.indices.map { Expr.const_(a($0), args[$0].width) }
            r = Self.rebuild(self, cs).value
        }
        memo[ObjectIdentifier(self)] = r
        return r
    }

    /// The same operation over new arguments.
    public static func rebuild(_ e: Expr, _ a: [Expr]) -> Expr {
        switch e.op {
        case .const, .sym: return e
        case .add: return add(a[0], a[1])
        case .sub: return sub(a[0], a[1])
        case .mul: return mul(a[0], a[1])
        case .udiv: return udiv(a[0], a[1])
        case .urem: return urem(a[0], a[1])
        case .sdiv: return sdiv(a[0], a[1])
        case .srem: return srem(a[0], a[1])
        case .and: return and(a[0], a[1])
        case .or: return or(a[0], a[1])
        case .xor: return xor(a[0], a[1])
        case .not: return not(a[0])
        case .neg: return neg(a[0])
        case .shl: return shl(a[0], a[1])
        case .lshr: return lshr(a[0], a[1])
        case .ashr: return ashr(a[0], a[1])
        case .eq: return eq(a[0], a[1])
        case .ult: return ult(a[0], a[1])
        case .ule: return ule(a[0], a[1])
        case .slt: return slt(a[0], a[1])
        case .sle: return sle(a[0], a[1])
        case .zext: return zext(a[0], e.width)
        case .sext: return sext(a[0], e.width)
        case .extract: return extract(a[0], Int(e.value), e.width)
        case .concat: return concat(a[0], a[1])
        case .ite: return ite(a[0], a[1], a[2])
        }
    }

    /// Replace symbols (by name) and re-simplify.
    public func substitute(_ s: [String: Expr]) -> Expr {
        var memo: [ObjectIdentifier: Expr] = [:]
        func go(_ e: Expr) -> Expr {
            if let r = memo[ObjectIdentifier(e)] { return r }
            let r: Expr
            if e.op == .sym { r = s[e.name] ?? e }
            else if e.args.isEmpty { r = e }
            else {
                let na = e.args.map(go)
                r = zip(na, e.args).allSatisfy({ $0 === $1 }) ? e : Expr.rebuild(e, na)
            }
            memo[ObjectIdentifier(e)] = r
            return r
        }
        return go(self)
    }

    public var description: String { render(maxDepth: 12) }

    public func render(maxDepth: Int) -> String {
        if maxDepth <= 0 { return "…" }
        let d = maxDepth - 1
        func r(_ i: Int) -> String { args[i].render(maxDepth: d) }
        func bin(_ s: String) -> String { "(\(r(0)) \(s) \(r(1)))" }
        switch op {
        case .const: return width == 1 ? (value == 1 ? "true" : "false") : "0x" + String(value, radix: 16)
        case .sym: return name
        case .add: return bin("+")
        case .sub: return bin("-")
        case .mul: return bin("*")
        case .udiv: return bin("/u")
        case .urem: return bin("%u")
        case .sdiv: return bin("/s")
        case .srem: return bin("%s")
        case .and: return bin(width == 1 ? "&&" : "&")
        case .or: return bin(width == 1 ? "||" : "|")
        case .xor: return bin("^")
        case .not: return (width == 1 ? "!" : "~") + r(0)
        case .neg: return "-" + r(0)
        case .shl: return bin("<<")
        case .lshr: return bin(">>u")
        case .ashr: return bin(">>s")
        case .eq: return bin("==")
        case .ult: return bin("<u")
        case .ule: return bin("<=u")
        case .slt: return bin("<s")
        case .sle: return bin("<=s")
        case .zext: return "zext\(width)(\(r(0)))"
        case .sext: return "sext\(width)(\(r(0)))"
        case .extract: return value == 0 ? "\(r(0)):\(width)" : "\(r(0))[\(value)+:\(width)]"
        case .concat: return "(\(r(0)) ++ \(r(1)))"
        case .ite: return "(\(r(0)) ? \(r(1)) : \(r(2)))"
        }
    }
}
