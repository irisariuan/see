import Foundation

/// Sequence diff primitives (LCS with common prefix/suffix trimming).
public enum SequenceDiff {
    public enum Op: Sendable, Hashable {
        case equal(Int, Int)
        case delete(Int)
        case insert(Int)
    }

    /// Edit script turning `a` into `b`. Exact LCS for up to `maxCells` DP cells after trimming;
    /// beyond that the differing middle is reported as delete+insert.
    public static func diff<T: Equatable>(_ a: [T], _ b: [T], maxCells: Int = 4_000_000) -> [Op] {
        var pre = 0
        while pre < a.count, pre < b.count, a[pre] == b[pre] { pre += 1 }
        var suf = 0
        while suf < a.count - pre, suf < b.count - pre, a[a.count - 1 - suf] == b[b.count - 1 - suf] { suf += 1 }
        var ops: [Op] = (0..<pre).map { .equal($0, $0) }
        let n = a.count - pre - suf, m = b.count - pre - suf
        if n > 0 || m > 0 {
            if n == 0 { ops += (0..<m).map { .insert(pre + $0) } }
            else if m == 0 { ops += (0..<n).map { .delete(pre + $0) } }
            else if n * m > maxCells {
                ops += (0..<n).map { .delete(pre + $0) }
                ops += (0..<m).map { .insert(pre + $0) }
            } else {
                // dp[i][j] = LCS length of a[pre+i...] and b[pre+j...] (suffix form, so we can walk forward).
                let w = m + 1
                var dp = [Int32](repeating: 0, count: (n + 1) * w)
                for i in stride(from: n - 1, through: 0, by: -1) {
                    for j in stride(from: m - 1, through: 0, by: -1) {
                        dp[i * w + j] = a[pre + i] == b[pre + j] ? dp[(i + 1) * w + j + 1] + 1 : max(dp[(i + 1) * w + j], dp[i * w + j + 1])
                    }
                }
                var i = 0, j = 0
                while i < n || j < m {
                    if i < n, j < m, a[pre + i] == b[pre + j] { ops.append(.equal(pre + i, pre + j)); i += 1; j += 1 }
                    else if j < m, i == n || dp[i * w + j + 1] >= dp[(i + 1) * w + j] { ops.append(.insert(pre + j)); j += 1 }
                    else { ops.append(.delete(pre + i)); i += 1 }
                }
            }
        }
        for k in 0..<suf { ops.append(.equal(a.count - suf + k, b.count - suf + k)) }
        return ops
    }

    /// Unified diff text ("-", "+", " " prefixed lines with @@ hunk headers). Lines are compared
    /// through `normalize` (e.g. to ignore addresses embedded in auto-generated names).
    public static func unified(_ a: [String], _ b: [String], labelA: String = "a", labelB: String = "b",
                               context: Int = 3, normalize: (String) -> String = { $0 }) -> String {
        let ops = diff(a.map(normalize), b.map(normalize))
        guard ops.contains(where: { if case .equal = $0 { false } else { true } }) else { return "" }
        var out = ["--- \(labelA)", "+++ \(labelB)"]
        // Indices of changed ops, grouped into hunks with context.
        let changed = ops.indices.filter { if case .equal = ops[$0] { false } else { true } }
        var hunks: [(Int, Int)] = []
        for c in changed {
            let lo = max(0, c - context), hi = min(ops.count - 1, c + context)
            if let last = hunks.last, lo <= last.1 + 1 { hunks[hunks.count - 1].1 = hi } else { hunks.append((lo, hi)) }
        }
        for (lo, hi) in hunks {
            var aStart = 0, bStart = 0, aLen = 0, bLen = 0
            var lines: [String] = []
            var first = true
            for k in lo...hi {
                switch ops[k] {
                case .equal(let i, let j):
                    if first { aStart = i; bStart = j; first = false }
                    aLen += 1; bLen += 1; lines.append(" " + a[i])
                case .delete(let i):
                    if first { aStart = i; bStart = nextB(ops, k); first = false }
                    aLen += 1; lines.append("-" + a[i])
                case .insert(let j):
                    if first { aStart = nextA(ops, k); bStart = j; first = false }
                    bLen += 1; lines.append("+" + b[j])
                }
            }
            out.append("@@ -\(aStart + 1),\(aLen) +\(bStart + 1),\(bLen) @@")
            out += lines
        }
        return out.joined(separator: "\n")
    }

    private static func nextA(_ ops: [Op], _ k: Int) -> Int {
        for o in ops[k...] { switch o { case .equal(let i, _), .delete(let i): return i; case .insert: continue } }
        return ops.reduce(0) { r, o in if case .delete = o { r + 1 } else if case .equal = o { r + 1 } else { r } }
    }

    private static func nextB(_ ops: [Op], _ k: Int) -> Int {
        for o in ops[k...] { switch o { case .equal(_, let j), .insert(let j): return j; case .delete: continue } }
        return ops.reduce(0) { r, o in if case .insert = o { r + 1 } else if case .equal = o { r + 1 } else { r } }
    }

    /// Replaces addresses embedded in auto-generated identifiers (FUN_1000…, DAT_…, sub_…, 0x…)
    /// so pseudocode of moved functions compares equal.
    public static func normalizeAddresses(_ line: String) -> String {
        var out = ""
        out.reserveCapacity(line.count)
        var i = line.startIndex
        while i < line.endIndex {
            let c = line[i]
            if c == "_" || c == "x" {
                // Collapse runs of ≥5 hex digits after "_" or "0x".
                var j = line.index(after: i)
                var digits = 0
                while j < line.endIndex, line[j].isHexDigit { digits += 1; j = line.index(after: j) }
                if digits >= 5 && (c == "_" || (out.last == "0")) {
                    out.append(c); out.append("#")
                    i = j
                    continue
                }
            }
            out.append(c)
            i = line.index(after: i)
        }
        return out
    }
}
