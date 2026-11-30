public import SeeCore
public import SeeSleigh

// Control-flow structuring for the native decompiler.
//
// Dominator-tree structuring in the style of Ramsey's "Beyond Relooper" (ICFP 2022), adapted to C:
//
//   tree(x)   = label x; code(x); tree(m1); tree(m2); ...
//               where m1 < m2 < ... (reverse postorder) are the dominator-tree children of x that
//               are not inlined into x's branches (merge points, loop exits, indirect targets).
//   code(x)   = x's statements, then its terminator with each edge translated by `jump`.
//   jump(x→y) = nothing          when y is where the code falls through to anyway
//               continue / break when y is the innermost loop's header / follow
//               tree(y) inline   when y is a dominator child of x with no other forward edge
//               goto y           otherwise (irreducible or crossing edges; always correct)
//
// Loops: a header (target of a back edge from a node it dominates) becomes `while (true)` around
// its in-loop children; out-of-loop children follow the loop, the first one being `break`'s
// target. A post-pass turns `while (true) { if (c) break; ... }` into `while (!c)` and
// `{ ...; if (c) break; }` into `do ... while (!c)`. Before all this, empty conditional blocks
// whose only predecessor is a conditional block are folded into `&&` / `||` conditions.
//
// Every block is emitted exactly once (labels make any goto valid), so the output is always
// correct C; quality degrades to gotos, never to wrong code. Cost is O((N + E) · loop depth)
// with flat arrays keyed by block id; above `maxBlocks` blocks, or when nesting would exceed
// `maxDepth` (stack safety on 512 KB cooperative threads), it falls back to `FlatStructurer`.

/// Region structurer: if / else, loops with break / continue, short-circuit conditions.
public struct RegionStructurer: NStructurer {
    public var maxBlocks: Int
    public var maxDepth: Int

    public init(maxBlocks: Int = 5000, maxDepth: Int = 96) {
        self.maxBlocks = maxBlocks
        self.maxDepth = maxDepth
    }

    public func structure(_ f: NFunction, _ code: [NBlockCode]) -> [NStmt] {
        guard !code.isEmpty, code.count <= maxBlocks,
              let body = RegionBuilder(f, code, maxDepth: maxDepth).run()
        else { return FlatStructurer().structure(f, code) }
        return body
    }

    // Jump tables are recovered on the IR (`SwitchPass`); lowering hands the structurer a
    // `.switch` terminator whose case bodies are single gotos, structured like any other edge.
}

extension NExpr {
    /// Logical negation of a condition, flipping comparisons instead of wrapping in `!` where
    /// that is exact (`a < b` → `b <= a`; not for floats, where NaN breaks the identity).
    public var negatedCondition: NExpr {
        switch self {
        case .op(let o, let a, let s) where a.count == 2:
            switch o {
            case .intEqual: return .op(.intNotEqual, a, size: s)
            case .intNotEqual: return .op(.intEqual, a, size: s)
            case .floatEqual: return .op(.floatNotEqual, a, size: s)
            case .floatNotEqual: return .op(.floatEqual, a, size: s)
            case .intLess: return .op(.intLessEqual, [a[1], a[0]], size: s)
            case .intLessEqual: return .op(.intLess, [a[1], a[0]], size: s)
            case .intSLess: return .op(.intSLessEqual, [a[1], a[0]], size: s)
            case .intSLessEqual: return .op(.intSLess, [a[1], a[0]], size: s)
            case .boolAnd: return .op(.boolOr, [a[0].negatedCondition, a[1].negatedCondition], size: s)
            case .boolOr: return .op(.boolAnd, [a[0].negatedCondition, a[1].negatedCondition], size: s)
            default: break
            }
        case .op(.boolNegate, let a, _) where a.count == 1:
            return a[0]
        case .constant(let v, let s):
            return .constant(v == 0 ? 1 : 0, size: s)
        default:
            break
        }
        return .op(.boolNegate, [self], size: 1)
    }
}

/// One structuring run. A class so the recursive emitters share state without inout plumbing.
final class RegionBuilder {
    enum Term {
        case none
        case jump(NBlockID, Address)
        /// `if (cond) goto taken; else goto fall` (fall -1: falls off the end).
        case cond(NExpr, taken: NBlockID, fall: NBlockID, Address)
        /// `switch (e) { case v: goto t; ... default: goto d; }` (d -1: no default).
        case `switch`(NExpr, [(values: [Int64], target: NBlockID)], default: NBlockID, Address)
        /// return / indirect goto / anything else: printed as is.
        case exit(NStmt)
    }

    let f: NFunction
    let code: [NBlockCode]
    let n: Int
    let maxDepth: Int

    var term: [Term]
    var succ: [[NBlockID]]
    var pred: [[NBlockID]]
    /// Targeted by something other than a terminator edge (mid-block goto, indirect jump).
    var extraTarget: [Bool]
    /// Folded into a predecessor's short-circuit condition.
    var absorbed: [Bool]

    var order: [NBlockID] = []
    var rpo: [Int32]
    var idom: [NBlockID]
    var kids: [[NBlockID]]
    var pre: [Int32]
    var post: [Int32]
    var forwardPreds: [Int32]
    var isHeader: [Bool]
    var subtree: [Int32]

    var inlineOK: [Bool]
    var emitted: [Bool]
    var mark: [NBlockID]
    var loops: [(header: NBlockID, follow: NBlockID)] = []
    var depth = 0
    var aborted = false

    init(_ f: NFunction, _ code: [NBlockCode], maxDepth: Int) {
        self.f = f
        self.code = code
        n = code.count
        self.maxDepth = maxDepth
        term = Array(repeating: .none, count: n)
        succ = Array(repeating: [], count: n)
        pred = Array(repeating: [], count: n)
        extraTarget = Array(repeating: false, count: n)
        absorbed = Array(repeating: false, count: n)
        rpo = Array(repeating: -1, count: n)
        idom = Array(repeating: -1, count: n)
        kids = Array(repeating: [], count: n)
        pre = Array(repeating: 0, count: n)
        post = Array(repeating: 0, count: n)
        forwardPreds = Array(repeating: 0, count: n)
        isHeader = Array(repeating: false, count: n)
        subtree = Array(repeating: 1, count: n)
        inlineOK = Array(repeating: false, count: n)
        emitted = Array(repeating: false, count: n)
        mark = Array(repeating: -1, count: n)
    }

    func run() -> [NStmt]? {
        buildGraph()
        shortCircuit()
        computeOrder()
        computeDominators()
        classify()

        var out: [NStmt] = []
        tree(0, fall: -1, into: &out)
        if aborted { return nil }

        // Unreachable blocks (and, defensively, anything missed) keep their code, flat.
        var rest: [NStmt] = []
        for i in 0..<n where !emitted[i] && !absorbed[i] {
            // Blocks emptied by a pass (e.g. a jump-table block merged into its bounds check).
            if code[i].body.isEmpty, code[i].terminator == nil, pred[i].isEmpty, i < f.blocks.count,
               f.blocks[i].ops.allSatisfy({ f.ops[Int($0)].dead }) { continue }
            flat(NBlockID(i), into: &rest)
        }
        if !rest.isEmpty {
            if !Self.terminal(out) { out.append(.return(nil, at: f.address)) }
            out += rest
        }
        return Self.refine(NStmt.removingUnusedLabels(out))
    }

    // MARK: Graph

    private func valid(_ b: NBlockID) -> Bool { b >= 0 && Int(b) < n }

    private func buildGraph() {
        for i in 0..<n {
            var s: [NBlockID] = []
            func add(_ t: NBlockID, extra: Bool) {
                guard valid(t) else { return }
                if !s.contains(t) { s.append(t) }
                if extra { extraTarget[Int(t)] = true }
            }
            let ft: NBlockID = i < f.blocks.count ? f.blocks[i].fallthroughBlock : -1
            switch code[i].terminator {
            case .goto(let t, let a)? where valid(t):
                term[i] = .jump(t, a)
                add(t, extra: false)
            case .branch(let c, let t, let a)? where valid(t):
                let fall = valid(ft) ? ft : -1
                term[i] = .cond(c, taken: t, fall: fall, a)
                add(t, extra: false)
                add(fall, extra: false)
            case .switch(let e, let cs, let d)?:
                var groups: [(values: [Int64], target: NBlockID)] = []
                var ok = true
                for c in cs {
                    guard case .goto(let t, _)? = c.body.first, c.body.count == 1, valid(t) else { ok = false; break }
                    groups.append((c.values, t))
                    add(t, extra: false)
                }
                var dt: NBlockID = -1
                if case .goto(let t, _)? = d.first, d.count == 1, valid(t) { dt = t; add(t, extra: false) }
                else if !d.isEmpty { ok = false }
                if ok {
                    term[i] = .switch(e, groups, default: dt, f.blocks[i].end)
                } else {
                    term[i] = .exit(code[i].terminator!)
                }
            case let t?:
                term[i] = .exit(t)
            case nil:
                term[i] = .none
            }
            let structural = s
            if i < f.blocks.count {
                for t in f.blocks[i].succs where !structural.contains(t) { add(t, extra: true) }
            }
            for st in code[i].body {
                switch st {
                case .goto(let t, _), .branch(_, let t, _): add(t, extra: true)
                default: break
                }
            }
            succ[i] = s
        }
        for i in 0..<n { for t in succ[i] { pred[Int(t)].append(NBlockID(i)) } }
    }

    /// Folds an empty conditional block `s` whose only predecessor is conditional block `b` into
    /// `b`'s condition when they share a successor:
    ///   b: if (c1) goto s else o;  s: if (c2) goto o else y   →  b: if (!c1 || c2) goto o else y
    ///   b: if (c1) goto s else o;  s: if (c2) goto y else o   →  b: if (c1 && c2) goto y else o
    /// (and mirrored). Evaluation order and short-circuiting are preserved.
    private func shortCircuit() {
        for b in stride(from: n - 1, through: 0, by: -1) where !absorbed[b] {
            while absorb(b) {}
        }
    }

    private func absorb(_ b: Int) -> Bool {
        guard case .cond(let c1, let bt, let bf, let at) = term[b], bt != bf, valid(bf), succ[b].count == 2 else { return false }
        for (s, o, viaTaken) in [(bt, bf, true), (bf, bt, false)] {
            let si = Int(s)
            guard si != 0, si != b, !absorbed[si], !extraTarget[si], code[si].body.isEmpty,
                  pred[si].count == 1, pred[si][0] == NBlockID(b),
                  case .cond(let c2, let st, let sf, _) = term[si], valid(sf), st != sf, st != s, sf != s,
                  succ[si].count == 2, st == o || sf == o
            else { continue }
            let toS = viaTaken ? c1 : c1.negatedCondition
            let cond: NExpr, taken: NBlockID, fall: NBlockID
            if st == o {
                cond = .op(.boolOr, [toS.negatedCondition, c2], size: 1)
                taken = o
                fall = sf
            } else {
                cond = .op(.boolAnd, [toS, c2], size: 1)
                taken = st
                fall = o
            }
            term[b] = .cond(cond, taken: taken, fall: fall, at)
            succ[b] = [taken, fall]
            for t in [st, sf] {
                pred[Int(t)].removeAll { $0 == s }
                if !pred[Int(t)].contains(NBlockID(b)) { pred[Int(t)].append(NBlockID(b)) }
            }
            absorbed[si] = true
            succ[si] = []
            pred[si] = []
            return true
        }
        return false
    }

    /// Reverse postorder from the entry (iterative DFS).
    private func computeOrder() {
        var postorder: [NBlockID] = []
        postorder.reserveCapacity(n)
        var visited = [Bool](repeating: false, count: n)
        var stack: [(NBlockID, Int)] = [(0, 0)]
        visited[0] = true
        while !stack.isEmpty {
            let (v, k) = stack[stack.count - 1]
            let ss = succ[Int(v)]
            if k < ss.count {
                stack[stack.count - 1].1 = k + 1
                let w = ss[k]
                if !visited[Int(w)] {
                    visited[Int(w)] = true
                    stack.append((w, 0))
                }
            } else {
                stack.removeLast()
                postorder.append(v)
            }
        }
        order = postorder.reversed()
        for (i, v) in order.enumerated() { rpo[Int(v)] = Int32(i) }
    }

    /// Cooper–Harvey–Kennedy iterative dominators over reverse postorder.
    private func computeDominators() {
        idom[0] = 0
        var changed = true
        while changed {
            changed = false
            for v in order.dropFirst() {
                var d: NBlockID = -1
                for p in pred[Int(v)] where idom[Int(p)] >= 0 {
                    d = d < 0 ? p : intersect(p, d)
                }
                if d >= 0, idom[Int(v)] != d {
                    idom[Int(v)] = d
                    changed = true
                }
            }
        }
        for v in order.dropFirst() { kids[Int(idom[Int(v)])].append(v) }   // sorted by RPO
        // Dominator-tree pre/post numbers for O(1) `dominates`.
        var clock: Int32 = 0
        var stack: [(NBlockID, Int)] = [(0, 0)]
        pre[0] = clock; clock += 1
        while !stack.isEmpty {
            let (v, k) = stack[stack.count - 1]
            let ks = kids[Int(v)]
            if k < ks.count {
                stack[stack.count - 1].1 = k + 1
                pre[Int(ks[k])] = clock; clock += 1
                stack.append((ks[k], 0))
            } else {
                post[Int(v)] = clock; clock += 1
                stack.removeLast()
            }
        }
    }

    private func intersect(_ a: NBlockID, _ b: NBlockID) -> NBlockID {
        var a = a, b = b
        while a != b {
            while rpo[Int(a)] > rpo[Int(b)] { a = idom[Int(a)] }
            while rpo[Int(b)] > rpo[Int(a)] { b = idom[Int(b)] }
        }
        return a
    }

    private func reachable(_ v: NBlockID) -> Bool { rpo[Int(v)] >= 0 }

    private func dominates(_ a: NBlockID, _ b: NBlockID) -> Bool {
        pre[Int(a)] <= pre[Int(b)] && post[Int(b)] <= post[Int(a)]
    }

    private func classify() {
        for v in order {
            for p in pred[Int(v)] where reachable(p) {
                if dominates(v, p) { isHeader[Int(v)] = true } else { forwardPreds[Int(v)] += 1 }
            }
        }
        for v in order.reversed() where v != 0 { subtree[Int(idom[Int(v)])] += subtree[Int(v)] }
    }

    /// Marks the natural loop of header `h` with `mark[v] = h`.
    private func markLoop(_ h: NBlockID) {
        mark[Int(h)] = h
        var stack: [NBlockID] = []
        for p in pred[Int(h)] where reachable(p) && mark[Int(p)] != h && dominates(h, p) {
            mark[Int(p)] = h
            stack.append(p)
        }
        while let v = stack.popLast() {
            for p in pred[Int(v)] where reachable(p) && mark[Int(p)] != h {
                mark[Int(p)] = h
                stack.append(p)
            }
        }
    }

    private func structuralTargets(_ x: NBlockID) -> (NBlockID, NBlockID) {
        switch term[Int(x)] {
        case .jump(let t, _): (t, -1)
        case .cond(_, let t, let ft, _): (t, ft)
        default: (-1, -1)
        }
    }

    // MARK: Emission

    private func enter() {
        depth += 1
        if depth > maxDepth { aborted = true }
    }

    private func leave() { depth -= 1 }

    /// Emits `x` and everything it dominates that is not inlined into a branch. Falling off the
    /// end of the emitted code continues at `fall` (-1: end of function).
    private func tree(_ start: NBlockID, fall: NBlockID, into out: inout [NStmt]) {
        var x = start
        while !aborted {
            let xi = Int(x)
            guard !emitted[xi] else { out.append(.goto(x, at: f.address)); return }
            emitted[xi] = true

            let header = isHeader[xi]
            if header { markLoop(x) }
            let (t0, t1) = structuralTargets(x)
            var switchTargets: Set<NBlockID> = []
            if case .switch(_, let gs, let d, _) = term[xi] {
                for g in gs { switchTargets.insert(g.target) }
                if d >= 0 { switchTargets.insert(d) }
            }
            var after: [NBlockID] = []
            var outAfter: [NBlockID] = []
            var bestExit: NBlockID = -1
            for c in kids[xi] {
                let ci = Int(c)
                let inlinable = forwardPreds[ci] == 1 && (c == t0 || c == t1 || switchTargets.contains(c))
                if !header || mark[ci] == x {
                    if inlinable { inlineOK[ci] = true } else { after.append(c) }
                } else if !inlinable {
                    outAfter.append(c)
                } else {
                    inlineOK[ci] = true
                    if bestExit < 0 || subtree[ci] > subtree[Int(bestExit)] { bestExit = c }
                }
            }
            if header, outAfter.isEmpty, bestExit >= 0 {
                inlineOK[Int(bestExit)] = false
                outAfter.append(bestExit)
            }

            let chain: [NBlockID]
            if header {
                var body: [NStmt] = [.label(x)]
                loops.append((x, outAfter.first ?? fall))
                enter()
                block(x, fall: after.first ?? x, into: &body)
                sequence(after, fall: x, into: &body)
                leave()
                loops.removeLast()
                out.append(.loop(body))
                chain = outAfter
            } else {
                out.append(.label(x))
                block(x, fall: after.first ?? fall, into: &out)
                chain = after
            }
            guard let last = chain.last else { return }
            sequence(chain.dropLast(), fall: last, into: &out)
            x = last   // tail position: iterate instead of recursing
        }
    }

    /// Emits trees one after another, each falling into the next and the last into `fall`.
    private func sequence(_ nodes: ArraySlice<NBlockID>, fall: NBlockID, into out: inout [NStmt]) {
        for (k, m) in zip(nodes.indices, nodes) {
            let next = k + 1 < nodes.endIndex ? nodes[k + 1] : fall
            enter()
            tree(m, fall: next, into: &out)
            leave()
        }
    }

    private func sequence(_ nodes: [NBlockID], fall: NBlockID, into out: inout [NStmt]) {
        sequence(nodes[...], fall: fall, into: &out)
    }

    /// One block's statements and its terminator.
    private func block(_ x: NBlockID, fall: NBlockID, into out: inout [NStmt]) {
        out += code[Int(x)].body
        switch term[Int(x)] {
        case .none:
            break
        case .exit(let s):
            out.append(s)
        case .switch(let e, let groups, let d, let a):
            out.append(switchStatement(x, e, groups, default: d, fall: fall, at: a))
        case .jump(let t, let a):
            out += jump(x, t, fall: fall, at: a)
        case .cond(let c, let t, let ft, let a):
            if ft < 0 {
                let ta = jump(x, t, fall: fall, at: a)
                if !ta.isEmpty { out.append(.if(c, then: ta, else: [])) }
                else if c.hasSideEffects { out.append(.expr(c, at: a)) }
                return
            }
            if t == ft {
                if c.hasSideEffects { out.append(.expr(c, at: a)) }
                out += jump(x, t, fall: fall, at: a)
                return
            }
            let ta = jump(x, t, fall: fall, at: a)
            let fa = jump(x, ft, fall: fall, at: a)
            switch (ta.isEmpty, fa.isEmpty) {
            case (true, true):
                if c.hasSideEffects { out.append(.expr(c, at: a)) }
            case (false, true):
                out.append(.if(c, then: ta, else: []))
            case (true, false):
                out.append(.if(c.negatedCondition, then: fa, else: []))
            case (false, false):
                let tt = Self.terminal(ta), ft = Self.terminal(fa)
                if tt, !ft || ta.count <= fa.count {
                    // Taken arm never falls out: no else needed.
                    out.append(.if(c, then: ta, else: []))
                    out += fa
                } else if ft {
                    out.append(.if(c.negatedCondition, then: fa, else: []))
                    out += ta
                } else {
                    // Fallthrough (usually the source-order "then") first.
                    out.append(.if(c.negatedCondition, then: fa, else: ta))
                }
            }
        }
    }

    /// A switch whose cases end in `break` (to `fall`, the code after the switch) or in a
    /// terminal statement. Inside it `break` belongs to the switch, so the enclosing loop's
    /// exit becomes a goto; `continue` still reaches the loop.
    private func switchStatement(_ x: NBlockID, _ e: NExpr, _ groups: [(values: [Int64], target: NBlockID)],
                                 default d: NBlockID, fall: NBlockID, at: Address) -> NStmt {
        loops.append((loops.last?.header ?? -2, fall))
        defer { loops.removeLast() }
        func arm(_ t: NBlockID) -> [NStmt] {
            var body = jump(x, t, fall: fall, at: at)
            if body.isEmpty { return [.break] }
            if !Self.terminal(body) { body.append(.break) }
            return body
        }
        var cases: [NCase] = []
        for g in groups where g.target != d { cases.append(NCase(values: g.values, body: arm(g.target))) }
        var dflt = d >= 0 ? arm(d) : []
        if dflt == [.break] { dflt = [] }
        return .switch(e, cases, default: dflt)
    }

    /// Translates control transfer `src → dst` at the end of a statement list falling into `fall`.
    private func jump(_ src: NBlockID, _ dst: NBlockID, fall: NBlockID, at: Address) -> [NStmt] {
        if dst == fall { return [] }
        if let l = loops.last {
            if dst == l.header { return [.continue] }
            if dst == l.follow { return [.break] }
        }
        let di = Int(dst)
        if inlineOK[di], idom[di] == src, !emitted[di] {
            var o: [NStmt] = []
            enter()
            tree(dst, fall: fall, into: &o)
            leave()
            return o
        }
        return [.goto(dst, at: at)]
    }

    /// Labels and gotos for a block outside the structured tree.
    private func flat(_ x: NBlockID, into out: inout [NStmt]) {
        out.append(.label(x))
        out += code[Int(x)].body
        switch term[Int(x)] {
        case .none: break
        case .exit(let s): out.append(s)
        case .switch(let e, let gs, let d, let a):
            out.append(.switch(e, gs.map { NCase(values: $0.values, body: [.goto($0.target, at: a)]) },
                               default: d >= 0 ? [.goto(d, at: a)] : []))
        case .jump(let t, let a): out.append(.goto(t, at: a))
        case .cond(let c, let t, let ft, let a):
            out.append(.branch(c, taken: t, at: a))
            if ft >= 0 { out.append(.goto(ft, at: a)) }
        }
    }

    // MARK: Post-pass

    /// True when control never falls off the end of `s`.
    static func terminal(_ s: [NStmt]) -> Bool {
        guard let last = s.last else { return false }
        switch last {
        case .return, .goto, .gotoIndirect, .break, .continue: return true
        case .if(_, let a, let b): return !b.isEmpty && terminal(a) && terminal(b)
        default: return false
        }
    }

    /// `while (true) { if (c) break; ... }` → `while (!c) { ... }`;
    /// `while (true) { ...; if (c) break; }` → `do { ... } while (!c)` (only without `continue`,
    /// which would skip the condition in a do-while).
    static func refine(_ body: [NStmt]) -> [NStmt] {
        body.map { s in
            switch s {
            case .if(let c, let a, let b): return .if(c, then: refine(a), else: refine(b))
            case .while(let c, let a): return .while(c, refine(a))
            case .doWhile(let a, let c): return .doWhile(refine(a), c)
            case .switch(let e, let cs, let d):
                return .switch(e, cs.map { NCase(values: $0.values, body: refine($0.body)) }, default: refine(d))
            case .loop(let raw):
                let a = refine(raw)
                if case .if(let c, let t, let e)? = a.first, t == [.break], e.isEmpty {
                    return .while(c.negatedCondition, Array(a.dropFirst()))
                }
                if a.count > 1, case .if(let c, let t, let e)? = a.last, t == [.break], e.isEmpty, !hasContinue(a) {
                    return .doWhile(Array(a.dropLast()), c.negatedCondition)
                }
                return .loop(a)
            default:
                return s
            }
        }
    }

    /// A `continue` belonging to the enclosing loop (nested loops own theirs).
    static func hasContinue(_ body: [NStmt]) -> Bool {
        body.contains { s in
            switch s {
            case .continue: true
            case .if(_, let a, let b): hasContinue(a) || hasContinue(b)
            case .switch(_, let cs, let d): cs.contains { hasContinue($0.body) } || hasContinue(d)
            default: false
            }
        }
    }
}
