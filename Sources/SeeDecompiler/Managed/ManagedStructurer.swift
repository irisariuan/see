import SeeCore

/// Condition of a two-way branch (the branch is taken when it holds).
indirect enum SCond {
    case cmp(MExpr, String, MExpr)
    case truth(MExpr, negated: Bool)
    case and(SCond, SCond)
    case or(SCond, SCond)

    /// `a op b`, written `a` / `!a` when `a` is a boolean compared with 0 and `a == null` when a
    /// reference is compared with 0.
    static func compare(_ a: MExpr, _ op: String, _ b: MExpr) -> SCond {
        if op == "==" || op == "!=", b.tokens.count == 1, b.tokens[0].text == "0" {
            if a.isBool { return .truth(a, negated: op == "==") }
            if a.isRef { return .cmp(a, op, .atom(.keyword, "null", at: b.tokens[0].address)) }
        }
        return .cmp(a, op, b)
    }

    static let flip = ["==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"]

    var negated: SCond {
        switch self {
        case .cmp(let a, let op, let b): .cmp(a, Self.flip[op] ?? op, b)
        case .truth(let e, let n): .truth(e, negated: !n)
        case .and(let x, let y): .or(x.negated, y.negated)
        case .or(let x, let y): .and(x.negated, y.negated)
        }
    }

    var prec: Int {
        switch self {
        case .cmp(_, let op, _): op == "==" || op == "!=" ? 9 : 10
        case .truth(let e, let n): n ? 14 : e.prec
        case .and: 4
        case .or: 3
        }
    }

    func tokens(at a: Address?) -> [CodeToken] {
        func t(_ s: String) -> CodeToken { CodeToken(kind: .text, text: s, address: a) }
        switch self {
        case .cmp(let x, let op, let y): return x.wrapped(prec, at: a) + [t(" \(op) ")] + y.wrapped(prec + 1, at: a)
        case .truth(let e, let n): return n ? [t("!")] + e.wrapped(14, at: a) : e.tokens
        case .and(let x, let y): return x.wrapped(4, at: a) + [t(" && ")] + y.wrapped(4, at: a)
        case .or(let x, let y): return x.wrapped(3, at: a) + [t(" || ")] + y.wrapped(3, at: a)
        }
    }

    func wrapped(_ min: Int, at a: Address?) -> [CodeToken] {
        prec >= min ? tokens(at: a) : [CodeToken(kind: .text, text: "(", address: a)] + tokens(at: a) + [CodeToken(kind: .text, text: ")", address: a)]
    }

    var text: String { tokens(at: nil).map(\.text).joined() }

    /// Moves the statement `x = e;` into this test as `(x = e)`, at the first place the test
    /// reads `e` (or `x`), which must be in the operand evaluated first. nil when it cannot.
    func foldingAssignment(_ stmt: [CodeToken]) -> SCond? {
        guard stmt.count >= 4, [.variable, .parameter].contains(stmt[0].kind), stmt[1].text == " = ", stmt.last?.text == ";" else { return nil }
        let rhs = Array(stmt[2..<(stmt.count - 1)])
        let a = stmt[0].address
        var assign = MExpr(tokens: [CodeToken(kind: .text, text: "(", address: a), stmt[0], CodeToken(kind: .text, text: " = ", address: a)] + rhs
                           + [CodeToken(kind: .text, text: ")", address: a)], prec: 16)
        assign.sideEffect = true
        func replace(_ e: MExpr) -> MExpr? {
            for pattern in [rhs, [stmt[0]]] {
                let n = pattern.count
                guard n > 0, e.tokens.count >= n else { continue }
                for i in 0...(e.tokens.count - n) where zip(e.tokens[i..<(i + n)], pattern).allSatisfy({ $0.text == $1.text && $0.kind == $1.kind }) {
                    // Whole operand, or a token run that is a primary (not part of `a.b` / `a[i]`).
                    var r = e
                    r.tokens.replaceSubrange(i..<(i + n), with: assign.tokens)
                    if i + n == e.tokens.count || e.tokens[i + n].text.hasPrefix(" ") || e.tokens[i + n].text == ")" || e.tokens[i + n].text == "]" || e.tokens[i + n].text == ", " {
                        if i == 0 || e.tokens[i - 1].text.hasSuffix(" ") || e.tokens[i - 1].text.hasSuffix("(") || e.tokens[i - 1].text.hasSuffix("[") {
                            r.compound = nil
                            return r
                        }
                    }
                }
            }
            return nil
        }
        switch self {
        case .cmp(let x, let op, let y):
            if let nx = replace(x) { return .cmp(nx, op, y) }
            if !x.sideEffect, let ny = replace(y) { return .cmp(x, op, ny) }
            return nil
        case .truth(let e, let n): return replace(e).map { .truth($0, negated: n) }
        case .and(let l, let r): return l.foldingAssignment(stmt).map { .and($0, r) }
        case .or(let l, let r): return l.foldingAssignment(stmt).map { .or($0, r) }
        }
    }
}

/// A loop or switch that `break` (and, for loops, `continue`) can leave.
final class SBreakable {
    let breakTarget: Int?
    let header: Int?
    let label: String
    var labelUsed = false
    init(breakTarget: Int?, header: Int?, label: String) { self.breakTarget = breakTarget; self.header = header; self.label = label }
}

enum SJump {
    case breakTo(String?)
    case continueTo(String?)
    case goto(Int)
}

enum SLoopKind {
    case infinite
    case whileLoop(SCond)
    case doWhile(SCond)
    case forLoop(initial: [CodeToken], SCond, update: [CodeToken])
}

struct SCatch {
    var type: String?
    var name: String
    var body: [SNode]
}

struct SCase {
    var keys: [Int]
    var isDefault: Bool
    var body: [SNode]
}

/// Structured pseudocode before printing.
indirect enum SNode {
    /// Start of a basic block: prints as a label when something still jumps there with `goto`.
    case block(Int)
    /// A statement, `;` included.
    case stmt([CodeToken])
    case ifElse(SCond, [SNode], [SNode], at: Address)
    case loop(SLoopKind, SBreakable, [SNode], at: Address)
    case switchOn([CodeToken], [SCase], SBreakable, at: Address)
    case tryCatch([SNode], [SCatch], finally: [SNode]?, at: Address)
    case jump(SJump, at: Address)
}

/// Turns a method's control-flow graph into if/else, while/do/for loops, break/continue,
/// switch and try/catch/finally, the way JADX prints Java. Shared by the JVM and Dalvik
/// pseudocode writers, which produce the blocks (statements already folded into expressions).
///
/// Regions are emitted along the dominator tree: a branch target is nested under its `if` when
/// the `if` dominates it and nothing else enters it; the join point is the immediate
/// post-dominator (or the earliest dominated merge). Natural loops come from back edges. Flow
/// that does not fit (irreducible loops, jumps into a region) stays as labels and `goto`.
final class ManagedStructurer {
    struct Block {
        var address: Address
        var statements: [[CodeToken]]
        var term: Term
    }

    enum Term {
        /// return / throw / end of code.
        case exit
        case jump(Int)
        case cond(SCond, taken: Int, fall: Int, at: Address)
        case switchOn([CodeToken], [(key: Int, target: Int)], defaultTarget: Int, at: Address)
    }

    struct Try {
        var blocks: Set<Int>
        var entry: Int
        var handlers: [(type: String?, block: Int)]
    }

    private var blocks: [Block]
    private var tries: [Try]
    private let isVoid: Bool
    private var dead = Set<Int>()

    private var normalSucc: [[Int]] = []
    private var allSucc: [[Int]] = []
    private var allPred: [[Int]] = []
    private var rpoIndex: [Int] = []
    private var idom: [Int] = []
    private var ipdom: [Int] = []
    private var domChildren: [[Int]] = []
    private var loopBody: [Int: Set<Int>] = [:]

    private var emitted = Set<Int>()
    private var duplicated = Set<Int>()
    private var gotoTargets = Set<Int>()
    private var labelCount = 0
    private(set) var irreducible = false
    private(set) var gotoCount = 0
    /// Case label text per switch (address → key → label), e.g. enum constant names.
    var caseLabels: [Address: [Int: String]] = [:]

    init(blocks: [Block], tries: [Try], isVoid: Bool) {
        self.blocks = blocks
        self.tries = tries
        self.isVoid = isVoid
    }

    /// Structures the graph and writes it (method body, depth 1) into `w`.
    func write(into w: inout LineWriter) {
        guard !blocks.isEmpty else { return }
        pruneTries()
        mergeConditions()
        analyze()
        var nodes = walk(0, Ctx(head: 0))
        // Whatever the structured walk did not reach (irreducible flow, unreachable code).
        let order = blocks.indices.filter { !dead.contains($0) }.sorted { (rpoIndex[$0] < 0 ? Int.max : rpoIndex[$0], $0) < (rpoIndex[$1] < 0 ? Int.max : rpoIndex[$1], $1) }
        for b in order where !emitted.contains(b) && !duplicated.contains(b) {
            // Alignment padding before a payload.
            if rpoIndex[b] < 0, blocks[b].statements.isEmpty { continue }
            gotoTargets.insert(b)
            if rpoIndex[b] < 0 { nodes.append(.stmt([CodeToken(kind: .comment, text: "// unreachable", address: blocks[b].address)])) }
            nodes += walk(b, Ctx(head: b))
        }
        nodes = simplify(nodes)
        if isVoid, let last = nodes.lastIndex(where: { if case .block = $0 { false } else { true } }),
           case .stmt(let t) = nodes[last], t.count == 2, t[0].text == "return" {
            nodes.remove(at: last)
        }
        // Gotos that survived simplification.
        gotoTargets = []
        collectGotos(nodes)
        gotoCount = gotoTargets.count
        print(nodes, depth: 1, into: &w)
    }

    // MARK: Preparation

    /// Drops exception-table entries that only restate a catch-all over its own catch blocks
    /// (javac's `finally` covers each catch body too) or that cover their own handler.
    private func pruneTries() {
        // One try per protected range, its handlers in table order.
        var merged: [Try] = []
        for t in tries {
            if let same = merged.firstIndex(where: { $0.entry == t.entry && $0.blocks == t.blocks }) {
                merged[same].handlers += t.handlers.filter { h in !merged[same].handlers.contains { $0.block == h.block } }
            } else {
                merged.append(t)
            }
        }
        tries = merged.enumerated().compactMap { k, t in
            if t.handlers.contains(where: { t.blocks.contains($0.block) }) { return nil }
            let anyHandlers = Set(t.handlers.filter { $0.type == nil }.map(\.block))
            if !anyHandlers.isEmpty, t.handlers.allSatisfy({ $0.type == nil }) {
                let redundant = merged.enumerated().contains { j, o in
                    j != k && o.handlers.contains { $0.block == t.entry } && !Set(o.handlers.filter { $0.type == nil }.map(\.block)).isDisjoint(with: anyHandlers)
                }
                if redundant { return nil }
            }
            return t
        }
    }

    private func predCounts() -> [Int] {
        var n = [Int](repeating: 0, count: blocks.count)
        for b in blocks.indices where !dead.contains(b) {
            for s in successors(b, exceptional: true) { n[s] += 1 }
        }
        for t in tries { for h in t.handlers { n[h.block] += 1 } }
        n[0] += 1
        return n
    }

    /// `if (a) goto X; if (b) goto X;` → `if (a || b) goto X;` (and the `&&` / negated forms)
    /// when the second test has no statements and nothing else jumps to it.
    private func mergeConditions() {
        let handlerBlocks = Set(tries.flatMap { $0.handlers.map(\.block) })
        func tryKey(_ b: Int) -> [Int] { tries.indices.filter { tries[$0].blocks.contains(b) } }
        var changed = true
        while changed {
            changed = false
            let preds = predCounts()
            for n in blocks.indices where !dead.contains(n) {
                guard case .cond(let c1, let t1, let f1, let at) = blocks[n].term else { continue }
                for m in [f1, t1] where m != n && !dead.contains(m) && preds[m] == 1 && blocks[m].statements.count <= 1
                    && !handlerBlocks.contains(m) && !tries.contains(where: { $0.entry == m }) && tryKey(m) == tryKey(n) {
                    guard case .cond(var c2, let t2, let f2, _) = blocks[m].term, t2 != m, f2 != m else { continue }
                    // `x = e; if (e … )` → `if ((x = e) …)`, in the test evaluated first.
                    if let s = blocks[m].statements.first {
                        guard let folded = c2.foldingAssignment(s) else { continue }
                        c2 = folded
                    }
                    var merged: Term?
                    if m == f1 {
                        if t2 == t1 { merged = .cond(.or(c1, c2), taken: t1, fall: f2, at: at) }
                        else if f2 == t1 { merged = .cond(.or(c1, c2.negated), taken: t1, fall: t2, at: at) }
                    } else {
                        if f2 == f1 { merged = .cond(.and(c1, c2), taken: t2, fall: f1, at: at) }
                        else if t2 == f1 { merged = .cond(.and(c1, c2.negated), taken: f2, fall: f1, at: at) }
                    }
                    if let merged {
                        blocks[n].term = merged
                        blocks[m].statements = []
                        dead.insert(m)
                        changed = true
                        break
                    }
                }
                if changed { break }
            }
        }
    }

    private func successors(_ b: Int, exceptional: Bool) -> [Int] {
        var s: [Int]
        switch blocks[b].term {
        case .exit: s = []
        case .jump(let t): s = [t]
        case .cond(_, let t, let f, _): s = t == f ? [t] : [f, t]
        case .switchOn(_, let cs, let d, _):
            s = []
            for x in cs.map(\.target) + [d] where !s.contains(x) { s.append(x) }
        }
        if exceptional {
            for t in tries where t.blocks.contains(b) {
                for h in t.handlers where !s.contains(h.block) { s.append(h.block) }
            }
        }
        return s
    }

    private func analyze() {
        let n = blocks.count
        normalSucc = blocks.indices.map { dead.contains($0) ? [] : successors($0, exceptional: false) }
        allSucc = blocks.indices.map { dead.contains($0) ? [] : successors($0, exceptional: true) }
        allPred = Array(repeating: [], count: n)
        for b in 0..<n { for s in allSucc[b] { allPred[s].append(b) } }

        // Reverse postorder from the entry (exception edges included).
        var order: [Int] = []
        var seen = [Bool](repeating: false, count: n)
        var stack: [(Int, Int)] = [(0, 0)]
        seen[0] = true
        while let (b, i) = stack.last {
            if i < allSucc[b].count {
                stack[stack.count - 1].1 += 1
                let s = allSucc[b][i]
                if !seen[s] { seen[s] = true; stack.append((s, 0)) }
            } else {
                order.append(b)
                stack.removeLast()
            }
        }
        order.reverse()
        rpoIndex = [Int](repeating: -1, count: n)
        for (k, b) in order.enumerated() { rpoIndex[b] = k }

        idom = Self.dominators(count: n, entry: 0, order: order, preds: { self.allPred[$0] })

        // Post-dominators over normal edges, with a virtual exit (index n) after every exit block.
        var rsucc = [[Int]](repeating: [], count: n + 1)
        var rpred = [[Int]](repeating: [], count: n + 1)
        for b in 0..<n where seen[b] {
            if normalSucc[b].isEmpty { rsucc[n].append(b); rpred[b].append(n) }
            for s in normalSucc[b] { rsucc[s].append(b); rpred[b].append(s) }
        }
        var rorder: [Int] = []
        var rseen = [Bool](repeating: false, count: n + 1)
        var rstack: [(Int, Int)] = [(n, 0)]
        rseen[n] = true
        while let (b, i) = rstack.last {
            if i < rsucc[b].count {
                rstack[rstack.count - 1].1 += 1
                let s = rsucc[b][i]
                if !rseen[s] { rseen[s] = true; rstack.append((s, 0)) }
            } else {
                rorder.append(b)
                rstack.removeLast()
            }
        }
        rorder.reverse()
        ipdom = Self.dominators(count: n + 1, entry: n, order: rorder, preds: { rpred[$0] })

        domChildren = Array(repeating: [], count: n)
        for b in 0..<n where idom[b] >= 0 && idom[b] != b { domChildren[idom[b]].append(b) }

        // Natural loops; a retreating edge to a block that does not dominate its source is irreducible.
        for b in order {
            for s in allSucc[b] where rpoIndex[s] <= rpoIndex[b] {
                guard dominates(s, b) else { irreducible = true; continue }
                var body = loopBody[s] ?? [s]
                var work = [b]
                while let x = work.popLast() {
                    guard body.insert(x).inserted else { continue }
                    work += allPred[x].filter { rpoIndex[$0] >= 0 }
                }
                loopBody[s] = body
            }
        }
    }

    /// Cooper–Harvey–Kennedy iterative dominators; -1 for unreachable nodes.
    static func dominators(count: Int, entry: Int, order: [Int], preds: (Int) -> [Int]) -> [Int] {
        var index = [Int](repeating: -1, count: count)
        for (k, b) in order.enumerated() { index[b] = k }
        var dom = [Int](repeating: -1, count: count)
        dom[entry] = entry
        func intersect(_ a: Int, _ b: Int) -> Int {
            var x = a, y = b
            while x != y {
                while index[x] > index[y] { x = dom[x] }
                while index[y] > index[x] { y = dom[y] }
            }
            return x
        }
        var changed = true
        while changed {
            changed = false
            for b in order where b != entry {
                var new = -1
                for p in preds(b) where dom[p] >= 0 {
                    new = new < 0 ? p : intersect(p, new)
                }
                if new >= 0, dom[b] != new { dom[b] = new; changed = true }
            }
        }
        return dom
    }

    private func dominates(_ a: Int, _ b: Int) -> Bool {
        guard a >= 0, b >= 0, a < idom.count, b < idom.count, idom[b] >= 0 else { return a == b }
        var x = b
        while true {
            if x == a { return true }
            let up = idom[x]
            if up == x || up < 0 { return false }
            x = up
        }
    }

    // MARK: Walk

    private struct Ctx {
        var head: Int
        var stop: Int?
        var breakables: [SBreakable] = []
        var activeLoops = Set<Int>()
        var activeTries = Set<Int>()
        var limit: Set<Int>?
        /// Body of the innermost loop being emitted: joins stay inside it.
        var loop: Set<Int>?
    }

    private func inLimit(_ b: Int, _ ctx: Ctx) -> Bool { ctx.limit?.contains(b) ?? true }

    /// `break` / `continue` (labelled when not the innermost) when `b` is where a loop or switch
    /// in scope breaks to or continues at.
    private func jumpFor(_ b: Int, _ ctx: Ctx) -> SNode? {
        let at = blocks[b].address
        let innermostLoop = ctx.breakables.last { $0.header != nil }
        for (k, br) in ctx.breakables.enumerated().reversed() {
            if br.header == b {
                if br === innermostLoop { return .jump(.continueTo(nil), at: at) }
                br.labelUsed = true
                return .jump(.continueTo(br.label), at: at)
            }
            if br.breakTarget == b {
                if k == ctx.breakables.count - 1 { return .jump(.breakTo(nil), at: at) }
                br.labelUsed = true
                return .jump(.breakTo(br.label), at: at)
            }
        }
        return nil
    }

    private func isJumpTarget(_ b: Int, _ ctx: Ctx) -> Bool {
        ctx.breakables.contains { $0.header == b || $0.breakTarget == b }
    }

    /// A tiny block that just returns/throws: copied instead of jumped to.
    private func isSmallExit(_ b: Int) -> Bool {
        if case .exit = blocks[b].term { return blocks[b].statements.count <= 2 && !blocks[b].statements.isEmpty } else { return false }
    }

    /// A tiny block (≤ 3 statements) that just continues to `to`: copied into each path
    /// instead of jumped to (javac's `if (a || (x = f()) == null) { shared }`).
    private func smallBlock(_ b: Int, continuingTo to: Int?) -> [SNode]? {
        guard let to, case .jump(let t) = blocks[b].term, t == to, blocks[b].statements.count <= 3, !dead.contains(b),
              tries.allSatisfy({ !$0.blocks.contains(b) && $0.entry != b }), loopBody[b] == nil else { return nil }
        if !emitted.contains(b) { duplicated.insert(b) }
        return [.block(b)] + blocks[b].statements.map { .stmt($0) }
    }

    /// Leaves the current region for `b`: a jump, a copy of a small exit block, or `goto`.
    /// `fallsOn`: control may continue into the region's stop afterwards.
    private func leave(to b: Int, _ ctx: Ctx, fallsOn: Bool = false) -> [SNode] {
        if let j = jumpFor(b, ctx) { return [j] }
        if fallsOn, let copy = smallBlock(b, continuingTo: ctx.stop) { return copy }
        if isSmallExit(b), tries.allSatisfy({ !$0.blocks.contains(b) }) {
            if !emitted.contains(b) { duplicated.insert(b) }
            return blocks[b].statements.map { .stmt($0) }
        }
        gotoTargets.insert(b)
        return [.jump(.goto(b), at: blocks[b].address)]
    }

    private func walk(_ start: Int, _ ctx: Ctx) -> [SNode] {
        var out: [SNode] = []
        var cur: Int? = start
        var first = true
        while let c = cur {
            if !first {
                if c == ctx.stop { break }
                if emitted.contains(c) || isJumpTarget(c, ctx) || !dominates(ctx.head, c) || !inLimit(c, ctx) || dead.contains(c) {
                    out += leave(to: c, ctx, fallsOn: true)
                    break
                }
            }
            first = false
            let isLoop = loopBody[c] != nil && !ctx.activeLoops.contains(c)
            if let t = tryStarting(at: c, ctx), !(isLoop && !tries[t].blocks.isSuperset(of: loopBody[c]!)) {
                let (nodes, next) = emitTry(t, ctx)
                out += nodes
                cur = next
                continue
            }
            if isLoop {
                let (nodes, next) = emitLoop(c, ctx)
                out += nodes
                cur = next
                continue
            }
            emitted.insert(c)
            out.append(.block(c))
            out += blocks[c].statements.map { .stmt($0) }
            switch blocks[c].term {
            case .exit:
                cur = nil
            case .jump(let t):
                cur = t
            case .cond(let cond, let t, let f, let at):
                let (nodes, next) = emitCond(c, cond, taken: t, fall: f, at: at, ctx)
                out += nodes
                cur = next
            case .switchOn(let e, let cs, let d, let at):
                let (nodes, next) = emitSwitch(c, e, cs, d, at: at, ctx)
                out += nodes
                cur = next
            }
        }
        return out
    }

    /// Where the branches of `n` join: the immediate post-dominator when `n` dominates it, else
    /// the earliest block dominated by `n` that more than one path reaches.
    private func follow(_ n: Int, _ succs: [Int], _ ctx: Ctx) -> Int? {
        let p = ipdom.indices.contains(n) ? ipdom[n] : -1
        func usable(_ x: Int) -> Bool {
            !emitted.contains(x) && inLimit(x, ctx) && !isJumpTarget(x, ctx) && x != ctx.stop && !dead.contains(x) && (ctx.loop?.contains(x) ?? true)
        }
        if p >= 0, p < blocks.count, dominates(n, p), p != n, usable(p) { return p }
        let cands = domChildren[n].filter { usable($0) && (!succs.contains($0) || !isBranch($0, from: n, ctx)) }
        return cands.min { rpoIndex[$0] < rpoIndex[$1] }
    }

    /// `s` can be nested under the branch at `n`: only `n` enters it.
    private func isBranch(_ s: Int, from n: Int, _ ctx: Ctx) -> Bool {
        guard idom[s] == n, !emitted.contains(s), inLimit(s, ctx), s != ctx.stop, !isJumpTarget(s, ctx), !dead.contains(s) else { return false }
        return allPred[s].allSatisfy { $0 == n || dominates(s, $0) }
    }

    private enum Part { case empty, region([SNode]), jump([SNode]) }

    private func emitCond(_ n: Int, _ cond: SCond, taken t: Int, fall f: Int, at: Address, _ ctx: Ctx) -> ([SNode], Int?) {
        let F = follow(n, [t, f], ctx)
        func part(_ s: Int) -> Part {
            if s == F { return .empty }
            if isBranch(s, from: n, ctx) {
                var sub = ctx
                sub.head = s
                sub.stop = F ?? ctx.stop
                return .region(walk(s, sub))
            }
            if s == ctx.stop, F == nil { return .empty }
            if let copy = smallBlock(s, continuingTo: F ?? ctx.stop) { return .region(copy) }
            return .jump(leave(to: s, ctx))
        }
        let pf = part(f)
        let pt = part(t)
        var out: [SNode] = []
        switch (pf, pt) {
        case (.empty, .empty): break
        case (.region(let r), .empty): out = [.ifElse(cond.negated, r, [], at: at)]
        case (.empty, .region(let r)): out = [.ifElse(cond, r, [], at: at)]
        case (.region(let r), .jump(let j)): out = [.ifElse(cond, j, [], at: at)] + r
        case (.jump(let j), .region(let r)): out = [.ifElse(cond.negated, j, [], at: at)] + r
        case (.region(let rf), .region(let rt)): out = [.ifElse(cond.negated, rf, rt, at: at)]
        case (.jump(let jf), .jump(let jt)): out = [.ifElse(cond, jt, [], at: at)] + jf
        case (.empty, .jump(let j)): out = [.ifElse(cond, j, [], at: at)]
        case (.jump(let j), .empty): out = [.ifElse(cond.negated, j, [], at: at)]
        }
        return (out, F)
    }

    private func emitSwitch(_ n: Int, _ expr: [CodeToken], _ cases: [(key: Int, target: Int)], _ def: Int, at: Address, _ ctx: Ctx) -> ([SNode], Int?) {
        var targets: [Int] = []
        for x in cases.map(\.target) + [def] where !targets.contains(x) { targets.append(x) }
        let F = follow(n, targets, ctx)
        labelCount += 1
        let brk = SBreakable(breakTarget: F ?? ctx.stop, header: nil, label: "switch\(labelCount)")
        // Case bodies in code order, so fall-through goes to the next printed case.
        var groups = targets.sorted()
        // `default` goes last unless it falls into, or is fallen into from, another case.
        if let d = groups.firstIndex(of: def), d + 1 < groups.count,
           allPred[def].allSatisfy({ $0 == n }), allPred[groups[d + 1]].allSatisfy({ $0 == n }) {
            groups.remove(at: d)
            groups.append(def)
        }
        var out: [SCase] = []
        var bodyStarts: [Int] = []
        for g in groups {
            let keys = cases.filter { $0.target == g }.map(\.key)
            let isDefault = g == def
            if g == F, isDefault, keys.isEmpty { continue }
            out.append(SCase(keys: keys, isDefault: isDefault, body: []))
            bodyStarts.append(g)
        }
        var sub = ctx
        sub.breakables.append(brk)
        for (k, g) in bodyStarts.enumerated() {
            if g == F || g == brk.breakTarget {
                out[k].body = [.jump(.breakTo(nil), at: at)]
            } else if idom[g] == n, !emitted.contains(g), inLimit(g, ctx), !isJumpTarget(g, ctx) {
                var c = sub
                c.head = g
                c.stop = k + 1 < bodyStarts.count ? bodyStarts[k + 1] : nil
                if c.stop == F { c.stop = nil }
                out[k].body = walk(g, c)
            } else {
                out[k].body = leave(to: g, sub)
            }
        }
        // `default: break;` is noise.
        out.removeAll { $0.isDefault && $0.keys.isEmpty && Self.isBareBreak($0.body) }
        return ([.switchOn(expr, out, brk, at: at)], F)
    }

    private static func isBareBreak(_ ns: [SNode]) -> Bool {
        let real = ns.filter { if case .block = $0 { false } else { true } }
        if real.count == 1, case .jump(.breakTo(nil), _) = real[0] { return true }
        return false
    }

    private func emitLoop(_ h: Int, _ ctx: Ctx) -> ([SNode], Int?) {
        let body = loopBody[h]!
        let exit = loopExit(h, body)
        labelCount += 1
        let brk = SBreakable(breakTarget: exit, header: h, label: "loop\(labelCount)")
        var sub = ctx
        sub.head = h
        sub.stop = nil
        sub.breakables.append(brk)
        sub.activeLoops.insert(h)
        sub.loop = body
        let nodes = walk(h, sub)
        return ([.loop(.infinite, brk, nodes, at: blocks[h].address)], exit)
    }

    private func loopExit(_ h: Int, _ body: Set<Int>) -> Int? {
        func outs(_ b: Int) -> [Int] { normalSucc[b].filter { !body.contains($0) } }
        // An exit every other (non-returning) exit flows into is where `break` goes.
        let exits = Set(body.flatMap(outs)).filter { !normalSucc[$0].isEmpty }.sorted()
        if exits.count > 1, let join = exits.first(where: { j in exits.allSatisfy { $0 == j || postDomChain($0).contains(j) } }) {
            return join
        }
        if case .cond(_, let t, let f, _) = blocks[h].term {
            if !body.contains(t), body.contains(f) { return t }
            if !body.contains(f), body.contains(t) { return f }
        }
        let latches = allPred[h].filter { body.contains($0) }.sorted()
        for l in latches {
            if case .cond = blocks[l].term, outs(l).count == 1 { return outs(l)[0] }
        }
        var count: [Int: Int] = [:]
        for b in body { for o in outs(b) { count[o, default: 0] += 1 } }
        let nonTerminal = count.keys.filter { !normalSucc[$0].isEmpty }
        return nonTerminal.max { (count[$0]!, -$0) < (count[$1]!, -$1) }
    }

    private func tryStarting(at b: Int, _ ctx: Ctx) -> Int? {
        tries.indices.filter { tries[$0].entry == b && !ctx.activeTries.contains($0) }.max { tries[$0].blocks.count < tries[$1].blocks.count }
    }

    private func postDomChain(_ b: Int) -> [Int] {
        var chain: [Int] = []
        var x = b
        while x >= 0, x < blocks.count, !chain.contains(x) {
            chain.append(x)
            let up = ipdom[x]
            if up == x || up < 0 { break }
            x = up
        }
        return chain
    }

    private func emitTry(_ ti: Int, _ ctx: Ctx) -> ([SNode], Int?) {
        let t = tries[ti]
        let at = blocks[t.entry].address
        // Join point: the nearest block every normal way out (body and catches) reaches.
        var exits: [Int] = []
        for b in t.blocks.sorted() { for s in normalSucc[b] where !t.blocks.contains(s) && !exits.contains(s) { exits.append(s) } }
        var F: Int?
        if let first = exits.first {
            var common = postDomChain(first)
            for x in exits.dropFirst() + t.handlers.map(\.block) {
                let c = Set(postDomChain(x))
                let next = common.filter { c.contains($0) }
                if !next.isEmpty { common = next }
            }
            F = common.first { dominates(t.entry, $0) && !emitted.contains($0) && inLimit($0, ctx) && !isJumpTarget($0, ctx) && $0 != ctx.stop }
        }
        var limit = t.blocks
        let hasCatchAll = t.handlers.contains { $0.type == nil }
        if exits.count == 1, let e = exits.first, normalSucc[e].isEmpty, allPred[e].allSatisfy({ t.blocks.contains($0) }), !emitted.contains(e),
           e != ctx.stop, blocks[e].statements.count <= 2 {
            // try { …; return x; }: the return after the protected range reads as part of the body.
            limit.insert(e)
            F = nil
        } else if let f = F {
            // A `finally` copy sits between the protected code and the join: keep it in the body
            // (simplification moves it to `finally`).
            if hasCatchAll {
                var work = exits.filter { $0 != f }
                while let x = work.popLast() {
                    guard x != f, !limit.contains(x), dominates(t.entry, x) else { continue }
                    limit.insert(x)
                    work += normalSucc[x]
                }
            }
        } else if exits.count == 1, let e = exits.first, dominates(t.entry, e), !isJumpTarget(e, ctx), e != ctx.stop, !emitted.contains(e) {
            F = e
        }
        var body = ctx
        body.stop = F ?? ctx.stop
        body.activeTries.insert(ti)
        body.limit = limit
        body.head = t.entry
        let bodyNodes = walk(t.entry, body)
        var catches: [SCatch] = []
        var seen = Set<Int>()
        for h in t.handlers where seen.insert(h.block).inserted {
            var nodes: [SNode]
            if emitted.contains(h.block) || !inLimit(h.block, ctx) {
                nodes = leave(to: h.block, ctx)
            } else {
                var c = ctx
                c.head = h.block
                c.stop = F ?? ctx.stop
                nodes = walk(h.block, c)
            }
            var name = "ex"
            if let k = nodes.firstIndex(where: { if case .stmt = $0 { true } else { false } }), case .stmt(let s) = nodes[k],
               s.count == 4, s[1].text == " = ", s[2].text == "ex", s[3].text == ";" {
                name = s[0].text
                nodes.remove(at: k)
            }
            catches.append(SCatch(type: h.type, name: name, body: nodes))
        }
        return ([.tryCatch(bodyNodes, catches, finally: nil, at: at)], F)
    }

    // MARK: Simplification

    private static func real(_ ns: [SNode]) -> [SNode] { ns.filter { if case .block = $0 { false } else { true } } }

    private static func stmtText(_ t: [CodeToken]) -> String { t.map(\.text).joined() }

    /// Control never continues past these nodes.
    private static func terminates(_ ns: [SNode]) -> Bool {
        guard let last = real(ns).last else { return false }
        switch last {
        case .stmt(let t): return t.first.map { $0.kind == .keyword && ($0.text == "return" || $0.text == "throw") } ?? false
        case .jump: return true
        case .ifElse(_, let a, let b, _): return !b.isEmpty && terminates(a) && terminates(b)
        case .tryCatch(let body, let cs, let fin, _): return (fin.map(terminates) ?? false) || (terminates(body) && cs.allSatisfy { terminates($0.body) })
        default: return false
        }
    }

    private static func size(_ ns: [SNode]) -> Int {
        ns.reduce(0) { n, x in
            switch x {
            case .block: n
            case .stmt, .jump: n + 1
            case .ifElse(_, let a, let b, _): n + 1 + size(a) + size(b)
            case .loop(_, _, let b, _): n + 1 + size(b)
            case .switchOn(_, let cs, _, _): n + 1 + cs.reduce(0) { $0 + size($1.body) }
            case .tryCatch(let b, let cs, let f, _): n + 1 + size(b) + cs.reduce(0) { $0 + size($1.body) } + (f.map(size) ?? 0)
            }
        }
    }

    private func simplify(_ ns: [SNode]) -> [SNode] {
        var out: [SNode] = []
        for n in ns {
            switch n {
            case .ifElse(var c, let a, let b, let at):
                var t = simplify(a), e = simplify(b)
                if Self.real(t).isEmpty, !Self.real(e).isEmpty { swap(&t, &e); c = c.negated }
                if Self.real(e).isEmpty {
                    out.append(.ifElse(c, t, [], at: at))
                } else if Self.terminates(t), Self.terminates(e), Self.size(e) < Self.size(t) {
                    out.append(.ifElse(c.negated, e, [], at: at)); out += t
                } else if Self.terminates(t) {
                    out.append(.ifElse(c, t, [], at: at)); out += e
                } else if Self.terminates(e) {
                    out.append(.ifElse(c.negated, e, [], at: at)); out += t
                } else {
                    out.append(.ifElse(c, t, e, at: at))
                }
            case .loop(let kind, let brk, let body, let at):
                out += shapeLoop(kind, brk, simplify(body), at: at)
            case .switchOn(let e, var cs, let brk, let at):
                for k in cs.indices { cs[k].body = simplify(cs[k].body) }
                if var last = cs.last, let i = last.body.lastIndex(where: { if case .block = $0 { false } else { true } }),
                   case .jump(.breakTo(nil), _) = last.body[i] {
                    last.body.remove(at: i)
                    cs[cs.count - 1] = last
                }
                out.append(.switchOn(e, cs, brk, at: at))
            case .tryCatch(let b, var cs, let f, let at):
                for k in cs.indices { cs[k].body = simplify(cs[k].body) }
                out.append(.tryCatch(simplify(b), cs, finally: f.map(simplify), at: at))
            default:
                out.append(n)
            }
        }
        out = forLoops(out)
        out = finallyBlocks(out)
        out = returnTemporaries(out)
        return out
    }

    private static func isOwnBreak(_ n: SNode, _ brk: SBreakable) -> Bool {
        if case .jump(.breakTo(let l), _) = n { return l == nil || l == brk.label }
        return false
    }
    private static func isOwnContinue(_ n: SNode, _ brk: SBreakable) -> Bool {
        if case .jump(.continueTo(let l), _) = n { return l == nil || l == brk.label }
        return false
    }

    /// Drops `continue` in tail position of a loop body.
    private func stripTailContinue(_ ns: [SNode], _ brk: SBreakable) -> [SNode] {
        var ns = ns
        guard let i = ns.lastIndex(where: { if case .block = $0 { false } else { true } }) else { return ns }
        if Self.isOwnContinue(ns[i], brk) { ns.remove(at: i); return stripTailContinue(ns, brk) }
        if case .ifElse(let c, let a, let b, let at) = ns[i] {
            ns[i] = .ifElse(c, stripTailContinue(a, brk), stripTailContinue(b, brk), at: at)
        }
        return ns
    }

    private func shapeLoop(_ kind: SLoopKind, _ brk: SBreakable, _ body: [SNode], at: Address) -> [SNode] {
        guard case .infinite = kind else { return [.loop(kind, brk, body, at: at)] }
        var body = body
        // Markers before the first real node go in front of the loop.
        var prefix: [SNode] = []
        while let f = body.first, case .block = f { prefix.append(f); body.removeFirst() }
        let real = Self.real(body)
        // while (true) { if (c) break; … } → while (!c) { … }
        if case .ifElse(let c, let t, let e, let a)? = real.first, e.isEmpty, Self.real(t).count == 1, Self.isOwnBreak(Self.real(t)[0], brk),
           case .ifElse = body.first! {
            let rest = stripTailContinue(Array(body.dropFirst()), brk)
            return prefix + [.loop(.whileLoop(c.negated), brk, rest, at: a)]
        }
        // while (true) { if (c) { … } break; } → while (c) { … }
        if real.count == 2, case .ifElse(let c, let t, let e, let a) = real[0], e.isEmpty, Self.isOwnBreak(real[1], brk) {
            return prefix + [.loop(.whileLoop(c), brk, stripTailContinue(t, brk), at: a)]
        }
        // do { … if (c) continue; break; } → do { … } while (c);
        if real.count >= 2, Self.isOwnBreak(real[real.count - 1], brk), case .ifElse(let c, let t, let e, let a) = real[real.count - 2], e.isEmpty,
           Self.real(t).count == 1, Self.isOwnContinue(Self.real(t)[0], brk) {
            let cut = body.lastIndex { if case .ifElse = $0 { true } else { false } }!
            return prefix + [.loop(.doWhile(c), brk, Array(body[..<cut]), at: a)]
        }
        body = stripTailContinue(body, brk)
        let real2 = Self.real(body)
        // do { … if (c) break; } → do { … } while (!c);
        if real2.count >= 2, case .ifElse(let c, let t, let e, let a) = real2[real2.count - 1], e.isEmpty, Self.real(t).count == 1, Self.isOwnBreak(Self.real(t)[0], brk),
           !Self.containsJump(Array(real2.dropLast()), brk) {
            let cut = body.lastIndex { if case .ifElse = $0 { true } else { false } }!
            return prefix + [.loop(.doWhile(c.negated), brk, Array(body[..<cut]), at: a)]
        }
        return prefix + [.loop(.infinite, brk, body, at: at)]
    }

    /// Whether `ns` contains a `continue` for `brk` (which a for-update or do-while condition would change).
    private static func containsJump(_ ns: [SNode], _ brk: SBreakable, nested: Bool = false) -> Bool {
        ns.contains { n in
            switch n {
            case .jump(.continueTo(let l), _): return l == brk.label || (l == nil && !nested)
            case .ifElse(_, let a, let b, _): return containsJump(a, brk, nested: nested) || containsJump(b, brk, nested: nested)
            case .loop(_, _, let b, _): return containsJump(b, brk, nested: true)
            case .switchOn(_, let cs, _, _): return cs.contains { containsJump($0.body, brk, nested: nested) }
            case .tryCatch(let b, let cs, let f, _):
                return containsJump(b, brk, nested: nested) || cs.contains { containsJump($0.body, brk, nested: nested) } || containsJump(f ?? [], brk, nested: nested)
            default: return false
            }
        }
    }

    private static func assignedVariable(_ t: [CodeToken]) -> String? {
        guard t.count >= 3, [.variable, .parameter].contains(t[0].kind), t[1].text == " = " else { return nil }
        return t[0].text
    }

    private static func updates(_ t: [CodeToken], _ v: String) -> Bool {
        guard t.count >= 2, t[0].text == v, [.variable, .parameter].contains(t[0].kind) else { return false }
        let op = t[1].text
        if ["++;", "--;", "++", "--"].contains(op) || op.hasSuffix("= ") && op != " = " && op != " == " { return true }
        return op == " = " && t.dropFirst(2).contains { $0.text == v }
    }

    private static func dropSemicolon(_ t: [CodeToken]) -> [CodeToken] {
        var t = t
        if let l = t.last {
            if l.text == ";" { t.removeLast() } else if l.text.hasSuffix(";") { t[t.count - 1].text = String(l.text.dropLast()) }
        }
        return t
    }

    /// `x = a; while (c(x)) { …; x++; }` → `for (x = a; c(x); x++) { … }`.
    private func forLoops(_ ns: [SNode]) -> [SNode] {
        var out = ns
        var i = 0
        while i < out.count {
            if case .loop(.whileLoop(let c), let brk, let body, let at) = out[i],
               let j = out[..<i].lastIndex(where: { if case .block(let b) = $0 { gotoTargets.contains(b) } else { true } }),
               case .stmt(let initial) = out[j], let v = Self.assignedVariable(initial),
               c.tokens(at: nil).contains(where: { $0.text == v }),
               let u = body.lastIndex(where: { if case .block = $0 { false } else { true } }), case .stmt(let update) = body[u],
               Self.updates(update, v), !Self.containsJump(body, brk), Self.real(body).count > 1 {
                var newBody = body
                newBody.remove(at: u)
                out[i] = .loop(.forLoop(initial: Self.dropSemicolon(initial), c, update: Self.dropSemicolon(update)), brk, newBody, at: at)
                out.remove(at: j)
                i -= 1
            }
            i += 1
        }
        return out
    }

    /// Finds `seq` (statement texts) as a run of statements in `ns`: the last run when `last`.
    private static func findRun(_ ns: [SNode], _ seq: [String], last: Bool) -> Range<Int>? {
        guard !seq.isEmpty else { return nil }
        let idx = ns.indices.filter { if case .stmt = ns[$0] { true } else { false } }
        guard idx.count >= seq.count else { return nil }
        let starts = Array(0...(idx.count - seq.count))
        for s in last ? starts.reversed() : starts {
            let window = idx[s..<(s + seq.count)]
            guard window.last! - window.first! == seq.count - 1 || zip(window, window.dropFirst()).allSatisfy({ a, b in
                (a + 1..<b).allSatisfy { if case .block = ns[$0] { true } else { false } } }) else { continue }
            if zip(window, seq).allSatisfy({ k, t in if case .stmt(let x) = ns[k] { stmtText(x) == t } else { false } }) {
                return window.first!..<(window.last! + 1)
            }
        }
        return nil
    }

    /// Removes the copy of `seq` that ends `ns` (ignoring a final return/jump).
    private static func removeTailCopy(_ ns: inout [SNode], _ seq: [String]) -> Bool {
        guard let r = findRun(ns, seq, last: true) else { return false }
        let after = real(Array(ns[r.upperBound...]))
        let ok = after.isEmpty || (after.count == 1 && terminates(after))
        if ok { ns.removeSubrange(r) }
        return ok
    }

    /// A catch-all handler `X = ex; F…; throw X;` whose `F` is also copied on the normal way out
    /// of the try is javac's `finally`: print it once as `finally { F }`.
    private func finallyBlocks(_ ns: [SNode]) -> [SNode] {
        var out = ns
        for i in out.indices {
            guard case .tryCatch(var body, var cs, nil, let at) = out[i],
                  let k = cs.firstIndex(where: { $0.type == nil }) else { continue }
            var fin = cs[k].body
            guard let li = fin.lastIndex(where: { if case .block = $0 { false } else { true } }), case .stmt(let thr) = fin[li],
                  thr.count >= 3, thr[0].text == "throw", Self.stmtText(Array(thr.dropFirst(2))) == cs[k].name + ";" else { continue }
            fin.remove(at: li)
            let seq = Self.real(fin).compactMap { n -> String? in if case .stmt(let t) = n { Self.stmtText(t) } else { nil } }
            guard seq.count == Self.real(fin).count, !seq.isEmpty else { continue }
            var rest = Array(out[(i + 1)...])
            var found = Self.removeTailCopy(&body, seq)
            if !found, let r = Self.findRun(rest, seq, last: false), Self.real(Array(rest[..<r.lowerBound])).isEmpty {
                rest.removeSubrange(r)
                found = true
            }
            guard found else { continue }
            for j in cs.indices where j != k { _ = Self.removeTailCopy(&cs[j].body, seq) }
            cs.remove(at: k)
            out = Array(out[..<i]) + [.tryCatch(body, cs, finally: fin, at: at)] + rest
            return finallyBlocks(out)
        }
        return out
    }

    /// `x = e; return x;` → `return e;`
    private func returnTemporaries(_ ns: [SNode]) -> [SNode] {
        var out = ns
        var i = out.count - 1
        while i > 0 {
            if case .stmt(let r) = out[i], r.count == 4, r[0].text == "return", r[3].text == ";",
               let j = out[..<i].lastIndex(where: { if case .block(let b) = $0 { gotoTargets.contains(b) } else { true } }),
               case .stmt(let s) = out[j], Self.assignedVariable(s) == r[2].text, s.last?.text == ";",
               (j + 1..<i).allSatisfy({ if case .block = out[$0] { true } else { false } }) {
                out[i] = .stmt([r[0], r[1]] + s[2...])
                out.remove(at: j)
                i = j
            }
            i -= 1
        }
        return out
    }

    private func collectGotos(_ ns: [SNode]) {
        for n in ns {
            switch n {
            case .jump(.goto(let b), _): gotoTargets.insert(b)
            case .ifElse(_, let a, let b, _): collectGotos(a); collectGotos(b)
            case .loop(_, _, let b, _): collectGotos(b)
            case .switchOn(_, let cs, _, _): cs.forEach { collectGotos($0.body) }
            case .tryCatch(let b, let cs, let f, _): collectGotos(b); cs.forEach { collectGotos($0.body) }; collectGotos(f ?? [])
            default: break
            }
        }
    }

    // MARK: Printing

    private func print(_ ns: [SNode], depth: Int, into w: inout LineWriter) {
        func t(_ s: String, _ a: Address?) -> CodeToken { CodeToken(kind: .text, text: s, address: a) }
        func k(_ s: String, _ a: Address?) -> CodeToken { CodeToken(kind: .keyword, text: s, address: a) }
        for n in ns {
            switch n {
            case .block(let b):
                if gotoTargets.contains(b) {
                    let a = blocks[b].address
                    w.line(max(depth - 1, 0), [CodeToken(kind: .label, text: ManagedText.label(a) + ":", address: a, target: a)])
                }
            case .stmt(let s):
                w.line(depth, s)
            case .jump(let j, let a):
                switch j {
                case .breakTo(let l): w.line(depth, [k("break", a)] + (l.map { [t(" ", a), CodeToken(kind: .label, text: $0, address: a)] } ?? []) + [t(";", a)])
                case .continueTo(let l): w.line(depth, [k("continue", a)] + (l.map { [t(" ", a), CodeToken(kind: .label, text: $0, address: a)] } ?? []) + [t(";", a)])
                case .goto(let b):
                    let target = blocks[b].address
                    w.line(depth, [k("goto", a), t(" ", a), CodeToken(kind: .label, text: ManagedText.label(target), address: a, target: target), t(";", a)])
                }
            case .ifElse(let c, let a, let b, let at):
                w.line(depth, [k("if", at), t(" (", at)] + c.tokens(at: at) + [t(") {", at)])
                print(a, depth: depth + 1, into: &w)
                var rest = b
                while true {
                    if Self.real(rest).isEmpty { w.line(depth, [t("}", at)]); break }
                    let labelled = rest.contains { if case .block(let x) = $0 { gotoTargets.contains(x) } else { false } }
                    if !labelled, Self.real(rest).count == 1, case .ifElse(let c2, let a2, let b2, let at2) = Self.real(rest)[0] {
                        w.line(depth, [t("} ", at2), k("else if", at2), t(" (", at2)] + c2.tokens(at: at2) + [t(") {", at2)])
                        print(a2, depth: depth + 1, into: &w)
                        rest = b2
                        continue
                    }
                    w.line(depth, [t("} ", at), k("else", at), t(" {", at)])
                    print(rest, depth: depth + 1, into: &w)
                    w.line(depth, [t("}", at)])
                    break
                }
            case .loop(let kind, let brk, let body, let at):
                if brk.labelUsed { w.line(depth, [CodeToken(kind: .label, text: brk.label + ":", address: at)]) }
                switch kind {
                case .infinite: w.line(depth, [k("while", at), t(" (", at), k("true", at), t(") {", at)])
                case .whileLoop(let c): w.line(depth, [k("while", at), t(" (", at)] + c.tokens(at: at) + [t(") {", at)])
                case .doWhile: w.line(depth, [k("do", at), t(" {", at)])
                case .forLoop(let i, let c, let u):
                    w.line(depth, [k("for", at), t(" (", at)] + i + [t("; ", at)] + c.tokens(at: at) + [t("; ", at)] + u + [t(") {", at)])
                }
                print(body, depth: depth + 1, into: &w)
                if case .doWhile(let c) = kind {
                    w.line(depth, [t("} ", at), k("while", at), t(" (", at)] + c.tokens(at: at) + [t(");", at)])
                } else {
                    w.line(depth, [t("}", at)])
                }
            case .switchOn(let e, let cs, let brk, let at):
                if brk.labelUsed { w.line(depth, [CodeToken(kind: .label, text: brk.label + ":", address: at)]) }
                w.line(depth, [k("switch", at), t(" (", at)] + e + [t(") {", at)])
                for c in cs {
                    for key in c.keys { w.line(depth + 1, [k("case", at), t(" ", at), CodeToken(kind: .constant, text: caseLabels[at]?[key] ?? String(key), address: at), t(":", at)]) }
                    if c.isDefault { w.line(depth + 1, [k("default", at), t(":", at)]) }
                    print(c.body, depth: depth + 2, into: &w)
                }
                w.line(depth, [t("}", at)])
            case .tryCatch(let body, let cs, let fin, let at):
                w.line(depth, [k("try", at), t(" {", at)])
                print(body, depth: depth + 1, into: &w)
                for c in cs {
                    w.line(depth, [t("} ", at), k("catch", at), t(" (", at), CodeToken(kind: .type, text: c.type.map(ManagedText.simpleName) ?? "Throwable", address: at),
                                   t(" ", at), CodeToken(kind: .variable, text: c.name, address: at), t(") {", at)])
                    print(c.body, depth: depth + 1, into: &w)
                }
                if let fin {
                    w.line(depth, [t("} ", at), k("finally", at), t(" {", at)])
                    print(fin, depth: depth + 1, into: &w)
                }
                w.line(depth, [t("}", at)])
            }
        }
    }
}
