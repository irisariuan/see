import SeeCore
import SeeLoaders

/// Turns the basic blocks of a CIL method into structured C#: `if`/`else` at immediate
/// post-dominators, natural loops (dominator back edges) as `while (c)`, `do … while (c)` or
/// `while (true)` with `break`/`continue`, `switch` with grouped cases, and `try` /
/// `catch` / `finally` / `fault` from the exception clauses (`leave` to the region's
/// continuation is implicit). Flow that does not fit becomes `goto IL_xxxx;` and a label.
struct CILStructurer {
    typealias Block = CILPseudocode.Block

    let blocks: [Block]
    let clauses: [CILMethodBody.Clause]
    let base: Address
    let catchVariables: [Int: Int?]
    let catchType: (UInt32) -> String
    let localType: (Int) -> String
    let localName: (Int) -> String
    var warnings: [String] = []

    enum LoopKind {
        case whileLoop(CExpr, body: Int)
        case doWhile(latch: Int, CExpr)
        case forever
    }

    struct Loop {
        var header: Int
        var body: Set<Int>
        var follow: Int?
        var kind: LoopKind
    }

    struct Group {
        var id: Int
        var tryStart: Int
        var tryEnd: Int
        var clauses: [CILMethodBody.Clause]
        var cont: Int?
    }

    struct LoopContext { var header: Int; var follow: Int?; var doWhile: Bool }

    struct Context {
        var stop: Set<Int> = []
        var loops: [LoopContext] = []
        /// Innermost last: targets a plain `break` reaches (loop follow or switch merge).
        var breaks: [Int?] = []
        var region: Range<Int>?
        var regionCont: Int?
        var entered: Set<Int> = []
    }

    enum Out {
        case code(Int, [CodeToken], jump: Bool)
        case label(Int, indent: Int)
    }

    var index: [Int: Int] = [:]
    var succ: [[Int]] = []
    var idom: [Int?] = []
    var ipdom: [Int?] = []
    var loops: [Int: Loop] = [:]
    var groups: [Group] = []
    var out: [Out] = []
    var emitted = Set<Int>()
    var gotoTargets = Set<Int>()

    init(blocks: [Block], clauses: [CILMethodBody.Clause], base: Address, catchVariables: [Int: Int?],
         catchType: @escaping (UInt32) -> String, localType: @escaping (Int) -> String,
         localName: @escaping (Int) -> String = { "V_\($0)" }) {
        self.blocks = blocks; self.clauses = clauses; self.base = base; self.catchVariables = catchVariables
        self.catchType = catchType; self.localType = localType; self.localName = localName
    }

    // MARK: Run

    mutating func run() -> [CodeLine] {
        guard !blocks.isEmpty else { return [] }
        for (k, b) in blocks.enumerated() { index[b.start] = k }
        succ = blocks.map { $0.successors.compactMap { index[$0] } }
        // Dominators: exception edges from each try's first block to its handlers.
        var domSucc = succ
        for c in clauses {
            guard let t = index[c.tryStart] else { continue }
            for h in [c.handlerStart] + (c.filterStart.map { [$0] } ?? []) { if let j = index[h] { domSucc[t].append(j) } }
        }
        idom = Self.dominators(count: blocks.count, root: 0, succ: domSucc)
        // Post-dominators: the reverse graph from a virtual exit joined to every exiting block.
        let n = blocks.count
        var rsucc = [[Int]](repeating: [], count: n + 1)
        for u in 0..<n {
            for v in succ[u] { rsucc[v].append(u) }
            if succ[u].isEmpty { rsucc[n].append(u) }
        }
        ipdom = Self.dominators(count: n + 1, root: n, succ: rsucc).map { $0 == n ? nil : $0 }
        findLoops(domSucc)
        findGroups()

        emit(0, Context(), 1)
        for k in blocks.indices where !emitted.contains(k) { emit(k, Context(), 1) }
        return finalize()
    }

    // MARK: Graph analysis

    /// Cooper–Harvey–Kennedy iterative dominators. Unreachable nodes get nil; the root maps to itself.
    static func dominators(count: Int, root: Int, succ: [[Int]]) -> [Int?] {
        var preds = [[Int]](repeating: [], count: count)
        for u in 0..<count { for v in succ[u] { preds[v].append(u) } }
        var order: [Int] = []
        var visited = [Bool](repeating: false, count: count)
        var stack: [(Int, Int)] = [(root, 0)]
        visited[root] = true
        while let (u, i) = stack.last {
            if i < succ[u].count {
                stack[stack.count - 1].1 += 1
                let v = succ[u][i]
                if !visited[v] { visited[v] = true; stack.append((v, 0)) }
            } else {
                order.append(u)
                stack.removeLast()
            }
        }
        var po = [Int](repeating: -1, count: count)
        for (k, u) in order.enumerated() { po[u] = k }
        var idom = [Int?](repeating: nil, count: count)
        idom[root] = root
        func intersect(_ a: Int, _ b: Int) -> Int {
            var a = a, b = b
            while a != b {
                while po[a] < po[b] { a = idom[a]! }
                while po[b] < po[a] { b = idom[b]! }
            }
            return a
        }
        var changed = true
        while changed {
            changed = false
            for u in order.reversed() where u != root {
                var new: Int?
                for p in preds[u] where idom[p] != nil && po[p] >= 0 { new = new.map { intersect(p, $0) } ?? p }
                if let new, idom[u] != new { idom[u] = new; changed = true }
            }
        }
        return idom
    }

    func dominates(_ a: Int, _ b: Int) -> Bool {
        var x = b
        while true {
            if x == a { return true }
            guard let d = idom[x], d != x else { return false }
            x = d
        }
    }

    mutating func findLoops(_ domSucc: [[Int]]) {
        var preds = [[Int]](repeating: [], count: blocks.count)
        for u in blocks.indices { for v in domSucc[u] { preds[v].append(u) } }
        var bodies: [Int: Set<Int>] = [:], latches: [Int: [Int]] = [:]
        for u in blocks.indices where idom[u] != nil {
            for h in succ[u] where dominates(h, u) {
                latches[h, default: []].append(u)
                var body: Set<Int> = bodies[h] ?? [h]
                var work = [u]
                while let x = work.popLast() {
                    guard body.insert(x).inserted else { continue }
                    work += preds[x]
                }
                bodies[h] = body
            }
        }
        for (h, body) in bodies {
            let exits = { (b: Int) in succ[b].filter { !body.contains($0) } }
            var follow: Int?
            var kind = LoopKind.forever
            let hb = blocks[h]
            let ls = Array(Set(latches[h] ?? []))
            if case .cond(let c, let taken, let fall) = hb.terminator, let t = index[taken], let f = index[fall], body.contains(t) != body.contains(f) {
                follow = body.contains(t) ? f : t
                if hb.statements.isEmpty { kind = .whileLoop(body.contains(t) ? c : c.negated(at: hb.termAddress), body: body.contains(t) ? t : f) }
            }
            if case .forever = kind, ls.count == 1, case .cond(let c, let taken, let fall) = blocks[ls[0]].terminator,
               let t = index[taken], let f = index[fall], (t == h) != (f == h), !body.contains(t == h ? f : t) {
                follow = t == h ? f : t
                kind = .doWhile(latch: ls[0], t == h ? c : c.negated(at: blocks[ls[0]].termAddress))
            }
            if follow == nil {
                let all = body.sorted().flatMap(exits)
                follow = all.filter { $0 > h }.min() ?? all.min()
            }
            loops[h] = Loop(header: h, body: body, follow: follow, kind: kind)
        }
    }

    mutating func findGroups() {
        var keyed: [String: Int] = [:]
        for c in clauses {
            let key = "\(c.tryStart)-\(c.tryEnd)"
            if let g = keyed[key] { groups[g].clauses.append(c); continue }
            keyed[key] = groups.count
            groups.append(Group(id: groups.count, tryStart: c.tryStart, tryEnd: c.tryEnd, clauses: [c], cont: nil))
        }
        for g in groups.indices {
            let range = groups[g].tryStart..<groups[g].tryEnd
            func leaves(_ r: Range<Int>) -> [Int] {
                blocks.filter { r.contains($0.start) }.compactMap { b -> Int? in
                    if case .leave(let t) = b.terminator, !r.contains(t) { return index[t] }
                    return nil
                }
            }
            var targets = leaves(range)
            if targets.isEmpty { for c in groups[g].clauses { targets += leaves(c.handlerStart..<c.handlerEnd) } }
            var count: [Int: Int] = [:]
            for t in targets { count[t, default: 0] += 1 }
            groups[g].cont = count.max { $0.value != $1.value ? $0.value < $1.value : $0.key > $1.key }?.key
        }
    }

    func groupStarting(_ b: Int, _ ctx: Context) -> Group? {
        groups.filter { !ctx.entered.contains($0.id) && index[$0.tryStart] == b }.max { ($0.tryEnd - $0.tryStart) < ($1.tryEnd - $1.tryStart) }
    }

    // MARK: Output helpers

    func address(_ b: Int) -> Address { base + UInt64(blocks[b].start) }
    func labelName(_ b: Int) -> String { String(format: "IL_%04x", blocks[b].start) }

    mutating func code(_ indent: Int, _ t: [CodeToken], jump: Bool = false) { out.append(.code(indent, t, jump: jump)) }

    mutating func jumpLine(_ word: String, _ indent: Int, at: Address?) {
        code(indent, [CodeToken(kind: .keyword, text: word, address: at), CExpr.text(";", at)], jump: true)
    }

    mutating func gotoLine(_ b: Int, _ indent: Int, at: Address?) {
        gotoTargets.insert(b)
        code(indent, [CodeToken(kind: .keyword, text: "goto ", address: at), CodeToken(kind: .label, text: labelName(b), address: at, target: address(b)), CExpr.text(";", at)], jump: true)
    }

    mutating func returnLine(_ e: CExpr?, _ indent: Int, at: Address?) {
        var t = [CodeToken(kind: .keyword, text: "return", address: at)]
        if let e { t += [CExpr.text(" ", at)] + e.tokens }
        code(indent, t + [CExpr.text(";", at)], jump: true)
    }

    /// A jump to an already placed block: repeat a bare `return x;` block, else `goto`.
    mutating func returnOrGoto(_ b: Int, _ indent: Int, at: Address?) {
        if blocks[b].statements.isEmpty, (blocks[b].entryDepth ?? 0) == 0, case .ret(let e) = blocks[b].terminator {
            returnLine(e, indent, at: e?.tokens.first?.address ?? address(b))
        } else {
            gotoLine(b, indent, at: at)
        }
    }

    var lastIsJump: Bool {
        for o in out.reversed() {
            if case .code(_, _, let j) = o { return j }
        }
        return false
    }

    mutating func dropTrailingContinue(_ indent: Int) {
        if case .code(let i, let t, true)? = out.last, i == indent, t.first?.text == "continue" { out.removeLast() }
    }

    func controlLine(_ word: String, _ c: CExpr, _ tail: String, at: Address?) -> [CodeToken] {
        [CodeToken(kind: .keyword, text: word, address: at), CExpr.text(" (", at)] + c.tokens + [CExpr.text(tail, at)]
    }

    // MARK: Emission

    /// Where flow goes next: nil when the jump was printed (`break`, `continue`, `goto`,
    /// `return`) or ends the current region; else the block to emit in sequence.
    mutating func proceed(_ t: Int, _ ctx: Context, first: Bool, _ indent: Int, at: Address?) -> Int? {
        if ctx.stop.contains(t) { return nil }
        if !first {
            if let l = ctx.loops.last, l.header == t, !l.doWhile { jumpLine("continue", indent, at: at); return nil }
            if ctx.loops.contains(where: { $0.header == t }) { gotoLine(t, indent, at: at); return nil }
            if let k = ctx.breaks.lastIndex(where: { $0 == t }) {
                if k == ctx.breaks.count - 1 { jumpLine("break", indent, at: at) } else { gotoLine(t, indent, at: at) }
                return nil
            }
        }
        if let r = ctx.region, !r.contains(blocks[t].start) {
            if t == ctx.regionCont { return nil }
            returnOrGoto(t, indent, at: at)
            return nil
        }
        if emitted.contains(t) { returnOrGoto(t, indent, at: at); return nil }
        return t
    }

    /// Emits blocks from `start` in sequence until flow leaves the region, reaches a stop, or jumps.
    mutating func emit(_ start: Int, _ ctx: Context, _ indent: Int, entering: Bool = true) {
        var b = proceed(start, ctx, first: entering, indent, at: address(start))
        while let cur = b {
            if let loop = loops[cur], !ctx.loops.contains(where: { $0.header == cur }) {
                let tryFirst = groupStarting(cur, ctx).map { g in loop.body.allSatisfy { (g.tryStart..<g.tryEnd).contains(blocks[$0].start) } } ?? false
                if !tryFirst {
                    emitLoop(loop, ctx, indent)
                    b = loop.follow.flatMap { proceed($0, ctx, first: false, indent, at: address(cur)) }
                    continue
                }
            }
            if let g = groupStarting(cur, ctx) {
                let cont = emitTry(g, cur, ctx, indent)
                b = cont.flatMap { proceed($0, ctx, first: false, indent, at: address(cur)) }
                continue
            }
            emitted.insert(cur)
            out.append(.label(cur, indent: indent))
            for s in blocks[cur].statements { code(indent, s) }
            let at = blocks[cur].termAddress
            switch blocks[cur].terminator {
            case .fall(let t), .jump(let t), .leave(let t):
                b = index[t].flatMap { proceed($0, ctx, first: false, indent, at: at) }
            case .cond(let c, let taken, let fall):
                b = emitIf(cur, c, taken, fall, ctx, indent)
            case .switchTable(let v, let targets, let fall):
                b = emitSwitch(cur, v, targets, fall, ctx, indent)
            case .ret(let e):
                returnLine(e, indent, at: at); b = nil
            case .throwing(let e):
                var t = [CodeToken(kind: .keyword, text: "throw", address: at)]
                if let e { t += [CExpr.text(" ", at)] + e.tokens }
                code(indent, t + [CExpr.text(";", at)], jump: true)
                b = nil
            case .endFinally:
                b = nil
            case .endFilter(let e):
                code(indent, [CodeToken(kind: .comment, text: "// filter result: ", address: at)] + e.tokens.map { var x = $0; x.kind = .comment; return x }, jump: true)
                b = nil
            }
        }
    }

    /// The post-dominator merge of a branch, when the branch's arms can stop there.
    func merge(_ b: Int, _ ctx: Context) -> Int? {
        guard let m = ipdom[b], m != b else { return nil }
        if emitted.contains(m) && !ctx.stop.contains(m) { return nil }
        if let r = ctx.region, !r.contains(blocks[m].start) { return nil }
        if let l = ctx.loops.last, m == l.header || !(loops[l.header]?.body.contains(m) ?? true) { return nil }
        return m
    }

    /// An arm that only prints a jump: back to the loop, out of a loop or switch, or to a placed block.
    func isJumpArm(_ t: Int, _ ctx: Context) -> Bool {
        if isSilent(t, ctx) { return false }
        if ctx.loops.contains(where: { $0.header == t }) || ctx.breaks.contains(t) || emitted.contains(t) { return true }
        if let r = ctx.region, !r.contains(blocks[t].start) { return true }
        return false
    }

    func isSilent(_ t: Int, _ ctx: Context) -> Bool {
        if ctx.stop.contains(t) { return true }
        if let r = ctx.region, !r.contains(blocks[t].start), t == ctx.regionCont { return true }
        return false
    }

    mutating func emitIf(_ cur: Int, _ c: CExpr, _ taken: Int, _ fall: Int, _ ctx: Context, _ indent: Int) -> Int? {
        let at = blocks[cur].termAddress
        guard let t = index[taken], let f = index[fall] else { return nil }
        if t == f { return proceed(t, ctx, first: false, indent, at: at) }
        let m = merge(cur, ctx)
        // No merge and one arm only jumps (`break`, `continue`, `goto`): `if (c) break;` then the other arm.
        if m == nil {
            let tj = isJumpArm(t, ctx), fj = isJumpArm(f, ctx)
            let header = ctx.loops.last?.header
            if tj && (!fj || f == header) {
                code(indent, controlLine("if", c, ") {", at: at))
                emit(t, ctx, indent + 1, entering: false)
                code(indent, [CExpr.text("}", at)])
                return proceed(f, ctx, first: false, indent, at: at)
            }
            if fj && (!tj || t == header) {
                code(indent, controlLine("if", c.negated(at: at), ") {", at: at))
                emit(f, ctx, indent + 1, entering: false)
                code(indent, [CExpr.text("}", at)])
                return proceed(t, ctx, first: false, indent, at: at)
            }
        }
        var inner = ctx
        if let m { inner.stop.insert(m) }
        var (cond, thenB, elseB): (CExpr, Int, Int?)
        if f == m { (cond, thenB, elseB) = (c, t, nil) }
        else if t == m { (cond, thenB, elseB) = (c.negated(at: at), f, nil) }
        else { (cond, thenB, elseB) = (c.negated(at: at), f, t) }
        if isSilent(thenB, inner), let e = elseB {
            (cond, thenB, elseB) = (cond.negated(at: at), e, nil)
        }
        code(indent, controlLine("if", cond, ") {", at: at))
        emit(thenB, inner, indent + 1, entering: false)
        if let e = elseB, !isSilent(e, inner) {
            code(indent, [CExpr.text("} else {", at)])
            emit(e, inner, indent + 1, entering: false)
        }
        code(indent, [CExpr.text("}", at)])
        return m.flatMap { proceed($0, ctx, first: false, indent, at: at) }
    }

    mutating func emitSwitch(_ cur: Int, _ v: CExpr, _ targets: [Int], _ fall: Int, _ ctx: Context, _ indent: Int) -> Int? {
        let at = blocks[cur].termAddress
        let m = merge(cur, ctx)
        let fb = index[fall]
        var inner = ctx
        if let m { inner.stop.insert(m) }
        inner.breaks.append(m)
        code(indent, controlLine("switch", v, ") {", at: at))
        var cases: [Int: [Int]] = [:]
        for (k, t) in targets.enumerated() { if let b = index[t] { cases[b, default: []].append(k) } }
        var bodies = cases.keys.sorted()
        if let fb, cases[fb] == nil, fb != m { bodies.append(fb) }
        for b in bodies {
            let values = cases[b] ?? []
            if b == m, fb == m { continue }
            for v in values {
                code(indent + 1, [CodeToken(kind: .keyword, text: "case ", address: at), CodeToken(kind: .constant, text: "\(v)", address: at), CExpr.text(":", at)])
            }
            if b == fb { code(indent + 1, [CodeToken(kind: .keyword, text: "default", address: at), CExpr.text(":", at)]) }
            if b == m { jumpLine("break", indent + 2, at: at); continue }
            emit(b, inner, indent + 2, entering: false)
            if !lastIsJump { jumpLine("break", indent + 2, at: at) }
        }
        code(indent, [CExpr.text("}", at)])
        return m.flatMap { proceed($0, ctx, first: false, indent, at: at) }
    }

    mutating func emitLoop(_ loop: Loop, _ ctx: Context, _ indent: Int) {
        let h = loop.header
        var inner = ctx
        inner.stop = []
        var isDo = false
        if case .doWhile = loop.kind { isDo = true }
        inner.loops.append(LoopContext(header: h, follow: loop.follow, doWhile: isDo))
        inner.breaks.append(loop.follow)
        let at = blocks[h].termAddress
        switch loop.kind {
        case .whileLoop(let c, let bodyStart):
            emitted.insert(h)
            out.append(.label(h, indent: indent))
            code(indent, controlLine("while", c, ") {", at: at))
            emit(bodyStart, inner, indent + 1, entering: false)
            dropTrailingContinue(indent + 1)
            code(indent, [CExpr.text("}", at)])
        case .doWhile(let latch, let c):
            code(indent, [CodeToken(kind: .keyword, text: "do", address: address(h)), CExpr.text(" {", address(h))])
            if latch != h {
                var d = inner
                d.stop.insert(latch)
                emit(h, d, indent + 1)
            }
            if !emitted.contains(latch) {
                emitted.insert(latch)
                out.append(.label(latch, indent: indent + 1))
                for s in blocks[latch].statements { code(indent + 1, s) }
            }
            let la = blocks[latch].termAddress
            code(indent, [CExpr.text("} ", la), CodeToken(kind: .keyword, text: "while", address: la), CExpr.text(" (", la)] + c.tokens + [CExpr.text(");", la)])
        case .forever:
            code(indent, [CodeToken(kind: .keyword, text: "while", address: address(h)), CExpr.text(" (", address(h)), CodeToken(kind: .keyword, text: "true", address: address(h)), CExpr.text(") {", address(h))])
            emit(h, inner, indent + 1)
            dropTrailingContinue(indent + 1)
            code(indent, [CExpr.text("}", address(h))])
        }
    }

    mutating func emitTry(_ g: Group, _ cur: Int, _ ctx: Context, _ indent: Int) -> Int? {
        let at = address(cur)
        var inner = ctx
        inner.entered.insert(g.id)
        inner.region = g.tryStart..<g.tryEnd
        inner.regionCont = g.cont
        inner.stop = []
        code(indent, [CodeToken(kind: .keyword, text: "try", address: at), CExpr.text(" {", at)])
        emit(cur, inner, indent + 1)
        for c in g.clauses {
            guard let h = index[c.handlerStart] else { continue }
            let ha = address(h)
            var hctx = ctx
            hctx.region = c.handlerStart..<c.handlerEnd
            hctx.regionCont = g.cont
            hctx.stop = []
            var head: [CodeToken] = [CExpr.text("} ", ha)]
            func variable(_ start: Int) -> [CodeToken] {
                switch catchVariables[start] {
                case .some(.some(let n)) where n >= 0: return [CExpr.text(" ", ha), CodeToken(kind: .variable, text: localName(n), address: ha)]
                case .some(.some): return [CExpr.text(" ", ha), CodeToken(kind: .variable, text: "ex", address: ha)]
                default: return []
                }
            }
            switch c.kind {
            case "catch":
                head += [CodeToken(kind: .keyword, text: "catch", address: ha), CExpr.text(" (", ha), CodeToken(kind: .type, text: catchType(c.catchToken), address: ha)]
                    + variable(c.handlerStart) + [CExpr.text(") {", ha)]
            case "filter":
                head += [CodeToken(kind: .keyword, text: "catch", address: ha), CExpr.text(" (", ha), CodeToken(kind: .type, text: "object", address: ha)]
                if let fs = c.filterStart, let f = index[fs] {
                    head += variable(fs)
                    if blocks[f].end == c.handlerStart, case .endFilter(let e) = blocks[f].terminator, !emitted.contains(f) {
                        emitted.insert(f)
                        for s in blocks[f].statements { code(indent + 1, [CodeToken(kind: .comment, text: "// filter: " + s.map(\.text).joined(), address: ha)]) }
                        head += [CExpr.text(") ", ha), CodeToken(kind: .keyword, text: "when", address: ha), CExpr.text(" (", ha)] + e.tokens + [CExpr.text(") {", ha)]
                    } else {
                        head += [CExpr.text(") ", ha), CodeToken(kind: .keyword, text: "when", address: ha), CExpr.text(" (", ha),
                                 CodeToken(kind: .label, text: labelName(f), address: ha, target: address(f)), CExpr.text(") {", ha)]
                        gotoTargets.insert(f)
                    }
                } else {
                    head += [CExpr.text(") {", ha)]
                }
            case "finally":
                head += [CodeToken(kind: .keyword, text: "finally", address: ha), CExpr.text(" {", ha)]
            default:
                head += [CodeToken(kind: .keyword, text: "fault", address: ha), CExpr.text(" {", ha),
                         CodeToken(kind: .comment, text: "  // runs only when an exception leaves the try block", address: ha)]
            }
            code(indent, head)
            emit(h, hctx, indent + 1)
        }
        code(indent, [CExpr.text("}", at)])
        return g.cont
    }

    // MARK: Final text

    mutating func finalize() -> [CodeLine] {
        var lines: [CodeLine] = []
        for o in out {
            switch o {
            case .code(let i, let t, _): lines.append(CodeLine(indent: i * 4, tokens: t))
            case .label(let b, let i):
                guard gotoTargets.contains(b) else { continue }
                lines.append(CodeLine(indent: max(0, i - 1) * 4, tokens: [CodeToken(kind: .label, text: labelName(b) + ":", address: address(b), target: address(b))]))
            }
        }
        return Self.collapseElseIf(lines)
    }

    /// `} else {` + a lone `if` chain + `}` → `} else if (…) {`.
    static func collapseElseIf(_ input: [CodeLine]) -> [CodeLine] {
        var lines = input
        var k = 0
        func trimmed(_ l: CodeLine) -> String { l.tokens.map(\.text).joined() }
        while k < lines.count {
            guard trimmed(lines[k]) == "} else {" else { k += 1; continue }
            let i = lines[k].indent
            guard let end = lines[(k + 1)...].firstIndex(where: { $0.indent <= i }), end > k + 1, trimmed(lines[end]) == "}" else { k += 1; continue }
            let inner = Array(lines[(k + 1)..<end])
            let top = inner.filter { $0.indent == i + 4 }
            let ok = top.count >= 2 && trimmed(top[0]).hasPrefix("if (") && trimmed(top.last!) == "}" && inner.first.map(trimmed)?.hasPrefix("if (") == true
                && top.dropFirst().dropLast().allSatisfy { trimmed($0) == "} else {" || trimmed($0).hasPrefix("} else if (") }
                && trimmed(inner.last!) == "}" && inner.last!.indent == i + 4
                && !inner.contains { $0.tokens.first?.kind == .label && $0.indent < i + 4 }
            guard ok else { k += 1; continue }
            var merged = lines[k]
            merged.tokens = [CExpr.text("} else ", merged.tokens.first?.address)] + inner[0].tokens
            var replacement = [merged]
            for l in inner.dropFirst().dropLast() { var l = l; l.indent -= 4; replacement.append(l) }
            lines.replaceSubrange(k...end, with: replacement + [lines[end]])
            k += 1
        }
        return lines
    }
}
