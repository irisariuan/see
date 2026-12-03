/// A CDCL SAT solver: two watched literals, 1-UIP clause learning with minimisation, VSIDS
/// variable order (binary heap), phase saving, Luby restarts, learned-clause reduction, and
/// incremental solving under assumptions.
///
/// Literals are `Int32`: variable `v` (from 0) is `2v` (positive) or `2v+1` (negative).
public final class SATSolver {
    public enum Result: Sendable, Equatable { case sat, unsat, unknown }

    public typealias Lit = Int32
    @inline(__always) public static func lit(_ v: Int32, _ positive: Bool) -> Lit { v << 1 | (positive ? 0 : 1) }
    @inline(__always) static func vr(_ l: Lit) -> Int32 { l >> 1 }
    @inline(__always) static func neg(_ l: Lit) -> Lit { l ^ 1 }

    private struct Clause {
        var lits: [Lit]
        var learned: Bool
        var activity: Double = 0
        var deleted = false
    }

    private var clauses: [Clause] = []
    private var watches: [[Int32]] = []       // per literal: clause indices watching ¬lit… (watch list of lit)
    private var assigns: [Int8] = []          // per var: 0 unassigned, 1 true, -1 false
    private var levels: [Int32] = []
    private var reasons: [Int32] = []
    private var phase: [Bool] = []
    private var activity: [Double] = []
    private var heap: [Int32] = []
    private var heapIndex: [Int32] = []
    private var trail: [Lit] = []
    private var trailLim: [Int] = []
    private var qhead = 0
    private var varInc = 1.0
    private var clauseInc = 1.0
    private var seen: [Bool] = []
    private var ok = true
    private var learnedCount = 0
    private var model: [Bool] = []

    /// Statistics of the last solve.
    public private(set) var conflicts = 0
    public private(set) var decisions = 0
    public private(set) var propagations = 0

    public init() {}

    public var variableCount: Int { assigns.count }
    public var clauseCount: Int { clauses.count - clauses.reduce(0) { $0 + ($1.deleted ? 1 : 0) } }

    public func newVariable() -> Int32 {
        let v = Int32(assigns.count)
        assigns.append(0); levels.append(0); reasons.append(-1); phase.append(false)
        activity.append(0); heapIndex.append(-1); seen.append(false)
        watches.append([]); watches.append([])
        heapInsert(v)
        return v
    }

    @inline(__always) private func value(_ l: Lit) -> Int8 {
        let a = assigns[Int(l >> 1)]
        return (l & 1) == 0 ? a : -a
    }

    private var decisionLevel: Int { trailLim.count }

    /// Add a clause (any decision level is fine: the solver backtracks to level 0 first).
    /// Returns false when the formula became trivially unsatisfiable.
    @discardableResult
    public func addClause(_ input: [Lit]) -> Bool {
        guard ok else { return false }
        if decisionLevel > 0 { cancelUntil(0) }
        var ls = Array(Set(input)).sorted()
        // Tautology / satisfied / false literals at level 0.
        var out: [Lit] = []
        for (i, l) in ls.enumerated() {
            if i + 1 < ls.count, ls[i + 1] == Self.neg(l), (l & 1) == 0 { return true }
            let v = value(l)
            if v == 1 { return true }
            if v == -1 { continue }
            out.append(l)
        }
        ls = out
        if ls.isEmpty { ok = false; return false }
        if ls.count == 1 {
            enqueue(ls[0], reason: -1)
            if propagate() != -1 { ok = false }
            return ok
        }
        attach(Clause(lits: ls, learned: false))
        return true
    }

    private func attach(_ c: Clause) {
        let idx = Int32(clauses.count)
        clauses.append(c)
        watches[Int(Self.neg(c.lits[0]))].append(idx)
        watches[Int(Self.neg(c.lits[1]))].append(idx)
    }

    @inline(__always) private func enqueue(_ l: Lit, reason: Int32) {
        let v = Int(l >> 1)
        assigns[v] = (l & 1) == 0 ? 1 : -1
        levels[v] = Int32(decisionLevel)
        reasons[v] = reason
        trail.append(l)
    }

    /// Unit propagation. Returns the conflicting clause index or -1.
    private func propagate() -> Int32 {
        while qhead < trail.count {
            let p = trail[qhead]      // p became true; visit clauses watching ¬p (stored at watches[p])
            qhead += 1
            propagations += 1
            let falseLit = Self.neg(p)
            var ws = watches[Int(p)]
            watches[Int(p)] = []
            var i = 0, j = 0
            var conflict: Int32 = -1
            while i < ws.count {
                let ci = ws[i]
                i += 1
                if clauses[Int(ci)].deleted { continue }
                // Make sure the false literal is lits[1].
                if clauses[Int(ci)].lits[0] == falseLit {
                    clauses[Int(ci)].lits.swapAt(0, 1)
                }
                let first = clauses[Int(ci)].lits[0]
                if value(first) == 1 { ws[j] = ci; j += 1; continue }
                // Look for a new watch.
                var found = false
                let n = clauses[Int(ci)].lits.count
                var k = 2
                while k < n {
                    let l = clauses[Int(ci)].lits[k]
                    if value(l) != -1 {
                        clauses[Int(ci)].lits[1] = l
                        clauses[Int(ci)].lits[k] = falseLit
                        watches[Int(Self.neg(l))].append(ci)
                        found = true
                        break
                    }
                    k += 1
                }
                if found { continue }
                ws[j] = ci; j += 1
                if value(first) == -1 {
                    conflict = ci
                    qhead = trail.count
                    while i < ws.count { ws[j] = ws[i]; j += 1; i += 1 }
                } else {
                    enqueue(first, reason: ci)
                }
            }
            ws.removeSubrange(j..<ws.count)
            watches[Int(p)].append(contentsOf: ws)
            if conflict != -1 { return conflict }
        }
        return -1
    }

    private func cancelUntil(_ level: Int) {
        guard decisionLevel > level else { return }
        let lim = trailLim[level]
        for k in stride(from: trail.count - 1, through: lim, by: -1) {
            let v = Self.vr(trail[k])
            phase[Int(v)] = assigns[Int(v)] == 1
            assigns[Int(v)] = 0
            reasons[Int(v)] = -1
            if heapIndex[Int(v)] < 0 { heapInsert(v) }
        }
        trail.removeSubrange(lim..<trail.count)
        trailLim.removeSubrange(level..<trailLim.count)
        qhead = trail.count
    }

    // MARK: Conflict analysis

    private func analyze(_ confl: Int32) -> (learned: [Lit], backtrack: Int) {
        var learned: [Lit] = [0]
        var pathC = 0
        var p: Lit = -1
        var index = trail.count - 1
        var ci = confl
        var toClear: [Int32] = []
        repeat {
            bumpClause(ci)
            let lits = clauses[Int(ci)].lits
            for l in lits where l != p {
                let v = Self.vr(l)
                if !seen[Int(v)] && levels[Int(v)] > 0 {
                    seen[Int(v)] = true
                    toClear.append(v)
                    bumpVar(v)
                    if Int(levels[Int(v)]) >= decisionLevel { pathC += 1 } else { learned.append(l) }
                }
            }
            while !seen[Int(Self.vr(trail[index]))] { index -= 1 }
            p = trail[index]
            index -= 1
            ci = reasons[Int(Self.vr(p))]
            seen[Int(Self.vr(p))] = false
            pathC -= 1
        } while pathC > 0
        learned[0] = Self.neg(p)

        // Minimisation: drop literals implied by others in the clause (local).
        var keep: [Lit] = [learned[0]]
        for l in learned.dropFirst() {
            let r = reasons[Int(Self.vr(l))]
            if r == -1 { keep.append(l); continue }
            var redundant = true
            for q in clauses[Int(r)].lits where Self.vr(q) != Self.vr(l) {
                let qv = Self.vr(q)
                if !seen[Int(qv)] && levels[Int(qv)] > 0 { redundant = false; break }
            }
            if !redundant { keep.append(l) }
        }
        for v in toClear { seen[Int(v)] = false }
        learned = keep

        var bt = 0
        if learned.count > 1 {
            var maxI = 1
            for i in 2..<learned.count where levels[Int(Self.vr(learned[i]))] > levels[Int(Self.vr(learned[maxI]))] { maxI = i }
            learned.swapAt(1, maxI)
            bt = Int(levels[Int(Self.vr(learned[1]))])
        }
        return (learned, bt)
    }

    private func bumpVar(_ v: Int32) {
        activity[Int(v)] += varInc
        if activity[Int(v)] > 1e100 {
            for i in activity.indices { activity[i] *= 1e-100 }
            varInc *= 1e-100
        }
        if heapIndex[Int(v)] >= 0 { heapUp(Int(heapIndex[Int(v)])) }
    }

    private func bumpClause(_ ci: Int32) {
        guard clauses[Int(ci)].learned else { return }
        clauses[Int(ci)].activity += clauseInc
        if clauses[Int(ci)].activity > 1e20 {
            for i in clauses.indices where clauses[i].learned { clauses[i].activity *= 1e-20 }
            clauseInc *= 1e-20
        }
    }

    // MARK: Heap (max-activity)

    private func heapLess(_ a: Int32, _ b: Int32) -> Bool { activity[Int(a)] > activity[Int(b)] }

    private func heapInsert(_ v: Int32) {
        heapIndex[Int(v)] = Int32(heap.count)
        heap.append(v)
        heapUp(heap.count - 1)
    }

    private func heapUp(_ i0: Int) {
        var i = i0
        let v = heap[i]
        while i > 0 {
            let parent = (i - 1) >> 1
            if !heapLess(v, heap[parent]) { break }
            heap[i] = heap[parent]
            heapIndex[Int(heap[i])] = Int32(i)
            i = parent
        }
        heap[i] = v
        heapIndex[Int(v)] = Int32(i)
    }

    private func heapDown(_ i0: Int) {
        var i = i0
        let v = heap[i]
        while true {
            let l = 2 * i + 1
            if l >= heap.count { break }
            let r = l + 1
            let c = r < heap.count && heapLess(heap[r], heap[l]) ? r : l
            if !heapLess(heap[c], v) { break }
            heap[i] = heap[c]
            heapIndex[Int(heap[i])] = Int32(i)
            i = c
        }
        heap[i] = v
        heapIndex[Int(v)] = Int32(i)
    }

    private func heapPop() -> Int32? {
        guard let top = heap.first else { return nil }
        heapIndex[Int(top)] = -1
        let last = heap.removeLast()
        if !heap.isEmpty {
            heap[0] = last
            heapIndex[Int(last)] = 0
            heapDown(0)
        }
        return top
    }

    private func pickBranch() -> Lit? {
        while let v = heapPop() {
            if assigns[Int(v)] == 0 { return Self.lit(v, phase[Int(v)]) }
        }
        return nil
    }

    // MARK: Learned clause reduction

    private func reduceLearned() {
        var learnedIdx: [Int] = []
        for i in clauses.indices where clauses[i].learned && !clauses[i].deleted && clauses[i].lits.count > 2 { learnedIdx.append(i) }
        learnedIdx.sort { clauses[$0].activity < clauses[$1].activity }
        // Locked clauses (reasons for current assignments) must stay.
        var locked = Set<Int32>()
        for l in trail { let r = reasons[Int(Self.vr(l))]; if r >= 0 { locked.insert(r) } }
        for i in learnedIdx.prefix(learnedIdx.count / 2) where !locked.contains(Int32(i)) {
            clauses[i].deleted = true
            learnedCount -= 1
        }
    }

    private static func luby(_ y: Double, _ x0: Int) -> Double {
        var size = 1, seq = 0, x = x0
        while size < x + 1 { seq += 1; size = 2 * size + 1 }
        while size - 1 != x { size = (size - 1) >> 1; seq -= 1; x = x % size }
        var r = 1.0
        for _ in 0..<seq { r *= y }
        return r
    }

    // MARK: Solve

    /// Solve under `assumptions`. `conflictBudget` bounds the work (unknown when exceeded).
    public func solve(assumptions: [Lit] = [], conflictBudget: Int = 1_000_000) -> Result {
        conflicts = 0; decisions = 0; propagations = 0
        guard ok else { return .unsat }
        cancelUntil(0)
        if propagate() != -1 { ok = false; return .unsat }
        var restartIndex = 0
        var maxLearned = max(2000, clauses.count / 3)
        while true {
            let limit = Int(Self.luby(2, restartIndex) * 100)
            restartIndex += 1
            let r = search(limit: limit, assumptions: assumptions, budget: conflictBudget, maxLearned: &maxLearned)
            if let r {
                if r == .sat { model = assigns.map { $0 == 1 } }
                cancelUntil(0)
                return r
            }
            if conflicts >= conflictBudget { cancelUntil(0); return .unknown }
        }
    }

    private func search(limit: Int, assumptions: [Lit], budget: Int, maxLearned: inout Int) -> Result? {
        var local = 0
        while true {
            let confl = propagate()
            if confl != -1 {
                conflicts += 1
                local += 1
                if decisionLevel == 0 { ok = false; return .unsat }
                // A conflict while only assumptions are decided means unsat under them.
                let (learned, bt) = analyze(confl)
                cancelUntil(bt)
                if learned.count == 1 {
                    enqueue(learned[0], reason: -1)
                } else {
                    attach(Clause(lits: learned, learned: true, activity: clauseInc))
                    learnedCount += 1
                    enqueue(learned[0], reason: Int32(clauses.count - 1))
                }
                varInc /= 0.95
                clauseInc /= 0.999
                if conflicts >= budget { return nil }
            } else {
                if local >= limit { cancelUntil(0); return nil }
                if learnedCount - trail.count >= maxLearned {
                    reduceLearned()
                    maxLearned += maxLearned / 10
                }
                var next: Lit?
                while decisionLevel < assumptions.count {
                    let a = assumptions[decisionLevel]
                    let v = value(a)
                    if v == 1 {
                        trailLim.append(trail.count)      // dummy level
                    } else if v == -1 {
                        return .unsat
                    } else {
                        next = a
                        break
                    }
                }
                if next == nil {
                    decisions += 1
                    next = pickBranch()
                    if next == nil { return .sat }
                }
                trailLim.append(trail.count)
                enqueue(next!, reason: -1)
            }
        }
    }

    /// Value of variable `v` in the last satisfying assignment.
    public func modelValue(_ v: Int32) -> Bool { Int(v) < model.count ? model[Int(v)] : false }
    public func modelValue(lit l: Lit) -> Bool { modelValue(Self.vr(l)) != ((l & 1) == 1) }
}
