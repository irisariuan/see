import SeeCore
import SeeLoaders

/// Java-like pseudocode for one Dalvik method. Registers are named `this`, `p0…` (parameters)
/// and `vN`; a value defined and used once inside a basic block (and not live afterwards) is
/// folded into the expression that uses it, keeping evaluation order, so `const-string`,
/// `sget-object`, invoke + `move-result` chains read as one statement. Control flow is
/// structured by ManagedStructurer.
struct DalvikPseudocode {
    let meta: ManagedMetadata
    let method: ManagedMetadata.Method
    let dex: DexFile
    let code: DexFile.Code
    let base: Address

    fileprivate enum Exit {
        case fall
        case exit
        case goto(Int)
        case cond(SCond, Int, at: Address)
        case switchTable([CodeToken], [(key: Int, target: Int)], at: Address)
    }

    func run() -> (lines: [CodeLine], warnings: [String]) {
        var w = LineWriter()
        var warnings: [String] = []
        let owner = meta.classes[method.classIndex].name
        let (paramDescs, retDesc) = JavaDescriptor.split(method: method.descriptor)
        let names = registerNames(paramDescs)
        var params: [(type: String, name: String)] = []
        var paramTypes: [Int: String] = [:]
        var reg = code.registers - code.ins
        if !method.isStatic { paramTypes[reg] = "L"; reg += 1 }
        for p in paramDescs {
            params.append((ManagedText.simpleName(JavaDescriptor.typeName(p)), names[reg] ?? "v\(reg)"))
            paramTypes[reg] = p
            reg += JavaDescriptor.isWide(p) ? 2 : 1
        }
        w.header(method: method, owner: owner, returnType: ManagedText.simpleName(JavaDescriptor.typeName(retDesc)), params: params)
        var declared = Set(params.map(\.name))
        for l in code.debugInfo?.locals ?? [] where declared.insert(l.name).inserted {
            let type = ManagedText.simpleName(JavaDescriptor.typeName(l.type ?? "Ljava/lang/Object;"))
            w.line(1, [CodeToken(kind: .type, text: type), CodeToken(kind: .text, text: " "), CodeToken(kind: .variable, text: l.name),
                       CodeToken(kind: .text, text: ";")])
        }

        let all = DalvikBytecode.decode(code.insns)
        let insns = all.filter { $0.payload == nil }
        if all.last.map({ $0.offset + $0.length }) != code.insns.count {
            warnings.append("bytecode could not be fully decoded")
        }
        guard !insns.isEmpty else {
            w.line(0, [CodeToken(kind: .text, text: "}")])
            return (w.lines, warnings)
        }
        var leaders = Set<Int>([0])
        for t in code.tries {
            leaders.insert(t.start); leaders.insert(t.start + t.count)
            for h in t.handlers { leaders.insert(h.address) }
        }
        var switches: [Int: [(key: Int, target: Int)]] = [:]
        for i in insns {
            if i.opcode == 0x2b || i.opcode == 0x2c, let t = i.target, let p = DalvikBytecode.decode(code.insns, at: t), p.payload != nil {
                let cases = p.cases.map { (key: $0.key, target: i.offset + $0.delta) }
                switches[i.offset] = cases
                for c in cases { leaders.insert(c.target) }
                leaders.insert(i.offset + i.length)
            } else if let t = i.target, i.opcode != 0x26 {
                leaders.insert(t)
                leaders.insert(i.offset + i.length)
            }
            if DalvikBytecode.endsFlow(i.opcode) { leaders.insert(i.offset + i.length) }
        }
        let offsets = Set(insns.map(\.offset))
        let starts = leaders.filter { offsets.contains($0) }.sorted()
        var blockIndex: [Int: Int] = [:]
        for (k, s) in starts.enumerated() { blockIndex[s] = k }
        var blockInsns = [[DalvikInstruction]](repeating: [], count: starts.count)
        var cur = -1
        for i in insns {
            if let nb = blockIndex[i.offset] { cur = nb }
            if cur >= 0 { blockInsns[cur].append(i) }
        }
        let n = starts.count

        // Successors (normal and exceptional).
        func normalSucc(_ k: Int) -> [Int] {
            guard let last = blockInsns[k].last else { return [] }
            let fall = k + 1 < n ? [k + 1] : []
            switch last.opcode {
            case 0x0e...0x11, 0x27: return []
            case 0x28...0x2a: return last.target.flatMap { blockIndex[$0] }.map { [$0] } ?? []
            case 0x32...0x3d: return (last.target.flatMap { blockIndex[$0] }.map { [$0] } ?? []) + fall
            case 0x2b, 0x2c: return (switches[last.offset] ?? []).compactMap { blockIndex[$0.target] } + fall
            default: return fall
            }
        }
        var tryBlocks: [(blocks: Set<Int>, handlers: [(type: String?, block: Int)])] = []
        for t in code.tries {
            let covered = Set(starts.indices.filter { starts[$0] >= t.start && starts[$0] < t.start + t.count })
            let hs = t.handlers.compactMap { h in blockIndex[h.address].map { (type: h.type.map(JavaDescriptor.dottedClass), block: $0) } }
            tryBlocks.append((covered, hs))
        }
        let succ = (0..<n).map { k in normalSucc(k) + tryBlocks.filter { $0.blocks.contains(k) }.flatMap { $0.handlers.map(\.block) } }

        // Register liveness.
        var gen = [Set<Int>](repeating: [], count: n), kill = [Set<Int>](repeating: [], count: n)
        for k in 0..<n {
            for i in blockInsns[k] {
                let e = Self.effects(i)
                for u in e.uses where !kill[k].contains(u) { gen[k].insert(u) }
                kill[k].formUnion(e.defs)
            }
        }
        var liveIn = gen
        var liveOut = [Set<Int>](repeating: [], count: n)
        var changed = true
        while changed {
            changed = false
            for k in (0..<n).reversed() {
                var o = Set<Int>()
                for s in succ[k] { o.formUnion(liveIn[s]) }
                let i = gen[k].union(o.subtracting(kill[k]))
                if o != liveOut[k] || i != liveIn[k] { liveOut[k] = o; liveIn[k] = i; changed = true }
            }
        }

        // Blocks.
        var sblocks: [ManagedStructurer.Block] = []
        for k in 0..<n {
            var protected = Set<Int>()
            for t in tryBlocks where t.blocks.contains(k) { for h in t.handlers { protected.formUnion(liveIn[h.block]) } }
            let sim = Sim(owner: self, names: names, paramTypes: paramTypes, insns: blockInsns[k], liveOut: liveOut[k], protected: protected)
            let exit = sim.run(switches: switches)
            let addr = base &+ UInt64(starts[k] * 2)
            let next = k + 1 < n ? k + 1 : nil
            var term: ManagedStructurer.Term
            switch exit {
            case .fall: term = next.map { .jump($0) } ?? .exit
            case .exit: term = .exit
            case .goto(let t): term = blockIndex[t].map { .jump($0) } ?? .exit
            case .cond(let c, let t, let a):
                if let ti = blockIndex[t], let nx = next { term = .cond(c, taken: ti, fall: nx, at: a) } else { term = .exit }
            case .switchTable(let e, let cs, let a):
                let cases = cs.compactMap { c in blockIndex[c.target].map { (key: c.key, target: $0) } }
                term = next.map { .switchOn(e, cases, defaultTarget: $0, at: a) } ?? .exit
            }
            sblocks.append(ManagedStructurer.Block(address: addr, statements: sim.out, term: term))
        }
        let tries = zip(code.tries, tryBlocks).compactMap { t, tb -> ManagedStructurer.Try? in
            guard let entry = blockIndex[t.start] else { return nil }
            return ManagedStructurer.Try(blocks: tb.blocks, entry: entry, handlers: tb.handlers)
        }
        let structurer = ManagedStructurer(blocks: sblocks, tries: tries, isVoid: retDesc == "V")
        structurer.write(into: &w)
        if structurer.gotoCount > 0 { warnings.append("irreducible or unstructured control flow: \(structurer.gotoCount) label(s) kept") }
        w.line(0, [CodeToken(kind: .text, text: "}")])
        return (w.lines, warnings)
    }

    /// Parameters live in the last `ins` registers: `this`, then p0, p1, … (wide ones take two).
    func registerNames(_ params: [String]) -> [Int: String] {
        var names: [Int: String] = [:]
        var reg = code.registers - code.ins
        if !method.isStatic { names[reg] = "this"; reg += 1 }
        let debugNames = code.debugInfo?.parameterNames ?? []
        for (k, p) in params.enumerated() {
            names[reg] = (k < debugNames.count ? debugNames[k] : nil) ?? "p\(k)"
            reg += JavaDescriptor.isWide(p) ? 2 : 1
        }
        return names
    }

    /// Local name of register `n` from debug info at the instruction at `a`; a local whose range
    /// starts just after the instruction (the value it defines) counts too.
    func debugName(register n: Int, at a: Address) -> String? {
        guard let d = code.debugInfo, a >= base else { return nil }
        let pc = Int((a - base) / 2)
        return d.name(register: n, pc: pc) ?? d.locals.first { $0.register == n && $0.start > pc && $0.start <= pc + 5 }?.name
    }

    /// Registers an instruction reads and writes. Wide values are read by their low register;
    /// writes cover both halves.
    static func effects(_ i: DalvikInstruction) -> (uses: [Int], defs: [Int]) {
        let r = i.registers, op = i.opcode
        func w(_ x: Int, _ wide: Bool) -> [Int] { wide ? [x, x + 1] : [x] }
        let name = DalvikBytecode.ops[Int(op)].name
        let wideName = name.contains("-long") || name.contains("-double")
        func need(_ c: Int) -> Bool { r.count >= c }
        switch op {
        case 0x00, 0x0e, 0x28...0x2a: return ([], [])
        case 0x01...0x09 where need(2): return ([r[1]], w(r[0], (0x04...0x06).contains(op)))
        case 0x0a...0x0d where need(1): return ([], w(r[0], op == 0x0b))
        case 0x0f...0x11, 0x1d, 0x1e, 0x26, 0x27, 0x2b, 0x2c, 0x38...0x3d where need(1): return ([r[0]], [])
        case 0x12...0x15, 0x1a...0x1c, 0x22, 0xfe, 0xff where need(1): return ([], [r[0]])
        case 0x16...0x19 where need(1): return ([], [r[0], r[0] + 1])
        case 0x1f where need(1): return ([r[0]], [r[0]])
        case 0x20, 0x21, 0x23 where need(2): return ([r[1]], [r[0]])
        case 0x2d...0x31 where need(3): return ([r[1], r[2]], [r[0]])
        case 0x32...0x37 where need(2): return ([r[0], r[1]], [])
        case 0x44...0x4a where need(3): return ([r[1], r[2]], w(r[0], op == 0x45))
        case 0x4b...0x51 where need(3): return ([r[0], r[1], r[2]], [])
        case 0x52...0x58 where need(2): return ([r[1]], w(r[0], op == 0x53))
        case 0x59...0x5f where need(2): return ([r[0], r[1]], [])
        case 0x60...0x66 where need(1): return ([], w(r[0], op == 0x61))
        case 0x67...0x6d where need(1): return ([r[0]], [])
        case 0x7b...0x8f where need(2):
            let wideDst = name.contains("-to-") ? (name.hasSuffix("to-long") || name.hasSuffix("to-double")) : wideName
            return ([r[1]], w(r[0], wideDst))
        case 0x90...0xaf where need(3): return ([r[1], r[2]], w(r[0], wideName))
        case 0xb0...0xcf where need(2): return ([r[0], r[1]], w(r[0], wideName))
        case 0xd0...0xe2 where need(2): return ([r[1]], [r[0]])
        default: return (r, [])
        }
    }

    /// One basic block: register values folded into expressions.
    fileprivate final class Sim {
        let owner: DalvikPseudocode
        let names: [Int: String]
        let paramTypes: [Int: String]
        let insns: [DalvikInstruction]
        let liveOut: Set<Int>
        /// Registers an exception handler covering this block reads: never folded.
        let protected: Set<Int>
        var out: [[CodeToken]] = []

        /// A deferred register value. kind: 0 pure, 1 reads memory, 2 has side effects; lo…hi
        /// orders the memory reads / side effects it contains.
        struct Pend {
            var expr: MExpr
            var kind: Int
            var lo: Int
            var hi: Int
            var reads: Set<Int>
        }
        var pend: [Int: Pend] = [:]
        /// invoke / filled-new-array result waiting for move-result.
        var result: Pend?
        var alloc: [Int: (type: String, at: Address)] = [:]
        var clock = 0
        var k = 0
        var refRegs = Set<Int>(), boolRegs = Set<Int>()

        init(owner: DalvikPseudocode, names: [Int: String], paramTypes: [Int: String], insns: [DalvikInstruction], liveOut: Set<Int>, protected: Set<Int>) {
            self.owner = owner; self.names = names; self.paramTypes = paramTypes
            self.insns = insns; self.liveOut = liveOut; self.protected = protected
        }

        func tok(_ kind: CodeTokenKind, _ text: String, _ a: Address, target: Address? = nil) -> CodeToken {
            CodeToken(kind: kind, text: text, address: a, target: target)
        }

        func regToken(_ n: Int, _ a: Address) -> CodeToken {
            if names[n] == nil, let local = owner.debugName(register: n, at: a) { return tok(.variable, local, a) }
            let name = names[n] ?? "v\(n)"
            return tok(name == "this" ? .keyword : (names[n] != nil ? .parameter : .variable), name, a)
        }

        func atom(_ n: Int, _ a: Address) -> MExpr {
            var e = MExpr(tokens: [regToken(n, a)], prec: 16)
            let p = paramTypes[n]
            e.isRef = refRegs.contains(n) || (p.map { $0.hasPrefix("L") || $0.hasPrefix("[") } ?? false)
            e.isBool = boolRegs.contains(n) || p == "Z"
            return e
        }

        // MARK: Folding machinery

        /// Uses of `r` after instruction `from` before it is redefined; nil when it stays live
        /// out of the block (or a handler reads it).
        func uses(of r: Int, after from: Int) -> Int? {
            if protected.contains(r) { return nil }
            var count = 0
            for j in (from + 1)..<max(insns.count, from + 1) {
                let e = DalvikPseudocode.effects(insns[j])
                count += e.uses.filter { $0 == r }.count
                if e.defs.contains(r) { return count }
            }
            return liveOut.contains(r) ? nil : count
        }

        func materialize(_ r: Int) {
            guard let p = pend.removeValue(forKey: r) else { return }
            let a = p.expr.tokens.first?.address ?? owner.base
            out.append(MExpr.assignment([regToken(r, a)], p.expr, at: a))
            if p.expr.isRef { refRegs.insert(r) } else { refRegs.remove(r) }
            if p.expr.isBool { boolRegs.insert(r) } else { boolRegs.remove(r) }
        }

        /// Writes out every pending memory read / side effect, in order.
        func materializeOrdered() {
            for (r, _) in pend.filter({ $0.value.kind > 0 }).sorted(by: { $0.value.lo < $1.value.lo }) { materialize(r) }
        }

        /// Before `regs` are overwritten: write out pending values that read them.
        func invalidate(readersOf regs: [Int], except keep: [Int]) {
            let readers = pend.filter { !keep.contains($0.key) && !$0.value.reads.isDisjoint(with: regs) }
            if readers.contains(where: { $0.value.kind > 0 }) { materializeOrdered() }
            for r in readers.keys where pend[r] != nil { materialize(r) }
            for r in regs where pend[r] != nil && !keep.contains(r) { materialize(r) }
        }

        struct Operands {
            var exprs: [MExpr]
            var kind = 0
            var lo: Int?
            var hi: Int?
            var reads = Set<Int>()
        }

        /// Takes the values of `regs` (in evaluation order), folding pending ones in when that
        /// keeps memory reads and side effects in order. `statement` when the result is printed
        /// now (everything still pending runs later), `sideEffect` when that statement has one.
        func operands(_ regs: [Int], at a: Address, statement: Bool, sideEffect: Bool) -> Operands {
            for r in regs where alloc[r] != nil {
                let al = alloc.removeValue(forKey: r)!
                out.append([regToken(r, al.at), tok(.text, " = ", al.at), tok(.keyword, "new", al.at), tok(.text, " ", al.at), tok(.type, al.type, al.at), tok(.text, ";", al.at)])
            }
            var seen = Set<Int>()
            let consumed = regs.filter { pend[$0] != nil && seen.insert($0).inserted }
            let ordered = consumed.compactMap { pend[$0] }.filter { $0.kind > 0 }
            var ok = zip(ordered, ordered.dropFirst()).allSatisfy { $0.hi < $1.lo }
            if statement {
                let limit = sideEffect ? Int.max : (ordered.map(\.hi).max() ?? -1)
                let c = Set(consumed)
                if pend.contains(where: { !c.contains($0.key) && $0.value.kind > 0 && $0.value.lo < limit }) { ok = false }
            }
            if !ok { materializeOrdered() }
            var o = Operands(exprs: [])
            for r in regs {
                if let p = pend.removeValue(forKey: r) {
                    if p.kind > 0 { o.lo = min(o.lo ?? p.lo, p.lo); o.hi = max(o.hi ?? p.hi, p.hi) }
                    o.kind = max(o.kind, p.kind)
                    o.reads.formUnion(p.reads)
                    o.exprs.append(p.expr)
                } else {
                    o.reads.insert(r)
                    o.exprs.append(atom(r, a))
                }
            }
            return o
        }

        /// `dst = build(operands)`: folded when used once later in the block, else printed.
        func def(_ dst: Int, wide: Bool = false, uses regs: [Int], kind own: Int = 0, at a: Address,
                          base: Pend? = nil, _ build: ([MExpr]) -> MExpr) {
            let count = uses(of: dst, after: k)
            // A register named by debug info is a source variable: kept as an assignment.
            let fold = count == 1 && owner.debugName(register: dst, at: a) == nil
            invalidate(readersOf: wide ? [dst, dst + 1] : [dst], except: regs)
            var o = operands(regs, at: a, statement: !fold, sideEffect: own == 2)
            if let b = base {
                o.kind = max(o.kind, b.kind)
                if b.kind > 0 { o.lo = min(o.lo ?? b.lo, b.lo); o.hi = max(o.hi ?? b.hi, b.hi) }
                o.reads.formUnion(b.reads)
            }
            let e = build(o.exprs)
            var kind = max(o.kind, own)
            var lo = o.lo, hi = o.hi
            if own > 0 { lo = min(lo ?? clock, clock); hi = max(hi ?? clock, clock); clock += 1 }
            if kind > 0, lo == nil { lo = clock; hi = clock; clock += 1 }
            if e.sideEffect { kind = max(kind, 2) }
            if fold {
                pend[dst] = Pend(expr: e, kind: kind, lo: lo ?? 0, hi: hi ?? 0, reads: o.reads)
            } else if count == 0, kind == 2 {
                // Result never used: just the call.
                out.append(e.tokens + [tok(.text, ";", a)])
            } else {
                out.append(MExpr.assignment([regToken(dst, a)], e, at: a))
                if e.isRef { refRegs.insert(dst) } else { refRegs.remove(dst) }
                if e.isBool { boolRegs.insert(dst) } else { boolRegs.remove(dst) }
            }
        }

        /// A printed statement over `regs` (evaluation order).
        func statement(_ regs: [Int], at a: Address, sideEffect: Bool = true, _ build: ([MExpr]) -> [CodeToken]) {
            let o = operands(regs, at: a, statement: true, sideEffect: sideEffect)
            out.append(build(o.exprs) + [tok(.text, ";", a)])
            clock += 1
        }

        func flushResult() {
            guard let r = result else { return }
            result = nil
            materializeOrdered()
            out.append(r.expr.tokens + [tok(.text, ";", r.expr.tokens.first?.address ?? owner.base)])
        }

        // MARK: Instructions

        func typeName(_ index: Int) -> String {
            index < owner.dex.types.count ? ManagedText.simpleName(JavaDescriptor.typeName(owner.dex.types[index])) : "type@\(index)"
        }

        func field(_ index: Int, receiver: MExpr?, _ a: Address) -> MExpr {
            guard index < owner.dex.fields.count else { return .atom(.error, "field@\(index)", at: a) }
            let f = owner.dex.fields[index]
            let target = owner.meta.fieldAddress(owner: f.owner, name: f.name)
            let lhs = receiver.map { $0.wrapped(16, at: a) } ?? [tok(.type, ManagedText.simpleName(JavaDescriptor.dottedClass(f.owner)), a)]
            var e = MExpr(tokens: lhs + [tok(.text, ".", a), tok(.global, f.name, a, target: target)], prec: 16)
            e.isBool = f.type == "Z"
            e.isRef = f.type.hasPrefix("L") || f.type.hasPrefix("[")
            return e
        }

        static let binop: [String: (String, Int)] = ["add": ("+", 12), "sub": ("-", 12), "mul": ("*", 13), "div": ("/", 13), "rem": ("%", 13),
                                                      "and": ("&", 8), "or": ("|", 6), "xor": ("^", 7), "shl": ("<<", 11), "shr": (">>", 11), "ushr": (">>>", 11)]

        func run(switches: [Int: [(key: Int, target: Int)]]) -> Exit {
            var exit = Exit.fall
            k = 0
            while k < insns.count {
                if let e = step(insns[k], switchCases: switches[insns[k].offset]) { exit = e }
                k += 1
            }
            flushResult()
            // Values the block still holds (not expected: folding needs the use in this block).
            for (r, _) in pend.sorted(by: { $0.value.lo < $1.value.lo }) where pend[r]!.kind == 2 { materialize(r) }
            for (r, al) in alloc {
                out.append([regToken(r, al.at), tok(.text, " = ", al.at), tok(.keyword, "new", al.at), tok(.text, " ", al.at), tok(.type, al.type, al.at), tok(.text, ";", al.at)])
            }
            return exit
        }

        func step(_ i: DalvikInstruction, switchCases: [(key: Int, target: Int)]?) -> Exit? {
            let a = owner.base &+ UInt64(i.offset * 2)
            let op = i.opcode
            let regs = i.registers
            if !(0x0a...0x0c).contains(op) { flushResult() }
            func lit(_ s: String) -> MExpr { .atom(.constant, s, at: a) }
            let name = DalvikBytecode.ops[Int(op)].name
            switch op {
            case 0x00: break
            case 0x01...0x09:
                def(regs[0], wide: (0x04...0x06).contains(op), uses: [regs[1]], at: a) { $0[0] }
            case 0x0a...0x0c:
                if let r = result {
                    result = nil
                    def(regs[0], wide: op == 0x0b, uses: [], at: a, base: r) { _ in r.expr }
                } else {
                    def(regs[0], wide: op == 0x0b, uses: [], at: a) { _ in .atom(.variable, "result", at: a) }
                }
            case 0x0d:
                invalidate(readersOf: [regs[0]], except: [])
                out.append([regToken(regs[0], a), tok(.text, " = ", a), tok(.variable, "ex", a), tok(.text, ";", a)])
                refRegs.insert(regs[0])
            case 0x0e:
                statement([], at: a, sideEffect: false) { _ in [tok(.keyword, "return", a)] }
                return .exit
            case 0x0f...0x11:
                statement([regs[0]], at: a, sideEffect: false) { [tok(.keyword, "return", a), tok(.text, " ", a)] + $0[0].tokens }
                return .exit
            case 0x12...0x19:
                let wide = op >= 0x16
                def(regs[0], wide: wide, uses: [], at: a) { _ in lit("\(i.literal)\(wide ? "L" : "")") }
            case 0x1a, 0x1b:
                let s = i.index < owner.dex.strings.count ? owner.dex.strings[i.index] : ""
                def(regs[0], uses: [], at: a) { _ in
                    var e = MExpr.atom(.constant, JVMBytecode.quoted(s), at: a, target: owner.meta.stringAddress(s))
                    e.isRef = true
                    return e
                }
            case 0x1c:
                def(regs[0], uses: [], at: a) { _ in
                    var e = MExpr(tokens: [tok(.type, typeName(i.index), a), tok(.text, ".class", a)], prec: 16)
                    e.isRef = true
                    return e
                }
            case 0x1d, 0x1e:
                statement([regs[0]], at: a) { [tok(.keyword, op == 0x1d ? "monitor_enter" : "monitor_exit", a), tok(.text, "(", a)] + $0[0].tokens + [tok(.text, ")", a)] }
            case 0x1f:
                def(regs[0], uses: [regs[0]], at: a) { var e = MExpr.cast(typeName(i.index), $0[0], at: a); e.isRef = true; return e }
            case 0x20:
                def(regs[0], uses: [regs[1]], at: a) {
                    var e = MExpr(tokens: $0[0].wrapped(10, at: a) + [tok(.keyword, " instanceof ", a), tok(.type, typeName(i.index), a)], prec: 10)
                    e.isBool = true
                    return e
                }
            case 0x21:
                def(regs[0], uses: [regs[1]], at: a) { MExpr(tokens: $0[0].wrapped(16, at: a) + [tok(.text, ".", a), tok(.field, "length", a)], prec: 16) }
            case 0x22:
                invalidate(readersOf: [regs[0]], except: [])
                alloc[regs[0]] = (typeName(i.index), a)
            case 0x23:
                let t = typeName(i.index)
                let elem = t.hasSuffix("[]") ? String(t.dropLast(2)) : t
                def(regs[0], uses: [regs[1]], kind: 2, at: a) {
                    var e = MExpr(tokens: [tok(.keyword, "new", a), tok(.text, " ", a), tok(.type, elem, a), tok(.text, "[", a)] + $0[0].tokens + [tok(.text, "]", a)], prec: 16)
                    e.isRef = true
                    return e
                }
            case 0x24, 0x25:
                let o = operands(regs, at: a, statement: false, sideEffect: false)
                var t = [tok(.keyword, "new", a), tok(.text, " ", a), tok(.type, typeName(i.index), a), tok(.text, " {", a)]
                for (n, x) in o.exprs.enumerated() { if n > 0 { t.append(tok(.text, ", ", a)) }; t += x.tokens }
                var e = MExpr(tokens: t + [tok(.text, "}", a)], prec: 16)
                e.isRef = true
                e.sideEffect = true
                result = Pend(expr: e, kind: 2, lo: min(o.lo ?? clock, clock), hi: clock, reads: o.reads)
                clock += 1
            case 0x26:
                let count = i.target.flatMap { DalvikBytecode.decode(owner.code.insns, at: $0) }?.index ?? 0
                statement([regs[0]], at: a) {
                    [tok(.function, "fill_array", a), tok(.text, "(", a)] + $0[0].tokens + [tok(.text, ", ", a), tok(.comment, "/* \(count) elements */", a), tok(.text, ")", a)]
                }
            case 0x27:
                statement([regs[0]], at: a) { [tok(.keyword, "throw", a), tok(.text, " ", a)] + $0[0].tokens }
                return .exit
            case 0x28...0x2a:
                return i.target.map { .goto($0) } ?? .exit
            case 0x2b, 0x2c:
                let o = operands([regs[0]], at: a, statement: true, sideEffect: false)
                return .switchTable(o.exprs[0].tokens, switchCases ?? [], at: a)
            case 0x2d...0x31:
                def(regs[0], uses: [regs[1], regs[2]], at: a) {
                    var e = MExpr.call(receiver: nil, owner: nil, name: op == 0x31 ? "Long.compare" : "compare", target: nil, args: [$0[0], $0[1]], at: a, wide: false)
                    e.sideEffect = $0[0].sideEffect || $0[1].sideEffect
                    e.cmp = ($0[0], $0[1])
                    return e
                }
            case 0x32...0x37:
                let rel = ["==", "!=", "<", ">=", ">", "<="][Int(op - 0x32)]
                let o = operands([regs[0], regs[1]], at: a, statement: true, sideEffect: false)
                return .cond(.cmp(o.exprs[0], rel, o.exprs[1]), i.target!, at: a)
            case 0x38...0x3d:
                let rel = ["==", "!=", "<", ">=", ">", "<="][Int(op - 0x38)]
                let o = operands([regs[0]], at: a, statement: true, sideEffect: false)
                let v = o.exprs[0]
                if let (x, y) = v.cmp { return .cond(.cmp(x, rel, y), i.target!, at: a) }
                return .cond(.compare(v, rel, lit("0")), i.target!, at: a)
            case 0x44...0x4a:
                def(regs[0], wide: op == 0x45, uses: [regs[1], regs[2]], kind: 1, at: a) {
                    var e = MExpr(tokens: $0[0].wrapped(16, at: a) + [tok(.text, "[", a)] + $0[1].tokens + [tok(.text, "]", a)], prec: 16)
                    e.isRef = op == 0x46
                    e.isBool = op == 0x47
                    return e
                }
            case 0x4b...0x51:
                statement([regs[1], regs[2], regs[0]], at: a) { $0[0].wrapped(16, at: a) + [tok(.text, "[", a)] + $0[1].tokens + [tok(.text, "] = ", a)] + $0[2].tokens }
            case 0x52...0x58:
                def(regs[0], wide: op == 0x53, uses: [regs[1]], kind: 1, at: a) { field(i.index, receiver: $0[0], a) }
            case 0x59...0x5f:
                statement([regs[1], regs[0]], at: a) { field(i.index, receiver: $0[0], a).tokens + [tok(.text, " = ", a)] + $0[1].tokens }
            case 0x60...0x66:
                def(regs[0], wide: op == 0x61, uses: [], kind: 1, at: a) { _ in field(i.index, receiver: nil, a) }
            case 0x67...0x6d:
                statement([regs[0]], at: a) { field(i.index, receiver: nil, a).tokens + [tok(.text, " = ", a)] + $0[0].tokens }
            case 0x6e...0x72, 0x74...0x78:
                invoke(i, at: a)
            case 0x7b...0x8f:
                let wideDst = name.contains("-to-") ? (name.hasSuffix("to-long") || name.hasSuffix("to-double")) : (name.contains("long") || name.contains("double"))
                def(regs[0], wide: wideDst, uses: [regs[1]], at: a) { x in
                    if name.hasPrefix("neg") { return .unary("-", x[0], at: a, wide: wideDst) }
                    if name.hasPrefix("not") { return .unary("~", x[0], at: a, wide: wideDst) }
                    return .cast(String(name.split(separator: "-").last ?? ""), x[0], at: a, wide: wideDst)
                }
            case 0x90...0xaf:
                let (sym, prec) = Self.binop[String(name.split(separator: "-").first ?? "")] ?? ("?", 12)
                let wide = name.contains("-long") || name.contains("-double")
                def(regs[0], wide: wide, uses: [regs[1], regs[2]], at: a) { .binary($0[0], sym, $0[1], prec: prec, at: a, wide: wide) }
            case 0xb0...0xcf:
                let (sym, prec) = Self.binop[String(name.split(separator: "-").first ?? "")] ?? ("?", 12)
                let wide = name.contains("-long") || name.contains("-double")
                def(regs[0], wide: wide, uses: [regs[0], regs[1]], at: a) { .binary($0[0], sym, $0[1], prec: prec, at: a, wide: wide) }
            case 0xd0...0xe2:
                if name.hasPrefix("rsub") {
                    def(regs[0], uses: [regs[1]], at: a) { .binary(lit(String(i.literal)), "-", $0[0], prec: 12, at: a) }
                } else {
                    var (sym, prec) = Self.binop[String(name.split(separator: "-").first ?? "")] ?? ("?", 12)
                    var value = i.literal
                    if sym == "+", value < 0 { sym = "-"; value = -value }
                    let (s, v) = (sym, value)
                    if s == "-" { prec = 12 }
                    def(regs[0], uses: [regs[1]], at: a) { .binary($0[0], s, lit(String(v)), prec: prec, at: a) }
                }
            default:
                statement(regs, at: a) { _ in [tok(.comment, "/* \(DalvikBytecode.text(i, in: owner.dex)) */", a)] }
            }
            return nil
        }

        func invoke(_ i: DalvikInstruction, at a: Address) {
            let dex = owner.dex
            guard i.index < dex.methods.count else { statement(i.registers, at: a) { _ in [tok(.error, "/* method@\(i.index) */", a)] }; return }
            let m = dex.methods[i.index]
            let desc = dex.methodDescriptor(i.index)
            let (ps, ret) = JavaDescriptor.split(method: desc)
            let target = owner.meta.methodTarget(owner: m.owner, name: m.name, descriptor: desc)
            let isStatic = i.opcode == 0x71 || i.opcode == 0x77
            var regs = i.registers
            let receiver = isStatic ? nil : (regs.isEmpty ? nil : regs.removeFirst())
            var args: [Int] = []
            for p in ps {
                guard !regs.isEmpty else { break }
                args.append(regs.removeFirst())
                if JavaDescriptor.isWide(p), !regs.isEmpty { regs.removeFirst() }
            }
            let ownerName = ManagedText.simpleName(JavaDescriptor.dottedClass(m.owner))
            if m.name == "<init>", let recv = receiver {
                if let al = alloc.removeValue(forKey: recv) {
                    // new-instance vX + invoke-direct {vX, …} <init> → vX = new T(…)
                    def(recv, uses: args, kind: 2, at: a) {
                        var e = MExpr(tokens: [tok(.keyword, "new", a), tok(.text, " ", a), tok(.function, al.type, a, target: target)] + MExpr.argumentList($0, at: a), prec: 16)
                        e.sideEffect = true
                        e.isRef = true
                        return e
                    }
                } else {
                    let isThis = names[recv] == "this"
                    let thisType = dex.classes.first { JavaDescriptor.dottedClass($0.type) == owner.meta.classes[owner.method.classIndex].name }?.type
                    let kw = m.owner == thisType ? "this" : "super"
                    statement([recv] + args, at: a) { x in
                        (isThis ? [tok(.keyword, kw, a, target: target)] : x[0].wrapped(16, at: a) + [tok(.text, ".<init>", a)]) + MExpr.argumentList(Array(x.dropFirst()), at: a)
                    }
                }
                return
            }
            let isSuper = i.opcode == 0x6f || i.opcode == 0x75
            func build(_ x: [MExpr]) -> MExpr {
                var t: [CodeToken] = []
                var argExprs = x
                if receiver != nil {
                    let r = argExprs.removeFirst()
                    t += isSuper ? [tok(.keyword, "super", a), tok(.text, ".", a)] : r.wrapped(16, at: a) + [tok(.text, ".", a)]
                } else {
                    t += [tok(.type, ownerName, a), tok(.text, ".", a)]
                }
                t.append(tok(.function, m.name, a, target: target))
                t += MExpr.argumentList(argExprs, at: a)
                var e = MExpr(tokens: t, prec: 16, wide: JavaDescriptor.isWide(ret))
                e.sideEffect = true
                e.isBool = ret == "Z"
                e.isRef = ret.hasPrefix("L") || ret.hasPrefix("[")
                return e
            }
            let operandRegs = (receiver.map { [$0] } ?? []) + args
            if ret == "V" {
                statement(operandRegs, at: a) { build($0).tokens }
                return
            }
            // Printed now unless a move-result takes it and that value folds.
            var printed = true
            if k + 1 < insns.count, (0x0a...0x0c).contains(insns[k + 1].opcode), let dst = insns[k + 1].registers.first {
                printed = uses(of: dst, after: k + 1) != 1
            }
            let o = operands(operandRegs, at: a, statement: printed, sideEffect: true)
            let e = build(o.exprs)
            result = Pend(expr: e, kind: 2, lo: min(o.lo ?? clock, clock), hi: clock, reads: o.reads)
            clock += 1
        }
    }
}
