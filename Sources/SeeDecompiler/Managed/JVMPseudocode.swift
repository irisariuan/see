import SeeCore
import SeeLoaders

/// Java-like pseudocode for one JVM method: the operand stack is turned into expressions within
/// each basic block (values left on the stack at a block end become `sN` variables); control
/// flow is structured by ManagedStructurer (if/else, loops, switch, try/catch/finally).
struct JVMPseudocode {
    let meta: ManagedMetadata
    let method: ManagedMetadata.Method
    let cf: JavaClassFile
    let code: JavaClassFile.Code
    let base: Address

    fileprivate enum Terminator {
        case none
        case goto(Int)
        case cond(SCond, Int, at: Address)
        case switchTable([CodeToken], [(key: Int, target: Int)], defaultTarget: Int, at: Address, labels: [Int: String])
    }

    fileprivate struct Block {
        var start: Int
        var end: Int
        var statements: [[CodeToken]] = []
        var terminator: Terminator = .none
        /// Ends in return / throw / ret (no fall-through).
        var exits = false
        var entry: [Bool]? // stack slots at entry (wide flags), nil = not reached yet
        var handlerOf: String?
    }

    func run() -> (lines: [CodeLine], warnings: [String]) {
        var w = LineWriter()
        var warnings: [String] = []
        let owner = meta.classes[method.classIndex].name
        let (paramDescs, retDesc) = JavaDescriptor.split(method: method.descriptor)
        // Parameter slots and names.
        var slot = method.isStatic ? 0 : 1
        var params: [(type: String, name: String)] = []
        // Generic Signature attribute; javac omits synthetic outer/captured parameters from it,
        // so it is used only when its parameter count matches the descriptor.
        let generic = classMember?.signature.map { JavaSignature.method($0, inner: { typeText($0) }) }
        let useGeneric = generic.map { $0.params.count == paramDescs.count } ?? false
        for (k, p) in paramDescs.enumerated() {
            let type = useGeneric ? generic!.params[k] : descriptorText(p)
            params.append((type, localName(slot, pc: 0) ?? "p\(k)"))
            slot += JavaDescriptor.isWide(p) ? 2 : 1
        }
        var ret = useGeneric ? generic!.ret : descriptorText(retDesc)
        if useGeneric, !generic!.typeParams.isEmpty { ret = generic!.typeParams + " " + ret }
        w.header(method: method, owner: owner, returnType: ret, params: params)
        for d in localDeclarations(firstLocalSlot: slot) { w.line(1, d) }

        let insns = JVMBytecode.decode(code.bytes)
        if insns.last.map({ $0.offset + $0.length }) != code.bytes.count {
            warnings.append("bytecode could not be fully decoded")
        }
        guard !insns.isEmpty else {
            w.line(0, [CodeToken(kind: .text, text: "}")])
            return (w.lines, warnings)
        }
        var at: [Int: Int] = [:]
        for (k, i) in insns.enumerated() { at[i.offset] = k }

        // Leaders.
        var leaders = Set<Int>([0])
        for h in code.handlers { leaders.insert(h.handlerPC); leaders.insert(h.startPC); leaders.insert(h.endPC) }
        for i in insns {
            if let t = i.target { leaders.insert(t) }
            if let d = i.switchDefault { leaders.insert(d) }
            for c in i.switchCases { leaders.insert(c.target) }
            if i.target != nil || i.switchDefault != nil || JVMBytecode.endsFlow(i.opcode) { leaders.insert(i.offset + i.length) }
        }
        let starts = leaders.filter { at[$0] != nil }.sorted()
        var blocks: [Block] = []
        var blockAt: [Int: Int] = [:]
        for (k, s) in starts.enumerated() {
            blockAt[s] = k
            blocks.append(Block(start: s, end: k + 1 < starts.count ? starts[k + 1] : code.bytes.count))
        }
        for h in code.handlers {
            if let b = blockAt[h.handlerPC] {
                blocks[b].entry = [false]
                blocks[b].handlerOf = h.catchType.map(JavaDescriptor.dottedClass) ?? "any"
            }
        }
        blocks[0].entry = []

        // Process reachable blocks (worklist), then any left over with an empty stack.
        var work = [0] + blocks.indices.filter { blocks[$0].handlerOf != nil }
        var done = Set<Int>()
        var temps = 0
        func process(_ b: Int) {
            guard done.insert(b).inserted else { return }
            let entry = blocks[b].entry ?? []
            var st = Sim(owner: self, temps: temps)
            if blocks[b].handlerOf != nil {
                st.stack = [MExpr.atom(.variable, "ex", at: base &+ UInt64(blocks[b].start))]
            } else {
                st.stack = entry.enumerated().map { MExpr.atom(.variable, "s\($0.offset)", at: base &+ UInt64(blocks[b].start), wide: $0.element) }
            }
            var k = at[blocks[b].start]!
            var succ: [Int] = []
            var fallsThrough = true
            while k < insns.count, insns[k].offset < blocks[b].end {
                let i = insns[k]
                let isLast = k + 1 >= insns.count || insns[k + 1].offset >= blocks[b].end
                let term = st.step(i)
                if isLast || term != nil {
                    // Values still on the stack flow into the successors as sN.
                    let spill = st.spillAll(at: base &+ UInt64(i.offset))
                    if let term {
                        blocks[b].terminator = term.0
                        succ += term.1
                        fallsThrough = term.2
                        if case .none = term.0, !term.2 { blocks[b].exits = true }
                    }
                    blocks[b].statements = st.out + spill.statements
                    for s in succ + (fallsThrough ? [i.offset + i.length] : []) {
                        if let nb = blockAt[s], blocks[nb].entry == nil, blocks[nb].handlerOf == nil {
                            blocks[nb].entry = spill.shape
                            work.append(nb)
                        }
                    }
                    break
                }
                k += 1
            }
            temps = st.temps
        }
        while let b = work.popLast() { process(b) }
        for b in blocks.indices where !done.contains(b) {
            if blocks[b].entry == nil { blocks[b].entry = [] }
            process(b)
            while let x = work.popLast() { process(x) }
        }

        // Structure.
        func index(_ pc: Int) -> Int? { blockAt[pc] }
        var sblocks: [ManagedStructurer.Block] = []
        var caseLabels: [Address: [Int: String]] = [:]
        for (k, bl) in blocks.enumerated() {
            let next = k + 1 < blocks.count ? k + 1 : nil
            var term: ManagedStructurer.Term
            switch bl.terminator {
            case .none: term = bl.exits ? .exit : (next.map { .jump($0) } ?? .exit)
            case .goto(let t): term = index(t).map { .jump($0) } ?? .exit
            case .cond(let c, let t, let a):
                if let ti = index(t), let n = next { term = .cond(c, taken: ti, fall: n, at: a) } else { term = .exit }
            case .switchTable(let e, let cs, let d, let a, let labels):
                if !labels.isEmpty { caseLabels[a] = labels }
                let cases = cs.compactMap { c in index(c.target).map { (key: c.key, target: $0) } }
                term = index(d).map { .switchOn(e, cases, defaultTarget: $0, at: a) } ?? .exit
            }
            sblocks.append(ManagedStructurer.Block(address: base &+ UInt64(bl.start), statements: bl.statements, term: term))
        }
        var tries: [ManagedStructurer.Try] = []
        for h in code.handlers {
            guard let entry = index(h.startPC), let hb = index(h.handlerPC) else { continue }
            let covered = Set(blocks.indices.filter { blocks[$0].start >= h.startPC && blocks[$0].start < h.endPC })
            tries.append(ManagedStructurer.Try(blocks: covered, entry: entry, handlers: [(h.catchType.map(JavaDescriptor.dottedClass), hb)]))
        }
        let structurer = ManagedStructurer(blocks: sblocks, tries: tries, isVoid: retDesc == "V")
        structurer.caseLabels = caseLabels
        structurer.write(into: &w)
        if structurer.gotoCount > 0 { warnings.append("irreducible or unstructured control flow: \(structurer.gotoCount) label(s) kept") }
        w.line(0, [CodeToken(kind: .text, text: "}")])
        return (w.lines, warnings)
    }

    /// Name of local `index` at `pc` from the LocalVariableTable.
    func localName(_ index: Int, pc: Int) -> String? {
        code.locals.first { $0.index == index && pc >= $0.startPC && pc <= $0.startPC + $0.length }?.name
            ?? code.locals.first { $0.index == index }?.name
    }

    func localDescriptor(_ index: Int, pc: Int) -> String? {
        code.locals.first { $0.index == index && pc >= $0.startPC && pc <= $0.startPC + $0.length }?.descriptor
    }

    func local(_ index: Int, pc: Int) -> String {
        if index == 0, !method.isStatic { return "this" }
        if let n = localName(index, pc: pc) { return n }
        // Parameters without debug info: p0, p1, … by declaration order.
        var slot = method.isStatic ? 0 : 1
        for (k, p) in JavaDescriptor.split(method: method.descriptor).params.enumerated() {
            if slot == index { return "p\(k)" }
            slot += JavaDescriptor.isWide(p) ? 2 : 1
        }
        return "local\(index)"
    }

    // MARK: Stack simulation

    fileprivate struct Sim {
        let owner: JVMPseudocode
        var stack: [MExpr] = []
        var out: [[CodeToken]] = []
        var temps: Int
        var nextAlloc = 0

        init(owner: JVMPseudocode, temps: Int) { self.owner = owner; self.temps = temps }

        mutating func pop() -> MExpr { stack.popLast() ?? .atom(.error, "<stack?>", at: nil) }
        mutating func push(_ e: MExpr) { stack.append(e) }

        func tok(_ kind: CodeTokenKind, _ text: String, _ a: Address, target: Address? = nil) -> CodeToken {
            CodeToken(kind: kind, text: text, address: a, target: target)
        }

        mutating func statement(_ t: [CodeToken], at a: Address) {
            out.append(t + [tok(.text, ";", a)])
        }

        mutating func assign(_ lhs: [CodeToken], _ rhs: MExpr, at a: Address, op: String = "=") {
            statement(lhs + [tok(.text, " \(op) ", a)] + rhs.tokens, at: a)
        }

        /// Keep evaluation order: values with side effects (or that read `local`) are stored to
        /// temporaries before a statement that could change what they compute.
        mutating func protect(local: String? = nil, at a: Address) {
            for k in stack.indices {
                let e = stack[k]
                guard e.uninit == nil else { continue }
                let reads = local.map { n in e.tokens.contains { $0.kind == .variable && $0.text == n } } ?? false
                if e.sideEffect || reads {
                    temps += 1
                    let name = "t\(temps)"
                    assign([tok(.variable, name, a)], e, at: a)
                    stack[k] = .atom(.variable, name, at: a, wide: e.wide)
                }
            }
        }

        /// Store every stack value into sN (block exits). Returns the stack shape.
        mutating func spillAll(at a: Address) -> (statements: [[CodeToken]], shape: [Bool]) {
            var stmts: [[CodeToken]] = []
            for (k, e) in stack.enumerated() {
                let name = "s\(k)"
                if e.tokens.count == 1, e.tokens[0].text == name { continue }
                stmts.append([tok(.variable, name, a), tok(.text, " = ", a)] + e.tokens + [tok(.text, ";", a)])
            }
            let shape = stack.map(\.wide)
            stack.removeAll()
            return (stmts, shape)
        }

        func className(_ index: Int) -> String {
            owner.cf.className(index).map { owner.typeText($0) } ?? "?"
        }

        /// Executes one instruction. Returns the block terminator, successor offsets and whether
        /// control falls through, for instructions that end a block's flow.
        mutating func step(_ i: JVMInstruction) -> (Terminator, [Int], Bool)? {
            let a = owner.base &+ UInt64(i.offset)
            let op = i.opcode
            func lit(_ s: String, wide: Bool = false) -> MExpr { .atom(.constant, s, at: a, wide: wide) }
            switch op {
            case 0x00: break
            case 0x01: push(.atom(.keyword, "null", at: a))
            case 0x02...0x08: push(lit(String(Int(op) - 3)))
            case 0x09, 0x0a: push(lit("\(op - 0x09)L", wide: true))
            case 0x0b...0x0d: push(lit("\(op - 0x0b).0f"))
            case 0x0e, 0x0f: push(lit("\(op - 0x0e).0", wide: true))
            case 0x10, 0x11: push(lit(String(i.value)))
            case 0x12, 0x13, 0x14:
                var e = lit(JVMBytecode.constantText(i.index, owner.cf), wide: op == 0x14)
                if case .string(let u) = owner.cf.constant(i.index), let s = owner.cf.utf8(u) {
                    e.tokens[0].target = owner.meta.stringAddress(s)
                }
                push(e)
            case 0x15...0x19, 0x1a...0x2d:
                let (kind, idx) = op <= 0x19 ? (Int(op - 0x15), i.index) : (Int(op - 0x1a) / 4, Int(op - 0x1a) % 4)
                var e = MExpr.atom(idx == 0 && !owner.method.isStatic ? .keyword : .variable, owner.local(idx, pc: i.offset), at: a, wide: kind == 1 || kind == 3)
                e.isBool = kind == 0 && owner.localDescriptor(idx, pc: i.offset) == "Z"
                push(e)
            case 0x2e...0x35:
                let index = pop(), array = pop()
                var e = MExpr(tokens: array.wrapped(16, at: a) + [tok(.text, "[", a)] + index.tokens + [tok(.text, "]", a)], prec: 16,
                              wide: op == 0x2f || op == 0x31)
                e.sideEffect = array.sideEffect || index.sideEffect
                push(e)
            case 0x36...0x3a, 0x3b...0x4e:
                let idx = op <= 0x3a ? i.index : Int(op - 0x3b) % 4
                let name = owner.local(idx, pc: i.offset + i.length)
                let v = pop()
                protect(local: name, at: a)
                out.append(MExpr.assignment([tok(.variable, name, a)], v, at: a))
            case 0x4f...0x56:
                let v = pop(), index = pop(), array = pop()
                protect(at: a)
                assign(array.wrapped(16, at: a) + [tok(.text, "[", a)] + index.tokens + [tok(.text, "]", a)], v, at: a)
            case 0x57:
                let v = pop()
                if v.sideEffect { statement(v.tokens, at: a) }
            case 0x58:
                let v = pop()
                if v.sideEffect { statement(v.tokens, at: a) }
                if !v.wide { let w = pop(); if w.sideEffect { statement(w.tokens, at: a) } }
            case 0x59:
                var v = pop()
                if v.sideEffect, v.uninit == nil { v = temp(v, at: a) }
                push(v); push(v)
            case 0x5a: // dup_x1
                var v1 = pop(); let v2 = pop()
                if v1.sideEffect { v1 = temp(v1, at: a) }
                push(v1); push(v2); push(v1)
            case 0x5b: // dup_x2
                var v1 = pop(); let v2 = pop()
                if v1.sideEffect { v1 = temp(v1, at: a) }
                if v2.wide { push(v1); push(v2); push(v1) } else { let v3 = pop(); push(v1); push(v3); push(v2); push(v1) }
            case 0x5c: // dup2
                var v1 = pop()
                if v1.sideEffect { v1 = temp(v1, at: a) }
                if v1.wide { push(v1); push(v1) } else {
                    var v2 = pop()
                    if v2.sideEffect { v2 = temp(v2, at: a) }
                    push(v2); push(v1); push(v2); push(v1)
                }
            case 0x5d, 0x5e: // dup2_x1, dup2_x2 (category-1/2 forms)
                var v1 = pop()
                if v1.sideEffect { v1 = temp(v1, at: a) }
                if v1.wide {
                    let v2 = pop()
                    if op == 0x5e, !v2.wide { let v3 = pop(); push(v1); push(v3); push(v2); push(v1) } else { push(v1); push(v2); push(v1) }
                } else {
                    let v2 = pop(), v3 = pop()
                    push(v2); push(v1); push(v3); push(v2); push(v1)
                }
            case 0x5f:
                let v1 = pop(), v2 = pop()
                push(v1); push(v2)
            case 0x60...0x73, 0x78...0x83:
                let opsTable: [(UInt8, String, Int)] = [(0x60, "+", 12), (0x64, "-", 12), (0x68, "*", 13), (0x6c, "/", 13), (0x70, "%", 13),
                                                         (0x78, "<<", 11), (0x7a, ">>", 11), (0x7c, ">>>", 11), (0x7e, "&", 8), (0x80, "|", 6), (0x82, "^", 7)]
                let entry = opsTable.last { $0.0 <= op }!
                let ty = op < 0x74 ? Int(op - 0x60) % 4 : Int(op - entry.0) % 2
                let b = pop(), x = pop()
                push(.binary(x, entry.1, b, prec: entry.2, at: a, wide: ty == 1 || ty == 3))
            case 0x74...0x77:
                let x = pop()
                push(.unary("-", x, at: a, wide: op == 0x75 || op == 0x77))
            case 0x84:
                let name = owner.local(i.index, pc: i.offset)
                protect(local: name, at: a)
                let v = i.value
                if v == 1 || v == -1 { statement([tok(.variable, name, a), tok(.text, v == 1 ? "++" : "--", a)], at: a) }
                else { assign([tok(.variable, name, a)], lit(String(abs(v))), at: a, op: v < 0 ? "-=" : "+=") }
            case 0x85...0x93:
                let conv: [(String, Bool)] = [("long", true), ("float", false), ("double", true), ("int", false), ("float", false), ("double", true),
                                              ("int", false), ("long", true), ("double", true), ("int", false), ("long", true), ("float", false),
                                              ("byte", false), ("char", false), ("short", false)]
                let c = conv[Int(op - 0x85)]
                push(.cast(c.0, pop(), at: a, wide: c.1))
            case 0x94...0x98:
                let b = pop(), x = pop()
                var e = MExpr.call(receiver: nil, owner: nil, name: op == 0x94 ? "Long.compare" : "compare", target: nil, args: [x, b], at: a, wide: false)
                e.sideEffect = x.sideEffect || b.sideEffect
                e.cmp = (x, b)
                push(e)
            case 0x99...0xa6, 0xc6, 0xc7:
                let rel = ["==", "!=", "<", ">=", ">", "<="]
                var cond: SCond
                switch op {
                case 0x99...0x9e:
                    let v = pop()
                    if let (x, y) = v.cmp { cond = .cmp(x, rel[Int(op - 0x99)], y) }
                    else { cond = .compare(v, rel[Int(op - 0x99)], lit("0")) }
                case 0x9f...0xa4:
                    let y = pop(), x = pop()
                    cond = .cmp(x, rel[Int(op - 0x9f)], y)
                case 0xa5, 0xa6:
                    let y = pop(), x = pop()
                    cond = .cmp(x, op == 0xa5 ? "==" : "!=", y)
                default:
                    cond = .cmp(pop(), op == 0xc6 ? "==" : "!=", .atom(.keyword, "null", at: a))
                }
                return (.cond(cond, i.target!, at: a), [i.target!], true)
            case 0xa7, 0xc8:
                return (.goto(i.target!), [i.target!], false)
            case 0xa8, 0xc9:
                out.append([tok(.comment, "// jsr \(ManagedText.label(owner.base &+ UInt64(i.target!)))", a)])
                push(.atom(.variable, "retaddr", at: a))
                return (.goto(i.target!), [i.target!], false)
            case 0xa9:
                out.append([tok(.comment, "// ret \(owner.local(i.index, pc: i.offset))", a)])
                return (.none, [], false)
            case 0xaa, 0xab:
                let key = pop()
                if let enumClass = key.enumOrdinalOf, case let labels = owner.enumOrdinals(enumClass), !labels.isEmpty {
                    return (.switchTable(Array(key.tokens.dropLast(4)), i.switchCases, defaultTarget: i.switchDefault!, at: a, labels: labels),
                            i.switchCases.map(\.target) + [i.switchDefault!], false)
                }
                if let (k, labels) = owner.enumSwitchKey(key.tokens) {
                    return (.switchTable(k, i.switchCases, defaultTarget: i.switchDefault!, at: a, labels: labels), i.switchCases.map(\.target) + [i.switchDefault!], false)
                }
                return (.switchTable(key.tokens, i.switchCases, defaultTarget: i.switchDefault!, at: a, labels: [:]), i.switchCases.map(\.target) + [i.switchDefault!], false)
            case 0xac...0xb0:
                statement([tok(.keyword, "return", a), tok(.text, " ", a)] + pop().tokens, at: a)
                return (.none, [], false)
            case 0xb1:
                statement([tok(.keyword, "return", a)], at: a)
                return (.none, [], false)
            case 0xbf:
                statement([tok(.keyword, "throw", a), tok(.text, " ", a)] + pop().tokens, at: a)
                return (.none, [], false)
            case 0xb2...0xb5:
                guard let r = owner.cf.memberRef(i.index) else { push(.atom(.error, "?field", at: a)); break }
                let target = owner.meta.fieldAddress(owner: r.owner, name: r.name)
                let wide = JavaDescriptor.isWide(r.descriptor)
                func field(_ recv: MExpr?) -> [CodeToken] {
                    (recv.map { $0.wrapped(16, at: a) } ?? [tok(.type, owner.typeText(r.owner), a)])
                        + [tok(.text, ".", a), tok(.global, r.name, a, target: target)]
                }
                switch op {
                case 0xb2:
                    var e = MExpr(tokens: field(nil), prec: 16, wide: wide)
                    e.isBool = r.descriptor == "Z"
                    push(e)
                case 0xb4:
                    let recv = pop()
                    var e = MExpr(tokens: field(recv), prec: 16, wide: wide)
                    e.sideEffect = recv.sideEffect
                    e.isBool = r.descriptor == "Z"
                    push(e)
                case 0xb3:
                    let v = pop()
                    protect(at: a)
                    assign(field(nil), v, at: a)
                default:
                    let v = pop(), recv = pop()
                    protect(at: a)
                    assign(field(recv), v, at: a)
                }
            case 0xb6...0xba:
                guard let r = owner.cf.memberRef(i.index) else { push(.atom(.error, "?method", at: a)); break }
                let (ps, ret) = JavaDescriptor.split(method: r.descriptor)
                var args: [MExpr] = []
                for _ in ps { args.insert(pop(), at: 0) }
                let target = op == 0xba ? nil : owner.meta.methodTarget(owner: r.owner, name: r.name, descriptor: r.descriptor)
                let ownerName = owner.typeText(r.owner)
                if op == 0xb7, r.name == "<init>" {
                    let recv = pop()
                    if let id = recv.uninit {
                        // new X; dup; …; invokespecial X.<init> → new X(…)
                        var e = MExpr(tokens: [tok(.keyword, "new", a), tok(.text, " ", a), tok(.function, ownerName, a, target: target)]
                                      + MExpr.argumentList(args, at: a), prec: 16)
                        e.sideEffect = true
                        var replaced = false
                        for k in stack.indices where stack[k].uninit == id { stack[k] = e; replaced = true }
                        if !replaced { statement(e.tokens, at: a) }
                    } else {
                        let isThis = recv.tokens.count == 1 && recv.tokens[0].text == "this"
                        let name = r.owner == owner.cf.thisClass ? "this" : "super"
                        statement((isThis ? [tok(.keyword, name, a, target: target)] : recv.tokens + [tok(.text, ".<init>", a)]) + MExpr.argumentList(args, at: a), at: a)
                    }
                    break
                }
                if op == 0xba, let e = owner.invokeDynamic(index: i.index, args: args, at: a) { push(e); break }
                var recv: MExpr?
                if op != 0xb8, op != 0xba { recv = pop() }
                var e = MExpr.call(receiver: recv, owner: op == 0xb8 ? ownerName : (op == 0xba ? "invokedynamic" : nil), name: r.name,
                                   target: target, args: args, at: a, wide: JavaDescriptor.isWide(ret))
                e.isBool = (ret == "Z")
                if op == 0xb6, r.name == "ordinal", r.descriptor == "()I", r.owner != "java/lang/Enum" { e.enumOrdinalOf = r.owner }
                if ret == "V" { protect(at: a); statement(e.tokens, at: a) } else { push(e) }
            case 0xbb:
                nextAlloc += 1
                var e = MExpr.atom(.keyword, "new \(className(i.index))", at: a)
                e.uninit = i.offset
                push(e)
            case 0xbc, 0xbd:
                let n = pop()
                let t = op == 0xbc ? JVMBytecode.arrayType(i.value) : className(i.index)
                var e = MExpr(tokens: [tok(.keyword, "new", a), tok(.text, " ", a), tok(.type, t, a), tok(.text, "[", a)] + n.tokens + [tok(.text, "]", a)], prec: 16)
                e.sideEffect = true
                push(e)
            case 0xc5:
                var dims: [MExpr] = []
                for _ in 0..<max(i.value, 0) { dims.insert(pop(), at: 0) }
                var t = [tok(.keyword, "new", a), tok(.text, " ", a), tok(.type, className(i.index).replacingOccurrences(of: "[]", with: ""), a)]
                for d in dims { t += [tok(.text, "[", a)] + d.tokens + [tok(.text, "]", a)] }
                var e = MExpr(tokens: t, prec: 16)
                e.sideEffect = true
                push(e)
            case 0xbe:
                let arr = pop()
                var e = MExpr(tokens: arr.wrapped(16, at: a) + [tok(.text, ".", a), tok(.field, "length", a)], prec: 16)
                e.sideEffect = arr.sideEffect
                push(e)
            case 0xc0: push(.cast(className(i.index), pop(), at: a))
            case 0xc1:
                let v = pop()
                var e = MExpr(tokens: v.wrapped(10, at: a) + [tok(.keyword, " instanceof ", a), tok(.type, className(i.index), a)], prec: 10)
                e.isBool = true
                push(e)
            case 0xc2, 0xc3:
                statement([tok(.keyword, op == 0xc2 ? "monitor_enter" : "monitor_exit", a), tok(.text, "(", a)] + pop().tokens + [tok(.text, ")", a)], at: a)
            default:
                out.append([tok(.error, "/* unsupported \(i.mnemonic) */", a)])
            }
            return nil
        }

        mutating func temp(_ v: MExpr, at a: Address) -> MExpr {
            temps += 1
            let name = "t\(temps)"
            assign([tok(.variable, name, a)], v, at: a)
            return .atom(.variable, name, at: a, wide: v.wide)
        }
    }
}
