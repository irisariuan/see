import SeeCore
import SeeLoaders

/// Java-like pseudocode for one Dalvik method: one statement per instruction over the method's
/// registers (`this`, `p0…` for parameters, `vN` otherwise), with invoke + move-result and
/// new-instance + constructor call merged, and labels/goto for control flow.
struct DalvikPseudocode {
    let meta: ManagedMetadata
    let method: ManagedMetadata.Method
    let dex: DexFile
    let code: DexFile.Code
    let base: Address

    fileprivate enum Terminator {
        case none
        case goto(Int)
        case cond([CodeToken], Int, at: Address)
        case switchTable([CodeToken], [(key: Int, target: Int)], defaultTarget: Int, at: Address)
    }

    func run() -> (lines: [CodeLine], warnings: [String]) {
        var w = LineWriter()
        var warnings: [String] = []
        let owner = meta.classes[method.classIndex].name
        let (paramDescs, retDesc) = JavaDescriptor.split(method: method.descriptor)
        let names = registerNames(paramDescs)
        var params: [(type: String, name: String)] = []
        var reg = code.registers - code.ins + (method.isStatic ? 0 : 1)
        for p in paramDescs {
            params.append((ManagedText.simpleName(JavaDescriptor.typeName(p)), names[reg] ?? "v\(reg)"))
            reg += JavaDescriptor.isWide(p) ? 2 : 1
        }
        w.header(method: method, owner: owner, returnType: ManagedText.simpleName(JavaDescriptor.typeName(retDesc)), params: params)

        let insns = DalvikBytecode.decode(code.insns).filter { $0.payload == nil }
        if DalvikBytecode.decode(code.insns).last.map({ $0.offset + $0.length }) != code.insns.count {
            warnings.append("bytecode could not be fully decoded")
        }
        var leaders = Set<Int>([0])
        var handlerType: [Int: String] = [:]
        for t in code.tries {
            leaders.insert(t.start); leaders.insert(t.start + t.count)
            for h in t.handlers { leaders.insert(h.address); handlerType[h.address] = h.type.map(JavaDescriptor.dottedClass) ?? "any" }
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
        var blocks: [(start: Int, statements: [[CodeToken]], term: Terminator)] = starts.map { ($0, [], .none) }
        var targets = Set<Int>(handlerType.keys)

        var b = -1
        var sim = Sim(owner: self, names: names)
        for i in insns {
            if let nb = blockIndex[i.offset] {
                if b >= 0 { blocks[b].statements = sim.finish() }
                b = nb
                sim = Sim(owner: self, names: names)
            }
            guard b >= 0 else { continue }
            if let t = sim.step(i, switchCases: switches[i.offset]) {
                blocks[b].term = t
                switch t {
                case .goto(let x): if blockIndex[x] != b + 1 { targets.insert(x) }
                case .cond(_, let x, _): targets.insert(x)
                case .switchTable(_, let cs, let d, _): targets.insert(d); for c in cs { targets.insert(c.target) }
                case .none: break
                }
            }
        }
        if b >= 0 { blocks[b].statements = sim.finish() }

        for (k, bl) in blocks.enumerated() {
            let addr = base &+ UInt64(bl.start * 2)
            for t in code.tries where t.start == bl.start {
                let hs = t.handlers.map { "\($0.type.map { ManagedText.simpleName(JavaDescriptor.dottedClass($0)) } ?? "any") -> \(ManagedText.label(base &+ UInt64($0.address * 2)))" }
                w.comment(1, "try {  // catch \(hs.joined(separator: ", "))", at: addr)
            }
            for t in code.tries where t.start + t.count == bl.start { w.comment(1, "}  // end try", at: addr) }
            if targets.contains(bl.start) {
                var t = [CodeToken(kind: .label, text: ManagedText.label(addr) + ":", address: addr, target: addr)]
                if let h = handlerType[bl.start] { t.append(CodeToken(kind: .comment, text: "  // catch (\(ManagedText.simpleName(h)))", address: addr)) }
                w.line(0, t)
            }
            for s in bl.statements { w.line(1, s) }
            switch bl.term {
            case .none: break
            case .goto(let t):
                if blockIndex[t] != k + 1 { w.line(1, gotoTokens(t, at: addr)) }
            case .cond(let c, let t, let a):
                w.line(1, [CodeToken(kind: .keyword, text: "if", address: a), CodeToken(kind: .text, text: " (", address: a)] + c
                        + [CodeToken(kind: .text, text: ") ", address: a)] + gotoTokens(t, at: a))
            case .switchTable(let e, let cs, let d, let a):
                w.line(1, [CodeToken(kind: .keyword, text: "switch", address: a), CodeToken(kind: .text, text: " (", address: a)] + e
                        + [CodeToken(kind: .text, text: ") {", address: a)])
                for c in cs {
                    w.line(2, [CodeToken(kind: .keyword, text: "case", address: a), CodeToken(kind: .text, text: " "),
                               CodeToken(kind: .constant, text: String(c.key), address: a), CodeToken(kind: .text, text: ": ")] + gotoTokens(c.target, at: a))
                }
                w.line(2, [CodeToken(kind: .keyword, text: "default", address: a), CodeToken(kind: .text, text: ": ")] + gotoTokens(d, at: a))
                w.line(1, [CodeToken(kind: .text, text: "}", address: a)])
            }
        }
        w.line(0, [CodeToken(kind: .text, text: "}")])
        return (w.lines, warnings)
    }

    func gotoTokens(_ target: Int, at: Address) -> [CodeToken] {
        let t = base &+ UInt64(target * 2)
        return [CodeToken(kind: .keyword, text: "goto", address: at), CodeToken(kind: .text, text: " ", address: at),
                CodeToken(kind: .label, text: ManagedText.label(t), address: at, target: t), CodeToken(kind: .text, text: ";", address: at)]
    }

    /// Parameters live in the last `ins` registers: `this`, then p0, p1, … (wide ones take two).
    func registerNames(_ params: [String]) -> [Int: String] {
        var names: [Int: String] = [:]
        var reg = code.registers - code.ins
        if !method.isStatic { names[reg] = "this"; reg += 1 }
        for (k, p) in params.enumerated() {
            names[reg] = "p\(k)"
            reg += JavaDescriptor.isWide(p) ? 2 : 1
        }
        return names
    }

    fileprivate struct Sim {
        let owner: DalvikPseudocode
        let names: [Int: String]
        var out: [[CodeToken]] = []
        /// An invoke or filled-new-array whose result a following move-result takes.
        var pending: (tokens: [CodeToken], at: Address)?
        /// new-instance statements waiting for their constructor call: register → statement index.
        var allocations: [Int: (index: Int, type: String, target: Address?)] = [:]

        init(owner: DalvikPseudocode, names: [Int: String]) { self.owner = owner; self.names = names }

        func tok(_ kind: CodeTokenKind, _ text: String, _ a: Address, target: Address? = nil) -> CodeToken {
            CodeToken(kind: kind, text: text, address: a, target: target)
        }
        func r(_ n: Int, _ a: Address) -> CodeToken {
            let name = names[n] ?? "v\(n)"
            return tok(name == "this" ? .keyword : (name.hasPrefix("p") ? .parameter : .variable), name, a)
        }

        mutating func flush() {
            if let p = pending { out.append(p.tokens + [tok(.text, ";", p.at)]) }
            pending = nil
        }

        mutating func finish() -> [[CodeToken]] {
            flush()
            return out.filter { !$0.isEmpty }
        }

        mutating func statement(_ t: [CodeToken], at a: Address) { out.append(t + [tok(.text, ";", a)]) }

        mutating func assign(_ dst: Int, _ rhs: [CodeToken], at a: Address, op: String = "=") {
            allocations[dst] = nil
            statement([r(dst, a), tok(.text, " \(op) ", a)] + rhs, at: a)
        }

        func typeName(_ index: Int) -> String {
            index < owner.dex.types.count ? ManagedText.simpleName(JavaDescriptor.typeName(owner.dex.types[index])) : "type@\(index)"
        }

        func field(_ index: Int, receiver: Int?, _ a: Address) -> [CodeToken] {
            guard index < owner.dex.fields.count else { return [tok(.error, "field@\(index)", a)] }
            let f = owner.dex.fields[index]
            let target = owner.meta.fieldAddress(owner: f.owner, name: f.name)
            let lhs = receiver.map { [r($0, a)] } ?? [tok(.type, ManagedText.simpleName(JavaDescriptor.dottedClass(f.owner)), a)]
            return lhs + [tok(.text, ".", a), tok(.global, f.name, a, target: target)]
        }

        static let binop: [String: String] = ["add": "+", "sub": "-", "mul": "*", "div": "/", "rem": "%", "and": "&", "or": "|",
                                               "xor": "^", "shl": "<<", "shr": ">>", "ushr": ">>>"]

        mutating func step(_ i: DalvikInstruction, switchCases: [(key: Int, target: Int)]?) -> Terminator? {
            let a = owner.base &+ UInt64(i.offset * 2)
            let op = i.opcode
            let regs = i.registers
            if !(0x0a...0x0c).contains(op) { flush() }
            switch op {
            case 0x00: break
            case 0x01...0x09: assign(regs[0], [r(regs[1], a)], at: a)
            case 0x0a...0x0c:
                if let p = pending { pending = nil; assign(regs[0], p.tokens, at: a) }
                else { assign(regs[0], [tok(.variable, "result", a)], at: a) }
            case 0x0d: assign(regs[0], [tok(.variable, "ex", a)], at: a)
            case 0x0e: statement([tok(.keyword, "return", a)], at: a); return Terminator.none
            case 0x0f...0x11: statement([tok(.keyword, "return", a), tok(.text, " ", a), r(regs[0], a)], at: a); return Terminator.none
            case 0x12...0x19:
                let wide = op >= 0x16
                assign(regs[0], [tok(.constant, "\(i.literal)\(wide ? "L" : "")", a)], at: a)
            case 0x1a, 0x1b:
                let s = i.index < owner.dex.strings.count ? owner.dex.strings[i.index] : ""
                assign(regs[0], [tok(.constant, JVMBytecode.quoted(s), a, target: owner.meta.stringAddress(s))], at: a)
            case 0x1c: assign(regs[0], [tok(.type, typeName(i.index), a), tok(.text, ".class", a)], at: a)
            case 0x1d, 0x1e:
                statement([tok(.keyword, op == 0x1d ? "monitor_enter" : "monitor_exit", a), tok(.text, "(", a), r(regs[0], a), tok(.text, ")", a)], at: a)
            case 0x1f:
                assign(regs[0], [tok(.text, "(", a), tok(.type, typeName(i.index), a), tok(.text, ") ", a), r(regs[0], a)], at: a)
            case 0x20:
                assign(regs[0], [r(regs[1], a), tok(.keyword, " instanceof ", a), tok(.type, typeName(i.index), a)], at: a)
            case 0x21: assign(regs[0], [r(regs[1], a), tok(.text, ".", a), tok(.field, "length", a)], at: a)
            case 0x22:
                let type = typeName(i.index)
                assign(regs[0], [tok(.keyword, "new", a), tok(.text, " ", a), tok(.type, type, a)], at: a)
                allocations[regs[0]] = (out.count - 1, type, nil)
            case 0x23:
                let t = typeName(i.index)
                let elem = t.hasSuffix("[]") ? String(t.dropLast(2)) : t
                assign(regs[0], [tok(.keyword, "new", a), tok(.text, " ", a), tok(.type, elem, a), tok(.text, "[", a), r(regs[1], a), tok(.text, "]", a)], at: a)
            case 0x24, 0x25:
                var t = [tok(.keyword, "new", a), tok(.text, " ", a), tok(.type, typeName(i.index), a), tok(.text, " {", a)]
                for (k, x) in regs.enumerated() { if k > 0 { t.append(tok(.text, ", ", a)) }; t.append(r(x, a)) }
                pending = (t + [tok(.text, "}", a)], a)
            case 0x26:
                let count = i.target.flatMap { DalvikBytecode.decode(owner.code.insns, at: $0) }?.index ?? 0
                statement([tok(.function, "fill_array", a), tok(.text, "(", a), r(regs[0], a), tok(.text, ", ", a),
                           tok(.comment, "/* \(count) elements */", a), tok(.text, ")", a)], at: a)
            case 0x27: statement([tok(.keyword, "throw", a), tok(.text, " ", a), r(regs[0], a)], at: a); return Terminator.none
            case 0x28...0x2a: return .goto(i.target!)
            case 0x2b, 0x2c:
                return .switchTable([r(regs[0], a)], switchCases ?? [], defaultTarget: i.offset + i.length, at: a)
            case 0x2d...0x31:
                assign(regs[0], [tok(.function, op == 0x31 ? "Long.compare" : "compare", a), tok(.text, "(", a), r(regs[1], a),
                                 tok(.text, ", ", a), r(regs[2], a), tok(.text, ")", a)], at: a)
            case 0x32...0x3d:
                let rel = ["==", "!=", "<", ">=", ">", "<="][Int(op >= 0x38 ? op - 0x38 : op - 0x32)]
                let rhs = op >= 0x38 ? tok(.constant, "0", a) : r(regs[1], a)
                return .cond([r(regs[0], a), tok(.text, " \(rel) ", a), rhs], i.target!, at: a)
            case 0x44...0x4a:
                assign(regs[0], [r(regs[1], a), tok(.text, "[", a), r(regs[2], a), tok(.text, "]", a)], at: a)
            case 0x4b...0x51:
                statement([r(regs[1], a), tok(.text, "[", a), r(regs[2], a), tok(.text, "] = ", a), r(regs[0], a)], at: a)
            case 0x52...0x58: assign(regs[0], field(i.index, receiver: regs[1], a), at: a)
            case 0x59...0x5f: statement(field(i.index, receiver: regs[1], a) + [tok(.text, " = ", a), r(regs[0], a)], at: a)
            case 0x60...0x66: assign(regs[0], field(i.index, receiver: nil, a), at: a)
            case 0x67...0x6d: statement(field(i.index, receiver: nil, a) + [tok(.text, " = ", a), r(regs[0], a)], at: a)
            case 0x6e...0x72, 0x74...0x78:
                invoke(i, at: a)
            case 0x7b...0x8f:
                let name = DalvikBytecode.ops[Int(op)].name
                if name.hasPrefix("neg") || name.hasPrefix("not") {
                    assign(regs[0], [tok(.text, name.hasPrefix("neg") ? "-" : "~", a), r(regs[1], a)], at: a)
                } else {
                    let to = String(name.split(separator: "-").last ?? "")
                    assign(regs[0], [tok(.text, "(", a), tok(.type, to, a), tok(.text, ") ", a), r(regs[1], a)], at: a)
                }
            case 0x90...0xaf:
                let sym = Self.binop[String(DalvikBytecode.ops[Int(op)].name.split(separator: "-").first ?? "")] ?? "?"
                assign(regs[0], [r(regs[1], a), tok(.text, " \(sym) ", a), r(regs[2], a)], at: a)
            case 0xb0...0xcf:
                let sym = Self.binop[String(DalvikBytecode.ops[Int(op)].name.split(separator: "-").first ?? "")] ?? "?"
                assign(regs[0], [r(regs[1], a)], at: a, op: "\(sym)=")
            case 0xd0...0xe2:
                let name = DalvikBytecode.ops[Int(op)].name
                if name.hasPrefix("rsub") {
                    assign(regs[0], [tok(.constant, String(i.literal), a), tok(.text, " - ", a), r(regs[1], a)], at: a)
                } else {
                    let sym = Self.binop[String(name.split(separator: "-").first ?? "")] ?? "?"
                    assign(regs[0], [r(regs[1], a), tok(.text, " \(sym) ", a), tok(.constant, String(i.literal), a)], at: a)
                }
            default:
                out.append([tok(.comment, "// \(DalvikBytecode.text(i, in: owner.dex))", a)])
            }
            return nil
        }

        mutating func invoke(_ i: DalvikInstruction, at a: Address) {
            let dex = owner.dex
            guard i.index < dex.methods.count else { out.append([tok(.error, "/* method@\(i.index) */", a)]); return }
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
            var argTokens = [tok(.text, "(", a)]
            for (k, x) in args.enumerated() { if k > 0 { argTokens.append(tok(.text, ", ", a)) }; argTokens.append(r(x, a)) }
            argTokens.append(tok(.text, ")", a))
            let ownerName = ManagedText.simpleName(JavaDescriptor.dottedClass(m.owner))
            if m.name == "<init>", let recv = receiver {
                if let alloc = allocations[recv] {
                    // new-instance vX + invoke-direct {vX, …} <init> → vX = new T(…)
                    out[alloc.index] = []
                    allocations[recv] = nil
                    assign(recv, [tok(.keyword, "new", a), tok(.text, " ", a), tok(.function, alloc.type, a, target: target)] + argTokens, at: a)
                } else {
                    let isThis = names[recv] == "this"
                    let kw = m.owner == dex.classes.first(where: { JavaDescriptor.dottedClass($0.type) == owner.meta.classes[owner.method.classIndex].name })?.type ? "this" : "super"
                    statement((isThis ? [tok(.keyword, kw, a, target: target)] : [r(recv, a), tok(.text, ".<init>", a)]) + argTokens, at: a)
                }
                return
            }
            var t: [CodeToken] = []
            if let recv = receiver {
                if i.opcode == 0x6f || i.opcode == 0x75 { t += [tok(.keyword, "super", a), tok(.text, ".", a)] }
                else { t += [r(recv, a), tok(.text, ".", a)] }
            } else {
                t += [tok(.type, ownerName, a), tok(.text, ".", a)]
            }
            t.append(tok(.function, m.name, a, target: target))
            t += argTokens
            if ret == "V" { statement(t, at: a) } else { pending = (t, a) }
        }
    }
}
