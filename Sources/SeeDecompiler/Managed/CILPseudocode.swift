import SeeCore
import SeeLoaders
import Foundation

/// C#-like pseudocode for one managed (.NET) method. The CIL evaluation stack is simulated per
/// basic block into expressions (values live across blocks become `sN` variables), then
/// `CILStructurer` turns the blocks into `if`/`else`, loops, `switch` and `try`/`catch`/
/// `finally` from the method's exception clauses, with `goto` only where the flow is not
/// structured.
struct CILPseudocode {
    let image: LoadedImage
    let md: CLIMetadata
    let method: CLIMetadata.MethodDef
    let body: CILMethodBody
    let address: Address

    enum Terminator {
        case fall(Int)
        case jump(Int)
        case cond(CExpr, taken: Int, fall: Int)
        case switchTable(CExpr, [Int], fall: Int)
        case ret(CExpr?)
        case throwing(CExpr?)
        case leave(Int)
        case endFinally
        case endFilter(CExpr)
    }

    struct Block {
        var start: Int
        var end: Int
        var insns: Range<Int>
        var statements: [[CodeToken]] = []
        var terminator: Terminator = .endFinally
        /// Address of the terminating instruction (for tokens of control lines).
        var termAddress: Address
        var entryDepth: Int?
        /// IL offsets of normal-flow successors.
        var successors: [Int] {
            switch terminator {
            case .fall(let t), .jump(let t), .leave(let t): [t]
            case .cond(_, let a, let b): [b, a]
            case .switchTable(_, let ts, let f): ts + [f]
            case .ret, .throwing, .endFinally, .endFilter: []
            }
        }
    }

    // MARK: Context

    var names = CSharpNames()
    let ownerName: String
    let ownerFull: String
    let localTypes: [String]
    /// Local names: from the PDB (`LoadedImage.managedDebugInfo`) when it names the slot, else `V_n`.
    let localNames: [String]
    let debug: ManagedDebugInfo?
    let valueTypes: Set<String>
    var warnings: [String] = []

    init(image: LoadedImage, metadata md: CLIMetadata, method: CLIMetadata.MethodDef, body: CILMethodBody, address: Address) {
        self.image = image; self.md = md; self.method = method; self.body = body; self.address = address
        let owner = method.owner.flatMap { md.typeDef($0) }
        ownerFull = owner?.fullName ?? "<Module>"
        names.typeParams = owner.map { md.genericParams(of: $0.token).map(\.name) } ?? []
        names.methodParams = md.genericParams(of: method.token).map(\.name)
        ownerName = names.type(ownerFull)
        let row = Int(body.localsToken & 0xffffff)
        localTypes = body.localsToken >> 24 == 0x11 && row >= 1 && row <= md.standAloneLocals.count ? md.standAloneLocals[row - 1] ?? [] : []
        debug = image.managedDebugInfo
        localNames = Self.localNames(count: localTypes.count, method: method, debug: debug)
        valueTypes = Set(md.typeDefs.filter { $0.kind == "struct" || $0.kind == "enum" }.map(\.fullName))
    }

    func isReference(_ t: String?) -> Bool { CSharpNames.isReference(t) && !valueTypes.contains(t ?? "") }

    // MARK: Run

    mutating func run() -> (lines: [CodeLine], warnings: [String]) {
        var out: [CodeLine] = []
        func line(_ indent: Int, _ t: [CodeToken]) { out.append(CodeLine(indent: indent * 4, tokens: t)) }
        line(0, [CodeToken(kind: .comment, text: "// \(ownerFull) @ \(address.hex), token \(String(format: "0x%08x", method.token))")])
        if let p = debug?.sequencePoints[method.row]?.first(where: { !$0.isHidden }) {
            line(0, [CodeToken(kind: .comment, text: "// \(p.document.isEmpty ? "source" : p.document):\(p.startLine)")])
        }
        for d in md.securityDeclarations(of: method.token) {
            line(0, [CodeToken(kind: .comment, text: "// security \(d.action): " + d.permissions.joined(separator: " "))])
        }
        for a in md.customAttributes(of: method.token) {
            var short = names.type(a.type)
            if short.hasSuffix("Attribute"), short.count > 9 { short.removeLast(9) }
            let args = a.arguments + a.named.map { "\($0.name) = \($0.value)" }
            line(0, [CodeToken(kind: .comment, text: "[\(short)\(args.isEmpty ? "" : "(" + args.joined(separator: ", ") + ")")]")])
        }
        line(0, signatureTokens())

        let insns = CILDisassembler.decode(body)
        if insns.contains(where: { $0.mnemonic.hasPrefix(".unknown") || $0.mnemonic.hasSuffix("<truncated>") }) {
            warnings.append("the IL body contains undecodable bytes")
        }
        var blocks = buildBlocks(insns)
        simulate(&blocks, insns)
        collapseTernaries(&blocks)

        // Locals (catch variables are declared by their catch clause).
        let catchLocals = Set(catchVariables.values.compactMap { $0 }.filter { $0 >= 0 })
        for (n, t) in localTypes.enumerated() where !catchLocals.contains(n) {
            line(1, [CodeToken(kind: .type, text: names.type(t)), CExpr.text(" ", nil), CodeToken(kind: .variable, text: localName(n)), CExpr.text(";", nil)])
        }
        for (n, t) in unsignedLocals.sorted(by: { $0.key < $1.key }) {
            line(1, [CodeToken(kind: .type, text: names.type(t)), CExpr.text(" ", nil), CodeToken(kind: .variable, text: localName(n)), CExpr.text(";", nil)])
        }
        // Stack values carried across blocks, typed from every value stored to them.
        for slot in spilled.sorted() {
            line(1, [CodeToken(kind: .type, text: names.type(spillTypes[slot] ?? "object")), CExpr.text(" ", nil),
                     CodeToken(kind: .variable, text: "s\(slot)"), CExpr.text(";", nil)])
        }
        var structurer = CILStructurer(blocks: blocks, clauses: body.clauses, base: body.codeAddress, catchVariables: catchVariables,
                                       catchType: { [md, names] t in names.type(md.tokenName(t)) },
                                       localType: { [localTypes, names] n in n < localTypes.count ? names.type(localTypes[n]) : "object" },
                                       localName: { [localNames] n in n < localNames.count ? localNames[n] : "V_\(n)" })
        var bodyLines = structurer.run()
        // A void method's final `return;` is implicit.
        if method.signature.returnType == "void", let last = bodyLines.last, last.indent == 4, last.text.trimmingCharacters(in: .whitespaces) == "return;" {
            bodyLines.removeLast()
        }
        out += bodyLines
        warnings += structurer.warnings
        line(0, [CExpr.text("}", nil)])
        return (out, warnings)
    }

    func signatureTokens() -> [CodeToken] {
        let f = method.flags
        var mods: [String] = []
        switch f & 7 {
        case 1: mods.append("private")
        case 2: mods.append("private protected")
        case 3: mods.append("internal")
        case 4: mods.append("protected")
        case 5: mods.append("protected internal")
        case 6: mods.append("public")
        default: break
        }
        if method.isStatic { mods.append("static") }
        if method.isAbstract { mods.append("abstract") }
        else if f & 0x40 != 0 { mods.append(f & 0x20 != 0 ? "sealed override" : (f & 0x100 != 0 ? "virtual" : "override")) }
        if method.isPInvoke { mods.append("extern") }
        var t: [CodeToken] = []
        if !mods.isEmpty { t.append(CodeToken(kind: .keyword, text: mods.joined(separator: " ") + " ")) }
        let shortOwner = ownerName.split(separator: ".").last.map(String.init) ?? ownerName
        let name: String
        if method.name == ".ctor" { name = shortOwner }
        else if method.name == ".cctor" { name = shortOwner }
        else {
            t += [CodeToken(kind: .type, text: names.type(method.signature.returnType)), CExpr.text(" ", nil)]
            name = method.name
        }
        t.append(CodeToken(kind: .function, text: name, target: address))
        let gps = md.genericParams(of: method.token)
        if !gps.isEmpty { t.append(CExpr.text("<" + gps.map(\.name).joined(separator: ", ") + ">", nil)) }
        t.append(CExpr.text("(", nil))
        for (k, p) in method.signature.parameters.enumerated() {
            if k > 0 { t.append(CExpr.text(", ", nil)) }
            let pt = md.paramToken(method: method, sequence: k + 1)
            if let m = pt.flatMap({ md.marshal(of: $0) }) { t.append(CExpr.text("[\(m.text)] ", nil)) }
            t += [CodeToken(kind: .type, text: names.type(p)), CExpr.text(" ", nil), CodeToken(kind: .parameter, text: argName(k + (method.signature.hasThis ? 1 : 0)))]
            if let c = pt.flatMap({ md.constant(of: $0) }) { t.append(CExpr.text(" = \(c.value)", nil)) }
        }
        t.append(CExpr.text(")", nil))
        for g in gps where !g.allConstraints.isEmpty {
            t.append(CExpr.text(" where \(g.name) : " + g.allConstraints.map { names.type($0) }.joined(separator: ", "), nil))
        }
        t.append(CExpr.text(" {", nil))
        return t
    }

    func localName(_ n: Int) -> String { n >= 0 && n < localNames.count ? localNames[n] : "V_\(n)" }

    /// PDB names for the local slots, made unique (two scopes may reuse a name for different
    /// slots, but every local is declared at the top) and kept to C# identifiers.
    static func localNames(count: Int, method: CLIMetadata.MethodDef, debug: ManagedDebugInfo?) -> [String] {
        let params = Set(method.params.map(\.name))
        var used = Set<String>()
        return (0..<count).map { n in
            guard let raw = debug?.localName(method: method.row, index: n), let f = raw.unicodeScalars.first,
                  f == "_" || CharacterSet.letters.contains(f),
                  raw.unicodeScalars.allSatisfy({ $0 == "_" || CharacterSet.alphanumerics.contains($0) }) else { return "V_\(n)" }
            var name = raw
            if used.contains(name) || params.contains(name) || name == "this" { name = "\(raw)_\(n)" }
            used.insert(name)
            return name
        }
    }

    func argName(_ n: Int) -> String {
        let idx = method.signature.hasThis ? n - 1 : n
        if idx == -1 { return "this" }
        if let p = method.params.first(where: { $0.sequence == idx + 1 }), !p.name.isEmpty { return p.name }
        return "A_\(n)"
    }

    func argType(_ n: Int) -> String? {
        let idx = method.signature.hasThis ? n - 1 : n
        if idx == -1 { return ownerFull }
        return idx < method.signature.parameters.count ? method.signature.parameters[idx] : nil
    }

    // MARK: Blocks

    func buildBlocks(_ insns: [CILInstruction]) -> [Block] {
        guard !insns.isEmpty else { return [] }
        let starts = Set(insns.map(\.offset))
        var leaders: Set<Int> = [0]
        for c in body.clauses {
            for o in [c.tryStart, c.tryEnd, c.handlerStart, c.handlerEnd] + (c.filterStart.map { [$0] } ?? []) where starts.contains(o) { leaders.insert(o) }
        }
        for i in insns {
            for t in i.branchTargets where starts.contains(t) { leaders.insert(t) }
            if !i.branchTargets.isEmpty || i.isTerminator { leaders.insert(i.offset + i.length) }
        }
        var blocks: [Block] = []
        var k = 0
        while k < insns.count {
            let s = k
            k += 1
            while k < insns.count, !leaders.contains(insns[k].offset) { k += 1 }
            let end = insns[k - 1].offset + insns[k - 1].length
            blocks.append(Block(start: insns[s].offset, end: end, insns: s..<k, termAddress: insns[k - 1].address))
        }
        return blocks
    }

    // MARK: Stack simulation

    /// Handler start → local index the exception is stored to (nil: discarded or kept on the stack).
    var catchVariables: [Int: Int?] = [:]
    var tempCount = 0
    /// Stack slots carried between blocks (`sN`) and their types, merged over every store.
    var spillTypes: [Int: String] = [:]
    var spilled = Set<Int>()
    /// Types of locals used without a local signature entry, from the values stored to them.
    var unsignedLocals: [Int: String] = [:]

    /// The type a variable needs to hold values of types `a` and `b`.
    static func mergeTypes(_ a: String?, _ b: String?) -> String? {
        guard let a, a != "?" else { return b }
        guard let b, b != "?", a != b else { return a }
        let small: Set<String> = ["bool", "sbyte", "byte", "short", "ushort", "char", "int", "uint"]
        if small.contains(a), small.contains(b) { return a == "uint" || b == "uint" ? "uint" : "int" }
        if (small.contains(a) || a == "long" || a == "ulong"), (small.contains(b) || b == "long" || b == "ulong") { return "long" }
        if ["float", "double"].contains(a), ["float", "double"].contains(b) { return "double" }
        return "object"
    }

    mutating func simulate(_ blocks: inout [Block], _ insns: [CILInstruction]) {
        guard !blocks.isEmpty else { return }
        var index: [Int: Int] = [:]
        for (k, b) in blocks.enumerated() { index[b.start] = k }
        var queue: [Int] = [0]
        blocks[0].entryDepth = 0
        var handlerEntry: [Int: CILMethodBody.Clause] = [:]
        for c in body.clauses {
            if let k = index[c.handlerStart], blocks[k].entryDepth == nil {
                blocks[k].entryDepth = c.kind == "catch" || c.kind == "filter" ? 1 : 0
                handlerEntry[c.handlerStart] = c
                queue.append(k)
            }
            if let f = c.filterStart, let k = index[f], blocks[k].entryDepth == nil {
                blocks[k].entryDepth = 1
                handlerEntry[f] = c
                queue.append(k)
            }
        }
        var done = Set<Int>()
        func process(_ k: Int) {
            guard done.insert(k).inserted else { return }
            let depth = blocks[k].entryDepth ?? 0
            var stack: [CExpr] = []
            var range = blocks[k].insns
            if let c = handlerEntry[blocks[k].start], depth == 1 {
                let exType = c.kind == "catch" ? md.tokenName(c.catchToken) : "object"
                let first = insns[range.lowerBound]
                let start = blocks[k].start
                var stored: Int?
                if case .variable(let n) = first.operand, first.mnemonic.hasPrefix("stloc") { stored = n }
                else if ["stloc.0", "stloc.1", "stloc.2", "stloc.3"].contains(first.mnemonic) { stored = Int(String(first.mnemonic.last!)) }
                if let n = stored {
                    catchVariables[start] = n
                    range = (range.lowerBound + 1)..<range.upperBound
                } else if first.mnemonic == "pop" {
                    catchVariables[start] = .some(nil)
                    range = (range.lowerBound + 1)..<range.upperBound
                } else {
                    catchVariables[start] = -1
                    stack = [.variable("ex", at: first.address, type: exType)]
                }
            } else {
                stack = (0..<depth).map { CExpr.variable("s\($0)", at: nil, type: spillTypes[$0]) }
            }
            var stmts: [[CodeToken]] = []
            var term: Terminator?
            for n in range {
                if let t = step(insns[n], &stack, &stmts) { term = t; break }
            }
            let next = blocks[k].end
            var terminator = term ?? .fall(next)
            // Values still on the stack flow into the successors as sN.
            switch terminator {
            case .fall, .jump, .cond, .switchTable:
                for (slot, e) in stack.enumerated() where e.variable != "s\(slot)" {
                    spillTypes[slot] = Self.mergeTypes(spillTypes[slot], e.type)
                    spilled.insert(slot)
                    stmts.append([CodeToken(kind: .variable, text: "s\(slot)", address: blocks[k].termAddress), CExpr.text(" = ", blocks[k].termAddress)]
                                 + e.tokens + [CExpr.text(";", blocks[k].termAddress)])
                }
            default: break
            }
            if case .fall(let t) = terminator, index[t] == nil { terminator = .endFinally; warnings.append(String(format: "control falls off the end of the method at IL_%04x", t)) }
            blocks[k].statements = stmts
            blocks[k].terminator = terminator
            for s in blocks[k].successors {
                guard let j = index[s] else { continue }
                if blocks[j].entryDepth == nil { blocks[j].entryDepth = stack.count }
                queue.append(j)
            }
        }
        while !queue.isEmpty { process(queue.removeFirst()) }
        for k in blocks.indices where !done.contains(k) {
            blocks[k].entryDepth = blocks[k].entryDepth ?? 0
            process(k)
        }
    }

    // MARK: Conditional expressions

    /// `c ? a : b`: a block ending in a branch whose two successors only store one value each to
    /// the same stack slot (`sN = a;` / `sN = b;`) and meet at one block. The branch becomes
    /// `sN = c ? a : b;` (nested diamonds collapse inside out), and when the join only returns
    /// that slot, `return c ? a : b;`.
    mutating func collapseTernaries(_ blocks: inout [Block]) {
        let boundaries = Set(body.clauses.flatMap { [$0.tryStart, $0.tryEnd, $0.handlerStart, $0.handlerEnd] + ($0.filterStart.map { [$0] } ?? []) })
        func valueOnly(_ b: Block) -> (slot: Int, value: [CodeToken], join: Int)? {
            guard b.statements.count == 1, let s = b.statements.first, s.count >= 4, s[0].kind == .variable, s[0].text.hasPrefix("s"),
                  let slot = Int(s[0].text.dropFirst()), s[1].text == " = ", s.last?.text == ";" else { return nil }
            switch b.terminator {
            case .fall(let j), .jump(let j): return (slot, Array(s[2..<(s.count - 1)]), j)
            default: return nil
            }
        }
        var changed = true
        while changed {
            changed = false
            var index: [Int: Int] = [:]
            for (k, b) in blocks.enumerated() { index[b.start] = k }
            var preds: [Int: Int] = [:]
            for b in blocks { for s in b.successors { preds[s, default: 0] += 1 } }
            for k in blocks.indices {
                guard case .cond(let c, let t, let f) = blocks[k].terminator, t != f, let ti = index[t], let fi = index[f],
                      preds[t] == 1, preds[f] == 1, !boundaries.contains(t), !boundaries.contains(f),
                      let a = valueOnly(blocks[ti]), let b = valueOnly(blocks[fi]), a.slot == b.slot, a.join == b.join,
                      let ji = index[a.join] else { continue }
                let at = blocks[k].termAddress
                func operand(_ v: [CodeToken]) -> [CodeToken] { v.contains { $0.text == " ? " } ? [CExpr.text("(", at)] + v + [CExpr.text(")", at)] : v }
                let value = c.wrapped(4, at: at) + [CExpr.text(" ? ", at)] + operand(a.value) + [CExpr.text(" : ", at)] + operand(b.value)
                var remove = [ti, fi]
                if preds[a.join] == 2, !boundaries.contains(a.join), blocks[ji].statements.isEmpty,
                   case .ret(let r?) = blocks[ji].terminator, r.variable == "s\(a.slot)" {
                    blocks[k].terminator = .ret(CExpr(tokens: value, prec: 3, type: r.type))
                    blocks[k].termAddress = blocks[ji].termAddress
                    remove.append(ji)
                } else {
                    blocks[k].statements.append([CodeToken(kind: .variable, text: "s\(a.slot)", address: at), CExpr.text(" = ", at)] + value + [CExpr.text(";", at)])
                    blocks[k].terminator = .jump(a.join)
                }
                for r in remove.sorted(by: >) { blocks.remove(at: r) }
                changed = true
                break
            }
        }
        // A slot no statement mentions any more needs no declaration.
        let used = Set(blocks.flatMap { b in b.statements.flatMap { $0 } + Self.terminatorTokens(b.terminator) }.filter { $0.kind == .variable }.map(\.text))
        spilled = spilled.filter { used.contains("s\($0)") }
    }

    static func terminatorTokens(_ t: Terminator) -> [CodeToken] {
        switch t {
        case .cond(let e, _, _), .switchTable(let e, _, _), .endFilter(let e): e.tokens
        case .ret(let e), .throwing(let e): e?.tokens ?? []
        default: []
        }
    }

    // MARK: Instructions

    func pop(_ stack: inout [CExpr], at: Address?) -> CExpr {
        stack.popLast() ?? .atom(.error, "<stack underflow>", at: at)
    }

    func popN(_ n: Int, _ stack: inout [CExpr], at: Address?) -> [CExpr] {
        var args: [CExpr] = []
        for _ in 0..<n { args.append(pop(&stack, at: at)) }
        return args.reversed()
    }

    /// Before a statement runs, values still on the stack that it could change are copied to temps.
    mutating func flush(_ stack: inout [CExpr], _ stmts: inout [[CodeToken]], writes local: String? = nil, at: Address?) {
        for k in stack.indices {
            let e = stack[k]
            if e.isPure && (local == nil || e.variable != local) { continue }
            if e.isPure, e.variable == nil { continue }
            let name = "t\(tempCount)"
            tempCount += 1
            // The temp's type is the value's when known (`int t0 = …`), else `var`.
            let decl = e.type.flatMap { $0 == "?" || $0.isEmpty ? nil : CodeToken(kind: .type, text: names.type($0) + " ", address: at) }
                ?? CodeToken(kind: .keyword, text: "var ", address: at)
            stmts.append([decl, CodeToken(kind: .variable, text: name, address: at), CExpr.text(" = ", at)]
                         + e.tokens + [CExpr.text(";", at)])
            stack[k] = .variable(name, at: at, type: e.type)
        }
    }

    mutating func statement(_ t: [CodeToken], _ stack: inout [CExpr], _ stmts: inout [[CodeToken]], writes local: String? = nil, at: Address?) {
        flush(&stack, &stmts, writes: local, at: at)
        stmts.append(t + [CExpr.text(";", at)])
    }

    /// `true`/`false` and character literals where the target type says so.
    func coerce(_ e: CExpr, to type: String?, at: Address?) -> CExpr {
        guard let type, let c = e.constant else { return e }
        if type == "bool", c == 0 || c == 1 { var r = CExpr.atom(.keyword, c == 0 ? "false" : "true", at: at, type: "bool"); r.constant = c; return r }
        if type == "char", c >= 0x20, c < 0x7f, let u = Unicode.Scalar(UInt32(c)) {
            let ch = Character(u)
            var r = CExpr.atom(.constant, ch == "'" ? "'\\''" : ch == "\\" ? "'\\\\'" : "'\(ch)'", at: at, type: "char"); r.constant = c; return r
        }
        return e
    }

    func lvalue(_ e: CExpr) -> CExpr { e.refOf?.e ?? e }

    func deref(_ e: CExpr, at: Address?, type: String? = nil) -> CExpr {
        if let r = e.refOf { return r.e }
        return .unary("*", e, at: at, type: type ?? e.type.map { $0.hasSuffix("*") || $0.hasSuffix("&") ? String($0.dropLast()) : $0 })
    }

    func truth(_ e: CExpr, at: Address?) -> CExpr {
        if e.relation != nil || e.notOf != nil || e.type == "bool" { return e }
        if isReference(e.type) || e.type == nil && !e.isPure && e.tokens.first?.text == "new " { return .compare(e, "!=", nullExpr(at), at: at) }
        if let t = e.type, CSharpNames.integers.contains(t) { return .compare(e, "!=", .int(0, at: at), at: at) }
        return e
    }

    func nullExpr(_ at: Address?) -> CExpr { var n = CExpr.atom(.keyword, "null", at: at); n.isNull = true; return n }

    func ref(_ e: CExpr, at: Address?) -> CExpr {
        var r = CExpr(tokens: [CodeToken(kind: .keyword, text: "ref ", address: at)] + e.tokens, prec: 14, type: e.type.map { $0 + "&" })
        r.refOf = CExpr.Box(e)
        return r
    }

    func typeToken(_ t: UInt32, at: Address?) -> (full: String, token: CodeToken) {
        let full = md.tokenName(t)
        return (full, CodeToken(kind: .type, text: names.type(full), address: at))
    }

    struct Callee {
        var owner: String
        var name: String
        var sig: CLIMetadata.MethodSignature
        var target: Address?
        var generic: String
    }

    func callee(_ token: UInt32) -> Callee {
        let row = Int(token & 0xffffff)
        switch token >> 24 {
        case 0x06:
            if let m = md.method(row) {
                return Callee(owner: m.owner.flatMap { md.typeDef($0)?.fullName } ?? "<Module>", name: m.name, sig: m.signature,
                              target: image.managedAddress(m), generic: "")
            }
        case 0x0A:
            if row >= 1, row <= md.memberRefs.count {
                let r = md.memberRefs[row - 1]
                var owner = r.parent
                if let sep = owner.range(of: "::") { owner = String(owner[..<sep.lowerBound]) }
                return Callee(owner: owner, name: r.name, sig: r.signature ?? .unknown, target: nil, generic: "")
            }
        case 0x2B:
            if row >= 1, row <= md.methodSpecs.count {
                var c = callee(md.methodSpecParents[row - 1])
                let inst = md.methodSpecs[row - 1].instantiation
                c.generic = names.type(inst)
                // Generic method arguments substitute into the signature for display types.
                let args = inst.dropFirst().dropLast().split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                func subst(_ s: String) -> String {
                    var s = s
                    for (k, a) in args.enumerated().reversed() { s = s.replacingOccurrences(of: "!!\(k)", with: a) }
                    return s
                }
                c.sig.returnType = subst(c.sig.returnType)
                c.sig.parameters = c.sig.parameters.map(subst)
                return c
            }
        default: break
        }
        return Callee(owner: "?", name: md.tokenName(token), sig: .unknown, target: nil, generic: "")
    }

    struct FieldRef { var owner: String; var name: String; var type: String }

    func fieldRef(_ token: UInt32) -> FieldRef {
        let row = Int(token & 0xffffff)
        if token >> 24 == 0x04, let f = md.field(row) {
            return FieldRef(owner: f.owner.flatMap { md.typeDef($0)?.fullName } ?? "<Module>", name: f.name, type: f.type)
        }
        if token >> 24 == 0x0A, row >= 1, row <= md.memberRefs.count {
            let r = md.memberRefs[row - 1]
            return FieldRef(owner: r.parent, name: r.name, type: r.fieldType ?? "?")
        }
        return FieldRef(owner: "?", name: md.tokenName(token), type: "?")
    }

    func ownerPrefix(_ owner: String, at: Address?) -> [CodeToken] {
        [CodeToken(kind: .type, text: names.type(owner), address: at), CExpr.text(".", at)]
    }

    func member(_ recv: CExpr, _ tok: CodeToken, at: Address?) -> [CodeToken] {
        lvalue(recv).wrapped(16, at: at) + [CExpr.text(".", at), tok]
    }

    static let operators: [String: (String, Int)] = [
        "op_Addition": ("+", 12), "op_Subtraction": ("-", 12), "op_Multiply": ("*", 13), "op_Division": ("/", 13), "op_Modulus": ("%", 13),
        "op_BitwiseAnd": ("&", 8), "op_BitwiseOr": ("|", 6), "op_ExclusiveOr": ("^", 7), "op_LeftShift": ("<<", 11), "op_RightShift": (">>", 11),
        "op_Equality": ("==", 9), "op_Inequality": ("!=", 9), "op_LessThan": ("<", 10), "op_GreaterThan": (">", 10),
        "op_LessThanOrEqual": ("<=", 10), "op_GreaterThanOrEqual": (">=", 10),
    ]

    /// One instruction. Returns the block terminator when the instruction ends the block.
    mutating func step(_ i: CILInstruction, _ stack: inout [CExpr], _ stmts: inout [[CodeToken]]) -> Terminator? {
        let at = i.address
        let m = i.mnemonic
        func push(_ e: CExpr) { stack.append(e) }
        func binop(_ op: String, _ prec: Int) {
            let b = pop(&stack, at: at), a = pop(&stack, at: at)
            push(.binary(a, op, b, prec: prec, at: at, type: a.type.flatMap { CSharpNames.primitives.contains($0) ? $0 : nil } ?? b.type))
        }
        func local(_ n: Int) -> CExpr { .variable(localName(n), at: at, type: n < localTypes.count ? localTypes[n] : unsignedLocals[n]) }
        func arg(_ n: Int) -> CExpr {
            let name = argName(n)
            return .variable(name, kind: name == "this" ? .keyword : .parameter, at: at, type: argType(n))
        }
        func storeLocal(_ n: Int) {
            let v = coerce(pop(&stack, at: at), to: n < localTypes.count ? localTypes[n] : nil, at: at)
            if n >= localTypes.count { unsignedLocals[n] = Self.mergeTypes(unsignedLocals[n], v.type) ?? "object" }
            statement([CodeToken(kind: .variable, text: localName(n), address: at), CExpr.text(" = ", at)] + v.tokens, &stack, &stmts, writes: localName(n), at: at)
        }
        func cond(_ op: String) -> Terminator {
            let b = pop(&stack, at: at), a = pop(&stack, at: at)
            let bb = coerce(b, to: a.type, at: at), aa = coerce(a, to: b.type, at: at)
            return .cond(.compare(aa, op, bb, at: at), taken: i.branchTargets[0], fall: i.offset + i.length)
        }
        let convTypes: [String: String] = [
            "i1": "sbyte", "u1": "byte", "i2": "short", "u2": "ushort", "i4": "int", "u4": "uint", "i8": "long", "u8": "ulong",
            "r4": "float", "r8": "double", "i": "nint", "u": "nuint", "r.un": "double",
        ]

        switch m {
        case "nop", "volatile.", "tail.", "readonly.", "unaligned.", "no.", "constrained.": return nil
        case "break": stmts.append([CodeToken(kind: .text, text: "System.Diagnostics.Debugger.Break();", address: at)]); return nil
        case "ldarg.0", "ldarg.1", "ldarg.2", "ldarg.3": push(arg(Int(String(m.last!))!))
        case "ldarg", "ldarg.s": if case .variable(let n) = i.operand { push(arg(n)) }
        case "ldarga", "ldarga.s": if case .variable(let n) = i.operand { push(ref(arg(n), at: at)) }
        case "starg", "starg.s":
            if case .variable(let n) = i.operand {
                let v = coerce(pop(&stack, at: at), to: argType(n), at: at)
                statement([CodeToken(kind: .parameter, text: argName(n), address: at), CExpr.text(" = ", at)] + v.tokens, &stack, &stmts, writes: argName(n), at: at)
            }
        case "ldloc.0", "ldloc.1", "ldloc.2", "ldloc.3": push(local(Int(String(m.last!))!))
        case "ldloc", "ldloc.s": if case .variable(let n) = i.operand { push(local(n)) }
        case "ldloca", "ldloca.s": if case .variable(let n) = i.operand { push(ref(local(n), at: at)) }
        case "stloc.0", "stloc.1", "stloc.2", "stloc.3": storeLocal(Int(String(m.last!))!)
        case "stloc", "stloc.s": if case .variable(let n) = i.operand { storeLocal(n) }
        case "ldnull": push(nullExpr(at))
        case "ldc.i4.m1": push(.int(-1, at: at))
        case "ldc.i4.0", "ldc.i4.1", "ldc.i4.2", "ldc.i4.3", "ldc.i4.4", "ldc.i4.5", "ldc.i4.6", "ldc.i4.7", "ldc.i4.8": push(.int(Int64(String(m.last!))!, at: at))
        case "ldc.i4", "ldc.i4.s": if case .int(let v) = i.operand { push(.int(v, at: at)) }
        case "ldc.i8": if case .int(let v) = i.operand { push(.int(v, at: at, type: "long")) }
        case "ldc.r4", "ldc.r8":
            if case .float(let d) = i.operand {
                let f = m == "ldc.r4"
                let text = d.isNaN ? (f ? "float.NaN" : "double.NaN") : d.isInfinite ? "\(f ? "float" : "double").\(d < 0 ? "Negative" : "Positive")Infinity" : "\(d)\(f ? "f" : "")"
                push(.atom(.constant, text, at: at, type: f ? "float" : "double"))
            }
        case "ldstr":
            if let t = i.token {
                push(.atom(.constant, md.tokenName(t), at: at, target: image.userStringAddress(t), type: "string"))
            }
        case "dup":
            let top = pop(&stack, at: at)
            if top.isPure { push(top); push(top) } else {
                let name = "t\(tempCount)"
                tempCount += 1
                statement([CodeToken(kind: .keyword, text: "var ", address: at), CodeToken(kind: .variable, text: name, address: at), CExpr.text(" = ", at)] + top.tokens,
                          &stack, &stmts, at: at)
                push(.variable(name, at: at, type: top.type)); push(.variable(name, at: at, type: top.type))
            }
        case "pop":
            let v = pop(&stack, at: at)
            if v.sideEffect { statement(v.tokens, &stack, &stmts, at: at) }
        case "add", "add.ovf", "add.ovf.un": binop("+", 12)
        case "sub", "sub.ovf", "sub.ovf.un": binop("-", 12)
        case "mul", "mul.ovf", "mul.ovf.un": binop("*", 13)
        case "div", "div.un": binop("/", 13)
        case "rem", "rem.un": binop("%", 13)
        case "and": binop("&", 8)
        case "or": binop("|", 6)
        case "xor": binop("^", 7)
        case "shl": binop("<<", 11)
        case "shr", "shr.un": binop(">>", 11)
        case "neg": push(.unary("-", pop(&stack, at: at), at: at))
        case "not": push(.unary("~", pop(&stack, at: at), at: at))
        case "ceq", "cgt", "cgt.un", "clt", "clt.un":
            let b = pop(&stack, at: at), a = pop(&stack, at: at)
            if m == "ceq", b.constant == 0, a.relation != nil || a.notOf != nil || a.type == "bool" { push(a.negated(at: at)) }
            else if m == "cgt.un", b.isNull { push(.compare(a, "!=", b, at: at)) }
            else { push(.compare(coerce(a, to: b.type, at: at), m == "ceq" ? "==" : m.hasPrefix("cgt") ? ">" : "<", coerce(b, to: a.type, at: at), at: at)) }
        case "ckfinite": break
        case _ where m.hasPrefix("conv."):
            var key = String(m.dropFirst(5))
            key = key.replacingOccurrences(of: "ovf.", with: "")
            if key.hasSuffix(".un"), key != "r.un" { key = String(key.dropLast(3)) }
            let to = convTypes[key] ?? "int"
            let v = pop(&stack, at: at)
            if v.type == to { push(v) }
            else if var c = v.constant.map({ _ in v }) { c.type = to; push(c) }
            else { push(.cast(to, display: to, v, at: at)) }
        case "ldlen":
            var e = CExpr(tokens: pop(&stack, at: at).wrapped(16, at: at) + [CExpr.text(".", at), CodeToken(kind: .field, text: "Length", address: at)], prec: 16, type: "int")
            e.sideEffect = false
            push(e)
        case "newarr":
            let n = pop(&stack, at: at)
            if let t = i.token {
                let (full, tok) = typeToken(t, at: at)
                var e = CExpr(tokens: [CodeToken(kind: .keyword, text: "new ", address: at), tok, CExpr.text("[", at)] + n.tokens + [CExpr.text("]", at)],
                              prec: 16, type: full + "[]")
                e.sideEffect = true
                push(e)
            }
        case _ where m.hasPrefix("ldelem"):
            let idx = pop(&stack, at: at), arr = pop(&stack, at: at)
            let elem = arr.type.flatMap { $0.hasSuffix("[]") ? String($0.dropLast(2)) : nil }
            let e = CExpr(tokens: arr.wrapped(16, at: at) + CExpr.argumentList([idx], at: at, open: "[", close: "]"), prec: 16,
                          type: elem, sideEffect: arr.sideEffect || idx.sideEffect)
            push(m == "ldelema" ? ref(e, at: at) : e)
        case _ where m.hasPrefix("stelem"):
            let v = pop(&stack, at: at), idx = pop(&stack, at: at), arr = pop(&stack, at: at)
            let elem = arr.type.flatMap { $0.hasSuffix("[]") ? String($0.dropLast(2)) : nil }
            statement(arr.wrapped(16, at: at) + CExpr.argumentList([idx], at: at, open: "[", close: "]") + [CExpr.text(" = ", at)] + coerce(v, to: elem, at: at).tokens,
                      &stack, &stmts, at: at)
        case "ldfld", "ldflda", "ldsfld", "ldsflda":
            guard let t = i.token else { break }
            let f = fieldRef(t)
            let tok = CodeToken(kind: .field, text: f.name, address: at)
            let isStatic = m.hasPrefix("lds")
            let toks = isStatic ? ownerPrefix(f.owner, at: at) + [tok] : member(pop(&stack, at: at), tok, at: at)
            let e = CExpr(tokens: toks, prec: 16, type: f.type)
            push(m.hasSuffix("a") ? ref(e, at: at) : e)
        case "stfld", "stsfld":
            guard let t = i.token else { break }
            let f = fieldRef(t)
            let v = coerce(pop(&stack, at: at), to: f.type, at: at)
            let tok = CodeToken(kind: .field, text: f.name, address: at)
            let lhs = m == "stsfld" ? ownerPrefix(f.owner, at: at) + [tok] : member(pop(&stack, at: at), tok, at: at)
            statement(lhs + [CExpr.text(" = ", at)] + v.tokens, &stack, &stmts, at: at)
        case "call", "callvirt", "newobj":
            guard let t = i.token else { break }
            return call(i, callee(t), &stack, &stmts)
        case "calli":
            let sig: CLIMetadata.MethodSignature? = i.token.flatMap { t in
                let row = Int(t & 0xffffff)
                return row >= 1 && row <= md.standAloneMethods.count ? md.standAloneMethods[row - 1] : nil
            }
            let fp = pop(&stack, at: at)
            let n = (sig?.parameters.filter { $0 != "..." }.count ?? 0)
            var args = popN(n, &stack, at: at)
            if sig?.hasThis == true { args.insert(pop(&stack, at: at), at: 0) }
            var e = CExpr(tokens: fp.wrapped(16, at: at) + CExpr.argumentList(args, at: at), prec: 16, type: sig?.returnType)
            e.sideEffect = true
            if sig?.returnType == "void" || sig == nil { statement(e.tokens, &stack, &stmts, at: at) } else { push(e) }
        case "ldftn", "ldvirtftn":
            guard let t = i.token else { break }
            let c = callee(t)
            let tok = CodeToken(kind: .function, text: c.name, address: at, target: c.target)
            if m == "ldvirtftn" { push(CExpr(tokens: member(pop(&stack, at: at), tok, at: at), prec: 16)) }
            else { push(CExpr(tokens: ownerPrefix(c.owner, at: at) + [tok], prec: 16)) }
        case "box": break
        case "unbox.any", "castclass":
            if let t = i.token { let (full, tok) = typeToken(t, at: at); push(.cast(full, display: tok.text, pop(&stack, at: at), at: at)) }
        case "unbox":
            if let t = i.token { let (full, tok) = typeToken(t, at: at); push(ref(.cast(full, display: tok.text, pop(&stack, at: at), at: at), at: at)) }
        case "isinst":
            if let t = i.token {
                let v = pop(&stack, at: at)
                let (full, tok) = typeToken(t, at: at)
                var e = CExpr(tokens: v.wrapped(10, at: at) + [CodeToken(kind: .keyword, text: " as ", address: at), tok], prec: 10, type: full)
                e.sideEffect = v.sideEffect
                push(e)
            }
        case "ldtoken":
            if let t = i.token {
                let kind = [0x01: "typeof", 0x02: "typeof", 0x1B: "typeof", 0x04: "fieldof", 0x06: "methodof", 0x0A: "memberof", 0x2B: "methodof"][Int(t >> 24)] ?? "tokenof"
                let text = kind == "typeof" ? names.type(md.tokenName(t)) : md.memberName(t)
                push(CExpr(tokens: [CodeToken(kind: .keyword, text: kind, address: at), CExpr.text("(", at), CodeToken(kind: .type, text: text, address: at), CExpr.text(")", at)],
                           prec: 16, type: "System.RuntimeTypeHandle"))
            }
        case "sizeof":
            if let t = i.token { push(CExpr(tokens: [CodeToken(kind: .keyword, text: "sizeof", address: at), CExpr.text("(", at), typeToken(t, at: at).token, CExpr.text(")", at)], prec: 16, type: "int")) }
        case "initobj":
            if let t = i.token {
                let addr = pop(&stack, at: at)
                statement(deref(addr, at: at).tokens + [CExpr.text(" = ", at), CodeToken(kind: .keyword, text: "default", address: at), CExpr.text("(", at), typeToken(t, at: at).token, CExpr.text(")", at)],
                          &stack, &stmts, writes: addr.refOf?.e.variable, at: at)
            }
        case "ldobj": push(deref(pop(&stack, at: at), at: at, type: i.token.map { md.tokenName($0) }))
        case _ where m.hasPrefix("ldind."): push(deref(pop(&stack, at: at), at: at))
        case "stobj", _ where m.hasPrefix("stind."):
            let v = pop(&stack, at: at), addr = pop(&stack, at: at)
            statement(deref(addr, at: at).tokens + [CExpr.text(" = ", at)] + v.tokens, &stack, &stmts, writes: addr.refOf?.e.variable, at: at)
        case "cpobj":
            let src = pop(&stack, at: at), dst = pop(&stack, at: at)
            statement(deref(dst, at: at).tokens + [CExpr.text(" = ", at)] + deref(src, at: at).tokens, &stack, &stmts, at: at)
        case "cpblk", "initblk":
            let args = popN(3, &stack, at: at)
            statement([CodeToken(kind: .function, text: m == "cpblk" ? "Unsafe.CopyBlock" : "Unsafe.InitBlock", address: at)] + CExpr.argumentList(args, at: at), &stack, &stmts, at: at)
        case "localloc":
            let n = pop(&stack, at: at)
            var e = CExpr(tokens: [CodeToken(kind: .keyword, text: "stackalloc ", address: at), CodeToken(kind: .type, text: "byte", address: at), CExpr.text("[", at)] + n.tokens + [CExpr.text("]", at)], prec: 16, type: "byte*")
            e.sideEffect = true
            push(e)
        case "arglist": push(.atom(.keyword, "__arglist", at: at))
        case "mkrefany": push(CExpr(tokens: [CodeToken(kind: .keyword, text: "__makeref", address: at)] + CExpr.argumentList([deref(pop(&stack, at: at), at: at)], at: at), prec: 16, type: "typedref"))
        case "refanyval":
            let v = pop(&stack, at: at)
            push(ref(CExpr(tokens: [CodeToken(kind: .keyword, text: "__refvalue", address: at), CExpr.text("(", at)] + v.tokens + [CExpr.text(", ", at), typeToken(i.token ?? 0, at: at).token, CExpr.text(")", at)], prec: 16), at: at))
        case "refanytype": push(CExpr(tokens: [CodeToken(kind: .keyword, text: "__reftype", address: at)] + CExpr.argumentList([pop(&stack, at: at)], at: at), prec: 16))
        case "ret":
            if method.signature.returnType == "void" { return .ret(nil) }
            return .ret(coerce(pop(&stack, at: at), to: method.signature.returnType, at: at))
        case "throw": return .throwing(pop(&stack, at: at))
        case "rethrow": return .throwing(nil)
        case "endfinally": return .endFinally
        case "endfilter": return .endFilter(pop(&stack, at: at))
        case "leave", "leave.s": stack.removeAll(); return .leave(i.branchTargets.first ?? 0)
        case "br", "br.s": return .jump(i.branchTargets.first ?? 0)
        case "brtrue", "brtrue.s", "brfalse", "brfalse.s":
            let v = truth(pop(&stack, at: at), at: at)
            return .cond(m.hasPrefix("brtrue") ? v : v.negated(at: at), taken: i.branchTargets[0], fall: i.offset + i.length)
        case "beq", "beq.s": return cond("==")
        case "bne.un", "bne.un.s": return cond("!=")
        case "bge", "bge.s", "bge.un", "bge.un.s": return cond(">=")
        case "bgt", "bgt.s", "bgt.un", "bgt.un.s": return cond(">")
        case "ble", "ble.s", "ble.un", "ble.un.s": return cond("<=")
        case "blt", "blt.s", "blt.un", "blt.un.s": return cond("<")
        case "switch":
            let v = pop(&stack, at: at)
            return .switchTable(v, i.branchTargets, fall: i.offset + i.length)
        case "jmp":
            statement([CodeToken(kind: .keyword, text: "jmp ", address: at), CodeToken(kind: .function, text: i.token.map { md.memberName($0) } ?? "?", address: at)], &stack, &stmts, at: at)
            return .ret(nil)
        default:
            stmts.append([CodeToken(kind: .error, text: "/* \(m) */", address: at)])
            warnings.append("unhandled CIL instruction \(m) at \(i.label)")
        }
        return nil
    }

    mutating func call(_ i: CILInstruction, _ c: Callee, _ stack: inout [CExpr], _ stmts: inout [[CodeToken]]) -> Terminator? {
        let at = i.address
        let params = c.sig.parameters.filter { $0 != "..." }
        var args = popN(params.count, &stack, at: at)
        for k in args.indices { args[k] = coerce(args[k], to: params[k], at: at) }
        let isNew = i.mnemonic == "newobj"
        let recv: CExpr? = c.sig.hasThis && !isNew ? pop(&stack, at: at) : nil
        let fn = CodeToken(kind: .function, text: c.name, address: at, target: c.target)
        func finish(_ tokens: [CodeToken], type: String?, prec: Int = 16) -> Terminator? {
            var e = CExpr(tokens: tokens, prec: prec, type: type)
            e.sideEffect = true
            if type == "void" || type == nil { statement(tokens, &stack, &stmts, at: at) } else { stack.append(e) }
            return nil
        }
        let generic = c.generic.isEmpty ? [] : [CExpr.text(c.generic, at)]
        if isNew {
            let t = [CodeToken(kind: .keyword, text: "new ", address: at), CodeToken(kind: .type, text: names.type(c.owner), address: at, target: c.target)]
            return finish(t + CExpr.argumentList(args, at: at), type: c.owner)
        }
        if c.name == ".ctor", let r = recv {
            if r.variable == "this" {
                let word = c.owner == ownerFull ? "this" : "base"
                return finish([CodeToken(kind: .keyword, text: word, address: at, target: c.target)] + CExpr.argumentList(args, at: at), type: "void")
            }
            let t = lvalue(r).tokens + [CExpr.text(" = ", at), CodeToken(kind: .keyword, text: "new ", address: at), CodeToken(kind: .type, text: names.type(c.owner), address: at, target: c.target)]
            return finish(t + CExpr.argumentList(args, at: at), type: "void")
        }
        if c.name == ".cctor" { return finish([CodeToken(kind: .comment, text: "/* static constructor */", address: at)], type: "void") }
        let owner: [CodeToken] = recv.map { lvalue($0).wrapped(16, at: at) + [CExpr.text(".", at)] } ?? ownerPrefix(c.owner, at: at)
        // Properties, indexers and events.
        if c.name.hasPrefix("get_"), c.name.count > 4 {
            let prop = CodeToken(kind: .function, text: String(c.name.dropFirst(4)), address: at, target: c.target)
            if args.isEmpty { return finish(owner + [prop], type: c.sig.returnType) }
            if c.name == "get_Item", let r = recv { return finish(lvalue(r).wrapped(16, at: at) + CExpr.argumentList(args, at: at, open: "[", close: "]"), type: c.sig.returnType) }
        }
        if c.name.hasPrefix("set_"), c.name.count > 4, c.sig.returnType == "void", let v = args.last {
            if args.count == 1 {
                return finish(owner + [CodeToken(kind: .function, text: String(c.name.dropFirst(4)), address: at, target: c.target), CExpr.text(" = ", at)] + v.tokens, type: "void")
            }
            if c.name == "set_Item", let r = recv {
                return finish(lvalue(r).wrapped(16, at: at) + CExpr.argumentList(Array(args.dropLast()), at: at, open: "[", close: "]") + [CExpr.text(" = ", at)] + v.tokens, type: "void")
            }
        }
        if (c.name.hasPrefix("add_") || c.name.hasPrefix("remove_")), args.count == 1, c.sig.returnType == "void" {
            let add = c.name.hasPrefix("add_")
            let ev = CodeToken(kind: .function, text: String(c.name.dropFirst(add ? 4 : 7)), address: at, target: c.target)
            return finish(owner + [ev, CExpr.text(add ? " += " : " -= ", at)] + args[0].tokens, type: "void")
        }
        // Operators and string concatenation.
        if recv == nil, let (op, prec) = Self.operators[c.name], args.count == 2 {
            var e = CSharpNames.primitives.contains(c.sig.returnType) && prec >= 9 && prec <= 10
                ? CExpr.compare(args[0], op, args[1], at: at) : CExpr.binary(args[0], op, args[1], prec: prec, at: at, type: c.sig.returnType)
            e.sideEffect = args.contains { $0.sideEffect }
            stack.append(e)
            return nil
        }
        if recv == nil, c.name == "op_Implicit" || c.name == "op_Explicit", args.count == 1 {
            let to = c.sig.returnType
            stack.append(c.name == "op_Implicit" ? CExpr(tokens: args[0].tokens, prec: args[0].prec, type: to) : .cast(to, display: names.type(to), args[0], at: at))
            return nil
        }
        if recv == nil, c.owner == "System.String", c.name == "Concat", (2...4).contains(args.count), params.allSatisfy({ $0 == "string" || $0 == "object" }) {
            var e = args[0]
            for a in args.dropFirst() { e = .binary(e, "+", a, prec: 12, at: at, type: "string") }
            e.sideEffect = args.contains { $0.sideEffect }
            stack.append(e)
            return nil
        }
        return finish(owner + [fn] + generic + CExpr.argumentList(args, at: at), type: c.sig.returnType)
    }
}
