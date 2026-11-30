public import SeeCore
public import SeeSleigh

// The native pipeline:
//   lift → IR passes → lowering (per-block statements) → structurer → AST passes → emit
// Each stage is a small protocol so a session can replace or extend one stage in its own files
// and add one line to `NPipeline.standard`.

/// Rewrites the IR in place (SSA, propagation, dead code, ABI, variables).
public protocol NativePass: Sendable {
    var name: String { get }
    func run(_ f: inout NFunction)
}

/// Arranges lowered blocks into structured statements.
public protocol NStructurer: Sendable {
    func structure(_ f: NFunction, _ code: [NBlockCode]) -> [NStmt]
}

/// Rewrites the structured statements (cleanup, naming).
public protocol NASTPass: Sendable {
    var name: String { get }
    func run(_ body: inout [NStmt], _ f: NFunction)
}

public struct NPipeline: Sendable {
    public var irPasses: [any NativePass]
    public var structurer: any NStructurer
    public var astPasses: [any NASTPass]

    public init(irPasses: [any NativePass], structurer: any NStructurer, astPasses: [any NASTPass]) {
        self.irPasses = irPasses
        self.structurer = structurer
        self.astPasses = astPasses
    }

    /// The pipeline the backend runs. Sessions register their passes here, in order.
    public static var standard: NPipeline {
        NPipeline(
            irPasses: [
                StackFramePass(),
                ABIPass(),
                SSAPass(),
                SimplifyPass(),
                CoalescePass(),
                SwitchPass(),
            ],
            structurer: RegionStructurer(),
            astPasses: [
                RegisterNamingPass(),
            ])
    }

    public struct Timing: Sendable {
        public var stage: String
        public var seconds: Double
    }

    public func run(_ f: inout NFunction) -> (body: [NStmt], timings: [Timing]) {
        var timings: [Timing] = []
        let clock = ContinuousClock()
        func time<R>(_ stage: String, _ body: () -> R) -> R {
            let t0 = clock.now
            let r = body()
            let d = clock.now - t0
            timings.append(Timing(stage: stage, seconds: Double(d.components.seconds) + Double(d.components.attoseconds) * 1e-18))
            return r
        }
        for p in irPasses { time(p.name) { p.run(&f) } }
        let lowered = f
        let code = time("lower") { NLowering.lower(lowered) }
        var body = time("structure") { structurer.structure(lowered, code) }
        for p in astPasses { time(p.name) { p.run(&body, lowered) } }
        return (body, timings)
    }
}

// MARK: Phase 0 passes

/// Folds SLEIGH temporaries into their single use inside the same instruction, so
/// `t1 = x1 + 8; x0 = *t1` prints as `x0 = *(x1 + 8)`. Superseded by the dataflow passes
/// (SSA + simplify), which fold across instructions.
public struct TempFoldPass: NativePass {
    public let name = "temp-fold"
    public init() {}

    public func run(_ f: inout NFunction) {
        for b in f.blocks.indices {
            let ids = f.blocks[b].ops
            for (k, id) in ids.enumerated() {
                let op = f.ops[Int(id)]
                guard !op.dead, op.output >= 0, f[op.output].kind == .temp else { continue }
                var uses = 0
                var clobber = false
                var sawClobber = false
                for j in ids[(k + 1)...] {
                    let u = f.ops[Int(j)]
                    if u.address != op.address { break }
                    if u.dead { continue }
                    let n = u.inputs.lazy.filter { $0 == op.output }.count
                    if n > 0 { uses += n; clobber = clobber || sawClobber }
                    if u.output == op.output { break }
                    switch u.opcode {
                    case .store, .call, .callind, .callother: sawClobber = true
                    default: break
                    }
                }
                if uses == 1, !(clobber && op.opcode == .load) { f.ops[Int(id)].fold = true }
            }
        }
    }
}

/// Labels and gotos in block order. Always correct; the region structurer replaces it.
public struct FlatStructurer: NStructurer {
    public init() {}

    public func structure(_ f: NFunction, _ code: [NBlockCode]) -> [NStmt] {
        var out: [NStmt] = []
        for (i, c) in code.enumerated() {
            out.append(.label(NBlockID(i)))
            out.append(contentsOf: c.body)
            let next = i + 1 < code.count ? NBlockID(i + 1) : -1
            switch c.terminator {
            case .goto(let t, _)? where t == next: break
            case .branch(let cond, let taken, let at)?:
                out.append(.branch(cond, taken: taken, at: at))
                let ft = f.blocks[i].fallthroughBlock
                if ft >= 0, ft != next { out.append(.goto(ft, at: at)) }
            case let t?: out.append(t)
            case nil: break
            }
        }
        return NStmt.removingUnusedLabels(out)
    }
}

extension NStmt {
    /// Drops `.label` statements no goto/branch refers to.
    public static func removingUnusedLabels(_ body: [NStmt]) -> [NStmt] {
        var used = Set<NBlockID>()
        func scan(_ s: [NStmt]) {
            for st in s {
                switch st {
                case .goto(let t, _), .branch(_, let t, _): used.insert(t)
                case .if(_, let a, let b): scan(a); scan(b)
                case .while(_, let a), .doWhile(let a, _), .loop(let a): scan(a)
                case .switch(_, let cs, let d): cs.forEach { scan($0.body) }; scan(d)
                default: break
                }
            }
        }
        scan(body)
        func filter(_ s: [NStmt]) -> [NStmt] {
            s.compactMap { st in
                switch st {
                case .label(let l): used.contains(l) ? st : nil
                case .if(let c, let a, let b): .if(c, then: filter(a), else: filter(b))
                case .while(let c, let a): .while(c, filter(a))
                case .doWhile(let a, let c): .doWhile(filter(a), c)
                case .loop(let a): .loop(filter(a))
                case .switch(let e, let cs, let d):
                    .switch(e, cs.map { NCase(values: $0.values, body: filter($0.body)) }, default: filter(d))
                default: st
                }
            }
        }
        return filter(body)
    }
}

// MARK: Lowering

/// IR → statements per block. Folded ops become sub-expressions of their single use.
/// MULTIEQUAL and INDIRECT are skipped: SSA passes must leave values that name the same
/// variable (via `variableOf`) on both sides of a phi before lowering.
public enum NLowering {
    public static func lower(_ f: NFunction) -> [NBlockCode] {
        var blockAt: [Address: NBlockID] = [:]
        for (i, b) in f.blocks.enumerated() { blockAt[b.start] = NBlockID(i) }
        return f.blocks.indices.map { lowerBlock(f, NBlockID($0), blockAt) }
    }

    /// Leaf expression for a value read.
    public static func leaf(_ f: NFunction, _ id: NValueID) -> NExpr {
        let v = f[id]
        if let vi = f.variableOf[id] {
            let variable = f.variables[Int(vi)]
            let kind: NExpr.VarKind = switch variable.kind {
            case .parameter: .parameter
            case .stack: .stack
            default: .local
            }
            return .variable(variable.name, kind: kind, size: variable.size)
        }
        switch v.kind {
        case .constant: return .constant(v.loc.offset, size: v.loc.size)
        case .memory: return .load(.address(v.loc.offset, size: Int32(f.arch.pointerSize)), size: v.loc.size)
        case .register:
            var n = f.arch.registerNames[v.loc] ?? "r\(String(v.loc.offset, radix: 16))_\(v.loc.size)"
            if v.version > 0 { n += "_\(v.version)" }
            return .variable(n, kind: .register, size: v.loc.size)
        case .temp: return .variable("t\(String(v.loc.offset, radix: 16))" + (v.version > 0 ? "_\(v.version)" : ""), kind: .temp, size: v.loc.size)
        case .stack: return .variable("stack_\(String(v.loc.offset, radix: 16))", kind: .stack, size: v.loc.size)
        case .other: return .variable("space\(v.loc.space)_\(String(v.loc.offset, radix: 16))", kind: .temp, size: v.loc.size)
        }
    }

    static func lowerBlock(_ f: NFunction, _ b: NBlockID, _ blockAt: [Address: NBlockID]) -> NBlockCode {
        var pending: [NValueID: NExpr] = [:]
        var body: [NStmt] = []
        var terminator: NStmt?

        func operand(_ id: NValueID) -> NExpr {
            if let e = pending.removeValue(forKey: id) { return e }
            return leaf(f, id)
        }
        func outSize(_ op: NOp) -> Int32 { op.output >= 0 ? f[op.output].loc.size : 0 }
        func assign(_ op: NOp, _ e: NExpr) {
            guard op.output >= 0 else { body.append(.expr(e, at: op.address)); return }
            if op.fold { pending[op.output] = e; return }
            let o = f[op.output]
            if o.kind == .memory, f.variableOf[op.output] == nil {
                body.append(.store(.address(o.loc.offset, size: Int32(f.arch.pointerSize)), e, size: o.loc.size, at: op.address))
            } else {
                body.append(.assign(leaf(f, op.output), e, at: op.address))
            }
        }
        func callTarget(_ op: NOp) -> NExpr {
            let t = f[op.inputs[0]]
            return op.opcode == .call ? .address(t.loc.offset, size: Int32(f.arch.pointerSize)) : operand(op.inputs[0])
        }

        let ids = f.blocks[Int(b)].ops.filter { !f.ops[Int($0)].dead }
        for (k, id) in ids.enumerated() {
            let op = f.ops[Int(id)]
            let isLast = k == ids.count - 1
            switch op.opcode {
            case .multiequal, .indirect:
                continue
            case .copy:
                assign(op, operand(op.inputs[0]))
            case .load:
                assign(op, .load(operand(op.inputs[1]), size: outSize(op)))
            case .store:
                let value = operand(op.inputs[2])
                let addr = operand(op.inputs[1])
                body.append(.store(addr, value, size: f[op.inputs[2]].loc.size, at: op.address))
            case .branch:
                let dst = f[op.inputs[0]]
                if dst.kind == .constant {
                    body.append(.comment("p-code relative branch"))
                } else if let t = blockAt[dst.loc.offset] {
                    if isLast { terminator = .goto(t, at: op.address) } else { body.append(.goto(t, at: op.address)) }
                } else {
                    // Branch out of the function: a tail call.
                    let call = NExpr.call(target: .address(dst.loc.offset, size: Int32(f.arch.pointerSize)), args: [], size: 0)
                    terminator = .return(call, at: op.address)
                }
            case .cbranch:
                let dst = f[op.inputs[0]]
                let cond = operand(op.inputs[1])
                if dst.kind != .constant, let t = blockAt[dst.loc.offset] {
                    if isLast { terminator = .branch(cond, taken: t, at: op.address) }
                    else { body.append(.branch(cond, taken: t, at: op.address)) }
                } else {
                    body.append(.comment("unresolved conditional branch"))
                }
            case .branchind:
                let target = operand(op.inputs[0])
                switch f.indirectJumps[b] {
                case .trap?:
                    if case .intrinsic = target { body.append(.expr(target, at: op.address)) }
                    terminator = .return(nil, at: op.address)
                case .tailCall?:
                    terminator = .return(.call(target: target, args: [], size: 0), at: op.address)
                case nil:
                    terminator = .gotoIndirect(target, at: op.address)
                }
            case .call, .callind:
                let info = f.calls[id]
                let target = callTarget(op)
                let args = info?.args.map(operand) ?? []
                let result = info?.result ?? -1
                let size = result >= 0 ? f[result].loc.size : 0
                let call = NExpr.call(target: target, args: args, size: size)
                if result >= 0 {
                    body.append(.assign(leaf(f, result), call, at: op.address))
                } else {
                    body.append(.expr(call, at: op.address))
                }
            case .callother:
                let name = f.arch.userOps[f[op.inputs[0]].loc.offset] ?? "callother"
                assign(op, .intrinsic(name, op.inputs.dropFirst().map(operand), size: outSize(op)))
            case .return:
                terminator = .return(f.returns[id].map(operand), at: op.address)
            default:
                assign(op, .op(op.opcode, op.inputs.map(operand), size: outSize(op)))
            }
        }
        if let sw = f.switches[b] {
            let at = ids.last.map { f.ops[Int($0)].address } ?? f.blocks[Int(b)].end
            var e = leaf(f, sw.index)
            if sw.indexSize < e.size { e = .op(.subpiece, [e, .constant(0, size: 4)], size: sw.indexSize) }
            terminator = .switch(e,
                                 sw.groups.map { NCase(values: $0.values, body: [.goto($0.target, at: at)]) },
                                 default: sw.defaultTarget >= 0 ? [.goto(sw.defaultTarget, at: at)] : [])
        } else if terminator == nil, f.blocks[Int(b)].fallthroughBlock >= 0 {
            terminator = .goto(f.blocks[Int(b)].fallthroughBlock, at: f.blocks[Int(b)].end)
        }
        return NBlockCode(body: body, terminator: terminator)
    }
}
