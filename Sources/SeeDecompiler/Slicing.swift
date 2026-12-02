public import SeeCore
import SeeAnalysis

/// What to slice from in the seed function.
public enum SliceSeed: Sendable, Hashable {
    /// A token of the decompiled function (0-based line and token index).
    case token(TokenRef)
    /// A variable by name; `line` (0-based) limits the seed to its occurrences there.
    case variable(String, line: Int?)

    var description: String {
        switch self {
        case .token(let r): "token \(r.token) of line \(r.line + 1)"
        case .variable(let n, let line): line.map { "\(n) on line \($0 + 1)" } ?? n
        }
    }
}

/// A taint source.
public enum TaintSource: Sendable, Hashable {
    /// Parameter `index` (0-based) of the function at `function`.
    case argument(function: Address, index: Int)
    /// The return value of every call to a function with this name (e.g. "recv", "read").
    case callReturn(callee: String)
    /// The variable passed as argument `index` (0-based) to calls of `callee` (an output buffer,
    /// such as `read`'s second argument): its later uses are tainted.
    case callArgument(callee: String, index: Int)

    public var description: String {
        switch self {
        case .argument(let f, let i): "argument \(i) of \(f.hex)"
        case .callReturn(let c): "return value of \(c)"
        case .callArgument(let c, let i): "argument \(i) of \(c)"
        }
    }
}

/// A call reached by tainted data.
public struct TaintSink: Sendable, Codable, Hashable {
    public var function: Address
    public var functionName: String
    public var callSite: Address
    public var callee: String
    public var calleeAddress: Address?
    /// Tainted argument indices (0-based).
    public var arguments: [Int]
    /// 0-based pseudocode line of the call, when found.
    public var line: Int?
    /// Functions the taint went through, from the source's function to this one.
    public var path: [Address]
}

public struct TaintResult: Sendable, Codable, Hashable {
    public var source: String
    public var sinks: [TaintSink]
    public var functions: [FunctionSlice]
}

extension Decompiler {
    /// Decompile with the def-use graph (always on the Ghidra backend, which exports it).
    public func decompileWithDataFlow(_ address: Address) throws(SeeError) -> DecompiledFunction {
        let backend = availableBackends.contains("ghidra") ? "ghidra" : nil
        let f = try decompile(address, options: DecompileOptions(includeDataFlow: true), backend: backend)
        guard f.dataFlow != nil else {
            throw .capabilityUnavailable("the \(f.backend) backend does not export data flow for slicing")
        }
        return f
    }

    /// Data-flow slice from `seed` in the function at `function`. `depth` > 0 follows arguments
    /// into callees and return values into callers (forward), or return values into callees and
    /// parameters into callers (backward), that many calls deep.
    public func slice(function: Address, seed: SliceSeed, direction: SliceDirection, depth: Int = 0) throws(SeeError) -> SliceResult {
        let f = try decompileWithDataFlow(function)
        let local: LocalSlice?
        switch seed {
        case .token(let r): local = DataFlowSlicer.seed(for: r, in: f)
        case .variable(let n, let line): local = DataFlowSlicer.seed(variable: n, line: line, in: f)
        }
        guard let local, !local.isEmpty else {
            throw .notFound("no data-flow variable for \(seed.description) in \(f.name)")
        }
        var walker = Walker(decompiler: self, direction: direction, maxDepth: direction == .defUse ? 0 : max(0, depth))
        walker.run(f, seed: local, depth: 0, via: "seed", path: [f.address])
        return SliceResult(direction: direction, seed: seed.description, functions: walker.slices)
    }

    /// Forward taint from `source` across the call graph, `depth` calls deep. Every call reached
    /// with tainted arguments is a sink; `sinks` (names) keeps only those callees.
    public func taint(_ source: TaintSource, depth: Int = 3, sinks: Set<String> = []) throws(SeeError) -> TaintResult {
        var walker = Walker(decompiler: self, direction: .forward, maxDepth: max(0, depth))
        walker.collectSinks = true
        var sourceText = source.description
        switch source {
        case .argument(let fn, let index):
            let f = try decompileWithDataFlow(fn)
            sourceText = "argument \(index) of \(f.name)"
            let seed = Walker.paramSeed(f, index: index)
            guard !seed.isEmpty else { throw .notFound("\(f.name) has no parameter \(index) in the decompiled code") }
            walker.run(f, seed: seed, depth: 0, via: "source: \(source.description)", path: [fn])
        case .callReturn(let callee), .callArgument(let callee, _):
            let argIndex: Int? = if case .callArgument(_, let i) = source { i } else { nil }
            let callers = callersOf(named: callee)
            guard !callers.isEmpty else { throw .notFound("no calls to \(callee) found") }
            for caller in callers {
                guard let f = try? decompileWithDataFlow(caller), let g = f.dataFlow else { continue }
                var seed = LocalSlice()
                for op in g.ops where op.opcode == DataFlowGraph.Opcode.call {
                    guard let t = op.target, Self.sameFunctionName(calleeName(t), callee) else { continue }
                    if let argIndex {
                        guard op.inputs.count > argIndex + 1, op.inputs[argIndex + 1] >= 0 else { continue }
                        seed.varnodes.formUnion(Walker.sameVariable(g, op.inputs[argIndex + 1]))
                        seed.varnodes.formUnion(Walker.sameExpression(g, op.inputs[argIndex + 1]))
                        walker.excludedSinks.insert(op.address)
                    } else if op.output >= 0 {
                        seed.varnodes.insert(op.output)
                    }
                }
                if !seed.isEmpty { walker.run(f, seed: seed, depth: 0, via: "source: \(source.description)", path: [caller]) }
            }
        }
        let found = sinks.isEmpty ? walker.sinks : walker.sinks.filter { s in sinks.contains { Self.sameFunctionName(s.callee, $0) } }
        return TaintResult(source: sourceText, sinks: found, functions: walker.slices)
    }

    /// Display name of a call target (import stubs resolve to their import).
    func calleeName(_ target: Address) -> String {
        if let f = program.function(at: target), let imp = f.importName { return Demangler.displayName(imp) }
        return program.name(at: target) ?? target.hex
    }

    /// "_recv", "recv@plt", "j_recv" and "recv" all name recv.
    public static func sameFunctionName(_ a: String, _ b: String) -> Bool {
        func norm(_ s: String) -> String {
            var n = Substring(s)
            if let at = n.firstIndex(of: "@") { n = n[..<at] }
            for p in ["__imp_", "_imp__", "PTR_", "j_", "imp."] where n.hasPrefix(p) { n = n.dropFirst(p.count) }
            while n.hasPrefix("_") { n = n.dropFirst() }
            if n.hasSuffix("$UNIX2003") { n = n.dropLast(9) }
            return String(n)
        }
        return norm(a) == norm(b)
    }

    /// Functions calling something named `name`.
    func callersOf(named name: String) -> [Address] {
        var targets = Set<Address>()
        for f in program.functions() {
            if let imp = f.importName, Self.sameFunctionName(Demangler.displayName(imp), name) || Self.sameFunctionName(imp, name) { targets.insert(f.address) }
            else if let n = program.name(at: f.address), Self.sameFunctionName(n, name) { targets.insert(f.address) }
        }
        var callers = Set<Address>()
        for t in targets {
            for r in program.xrefs(to: t) where r.kind == .call || r.kind == .jump {
                if let c = program.function(containing: r.from) { callers.insert(c.address) }
            }
        }
        return callers.sorted()
    }

    /// Interprocedural worklist shared by slices and taint.
    struct Walker {
        let decompiler: Decompiler
        let direction: SliceDirection
        let maxDepth: Int
        var collectSinks = false
        /// Call sites never reported as sinks (the taint source calls).
        var excludedSinks = Set<Address>()
        var slices: [FunctionSlice] = []
        var sinks: [TaintSink] = []
        private var sliceIndex: [Address: Int] = [:]
        private var seen = Set<SeenKey>()
        private var sinkIndex: [Address: Int] = [:]
        private var cache: [Address: DecompiledFunction] = [:]

        struct SeenKey: Hashable { var function: Address; var varnodes: Set<Int32>; var ops: Set<Int32> }

        init(decompiler: Decompiler, direction: SliceDirection, maxDepth: Int) {
            self.decompiler = decompiler
            self.direction = direction
            self.maxDepth = maxDepth
        }

        mutating func load(_ a: Address) -> DecompiledFunction? {
            if let f = cache[a] { return f }
            guard decompiler.program.function(at: a)?.importName == nil,
                  let f = try? decompiler.decompileWithDataFlow(a) else { return nil }
            cache[a] = f
            return f
        }

        /// Every non-constant varnode of `v`'s high variable.
        static func sameVariable(_ g: DataFlowGraph, _ v: Int32) -> Set<Int32> {
            guard Int(v) < g.varnodes.count else { return [] }
            let h = g.varnodes[Int(v)].high
            var out: Set<Int32> = [v]
            guard h >= 0 else { return out }
            for (i, w) in g.varnodes.enumerated() where w.high == h && !w.isConstant { out.insert(Int32(i)) }
            return out
        }

        /// Varnodes that recompute the same address expression as `v` (`&buf` is rebuilt from the
        /// stack pointer at every use): same opcode over the same inputs / constants.
        static func sameExpression(_ g: DataFlowGraph, _ v: Int32) -> Set<Int32> {
            func key(_ v: Int32) -> String? {
                guard Int(v) < g.varnodes.count else { return nil }
                let d = g.varnodes[Int(v)].defOp
                guard d >= 0 else { return nil }
                let op = g.ops[Int(d)]
                guard op.opcode != DataFlowGraph.Opcode.call, op.opcode != DataFlowGraph.Opcode.callInd,
                      op.opcode != DataFlowGraph.Opcode.multiequal, op.opcode != DataFlowGraph.Opcode.indirect,
                      op.opcode != 2 /* LOAD */ else { return nil }
                let ins = op.inputs.map { i -> String in
                    guard i >= 0, Int(i) < g.varnodes.count else { return "?" }
                    let w = g.varnodes[Int(i)]
                    return w.isConstant ? "c\(w.offset):\(w.size)" : "v\(i)"
                }
                return "\(op.opcode)(\(ins.joined(separator: ",")))"
            }
            guard let k = key(v) else { return [v] }
            var out: Set<Int32> = [v]
            for i in g.varnodes.indices where key(Int32(i)) == k { out.insert(Int32(i)) }
            return out
        }

        /// Varnodes of parameter `index`.
        static func paramSeed(_ f: DecompiledFunction, index: Int) -> LocalSlice {
            guard let g = f.dataFlow else { return LocalSlice() }
            var s = LocalSlice()
            for (i, v) in g.varnodes.enumerated() where v.param == Int32(index) { s.varnodes.insert(Int32(i)) }
            return s
        }

        mutating func run(_ f: DecompiledFunction, seed: LocalSlice, depth: Int, via: String, path: [Address]) {
            guard let g = f.dataFlow else { return }
            let key = SeenKey(function: f.address, varnodes: seed.varnodes, ops: seed.ops)
            guard seen.insert(key).inserted else { return }
            let s = DataFlowSlicer.compute(direction, g, from: seed)
            var projected = DataFlowSlicer.project(s, direction: direction, in: f)
            projected.depth = depth
            projected.via = via
            merge(projected)
            if collectSinks { recordSinks(f, g, s, path: path) }
            guard depth < maxDepth else { return }
            switch direction {
            case .forward: followForward(f, g, s, depth: depth, path: path)
            case .backward: followBackward(f, g, s, depth: depth, path: path)
            case .defUse: break
            }
        }

        private mutating func merge(_ p: FunctionSlice) {
            if let i = sliceIndex[p.function] {
                var e = slices[i]
                e.lines = Array(Set(e.lines).union(p.lines)).sorted()
                e.tokens = Array(Set(e.tokens).union(p.tokens)).sorted()
                e.addresses = Array(Set(e.addresses).union(p.addresses)).sorted()
                e.definitionLines = Array(Set(e.definitionLines).union(p.definitionLines)).sorted()
                slices[i] = e
            } else {
                sliceIndex[p.function] = slices.count
                slices.append(p)
            }
        }

        private mutating func recordSinks(_ f: DecompiledFunction, _ g: DataFlowGraph, _ s: LocalSlice, path: [Address]) {
            for o in s.ops.sorted() {
                let op = g.ops[Int(o)]
                guard op.opcode == DataFlowGraph.Opcode.call || op.opcode == DataFlowGraph.Opcode.callInd,
                      !excludedSinks.contains(op.address) else { continue }
                let args = op.inputs.enumerated().dropFirst().filter { s.varnodes.contains($0.element) }.map { $0.offset - 1 }
                guard !args.isEmpty else { continue }
                let callee = op.target.map(decompiler.calleeName) ?? "(indirect)"
                let line = f.lines.firstIndex { l in l.tokens.contains { $0.dataFlowOp == o } }
                if let i = sinkIndex[op.address] {
                    sinks[i].arguments = Array(Set(sinks[i].arguments).union(args)).sorted()
                } else {
                    sinkIndex[op.address] = sinks.count
                    sinks.append(TaintSink(function: f.address, functionName: f.name, callSite: op.address, callee: callee,
                                           calleeAddress: op.target, arguments: args, line: line, path: path))
                }
            }
        }

        /// Forward: tainted call arguments flow into callee parameters; a tainted return value
        /// flows into every caller's call result.
        private mutating func followForward(_ f: DecompiledFunction, _ g: DataFlowGraph, _ s: LocalSlice, depth: Int, path: [Address]) {
            for o in s.ops.sorted() {
                let op = g.ops[Int(o)]
                if op.opcode == DataFlowGraph.Opcode.call, let t = op.target {
                    for (k, v) in op.inputs.enumerated().dropFirst() where s.varnodes.contains(v) {
                        guard let callee = load(t) else { continue }
                        let seed = Walker.paramSeed(callee, index: k - 1)
                        if !seed.isEmpty {
                            run(callee, seed: seed, depth: depth + 1, via: "argument \(k - 1) of call at \(op.address.hex) in \(f.name)", path: path + [t])
                        }
                    }
                } else if op.opcode == DataFlowGraph.Opcode.ret, op.inputs.dropFirst().contains(where: { s.varnodes.contains($0) }) {
                    intoCallers(of: f, depth: depth, path: path, via: "return value of \(f.name)") { g, callOp in
                        g.ops[Int(callOp)].output >= 0 ? LocalSlice(varnodes: [g.ops[Int(callOp)].output]) : nil
                    }
                }
            }
        }

        /// Backward: a call result comes from the callee's return values; a parameter comes
        /// from every caller's argument.
        private mutating func followBackward(_ f: DecompiledFunction, _ g: DataFlowGraph, _ s: LocalSlice, depth: Int, path: [Address]) {
            for v in s.varnodes.sorted() {
                let vn = g.varnodes[Int(v)]
                if vn.defOp >= 0 {
                    let op = g.ops[Int(vn.defOp)]
                    guard op.opcode == DataFlowGraph.Opcode.call, op.output == v, let t = op.target, let callee = load(t),
                          let cg = callee.dataFlow else { continue }
                    var seed = LocalSlice()
                    for (i, r) in cg.ops.enumerated() where r.opcode == DataFlowGraph.Opcode.ret && r.inputs.count > 1 {
                        seed.ops.insert(Int32(i))
                    }
                    if !seed.isEmpty {
                        run(callee, seed: seed, depth: depth + 1, via: "return value of call at \(op.address.hex) in \(f.name)", path: path + [t])
                    }
                } else if vn.isInput, vn.param >= 0 {
                    let index = Int(vn.param)
                    intoCallers(of: f, depth: depth, path: path, via: "argument \(index) of \(f.name)") { g, callOp in
                        let ins = g.ops[Int(callOp)].inputs
                        return ins.count > index + 1 && ins[index + 1] >= 0 ? LocalSlice(varnodes: [ins[index + 1]]) : nil
                    }
                }
            }
        }

        private mutating func intoCallers(of f: DecompiledFunction, depth: Int, path: [Address], via: String,
                                          seed: (DataFlowGraph, Int32) -> LocalSlice?) {
            let program = decompiler.program
            // Tail calls (`b f`) are calls too.
            let sites = program.xrefs(to: f.address).filter { $0.kind == .call || $0.kind == .jump }
            var byCaller: [Address: Set<Address>] = [:]
            for r in sites { if let c = program.function(containing: r.from) { byCaller[c.address, default: []].insert(r.from) } }
            for (caller, calls) in byCaller.sorted(by: { $0.key < $1.key }) {
                guard let cf = load(caller), let cg = cf.dataFlow else { continue }
                var s = LocalSlice()
                for (i, op) in cg.ops.enumerated() where op.opcode == DataFlowGraph.Opcode.call && op.target == f.address && calls.contains(op.address) {
                    if let one = seed(cg, Int32(i)) { s.varnodes.formUnion(one.varnodes); s.ops.formUnion(one.ops) }
                }
                if !s.isEmpty { run(cf, seed: s, depth: depth + 1, via: "\(via) at its call in \(cf.name)", path: path + [caller]) }
            }
        }
    }
}
