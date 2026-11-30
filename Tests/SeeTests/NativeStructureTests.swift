import Testing
import Foundation
@testable import SeeCore
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler

/// Region structurer: shapes on hand-built CFGs, semantic equivalence against the CFG on random
/// graphs (including irreducible ones), and /bin/ls end to end.
@Suite(.serialized) struct NativeStructureTests {
    enum T {
        case ret
        case go(NBlockID)
        /// `if (cN) goto taken; else goto fall`
        case br(NBlockID, NBlockID)
    }

    /// Block i has body `Bi` (a comment) unless listed in `empty`; branch conditions are `ci`.
    static func make(_ spec: [T], empty: Set<Int> = []) -> (NFunction, [NBlockCode]) {
        let arch = NArch(languageID: "test", pointerSize: 8, constSpace: 0, registerSpace: 1, tempSpace: 2, ramSpace: 3)
        var f = NFunction(address: 0x1000, name: "t", arch: arch)
        var code: [NBlockCode] = []
        for (i, t) in spec.enumerated() {
            let a = Address(0x1000 + i * 0x10)
            var b = NBlock(start: a, end: a + 0xc)
            let body: [NStmt] = empty.contains(i) ? [] : [.comment("B\(i)")]
            switch t {
            case .ret:
                code.append(NBlockCode(body: body, terminator: .return(nil, at: a)))
            case .go(let d):
                b.succs = [d]
                code.append(NBlockCode(body: body, terminator: .goto(d, at: a)))
            case .br(let tk, let ft):
                b.succs = tk == ft ? [tk] : [tk, ft]
                b.fallthroughBlock = ft
                code.append(NBlockCode(body: body, terminator: .branch(cond(i), taken: tk, at: a)))
            }
            f.blocks.append(b)
        }
        for (i, b) in f.blocks.enumerated() { for s in b.succs { f.blocks[Int(s)].preds.append(NBlockID(i)) } }
        return (f, code)
    }

    static func cond(_ i: Int) -> NExpr { .variable("c\(i)", kind: .register, size: 1) }

    // MARK: Compact shape printer

    static func shape(_ e: NExpr) -> String {
        switch e {
        case .variable(let n, _, _): return n
        case .op(.boolNegate, let a, _): return "!" + shape(a[0])
        case .op(.boolAnd, let a, _): return "(" + shape(a[0]) + "&&" + shape(a[1]) + ")"
        case .op(.boolOr, let a, _): return "(" + shape(a[0]) + "||" + shape(a[1]) + ")"
        default: return "?"
        }
    }

    static func shape(_ body: [NStmt]) -> String {
        body.map { s -> String in
            switch s {
            case .comment(let c): c
            case .return: "ret"
            case .break: "break"
            case .continue: "continue"
            case .goto(let b, _): "goto L\(b)"
            case .label(let b): "L\(b):"
            case .if(let c, let a, let e): "if(\(shape(c))){\(shape(a))}" + (e.isEmpty ? "" : "else{\(shape(e))}")
            case .while(let c, let a): "while(\(shape(c))){\(shape(a))}"
            case .doWhile(let a, let c): "do{\(shape(a))}while(\(shape(c)))"
            case .loop(let a): "loop{\(shape(a))}"
            default: "\(s)"
            }
        }.joined(separator: ";")
    }

    static func structured(_ spec: [T], empty: Set<Int> = []) -> String {
        let (f, code) = make(spec, empty: empty)
        return shape(RegionStructurer().structure(f, code))
    }

    // MARK: Shapes

    @Test func diamond() {
        // 0: if c0 → 2 else 1;  1 → 3;  2 → 3;  3: return
        #expect(Self.structured([.br(2, 1), .go(3), .go(3), .ret]) == "B0;if(!c0){B1}else{B2};B3;ret")
    }

    @Test func ifThen() {
        #expect(Self.structured([.br(2, 1), .go(2), .ret]) == "B0;if(!c0){B1};B2;ret")
    }

    @Test func nestedIf() {
        // 0: if c0 → 4 else 1;  1: if c1 → 3 else 2;  2 → 3;  3 → 4;  4: return
        #expect(Self.structured([.br(4, 1), .br(3, 2), .go(3), .go(4), .ret])
                == "B0;if(!c0){B1;if(!c1){B2};B3};B4;ret")
    }

    @Test func elseIfChain() {
        // 0: if c0 → 1 else 2;  2: if c2 → 3 else 4;  1,3,4 → 5
        #expect(Self.structured([.br(1, 2), .go(5), .br(3, 4), .go(5), .go(5), .ret])
                == "B0;if(!c0){B2;if(!c2){B4}else{B3}}else{B1};B5;ret")
    }

    @Test func whileLoop() {
        // 0 → 1;  1 (empty): if c1 → 3 else 2;  2 → 1;  3: return
        #expect(Self.structured([.go(1), .br(3, 2), .go(1), .ret], empty: [1]) == "B0;while(!c1){B2};B3;ret")
    }

    @Test func doWhileLoop() {
        // 0 → 1;  1: if c1 → 1 else 2;  2: return
        #expect(Self.structured([.go(1), .br(1, 2), .ret]) == "B0;do{B1}while(c1);B2;ret")
    }

    @Test func loopWithBreak() {
        // 0 → 1;  1: if c1 → 3 else 2;  2: if c2 → 3 else 1;  3: return
        #expect(Self.structured([.go(1), .br(3, 2), .br(3, 1), .ret])
                == "B0;do{B1;if(c1){break};B2}while(!c2);B3;ret")
    }

    @Test func loopWithContinueStaysInfinite() {
        // 0 → 1;  1: if c1 → 1 else 2 (continue);  2: if c2 → 3 else 1;  3: return
        let s = Self.structured([.go(1), .br(1, 2), .br(3, 1), .ret])
        #expect(s.hasPrefix("B0;loop{B1;"))
        #expect(!s.contains("goto"))
    }

    @Test func loopWithEarlyReturn() {
        // 0 → 1;  1: if c1 → 4 else 2;  2: if c2 → 3 else 1;  3: return;  4: return
        let s = Self.structured([.go(1), .br(4, 2), .br(3, 1), .ret, .ret])
        #expect(!s.contains("goto"))
        #expect(s.contains("ret") && s.contains("B3") && s.contains("B4"))
    }

    @Test func shortCircuitOr() {
        // 0: if c0 → 3 else 1;  1 (empty): if c1 → 3 else 2;  2 → 3;  3: return
        #expect(Self.structured([.br(3, 1), .br(3, 2), .go(3), .ret], empty: [1]) == "B0;if((!c0&&!c1)){B2};B3;ret")
    }

    @Test func shortCircuitAnd() {
        // 0: if c0 → 1 else 3;  1 (empty): if c1 → 2 else 3;  2 → 3;  3: return
        #expect(Self.structured([.br(1, 3), .br(2, 3), .go(3), .ret], empty: [1]) == "B0;if((c0&&c1)){B2};B3;ret")
    }

    @Test func irreducibleFallsBackToGoto() {
        // Two entries into the 1 ↔ 2 cycle.
        let s = Self.structured([.br(2, 1), .go(2), .br(1, 3), .ret])
        #expect(s.contains("goto"))
        for b in ["B0", "B1", "B2", "B3"] { #expect(s.components(separatedBy: b).count == 2, "\(b) once in \(s)") }
    }

    @Test func unreachableBlockKept() {
        let s = Self.structured([.ret, .go(0)])
        #expect(s.contains("B1"))
    }

    @Test func negationFlipsComparisons() {
        let a = NExpr.variable("a", kind: .register, size: 8), b = NExpr.variable("b", kind: .register, size: 8)
        #expect(NExpr.op(.intEqual, [a, b], size: 1).negatedCondition == .op(.intNotEqual, [a, b], size: 1))
        #expect(NExpr.op(.intSLess, [a, b], size: 1).negatedCondition == .op(.intSLessEqual, [b, a], size: 1))
        #expect(NExpr.op(.intLessEqual, [a, b], size: 1).negatedCondition == .op(.intLess, [b, a], size: 1))
        #expect(NExpr.op(.boolNegate, [a], size: 1).negatedCondition == a)
        #expect(NExpr.op(.floatLess, [a, b], size: 1).negatedCondition == .op(.boolNegate, [.op(.floatLess, [a, b], size: 1)], size: 1))
    }

    // MARK: Semantics on random CFGs

    /// Deterministic branch outcome for the k-th evaluation of condition `ci`.
    static func outcome(_ i: Int, _ k: Int, seed: UInt64) -> Bool {
        var x = seed &+ UInt64(i) &* 0x9E37_79B9_7F4A_7C15 &+ UInt64(k) &* 0xBF58_476D_1CE4_E5B9
        x ^= x >> 31; x &*= 0x94D0_49BB_1331_11EB; x ^= x >> 29
        return x & 1 == 1
    }

    /// Runs the CFG directly; returns the trace of executed blocks (by body comment).
    static func runCFG(_ spec: [T], empty: Set<Int>, seed: UInt64, limit: Int) -> [String] {
        var trace: [String] = []
        var counts = [Int](repeating: 0, count: spec.count)
        var b = 0
        while trace.count < limit {
            if !empty.contains(b) { trace.append("B\(b)") }
            switch spec[b] {
            case .ret: trace.append("ret"); return trace
            case .go(let d): b = Int(d)
            case .br(let t, let ft) where t == ft:
                b = Int(t)   // a side-effect-free condition with one target is not evaluated
            case .br(let t, let ft):
                let taken = outcome(b, counts[b], seed: seed)
                trace.append("c\(b)=\(taken)")
                counts[b] += 1
                b = Int(taken ? t : ft)
            }
        }
        return trace
    }

    /// Interprets structured statements, gotos included (resumes at the label).
    final class Interp {
        enum Flow: Equatable { case normal, brk, cont, ret, goto(NBlockID), limit, notFound }
        var trace: [String] = []
        var counts: [Int]
        let seed: UInt64
        let limit: Int
        init(blocks: Int, seed: UInt64, limit: Int) {
            counts = [Int](repeating: 0, count: blocks)
            self.seed = seed
            self.limit = limit
        }

        func eval(_ e: NExpr) -> Bool {
            switch e {
            case .variable(let n, _, _):
                let i = Int(n.dropFirst())!
                let r = outcome(i, counts[i], seed: seed)
                trace.append("c\(i)=\(r)")
                counts[i] += 1
                return r
            case .op(.boolNegate, let a, _): return !eval(a[0])
            case .op(.boolAnd, let a, _): return eval(a[0]) && eval(a[1])
            case .op(.boolOr, let a, _): return eval(a[0]) || eval(a[1])
            case .constant(let v, _): return v != 0
            default: fatalError("unexpected condition \(e)")
            }
        }

        /// Runs `body`; with `seek`, skips to that label first (`.notFound` if it is not inside).
        func run(_ body: [NStmt], seek: NBlockID? = nil) -> Flow {
            var seek = seek
            for s in body {
                if trace.count >= limit { return .limit }
                if let l = seek {
                    switch s {
                    case .label(let x) where x == l: seek = nil; continue
                    case .if(_, let a, let e):
                        var r = run(a, seek: l)
                        if r == .notFound { r = run(e, seek: l) }
                        if r == .notFound { continue }
                        seek = nil
                        if r != .normal { return r }
                    case .loop, .while, .doWhile:
                        let r = runLoop(s, seek: l)
                        if r == .notFound { continue }
                        seek = nil
                        if r != .normal { return r }
                    default: continue
                    }
                    continue
                }
                let r = exec(s)
                if r != .normal { return r }
            }
            return seek == nil ? .normal : .notFound
        }

        func runLoop(_ s: NStmt, seek: NBlockID?) -> Flow {
            var seek = seek
            func body(_ b: [NStmt]) -> Flow? {
                if trace.count >= limit { return .limit }
                let r = run(b, seek: seek)
                if r == .notFound { return .notFound }
                seek = nil
                switch r {
                case .brk: return .normal
                case .cont, .normal: return nil
                default: return r
                }
            }
            switch s {
            case .loop(let b):
                while true { if let r = body(b) { return r } }
            case .while(let c, let b):
                while seek != nil || eval(c) { if let r = body(b) { return r } }
                return .normal
            case .doWhile(let b, let c):
                repeat { if let r = body(b) { return r } } while eval(c)
                return .normal
            default: fatalError()
            }
        }

        func exec(_ s: NStmt) -> Flow {
            switch s {
            case .comment(let c): trace.append(c); return .normal
            case .return: trace.append("ret"); return .ret
            case .break: return .brk
            case .continue: return .cont
            case .goto(let b, _): return .goto(b)
            case .label: return .normal
            case .if(let c, let a, let e): return eval(c) ? run(a) : run(e)
            case .loop, .while, .doWhile: return runLoop(s, seek: nil)
            case .branch(let c, let t, _): return eval(c) ? .goto(t) : .normal
            default: fatalError("unexpected \(s)")
            }
        }

        func top(_ body: [NStmt]) {
            var seek: NBlockID?
            while true {
                switch run(body, seek: seek) {
                case .goto(let l): seek = l
                case .notFound: fatalError("label L\(seek!) not found")
                default: return
                }
            }
        }
    }

    @Test func randomGraphsMatchCFGSemantics() {
        var rng = SplitMix(seed: 42)
        var gotos = 0, graphs = 0
        for _ in 0..<1500 {
            let n = Int(rng.next() % 12) + 2
            var spec: [T] = []
            var empty = Set<Int>()
            for i in 0..<n {
                let r = rng.next() % 10
                let pick = { NBlockID(rng.next() % UInt64(n)) }
                if r < 2 || i == n - 1 && r < 5 { spec.append(.ret) }
                else if r < 4 { spec.append(.go(pick())) }
                else {
                    let ft = rng.next() % 3 == 0 ? pick() : NBlockID(min(i + 1, n - 1))
                    let t = pick()
                    spec.append(.br(t, ft))
                    // An empty block with one target would make an event-free cycle.
                    if i > 0, t != ft, rng.next() % 4 == 0 { empty.insert(i) }
                }
            }
            let (f, code) = Self.make(spec, empty: empty)
            let body = RegionStructurer().structure(f, code)
            graphs += 1
            if Self.shape(body).contains("goto") { gotos += 1 }
            // Every non-empty block appears exactly once.
            let text = Self.shape(body)
            #expect(Self.comments(body).sorted() == (0..<n).filter { !empty.contains($0) }.map { "B\($0)" }.sorted(), "\(text)")
            for seed in 0..<4 as Range<UInt64> {
                let expected = Array(Self.runCFG(spec, empty: empty, seed: seed, limit: 80).prefix(80))
                let it = Interp(blocks: n, seed: seed, limit: 80)
                it.top(body)
                let got = Array(it.trace.prefix(80))
                #expect(got == expected, "spec \(spec) empty \(empty) seed \(seed)\n\(text)")
                if got != expected { return }
            }
        }
        print("random CFGs: \(graphs) graphs, \(gotos) with a goto")
    }

    static func comments(_ body: [NStmt]) -> [String] {
        body.flatMap { s -> [String] in
            switch s {
            case .comment(let c): [c]
            case .if(_, let a, let b): comments(a) + comments(b)
            case .while(_, let a), .doWhile(let a, _), .loop(let a): comments(a)
            default: []
            }
        }
    }

    struct SplitMix {
        var state: UInt64
        init(seed: UInt64) { state = seed }
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    @Test func longChainStructuresAndCapFallsBack() {
        // 500 sequential if-thens structure iteratively (no deep recursion); over the cap → flat.
        var spec: [T] = []
        for i in 0..<1000 { spec.append(i % 2 == 0 ? .br(NBlockID(i + 2), NBlockID(i + 1)) : .go(NBlockID(i + 1))) }
        spec.append(.ret)
        let (f, code) = Self.make(spec)
        let clock = ContinuousClock()
        let t0 = clock.now
        let body = RegionStructurer().structure(f, code)
        print("1001-block chain structured in \(clock.now - t0)")
        #expect(!Self.shape(body).contains("goto"))
        #expect(RegionStructurer(maxBlocks: 100).structure(f, code) == FlatStructurer().structure(f, code))
    }

    // MARK: /bin/ls

    static let program: Program? = try? EngineTests.analysed()

    static func gotos(_ body: [NStmt]) -> Int {
        body.reduce(0) { n, s in
            switch s {
            case .goto, .branch: n + 1
            case .if(_, let a, let b): n + gotos(a) + gotos(b)
            case .while(_, let a), .doWhile(let a, _), .loop(let a): n + gotos(a)
            default: n
            }
        }
    }

    @Test func structuresEveryLsFunction() throws {
        let p = try #require(Self.program)
        let infos = p.functions().filter { $0.kind == .normal }
        var lowered: [(NFunction, [NBlockCode])] = []
        try p.engines.withEngine(priority: .normal) { engine in
            for info in infos {
                var fn = NLifter.lift(info, name: p.name(at: info.address) ?? "sub", source: SleighInstructionSource(engine: engine))
                for pass in NPipeline.standard.irPasses { pass.run(&fn) }
                lowered.append((fn, NLowering.lower(fn)))
            }
        }
        let clock = ContinuousClock()
        var flatGotos = 0, regionGotos = 0, blocks = 0
        var flatTime = Duration.zero, regionTime = Duration.zero
        var mainFlat = 0, mainRegion = 0
        for (fn, code) in lowered {
            blocks += code.count
            var t0 = clock.now
            let flat = FlatStructurer().structure(fn, code)
            flatTime += clock.now - t0
            t0 = clock.now
            let region = RegionStructurer().structure(fn, code)
            regionTime += clock.now - t0
            flatGotos += Self.gotos(flat)
            regionGotos += Self.gotos(region)
            if fn.name == "main" || fn.name == "_main" { mainFlat = Self.gotos(flat); mainRegion = Self.gotos(region) }
            // Every label referenced exists.
            _ = NEmitter.emit(region, function: fn, context: .empty)
        }
        print("ls: \(lowered.count) functions, \(blocks) blocks; flat \(flatGotos) gotos in \(flatTime), region \(regionGotos) gotos in \(regionTime)")
        print("ls main: flat \(mainFlat) gotos, region \(mainRegion) gotos")
        #expect(regionGotos < flatGotos)
        #expect(mainRegion < mainFlat)
        #expect(regionTime < .seconds(2))
    }

    @Test func structuredMain() throws {
        let p = try #require(Self.program)
        let main = try #require(p.resolve("main"))
        let out = try Decompiler(program: p).decompile(main, options: .init(), backend: "native")
        print(out.lines.prefix(80).map(\.text).joined(separator: "\n"))
        let tokens = out.lines.dropFirst().flatMap(\.tokens).filter { $0.kind != .text }
        #expect(tokens.allSatisfy { $0.address != nil })
    }
}
