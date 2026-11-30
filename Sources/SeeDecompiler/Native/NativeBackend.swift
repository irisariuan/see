public import SeeCore
public import SeeAnalysis
import SeeSleigh
import Foundation

/// The See native decompiler: SLEIGH (or any `NInstructionSource`) for p-code, everything after
/// lifting in Swift. Holds an engine only while lifting, so it never blocks the Ghidra pool and
/// runs as many functions in parallel as there are cores.
public final class NativeBackend: AsyncDecompilerBackend, @unchecked Sendable {
    public let identifier = "native"
    public let displayName = "See native decompiler"
    let program: Program
    public var pipeline: NPipeline
    /// Functions above this size are refused rather than risking a stall.
    public var maxInstructions = 100_000

    public init(program: Program, pipeline: NPipeline = .standard) {
        self.program = program
        self.pipeline = pipeline
    }

    static func poolPriority(_ p: DecompilePriority) -> EnginePool.Priority {
        switch p {
        case .background: .background
        case .normal: .normal
        case .interactive: .interactive
        }
    }

    public func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction {
        try decompileAssessed(function: address, options: options).0
    }

    public func decompileAsync(function address: Address, options: DecompileOptions) async throws(SeeError) -> DecompiledFunction {
        try await decompileAssessedAsync(function: address, options: options).0
    }

    /// Decompiles and says whether the output relies on something the native decompiler does
    /// not handle yet (nil = the output is complete).
    public func decompileAssessed(function address: Address, options: DecompileOptions) throws(SeeError) -> (DecompiledFunction, NativeFallbackReason?) {
        let start = Date()
        let info = try function(address)
        options.progress?(.waitingForEngine)
        let lifted: NFunction
        do {
            lifted = try program.engines.withEngine(priority: Self.poolPriority(options.priority)) { engine in
                self.lift(info, engine: engine, options: options)
            }
        } catch {
            throw .engine("\(error)")
        }
        return finish(lifted, options: options, start: start)
    }

    public func decompileAssessedAsync(function address: Address, options: DecompileOptions) async throws(SeeError) -> (DecompiledFunction, NativeFallbackReason?) {
        let start = Date()
        let info = try function(address)
        options.progress?(.waitingForEngine)
        let lifted: NFunction
        do {
            lifted = try await program.engines.withEngineAsync(priority: Self.poolPriority(options.priority)) { engine in
                self.lift(info, engine: engine, options: options)
            }
        } catch is CancellationError {
            throw .engine("cancelled")
        } catch {
            throw .engine("\(error)")
        }
        return finish(lifted, options: options, start: start)
    }

    private func function(_ address: Address) throws(SeeError) -> FunctionInfo {
        guard let info = program.function(at: address) else { throw .notFound("no function at \(address.hex)") }
        guard info.instructionCount <= maxInstructions else {
            throw .unsupported("\(info.instructionCount) instructions exceeds the native decompiler limit of \(maxInstructions)")
        }
        return info
    }

    private func lift(_ info: FunctionInfo, engine: SleighEngine, options: DecompileOptions) -> NFunction {
        options.progress?(.decompiling(instructions: info.instructionCount, blocks: info.blocks.count))
        let name = program.name(at: info.address) ?? "sub_\(String(info.address, radix: 16))"
        return Trace.interval("native.lift") { NLifter.lift(info, name: name, source: SleighInstructionSource(engine: engine)) }
    }

    private func finish(_ lifted: NFunction, options: DecompileOptions, start: Date) -> (DecompiledFunction, NativeFallbackReason?) {
        var f = lifted
        let (body, _) = Trace.interval("native.pipeline") { pipeline.run(&f) }
        let reason = NativeFallbackReason.assess(f, body)
        options.progress?(.building)
        let lines = NEmitter.emit(body, function: f, context: NEmitContext(program: program))
        var deps = Set<Address>([f.address])
        for l in lines { for t in l.tokens { if let tg = t.target { deps.insert(tg) } } }
        let out = DecompiledFunction(address: f.address, name: f.name, backend: identifier, lines: lines,
                                     ir: options.includeIR ? Self.dumpIR(f) : nil, warnings: f.warnings,
                                     dependencies: deps.sorted(), elapsed: Date().timeIntervalSince(start))
        return (out, reason)
    }

    /// Text form of the IR after the IR passes (for `includeIR`).
    public static func dumpIR(_ f: NFunction) -> String {
        var s = ""
        func name(_ v: NValueID) -> String {
            if case .constant(let c, _) = NLowering.leaf(f, v) { return "#" + c.hex }
            if case .variable(let n, _, _) = NLowering.leaf(f, v) { return n }
            return "ram[\(f[v].loc.offset.hex):\(f[v].loc.size)]"
        }
        for (i, b) in f.blocks.enumerated() {
            s += "block \(i) @\(b.start.hex) succs=\(b.succs) preds=\(b.preds)\n"
            for id in b.ops {
                let op = f.ops[Int(id)]
                s += "  \(op.address.hex)\(op.dead ? " dead" : "")\(op.fold ? " fold" : "") "
                if op.output >= 0 { s += name(op.output) + " = " }
                s += op.opcode.description + " " + op.inputs.map(name).joined(separator: ", ") + "\n"
            }
        }
        return s
    }
}
