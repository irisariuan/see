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

    /// Where engines are borrowed from (the program's pool; tests substitute one).
    var engines: EnginePool

    public init(program: Program, pipeline: NPipeline = .standard) {
        self.program = program
        self.pipeline = pipeline
        engines = program.engines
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
        if let lifted = liftWithoutEngine(info, options: options) { return finish(lifted, options: options, start: start) }
        options.progress?(.waitingForEngine)
        let lifted: NFunction
        do {
            lifted = try engines.withEngine(priority: Self.poolPriority(options.priority)) { engine in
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
        if let lifted = liftWithoutEngine(info, options: options) { return finish(lifted, options: options, start: start) }
        options.progress?(.waitingForEngine)
        let lifted: NFunction
        do {
            lifted = try await engines.withEngineAsync(priority: Self.poolPriority(options.priority)) { engine in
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

    /// When true (default), AArch64 programs decode natively and use SLEIGH only per instruction
    /// the native decoder does not cover.
    public var nativeAArch64 = true

    /// Native AArch64 table for this program, if the native decoder applies (AArch64, default
    /// SLEIGH context, table already read from an engine).
    private var aarch64Registers: AArch64Registers? {
        guard nativeAArch64, program.image.processorContext.isEmpty else { return nil }
        return AArch64Registers.cached(program.image.languageID)
    }

    /// The function's name; `sub_…` if it lost its symbol since it was looked up.
    static func functionName(_ program: Program, _ address: Address) -> String {
        program.name(at: address) ?? "sub_\(String(address, radix: 16))"
    }

    /// Lift with the native AArch64 decoder alone; nil when any instruction needs SLEIGH (or the
    /// native decoder does not apply), so the caller borrows an engine only in that case.
    private func liftWithoutEngine(_ info: FunctionInfo, options: DecompileOptions) -> NFunction? {
        guard let regs = aarch64Registers else { return nil }
        let source = MissRecordingSource(AArch64InstructionSource(image: program.image, registers: regs))
        options.progress?(.decompiling(instructions: info.instructionCount, blocks: info.blocks.count))
        let f = Trace.interval("native.lift") { liftFunction(info, source) }
        return source.missed ? nil : f
    }

    private func lift(_ info: FunctionInfo, engine: SleighEngine, options: DecompileOptions) -> NFunction {
        options.progress?(.decompiling(instructions: info.instructionCount, blocks: info.blocks.count))
        // AArch64: SLEIGH temps banked like the native lifter's, so both lift the same way.
        let banks = engine.languageID.hasPrefix("AARCH64") ? UInt64(AArch64Registers.tempFamilies) : 0
        let sleigh = SleighInstructionSource(engine: engine, tempBanks: banks)
        if nativeAArch64, program.image.processorContext.isEmpty, let regs = AArch64Registers.shared(engine: engine) {
            let source = FallbackInstructionSource(primary: AArch64InstructionSource(image: program.image, registers: regs), fallback: sleigh)
            return Trace.interval("native.lift") { liftFunction(info, source) }
        }
        return Trace.interval("native.lift") { liftFunction(info, sleigh) }
    }

    /// Lift with jump-table discovery (case code analysis did not reach is added).
    private func liftFunction(_ info: FunctionInfo, _ source: some NInstructionSource) -> NFunction {
        NSwitchDiscovery.lift(info, name: Self.functionName(program, info.address), source: source, memory: NImageMemory(image: program.image),
                              passes: pipeline.irPasses, program: program)
    }

    private func finish(_ lifted: NFunction, options: DecompileOptions, start: Date) -> (DecompiledFunction, NativeFallbackReason?) {
        var f = lifted
        let pipeline = self.pipeline.deobfuscating(options.deobfuscation)
        let (body, _) = Trace.interval("native.pipeline") { pipeline.run(&f) }
        let reason = NativeFallbackReason.assess(f, body)
        options.progress?(.building)
        let lines = NEmitter.emit(body, function: f, context: NEmitContext(program: program))
        var deps = Set<Address>([f.address])
        for l in lines { for t in l.tokens { if let tg = t.target { deps.insert(tg) } } }
        let out = DecompiledFunction(address: f.address, name: f.name, backend: identifier, lines: lines,
                                     ir: options.includeIR ? Self.dumpIR(f) : nil, warnings: f.warnings,
                                     dependencies: deps.sorted(), elapsed: Date().timeIntervalSince(start))
        var result = out
        if !options.deobfuscation.isEmpty {
            var report = f.deobfuscation ?? DeobfuscationReport()
            report.passes = options.deobfuscation.nameList
            result.deobfuscation = report
        }
        return (result, reason)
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

/// Wraps a source and remembers whether any instruction was missing.
private struct MissRecordingSource<Base: NInstructionSource>: NInstructionSource {
    final class Flag: @unchecked Sendable { var value = false }
    let base: Base
    let flag = Flag()
    init(_ base: Base) { self.base = base }
    var missed: Bool { flag.value }
    var arch: NArch { base.arch }
    func instruction(at address: Address) -> Instruction? {
        if let i = base.instruction(at: address) { return i }
        flag.value = true
        return nil
    }
    func registerName(_ v: Varnode) -> String? { base.registerName(v) }
    func userOpName(_ index: UInt64) -> String? { base.userOpName(index) }
}
