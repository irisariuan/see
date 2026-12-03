public import SeeCore
import CSeeGhidra
public import Foundation
import Synchronization

/// A decoded machine instruction.
public struct Instruction: Sendable, Hashable {
    public var address: Address
    public var length: Int
    public var mnemonic: String
    public var operands: String
    public var flow: FlowKind
    /// Direct branch/call target, if any.
    public var target: Address?
    public var hasFallthrough: Bool
    public var pcode: [PcodeOp]
    public var unimplemented: Bool

    public var text: String { operands.isEmpty ? mnemonic : "\(mnemonic) \(operands)" }

    public init(address: Address, length: Int, mnemonic: String, operands: String, flow: FlowKind, target: Address?,
                hasFallthrough: Bool, pcode: [PcodeOp], unimplemented: Bool) {
        self.address = address
        self.length = length
        self.mnemonic = mnemonic
        self.operands = operands
        self.flow = flow
        self.target = target
        self.hasFallthrough = hasFallthrough
        self.pcode = pcode
        self.unimplemented = unimplemented
    }
}

/// Memory region handed to the native engine (points into the caller's mapping).
public struct MemoryRegion: Sendable {
    public var vmaddr: Address
    public var vmsize: UInt64
    public nonisolated(unsafe) var data: UnsafeRawPointer?
    public var dataSize: UInt64
    public var writable: Bool
    public init(vmaddr: Address, vmsize: UInt64, data: UnsafeRawPointer?, dataSize: UInt64, writable: Bool) {
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.data = data
        self.dataSize = dataSize
        self.writable = writable
    }
}

/// A SLEIGH context variable value over `[start, end)` (`end` 0 = to the end of the space).
public struct ContextRegion: Sendable, Hashable {
    public var name: String
    public var start: Address
    public var end: Address
    public var value: UInt32
    public init(name: String, start: Address, end: Address, value: UInt32) {
        self.name = name
        self.start = start
        self.end = end
        self.value = value
    }
}

/// Locates bundled processor specs and initialises the native library exactly once.
public enum ProcessorLibrary {
    /// Processor spec search order: $SEE_PROCESSORS, the app's resource bundle (also used by the
    /// CLI embedded in Contents/Helpers), a bundle next to the executable (SwiftPM builds), and
    /// the source tree (tests / development). Avoids `Bundle.module`, which traps when missing.
    public static let languageDirectories: [String] = {
        let fm = FileManager.default
        let bundleName = "See_SeeSleigh.bundle"
        var roots: [URL] = []
        if let env = ProcessInfo.processInfo.environment["SEE_PROCESSORS"] { roots.append(URL(fileURLWithPath: env)) }
        let exe = URL(fileURLWithPath: CommandLine.arguments.first ?? "").resolvingSymlinksInPath().deletingLastPathComponent()
        var bundleDirs: [URL] = [exe, exe.deletingLastPathComponent().appendingPathComponent("Resources")]
        if let r = Bundle.main.resourceURL { bundleDirs.append(r) }
        bundleDirs.append(Bundle.main.bundleURL)
        for b in Bundle.allBundles + Bundle.allFrameworks { bundleDirs.append(b.bundleURL.deletingLastPathComponent()) }
        for d in bundleDirs {
            for name in [bundleName, "SeeKit_SeeSleigh.bundle"] {
                let b = d.appendingPathComponent(name)
                roots.append(b.appendingPathComponent("Contents/Resources/Processors"))
                roots.append(b.appendingPathComponent("Processors"))
            }
        }
        roots.append(URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Processors"))
        guard let root = roots.first(where: { fm.fileExists(atPath: $0.path) }) else { return [] }
        let procs = (try? fm.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)) ?? []
        return procs.map { $0.appendingPathComponent("languages").path }.filter { fm.fileExists(atPath: $0) }.sorted()
    }()

    private static let initResult: Result<Void, SeeError> = {
        let dirs = languageDirectories
        guard !dirs.isEmpty else { return .failure(.capabilityUnavailable("no processor specifications bundled")) }
        var cstrs = dirs.map { strdup($0) }
        defer { cstrs.forEach { free($0) } }
        var err: UnsafeMutablePointer<CChar>?
        let rc = cstrs.withUnsafeMutableBufferPointer { buf -> Int32 in
            buf.withMemoryRebound(to: UnsafePointer<CChar>?.self) { p in
                see_library_init(p.baseAddress, Int32(p.count), &err)
            }
        }
        if rc != 0 {
            let msg = err.map { String(cString: $0) } ?? "unknown"
            see_free(err)
            return .failure(.engine("processor library init failed: \(msg)"))
        }
        return .success(())
    }()

    public static func ensureInitialized() throws(SeeError) {
        if case .failure(let e) = initResult { throw e }
    }

    public static func availableLanguages() -> [String] {
        guard (try? ensureInitialized()) != nil, let p = see_list_languages() else { return [] }
        defer { see_free(p) }
        return String(cString: p).split(separator: "\n").map(String.init)
    }
}

/// One native SLEIGH/decompiler architecture instance. NOT thread-safe: use one per thread
/// (see `EnginePool`). Holds no copies of the binary, only pointers into the mapping.
public final class SleighEngine {
    let handle: OpaquePointer
    public let languageID: String
    public let spaces: [AddressSpaceInfo]
    public let codeSpace: Int32
    private let constSpace: Int32
    let registerSpaceIndex: Int32
    /// Reusable buffers for `withRawInstruction` (no per-instruction allocation).
    let scratch = DecodeScratch()
    // Keeps the backing memory alive for the engine's lifetime.
    private let owner: AnyObject?
    /// Instruction text supplied by the image's loader (managed bytecode), if any.
    private let textOverride: InstructionTextOverride.Provider?

    public init(languageID: String, regions: [MemoryRegion], owner: AnyObject?) throws(SeeError) {
        try ProcessorLibrary.ensureInitialized()
        var cregions = regions.map {
            see_region(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data?.assumingMemoryBound(to: UInt8.self),
                       datasize: $0.dataSize, writable: $0.writable ? 1 : 0)
        }
        var err: UnsafeMutablePointer<CChar>?
        let h = try Trace.interval("engine.create") { () throws(SeeError) -> OpaquePointer in
            guard let h = see_arch_create(languageID, &cregions, Int32(cregions.count), &err) else {
                let msg = err.map { String(cString: $0) } ?? "unknown"
                see_free(err)
                throw SeeError.engine("cannot create \(languageID): \(msg)")
            }
            return h
        }
        handle = h
        self.languageID = languageID
        self.owner = owner
        textOverride = InstructionTextOverride.provider(for: owner)
        var list: [AddressSpaceInfo] = []
        for i in 0..<see_arch_space_count(h) {
            var info = see_space_info()
            if see_arch_space(h, i, &info) == 0, let n = info.name {
                list.append(AddressSpaceInfo(index: info.index, name: String(cString: n),
                                             kind: AddressSpaceInfo.Kind(rawValue: info.type) ?? .internal,
                                             wordSize: info.wordsize, addressSize: info.addrsize))
            }
        }
        spaces = list
        codeSpace = see_arch_default_code_space(h)
        constSpace = list.first { $0.kind == .constant }?.index ?? 0
        registerSpaceIndex = list.first { $0.name == "register" }?.index ?? -1
    }

    deinit { see_arch_destroy(handle) }

    public var pointerSize: Int { Int(see_arch_pointer_size(handle)) }

    public func spaceName(_ index: Int32) -> String { spaces.first { $0.index == index }?.name ?? "space\(index)" }
    public func isConstSpace(_ index: Int32) -> Bool { index == constSpace }
    public func isCodeSpace(_ index: Int32) -> Bool { index == codeSpace }

    public func registerName(_ v: Varnode) -> String? {
        guard let p = see_arch_register_name(handle, v.space, v.offset, v.size) else { return nil }
        return String(cString: p)
    }

    /// Human-readable varnode: register name, constant, or space:offset:size.
    public func describe(_ v: Varnode) -> String {
        if isConstSpace(v.space) { return "#\(v.offset.hex)" }
        if let r = registerName(v) { return r }
        return "\(spaceName(v.space))[\(v.offset.hex):\(v.size)]"
    }

    public func describe(_ op: PcodeOp) -> String {
        var s = ""
        if let o = op.output { s += describe(o) + " = " }
        s += op.opcode.description
        var inputs = op.inputs.map(describe)
        // LOAD/STORE name their space with a constant holding the space's id (a pointer value).
        if op.opcode == .load || op.opcode == .store, let first = op.inputs.first, isConstSpace(first.space),
           let space = spaces.first(where: { spaceID($0.index) == first.offset }) {
            inputs[0] = space.name
        }
        if !inputs.isEmpty { s += " " + inputs.joined(separator: ", ") }
        return s
    }

    /// Decode one instruction. `text`/`pcode` select which facets to produce (text is needed
    /// for listings; p-code for analysis). Returns nil for unmapped or undecodable bytes.
    public func decode(at address: Address, text: Bool = true, pcode: Bool = true) -> Instruction? {
        decode(at: address, text: text, pcode: pcode, bytes: nil)
    }

    /// Decode one instruction at `address` from `bytes` (which start at `address`) instead of
    /// the image: for code that exists only in an emulator's memory. Pass enough bytes for the
    /// longest instruction (and a delay slot); bytes past the end read from the image.
    public func decode(at address: Address, bytes: [UInt8], text: Bool = true, pcode: Bool = true) -> Instruction? {
        decode(at: address, text: text, pcode: pcode, bytes: bytes)
    }

    private func decode(at address: Address, text: Bool, pcode: Bool, bytes: [UInt8]?) -> Instruction? {
        var insn = see_insn()
        var flags: UInt32 = 0
        if text { flags |= UInt32(SEE_DECODE_TEXT) }
        // p-code is always needed to classify flow
        flags |= UInt32(SEE_DECODE_PCODE)
        let st: Int32
        if let bytes {
            st = bytes.withUnsafeBufferPointer { see_decode_bytes(handle, address, $0.baseAddress, UInt32($0.count), flags, &insn) }
        } else {
            st = see_decode(handle, address, flags, &insn)
        }
        guard st == SEE_DECODE_OK, insn.length > 0 else { return nil }
        var ops: [PcodeOp] = []
        ops.reserveCapacity(Int(insn.op_count))
        let inputs = UnsafeBufferPointer(start: insn.inputs, count: Int(insn.input_count))
        for i in 0..<Int(insn.op_count) {
            let o = insn.ops[i]
            guard let code = PcodeOpcode(rawValue: o.opcode) else { continue }
            let ins = (0..<Int(o.input_count)).map { j -> Varnode in
                let v = inputs[Int(o.input_start) + j]
                return Varnode(space: v.space, offset: v.offset, size: v.size)
            }
            ops.append(PcodeOp(opcode: code,
                               output: o.has_output != 0 ? Varnode(space: o.output.space, offset: o.output.offset, size: o.output.size) : nil,
                               inputs: ins))
        }
        let (flow, target, ft) = classify(ops, unimplemented: insn.unimplemented != 0)
        let custom = text ? textOverride?(address) : nil
        return Instruction(address: address, length: Int(insn.length),
                           mnemonic: text ? custom?.mnemonic ?? String(cString: insn.mnemonic) : "",
                           operands: text ? custom?.operands ?? String(cString: insn.operands) : "",
                           flow: flow, target: target, hasFallthrough: ft,
                           pcode: pcode ? ops : [], unimplemented: insn.unimplemented != 0)
    }

    private func classify(_ ops: [PcodeOp], unimplemented: Bool) -> (FlowKind, Address?, Bool) {
        if unimplemented { return (.`fallthrough`, nil, true) }
        var internalConditional = false
        var flow: FlowKind = .`fallthrough`
        var target: Address?
        for op in ops {
            switch op.opcode {
            case .cbranch:
                guard let dst = op.inputs.first else { continue }
                if isConstSpace(dst.space) { internalConditional = true }
                else if flow == .`fallthrough` { flow = .conditionalJump; target = dst.offset }
            case .branch:
                guard let dst = op.inputs.first, !isConstSpace(dst.space) else { continue }
                if flow == .`fallthrough` { flow = .jump; target = dst.offset }
            case .branchind:
                if flow == .`fallthrough` || flow == .conditionalJump { flow = .indirectJump }
            case .call:
                if let dst = op.inputs.first { flow = .call; target = dst.offset }
            case .callind:
                flow = .indirectCall
            case .return:
                flow = .return
            default:
                break
            }
        }
        switch flow {
        case .jump, .indirectJump: return (flow, target, internalConditional)
        case .return: return (internalConditional ? .conditionalReturn : .return, nil, internalConditional)
        default: return (flow, target, true)
        }
    }

    // MARK: Decompiler-side symbol mirror

    public func setFunction(_ addr: Address, name: String) { see_arch_set_function(handle, addr, name) }
    public func setLabel(_ addr: Address, name: String) { see_arch_set_label(handle, addr, name) }
    public func setString(_ addr: Address, length: Int, name: String) { see_arch_set_string(handle, addr, UInt32(length), name) }
    public func setPointer(_ addr: Address, name: String) { see_arch_set_pointer(handle, addr, name) }
    public func setComment(function: Address, at addr: Address, text: String) { see_arch_set_comment(handle, function, addr, text) }
    public func clearComments() { see_arch_clear_comments(handle) }
    /// Name the constant `value` read by the instruction at `addr` in `function` (an equate).
    public func addEquate(function: Address, at addr: Address, value: UInt64, name: String) {
        see_arch_add_equate(handle, function, addr, value, name)
    }
    public func clearEquates() { see_arch_clear_equates(handle) }
    public func setNoReturn(_ addr: Address, _ value: Bool) { see_arch_set_noreturn(handle, addr, value ? 1 : 0) }
    /// The branch at `addr` in `function` leaves it: decompile it as a call and a return.
    public func setTailCall(function: Address, at addr: Address) { see_arch_set_tail_call(handle, function, addr) }
    /// Exception edge for the decompiler: `if (__exception_thrown()) goto handler` after `site`.
    public func setExceptionEdge(function: Address, at site: Address, handler: Address) {
        see_arch_set_exception_edge(handle, function, site, handler)
    }
    public func setLimits(maxInstructions: Int, maxJumpTableSize: Int) {
        see_arch_set_limits(handle, UInt32(maxInstructions), UInt32(maxJumpTableSize))
    }

    /// Set context variables per address range (e.g. ARM `TMode` per function). Must run before
    /// the engine decodes anything (SLEIGH caches instructions and context per address); pools
    /// do this when they create an engine (see `EnginePool.context`).
    public func setContext(_ regions: [ContextRegion]) throws(SeeError) {
        for r in regions {
            var err: UnsafeMutablePointer<CChar>?
            if see_arch_set_context(handle, r.name, r.start, r.end, r.value, &err) != 0 {
                let msg = err.map { String(cString: $0) } ?? "unknown"
                see_free(err)
                throw .engine("cannot set context \(r.name) at \(r.start.hex): \(msg)")
            }
        }
    }

    /// Mark `range` volatile (memory-mapped I/O) for the decompiler. Set before decompiling.
    public func setVolatile(_ range: Range<Address>) {
        see_arch_set_volatile(handle, range.lowerBound, range.upperBound)
    }

    /// Raw native decompilation. Engine-neutral types live in SeeDecompiler.
    public struct RawDecompilation: Sendable {
        public struct Token: Sendable {
            public var kind: UInt8
            public var color: UInt8
            public var indent: UInt16
            public var text: String
            public var address: Address?
            public var target: Address?
            /// Data-flow links (with `includeDataFlow`): index into `dataFlow.varnodes` / `.ops`, or -1.
            public var varnode: Int32 = -1
            public var op: Int32 = -1
        }
        /// High SSA def-use graph (see `see_df_op` / `see_df_varnode`).
        public struct DataFlow: Sendable {
            public struct Op: Sendable {
                public var address: Address
                public var target: Address?
                public var opcode: UInt32
                public var output: Int32
                public var inputs: [Int32]
                public var order: UInt32
                public var block: Int32
            }
            public struct Varnode: Sendable {
                public var offset: UInt64
                public var size: UInt32
                public var space: UInt32
                public var flags: UInt32
                public var defOp: Int32
                public var high: Int32
                public var param: Int32
            }
            public var ops: [Op]
            public var varnodes: [Varnode]
        }
        public var tokens: [Token]
        public var pcode: String?
        public var warnings: String?
        public var dataFlow: DataFlow?
    }

    public func decompile(_ addr: Address, includeHighPcode: Bool, includeDataFlow: Bool = false) throws(SeeError) -> RawDecompilation {
        var err: UnsafeMutablePointer<CChar>?
        let flags = (includeHighPcode ? UInt32(SEE_DECOMP_HIGH_PCODE) : 0) | (includeDataFlow ? UInt32(SEE_DECOMP_DATAFLOW) : 0)
        guard let r = see_decompile(handle, addr, flags, &err) else {
            let msg = err.map { String(cString: $0) } ?? "unknown"
            see_free(err)
            throw .engine("decompilation of \(addr.hex) failed: \(msg)")
        }
        defer { see_decomp_result_free(r) }
        let text = UnsafeRawBufferPointer(start: r.pointee.text, count: Int(r.pointee.text_length))
        var tokens: [RawDecompilation.Token] = []
        tokens.reserveCapacity(Int(r.pointee.token_count))
        for i in 0..<Int(r.pointee.token_count) {
            let t = r.pointee.tokens[i]
            let s = t.text_length == 0 ? "" :
                String(decoding: UnsafeRawBufferPointer(rebasing: text[Int(t.text_offset)..<Int(t.text_offset + t.text_length)]), as: UTF8.self)
            var tok = RawDecompilation.Token(kind: t.kind, color: t.color, indent: t.indent, text: s,
                                             address: t.address == .max ? nil : t.address, target: t.target == .max ? nil : t.target)
            if let tv = r.pointee.token_varnode, let to = r.pointee.token_op {
                tok.varnode = tv[i]
                tok.op = to[i]
            }
            tokens.append(tok)
        }
        var dataFlow: RawDecompilation.DataFlow?
        if let dfOps = r.pointee.df_ops, let dfVns = r.pointee.df_varnodes {
            let inputs = r.pointee.df_inputs
            let ops = (0..<Int(r.pointee.df_op_count)).map { i -> RawDecompilation.DataFlow.Op in
                let o = dfOps[i]
                let ins = (0..<Int(o.input_count)).map { inputs?[Int(o.input_offset) + $0] ?? -1 }
                return .init(address: o.address, target: o.target == .max ? nil : o.target, opcode: o.opcode,
                             output: o.output, inputs: ins, order: o.order, block: o.block)
            }
            let vns = (0..<Int(r.pointee.df_varnode_count)).map { i -> RawDecompilation.DataFlow.Varnode in
                let v = dfVns[i]
                return .init(offset: v.offset, size: v.size, space: v.space, flags: v.flags, defOp: v.def_op, high: v.high, param: v.param)
            }
            dataFlow = .init(ops: ops, varnodes: vns)
        }
        return RawDecompilation(tokens: tokens,
                                pcode: r.pointee.pcode.map { String(cString: $0) },
                                warnings: r.pointee.warnings.map { String(cString: $0) },
                                dataFlow: dataFlow)
    }
}

/// A pool of engines, one per concurrent worker. Engines are created lazily and reused;
/// `withEngine` borrows one for the duration of a call.
///
/// Each engine holds its own decoded processor spec and caches (~24 MB for AArch64), so the pool
/// grows by demand, one engine at a time: a borrower that finds every engine busy creates a new
/// one only when no other creation is in flight, otherwise it waits for whichever comes first, a
/// released engine or the next creation slot. Short borrows (a single fallback instruction) thus
/// share one or two engines, while long ones (decompiling) still grow the pool to `maxEngines`.
/// `prewarm` creates engines in parallel up front when the caller knows the demand.
///
/// Borrowers queue by priority: when every engine is busy, the next released engine goes to the
/// highest-priority waiter (FIFO within a priority), so an interactive request jumps ahead of
/// batch work. Batch loops call `hasWaiters(above:)` between work items and hand their engine
/// over. The async `withEngine` waits without blocking a thread.
public final class EnginePool: @unchecked Sendable {
    /// Borrow priority. Batch work (auto-analysis, decompile-all) is `.background`; the default
    /// `.normal` serves tools and the UI; `.interactive` is the function on screen.
    public enum Priority: Int, Sendable, Comparable {
        case background = 0, normal = 1, interactive = 2
        public static func < (a: Priority, b: Priority) -> Bool { a.rawValue < b.rawValue }
    }

    public let languageID: String
    private let regions: [MemoryRegion]
    private let owner: AnyObject?
    public let maxEngines: Int
    private let prepare: (@Sendable (SleighEngine) -> Void)?
    /// Context regions applied to every new engine before it decodes (per-function ARM/Thumb
    /// mode). Evaluated at creation, so engines created after `reset()` see the current map.
    public let context: (@Sendable () -> [ContextRegion])?

    private let lock = NSLock()
    private var idle: [SleighEngine] = []
    /// Engines borrowed or being created (bounded by `maxEngines`).
    private var inUse = 0
    /// Creations in flight: at most one on demand, or those `prewarm` started (borrowers then
    /// wait for those instead of creating more).
    private var creating = 0
    private var waiters: [Waiter] = []
    private var waiterSeq: UInt64 = 0
    private var generation = 0
    /// Engines dropped by `reset()`. Kept alive (not reused) so per-engine bookkeeping keyed by
    /// `ObjectIdentifier` elsewhere can never confuse a fresh engine with a freed one.
    private var retired: [SleighEngine] = []

    /// What a waiter receives: an idle engine, or a slot to create one in.
    private enum Grant { case engine(SleighEngine), create }
    private struct GrantBox: @unchecked Sendable { var grant: Grant; var generation: Int }
    private final class Waiter: @unchecked Sendable {
        let seq: UInt64
        let priority: Priority
        let deliver: (GrantBox?) -> Void   // nil = cancelled
        init(seq: UInt64, priority: Priority, deliver: @escaping (GrantBox?) -> Void) {
            self.seq = seq; self.priority = priority; self.deliver = deliver
        }
    }

    public init(languageID: String, regions: [MemoryRegion], owner: AnyObject?, maxEngines: Int = ProcessInfo.processInfo.activeProcessorCount,
                context: (@Sendable () -> [ContextRegion])? = nil, prepare: (@Sendable (SleighEngine) -> Void)? = nil) {
        self.languageID = languageID
        self.regions = regions
        self.owner = owner
        self.maxEngines = max(1, maxEngines)
        self.context = context
        self.prepare = prepare
        if let owner { EnginePool.register(self, owner: owner) }
    }

    /// A separate, lazily initialized engine for interactive reads during batch analysis.
    public func interactivePool() -> EnginePool {
        EnginePool(languageID: languageID, regions: regions, owner: owner, maxEngines: 1, context: context)
    }

    /// Engines alive and reusable (idle plus borrowed).
    public var engineCount: Int { lock.withLock { idle.count + inUse } }

    /// Borrowers currently queued for an engine.
    public var waiterCount: Int { lock.withLock { waiters.count } }

    /// True when a borrower of higher priority than `priority` is waiting for an engine. Batch
    /// loops check this between items and return their engine early.
    public func hasWaiters(above priority: Priority) -> Bool {
        lock.withLock { waiters.contains { $0.priority > priority } }
    }

    // MARK: Borrowing

    public func withEngine<R>(_ body: (SleighEngine) throws -> R) throws -> R {
        try withEngine(priority: .normal, body)
    }

    /// Borrow an engine, blocking the calling thread while all are busy.
    public func withEngine<R>(priority: Priority, _ body: (SleighEngine) throws -> R) throws -> R {
        let box: GrantBox
        if let ready = lock.withLock({ takeLocked() }) {
            box = ready
        } else {
            let sem = DispatchSemaphore(value: 0)
            let slot = Locked<GrantBox?>(nil)
            if let ready = acquire(priority, deliver: { g in slot.withLock { $0 = g }; sem.signal() }) {
                box = ready
            } else {
                sem.wait()
                box = slot.withLock { $0 }!
            }
        }
        let engine = try materialize(box)
        defer { release(engine, generation: box.generation) }
        return try body(engine)
    }

    /// Borrow an engine from async code: waits without blocking a thread (cancellable while
    /// queued), then runs `body` synchronously on the current executor.
    public func withEngineAsync<R>(priority: Priority = .normal, _ body: (SleighEngine) throws -> R) async throws -> R {
        try Task.checkCancellation()
        let waiter = Locked<Waiter?>(nil)
        let got: GrantBox? = await withTaskCancellationHandler {
            await withCheckedContinuation { (c: CheckedContinuation<GrantBox?, Never>) in
                if let ready = acquire(priority, register: { w in waiter.withLock { $0 = w } }, deliver: { c.resume(returning: $0) }) {
                    c.resume(returning: ready)
                }
            }
        } onCancel: {
            if let w = waiter.withLock({ $0 }) { self.cancel(w) }
        }
        guard let got else { throw CancellationError() }
        let engine = try materialize(got)
        defer { release(engine, generation: got.generation) }
        return try body(engine)
    }

    /// Create engines in the background (in parallel) until `count` exist, so the first batch
    /// does not pay construction cost. Never exceeds `maxEngines`; idempotent. Borrowers that
    /// arrive meanwhile wait for these engines rather than creating their own.
    public func prewarm(_ count: Int? = nil) {
        let target = min(maxEngines, count ?? maxEngines)
        let slots: [Int] = lock.withLock {
            var out: [Int] = []
            while idle.count + inUse < target, waiters.isEmpty { inUse += 1; creating += 1; out.append(generation) }
            return out
        }
        guard !slots.isEmpty else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            DispatchQueue.concurrentPerform(iterations: slots.count) { i in
                if let e = try? self.makeEngine() { self.release(e, generation: slots[i]) } else { self.releaseSlot() }
                self.creationFinished()
            }
        }
    }

    /// An idle engine or a creation slot when capacity allows; otherwise queue a waiter that
    /// `deliver` is called for later, and return nil.
    private func acquire(_ priority: Priority, register: ((Waiter) -> Void)? = nil,
                         deliver: @escaping (GrantBox?) -> Void) -> GrantBox? {
        lock.withLock {
            if let g = takeLocked() { return g }
            waiterSeq += 1
            let w = Waiter(seq: waiterSeq, priority: priority, deliver: deliver)
            waiters.append(w)
            register?(w)
            return nil
        }
    }

    /// Under the lock: an idle engine, or a creation slot if capacity allows and no other
    /// on-demand creation is in flight.
    private func takeLocked() -> GrantBox? {
        if let e = idle.popLast() { inUse += 1; return GrantBox(grant: .engine(e), generation: generation) }
        if inUse < maxEngines && creating == 0 { inUse += 1; creating += 1; return GrantBox(grant: .create, generation: generation) }
        return nil
    }

    /// An on-demand creation finished (with or without an engine): if borrowers are still
    /// waiting and capacity allows, hand the next creation slot to the best of them.
    private func creationFinished() {
        let handoff: (Waiter, GrantBox)? = lock.withLock {
            creating -= 1
            guard inUse < maxEngines, let w = popBestWaiterLocked() else { return nil }
            inUse += 1
            creating += 1
            return (w, GrantBox(grant: .create, generation: generation))
        }
        if let (w, g) = handoff { w.deliver(g) }
    }

    private func cancel(_ w: Waiter) {
        let removed = lock.withLock { () -> Bool in
            guard let i = waiters.firstIndex(where: { $0 === w }) else { return false }
            waiters.remove(at: i)
            return true
        }
        if removed { w.deliver(nil) }
    }

    private func materialize(_ box: GrantBox) throws -> SleighEngine {
        switch box.grant {
        case .engine(let e): return e
        case .create:
            do {
                let e = try makeEngine()
                creationFinished()
                return e
            } catch {
                releaseSlot()
                creationFinished()
                throw error
            }
        }
    }

    private func makeEngine() throws -> SleighEngine {
        // An edited memory map (see `setMemory`) replaces the regions the pool was created with.
        let memory = owner.flatMap { Self.memoryOverride(for: $0) }
        let e = try SleighEngine(languageID: languageID, regions: memory?.regions ?? regions, owner: owner)
        if let context { try e.setContext(context()) }
        for r in memory?.volatile ?? [] { e.setVolatile(r) }
        prepare?(e)
        return e
    }

    /// Highest priority first, FIFO within a priority. Under the lock.
    private func popBestWaiterLocked() -> Waiter? {
        guard !waiters.isEmpty else { return nil }
        var best = 0
        for i in 1..<waiters.count where waiters[i].priority > waiters[best].priority { best = i }
        return waiters.remove(at: best)
    }

    private func release(_ engine: SleighEngine, generation borrowed: Int) {
        let handoff: (Waiter, GrantBox)? = lock.withLock {
            var current = borrowed == generation
            // Only patches since it was borrowed: forget those addresses and keep the engine.
            if !current, let first = patched.first, first.generation <= borrowed + 1 {
                for p in patched where p.generation > borrowed { Self.forget(p.ranges, on: engine) }
                current = true
            }
            if !current { retired.append(engine) }
            if let w = popBestWaiterLocked() {
                if !current { creating += 1 }
                return (w, GrantBox(grant: current ? .engine(engine) : .create, generation: generation))
            }
            inUse -= 1
            if current { idle.append(engine) }
            return nil
        }
        if let (w, g) = handoff { w.deliver(g) }
    }

    /// A creation slot that produced no engine.
    private func releaseSlot() {
        let handoff: (Waiter, GrantBox)? = lock.withLock {
            if let w = popBestWaiterLocked() {
                creating += 1
                return (w, GrantBox(grant: .create, generation: generation))
            }
            inUse -= 1
            return nil
        }
        if let (w, g) = handoff { w.deliver(g) }
    }

    // MARK: Memory refresh (patching)

    /// Stop reusing existing engines: later borrows get freshly created engines. Call after the
    /// bytes behind `regions` changed (SLEIGH caches decoded instructions per address).
    /// Engines currently borrowed finish their call and are then retired.
    public func reset() {
        lock.lock(); defer { lock.unlock() }
        generation += 1
        retired.append(contentsOf: idle)
        idle.removeAll()
        patched.removeAll()
    }

    /// Ranges whose bytes changed, with the generation that changed them: engines borrowed
    /// before that generation forget these addresses when they come back.
    private var patched: [(generation: Int, ranges: [Range<Address>])] = []
    /// Longest instruction of any supported language: a parse that starts this many bytes
    /// before a patched byte can cover it.
    static let maxInstructionLength: UInt64 = 16

    static func forget(_ ranges: [Range<Address>], on engine: SleighEngine) {
        for r in ranges {
            let lo = r.lowerBound >= maxInstructionLength ? r.lowerBound - maxInstructionLength + 1 : 0
            var a = lo
            while a < r.upperBound { engine.forgetDecode(at: a); a += 1 }
        }
    }

    /// The bytes in `ranges` changed: keep the engines and drop their cached parses of these
    /// addresses (idle engines now, borrowed ones when they come back). Cheaper than `reset()`,
    /// which creates new engines; use `reset()` when the memory layout itself changed.
    public func invalidate(_ ranges: [Range<Address>]) {
        guard !ranges.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        generation += 1
        for e in idle { Self.forget(ranges, on: e) }
        patched.append((generation, ranges))
        // Engines borrowed before the oldest kept entry are retired on release instead.
        if patched.count > 64 { patched.removeFirst(patched.count - 64) }
    }

    private struct WeakPool: @unchecked Sendable {
        weak var pool: EnginePool?
        weak var owner: AnyObject?
    }
    private static let registry = Mutex<[WeakPool]>([])

    private static func register(_ pool: EnginePool, owner: AnyObject) {
        registry.withLock { list in
            list.removeAll { $0.pool == nil }
            list.append(WeakPool(pool: pool, owner: owner))
        }
    }

    /// Reset every pool whose engines read memory owned by `owner` (e.g. a `LoadedImage` that was
    /// patched): analysis, disassembly and decompiler pools all pick up the new bytes.
    public static func resetPools(owner: AnyObject) {
        let pools = registry.withLock { list -> [EnginePool] in
            list.removeAll { $0.pool == nil }
            return list.compactMap { $0.owner === owner ? $0.pool : nil }
        }
        pools.forEach { $0.reset() }
    }

    /// Bytes in `ranges` of `owner`'s memory changed (a patch): every pool of `owner` keeps its
    /// engines and drops their cached parses there (`invalidate`).
    public static func invalidatePools(owner: AnyObject, ranges: [Range<Address>]) {
        let pools = registry.withLock { list -> [EnginePool] in
            list.removeAll { $0.pool == nil }
            return list.compactMap { $0.owner === owner ? $0.pool : nil }
        }
        pools.forEach { $0.invalidate(ranges) }
    }

    /// Engines kept alive after `reset()` (tests).
    public var retiredCount: Int { lock.withLock { retired.count } }
    /// Idle engines ready for reuse (tests).
    public var idleCount: Int { lock.withLock { idle.count } }

    private struct MemoryOverride: @unchecked Sendable {
        weak var owner: AnyObject?
        var regions: [MemoryRegion]
        var volatile: [Range<Address>]
    }
    private static let memoryOverrides = Mutex<[ObjectIdentifier: MemoryOverride]>([:])

    private static func memoryOverride(for owner: AnyObject) -> (regions: [MemoryRegion], volatile: [Range<Address>])? {
        memoryOverrides.withLock { m in
            guard let o = m[ObjectIdentifier(owner)], o.owner === owner else { return nil }
            return (o.regions, o.volatile)
        }
    }

    /// Replace the memory every pool of `owner` decodes from (a memory map edit) and mark
    /// `volatile` ranges for the decompiler, then reset those pools so new engines use it.
    /// Pools created later for the same owner use it too. The memory behind `regions` must
    /// stay valid for the owner's lifetime.
    public static func setMemory(owner: AnyObject, regions: [MemoryRegion], volatile: [Range<Address>]) {
        memoryOverrides.withLock { m in
            m = m.filter { $0.value.owner != nil }
            m[ObjectIdentifier(owner)] = MemoryOverride(owner: owner, regions: regions, volatile: volatile)
        }
        resetPools(owner: owner)
    }

    /// Run `body` on every engine created so far (e.g. to push a rename to all decompilers).
    public func forEachIdle(_ body: (SleighEngine) -> Void) {
        lock.lock(); defer { lock.unlock() }
        idle.forEach(body)
    }
}

