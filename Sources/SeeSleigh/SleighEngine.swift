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
    // Keeps the backing memory alive for the engine's lifetime.
    private let owner: AnyObject?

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
        if !op.inputs.isEmpty { s += " " + op.inputs.map(describe).joined(separator: ", ") }
        return s
    }

    /// Decode one instruction. `text`/`pcode` select which facets to produce (text is needed
    /// for listings; p-code for analysis). Returns nil for unmapped or undecodable bytes.
    public func decode(at address: Address, text: Bool = true, pcode: Bool = true) -> Instruction? {
        var insn = see_insn()
        var flags: UInt32 = 0
        if text { flags |= UInt32(SEE_DECODE_TEXT) }
        // p-code is always needed to classify flow
        flags |= UInt32(SEE_DECODE_PCODE)
        let st = see_decode(handle, address, flags, &insn)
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
        return Instruction(address: address, length: Int(insn.length),
                           mnemonic: text ? String(cString: insn.mnemonic) : "",
                           operands: text ? String(cString: insn.operands) : "",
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
    public func setNoReturn(_ addr: Address, _ value: Bool) { see_arch_set_noreturn(handle, addr, value ? 1 : 0) }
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

    /// Raw native decompilation. Engine-neutral types live in SeeDecompiler.
    public struct RawDecompilation: Sendable {
        public struct Token: Sendable {
            public var kind: UInt8
            public var color: UInt8
            public var indent: UInt16
            public var text: String
            public var address: Address?
            public var target: Address?
        }
        public var tokens: [Token]
        public var pcode: String?
        public var warnings: String?
    }

    public func decompile(_ addr: Address, includeHighPcode: Bool) throws(SeeError) -> RawDecompilation {
        var err: UnsafeMutablePointer<CChar>?
        guard let r = see_decompile(handle, addr, includeHighPcode ? UInt32(SEE_DECOMP_HIGH_PCODE) : 0, &err) else {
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
            tokens.append(.init(kind: t.kind, color: t.color, indent: t.indent, text: s,
                                address: t.address == .max ? nil : t.address, target: t.target == .max ? nil : t.target))
        }
        return RawDecompilation(tokens: tokens,
                                pcode: r.pointee.pcode.map { String(cString: $0) },
                                warnings: r.pointee.warnings.map { String(cString: $0) })
    }
}

/// A pool of engines, one per concurrent worker. Engines are created lazily (creation parses the
/// processor spec, ~tens of ms) and reused; `withEngine` borrows one for the duration of a call.
public final class EnginePool: @unchecked Sendable {
    public let languageID: String
    private let regions: [MemoryRegion]
    private let owner: AnyObject?
    private let lock = NSLock()
    private var idle: [SleighEngine] = []
    private var created = 0
    public let maxEngines: Int
    private let available: DispatchSemaphore
    private let prepare: (@Sendable (SleighEngine) -> Void)?
    /// Context regions applied to every new engine before it decodes (per-function ARM/Thumb
    /// mode). Evaluated at creation, so engines created after `reset()` see the current map.
    public let context: (@Sendable () -> [ContextRegion])?

    public init(languageID: String, regions: [MemoryRegion], owner: AnyObject?, maxEngines: Int = ProcessInfo.processInfo.activeProcessorCount,
                context: (@Sendable () -> [ContextRegion])? = nil, prepare: (@Sendable (SleighEngine) -> Void)? = nil) {
        self.languageID = languageID
        self.regions = regions
        self.owner = owner
        self.maxEngines = max(1, maxEngines)
        self.available = DispatchSemaphore(value: self.maxEngines)
        self.context = context
        self.prepare = prepare
        if let owner { EnginePool.register(self, owner: owner) }
    }

    /// A separate, lazily initialized engine for interactive reads during batch analysis.
    public func interactivePool() -> EnginePool {
        EnginePool(languageID: languageID, regions: regions, owner: owner, maxEngines: 1, context: context)
    }

    public func withEngine<R>(_ body: (SleighEngine) throws -> R) throws -> R {
        available.wait()
        defer { available.signal() }
        lock.lock()
        // Taken before creating an engine, so one created while `reset()` runs is retired.
        let borrowedGeneration = generation
        let engine: SleighEngine
        if let e = idle.popLast() {
            lock.unlock()
            engine = e
        } else {
            created += 1
            lock.unlock()
            do {
                engine = try SleighEngine(languageID: languageID, regions: regions, owner: owner)
                if let context { try engine.setContext(context()) }
                prepare?(engine)
            } catch {
                lock.lock(); created -= 1; lock.unlock()
                throw error
            }
        }
        defer {
            lock.lock()
            if borrowedGeneration == generation { idle.append(engine) } else { retired.append(engine) }
            lock.unlock()
        }
        return try body(engine)
    }

    // MARK: Memory refresh (patching)

    private var generation = 0
    /// Engines dropped by `reset()`. Kept alive (not reused) so per-engine bookkeeping keyed by
    /// `ObjectIdentifier` elsewhere can never confuse a fresh engine with a freed one.
    private var retired: [SleighEngine] = []

    /// Stop reusing existing engines: later borrows get freshly created engines. Call after the
    /// bytes behind `regions` changed (SLEIGH caches decoded instructions per address).
    /// Engines currently borrowed finish their call and are then retired.
    public func reset() {
        lock.lock(); defer { lock.unlock() }
        generation += 1
        retired.append(contentsOf: idle)
        idle.removeAll()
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

    /// Run `body` on every engine created so far (e.g. to push a rename to all decompilers).
    public func forEachIdle(_ body: (SleighEngine) -> Void) {
        lock.lock(); defer { lock.unlock() }
        idle.forEach(body)
    }
}
