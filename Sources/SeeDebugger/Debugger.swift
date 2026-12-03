import Foundation
public import SeeCore
public import SeeAnalysis
import SeeLoaders
import Synchronization

/// Links a debug session to an opened binary so runtime addresses map back to See's static
/// addresses and names.
public struct StaticBinding: Sendable {
    public let binaryID: String
    public let program: Program
    public init(binaryID: String, program: Program) {
        self.binaryID = binaryID
        self.program = program
    }

    /// Whether an LLDB main-module UUID/path describes this binary.
    public func matches(uuid: String?, path: String?) -> Bool {
        func norm(_ s: String) -> String { s.replacingOccurrences(of: "-", with: "").uppercased() }
        if let u = uuid, !u.isEmpty, let mine = program.image.uuid { return norm(u) == norm(mine) }
        if let path {
            return URL(fileURLWithPath: path).standardizedFileURL.resolvingSymlinksInPath()
                == program.url.standardizedFileURL.resolvingSymlinksInPath()
        }
        return false
    }
}

/// One debugging session: an `xcrun lldb` subprocess driving one target process.
///
/// Run requests (launch, attach, continue, step) return when the process stops, exits, or the
/// request's timeout passes (then `timedOut` is true and the process keeps running). While one is
/// in flight, only `interrupt` and `state` are accepted. When the process exits, is killed or is
/// detached, lldb is shut down and the final state stays readable.
public actor DebugSession {
    public nonisolated let id: String
    nonisolated let bridge: LLDBBridge
    public private(set) var binding: StaticBinding?
    public internal(set) var lastState: DebugState
    public private(set) var ended = false
    public internal(set) var targetPath: String?
    var slide: Int64?
    var busy: String?
    private var mismatchNote: String?
    /// Remote/core session details (see Debugger+Remote.swift).
    var remote = RemoteContext()
    /// Logs, trace buffer, coverage and step records (see Debugger+Pro.swift).
    var pro = ProContext()
    private let stdoutURL: URL
    private let stderrURL: URL

    /// Grace added to a request's own wait before the bridge gives up on lldb.
    static let grace: Double = 15
    static let quick: Double = 15

    init(id: String, bridge: LLDBBridge, binding: StaticBinding?) {
        self.id = id
        self.bridge = bridge
        self.binding = binding
        stdoutURL = bridge.workDir.appendingPathComponent("stdout.txt")
        stderrURL = bridge.workDir.appendingPathComponent("stderr.txt")
        lastState = DebugState(state: "none", timedOut: false, debugId: id, binaryId: binding?.binaryID)
    }

    static func start(id: String, binding: StaticBinding?) async throws(SeeError) -> DebugSession {
        let tmp = ProcessInfo.processInfo.environment["TMPDIR"].map { URL(fileURLWithPath: $0, isDirectory: true) }
            ?? FileManager.default.temporaryDirectory
        let dir = tmp.appendingPathComponent("see-lldb-\(id)-\(UUID().uuidString.prefix(8))")
        let bridge = try await LLDBBridge.start(workDir: dir)
        return DebugSession(id: id, bridge: bridge, binding: binding)
    }

    // MARK: Address translation

    /// Current ASLR slide of the main image (runtime − static), once the process is loaded.
    public var currentSlide: Int64? { slide }

    public func toRuntime(_ staticAddress: UInt64) throws(SeeError) -> UInt64 {
        guard let slide else { throw .invalidArgument(field: "address", message: "the main image is not loaded yet, so the ASLR slide is unknown; launch and stop the process first") }
        return staticAddress &+ UInt64(bitPattern: slide)
    }

    public func toStatic(_ runtime: UInt64) -> UInt64? {
        guard let slide else { return nil }
        let s = runtime &- UInt64(bitPattern: slide)
        if let b = binding { return b.program.image.isMapped(s) ? s : nil }
        if remote.rawImage { return s }
        return nil
    }

    func label(_ s: UInt64) -> String? { binding?.program.label(for: s) }

    func enrich(_ f: DebugFrame) -> DebugFrame {
        var f = f
        guard f.isMain || remote.rawImage else { return f }
        if let pc = f.pc?.value, let s = toStatic(pc) {
            f.staticAddress = Hex(s)
            f.label = label(s)
        } else if binding == nil, let fa = f.fileAddress {
            f.staticAddress = fa
        }
        return f
    }

    /// Link (or re-link) to an opened binary. Fails if the UUID differs from the debugged image.
    public func link(_ b: StaticBinding) throws(SeeError) {
        if let m = lastState.mainModule, m.uuid != nil || m.path != nil, !b.matches(uuid: m.uuid, path: m.path) {
            throw .invalidArgument(field: "binary_id", message: "\(b.binaryID) is not the debugged image (\(m.path ?? "?"))")
        }
        binding = b
        updateSlide(lastState.mainModule)
        lastState.binaryId = b.binaryID
    }

    private func updateSlide(_ m: DebugMainModule?) {
        guard let m else { return }
        if let b = binding, (m.uuid != nil || m.path != nil), !b.matches(uuid: m.uuid, path: m.path) {
            mismatchNote = "binary \(b.binaryID) does not match the debugged image \(m.path ?? "?"); static mapping disabled"
            binding = nil
        }
        guard let load = m.headerLoadAddress?.value else { return }
        let base = binding?.program.image.imageBase ?? m.headerFileAddress?.value
        if let base { slide = Int64(bitPattern: load &- base) }
    }


    // MARK: State handling

    private static func tail(_ url: URL, max: Int = 4096) -> String? {
        guard let h = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? h.close() }
        guard let end = try? h.seekToEnd(), end > 0 else { return nil }
        try? h.seek(toOffset: end > UInt64(max) ? end - UInt64(max) : 0)
        guard let d = try? h.readToEnd() else { return nil }
        return String(decoding: d, as: UTF8.self)
    }

    func absorb(_ raw: DebugState) async -> DebugState {
        var st = raw
        updateSlide(st.mainModule)
        remote.absorb(&st, slide: &slide, hasBinding: binding != nil)
        if var stop = st.stop {
            if let f = stop.frame { stop.frame = enrich(f) }
            st.stop = stop
        }
        st.debugId = id
        st.binaryId = binding?.binaryID
        st.slide = slide
        st.stdoutTail = Self.tail(stdoutURL)
        st.stderrTail = Self.tail(stderrURL)
        st.note = [mismatchNote, remote.note].compactMap { $0 }.joined(separator: "; ").nilIfEmpty
        if let log = st.log { st.log = absorbLog(log) }
        if let w = st.stop?.watchpointIds, !w.isEmpty, st.stop?.reason == "watchpoint" {
            st.note = [st.note, "watchpoint \(w.map(String.init).joined(separator: ", ")) triggered"].compactMap { $0 }.joined(separator: "; ")
        }
        lastState = st
        if st.isFinal { await end() }
        st.ended = ended ? true : nil
        lastState.ended = st.ended
        return st
    }

    func end() async {
        guard !ended else { return }
        ended = true
        // Read the target's output before the work directory goes away.
        lastState.stdoutTail = Self.tail(stdoutURL)
        lastState.stderrTail = Self.tail(stderrURL)
        await bridge.shutdown()
    }

    func ensureUsable(_ what: String) throws(SeeError) {
        if ended {
            throw .invalidArgument(field: "debug_id", message: "debug session \(id) has ended (\(lastState.state)\(lastState.exitStatus.map { ", exit status \($0)" } ?? "")); start a new one with debug_launch or debug_attach")
        }
        if let busy {
            throw .analysisPending("debug session \(id) is busy with \(busy) while the process runs; call debug_interrupt or wait for it to return before \(what)")
        }
    }

    func run(_ what: String, _ cmd: String, _ args: [String: DValue], wait: Double) async throws(SeeError) -> DebugState {
        try ensureUsable(what)
        busy = what
        defer { busy = nil }
        var a = args
        a["timeout"] = .double(wait)
        let raw: DebugState
        do {
            raw = try await bridge.call(cmd, a, timeout: wait + Self.grace)
        } catch {
            if case .timeout = error { await end() }
            if !bridge.isAlive { await end() }
            throw error
        }
        return await absorb(raw)
    }

    func quick<T: Decodable & Sendable>(_ what: String, _ cmd: String, _ args: [String: DValue] = [:], as: T.Type = T.self) async throws(SeeError) -> T {
        try ensureUsable(what)
        do { return try await bridge.call(cmd, args, timeout: Self.quick) } catch {
            if !bridge.isAlive { await end() }
            throw error
        }
    }

    // MARK: Process control

    func launch(_ o: LaunchOptions) async throws(SeeError) -> DebugState {
        try ensureUsable("launch")
        targetPath = o.path
        var t: [String: DValue] = ["path": .string(o.path)]
        if let arch = o.arch ?? binding?.program.image.architecture.rawValue { t["arch"] = .string(arch) }
        struct Created: Decodable { var triple: String?; var mainModule: DebugMainModule? }
        let created: Created = try await quick("launch", "create_target", t)
        if let m = created.mainModule { lastState.mainModule = m; updateSlide(m) }
        for b in o.breakpoints { _ = try await setBreakpoint(b) }
        var a: [String: DValue] = [
            "args": .array(o.arguments.map { .string($0) }),
            "env": .object(o.environment.mapValues { .string($0) }),
            "stop_at_entry": .bool(o.stopAtEntry),
            "disable_aslr": .bool(o.disableASLR),
            "stdout_path": .string(stdoutURL.path),
            "stderr_path": .string(stderrURL.path),
        ]
        if let cwd = o.workingDirectory { a["cwd"] = .string(cwd) }
        let st: DebugState
        do { st = try await run("launch", "launch", a, wait: o.timeout) } catch {
            if case .engine(let m) = error, m.hasPrefix("launch failed") {
                throw .capabilityUnavailable("\(m). The OS refused to let LLDB debug the process: check that Developer Mode / DevToolsSecurity is enabled, that See is not running inside a sandbox, and that the target is not SIP-protected or hardened without get-task-allow.")
            }
            throw error
        }
        if st.state == "exited", st.exitStatus == -1, (st.exitDescription ?? "").isEmpty == false {
            throw .capabilityUnavailable("launch failed: \(st.exitDescription ?? ""). Debugging may be blocked (Developer Mode / DevToolsSecurity / sandbox).")
        }
        return st
    }

    func attach(_ o: AttachOptions) async throws(SeeError) -> DebugState {
        try ensureUsable("attach")
        if let path = o.path {
            targetPath = path
            var t: [String: DValue] = ["path": .string(path)]
            if let arch = binding?.program.image.architecture.rawValue { t["arch"] = .string(arch) }
            struct Created: Decodable { var triple: String? }
            let _: Created = try await quick("attach", "create_target", t)
        }
        var a: [String: DValue] = ["wait_for": .bool(o.waitFor)]
        if let pid = o.pid { a["pid"] = .int(Int64(pid)) }
        if let name = o.name { a["name"] = .string(name) }
        let st: DebugState
        do { st = try await run("attach", "attach", a, wait: o.timeout) } catch {
            if case .engine(let m) = error, m.hasPrefix("attach failed") {
                throw .capabilityUnavailable("\(m). Attaching needs debugging rights for that process: Developer Mode / DevToolsSecurity enabled, See not sandboxed, and a target that is not SIP-protected or hardened without get-task-allow.")
            }
            throw error
        }
        targetPath = targetPath ?? st.mainModule?.path
        return st
    }

    public func resume(timeout: Double = 30) async throws(SeeError) -> DebugState {
        if singleStepsRuns { return try await recordedResume(timeout: timeout) }
        return try await run("continue", "continue", [:], wait: timeout)
    }

    public func step(_ kind: StepKind, threadID: UInt64? = nil, count: Int = 1, timeout: Double = 30) async throws(SeeError) -> DebugState {
        if singleStepsRuns { return try await recordedStep(kind, threadID: threadID, count: count, timeout: timeout) }
        var st = lastState
        for _ in 0..<max(1, count) {
            var a: [String: DValue] = ["kind": .string(kind.rawValue)]
            if let threadID { a["thread_id"] = .int(Int64(bitPattern: threadID)) }
            st = try await run("step \(kind.rawValue)", "step", a, wait: timeout)
            if !st.isStopped || st.timedOut { break }
        }
        return st
    }

    /// Stop a running process. Accepted while a continue/step is in flight (that request then
    /// returns with the stop).
    public func interrupt(timeout: Double = 10) async throws(SeeError) -> DebugState {
        if ended { return lastState }
        let raw: DebugState = try await bridge.call("interrupt", ["timeout": .double(timeout)], timeout: timeout + Self.grace)
        return await absorb(raw)
    }

    /// Current state. While a run request is in flight this reports "running" without asking lldb.
    public func state() async throws(SeeError) -> DebugState {
        if ended { return lastState }
        if let busy {
            var s = lastState
            s.state = "running"
            s.stop = nil
            s.note = "\(busy) in progress"
            return s
        }
        let raw: DebugState = try await quick("state", "state")
        return await absorb(raw)
    }

    public func detach() async throws(SeeError) -> DebugState {
        if ended { return lastState }
        if busy != nil { _ = try? await interrupt() }
        let raw: DebugState = try await bridge.call("detach", [:], timeout: Self.quick)
        var st = await absorb(raw)
        if !ended { await end(); st.ended = true }
        return st
    }

    public func kill() async throws(SeeError) -> DebugState {
        if ended { return lastState }
        if busy != nil { _ = try? await interrupt() }
        var st = lastState
        if let raw: DebugState = try? await bridge.call("kill", [:], timeout: Self.quick) { st = await absorb(raw) }
        if !ended { await end() }
        st.ended = true
        lastState.ended = true
        return st
    }

    /// End the session: kill a launched process / detach an attached one, then quit lldb.
    public func close() async {
        await end()
    }

    // MARK: Breakpoints

    public func setBreakpoint(_ r: BreakpointRequest) async throws(SeeError) -> DebugBreakpoint {
        var a: [String: DValue] = [:]
        switch r.location {
        case .staticAddress(let s) where remote.rawImage: a["load_address"] = .hex(s &+ UInt64(bitPattern: slide ?? 0))
        case .staticAddress(let s): a["file_address"] = .hex(s)
        case .runtimeAddress(let v): a["load_address"] = .hex(v)
        case .symbol(let n): a["symbol"] = .string(n)
        }
        if let c = r.condition { a["condition"] = .string(c) }
        if r.oneShot { a["one_shot"] = .bool(true) }
        if let n = r.ignoreCount { a["ignore_count"] = .int(Int64(n)) }
        if let l = r.log { a["log"] = .string(l) }
        if let c = r.commands { a["commands"] = .array(c.map { .string($0) }) }
        if let ac = r.autoContinue { a["auto_continue"] = .bool(ac) }
        let bp: DebugBreakpoint = try await quick("setting a breakpoint", "breakpoint_set", a)
        return enrich(bp)
    }

    public func removeBreakpoint(_ id: Int) async throws(SeeError) {
        struct Removed: Decodable { var removed: Int }
        let _: Removed = try await quick("removing a breakpoint", "breakpoint_remove", ["target_id": .int(Int64(id))])
    }

    public func breakpoints() async throws(SeeError) -> [DebugBreakpoint] {
        struct List: Decodable { var breakpoints: [DebugBreakpoint] }
        let l: List = try await quick("listing breakpoints", "breakpoint_list")
        return l.breakpoints.map(enrich)
    }

    func enrich(_ bp: DebugBreakpoint) -> DebugBreakpoint {
        var bp = bp
        bp.locations = bp.locations.map { loc in
            var loc = loc
            if loc.isMain == true || remote.rawImage {
                if let la = loc.loadAddress?.value, let s = toStatic(la) {
                    loc.staticAddress = Hex(s)
                } else if let fa = loc.fileAddress?.value {
                    // Before launch LLDB reports file addresses, which equal See's static addresses.
                    loc.staticAddress = Hex(fa)
                }
                if let s = loc.staticAddress?.value { loc.label = label(s) }
            }
            return loc
        }
        return bp
    }

    // MARK: Inspection

    public func registers(threadID: UInt64? = nil, frame: Int = 0, names: [String] = [], all: Bool = false) async throws(SeeError) -> DebugRegisters {
        var a: [String: DValue] = ["frame": .int(Int64(frame)), "all": .bool(all)]
        if let threadID { a["thread_id"] = .int(Int64(bitPattern: threadID)) }
        if !names.isEmpty { a["names"] = .array(names.map { .string($0) }) }
        var r: DebugRegisters = try await quick("reading registers", "registers", a)
        r.registers = r.registers.map { reg in
            var reg = reg
            if let v = reg.u64?.value, let s = toStatic(v) {
                reg.staticAddress = Hex(s)
                reg.label = label(s)
            }
            return reg
        }
        return r
    }

    public static let maxMemory = 64 * 1024

    public func readMemory(runtimeAddress: UInt64, size: Int) async throws(SeeError) -> DebugMemory {
        guard size > 0, size <= Self.maxMemory else { throw .invalidArgument(field: "size", message: "1…\(Self.maxMemory) bytes") }
        var m: DebugMemory = try await quick("reading memory", "read_memory", ["address": .hex(runtimeAddress), "size": .int(Int64(size))])
        if let s = toStatic(runtimeAddress) { m.staticAddress = Hex(s); m.label = label(s) }
        return m
    }

    public func writeMemory(runtimeAddress: UInt64, bytes: [UInt8]) async throws(SeeError) -> DebugMemoryWrite {
        guard !bytes.isEmpty, bytes.count <= Self.maxMemory else { throw .invalidArgument(field: "hex", message: "1…\(Self.maxMemory) bytes") }
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        return try await quick("writing memory", "write_memory", ["address": .hex(runtimeAddress), "hex": .string(hex)])
    }

    public func backtrace(threadID: UInt64? = nil, limit: Int = 64) async throws(SeeError) -> DebugBacktrace {
        var a: [String: DValue] = ["limit": .int(Int64(limit))]
        if let threadID { a["thread_id"] = .int(Int64(bitPattern: threadID)) }
        var bt: DebugBacktrace = try await quick("getting a backtrace", "backtrace", a)
        bt.frames = bt.frames.map(enrich)
        return bt
    }

    public func threads() async throws(SeeError) -> DebugThreads {
        var t: DebugThreads = try await quick("listing threads", "threads")
        t.threads = t.threads.map { th in
            var th = th
            if let f = th.frame { th.frame = enrich(f) }
            return th
        }
        return t
    }
}

/// All debug sessions, keyed by `debug_id` ("d1", "d2", …). Thread-safe.
public final class DebuggerManager: Sendable {
    public static let shared = DebuggerManager()

    private struct State {
        var sessions: [String: DebugSession] = [:]
        var order: [String] = []
        var counter = 0
    }
    private let state = Mutex(State())
    public static let maxSessions = 8

    public init() {}

    public func session(_ id: String) -> DebugSession? { state.withLock { $0.sessions[id] } }
    public func sessions() -> [DebugSession] { state.withLock { s in s.order.compactMap { s.sessions[$0] } } }

    func reserve() throws(SeeError) -> String {
        try state.withLock { s throws(SeeError) -> String in
            guard s.sessions.count < Self.maxSessions else {
                throw .capabilityUnavailable("too many debug sessions (\(Self.maxSessions)); end one with debug_kill or debug_detach")
            }
            s.counter += 1
            return "d\(s.counter)"
        }
    }

    func register(_ d: DebugSession) {
        state.withLock { s in
            s.sessions[d.id] = d
            s.order.append(d.id)
        }
    }

    /// Start lldb, create the target, set the initial breakpoints and launch.
    /// Launching runs the target's code on this Mac.
    public func launch(_ o: LaunchOptions, binding: StaticBinding?) async throws(SeeError) -> (DebugSession, DebugState) {
        guard FileManager.default.isExecutableFile(atPath: o.path) else { throw .notFound("no executable at \(o.path)") }
        let id = try reserve()
        let d = try await DebugSession.start(id: id, binding: binding)
        do {
            let st = try await d.launch(o)
            register(d)
            return (d, st)
        } catch {
            await d.close()
            throw error
        }
    }

    public func attach(_ o: AttachOptions, binding: StaticBinding?) async throws(SeeError) -> (DebugSession, DebugState) {
        guard o.pid != nil || (o.name?.isEmpty == false) else { throw .invalidArgument(field: "pid", message: "pid or name required") }
        let id = try reserve()
        let d = try await DebugSession.start(id: id, binding: binding)
        do {
            let st = try await d.attach(o)
            register(d)
            return (d, st)
        } catch {
            await d.close()
            throw error
        }
    }

    /// Forget a session (after closing it).
    public func remove(_ id: String) async {
        let d = state.withLock { s -> DebugSession? in
            s.order.removeAll { $0 == id }
            return s.sessions.removeValue(forKey: id)
        }
        await d?.close()
    }

    /// End every session (kill launched processes, detach attached ones, quit lldb).
    public func shutdownAll() async {
        let all = state.withLock { s -> [DebugSession] in
            let a = Array(s.sessions.values)
            s.sessions.removeAll()
            s.order.removeAll()
            return a
        }
        for d in all { await d.close() }
    }
}
