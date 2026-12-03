import Foundation
public import SeeCore
import SeeAnalysis

// Pro debugger features: watchpoints, expression evaluation, breakpoint hit/ignore counts,
// logpoints and commands, instruction/function tracing with coverage, and lightweight
// record / step-back. The LLDB side lives in ProDriverSource.python.

// MARK: - Public models

/// A logpoint message or the output of a breakpoint command.
public struct DebugLogEntry: Codable, Sendable, Hashable {
    public var seq: Int
    /// "log" (logpoint message) or "command" (breakpoint command output).
    public var kind: String
    public var breakpointId: Int?
    public var threadId: UInt64?
    public var pc: Hex?
    public var message: String
    public var time: Double?
    public var staticAddress: Hex?
    public var label: String?
}

public enum WatchKind: String, Sendable, CaseIterable, Codable {
    /// Stop on every read.
    case read
    /// Stop on every store, even one that writes the same value.
    case write
    case readWrite = "read_write"
    /// Stop on stores that change the value.
    case modify
}

/// How a watchpoint is implemented.
public enum WatchMethod: String, Sendable, CaseIterable, Codable {
    /// CPU debug registers (fast; few, at most 8 bytes, aligned).
    case hardware
    /// Software: single-step every instruction and compare the watched bytes (stores only; slow).
    case step
    /// Software: mprotect the watched pages and handle the faults (reads and writes; each access
    /// to the page costs two calls into the target).
    case page
}

public struct WatchpointRequest: Sendable {
    /// Runtime address to watch (or `variable`).
    public var runtimeAddress: UInt64?
    public var method: WatchMethod = .hardware
    /// LLDB variable path in the selected frame, e.g. "x" or "p->next".
    public var variable: String?
    public var size: Int
    public var kind: WatchKind
    public var condition: String?
    public var ignoreCount: Int?
    public var threadID: UInt64?
    public var frame: Int

    public init(runtimeAddress: UInt64? = nil, variable: String? = nil, size: Int = 8, kind: WatchKind = .write,
                condition: String? = nil, ignoreCount: Int? = nil, threadID: UInt64? = nil, frame: Int = 0) {
        self.runtimeAddress = runtimeAddress
        self.variable = variable
        self.size = size
        self.kind = kind
        self.condition = condition
        self.ignoreCount = ignoreCount
        self.threadID = threadID
        self.frame = frame
    }
}

public struct DebugWatchpoint: Codable, Sendable {
    public var id: Int
    public var address: Hex?
    public var size: Int
    public var kind: String?
    public var enabled: Bool
    public var hitCount: Int
    public var ignoreCount: Int?
    public var condition: String?
    public var spec: String?
    public var staticAddress: Hex?
    public var label: String?
    /// Software watchpoint (method step or page).
    public var software: Bool?
    public var method: String?
    /// Speed warning for software watchpoints.
    public var warning: String?
}

/// Changes to an existing breakpoint. nil leaves a field alone; an empty string clears
/// `condition` / `log`, an empty array clears `commands`.
public struct BreakpointChange: Sendable {
    public var enabled: Bool?
    public var condition: String?
    public var ignoreCount: Int?
    public var log: String?
    public var commands: [String]?
    public var autoContinue: Bool?
    public init(enabled: Bool? = nil, condition: String? = nil, ignoreCount: Int? = nil, log: String? = nil,
                commands: [String]? = nil, autoContinue: Bool? = nil) {
        self.enabled = enabled
        self.condition = condition
        self.ignoreCount = ignoreCount
        self.log = log
        self.commands = commands
        self.autoContinue = autoContinue
    }
}

public struct WatchpointChange: Sendable {
    public var enabled: Bool?
    public var condition: String?
    public var ignoreCount: Int?
    public init(enabled: Bool? = nil, condition: String? = nil, ignoreCount: Int? = nil) {
        self.enabled = enabled
        self.condition = condition
        self.ignoreCount = ignoreCount
    }
}

/// Result of an expression or variable evaluation.
public struct DebugValue: Codable, Sendable {
    public var name: String?
    public var type: String?
    public var value: String?
    public var summary: String?
    public var error: String?
    public var u64: Hex?
    public var numChildren: Int?
    public var children: [DebugValue]?
    public var expression: String?
    public var threadId: UInt64?
    public var frame: Int?
    public var staticAddress: Hex?
    public var label: String?
}

public struct EvaluateRequest: Sendable {
    public var expression: String
    public var threadID: UInt64?
    public var frame: Int
    /// LLDB language name (c, c++, objective-c, swift, …). Default: the frame's language.
    public var language: String?
    /// Allow running code in the target (function calls, JIT). false: variable paths and
    /// expressions LLDB can interpret without running the target.
    public var runCode: Bool
    public var timeout: Double
    public var depth: Int
    public var maxChildren: Int
    public init(_ expression: String, threadID: UInt64? = nil, frame: Int = 0, language: String? = nil,
                runCode: Bool = true, timeout: Double = 5, depth: Int = 1, maxChildren: Int = 32) {
        self.expression = expression
        self.threadID = threadID
        self.frame = frame
        self.language = language
        self.runCode = runCode
        self.timeout = timeout
        self.depth = depth
        self.maxChildren = maxChildren
    }
}

public enum TraceMode: String, Sendable, CaseIterable, Codable {
    /// Single-step every instruction (optionally only inside a range).
    case instructions
    /// Auto-continuing breakpoints on function entries (and return addresses) over a run.
    case functions
    /// Auto-continuing breakpoints on basic-block starts from See's CFG; indirect branches are
    /// single-stepped once. Much faster than instruction stepping for coverage.
    case blocks
}

public enum TraceOutOfRange: String, Sendable, CaseIterable, Codable {
    /// A call that leaves the range runs natively until it returns.
    case stepOut = "step_out"
    /// End the trace when execution leaves the range.
    case stop
    /// Keep single-stepping outside the range without recording those addresses.
    case follow
}

public struct TraceRequest: Sendable {
    public var mode: TraceMode
    /// Instructions mode: instructions to execute at most.
    public var maxSteps: Int
    /// Runtime range [start, end) whose addresses are recorded (nil: everything).
    public var rangeStart: UInt64?
    public var rangeEnd: UInt64?
    /// Runtime addresses that end the trace when reached.
    public var until: [UInt64]
    public var outOfRange: TraceOutOfRange
    public var stopAtBreakpoints: Bool
    /// Step over calls (instruction_over) instead of into them.
    public var stepOverCalls: Bool
    public var threadID: UInt64?
    /// Functions mode: static addresses of the functions to trace (nil: every non-stub function
    /// of the linked binary, up to `maxFunctionBreakpoints`).
    public var functions: [UInt64]?
    /// Functions mode: extra runtime addresses (functions in other modules).
    public var runtimeFunctions: [UInt64]
    /// Functions mode: symbols in any module, "name" or "module`name" (resolved by LLDB, also in
    /// libraries loaded later).
    public var symbols: [String] = []
    /// Functions mode: also break on return addresses to record returns and call edges.
    public var returns = true
    /// Functions/blocks mode: disable each breakpoint after its first hit (coverage only, fastest).
    public var once = false
    public var maxHits: Int
    public var timeout: Double

    public init(mode: TraceMode = .instructions, maxSteps: Int = 10_000, rangeStart: UInt64? = nil, rangeEnd: UInt64? = nil,
                until: [UInt64] = [], outOfRange: TraceOutOfRange = .stepOut, stopAtBreakpoints: Bool = true,
                stepOverCalls: Bool = false, threadID: UInt64? = nil, functions: [UInt64]? = nil,
                runtimeFunctions: [UInt64] = [], maxHits: Int = 100_000, timeout: Double = 30) {
        self.mode = mode
        self.maxSteps = maxSteps
        self.rangeStart = rangeStart
        self.rangeEnd = rangeEnd
        self.until = until
        self.outOfRange = outOfRange
        self.stopAtBreakpoints = stopAtBreakpoints
        self.stepOverCalls = stepOverCalls
        self.threadID = threadID
        self.functions = functions
        self.runtimeFunctions = runtimeFunctions
        self.maxHits = maxHits
        self.timeout = timeout
    }
}

public struct TraceEvent: Codable, Sendable {
    /// instruction, call (site → target), function (entry), return (function → return address),
    /// block (block start), indirect (indirect branch site → target).
    public enum Kind: String, Codable, Sendable, CaseIterable { case instruction, call, function, `return`, block, indirect }
    /// Position in the session's trace (0 = first event ever recorded).
    public var seq: Int
    public var kind: Kind
    public var pc: Hex
    /// Call target (call, indirect) or the return address (return).
    public var target: Hex?
    public var threadId: UInt64?
    public var staticAddress: Hex?
    public var label: String?
    public var targetStatic: Hex?
    public var targetLabel: String?
}

public struct DebugTraceResult: Codable, Sendable {
    public var mode: String
    /// max_steps, until, left_range, breakpoint, watchpoint, signal, exception, exited, timeout,
    /// interrupted, line, stopped.
    public var reason: String
    /// Instructions executed (instructions mode) or function-entry hits (functions mode).
    public var steps: Int
    /// Events added to the trace buffer by this request.
    public var recorded: Int
    /// Events of this request that did not fit the per-request buffer.
    public var dropped: Int
    public var newAddresses: Int
    public var uniqueAddresses: Int
    public var calls: Int
    public var functions: Int?
    public var records: Int?
    /// Functions mode: returns matched to an entry; distinct call edges seen.
    public var returns: Int?
    public var callEdges: Int?
    /// Blocks mode: block breakpoints set, indirect branches resolved, blocks found at runtime.
    public var blocks: Int?
    public var indirect: Int?
    public var dynamicBlocks: Int?
    /// Seconds spent creating breakpoints.
    public var setupSeconds: Double?
    public var state: DebugState
}

/// One caller → callee edge of the call graph observed by function tracing.
public struct CallGraphEdge: Codable, Sendable {
    public var caller: String
    public var callerAddress: Hex?
    public var callee: String
    public var calleeAddress: Hex?
    public var calls: Int
    /// Return addresses (call site + instruction size), static when inside the binary.
    public var returnAddresses: [Hex]
}

public struct CoverageEntry: Codable, Sendable {
    public var runtime: Hex
    public var staticAddress: Hex?
    public var label: String?
    public var hits: Int
}

public struct FunctionCoverage: Codable, Sendable {
    public var address: Hex
    public var name: String
    public var instructionsHit: Int
    public var instructions: Int
    public var hits: Int
}

public struct DebugCoverage: Codable, Sendable {
    public var uniqueAddresses: Int
    public var totalHits: Int
    /// Addresses inside the linked binary.
    public var mappedAddresses: Int
    public var bufferedEvents: Int
    public var bufferCapacity: Int
    public var droppedEvents: Int
    public var functions: [FunctionCoverage]
    public var entries: [CoverageEntry]?
}

public enum CoverageFormat: String, Sendable, CaseIterable {
    /// One address per line (See static address; runtime for addresses outside the binary).
    case addresses
    /// `module+offset` per line (Lighthouse / Cartographer "modoff" format).
    case modoff
    case csv
    case json
}

public struct RecordedRegister: Codable, Sendable {
    public var name: String
    public var before: Hex
    public var after: Hex
}

public struct RecordedMemory: Codable, Sendable {
    public var address: Hex
    /// Bytes before the instruction ran (hex).
    public var old: String
    /// Bytes after it ran (hex).
    public var new: String
    public var staticAddress: Hex?
}

/// One recorded instruction: what it changed, so it can be undone.
public struct DebugStepRecord: Codable, Sendable {
    public var index: Int
    public var threadId: UInt64?
    public var pc: Hex
    public var nextPc: Hex
    public var staticAddress: Hex?
    public var label: String?
    public var text: String
    public var registers: [RecordedRegister]
    public var memory: [RecordedMemory]
    /// false when a memory write could not be decoded or read (step back may not restore it).
    public var complete: Bool
    /// Records made by one step/continue request share a group.
    public var group: Int?
    /// First record of a group: the other threads' registers when the request started (they stay
    /// suspended while one thread single-steps). Step back restores them.
    public var threads: [ThreadSnapshot]?
    /// Vector/FP registers the instruction names that it changed (v0…v31, xmm0…xmm15).
    public var vectorRegisters: [RecordedVector]?
}

public struct RecordedVector: Codable, Sendable {
    public var name: String
    /// Register bytes (hex, target byte order) before and after.
    public var before: String
    public var after: String
}

public struct ThreadSnapshot: Codable, Sendable {
    public var threadId: UInt64
    public var registers: [RecordedValue]
}

public struct RecordedValue: Codable, Sendable {
    public var name: String
    public var value: Hex
}

public struct DebugRecordStatus: Codable, Sendable {
    public var recording: Bool
    public var records: Int
    public var capacity: Int
    /// Oldest records discarded because the buffer was full (no step back past them).
    public var dropped: Int
    public var incomplete: Int
    public var firstIndex: Int?
    public var lastIndex: Int?
    public var maxStepsPerRequest: Int
}

// MARK: - Driver payloads

struct RawChange: Decodable, Sendable {
    var name: String, before: Hex, after: Hex
    init(from decoder: any Decoder) throws {
        var c = try decoder.unkeyedContainer()
        name = try c.decode(String.self)
        before = try c.decode(Hex.self)
        after = try c.decode(Hex.self)
    }
}

struct RawMemory: Decodable, Sendable {
    var address: Hex, old: String, new: String
    init(from decoder: any Decoder) throws {
        var c = try decoder.unkeyedContainer()
        address = try c.decode(Hex.self)
        old = try c.decode(String.self)
        new = (try? c.decode(String.self)) ?? ""
    }
}

struct RawThreadSnap: Decodable, Sendable {
    var threadId: UInt64
    var registers: [[String]]
    init(from decoder: any Decoder) throws {
        var c = try decoder.unkeyedContainer()
        threadId = try c.decode(UInt64.self)
        registers = try c.decode([[String]].self)
    }
}

/// `[address, "name"]` from the driver.
struct RawSymbol: Decodable, Sendable {
    var address: UInt64, name: String
    init(from decoder: any Decoder) throws {
        var c = try decoder.unkeyedContainer()
        address = try c.decode(UInt64.self)
        name = try c.decode(String.self)
    }
}

struct RawRecord: Decodable, Sendable {
    var pc: Hex
    var nextPc: Hex
    var text: String
    var changed: [RawChange]
    var memory: [RawMemory]
    var complete: Bool
    var threadId: UInt64?
    var threads: [RawThreadSnap]?
    /// [name, before hex bytes, after hex bytes]
    var vector: [[String]]?
}

struct RawTrace: Decodable, Sendable {
    var reason: String
    var steps: Int?
    var pcs: [UInt64]?
    var dropped: Int?
    var total: Int?
    var calls: [[UInt64]]?
    var records: [RawRecord]?
    var hits: [[UInt64]]?
    var functions: Int?
    var coverage: [[UInt64]]?
    var returnsTotal: Int?
    /// [return address, function entry, count]
    var edges: [[UInt64]]?
    /// [site, target, thread]
    var indirect: [[UInt64]]?
    var dynamicBlocks: Int?
    var blocks: Int?
    var symbols: [RawSymbol]?
    var setupSeconds: Double?
}

struct TraceReply: Decodable, Sendable {
    var state: DebugState
    var trace: RawTrace
    private enum K: String, CodingKey { case trace }
    init(from decoder: any Decoder) throws {
        state = try DebugState(from: decoder)
        trace = try decoder.container(keyedBy: K.self).decode(RawTrace.self, forKey: .trace)
    }
}

// MARK: - Session state

struct RawEvent: Sendable {
    var kind: TraceEvent.Kind
    var pc: UInt64
    var target: UInt64
    var thread: UInt64
}

/// Bounded trace buffer (a ring of the most recent events) plus complete coverage counts.
struct TraceBuffer: Sendable {
    var capacity = 200_000
    private(set) var events: [RawEvent] = []
    private var head = 0
    /// Events ever appended.
    private(set) var total = 0
    var coverage: [UInt64: Int] = [:]

    var dropped: Int { total - events.count }

    mutating func append(_ e: RawEvent) {
        if events.count < capacity { events.append(e) } else { events[head] = e; head = (head + 1) % capacity }
        total += 1
    }

    func ordered() -> [RawEvent] {
        events.count < capacity || head == 0 ? events : Array(events[head...] + events[..<head])
    }

    mutating func setCapacity(_ n: Int) {
        let kept = Array(ordered().suffix(n))
        events = kept
        head = 0
        capacity = max(1, n)
    }

    mutating func clear() {
        events = []
        head = 0
        total = 0
        coverage = [:]
    }
}

struct ProContext: Sendable {
    static let maxLog = 10_000
    var log: [DebugLogEntry] = []
    var trace = TraceBuffer()
    var recording = false
    var records: [DebugStepRecord] = []
    var recordCapacity = 10_000
    var recordDropped = 0
    var recordSeq = 0
    var recordGroup = 0
    var recordMaxSteps = 100_000
    /// Function tracing: (return address, function entry) → calls (runtime addresses).
    var callEdges: [CallKey: Int] = [:]
    /// Names of runtime addresses outside the linked binary ("module`symbol+off").
    var symbols: [UInt64: String] = [:]
    /// Ids of enabled single-step software watchpoints (continue/step then single-step).
    var stepWatches: Set<Int> = []
}

struct CallKey: Hashable, Sendable {
    var ret: UInt64
    var callee: UInt64
}

// MARK: - DebugSession API

extension DebugSession {
    /// Sanity bound for one function/block trace; breakpoints are created in batches.
    public static let maxFunctionBreakpoints = 1_000_000

    // MARK: Log

    func absorbLog(_ entries: [DebugLogEntry]) -> [DebugLogEntry] {
        let e = entries.map { entry -> DebugLogEntry in
            var entry = entry
            if let pc = entry.pc?.value, let s = toStatic(pc) {
                entry.staticAddress = Hex(s)
                entry.label = label(s)
            }
            return entry
        }
        pro.log.append(contentsOf: e)
        if pro.log.count > ProContext.maxLog { pro.log.removeFirst(pro.log.count - ProContext.maxLog) }
        return e
    }

    /// Logpoint messages and command output (oldest first), entries with seq > `since`.
    public func log(since: Int = 0, limit: Int = 500) -> [DebugLogEntry] {
        Array(pro.log.lazy.filter { $0.seq > since }.prefix(max(0, limit)))
    }

    public func clearLog() { pro.log.removeAll() }

    // MARK: Breakpoint options

    public func modifyBreakpoint(_ id: Int, _ c: BreakpointChange) async throws(SeeError) -> DebugBreakpoint {
        var a: [String: DValue] = ["target_id": .int(Int64(id))]
        if let v = c.enabled { a["enabled"] = .bool(v) }
        if let v = c.condition { a["condition"] = .string(v) }
        if let v = c.ignoreCount { a["ignore_count"] = .int(Int64(v)) }
        if let v = c.log { a["log"] = .string(v) }
        if let v = c.commands { a["commands"] = .array(v.map { .string($0) }) }
        if let v = c.autoContinue { a["auto_continue"] = .bool(v) }
        let bp: DebugBreakpoint = try await quick("changing a breakpoint", "breakpoint_modify", a)
        return enrich(bp)
    }

    // MARK: Watchpoints

    static func softwareWarning(_ method: String?) -> String? {
        switch method {
        case "step": "single-step watchpoint: while it is enabled every continue and step runs instruction by instruction (about 400–500 instructions per second); disable it to run at full speed"
        case "page": "page-protection watchpoint: every access to the watched page(s), not only to the watched bytes, faults and costs two mprotect calls in the target; system calls that read or write the page fail with EFAULT instead of stopping"
        default: nil
        }
    }

    private func enrich(_ w: DebugWatchpoint) -> DebugWatchpoint {
        var w = w
        if let a = w.address?.value, let s = toStatic(a) {
            w.staticAddress = Hex(s)
            w.label = label(s)
        }
        w.warning = Self.softwareWarning(w.method)
        if w.method == "step" {
            if w.enabled { pro.stepWatches.insert(w.id) } else { pro.stepWatches.remove(w.id) }
        }
        return w
    }

    public func setWatchpoint(_ r: WatchpointRequest) async throws(SeeError) -> DebugWatchpoint {
        if r.method != .hardware { return try await setSoftwareWatchpoint(r) }
        var a: [String: DValue] = ["kind": .string(r.kind.rawValue), "size": .int(Int64(r.size)), "frame": .int(Int64(r.frame))]
        if let v = r.variable, !v.isEmpty {
            a["variable"] = .string(v)
        } else if let addr = r.runtimeAddress {
            a["address"] = .hex(addr)
        } else {
            throw .invalidArgument(field: "address", message: "a watchpoint needs an address or a variable")
        }
        guard (1...64).contains(r.size) else { throw .invalidArgument(field: "size", message: "1…64 bytes") }
        if let c = r.condition, !c.isEmpty { a["condition"] = .string(c) }
        if let n = r.ignoreCount { a["ignore_count"] = .int(Int64(n)) }
        if let t = r.threadID { a["thread_id"] = .int(Int64(bitPattern: t)) }
        let w: DebugWatchpoint = try await quick("setting a watchpoint", "watchpoint_set", a)
        return enrich(w)
    }

    /// Software watchpoint: any number, any size up to 1 MiB, any alignment.
    func setSoftwareWatchpoint(_ r: WatchpointRequest) async throws(SeeError) -> DebugWatchpoint {
        var addr = r.runtimeAddress
        if let v = r.variable, !v.isEmpty {
            let e = try await evaluate(EvaluateRequest("&(\(v))", threadID: r.threadID, frame: r.frame, runCode: false, depth: 0))
            guard e.error == nil, let u = e.u64?.value else {
                throw .invalidArgument(field: "variable", message: e.error ?? "cannot take the address of '\(v)'")
            }
            addr = u
        }
        guard let addr else { throw .invalidArgument(field: "address", message: "a watchpoint needs an address or a variable") }
        guard (1...(1 << 20)).contains(r.size) else { throw .invalidArgument(field: "size", message: "1 byte … 1 MiB") }
        if r.method == .step, r.kind == .read || r.kind == .readWrite {
            throw .invalidArgument(field: "kind", message: "single-step watchpoints see stores only; use method=page for reads")
        }
        var a: [String: DValue] = ["address": .hex(addr), "size": .int(Int64(r.size)), "kind": .string(r.kind.rawValue),
                                   "method": .string(r.method.rawValue)]
        if let c = r.condition, !c.isEmpty { a["condition"] = .string(c) }
        if let n = r.ignoreCount { a["ignore_count"] = .int(Int64(n)) }
        let w: DebugWatchpoint = try await quick("setting a software watchpoint", "sw_watch_set", a)
        return enrich(w)
    }

    public func modifyWatchpoint(_ id: Int, _ c: WatchpointChange) async throws(SeeError) -> DebugWatchpoint {
        var a: [String: DValue] = ["target_id": .int(Int64(id))]
        if let v = c.enabled { a["enabled"] = .bool(v) }
        if let v = c.condition { a["condition"] = .string(v) }
        if let v = c.ignoreCount { a["ignore_count"] = .int(Int64(v)) }
        let w: DebugWatchpoint = try await quick("changing a watchpoint", "watchpoint_modify", a)
        return enrich(w)
    }

    public func removeWatchpoint(_ id: Int) async throws(SeeError) {
        struct Removed: Decodable { var removed: Int }
        let _: Removed = try await quick("removing a watchpoint", "watchpoint_remove", ["target_id": .int(Int64(id))])
        pro.stepWatches.remove(id)
    }

    public func watchpoints() async throws(SeeError) -> [DebugWatchpoint] {
        struct List: Decodable { var watchpoints: [DebugWatchpoint] }
        let l: List = try await quick("listing watchpoints", "watchpoint_list")
        pro.stepWatches = []
        return l.watchpoints.map { enrich($0) }
    }

    /// Continue and step must single-step (recording, or single-step software watchpoints).
    var singleStepsRuns: Bool { pro.recording || !pro.stepWatches.isEmpty }

    // MARK: Evaluate

    private func enrich(_ v: DebugValue) -> DebugValue {
        var v = v
        if let u = v.u64?.value, let s = toStatic(u) {
            v.staticAddress = Hex(s)
            v.label = label(s)
        }
        v.children = v.children?.map(enrich)
        return v
    }

    /// Evaluate an expression in a stopped frame. With `runCode` (the default) LLDB may call
    /// functions in the target.
    public func evaluate(_ r: EvaluateRequest) async throws(SeeError) -> DebugValue {
        var a: [String: DValue] = ["expression": .string(r.expression), "frame": .int(Int64(r.frame)),
                                   "run_code": .bool(r.runCode), "timeout": .double(r.timeout),
                                   "depth": .int(Int64(r.depth)), "max_children": .int(Int64(r.maxChildren))]
        if let t = r.threadID { a["thread_id"] = .int(Int64(bitPattern: t)) }
        if let l = r.language { a["language"] = .string(l) }
        try ensureUsable("evaluating")
        let v: DebugValue
        do { v = try await bridge.call("evaluate", a, timeout: r.timeout + Self.quick) } catch {
            if !bridge.isAlive { await end() }
            throw error
        }
        return enrich(v)
    }

    // MARK: Tracing

    func runTrace(_ what: String, _ cmd: String, _ args: [String: DValue], wait: Double) async throws(SeeError) -> (DebugState, RawTrace) {
        try ensureUsable(what)
        busy = what
        defer { busy = nil }
        var a = args
        a["timeout"] = .double(wait)
        let reply: TraceReply
        do {
            reply = try await bridge.call(cmd, a, timeout: wait + Self.grace + 10)
        } catch {
            if case .timeout = error { await end() }
            if !bridge.isAlive { await end() }
            throw error
        }
        let trace = reply.trace
        let st = await absorb(reply.state)
        return (st, trace)
    }

    /// Fold a driver trace into the buffer, coverage and step records. Returns (events added, new addresses, calls, records).
    /// `blocks`: block start → instruction addresses (runtime); a block hit covers each of them.
    func absorbTrace(_ t: RawTrace, blocks: [UInt64: [UInt64]]? = nil) -> (Int, Int, Int, Int) {
        let before = pro.trace.total
        var newAddresses = 0
        for c in t.coverage ?? [] where c.count == 2 {
            for a in blocks?[c[0]] ?? [c[0]] {
                if pro.trace.coverage[a] == nil { newAddresses += 1 }
                pro.trace.coverage[a, default: 0] += Int(c[1])
            }
        }
        for s in t.symbols ?? [] { pro.symbols[s.address] = s.name }
        for e in t.edges ?? [] where e.count == 3 {
            pro.callEdges[CallKey(ret: e[0], callee: e[1]), default: 0] += Int(e[2])
        }
        var calls = 0
        if let pcs = t.pcs {
            // Calls carry the count of instruction events before them; merge in order.
            let base = (t.total ?? pcs.count) - pcs.count
            var pending = (t.calls ?? []).filter { $0.count == 3 }
            var ci = 0
            pending.sort { $0[0] < $1[0] }
            func flushCalls(upTo n: Int) {
                while ci < pending.count, Int(pending[ci][0]) <= n {
                    pro.trace.append(RawEvent(kind: .call, pc: pending[ci][1], target: pending[ci][2], thread: 0))
                    ci += 1
                    calls += 1
                }
            }
            flushCalls(upTo: base)
            for (i, pc) in pcs.enumerated() {
                pro.trace.append(RawEvent(kind: .instruction, pc: pc, target: 0, thread: 0))
                flushCalls(upTo: base + i + 1)
            }
            flushCalls(upTo: Int.max)
        }
        let entryKind: TraceEvent.Kind = blocks == nil ? .function : .block
        for h in t.hits ?? [] where h.count >= 1 {
            if h.count == 3 {
                // [function, thread, return address]: a return matched to its entry.
                pro.trace.append(RawEvent(kind: .return, pc: h[0], target: h[2], thread: h[1]))
            } else {
                pro.trace.append(RawEvent(kind: entryKind, pc: h[0], target: 0, thread: h.count > 1 ? h[1] : 0))
            }
        }
        for i in t.indirect ?? [] where i.count == 3 {
            pro.trace.append(RawEvent(kind: .indirect, pc: i[0], target: i[1], thread: i[2]))
        }
        var added = 0
        if !(t.records ?? []).isEmpty { pro.recordGroup += 1 }
        for r in t.records ?? [] {
            pro.recordSeq += 1
            let s = toStatic(r.pc.value)
            pro.records.append(DebugStepRecord(
                index: pro.recordSeq, threadId: r.threadId, pc: r.pc, nextPc: r.nextPc,
                staticAddress: s.map(Hex.init), label: s.flatMap(label), text: r.text,
                registers: r.changed.map { RecordedRegister(name: $0.name, before: $0.before, after: $0.after) },
                memory: r.memory.map { RecordedMemory(address: $0.address, old: $0.old, new: $0.new, staticAddress: toStatic($0.address.value).map(Hex.init)) },
                complete: r.complete, group: pro.recordGroup,
                threads: r.threads.map { snaps in
                    snaps.map { ThreadSnapshot(threadId: $0.threadId, registers: $0.registers.compactMap { p in
                        guard p.count == 2, let v = Hex(parsing: p[1]) else { return nil }
                        return RecordedValue(name: p[0], value: v)
                    }) }
                },
                vectorRegisters: r.vector.flatMap { v in
                    let a = v.filter { $0.count == 3 }.map { RecordedVector(name: $0[0], before: $0[1], after: $0[2]) }
                    return a.isEmpty ? nil : a
                }))
            added += 1
        }
        if pro.records.count > pro.recordCapacity {
            let n = pro.records.count - pro.recordCapacity
            pro.records.removeFirst(n)
            pro.recordDropped += n
        }
        return (pro.trace.total - before, newAddresses, calls, added)
    }

    /// Record executed instructions (single-stepping) or function entries (auto-continuing
    /// breakpoints) into the session's bounded trace buffer and coverage map. Runs target code.
    public func trace(_ r: TraceRequest) async throws(SeeError) -> DebugTraceResult {
        var a: [String: DValue] = [:]
        if let t = r.threadID { a["thread_id"] = .int(Int64(bitPattern: t)) }
        let st: DebugState
        let raw: RawTrace
        var blockMap: [UInt64: [UInt64]]?
        switch r.mode {
        case .instructions:
            guard (1...1_000_000).contains(r.maxSteps) else { throw .invalidArgument(field: "max_steps", message: "1…1000000") }
            a["max_steps"] = .int(Int64(r.maxSteps))
            a["max_events"] = .int(Int64(pro.trace.capacity))
            if let lo = r.rangeStart, let hi = r.rangeEnd {
                guard lo < hi else { throw .invalidArgument(field: "range", message: "range start must be below its end") }
                a["range_start"] = .hex(lo)
                a["range_end"] = .hex(hi)
            }
            if !r.until.isEmpty { a["until"] = .array(r.until.map { .hex($0) }) }
            a["out_of_range"] = .string(r.outOfRange.rawValue)
            a["stop_at_breakpoints"] = .bool(r.stopAtBreakpoints)
            a["step_over_calls"] = .bool(r.stepOverCalls)
            if pro.recording { a["record"] = .bool(true) }
            (st, raw) = try await runTrace("tracing", "trace", a, wait: r.timeout)
        case .functions:
            var statics = r.functions ?? []
            if r.functions == nil {
                guard let b = binding else {
                    throw .invalidArgument(field: "functions", message: "no linked binary to take functions from; pass functions or runtime addresses")
                }
                statics = b.program.functions().filter { $0.kind == .normal }.map(\.address)
            }
            guard statics.count + r.runtimeFunctions.count <= Self.maxFunctionBreakpoints else {
                throw .invalidArgument(field: "functions", message: "\(statics.count + r.runtimeFunctions.count) functions is more than \(Self.maxFunctionBreakpoints); pass a list or a range")
            }
            guard !statics.isEmpty || !r.runtimeFunctions.isEmpty || !r.symbols.isEmpty else {
                throw .invalidArgument(field: "functions", message: "no functions to trace")
            }
            if !r.symbols.isEmpty { a["symbols"] = .array(r.symbols.map { .string($0) }) }
            a["returns"] = .bool(r.returns)
            a["once"] = .bool(r.once)
            if remote.rawImage {
                let slide = UInt64(bitPattern: self.slide ?? 0)
                a["load_addresses"] = .array((statics.map { $0 &+ slide } + r.runtimeFunctions).map { .hex($0) })
            } else {
                a["file_addresses"] = .array(statics.map { .hex($0) })
                a["load_addresses"] = .array(r.runtimeFunctions.map { .hex($0) })
            }
            a["max_hits"] = .int(Int64(min(r.maxHits, pro.trace.capacity)))
            (st, raw) = try await runTrace("tracing functions", "trace_functions", a, wait: r.timeout)
        case .blocks:
            let plan = try blockPlan(r)
            a["load_addresses"] = .array(plan.starts.map { .hex($0) })
            a["indirect_load"] = .array(plan.indirect.map { .hex($0) })
            if let lo = r.rangeStart, let hi = r.rangeEnd {
                a["range_start"] = .hex(lo)
                a["range_end"] = .hex(hi)
            }
            if let e = plan.functionEntry { a["function_entry"] = .hex(e) }
            if !r.until.isEmpty { a["until"] = .array(r.until.map { .hex($0) }) }
            a["leave_on_return"] = .bool(r.outOfRange != .follow)
            a["once"] = .bool(r.once)
            a["max_hits"] = .int(Int64(min(r.maxHits, pro.trace.capacity)))
            (st, raw) = try await runTrace("tracing blocks", "trace_blocks", a, wait: r.timeout)
            blockMap = plan.instructions
        }
        let (added, newAddresses, calls, records) = absorbTrace(raw, blocks: blockMap)
        let hitsMode = r.mode != .instructions
        let steps = hitsMode ? (raw.total ?? 0) : (raw.steps ?? 0)
        let entries = (raw.hits ?? []).filter { $0.count != 3 }.count
        let droppedInRequest = hitsMode ? max(0, (raw.total ?? 0) - entries) : (raw.dropped ?? 0)
        var res = DebugTraceResult(mode: r.mode.rawValue, reason: raw.reason, steps: steps, recorded: added,
                                   dropped: droppedInRequest, newAddresses: newAddresses,
                                   uniqueAddresses: pro.trace.coverage.count, calls: calls,
                                   functions: raw.functions, records: pro.recording ? records : nil, state: st)
        if r.mode == .functions {
            res.returns = raw.returnsTotal
            res.callEdges = raw.edges?.count
        }
        if r.mode == .blocks {
            res.blocks = raw.blocks
            res.indirect = raw.indirect?.count
            res.dynamicBlocks = raw.dynamicBlocks
        }
        res.setupSeconds = raw.setupSeconds
        return res
    }

    /// Block starts, indirect-jump sites and per-block instruction addresses (all runtime) for a
    /// block trace: blocks of the range (or of every non-stub function) from See's CFG.
    func blockPlan(_ r: TraceRequest) throws(SeeError) -> (starts: [UInt64], indirect: [UInt64], instructions: [UInt64: [UInt64]], functionEntry: UInt64?) {
        guard let b = binding else {
            throw .invalidArgument(field: "mode", message: "block tracing needs a linked binary (binary_id) for its control-flow graph")
        }
        var lo: UInt64?, hi: UInt64?
        if let rs = r.rangeStart, let re = r.rangeEnd {
            guard let s = toStatic(rs), let e = toStatic(re &- 1) else {
                throw .invalidArgument(field: "start", message: "the range is not inside the linked binary")
            }
            lo = s
            hi = e &+ 1
        }
        let fns: [FunctionInfo]
        if let lo, let hi {
            fns = b.program.functions().filter { $0.kind == .normal && $0.lowAddress < hi && lo < $0.highAddress }
        } else {
            fns = b.program.functions().filter { $0.kind == .normal }
        }
        var starts: [UInt64] = []
        var indirect: [UInt64] = []
        var insns: [UInt64: [UInt64]] = [:]
        var entry: UInt64?
        for f in fns {
            for blk in f.blocks {
                if let lo, let hi, !(lo <= blk.start && blk.start < hi) { continue }
                let rt = try toRuntime(blk.start)
                starts.append(rt)
                let addrs = blk.instructionAddresses
                insns[rt] = addrs.map { $0 &- blk.start &+ rt }
                // A block without successors ends in a return or an indirect jump; the driver
                // keeps the indirect jumps (by mnemonic) and steps them once to learn the target.
                if f.hasIndirectJumps, blk.successors.isEmpty, let last = addrs.last {
                    indirect.append(last &- blk.start &+ rt)
                }
            }
            if let lo, f.address == lo { entry = try toRuntime(f.address) }
        }
        guard !starts.isEmpty else { throw .invalidArgument(field: "start", message: "no basic blocks to trace there") }
        guard starts.count <= Self.maxFunctionBreakpoints else {
            throw .invalidArgument(field: "start", message: "\(starts.count) blocks is more than \(Self.maxFunctionBreakpoints); pass a range")
        }
        return (starts, indirect, insns, entry)
    }

    /// See's label for a runtime address, or LLDB's symbol for one outside the binary.
    func runtimeLabel(_ rt: UInt64) -> String? {
        if let s = toStatic(rt), let l = label(s) { return l }
        return pro.symbols[rt]
    }

    private func event(_ seq: Int, _ e: RawEvent) -> TraceEvent {
        let s = toStatic(e.pc)
        let hasTarget = e.kind == .call || e.kind == .return || e.kind == .indirect
        let ts = hasTarget ? toStatic(e.target) : nil
        return TraceEvent(seq: seq, kind: e.kind, pc: Hex(e.pc), target: hasTarget ? Hex(e.target) : nil,
                          threadId: e.thread == 0 ? nil : e.thread, staticAddress: s.map(Hex.init), label: runtimeLabel(e.pc),
                          targetStatic: ts.map(Hex.init), targetLabel: hasTarget ? runtimeLabel(e.target) : nil)
    }

    /// Caller → callee edges observed by function tracing, most calls first. The caller is the
    /// function containing the call site (return address − 1).
    public func callGraph(limit: Int = 1000) -> [CallGraphEdge] {
        struct Agg { var caller: String; var callerAddress: UInt64?; var callee: String; var calleeAddress: UInt64?; var calls = 0; var rets: Set<UInt64> = [] }
        var out: [String: Agg] = [:]
        let program = binding?.program
        for (k, n) in pro.callEdges {
            var callerName = pro.symbols[k.ret].map { s in s.split(separator: "+").first.map(String.init) ?? s } ?? Hex(k.ret).description
            var callerAddr: UInt64?
            let rs = toStatic(k.ret)
            if let rs, let f = program?.function(containing: rs &- 1) {
                callerAddr = f.address
                callerName = program?.label(for: f.address) ?? Hex(f.address).description
            }
            var calleeName = pro.symbols[k.callee] ?? Hex(k.callee).description
            var calleeAddr: UInt64?
            if let cs = toStatic(k.callee) {
                calleeAddr = cs
                calleeName = label(cs) ?? Hex(cs).description
            }
            let key = callerName + "\u{0}" + calleeName
            var e = out[key] ?? Agg(caller: callerName, callerAddress: callerAddr, callee: calleeName, calleeAddress: calleeAddr)
            e.calls += n
            e.rets.insert(rs ?? k.ret)
            out[key] = e
        }
        return out.values.sorted { $0.calls != $1.calls ? $0.calls > $1.calls : ($0.caller, $0.callee) < ($1.caller, $1.callee) }
            .prefix(max(0, limit))
            .map { CallGraphEdge(caller: $0.caller, callerAddress: $0.callerAddress.map(Hex.init), callee: $0.callee,
                                 calleeAddress: $0.calleeAddress.map(Hex.init), calls: $0.calls, returnAddresses: $0.rets.sorted().map(Hex.init)) }
    }

    /// Buffered trace events (oldest first), optionally of one kind. `total` counts matching buffered events.
    public func traceEvents(offset: Int = 0, limit: Int = 200, kind: TraceEvent.Kind? = nil) -> (events: [TraceEvent], total: Int) {
        let all = pro.trace.ordered()
        let first = pro.trace.dropped
        let indexed = all.enumerated().filter { kind == nil || $0.element.kind == kind }
        let page = indexed.dropFirst(max(0, offset)).prefix(max(0, limit))
        return (page.map { event(first + $0.offset, $0.element) }, indexed.count)
    }

    /// Static addresses (in the linked binary) that the traces executed.
    public func coverageStaticAddresses() -> Set<UInt64> {
        Set(pro.trace.coverage.keys.compactMap { toStatic($0) })
    }

    public func coverage(includeEntries: Bool = false, limit: Int = 1000) -> DebugCoverage {
        var functions: [UInt64: (name: String, insns: Int, hit: Int, hits: Int)] = [:]
        var mapped = 0
        let program = binding?.program
        for (rt, n) in pro.trace.coverage {
            guard let s = toStatic(rt) else { continue }
            mapped += 1
            guard let p = program, let f = p.function(containing: s) else { continue }
            var e = functions[f.address] ?? (p.label(for: f.address), f.instructionCount, 0, 0)
            e.hit += 1
            e.hits += n
            functions[f.address] = e
        }
        let fc = functions.map { FunctionCoverage(address: Hex($0.key), name: $0.value.name, instructionsHit: $0.value.hit,
                                                  instructions: $0.value.insns, hits: $0.value.hits) }
            .sorted { $0.address.value < $1.address.value }
        var entries: [CoverageEntry]?
        if includeEntries {
            entries = pro.trace.coverage.keys.sorted().prefix(max(0, limit)).map { rt in
                let s = toStatic(rt)
                return CoverageEntry(runtime: Hex(rt), staticAddress: s.map(Hex.init), label: s.flatMap(label), hits: pro.trace.coverage[rt] ?? 0)
            }
        }
        return DebugCoverage(uniqueAddresses: pro.trace.coverage.count, totalHits: pro.trace.coverage.values.reduce(0, +),
                             mappedAddresses: mapped, bufferedEvents: pro.trace.events.count, bufferCapacity: pro.trace.capacity,
                             droppedEvents: pro.trace.dropped, functions: fc, entries: entries)
    }

    /// Coverage as text in one of the export formats.
    public func exportCoverage(_ format: CoverageFormat) -> String {
        let keys = pro.trace.coverage.keys.sorted()
        switch format {
        case .addresses:
            return keys.map { rt in toStatic(rt).map { Hex($0).description } ?? "runtime:\(Hex(rt))" }.joined(separator: "\n") + (keys.isEmpty ? "" : "\n")
        case .modoff:
            let module = binding.map { $0.program.url.lastPathComponent } ?? targetPath.map { URL(fileURLWithPath: $0).lastPathComponent } ?? "main"
            let base = binding?.program.image.imageBase ?? 0
            let lines = keys.compactMap { rt -> String? in
                guard let s = toStatic(rt), s >= base else { return nil }
                return "\(module)+\(String(s - base, radix: 16))"
            }
            return lines.joined(separator: "\n") + (lines.isEmpty ? "" : "\n")
        case .csv:
            var out = "runtime,static,label,hits\n"
            for rt in keys {
                let s = toStatic(rt)
                let l = (s.flatMap(label) ?? "").replacingOccurrences(of: "\"", with: "\"\"")
                out += "\(Hex(rt)),\(s.map { Hex($0).description } ?? ""),\"\(l)\",\(pro.trace.coverage[rt] ?? 0)\n"
            }
            return out
        case .json:
            let enc = JSONEncoder()
            enc.keyEncodingStrategy = .convertToSnakeCase
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            let data = (try? enc.encode(coverage(includeEntries: true, limit: Int.max))) ?? Data()
            return String(decoding: data, as: UTF8.self)
        }
    }

    public func clearTrace() {
        pro.trace.clear()
        pro.callEdges = [:]
    }

    public func setTraceCapacity(_ n: Int) throws(SeeError) {
        guard (1...5_000_000).contains(n) else { throw .invalidArgument(field: "buffer_size", message: "1…5000000 events") }
        pro.trace.setCapacity(n)
    }

    public var traceCapacity: Int { pro.trace.capacity }

    // MARK: Record / step back

    public var isRecording: Bool { pro.recording }

    public var recordStatus: DebugRecordStatus {
        DebugRecordStatus(recording: pro.recording, records: pro.records.count, capacity: pro.recordCapacity,
                          dropped: pro.recordDropped, incomplete: pro.records.filter { !$0.complete }.count,
                          firstIndex: pro.records.first?.index, lastIndex: pro.records.last?.index,
                          maxStepsPerRequest: pro.recordMaxSteps)
    }

    /// Start recording: from now on every step and continue single-steps instructions and saves
    /// the registers and memory each instruction changes, so `stepBack` can undo them.
    @discardableResult
    public func startRecording(capacity: Int? = nil, maxStepsPerRequest: Int? = nil) throws(SeeError) -> DebugRecordStatus {
        try ensureUsable("recording")
        if let c = capacity {
            guard (1...1_000_000).contains(c) else { throw .invalidArgument(field: "capacity", message: "1…1000000 records") }
            pro.recordCapacity = c
        }
        if let m = maxStepsPerRequest {
            guard (1...10_000_000).contains(m) else { throw .invalidArgument(field: "max_steps", message: "1…10000000") }
            pro.recordMaxSteps = m
        }
        pro.recording = true
        return recordStatus
    }

    @discardableResult
    public func stopRecording(clear: Bool = false) -> DebugRecordStatus {
        pro.recording = false
        if clear { clearRecords() }
        return recordStatus
    }

    public func clearRecords() {
        pro.records.removeAll()
        pro.recordDropped = 0
    }

    public func stepRecords(offset: Int = 0, limit: Int = 200) -> [DebugStepRecord] {
        Array(pro.records.dropFirst(max(0, offset)).prefix(max(0, limit)))
    }

    public func stepRecord(index: Int) -> DebugStepRecord? { pro.records.first { $0.index == index } }

    func recordedStep(_ kind: StepKind, threadID: UInt64?, count: Int, timeout: Double) async throws(SeeError) -> DebugState {
        var st = lastState
        let why = pro.recording ? "recording" : "software watchpoint"
        for _ in 0..<max(1, count) {
            var a = singleStepArgs()
            if let threadID { a["thread_id"] = .int(Int64(bitPattern: threadID)) }
            switch kind {
            case .instruction: a["max_steps"] = .int(1)
            case .instructionOver: a["instruction_over"] = .bool(true)
            case .out: a["step_out"] = .bool(true)
            case .over: a["line_step"] = .string("over")
            case .into: a["line_step"] = .string("into")
            }
            let raw: RawTrace
            (st, raw) = try await runTrace("step \(kind.rawValue) (\(why))", "trace", a, wait: timeout)
            _ = absorbTrace(raw)
            if raw.reason == "max_steps", kind != .instruction {
                st.note = [st.note, "\(why) single-stepping stopped the step after \(pro.recordMaxSteps) instructions"].compactMap { $0 }.joined(separator: "; ")
            }
            lastState = st
            if !st.isStopped || st.timedOut { break }
        }
        return st
    }

    /// Arguments for a driver trace that stands in for a step or continue.
    func singleStepArgs() -> [String: DValue] {
        var a: [String: DValue] = ["max_steps": .int(Int64(pro.recordMaxSteps)),
                                   "max_events": .int(Int64(pro.trace.capacity)), "stop_at_breakpoints": .bool(true),
                                   "out_of_range": .string("follow")]
        if pro.recording { a["record"] = .bool(true) }
        if !pro.stepWatches.isEmpty { a["sw_watch"] = .bool(true) }
        return a
    }

    func recordedResume(timeout: Double) async throws(SeeError) -> DebugState {
        let what = pro.recording ? "recording" : "a single-step software watchpoint"
        var (st, raw) = try await runTrace("continue (\(what))", "trace", singleStepArgs(), wait: timeout)
        _ = absorbTrace(raw)
        let why: String? = switch raw.reason {
        case "max_steps": "\(what) paused the process after \(pro.recordMaxSteps) instructions; continue again to go on"
        case "timeout": "\(what) paused the process when the timeout passed; continue again to go on"
        default: nil
        }
        if let why { st.note = [st.note, why].compactMap { $0 }.joined(separator: "; ") }
        lastState = st
        return st
    }

    /// Undo the last `count` recorded instructions: write back the registers and memory they
    /// changed. Side effects outside the process's registers and memory (system calls, files,
    /// other processes) are not undone.
    public func stepBack(count: Int = 1) async throws(SeeError) -> DebugState {
        try ensureUsable("stepping back")
        guard !pro.records.isEmpty else {
            throw .invalidArgument(field: "count", message: pro.recording
                ? "nothing recorded yet; step forward first"
                : "nothing recorded; start recording (debug_record start), then step")
        }
        let n = min(max(1, count), pro.records.count)
        let undo = pro.records.suffix(n).reversed()
        var regs: [String: UInt64] = [:]
        var vec: [String: String] = [:]
        var mem: [DValue] = []
        for r in undo {
            for c in r.registers { regs[c.name] = c.before.value }
            for v in r.vectorRegisters ?? [] { vec[v.name] = v.before }
            for m in r.memory where !m.old.isEmpty { mem.append(.array([.hex(m.address.value), .string(m.old)])) }
        }
        var a: [String: DValue] = [
            "registers": .array(regs.map { .array([.string($0.key), .hex($0.value)]) }),
            "memory": .array(mem),
        ]
        if !vec.isEmpty { a["vector"] = .array(vec.map { .array([.string($0.key), .string($0.value)]) }) }
        if let t = undo.last?.threadId { a["thread_id"] = .int(Int64(bitPattern: t)) }
        // Other threads: their registers when the oldest undone record's request started.
        if let oldest = undo.last, let g = oldest.group,
           let snaps = pro.records.first(where: { $0.group == g })?.threads {
            a["threads"] = .array(snaps.filter { $0.threadId != oldest.threadId }.map { s in
                .array([.int(Int64(bitPattern: s.threadId)), .array(s.registers.map { .array([.string($0.name), .hex($0.value.value)]) })])
            })
        }
        let raw: DebugState = try await quick("stepping back", "restore", a)
        let incomplete = undo.filter { !$0.complete }.count
        pro.records.removeLast(n)
        var st = await absorb(raw)
        var note = "stepped back \(n) instruction\(n == 1 ? "" : "s")"
        if incomplete > 0 { note += "; \(incomplete) of them had memory writes that were not captured" }
        if let e = st.restoreErrors, !e.isEmpty { note += "; could not restore \(e.joined(separator: ", "))" }
        st.note = [st.note, note].compactMap { $0 }.joined(separator: "; ")
        lastState = st
        return st
    }
}
