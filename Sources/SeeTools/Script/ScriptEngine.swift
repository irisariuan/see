public import Foundation
import SeeCore
import JavaScriptCore
import Synchronization

/// Runs JavaScript against the tool layer (the replacement for Ghidra's Java/Jython scripting).
///
/// - Every engine owns one dedicated thread (`see.script`); all JavaScriptCore work happens
///   there, never on the main thread or the Swift cooperative pool.
/// - Each `run` gets a fresh `JSContext` (sharing one `JSVirtualMachine`), so runs never see
///   each other's globals, unless `ScriptOptions.session` names a notebook session, whose
///   context is kept and reused.
/// - `see.call` bridges to `ToolRegistry.call` (async) by starting a detached task and waiting
///   on the script thread with a short poll, so a timeout or cancel interrupts a long tool call.
/// - Limits: a watchdog sets a stop flag at the deadline; every native entry point (`see.call`,
///   `console.*`, `see.checkCancelled()`) then throws a `timeout`/`cancelled` SeeError. A script
///   that never calls into native code (a pure `while (true) {}`) cannot be interrupted with
///   public JavaScriptCore API: after a grace period the run returns a timeout result anyway,
///   the stuck thread is abandoned (parked if it ever calls native code again) and the engine
///   continues on a new thread.
public final class ScriptEngine: Sendable {
    public let registry: ToolRegistry
    private let worker: Mutex<ScriptWorker>
    private let active = Mutex<[ObjectIdentifier: ScriptRunState]>([:])
    /// How long after a stop request a run that ignores it is abandoned.
    static let grace: TimeInterval = 2

    /// An engine with its own registry bound to `workspace` (registries are cheap).
    public convenience init(workspace: Workspace) {
        self.init(registry: ToolRegistry(workspace: workspace))
    }

    /// An engine that calls through an existing registry (so its observers see script calls).
    public init(registry: ToolRegistry) {
        self.registry = registry
        worker = Mutex(ScriptWorker())
    }

    deinit { worker.withLock { $0.stop() } }

    /// Stop every run in progress (they finish with a `cancelled` error).
    public func cancel() {
        for s in active.withLock({ Array($0.values) }) { s.stop(.cancelled) }
    }

    /// Run `code` and return its logs, result value and any error. Never throws: failures are in
    /// `ScriptResult.error`. Cancelling the calling task cancels the script.
    public func run(_ code: String, options: ScriptOptions = .init()) async -> ScriptResult {
        let state = ScriptRunState(options: options)
        let key = ObjectIdentifier(state)
        active.withLock { $0[key] = state }
        defer { _ = active.withLock { $0.removeValue(forKey: key) } }
        let registry = self.registry
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (cont: CheckedContinuation<ScriptResult, Never>) in
                state.prepare(continuation: cont) { [weak self] in self?.replaceWorker() }
                let w = worker.withLock { $0 }
                w.enqueue { worker in
                    guard state.begin() else { return }
                    let result = worker.execute(code, state: state, registry: registry)
                    state.finish(result)
                }
            }
        } onCancel: {
            state.stop(.cancelled)
        }
    }

    /// Discard a notebook session's JavaScript context (its globals); the next run with that key
    /// starts fresh. Safe to call for an unknown key.
    public func resetSession(_ key: String) {
        worker.withLock { $0 }.enqueue { $0.dropSession(key) }
    }

    private func replaceWorker() {
        let fresh = ScriptWorker()
        let old = worker.withLock { w -> ScriptWorker in
            let o = w
            w = fresh
            return o
        }
        for job in old.stopAndTakePending() { fresh.enqueue(job) }
    }
}

// MARK: - Per-run state (shared between the script thread, the watchdog and the caller)

final class ScriptRunState: Sendable {
    enum Stop: Sendable { case timeout(TimeInterval), cancelled }

    private struct S: ~Copyable {
        var stop: Stop?
        var started = false
        var finished = false
        var abandoned = false
        var continuation: CheckedContinuation<ScriptResult, Never>?
        var onAbandon: (@Sendable () -> Void)?
        var logs: [ScriptLogEntry] = []
        var logBytes = 0
        var truncated = false
        var toolCalls = 0
        var untrusted = false
    }

    private let m = Mutex(S())
    let options: ScriptOptions
    let start = Date()
    /// Never signalled: an abandoned script thread that calls native code again parks here.
    private let park = DispatchSemaphore(value: 0)

    init(options: ScriptOptions) { self.options = options }

    var elapsed: TimeInterval { Date().timeIntervalSince(start) }

    func prepare(continuation: CheckedContinuation<ScriptResult, Never>, onAbandon: @escaping @Sendable () -> Void) {
        let already = m.withLock { s -> Bool in
            s.continuation = continuation
            s.onAbandon = onAbandon
            return s.stop != nil
        }
        if already { scheduleAbandonCheck() }
    }

    /// Called on the script thread when the job starts; false if the run already ended.
    func begin() -> Bool {
        let ok = m.withLock { s -> Bool in
            guard !s.finished else { return false }
            s.started = true
            return true
        }
        guard ok else { return false }
        let t = max(0.01, options.timeout)
        DispatchQueue.global().asyncAfter(deadline: .now() + t) { [weak self] in self?.stop(.timeout(t)) }
        return true
    }

    func stop(_ reason: Stop) {
        let first = m.withLock { s -> Bool in
            guard s.stop == nil, !s.finished else { return false }
            s.stop = reason
            return true
        }
        if first { scheduleAbandonCheck() }
    }

    private func scheduleAbandonCheck() {
        DispatchQueue.global().asyncAfter(deadline: .now() + ScriptEngine.grace) { [weak self] in self?.abandonIfStuck() }
    }

    private func abandonIfStuck() {
        let (stop, started, finished) = m.withLock { ($0.stop, $0.started, $0.finished) }
        guard !finished, let stop else { return }
        if started { m.withLock { $0.abandoned = true } }
        var r = partialResult()
        r.error = Self.failure(for: stop, abandoned: started)
        let replace = finish(r)
        if started, replace { m.withLock { $0.onAbandon }?() }
    }

    /// Deliver the result to the caller once. Returns false if it was already delivered.
    @discardableResult
    func finish(_ result: ScriptResult) -> Bool {
        let cont = m.withLock { s -> CheckedContinuation<ScriptResult, Never>? in
            guard !s.finished else { return nil }
            s.finished = true
            let c = s.continuation
            s.continuation = nil
            return c
        }
        guard let cont else { return false }
        cont.resume(returning: result)
        return true
    }

    /// Checked by every native entry point. Returns the stop error as JSON, or nil to continue.
    func checkpoint() -> String? {
        let (stop, abandoned) = m.withLock { ($0.stop, $0.abandoned) }
        if abandoned { park.wait() }
        guard let stop else { return nil }
        return Self.failure(for: stop, abandoned: false).errorJSON
    }

    var stopReason: Stop? { m.withLock { $0.stop } }

    func log(_ level: ScriptLogEntry.Level, _ message: String) {
        let entry = ScriptLogEntry(level: level, message: message, time: elapsed)
        options.onLog?(entry)
        let cap = options.maxOutputBytes
        m.withLock { s in
            guard !s.truncated else { return }
            let n = message.utf8.count + 16
            if s.logBytes + n > cap {
                s.truncated = true
                s.logs.append(ScriptLogEntry(level: .warn, message: "… output truncated at \(cap) bytes", time: entry.time))
            } else {
                s.logBytes += n
                s.logs.append(entry)
            }
        }
    }

    func countCall(untrusted: Bool) {
        m.withLock { s in
            s.toolCalls += 1
            if untrusted { s.untrusted = true }
        }
    }

    /// Logs and counters so far; value null, no error.
    func partialResult() -> ScriptResult {
        m.withLock { s in
            ScriptResult(logs: s.logs, value: .null, error: nil, duration: Date().timeIntervalSince(start),
                         toolCalls: s.toolCalls, truncated: s.truncated, untrustedContent: s.untrusted)
        }
    }

    func markTruncated() { m.withLock { $0.truncated = true } }
    var remainingBytes: Int { m.withLock { options.maxOutputBytes - $0.logBytes } }

    static func failure(for stop: Stop, abandoned: Bool) -> ScriptFailure {
        switch stop {
        case .timeout(let t):
            ScriptFailure(code: "timeout",
                          message: "script exceeded its \(t.formatted())s time limit" + (abandoned ? " and did not stop (it never called into see/console); its thread was abandoned" : ""),
                          remediation: "Raise the timeout, or do less work per run (page through results, use batch tools).",
                          name: "SeeError")
        case .cancelled:
            ScriptFailure(code: "cancelled", message: "script cancelled", remediation: nil, name: "SeeError")
        }
    }
}

extension ScriptFailure {
    /// The `{code, message, remediation, retryable}` object the prelude turns into a SeeError.
    var errorJSON: String {
        JSONValue.object(["code": .string(code), "message": .string(message),
                          "remediation": remediation.map { .string($0) } ?? .null,
                          "retryable": .bool(code == "timeout")]).jsonString()
    }
}

/// Result slot shared between a detached tool-call task and the waiting script thread.
private final class CallBox: Sendable {
    let value = Locked<Result<ToolOutput, SeeError>?>(nil)
    let done = DispatchSemaphore(value: 0)
}

// MARK: - The script thread

final class ScriptWorker: @unchecked Sendable {
    typealias Job = @Sendable (ScriptWorker) -> Void

    private let cond = NSCondition()
    private var jobs: [Job] = []       // guarded by cond
    private var stopped = false        // guarded by cond
    /// Thread-confined (created and used only on the worker thread).
    private var vm: JSVirtualMachine?
    /// Notebook sessions: a context plus the box its native functions read the current run from.
    private var sessions: [String: (ctx: JSContext, box: StateBox)] = [:]

    /// The run a persistent context's native functions report to (worker thread only).
    final class StateBox: @unchecked Sendable {
        var state: ScriptRunState
        init(_ s: ScriptRunState) { state = s }
    }

    func dropSession(_ key: String) { sessions[key] = nil }

    init() {
        let t = Thread { [self] in self.loop() }
        t.name = "see.script"
        t.stackSize = 16 << 20
        t.qualityOfService = .userInitiated
        t.start()
    }

    func enqueue(_ job: @escaping Job) {
        cond.lock()
        jobs.append(job)
        cond.signal()
        cond.unlock()
    }

    func stop() {
        cond.lock()
        stopped = true
        cond.signal()
        cond.unlock()
    }

    func stopAndTakePending() -> [Job] {
        cond.lock()
        stopped = true
        let pending = jobs
        jobs.removeAll()
        cond.signal()
        cond.unlock()
        return pending
    }

    private func loop() {
        while true {
            cond.lock()
            while jobs.isEmpty && !stopped { cond.wait() }
            if jobs.isEmpty {
                cond.unlock()
                return
            }
            let job = jobs.removeFirst()
            cond.unlock()
            autoreleasepool { job(self) }
        }
    }

    // MARK: Execution (worker thread only)

    func execute(_ code: String, state: ScriptRunState, registry: ToolRegistry) -> ScriptResult {
        if let stop = state.stopReason {
            var r = state.partialResult()
            r.error = ScriptRunState.failure(for: stop, abandoned: false)
            return r
        }
        if vm == nil { vm = JSVirtualMachine() }
        var pending: JSValue?
        let ctx: JSContext
        if let key = state.options.session, let existing = sessions[key] {
            ctx = existing.ctx
            existing.box.state = state
        } else {
            guard let vm, let fresh = JSContext(virtualMachine: vm) else {
                var r = state.partialResult()
                r.error = ScriptFailure(code: "engine_error", message: "could not create a JavaScript context")
                return r
            }
            ctx = fresh
            ctx.name = "See script"
            let box = StateBox(state)
            ctx.exceptionHandler = { _, exc in pending = exc }
            install(ctx, box: box, registry: registry)
            ctx.evaluateScript(ScriptPrelude.source, withSourceURL: URL(string: "see:prelude.js"))
            if let exc = pending {
                var r = state.partialResult()
                r.error = ScriptFailure(code: "engine_error", message: "prelude failed: \(exc.toString() ?? "?")")
                return r
            }
            if let key = state.options.session { sessions[key] = (ctx, box) }
        }
        ctx.exceptionHandler = { _, exc in pending = exc }

        // Per-run globals.
        let json = ctx.objectForKeyedSubscript("JSON")
        let see = ctx.objectForKeyedSubscript("see")
        see?.setObject(json?.invokeMethod("parse", withArguments: [state.options.args.jsonString()]), forKeyedSubscript: "args" as NSString)
        if let b = state.options.binaryID { see?.setObject(b, forKeyedSubscript: "binary" as NSString) }
        if let address = state.options.selectedAddress { see?.setObject(address, forKeyedSubscript: "selectedAddress" as NSString) }

        let url = URL(string: "file:///" + (state.options.sourceName.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? "script.js"))
        var value = ctx.evaluateScript(code, withSourceURL: url)
        // Allow top-level `return` and `await` by retrying inside a function. A SyntaxError is
        // raised before anything runs, so retrying is safe. Same line numbers: no newline added.
        if let exc = pending, Self.isSyntaxError(exc) {
            let hasAwait = code.contains(/\bawait\b/), hasReturn = code.contains(/\breturn\b/)
            if hasAwait || hasReturn {
                let wrapped = (hasAwait ? "(async function () {" : "(function () {") + code + "\n})()"
                pending = nil
                value = ctx.evaluateScript(wrapped, withSourceURL: url)
                if let e = pending, Self.isSyntaxError(e) { pending = exc } // report the original error
            }
        }

        // Settle a returned Promise (microtasks drain when each API call returns; there is no
        // event loop, so timers are unavailable).
        if pending == nil, let v = value, v.isObject, let then = v.objectForKeyedSubscript("then"), Self.isFunction(then, in: ctx),
           let box = ctx.objectForKeyedSubscript("__seeSettle")?.call(withArguments: [v]) {
            if box.objectForKeyedSubscript("done")?.toBool() != true {
                var r = state.partialResult()
                r.error = state.stopReason.map { ScriptRunState.failure(for: $0, abandoned: false) }
                    ?? ScriptFailure(code: "exception", message: "the script returned a Promise that never settled (no event loop: setTimeout and other timers are unavailable)")
                return r
            }
            if box.objectForKeyedSubscript("ok")?.toBool() == true {
                value = box.objectForKeyedSubscript("value")
            } else {
                pending = box.objectForKeyedSubscript("value")
            }
        }

        var r = state.partialResult()
        if let exc = pending {
            r.error = Self.failure(from: exc, scriptURL: url?.absoluteString ?? "")
            if let stop = state.stopReason { // a stopped script reports the stop, even if it caught it
                let f = ScriptRunState.failure(for: stop, abandoned: false)
                r.error?.code = f.code
                r.error?.message = f.message
                r.error?.remediation = f.remediation
            }
            return r
        }
        if let stop = state.stopReason {
            r.error = ScriptRunState.failure(for: stop, abandoned: false)
        }
        let encoded = value.flatMap { ctx.objectForKeyedSubscript("__seeEncode")?.call(withArguments: [$0])?.toString() } ?? "null"
        let budget = max(256, state.remainingBytes)
        if encoded.utf8.count > budget {
            r.value = .string("<return value truncated: \(encoded.utf8.count) bytes of JSON exceeds the \(budget)-byte output budget>")
            r.truncated = true
            state.markTruncated()
        } else {
            r.value = (try? JSONValue.parse(encoded)) ?? .string(encoded)
        }
        return r
    }

    private func install(_ ctx: JSContext, box: StateBox, registry: ToolRegistry) {
        let call: @convention(block) (String, String) -> String = { name, argsJSON in
            Self.callTool(name, argsJSON, state: box.state, registry: registry)
        }
        let log: @convention(block) (String, String) -> String = { level, message in
            let state = box.state
            if let e = state.checkpoint() { return e }
            state.log(ScriptLogEntry.Level(rawValue: level) ?? .log, message)
            return ""
        }
        let check: @convention(block) () -> String = { box.state.checkpoint() ?? "" }
        let toolsJSON = JSONValue.array(registry.tools.map { t in
            .object(["name": .string(t.name), "description": .string(t.description), "readOnly": .bool(t.annotations.readOnly),
                     "binary": .bool(t.inputSchema["properties"]?["binary_id"] != nil)])
        }).jsonString()
        let tools: @convention(block) () -> String = { toolsJSON }
        ctx.setObject(call, forKeyedSubscript: "__seeCall" as NSString)
        ctx.setObject(log, forKeyedSubscript: "__seeLog" as NSString)
        ctx.setObject(check, forKeyedSubscript: "__seeCheck" as NSString)
        ctx.setObject(tools, forKeyedSubscript: "__seeTools" as NSString)
    }

    private static func callTool(_ name: String, _ argsJSON: String, state: ScriptRunState, registry: ToolRegistry) -> String {
        func fail(_ e: SeeError) -> String {
            JSONValue.object(["ok": false, "error": .object([
                "code": .string(e.code), "message": .string(e.message), "remediation": e.remediation.map { .string($0) } ?? .null,
                "retryable": .bool(e.retryable), "tool": .string(name)])]).jsonString()
        }
        if let stop = state.checkpoint() { return #"{"ok":false,"error":"# + stop + "}" }
        if name == "run_script" {
            return fail(.invalidArgument(field: "name", message: "run_script cannot be called from inside a script"))
        }
        guard let parsed = try? JSONValue.parse(argsJSON), case .object(let args) = parsed else {
            return fail(.invalidArgument(field: "args", message: "tool arguments must be a JSON object"))
        }
        let box = CallBox()
        let task = Task.detached {
            let r: Result<ToolOutput, SeeError>
            do throws(SeeError) { r = .success(try await registry.call(name, arguments: args)) } catch { r = .failure(error) }
            box.value.withLock { $0 = r }
            box.done.signal()
        }
        while box.done.wait(timeout: .now() + .milliseconds(20)) == .timedOut {
            if let stop = state.checkpoint() {
                task.cancel()
                return #"{"ok":false,"error":"# + stop + "}"
            }
        }
        switch box.value.withLock({ $0 }) {
        case .success(let out):
            state.countCall(untrusted: out.untrustedContent)
            return JSONValue.object(["ok": true, "result": out.structured]).jsonString()
        case .failure(let e):
            state.countCall(untrusted: false)
            return fail(e)
        case nil:
            return fail(.engine("tool call finished without a result"))
        }
    }

    private static func isSyntaxError(_ exc: JSValue) -> Bool {
        exc.isObject && exc.objectForKeyedSubscript("name")?.toString() == "SyntaxError"
    }

    private static func isFunction(_ v: JSValue, in ctx: JSContext) -> Bool {
        guard let ref = ctx.jsGlobalContextRef, let obj = v.jsValueRef, JSValueIsObject(ref, obj) else { return false }
        return JSObjectIsFunction(ref, JSValueToObject(ref, obj, nil))
    }

    private static func failure(from exc: JSValue, scriptURL: String) -> ScriptFailure {
        func str(_ k: String) -> String? {
            guard let v = exc.objectForKeyedSubscript(k), !v.isUndefined, !v.isNull else { return nil }
            return v.toString()
        }
        func int(_ k: String) -> Int? {
            guard let v = exc.objectForKeyedSubscript(k), v.isNumber else { return nil }
            return Int(v.toInt32())
        }
        guard exc.isObject else {
            return ScriptFailure(code: "exception", message: "uncaught: " + (exc.toString() ?? "undefined"))
        }
        let name = str("name")
        let code = str("code") ?? (name == "SyntaxError" ? "syntax_error" : "exception")
        var line = int("line"), column = int("column")
        let stack = str("stack")
        // Errors thrown inside the prelude (e.g. a SeeError from see.call) point at the prelude;
        // report the innermost frame in the user's script instead.
        if str("sourceURL") != scriptURL, let stack {
            for frame in stack.split(separator: "\n") where frame.contains(scriptURL) {
                if let m = frame.firstMatch(of: /:(\d+):(\d+)$/) {
                    line = Int(m.1)
                    column = Int(m.2)
                    break
                }
            }
        }
        return ScriptFailure(code: code, message: str("message") ?? exc.toString() ?? "error", remediation: str("remediation"),
                             name: name, stack: stack, line: line, column: column)
    }
}

extension ScriptFailure {
    public init(code: String, message: String) {
        self.init(code: code, message: message, remediation: nil, name: nil, stack: nil, line: nil, column: nil)
    }
    init(code: String, message: String, remediation: String?, name: String?) {
        self.init(code: code, message: message, remediation: remediation, name: name, stack: nil, line: nil, column: nil)
    }
}
