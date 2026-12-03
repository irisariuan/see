public import Foundation
import SeeCore
import Synchronization

/// Runs Python 3 scripts against the tool layer through an external `python3` process.
///
/// Why a subprocess and not embedded libpython: the user's own interpreter and packages work
/// unchanged (numpy, capstone, a venv), no Python runtime ships in the signed bundle, a crashing
/// extension module cannot take the app down, and a runaway script can always be killed. The
/// cost is ~30–60 ms of interpreter start per run.
///
/// Protocol: the bundled `see_runner.py` speaks line-delimited JSON over the child's
/// stdin/stdout (see `see/_rpc.py`); `print` and the `see` log helpers become log lines, fd-level
/// writes to stdout/stderr are captured as `warn` lines. Tool calls go through `registry.call`,
/// so they are observed like any other call. Limits match `ScriptEngine`: on timeout or cancel
/// the child gets SIGINT (a `KeyboardInterrupt`), and SIGKILL after a 2 s grace period.
public final class PythonEngine: Sendable {
    public let registry: ToolRegistry
    /// Interpreter path override (otherwise `PythonEngine.resolveInterpreter()`).
    public let interpreter: String?
    private let active = Mutex<[ObjectIdentifier: ScriptRunState]>([:])

    public init(registry: ToolRegistry, interpreter: String? = nil) {
        self.registry = registry
        self.interpreter = interpreter
    }

    public convenience init(workspace: Workspace, interpreter: String? = nil) {
        self.init(registry: ToolRegistry(workspace: workspace), interpreter: interpreter)
    }

    /// Stop every run in progress (they finish with a `cancelled` error).
    public func cancel() {
        for s in active.withLock({ Array($0.values) }) { s.stop(.cancelled) }
    }

    /// Run Python source. Never throws: failures are in `ScriptResult.error`. The result value is
    /// what `see.set_result(v)` set, else the value of a final expression statement.
    /// `scriptDirectory` is put on `sys.path` (so a script can import its neighbours).
    public func run(_ code: String, options: ScriptOptions = .init(sourceName: "script.py"),
                    scriptDirectory: String? = nil) async -> ScriptResult {
        var initReply: [String: JSONValue] = ["source": .string(code)]
        if let scriptDirectory { initReply["script_dir"] = .string(scriptDirectory) }
        return await execute(initReply, options: options, onProgress: nil)
    }

    /// Run one plugin handler: load `entry`, then call the handler for `dispatch`.
    func runPlugin(entry: URL, dispatch: PluginDispatch, options: ScriptOptions,
                   onProgress: (@Sendable (Double?, String?) -> Void)?) async -> ScriptResult {
        let initReply: [String: JSONValue] = ["plugin": [
            "entry": .string(entry.path),
            "dispatch": ["kind": .string(dispatch.kind.rawValue), "id": .string(dispatch.id), "context": dispatch.context],
        ]]
        return await execute(initReply, options: options, onProgress: onProgress)
    }

    private func execute(_ payload: [String: JSONValue], options: ScriptOptions,
                         onProgress: (@Sendable (Double?, String?) -> Void)?) async -> ScriptResult {
        let state = ScriptRunState(options: options)
        let key = ObjectIdentifier(state)
        active.withLock { $0[key] = state }
        defer { _ = active.withLock { $0.removeValue(forKey: key) } }

        var initReply = payload
        initReply["binary"] = options.binaryID.map { .string($0) } ?? .null
        initReply["selected_address"] = options.selectedAddress.map { .string($0) } ?? .null
        initReply["args"] = options.args
        initReply["source_name"] = .string(options.sourceName)
        initReply["tools"] = .array(registry.tools.map { t in
            .object(["name": .string(t.name), "description": .string(t.description), "readOnly": .bool(t.annotations.readOnly),
                     "binary": .bool(t.inputSchema["properties"]?["binary_id"] != nil)])
        })

        let interpreter: String
        switch Self.resolveInterpreter(self.interpreter) {
        case .success(let p): interpreter = p
        case .failure(let e): return Self.failed(state, e)
        }
        guard let package = PythonSupport.packageDirectory else {
            return Self.failed(state, PythonSetupError(message: "the bundled `see` Python package was not found",
                                                       remediation: "Set SEE_PYTHON_PACKAGE to the directory that contains see_runner.py."))
        }
        let child = PythonChild(state: state, registry: registry, initReply: .object(initReply), onProgress: onProgress)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (cont: CheckedContinuation<ScriptResult, Never>) in
                state.prepare(continuation: cont) { child.kill() }
                child.start(interpreter: interpreter, package: package)
            }
        } onCancel: {
            state.stop(.cancelled)
        }
    }

    private static func failed(_ state: ScriptRunState, _ e: PythonSetupError) -> ScriptResult {
        var r = state.partialResult()
        r.error = ScriptFailure(code: "capability_unavailable", message: e.message, remediation: e.remediation, name: "SeeError")
        return r
    }

    // MARK: Interpreter discovery

    /// UserDefaults key the app's Settings → Plugins writes (also read by the CLI when set).
    public static let interpreterDefaultsKey = "pythonInterpreter"

    /// The `python3` to run: `preferred`, `$SEE_PYTHON`, the `pythonInterpreter` default, then
    /// `python3` on `$PATH` and the usual Homebrew/pyenv/python.org locations, and last
    /// `/usr/bin/python3` (only when the Command Line Tools or Xcode provide it, so the system
    /// stub never pops up its install dialog).
    public static func resolveInterpreter(_ preferred: String? = nil) -> Result<String, PythonSetupError> {
        let fm = FileManager.default
        let env = ProcessInfo.processInfo.environment
        func usable(_ p: String) -> Bool { fm.isExecutableFile(atPath: p) }
        for explicit in [preferred, env["SEE_PYTHON"], UserDefaults.standard.string(forKey: interpreterDefaultsKey)] {
            guard let p = explicit?.trimmingCharacters(in: .whitespaces), !p.isEmpty else { continue }
            let path = (p as NSString).expandingTildeInPath
            if path.contains("/") {
                if usable(path) { return .success(path) }
                return .failure(PythonSetupError(message: "Python interpreter \(path) is not executable",
                                                 remediation: "Fix the path in Settings → Plugins, SEE_PYTHON or --python."))
            }
            if let found = searchPath(path, env: env) { return .success(found) }
        }
        if let found = searchPath("python3", env: env) { return .success(found) }
        let home = fm.homeDirectoryForCurrentUser.path
        let candidates = ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", home + "/.pyenv/shims/python3",
                          "/Library/Frameworks/Python.framework/Versions/Current/bin/python3"]
        if let c = candidates.first(where: usable) { return .success(c) }
        let developerPythons = ["/Library/Developer/CommandLineTools/usr/bin/python3",
                                "/Applications/Xcode.app/Contents/Developer/usr/bin/python3"]
        if developerPythons.contains(where: usable), usable("/usr/bin/python3") { return .success("/usr/bin/python3") }
        return .failure(PythonSetupError(message: "no Python 3 interpreter found",
                                         remediation: "Install Python 3 (python.org, Homebrew, or `xcode-select --install`), or set its path in Settings → Plugins or SEE_PYTHON."))
    }

    private static func searchPath(_ name: String, env: [String: String]) -> String? {
        for dir in (env["PATH"] ?? "").split(separator: ":") where !dir.isEmpty {
            let p = String(dir) + "/" + name
            // /usr/bin/python3 is a stub that may prompt to install developer tools; the
            // fallback at the end of resolveInterpreter checks it properly.
            if p == "/usr/bin/python3" { continue }
            if FileManager.default.isExecutableFile(atPath: p) { return p }
        }
        return nil
    }
}

/// Python could not be started (no interpreter, or the bundled package is missing).
public struct PythonSetupError: Error, Sendable, Hashable {
    public var message: String
    public var remediation: String
}

/// Locates the bundled `see` package (the `Python` resource of SeeTools).
public enum PythonSupport {
    /// Directory containing `see_runner.py` and the `see` package. Search order:
    /// `$SEE_PYTHON_PACKAGE`, the SeeTools resource bundle next to the executable or in the
    /// app's Resources (also used by the CLI in Contents/Helpers), then the source tree.
    public static let packageDirectory: URL? = {
        let fm = FileManager.default
        var roots: [URL] = []
        if let env = ProcessInfo.processInfo.environment["SEE_PYTHON_PACKAGE"] { roots.append(URL(fileURLWithPath: env)) }
        let exe = URL(fileURLWithPath: CommandLine.arguments.first ?? "").resolvingSymlinksInPath().deletingLastPathComponent()
        var bundleDirs: [URL] = [exe, exe.deletingLastPathComponent().appendingPathComponent("Resources")]
        if let r = Bundle.main.resourceURL { bundleDirs.append(r) }
        bundleDirs.append(Bundle.main.bundleURL)
        for b in Bundle.allBundles + Bundle.allFrameworks { bundleDirs.append(b.bundleURL.deletingLastPathComponent()) }
        for d in bundleDirs {
            for name in ["See_SeeTools.bundle", "SeeKit_SeeTools.bundle"] {
                let b = d.appendingPathComponent(name)
                roots.append(b.appendingPathComponent("Contents/Resources/Python"))
                roots.append(b.appendingPathComponent("Python"))
            }
        }
        roots.append(URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Python"))
        return roots.first { fm.fileExists(atPath: $0.appendingPathComponent("see_runner.py").path) }
    }()
}

// MARK: - One child process

/// Owns one `python3 see_runner.py` process: its pipes, the reader threads and the replies.
/// In kernel mode (notebooks) the process outlives a run: each `submit` hands it the next cell
/// and a fresh `ScriptRunState`, and `done` finishes that state without closing the channel.
final class PythonChild: @unchecked Sendable {
    private let current: Locked<ScriptRunState>
    /// The run currently reported to (the last cell's, between cells).
    private var state: ScriptRunState { current.withLock { $0 } }
    let kernel: Bool
    /// Kernel: the runner's outstanding `cell` request and/or a cell waiting for one.
    private let cells = Locked<(request: JSONValue?, queued: JSONValue?)>((nil, nil))
    private let registry: ToolRegistry
    private let initReply: JSONValue
    private let onProgress: (@Sendable (Double?, String?) -> Void)?
    private let process = Process()
    private let stdinPipe = Pipe(), stdoutPipe = Pipe(), stderrPipe = Pipe()
    private let writeLock = NSLock()
    /// The run already sent SIGINT (guarded by writeLock).
    private var interrupted: ObjectIdentifier?
    private let done = Locked(false)

    init(state: ScriptRunState, registry: ToolRegistry, initReply: JSONValue,
         onProgress: (@Sendable (Double?, String?) -> Void)?, kernel: Bool = false) {
        self.current = Locked(state)
        self.kernel = kernel
        self.registry = registry
        self.initReply = initReply
        self.onProgress = onProgress
    }

    func start(interpreter: String, package: URL) {
        process.executableURL = URL(fileURLWithPath: interpreter)
        // -u: unbuffered; -X utf8: UTF-8 I/O whatever the locale (the app has none).
        process.arguments = ["-u", "-X", "utf8", package.appendingPathComponent("see_runner.py").path]
        var env = ProcessInfo.processInfo.environment
        env["PYTHONPATH"] = [package.path, env["PYTHONPATH"]].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: ":")
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        // Never write __pycache__ into the signed app bundle.
        if env["PYTHONPYCACHEPREFIX"] == nil, let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first {
            env["PYTHONPYCACHEPREFIX"] = caches.appendingPathComponent("See/pycache").path
        }
        process.environment = env
        process.standardInput = stdinPipe
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe
        process.terminationHandler = { [weak self] p in self?.terminated(status: p.terminationStatus) }
        do {
            try process.run()
        } catch {
            var r = state.partialResult()
            r.error = ScriptFailure(code: "capability_unavailable", message: "could not start \(interpreter): \(error.localizedDescription)",
                                    remediation: "Check the Python path in Settings → Plugins or SEE_PYTHON.", name: "SeeError")
            state.finish(r)
            return
        }
        if !kernel { _ = state.begin() }
        // Writing to a child that already exited must fail with EPIPE, not kill us with SIGPIPE.
        _ = fcntl(stdinPipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        Thread.detachNewThread { [self] in readLines(stdoutPipe.fileHandleForReading) { self.handle($0) } }
        Thread.detachNewThread { [self] in readLines(stderrPipe.fileHandleForReading) { self.state.log(.warn, $0) } }
        Thread.detachNewThread { [self] in watch() }
    }

    var isRunning: Bool { process.isRunning && !done.withLock { $0 } }

    /// Kernel: run `cell` (`{source, source_name, selected_address, args}`) reporting to `s`.
    func submit(_ s: ScriptRunState, cell: JSONValue) {
        current.withLock { $0 = s }
        _ = s.begin()
        let request = cells.withLock { c -> JSONValue? in
            if let r = c.request { c.request = nil; return r }
            c.queued = cell
            return nil
        }
        if let request { reply(request, result: cell) }
    }

    /// Kernel: ask the runner to exit after the current cell.
    func shutdown() {
        let request = cells.withLock { c -> JSONValue? in
            if let r = c.request { c.request = nil; return r }
            c.queued = ["exit": true]
            return nil
        }
        if let request { reply(request, result: ["exit": true]) }
    }

    /// Hard stop (the run was abandoned after the grace period).
    func kill() {
        if process.isRunning { Darwin.kill(process.processIdentifier, SIGKILL) }
    }

    /// Sends SIGINT once a stop is requested (timeout or cancel).
    private func watch() {
        while process.isRunning, !done.withLock({ $0 }) {
            if state.stopReason != nil {
                let id = ObjectIdentifier(state)
                writeLock.lock()
                let first = interrupted != id
                interrupted = id
                writeLock.unlock()
                if first { Darwin.kill(process.processIdentifier, SIGINT) }
            }
            Thread.sleep(forTimeInterval: 0.02)
        }
    }

    private func readLines(_ handle: FileHandle, _ body: (String) -> Void) {
        var buffer = Data()
        while true {
            let chunk = handle.availableData
            if chunk.isEmpty { break }
            buffer.append(chunk)
            while let nl = buffer.firstIndex(of: 0x0A) {
                let line = String(decoding: buffer[buffer.startIndex..<nl], as: UTF8.self)
                buffer.removeSubrange(buffer.startIndex...nl)
                body(line)
            }
        }
        if !buffer.isEmpty { body(String(decoding: buffer, as: UTF8.self)) }
    }

    private func send(_ v: JSONValue) {
        let data = Data((v.jsonString() + "\n").utf8)
        writeLock.lock()
        defer { writeLock.unlock() }
        // The child may have exited; a closed pipe raises SIGPIPE-free EPIPE here.
        try? stdinPipe.fileHandleForWriting.write(contentsOf: data)
    }

    private func reply(_ id: JSONValue, result: JSONValue) { send(.object(["id": id, "ok": true, "result": result])) }
    private func reply(_ id: JSONValue, error e: [String: JSONValue]) { send(.object(["id": id, "ok": false, "error": .object(e)])) }

    private func stopError() -> [String: JSONValue]? {
        guard let stop = state.stopReason else { return nil }
        let f = ScriptRunState.failure(for: stop, abandoned: false)
        return ["code": .string(f.code), "message": .string(f.message), "remediation": f.remediation.map { .string($0) } ?? .null,
                "retryable": .bool(f.code == "timeout")]
    }

    private func handle(_ line: String) {
        guard let msg = try? JSONValue.parse(line), case .object(let o) = msg else {
            state.log(.warn, line)  // not protocol: show it rather than lose it
            return
        }
        let id = o["id"] ?? .null
        switch o["m"]?.stringValue {
        case "init":
            reply(id, result: initReply)
        case "cell":
            let queued = cells.withLock { c -> JSONValue? in
                if let q = c.queued { c.queued = nil; return q }
                c.request = id
                return nil
            }
            if let queued { reply(id, result: queued) }
        case "log":
            let level = ScriptLogEntry.Level(rawValue: o["level"]?.stringValue ?? "log") ?? .log
            state.log(level, o["message"]?.stringValue ?? "")
        case "progress":
            let fraction: Double? = switch o["fraction"] {
            case .double(let d)?: d
            case .int(let i)?: Double(i)
            default: nil
            }
            onProgress?(fraction.map { min(1, max(0, $0)) }, o["message"]?.stringValue)
        case "check":
            if let e = stopError() { reply(id, error: e) } else { reply(id, result: .null) }
        case "call":
            call(id, name: o["name"]?.stringValue ?? "", args: o["args"]?.objectValue ?? [:])
        case "done":
            finish(o)
        default:
            reply(id, error: ["code": "invalid_argument", "message": .string("unknown request \(o["m"]?.stringValue ?? "?")")])
        }
    }

    private func call(_ id: JSONValue, name: String, args: [String: JSONValue]) {
        if let e = stopError() { return reply(id, error: e) }
        func fail(_ e: SeeError) {
            reply(id, error: ["code": .string(e.code), "message": .string(e.message),
                              "remediation": e.remediation.map { .string($0) } ?? .null,
                              "retryable": .bool(e.retryable), "tool": .string(name)])
        }
        if name == "run_script" {
            return fail(.invalidArgument(field: "name", message: "run_script cannot be called from inside a script"))
        }
        let registry = self.registry, state = self.state
        Task.detached { [self] in
            do throws(SeeError) {
                let out = try await registry.call(name, arguments: args)
                state.countCall(untrusted: out.untrustedContent)
                reply(id, result: out.structured)
            } catch {
                state.countCall(untrusted: false)
                fail(error)
            }
        }
    }

    private func finish(_ o: [String: JSONValue]) {
        let state = self.state
        if !kernel { done.withLock { $0 = true } }
        var r = state.partialResult()
        if o["ok"]?.boolValue == true {
            let value = o["value"] ?? .null
            let encoded = value.jsonString()
            let budget = max(256, state.remainingBytes)
            if encoded.utf8.count > budget {
                r.value = .string("<return value truncated: \(encoded.utf8.count) bytes of JSON exceeds the \(budget)-byte output budget>")
                r.truncated = true
                state.markTruncated()
            } else {
                r.value = value
            }
        } else {
            let e = o["error"]?.objectValue ?? [:]
            r.error = ScriptFailure(code: e["code"]?.stringValue ?? "exception", message: e["message"]?.stringValue ?? "error",
                                    remediation: e["remediation"]?.stringValue, name: e["name"]?.stringValue,
                                    stack: e["stack"]?.stringValue, line: e["line"]?.intValue, column: e["column"]?.intValue)
        }
        if let stop = state.stopReason {  // a stopped script reports the stop, even if it caught it
            let f = ScriptRunState.failure(for: stop, abandoned: false)
            if r.error == nil { r.error = f } else {
                r.error?.code = f.code
                r.error?.message = f.message
                r.error?.remediation = f.remediation
            }
        }
        state.finish(r)
        if !kernel { try? stdinPipe.fileHandleForWriting.close() }
    }

    private func terminated(status: Int32) {
        guard !done.withLock({ $0 }) else { return }
        done.withLock { $0 = true }
        // Let the stderr reader deliver the last lines (a Python startup error, say).
        Thread.sleep(forTimeInterval: 0.05)
        var r = state.partialResult()
        if let stop = state.stopReason {
            r.error = ScriptRunState.failure(for: stop, abandoned: false)
        } else {
            let tail = r.logs.suffix(3).map(\.message).joined(separator: "\n")
            r.error = ScriptFailure(code: "engine_error",
                                    message: "python exited with status \(status) before finishing" + (tail.isEmpty ? "" : ":\n" + tail),
                                    remediation: "Check that the interpreter is Python 3.9 or later.", name: "SeeError")
        }
        state.finish(r)
    }
}
