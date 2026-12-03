public import Foundation
import SeeCore
import Synchronization

/// A long-lived Python process for notebook cells: every `run` executes in the same globals,
/// so variables, imports and functions defined in one cell are visible to the next.
///
/// Uses the same runner and protocol as `PythonEngine` (see_runner.py in kernel mode). A cell
/// that times out or is cancelled gets a `KeyboardInterrupt`; the kernel survives it. A cell
/// stuck in native code past the grace period kills the process: the next cell starts a new
/// kernel (state lost), as does `restart()`.
public final class PythonKernel: Sendable {
    public let registry: ToolRegistry
    public let interpreter: String?
    private let child = Mutex<PythonChild?>(nil)
    /// Cells run one at a time, in submission order.
    private let gate = AsyncGate()

    public init(registry: ToolRegistry, interpreter: String? = nil) {
        self.registry = registry
        self.interpreter = interpreter
    }

    deinit { child.withLock { $0 }?.shutdown() }

    /// The process is up (state from earlier cells is available).
    public var isAlive: Bool { child.withLock { $0 }?.isRunning ?? false }

    /// Stop the kernel; the next cell starts with empty globals.
    public func restart() {
        let old = child.withLock { c -> PythonChild? in
            let o = c
            c = nil
            return o
        }
        old?.shutdown()
        old?.kill()
    }

    /// Run one cell. Never throws: failures are in `ScriptResult.error`.
    public func run(_ code: String, options: ScriptOptions = .init(sourceName: "cell.py")) async -> ScriptResult {
        await gate.run { await self.execute(code, options: options) }
    }

    private func execute(_ code: String, options: ScriptOptions) async -> ScriptResult {
        let state = ScriptRunState(options: options)
        var cell: [String: JSONValue] = ["source": .string(code), "source_name": .string(options.sourceName), "args": options.args]
        cell["selected_address"] = options.selectedAddress.map { .string($0) } ?? .null

        let existing = child.withLock { c -> PythonChild? in
            if let k = c, k.isRunning { return k }
            c = nil
            return nil
        }
        let k: PythonChild
        if let existing {
            k = existing
        } else {
            let interpreter: String
            switch PythonEngine.resolveInterpreter(self.interpreter) {
            case .success(let p): interpreter = p
            case .failure(let e): return Self.failed(state, e.message, e.remediation)
            }
            guard let package = PythonSupport.packageDirectory else {
                return Self.failed(state, "the bundled `see` Python package was not found",
                                   "Set SEE_PYTHON_PACKAGE to the directory that contains see_runner.py.")
            }
            let initReply: JSONValue = .object([
                "kernel": true,
                "binary": options.binaryID.map { .string($0) } ?? .null,
                "selected_address": .null,
                "args": options.args,
                "source_name": .string(options.sourceName),
                "tools": .array(registry.tools.map { t in
                    .object(["name": .string(t.name), "description": .string(t.description), "readOnly": .bool(t.annotations.readOnly),
                             "binary": .bool(t.inputSchema["properties"]?["binary_id"] != nil)])
                }),
            ])
            k = PythonChild(state: state, registry: registry, initReply: initReply, onProgress: nil, kernel: true)
            k.start(interpreter: interpreter, package: package)
            child.withLock { $0 = k }
        }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (cont: CheckedContinuation<ScriptResult, Never>) in
                state.prepare(continuation: cont) { [weak self] in
                    k.kill()
                    self?.child.withLock { if $0 === k { $0 = nil } }
                }
                k.submit(state, cell: .object(cell))
            }
        } onCancel: {
            state.stop(.cancelled)
        }
    }

    private static func failed(_ state: ScriptRunState, _ message: String, _ remediation: String) -> ScriptResult {
        var r = state.partialResult()
        r.error = ScriptFailure(code: "capability_unavailable", message: message, remediation: remediation, name: "SeeError")
        return r
    }
}

/// Serialises async jobs (FIFO).
final class AsyncGate: Sendable {
    private let tail = Mutex<Task<Void, Never>?>(nil)

    func run<T: Sendable>(_ body: @escaping @Sendable () async -> T) async -> T {
        let (previous, mine): (Task<Void, Never>?, Task<T, Never>) = tail.withLock { t in
            let prev = t
            let task = Task { () -> T in
                await prev?.value
                return await body()
            }
            t = Task { _ = await task.value }
            return (prev, task)
        }
        _ = previous
        return await withTaskCancellationHandler { await mine.value } onCancel: { mine.cancel() }
    }
}
