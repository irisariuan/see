import Foundation
import SeeCore
import Synchronization

/// Minimal JSON value for requests to the driver.
enum DValue: Encodable, Sendable {
    case string(String), int(Int64), double(Double), bool(Bool), array([DValue]), object([String: DValue]), null

    func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .string(let s): try c.encode(s)
        case .int(let i): try c.encode(i)
        case .double(let d): try c.encode(d)
        case .bool(let b): try c.encode(b)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        case .null: try c.encodeNil()
        }
    }

    static func hex(_ v: UInt64) -> DValue { .string("0x" + String(v, radix: 16)) }
}

/// One `xcrun lldb` subprocess running the embedded Python driver. Requests and replies are JSON
/// lines matched by id; every request has a timeout. Thread-safe (Mutex-protected state; a
/// dedicated reader thread; no main-thread work).
final class LLDBBridge: Sendable {
    private struct ProcBox: @unchecked Sendable { let process: Process }
    private struct HandleBox: @unchecked Sendable { let handle: FileHandle }
    private typealias Reply = CheckedContinuation<Result<Data, SeeError>, Never>

    private struct State {
        var pending: [Int: Reply] = [:]
        var nextID = 1
        var dead: String?
        var ready: CheckedContinuation<Result<String, SeeError>, Never>?
        var readyVersion: String?
        var diagnostics: [String] = []
    }

    private let state = Mutex(State())
    private let proc: ProcBox
    private let stdinFD: Int32
    private let stdinHandle: HandleBox
    /// Guards writes; the flag records that stdin has been closed.
    private let writeLock = Mutex(false)
    let workDir: URL

    static let prefix: [UInt8] = Array("\u{1e}SEE ".utf8)

    private init(proc: Process, stdin: FileHandle, workDir: URL) {
        self.proc = ProcBox(process: proc)
        self.stdinHandle = HandleBox(handle: stdin)
        self.stdinFD = stdin.fileDescriptor
        self.workDir = workDir
    }

    var pid: Int32 { proc.process.processIdentifier }
    var isAlive: Bool { state.withLock { $0.dead == nil } }

    /// Recent non-protocol output from lldb (stderr and console chatter) for error messages.
    var diagnostics: String { state.withLock { $0.diagnostics.suffix(12).joined(separator: "\n") } }

    /// Start lldb with the driver and wait for its "ready" event.
    static func start(workDir: URL, readyTimeout: Double = 30) async throws(SeeError) -> LLDBBridge {
        let driverURL = workDir.appendingPathComponent("\(DriverSource.moduleName).py")
        do {
            try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            try Data((DriverSource.python + RemoteDriverSource.python + ProDriverSource.python + TraceDriverSource.python).utf8).write(to: driverURL)
        } catch {
            throw .io("cannot write the LLDB driver to \(workDir.path): \(error.localizedDescription)")
        }

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["lldb", "--no-lldbinit", "--batch", "-o", "command script import \"\(driverURL.path)\""]
        var env = ProcessInfo.processInfo.environment
        for k in ["PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"] { env.removeValue(forKey: k) }
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        p.environment = env
        p.currentDirectoryURL = workDir
        let inPipe = Pipe(), outPipe = Pipe(), errPipe = Pipe()
        p.standardInput = inPipe
        p.standardOutput = outPipe
        p.standardError = errPipe

        _ = fcntl(inPipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        let bridge = LLDBBridge(proc: p, stdin: inPipe.fileHandleForWriting, workDir: workDir)
        p.terminationHandler = { [weak bridge] proc in
            bridge?.markDead("lldb exited with status \(proc.terminationStatus)")
        }
        do { try p.run() } catch {
            throw .capabilityUnavailable("cannot start xcrun lldb: \(error.localizedDescription). Install Xcode or the Command Line Tools.")
        }
        // Keep the pipe handles alive for the reader threads.
        let outFD = outPipe.fileHandleForReading.fileDescriptor
        let errFD = errPipe.fileHandleForReading.fileDescriptor
        let keep = ProcBox(process: p)
        Thread.detachNewThread { [outPipe] in
            _ = outPipe
            bridge.readLoop(fd: outFD, protocolStream: true)
            _ = keep
        }
        Thread.detachNewThread { [errPipe] in
            _ = errPipe
            bridge.readLoop(fd: errFD, protocolStream: false)
        }

        let result: Result<String, SeeError> = await withCheckedContinuation { cont in
            let immediate: Result<String, SeeError>? = bridge.state.withLock { s in
                if let v = s.readyVersion { return .success(v) }
                if let d = s.dead { return .failure(.engine(d)) }
                s.ready = cont
                return nil
            }
            if let immediate { cont.resume(returning: immediate); return }
            DispatchQueue.global().asyncAfter(deadline: .now() + readyTimeout) { [weak bridge] in
                bridge?.resolveReady(.failure(.timeout("lldb did not start within \(Int(readyTimeout))s")))
            }
        }
        switch result {
        case .success: return bridge
        case .failure(let e):
            let diag = bridge.diagnostics
            bridge.terminate()
            if case .timeout = e { throw e }
            throw .capabilityUnavailable("LLDB driver failed to start: \(e.message)" + (diag.isEmpty ? "" : "\n\(diag)"))
        }
    }

    private func resolveReady(_ r: Result<String, SeeError>) {
        let cont = state.withLock { s -> CheckedContinuation<Result<String, SeeError>, Never>? in
            if case .success(let v) = r { s.readyVersion = v }
            defer { s.ready = nil }
            return s.ready
        }
        cont?.resume(returning: r)
    }

    // MARK: Reading

    private func readLoop(fd: Int32, protocolStream: Bool) {
        var buffer: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = chunk.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            buffer.append(contentsOf: chunk[0..<n])
            while let nl = buffer.firstIndex(of: 0x0A) {
                let line = Array(buffer[..<nl])
                buffer.removeSubrange(...nl)
                handleLine(line, protocolStream: protocolStream)
            }
        }
        if protocolStream { markDead("lldb closed its output") }
    }

    private struct Envelope: Decodable {
        var id: Int?
        var event: String?
        var ok: Bool?
        var error: String?
        var code: String?
        var version: String?
    }

    private func handleLine(_ line: [UInt8], protocolStream: Bool) {
        guard protocolStream, line.starts(with: Self.prefix) else {
            let text = String(decoding: line, as: UTF8.self)
            if !text.trimmingCharacters(in: .whitespaces).isEmpty {
                state.withLock { s in
                    s.diagnostics.append(text)
                    if s.diagnostics.count > 50 { s.diagnostics.removeFirst(s.diagnostics.count - 50) }
                }
            }
            return
        }
        let payload = Data(line.dropFirst(Self.prefix.count))
        guard let env = try? JSONDecoder().decode(Envelope.self, from: payload) else { return }
        if let event = env.event {
            switch event {
            case "ready": resolveReady(.success(env.version ?? "lldb"))
            case "fatal": markDead("driver failed: \(env.error ?? "unknown")")
            default: break
            }
            return
        }
        guard let id = env.id else { return }
        let cont = state.withLock { $0.pending.removeValue(forKey: id) }
        guard let cont else { return }
        if env.ok == true {
            cont.resume(returning: .success(payload))
        } else {
            let msg = env.error ?? "unknown LLDB error"
            let err: SeeError = switch env.code {
            case "invalid_argument": .invalidArgument(field: "debug", message: msg)
            case "not_found": .notFound(msg)
            case "timeout": .timeout(msg)
            default: .engine(msg)
            }
            cont.resume(returning: .failure(err))
        }
    }

    private func markDead(_ reason: String) {
        let (pending, ready) = state.withLock { s -> ([Reply], CheckedContinuation<Result<String, SeeError>, Never>?) in
            if s.dead == nil { s.dead = reason }
            let p = Array(s.pending.values)
            s.pending.removeAll()
            let r = s.ready
            s.ready = nil
            return (p, r)
        }
        let diag = diagnostics
        let msg = reason + (diag.isEmpty ? "" : " — \(diag)")
        for c in pending { c.resume(returning: .failure(.engine(msg))) }
        ready?.resume(returning: .failure(.engine(msg)))
    }

    private func fail(_ id: Int, _ error: SeeError) {
        let cont = state.withLock { $0.pending.removeValue(forKey: id) }
        cont?.resume(returning: .failure(error))
    }

    // MARK: Requests

    private func write(_ data: Data) -> Bool {
        writeLock.withLock { closed in
            if closed { return false }
            return data.withUnsafeBytes { raw -> Bool in
                var off = 0
                while off < raw.count {
                    let n = Foundation.write(stdinFD, raw.baseAddress! + off, raw.count - off)
                    if n < 0 { if errno == EINTR { continue }; return false }
                    off += n
                }
                return true
            }
        }
    }

    /// Send one command and wait for its reply (raw JSON line) or the timeout.
    func request(_ cmd: String, _ args: [String: DValue] = [:], timeout: Double) async throws(SeeError) -> Data {
        let id = state.withLock { s -> Int in
            defer { s.nextID += 1 }
            return s.nextID
        }
        var obj = args
        obj["id"] = .int(Int64(id))
        obj["cmd"] = .string(cmd)
        guard var line = try? JSONEncoder().encode(DValue.object(obj)) else { throw .invalidArgument(field: cmd, message: "unencodable request") }
        line.append(0x0A)
        let result: Result<Data, SeeError> = await withTaskCancellationHandler {
            await withCheckedContinuation { (cont: Reply) in
                let dead = state.withLock { s -> String? in
                    if let d = s.dead { return d }
                    s.pending[id] = cont
                    return nil
                }
                if let dead { cont.resume(returning: .failure(.engine("lldb is not running (\(dead))"))); return }
                if !write(line) { fail(id, .engine("cannot write to lldb")); return }
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { [weak self] in
                    self?.fail(id, .timeout("LLDB did not answer '\(cmd)' within \(Int(timeout.rounded(.up)))s"))
                }
            }
        } onCancel: {
            self.fail(id, .timeout("'\(cmd)' was cancelled"))
        }
        return try result.get()
    }

    private struct Wrap<T: Decodable & Sendable>: Decodable { var result: T }

    func call<T: Decodable & Sendable>(_ cmd: String, _ args: [String: DValue] = [:], timeout: Double, as: T.Type = T.self) async throws(SeeError) -> T {
        let data = try await request(cmd, args, timeout: timeout)
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        do { return try dec.decode(Wrap<T>.self, from: data).result } catch {
            throw .engine("unexpected LLDB driver reply to '\(cmd)': \(error)")
        }
    }

    // MARK: Shutdown

    /// Ask the driver to quit (it kills a launched process / detaches an attached one), then make
    /// sure lldb is gone and remove the work directory.
    func shutdown(grace: Double = 5) async {
        if isAlive { _ = try? await request("quit", timeout: grace) }
        let p = proc.process
        let deadline = Date().addingTimeInterval(2)
        while p.isRunning && Date() < deadline { try? await Task.sleep(for: .milliseconds(25)) }
        terminate()
        try? FileManager.default.removeItem(at: workDir)
    }

    /// Hard stop (SIGTERM, then SIGKILL).
    func terminate() {
        let p = proc.process
        if p.isRunning {
            p.terminate()
            let pid = p.processIdentifier
            DispatchQueue.global().asyncAfter(deadline: .now() + 1.5) {
                if p.isRunning { kill(pid, SIGKILL) }
            }
        }
        writeLock.withLock { closed in
            if !closed { closed = true; try? stdinHandle.handle.close() }
        }
        markDead("lldb was shut down")
    }

    deinit {
        if proc.process.isRunning { kill(proc.process.processIdentifier, SIGKILL) }
    }
}
