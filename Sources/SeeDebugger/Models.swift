import Foundation

/// A 64-bit address/value carried as a "0x…" string in JSON (driver and tool output).
public struct Hex: Codable, Sendable, Hashable, CustomStringConvertible {
    public var value: UInt64
    public init(_ value: UInt64) { self.value = value }
    public var description: String { "0x" + String(value, radix: 16) }
    /// "0x…" or bare hex.
    public init?(parsing s: String) {
        let t = s.hasPrefix("0x") || s.hasPrefix("0X") ? String(s.dropFirst(2)) : s
        guard let v = UInt64(t, radix: 16) else { return nil }
        value = v
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let s = try? c.decode(String.self) {
            let t = s.hasPrefix("0x") || s.hasPrefix("0X") ? String(s.dropFirst(2)) : s
            guard let v = UInt64(t, radix: 16) else {
                throw DecodingError.dataCorruptedError(in: c, debugDescription: "bad hex '\(s)'")
            }
            value = v
        } else {
            value = try c.decode(UInt64.self)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}

/// One stack frame. `pc` is the runtime address; `staticAddress`/`label` are See's view
/// (ASLR slide removed, names from the program database) when the frame is in the main image.
public struct DebugFrame: Codable, Sendable {
    public var index: Int
    public var pc: Hex?
    public var fileAddress: Hex?
    public var function: String?
    public var module: String?
    public var isMain: Bool
    public var inlined: Bool?
    public var file: String?
    public var line: Int?
    public var staticAddress: Hex?
    public var label: String?
}

public struct DebugStop: Codable, Sendable {
    public var threadId: UInt64
    public var indexId: Int?
    /// LLDB stop reason in snake_case: breakpoint, signal, exception, trace, plan_complete, watchpoint, exec, …
    public var reason: String
    public var description: String?
    public var breakpointIds: [Int]?
    /// Watchpoint that triggered a `watchpoint` stop.
    public var watchpointIds: [Int]?
    public var signal: Int?
    public var signalName: String?
    public var exceptionData: [String]?
    public var frame: DebugFrame?
}

public struct DebugMainModule: Codable, Sendable {
    public var path: String?
    public var uuid: String?
    public var headerFileAddress: Hex?
    public var headerLoadAddress: Hex?
    /// File and load address of one loaded section (remote modules, firmware): a slide fallback
    /// when LLDB has no load address for the object-file header.
    public var sectionFileAddress: Hex?
    public var sectionLoadAddress: Hex?
}

/// Process state after any request that can change it.
public struct DebugState: Codable, Sendable {
    /// none, launching, attaching, running, stepping, stopped, crashed, exited, detached, …
    public var state: String
    public var pid: Int?
    public var exitStatus: Int?
    public var exitDescription: String?
    /// The request's wait timed out while the process was still running.
    public var timedOut: Bool
    public var mainModule: DebugMainModule?
    public var stop: DebugStop?
    // Filled in by See:
    public var debugId: String?
    public var binaryId: String?
    /// Runtime minus static address of the main image (ASLR slide).
    public var slide: Int64?
    public var stdoutTail: String?
    public var stderrTail: String?
    /// The session is over (process exited, was killed or detached); lldb has been shut down.
    public var ended: Bool?
    public var note: String?
    /// local, remote (gdb-remote), platform, or core.
    public var kind: String?
    /// What the session is attached to, e.g. "gdb-remote connect://127.0.0.1:1234" or "core /cores/core.123".
    public var connection: String?
    public var triple: String?
    /// Raw note from the driver (folded into `note` by See).
    public var driverNote: String?
    /// Logpoint messages and breakpoint-command output produced since the previous reply.
    public var log: [DebugLogEntry]?
    /// Registers or memory that `step back` could not restore.
    public var restoreErrors: [String]?

    public var isStopped: Bool { state == "stopped" || state == "crashed" || state == "suspended" }
    public var isFinal: Bool { state == "exited" || state == "detached" }
}

public struct DebugRegister: Codable, Sendable {
    public var name: String
    public var value: String?
    public var set: String?
    public var size: Int?
    public var u64: Hex?
    public var error: String?
    public var staticAddress: Hex?
    public var label: String?
}

public struct DebugRegisters: Codable, Sendable {
    public var threadId: UInt64
    public var frame: Int
    public var registers: [DebugRegister]
}

public struct DebugBacktrace: Codable, Sendable {
    public var threadId: UInt64
    public var totalFrames: Int
    public var frames: [DebugFrame]
}

public struct DebugThread: Codable, Sendable {
    public var threadId: UInt64
    public var index: Int
    public var name: String?
    public var queue: String?
    public var selected: Bool
    public var stopReason: String?
    public var frames: Int?
    public var frame: DebugFrame?
}

public struct DebugThreads: Codable, Sendable {
    public var threads: [DebugThread]
    public var state: String
}

public struct DebugBreakpointLocation: Codable, Sendable {
    public var id: Int
    public var loadAddress: Hex?
    public var fileAddress: Hex?
    public var resolved: Bool
    public var module: String?
    public var isMain: Bool?
    public var function: String?
    public var staticAddress: Hex?
    public var label: String?
}

public struct DebugBreakpoint: Codable, Sendable {
    public var id: Int
    public var enabled: Bool
    public var hitCount: Int
    public var condition: String?
    public var oneShot: Bool
    public var spec: String?
    public var locations: [DebugBreakpointLocation]
    /// Hits LLDB skips before stopping (decrements on each skipped hit).
    public var ignoreCount: Int?
    /// Logpoint message template: `{expr}` parts are evaluated in the frame; the process does not stop.
    public var log: String?
    /// LLDB commands run on every hit; their output goes to the debug log.
    public var commands: [String]?
    /// Continue after running the commands instead of stopping.
    public var autoContinue: Bool?
}

public struct DebugMemory: Codable, Sendable {
    public var address: Hex
    public var size: Int
    public var hex: String
    public var staticAddress: Hex?
    public var label: String?
}

public struct DebugMemoryWrite: Codable, Sendable {
    public var address: Hex
    public var written: Int
}

/// Where a breakpoint goes.
public enum BreakpointLocation: Sendable, Hashable {
    /// See static address in the main image (ASLR is handled by LLDB section offsets).
    case staticAddress(UInt64)
    /// Runtime (load) address.
    case runtimeAddress(UInt64)
    /// Symbol name resolved by LLDB in every loaded module.
    case symbol(String)
}

public struct BreakpointRequest: Sendable, Hashable {
    public var location: BreakpointLocation
    public var condition: String?
    public var oneShot: Bool
    public var ignoreCount: Int?
    /// Logpoint message (log without stopping).
    public var log: String?
    public var commands: [String]?
    public var autoContinue: Bool?
    public init(_ location: BreakpointLocation, condition: String? = nil, oneShot: Bool = false,
                ignoreCount: Int? = nil, log: String? = nil, commands: [String]? = nil, autoContinue: Bool? = nil) {
        self.location = location
        self.condition = condition
        self.oneShot = oneShot
        self.ignoreCount = ignoreCount
        self.log = log
        self.commands = commands
        self.autoContinue = autoContinue
    }
}

public enum StepKind: String, Sendable, CaseIterable {
    case into, over, out, instruction
    case instructionOver = "instruction_over"
}

public struct LaunchOptions: Sendable {
    public var path: String
    /// Slice to debug for universal binaries (arm64, arm64e, x86_64, …).
    public var arch: String?
    public var arguments: [String]
    public var environment: [String: String]
    public var workingDirectory: String?
    public var stopAtEntry: Bool
    public var disableASLR: Bool
    /// Breakpoints set before the process starts.
    public var breakpoints: [BreakpointRequest]
    /// Seconds to wait for the first stop or exit.
    public var timeout: Double

    public init(path: String, arch: String? = nil, arguments: [String] = [], environment: [String: String] = [:],
                workingDirectory: String? = nil, stopAtEntry: Bool = false, disableASLR: Bool = false,
                breakpoints: [BreakpointRequest] = [], timeout: Double = 30) {
        self.path = path
        self.arch = arch
        self.arguments = arguments
        self.environment = environment
        self.workingDirectory = workingDirectory
        self.stopAtEntry = stopAtEntry
        self.disableASLR = disableASLR
        self.breakpoints = breakpoints
        self.timeout = timeout
    }
}

public struct AttachOptions: Sendable {
    public var pid: Int?
    public var name: String?
    public var waitFor: Bool
    /// Optional executable, so LLDB loads symbols before attaching.
    public var path: String?
    public var timeout: Double
    public init(pid: Int? = nil, name: String? = nil, waitFor: Bool = false, path: String? = nil, timeout: Double = 30) {
        self.pid = pid
        self.name = name
        self.waitFor = waitFor
        self.path = path
        self.timeout = timeout
    }
}
