public import SeeCore

/// What to do with CALL/CALLIND whose target has no explicit hook.
public enum CallPolicy: String, Sendable, Codable, CaseIterable {
    /// Skip calls to imported functions (stubs, bound pointers); step into everything else.
    case skipImports = "skip_imports"
    /// Skip every call (stay inside the starting function).
    case skipAll = "skip_all"
    /// Step into every call that has code in the image. Imports are still skipped (no code).
    case stepInto = "step_into"
}

/// What to do when execution reaches something the emulator cannot model.
public enum UnsupportedPolicy: String, Sendable, Codable, CaseIterable {
    /// Continue. CALLOTHER with an output copies its first operand (so PAC sign/auth ops act
    /// as identity) or writes 0; unimplemented instructions act as no-ops.
    case skip
    /// Stop with a reason.
    case stop
}

/// Per-target call override.
public enum CallHook: Sendable, Hashable {
    /// Do not execute the callee; put `returnValue` (nil: the default) in the return register.
    case skip(returnValue: UInt64?)
    /// Execute the callee.
    case stepInto
}

public struct EmulatorOptions: Sendable {
    /// Maximum instructions to execute.
    public var maxSteps: Int = 100_000
    /// Stop before executing an instruction at any of these addresses (not checked for the
    /// starting instruction).
    public var stopAddresses: Set<Address> = []
    public var callPolicy: CallPolicy = .skipImports
    /// Return value written by skipped calls without an explicit value.
    public var defaultReturnValue: UInt64 = 0
    public var callHooks: [Address: CallHook] = [:]
    public var callOther: UnsupportedPolicy = .skip
    public var unimplementedInstructions: UnsupportedPolicy = .stop
    /// Treat unmapped memory as zero-filled pages instead of stopping with invalid_memory.
    public var lenientMemory = false
    public var stackSize: UInt64 = 1 << 20
    /// Step indices (0-based) for which to record a trace entry.
    public var traceRange: Range<Int>? = nil
    /// Maximum call events kept in the result.
    public var maxCallEvents = 256
    /// Maximum bytes of written memory reported (ranges are still listed, truncated).
    public var maxMemoryReportBytes = 4096
    /// Registers whose final values are always reported (any name, case-insensitive).
    public var readRegisters: [String] = []
    /// Memory read back after the run.
    public var readMemory: [(address: Address, count: Int)] = []
    /// Calling convention for arguments, the return value and the return address: a prototype
    /// of the language's compiler spec (`__cdecl`, `MSABI`, …), `compiler:prototype`, another
    /// compiler spec's id (its default prototype) or a synonym such as `win64` / `sysv`.
    /// nil uses the compiler spec's default prototype.
    public var callingConvention: String? = nil

    public init() {}
}

public enum StopReason: Sendable, Hashable, CustomStringConvertible {
    /// Returned past the starting frame (reached the sentinel return address).
    case returned
    case maxSteps
    case stopAddress(Address)
    case invalidMemory(address: Address, pc: Address, write: Bool)
    case invalidInstruction(address: Address, detail: String)
    case unimplemented(pc: Address, detail: String)
    case callOther(pc: Address, name: String)
    case divisionByZero(pc: Address)
    /// A skipped call to a function that never returns (exit, abort, err, __stack_chk_fail, …).
    case noReturnCall(pc: Address, target: Address, name: String)

    /// Stable machine-readable code.
    public var code: String {
        switch self {
        case .returned: "returned"
        case .maxSteps: "max_steps"
        case .stopAddress: "stop_address"
        case .invalidMemory: "invalid_memory"
        case .invalidInstruction: "invalid_instruction"
        case .unimplemented: "unimplemented"
        case .callOther: "callother"
        case .divisionByZero: "division_by_zero"
        case .noReturnCall: "noreturn_call"
        }
    }

    public var description: String {
        switch self {
        case .returned: "returned to caller"
        case .maxSteps: "step limit reached"
        case .stopAddress(let a): "reached stop address \(a.hex)"
        case .invalidMemory(let a, let pc, let w): "\(w ? "write to" : "read from") unmapped memory \(a.hex) at \(pc.hex)"
        case .invalidInstruction(let a, let d): "cannot execute at \(a.hex): \(d)"
        case .unimplemented(let pc, let d): "unimplemented at \(pc.hex): \(d)"
        case .callOther(let pc, let n): "user-defined p-code op '\(n)' at \(pc.hex)"
        case .divisionByZero(let pc): "division by zero at \(pc.hex)"
        case .noReturnCall(let pc, _, let n): "call to non-returning '\(n)' at \(pc.hex)"
        }
    }
}

/// A register value as little-endian bytes.
public struct RegisterValue: Sendable, Hashable {
    public var name: String
    public var bytes: [UInt8]

    public init(name: String, bytes: [UInt8]) {
        self.name = name
        self.bytes = bytes
    }

    public var size: Int { bytes.count }
    /// Low 64 bits.
    public var uint64: UInt64 {
        var v: UInt64 = 0
        for (i, b) in bytes.prefix(8).enumerated() { v |= UInt64(b) << UInt64(8 * i) }
        return v
    }
    /// "0x…" big-endian hex without leading zeros.
    public var hex: String {
        var s = ""
        for b in bytes.reversed() {
            if s.isEmpty && b == 0 { continue }
            if s.isEmpty { s = String(b, radix: 16) } else { s += (b < 16 ? "0" : "") + String(b, radix: 16) }
        }
        return "0x" + (s.isEmpty ? "0" : s)
    }
}

public struct RegisterChange: Sendable, Hashable {
    public var name: String
    public var before: RegisterValue
    public var after: RegisterValue
}

public struct MemoryWrite: Sendable, Hashable {
    public enum Region: String, Sendable { case stack, image, other }
    public var address: Address
    public var size: Int
    /// Up to the report budget; may be shorter than `size`.
    public var bytes: [UInt8]
    public var region: Region
}

public struct MemoryRead: Sendable, Hashable {
    public var address: Address
    public var bytes: [UInt8]?
}

public struct CallEvent: Sendable, Hashable {
    public var step: Int
    public var site: Address
    public var target: Address
    public var name: String?
    public var skipped: Bool
    public var returnValue: UInt64?
    public var tailCall: Bool
}

public struct TraceEntry: Sendable, Hashable {
    public struct Write: Sendable, Hashable {
        public var register: String
        public var value: String
    }
    public var step: Int
    public var address: Address
    public var text: String
    public var writes: [Write]
}

public struct EmulationResult: Sendable {
    public var start: Address
    public var stop: StopReason
    public var steps: Int
    public var pcodeOps: Int
    /// Address of the next instruction that would execute (the sentinel when returned).
    public var finalPC: Address
    public var sentinel: Address
    /// Return-value register (x0 / RAX / EAX / r0) at the end.
    public var returnValue: RegisterValue?
    public var changedRegisters: [RegisterChange]
    public var requestedRegisters: [RegisterValue]
    public var memoryWrites: [MemoryWrite]
    public var memoryWriteBytes: Int
    public var memoryReads: [MemoryRead]
    public var calls: [CallEvent]
    public var callCount: Int
    public var trace: [TraceEntry]
    /// Skipped user ops / unimplemented instructions, with counts.
    public var skipped: [String: Int]
    public var elapsed: Double
    /// Calling convention (cspec prototype name) used for arguments and the return value.
    public var callingConvention: String? = nil

    /// Final value of a changed or requested register (case-insensitive).
    public func register(_ name: String) -> RegisterValue? {
        let n = name.lowercased()
        return requestedRegisters.first { $0.name.lowercased() == n } ?? changedRegisters.first { $0.name.lowercased() == n }?.after
    }
}
