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

/// Which operating system's system-call numbers `syscall` / `svc` / `int 0x80` follow.
public enum SyscallABI: String, Sendable, Codable, CaseIterable {
    /// Syscalls are CALLOTHER ops handled by the `callOther` policy.
    case none
    /// Linux numbers (x86-64, i386 `int 0x80`, AArch64, ARM EABI).
    case linux
    /// macOS / BSD numbers (x86-64 `0x2000000 | n`, arm64 `svc 0x80` with the number in x16).
    case macos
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
    /// Also list changed sub-registers (`w0`, `eax`, `al`, …) in the register diff, after
    /// the top-level registers.
    public var includeSubRegisters = false
    /// Memory read back after the run.
    public var readMemory: [(address: Address, count: Int)] = []
    /// Calling convention for arguments, the return value and the return address: a prototype
    /// of the language's compiler spec (`__cdecl`, `MSABI`, …), `compiler:prototype`, another
    /// compiler spec's id (its default prototype) or a synonym such as `win64` / `sysv`.
    /// nil uses the compiler spec's default prototype.
    public var callingConvention: String? = nil
    /// Decode instructions from emulated memory (so code the program writes is seen) and drop
    /// cached decodes of pages that are written after they were executed. When false,
    /// instructions come from the image, as they did before.
    public var decodeFromMemory = true
    /// Model the C library / Win32 heap and string functions when a call to one of them is
    /// skipped: malloc/calloc/realloc/free, mmap/VirtualAlloc, memcpy/memset/strlen/strcpy, …
    /// (see `Emulator.modeledFunctions`). Other skipped calls behave as before.
    public var modelLibrary = false
    /// System-call layer for syscall/svc/int 0x80 (write, exit, mmap, mprotect, brk, …).
    public var syscalls: SyscallABI = .none
    /// Skipped calls overwrite the convention's caller-saved registers (parameter registers,
    /// `killedbycall`/`likelytrash` registers other than the return value) with `clobberValue`,
    /// as a real callee may. Code that wrongly relies on them then misbehaves visibly.
    public var clobberCallerSaved = true
    public var clobberValue: UInt64 = 0
    /// Stop (with `executed_written_memory`) before executing an instruction whose bytes were
    /// written during the run: the jump to unpacked code (an unpacker's OEP).
    public var stopOnWrittenCode = false
    /// Base address of the modelled heap (nil: a free high address).
    public var heapBase: UInt64? = nil
    /// Maximum total bytes the modelled heap and mmap may hand out.
    public var heapLimit: UInt64 = 256 << 20
    /// Byte offset in emulated memory of an address space, by name, for machines with
    /// separate memories. By default the stack's space gets 0x800000 when it is not the code
    /// space (AVR data memory, 8051 internal RAM); every other space shares the code bytes.
    public var spaceBases: [String: UInt64] = [:]
    /// Virtual file system (with `modelLibrary` or `syscalls`): files by guest path. Files the
    /// program writes are kept here and reported in `EmulationResult.files`; the host is
    /// never written.
    public var files: [String: [UInt8]] = [:]
    /// Host files mapped into the virtual file system, guest path → host path (opt-in; read
    /// when first opened, read-only on the host).
    public var hostFiles: [String: String] = [:]
    /// Host directory that absolute guest paths resolve under (opt-in, read-only on the host;
    /// paths cannot climb out of it).
    public var hostRoot: String? = nil
    /// Bytes read from standard input.
    public var stdin: [UInt8] = []
    /// Windows process environment for PE images (with `modelLibrary`): a TEB/PEB with loader
    /// lists and in-memory export tables for the main image, ntdll, kernel32 and each imported
    /// DLL, so PEB walks, GetModuleHandle and GetProcAddress (by API or by hand) work.
    public var windowsEnvironment = true
    /// Deliver faults (invalid memory, division by zero, int3, ud2) and raised exceptions /
    /// signals to handlers the program registered (VEH, the x86 SEH chain, x64 scope tables,
    /// SetUnhandledExceptionFilter, signal/sigaction), with `modelLibrary` or `syscalls`.
    public var dispatchExceptions = true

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
    /// The program called the exit system call (syscall layer only).
    case exited(code: Int64, pc: Address)
    /// About to execute bytes written during the run (`stopOnWrittenCode`).
    case executedWrittenMemory(pc: Address)
    /// An exception (Windows code, e.g. 0x80000003 for int3) that no registered handler took.
    case exception(code: UInt64, pc: Address)
    /// A signal whose default action ends the process (raise/kill without a handler).
    case signal(number: Int, pc: Address)
    /// Every thread is blocked (joins / waits that can never finish).
    case deadlock(pc: Address)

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
        case .exited: "exited"
        case .executedWrittenMemory: "executed_written_memory"
        case .exception: "exception"
        case .signal: "signal"
        case .deadlock: "deadlock"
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
        case .exited(let c, let pc): "exit(\(c)) system call at \(pc.hex)"
        case .executedWrittenMemory(let pc): "about to execute written memory at \(pc.hex)"
        case .exception(let c, let pc): "unhandled exception \(c.hex) at \(pc.hex)"
        case .signal(let n, let pc): "terminated by signal \(n) at \(pc.hex)"
        case .deadlock(let pc): "all threads blocked at \(pc.hex)"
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
    public enum Region: String, Sendable { case stack, image, heap, other }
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
    /// Skipped and carried out by the library model (`modelLibrary`).
    public var modeled = false
}

/// A block handed out by the modelled heap, mmap / VirtualAlloc or brk.
public struct Allocation: Sendable, Hashable {
    public enum Kind: String, Sendable { case heap, mmap, brk }
    public var address: Address
    public var size: UInt64
    public var kind: Kind
    public var freed: Bool
    /// The function or system call that made it.
    public var source: String
}

/// A thread created by the program (pthread_create, CreateThread, …).
public struct ThreadInfo: Sendable, Hashable {
    public enum State: String, Sendable { case runnable, blocked, finished }
    public var id: UInt64
    public var start: Address
    public var argument: UInt64
    public var state: State
    /// Return value (or exit code) once finished.
    public var result: UInt64?
}

/// A fault, raised exception or signal and its outcome.
public struct ExceptionEvent: Sendable, Hashable {
    public var step: Int
    public var pc: Address
    /// Windows exception code (0xC0000005 access violation, …) or signal number.
    public var code: UInt64
    public var signal: Bool
    /// Handler kind that took it: "veh", "seh", "scope", "filter", "signal", or nil (unhandled).
    public var handledBy: String?
    /// Handler address that took it.
    public var handler: Address?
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
    /// Bytes written to stdout/stderr through modelled write/puts/putchar.
    public var output: [UInt8] = []
    /// Modelled heap / mmap blocks.
    public var allocations: [Allocation] = []
    /// System calls handled by the syscall layer, by name, with counts.
    public var syscalls: [String: Int] = [:]
    /// Files the program created or wrote in the virtual file system, by guest path.
    public var files: [String: [UInt8]] = [:]
    /// Threads the program created (the main thread is not listed).
    public var threads: [ThreadInfo] = []
    /// Exceptions and signals raised during the run, with how they were handled.
    public var exceptions: [ExceptionEvent] = []
    /// Modules loaded at run time (LoadLibrary / dlopen), by name.
    public var loadedModules: [String] = []
    /// Decoded instructions dropped because their bytes were written (self-modifying code).
    public var invalidatedInstructions = 0
    /// Instructions that overwrote their own bytes while executing. Each finished with the
    /// decode it was fetched with (a `rep` loop until it ends); the next fetch sees the new bytes.
    public var selfOverwrites = 0

    /// Final value of a changed or requested register (case-insensitive).
    public func register(_ name: String) -> RegisterValue? {
        let n = name.lowercased()
        return requestedRegisters.first { $0.name.lowercased() == n } ?? changedRegisters.first { $0.name.lowercased() == n }?.after
    }
}
