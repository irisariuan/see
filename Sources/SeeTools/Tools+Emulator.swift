import SeeCore
import SeeAnalysis
import SeeEmulator
import SeeSleigh
import Foundation

enum EmulatorTools {
    /// Parse an integer given as JSON number or string ("0x10", "16", "-1").
    static func parseValue(_ v: JSONValue?, field: String) throws(SeeError) -> UInt64 {
        guard let v else { throw .invalidArgument(field: field, message: "missing value") }
        if case .int(let i) = v { return UInt64(bitPattern: i) }
        if case .bool(let b) = v { return b ? 1 : 0 }
        guard let s = v.stringValue?.trimmingCharacters(in: .whitespaces), !s.isEmpty else {
            throw .invalidArgument(field: field, message: "expected integer or hex string")
        }
        if s.hasPrefix("-"), let i = Int64(s) { return UInt64(bitPattern: i) }
        if s.hasPrefix("0x") || s.hasPrefix("0X") {
            guard let u = UInt64(s.dropFirst(2), radix: 16) else { throw .invalidArgument(field: field, message: "'\(s)' is not a 64-bit hex value") }
            return u
        }
        guard let u = UInt64(s) else { throw .invalidArgument(field: field, message: "'\(s)' is not an integer (use 0x prefix for hex)") }
        return u
    }

    static func parseHexBytes(_ s: String, field: String) throws(SeeError) -> [UInt8] {
        let clean = s.replacingOccurrences(of: " ", with: "").replacingOccurrences(of: "0x", with: "")
        guard clean.count % 2 == 0 else { throw .invalidArgument(field: field, message: "hex byte string needs an even number of digits") }
        var out: [UInt8] = []
        out.reserveCapacity(clean.count / 2)
        var i = clean.startIndex
        while i < clean.endIndex {
            let j = clean.index(i, offsetBy: 2)
            guard let b = UInt8(clean[i..<j], radix: 16) else { throw .invalidArgument(field: field, message: "invalid hex '\(clean[i..<j])'") }
            out.append(b)
            i = j
        }
        return out
    }

    static func hex(_ bytes: [UInt8]) -> String { bytes.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined() }

    static func json(_ r: StopReason) -> JSONValue {
        var o: [String: JSONValue] = ["code": .string(r.code), "message": .string(r.description)]
        switch r {
        case .stopAddress(let a): o["address"] = .string(a.hex)
        case .invalidMemory(let a, let pc, let w): o["address"] = .string(a.hex); o["pc"] = .string(pc.hex); o["write"] = .bool(w)
        case .invalidInstruction(let a, _): o["address"] = .string(a.hex)
        case .unimplemented(let pc, _), .divisionByZero(let pc): o["pc"] = .string(pc.hex)
        case .callOther(let pc, let n): o["pc"] = .string(pc.hex); o["name"] = .string(n)
        case .noReturnCall(let pc, let t, let n): o["pc"] = .string(pc.hex); o["target"] = .string(t.hex); o["name"] = .string(n)
        case .exited(let c, let pc): o["exit_code"] = .int(c); o["pc"] = .string(pc.hex)
        case .executedWrittenMemory(let pc), .deadlock(let pc): o["pc"] = .string(pc.hex)
        case .exception(let c, let pc): o["exception_code"] = .string(c.hex); o["pc"] = .string(pc.hex)
        case .signal(let n, let pc): o["signal"] = .int(Int64(n)); o["pc"] = .string(pc.hex)
        case .returned, .maxSteps: break
        }
        return .object(o)
    }

    /// Schema entries for the OS model and decoding options shared by emulate and its workflows.
    static func osSchema(modelDefault: Bool) -> [String: JSONValue] {
        [
            "model_library": Schema.boolean("Carry out skipped calls to known C library / Win32 functions instead of returning return_value: a heap (malloc, calloc, realloc, free, operator new/delete, HeapAlloc, LocalAlloc), mmap/VirtualAlloc, memcpy/memmove/memset/memcmp, strlen/strcpy/strcat/strcmp/strchr/strstr/strdup and wide variants, puts/putchar/write (captured in output).", default: modelDefault),
            "syscalls": Schema.enumeration("System-call layer for syscall/svc/int 0x80: none (CALLOTHER, skipped), linux or macos. Handles read (EOF), write (stdout/stderr captured), exit/exit_group (stop_reason exited), mmap/mmap2, munmap, mprotect, brk; others return -ENOSYS.", SyscallABI.allCases.map(\.rawValue)),
            "clobber_caller_saved": Schema.boolean("Skipped calls overwrite caller-saved registers (parameter and killed-by-call registers of the calling convention) with clobber_value.", default: true),
            "clobber_value": valueSchema,
            "decode_from_memory": Schema.boolean("Decode instructions from emulated memory, so self-modifying and unpacked code runs; decodes on written pages are dropped. false decodes from the image.", default: true),
            "files": Schema.array("Virtual file system contents (with model_library or syscalls): open/fopen/CreateFile see these files; files the program writes are returned in files.",
                                  items: Schema.object(["path": Schema.string("Guest path, e.g. /etc/passwd or C:\\key.txt."),
                                                        "text": Schema.string("Contents as UTF-8 text."),
                                                        "hex": Schema.string("Contents as hex bytes (instead of text).")], required: ["path"]), maxItems: 256),
            "host_files": Schema.array("Host files mapped into the virtual file system (opt-in: without this or host_root the program never reads host files).",
                                       items: Schema.object(["path": Schema.string("Guest path."), "host": Schema.string("Host path to read.")], required: ["path", "host"]), maxItems: 256),
            "host_root": Schema.string("Host directory that serves every absolute guest path (opt-in; '..' components are refused)."),
            "stdin": Schema.string("Bytes read from standard input (UTF-8 text)."),
            "windows_environment": Schema.boolean("For PE images with model_library: build a TEB/PEB with loader lists and synthetic DLLs with export tables, so PEB walks, GetModuleHandle and GetProcAddress work.", default: true),
            "dispatch_exceptions": Schema.boolean("Deliver faults (invalid memory, division by zero, int3, ud2) and raised exceptions to installed handlers: signal handlers with a ucontext; on Windows VEH, the x86 fs:[0] SEH chain or x64 __C_specific_handler scope tables, then the unhandled-exception filter.", default: true),
        ]
    }

    /// Apply the shared OS-model arguments to `o`.
    static func applyOS(_ args: ToolArguments, _ o: inout EmulatorOptions, modelDefault: Bool) throws(SeeError) {
        o.modelLibrary = args.bool("model_library", default: modelDefault)
        if let sc = args.optionalString("syscalls") {
            guard let v = SyscallABI(rawValue: sc) else { throw .invalidArgument(field: "syscalls", message: "none, linux or macos") }
            o.syscalls = v
        }
        o.clobberCallerSaved = args.bool("clobber_caller_saved", default: true)
        if args.raw["clobber_value"] != nil { o.clobberValue = try parseValue(args.raw["clobber_value"], field: "clobber_value") }
        o.decodeFromMemory = args.bool("decode_from_memory", default: true)
        if args.raw["files"] != nil {
            for f in try args.array("files") {
                guard let obj = f.objectValue, let path = obj["path"]?.stringValue, !path.isEmpty else {
                    throw .invalidArgument(field: "files", message: "each entry needs a path")
                }
                if let hex = obj["hex"]?.stringValue { o.files[path] = try parseHexBytes(hex, field: "files") }
                else { o.files[path] = Array((obj["text"]?.stringValue ?? "").utf8) }
            }
        }
        if args.raw["host_files"] != nil {
            for f in try args.array("host_files") {
                guard let obj = f.objectValue, let path = obj["path"]?.stringValue, let host = obj["host"]?.stringValue else {
                    throw .invalidArgument(field: "host_files", message: "each entry needs path and host")
                }
                o.hostFiles[path] = host
            }
        }
        o.hostRoot = args.optionalString("host_root")
        if let s = args.raw["stdin"]?.stringValue { o.stdin = Array(s.utf8) }
        o.windowsEnvironment = args.bool("windows_environment", default: true)
        o.dispatchExceptions = args.bool("dispatch_exceptions", default: true)
    }

    /// Extra result fields for the OS model.
    static func osJSON(_ r: EmulationResult) -> [String: JSONValue] {
        var out: [String: JSONValue] = [:]
        if !r.output.isEmpty {
            out["output"] = .string(String(decoding: r.output.prefix(65536), as: UTF8.self))
        }
        if !r.allocations.isEmpty {
            out["allocations"] = .array(r.allocations.prefix(256).map {
                ["address": .string($0.address.hex), "size": .int(Int64(bitPattern: $0.size)), "kind": .string($0.kind.rawValue),
                 "freed": .bool($0.freed), "source": .string($0.source)]
            })
        }
        if !r.syscalls.isEmpty { out["syscalls"] = .object(r.syscalls.mapValues { .int(Int64($0)) }) }
        if r.invalidatedInstructions > 0 { out["invalidated_instructions"] = .int(Int64(r.invalidatedInstructions)) }
        if r.selfOverwrites > 0 { out["self_overwrites"] = .int(Int64(r.selfOverwrites)) }
        if !r.files.isEmpty {
            out["files"] = .array(r.files.keys.sorted().prefix(64).map { path in
                let b = r.files[path] ?? []
                var f: [String: JSONValue] = ["path": .string(path), "size": .int(Int64(b.count))]
                if let s = String(bytes: b.prefix(65536), encoding: .utf8) { f["text"] = .string(s) }
                else { f["hex"] = .string(b.prefix(4096).map { String(format: "%02x", $0) }.joined()) }
                return .object(f)
            })
        }
        if !r.threads.isEmpty {
            out["threads"] = .array(r.threads.map {
                ["id": .int(Int64($0.id)), "start": .string($0.start.hex), "argument": .string($0.argument.hex),
                 "state": .string("\($0.state)"), "result": $0.result.map { .string($0.hex) } ?? .null]
            })
        }
        if !r.exceptions.isEmpty {
            out["exceptions"] = .array(r.exceptions.prefix(256).map {
                ["step": .int(Int64($0.step)), "pc": .string($0.pc.hex), "code": .string($0.code.hex), "signal": .bool($0.signal),
                 "handled_by": $0.handledBy.map { .string($0) } ?? .null, "handler": $0.handler.map { .string($0.hex) } ?? .null]
            })
        }
        if !r.loadedModules.isEmpty { out["loaded_modules"] = .array(r.loadedModules.map { .string($0) }) }
        return out
    }

    static let valueSchema = Schema.string("Integer: JSON number, decimal string, negative decimal (two's complement) or 0x-prefixed hex string.")

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "emulate", title: "Emulate",
            description: """
            Execute code from an address with the p-code emulator and report the resulting state. Nothing in the program database changes; each call starts from a fresh state (image bytes, empty registers, a 1 MiB stack, a sentinel return address so returning from the start function stops with stop_reason.code="returned").
            Use it to compute what a function returns for given inputs, decode strings/keys produced at run time, or follow a code path. Set inputs with `arguments` (placed per the calling convention read from the language's compiler spec: parameter registers first, e.g. x0–x7 / rdi,rsi,rdx,rcx,r8,r9 / a0–a3 / r3–r10 / R12–R15, then stack slots; x86-32 cdecl uses the stack; `calling_convention` picks another prototype such as win64, see list_calling_conventions), `registers` (any register by name), and `memory` (bytes at addresses; unmapped addresses become mapped). Pointer arguments must point at memory you wrote or at the image.
            Calls: `call_policy` skip_imports (default; imported functions are not executed and return `return_value`), skip_all, or step_into; `call_hooks` override single targets. Skipped calls clobber caller-saved registers. `model_library` carries out known libc/Win32 calls (heap, mmap/VirtualAlloc, mem*/str*) instead; `syscalls` handles Linux/macOS system calls. Instructions are decoded from emulated memory, so self-modifying and unpacked code runs (`stop_on_written_code` stops at the jump into it). stop_reason codes: returned, max_steps, stop_address, invalid_memory, invalid_instruction, unimplemented, callother, division_by_zero, noreturn_call (a skipped call to exit/abort/err/__stack_chk_fail or a function analysed as non-returning), exited (exit system call), executed_written_memory.
            Output lists changed registers (top-level names, before/after hex; include_subregisters adds w0/eax/al-style names), written memory ranges (bytes reported up to max_memory_bytes), call events, and requested registers/memory. With include_trace=true a page of executed instructions (with register writes) is returned; pass next_cursor with otherwise identical arguments to get the next page (the run is deterministic and is repeated).
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "address": Schema.string("Start address (hex) or function name."),
                "arguments": Schema.array("Integer arguments in ABI order.", items: valueSchema, maxItems: 16),
                "calling_convention": Schema.string("Calling convention for arguments, return value and return address: a prototype of the binary's compiler spec (e.g. __cdecl, __stdcall, __fastcall, MSABI), compiler:prototype, another compiler spec id (its default prototype), or win64 / sysv / cdecl / stdcall / fastcall. Default: the compiler spec's default prototype. list_calling_conventions lists them."),
                "registers": ["type": "object", "description": "Initial register values by name (case-insensitive), e.g. {\"x0\": \"0x10\", \"sp\": \"0x7ff000000000\"}. Values wider than 8 bytes: hex string of little-endian bytes prefixed with 'bytes:'.",
                              "additionalProperties": valueSchema],
                "memory": Schema.array("Bytes to place in memory before running.", items: Schema.object([
                    "address": Schema.string("Address (hex) or symbol."),
                    "hex": Schema.string("Bytes as hex, e.g. \"48656c6c6f00\"."),
                    "text": Schema.string("UTF-8 text to write instead of hex (a NUL terminator is appended).")
                ], required: ["address"]), maxItems: 256),
                "max_steps": Schema.integer("Maximum instructions to execute.", min: 1, max: 50_000_000, default: 100_000),
                "stop_at": Schema.array("Stop before executing any of these addresses/names (not checked at the start address).", items: Schema.string("Address or name."), maxItems: 256),
                "call_policy": Schema.enumeration("How calls without a hook are handled.", CallPolicy.allCases.map(\.rawValue)),
                "return_value": valueSchema,
                "call_hooks": Schema.array("Per-target call overrides.", items: Schema.object([
                    "address": Schema.string("Call target address or name (function, import stub, or import name)."),
                    "action": Schema.enumeration("skip: do not execute, return return_value; step_into: execute.", ["skip", "step_into"]),
                    "return_value": valueSchema
                ], required: ["address", "action"]), maxItems: 256),
                "callother": Schema.enumeration("User-defined p-code ops (PAC, system instructions, …): skip (default; output = first operand or 0) or stop.", UnsupportedPolicy.allCases.map(\.rawValue)),
                "unimplemented": Schema.enumeration("Instructions without p-code semantics: stop (default) or skip as no-ops.", UnsupportedPolicy.allCases.map(\.rawValue)),
                "lenient_memory": Schema.boolean("Treat unmapped memory as zero-filled instead of stopping with invalid_memory.", default: false),
                "include_subregisters": Schema.boolean("List changed sub-registers (w0, eax, al, …) in changed_registers too, after the top-level ones.", default: false),
                "read_registers": Schema.array("Registers whose final values to report even if unchanged.", items: Schema.string("Register name."), maxItems: 64),
                "read_memory": Schema.array("Memory to read after the run.", items: Schema.object([
                    "address": Schema.string("Address (hex) or symbol."), "size": Schema.integer("Bytes (max 65536).", min: 1, max: 65536)
                ], required: ["address", "size"]), maxItems: 32),
                "max_memory_bytes": Schema.integer("Budget of written-memory bytes to include.", min: 0, max: 1 << 20, default: 4096),
                "include_trace": Schema.boolean("Return a page of the instruction trace.", default: false),
                "limit": Schema.integer("Trace entries per page.", min: 1, max: 2000, default: 200),
                "cursor": Schema.cursor,
                "stop_on_written_code": Schema.boolean("Stop before executing bytes written during the run (stop_reason executed_written_memory: the jump to unpacked code).", default: false),
            ].merging(osSchema(modelDefault: false)) { a, _ in a }, required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let start = try args.address(in: s)
            let p = s.program
            func resolve(_ text: String, field: String) throws(SeeError) -> Address {
                if let a = p.resolve(text) { return a }
                // Import names: map to their stub.
                if let imp = s.image.imports.first(where: { $0.site == .stub && ($0.name == text || $0.name == "_" + text) }) { return imp.address }
                throw .invalidArgument(field: field, message: "'\(text)' is neither an address nor a known symbol")
            }

            var o = EmulatorOptions()
            o.maxSteps = try args.int("max_steps", default: 100_000, min: 1, max: 50_000_000)
            for t in args.raw["stop_at"]?.arrayValue ?? [] {
                guard let str = t.stringValue else { throw .invalidArgument(field: "stop_at", message: "expected strings") }
                o.stopAddresses.insert(try resolve(str, field: "stop_at"))
            }
            if let cp = args.optionalString("call_policy") {
                guard let v = CallPolicy(rawValue: cp) else { throw .invalidArgument(field: "call_policy", message: "one of \(CallPolicy.allCases.map(\.rawValue))") }
                o.callPolicy = v
            }
            if args.raw["return_value"] != nil { o.defaultReturnValue = try parseValue(args.raw["return_value"], field: "return_value") }
            for h in args.raw["call_hooks"]?.arrayValue ?? [] {
                guard let at = h["address"]?.stringValue, let action = h["action"]?.stringValue else {
                    throw .invalidArgument(field: "call_hooks", message: "each hook needs address and action")
                }
                let a = try resolve(at, field: "call_hooks")
                switch action {
                case "skip": o.callHooks[a] = .skip(returnValue: h["return_value"] == nil ? nil : try parseValue(h["return_value"], field: "call_hooks.return_value"))
                case "step_into": o.callHooks[a] = .stepInto
                default: throw .invalidArgument(field: "call_hooks.action", message: "skip or step_into")
                }
            }
            if let c = args.optionalString("callother") {
                guard let v = UnsupportedPolicy(rawValue: c) else { throw .invalidArgument(field: "callother", message: "skip or stop") }
                o.callOther = v
            }
            if let c = args.optionalString("unimplemented") {
                guard let v = UnsupportedPolicy(rawValue: c) else { throw .invalidArgument(field: "unimplemented", message: "skip or stop") }
                o.unimplementedInstructions = v
            }
            o.lenientMemory = args.bool("lenient_memory", default: false)
            try applyOS(args, &o, modelDefault: false)
            o.stopOnWrittenCode = args.bool("stop_on_written_code", default: false)
            o.callingConvention = args.optionalString("calling_convention")
            o.includeSubRegisters = args.bool("include_subregisters", default: false)
            o.readRegisters = (args.raw["read_registers"]?.arrayValue ?? []).compactMap(\.stringValue)
            for r in args.raw["read_memory"]?.arrayValue ?? [] {
                guard let at = r["address"]?.stringValue, let n = r["size"]?.intValue, n > 0, n <= 65536 else {
                    throw .invalidArgument(field: "read_memory", message: "each entry needs address and size (1–65536)")
                }
                o.readMemory.append((try resolve(at, field: "read_memory"), n))
            }
            o.maxMemoryReportBytes = try args.int("max_memory_bytes", default: 4096, min: 0, max: 1 << 20)
            let includeTrace = args.bool("include_trace", default: false)
            let page = try args.page(defaultLimit: 200, maxLimit: 2000)
            if includeTrace { o.traceRange = page.offset..<(page.offset + page.limit) }

            let arguments = try (args.raw["arguments"]?.arrayValue ?? []).map { v throws(SeeError) in try parseValue(v, field: "arguments") }
            var regValues: [(String, JSONValue)] = []
            if let regs = args.raw["registers"] {
                guard case .object(let m) = regs else { throw .invalidArgument(field: "registers", message: "expected an object of name → value") }
                regValues = m.sorted { $0.key < $1.key }
            }
            var writes: [(Address, [UInt8])] = []
            for m in args.raw["memory"]?.arrayValue ?? [] {
                guard let at = m["address"]?.stringValue else { throw .invalidArgument(field: "memory", message: "each entry needs an address") }
                let a = try resolve(at, field: "memory")
                if let h = m["hex"]?.stringValue { writes.append((a, try parseHexBytes(h, field: "memory.hex"))) }
                else if let t = m["text"]?.stringValue { writes.append((a, Array(t.utf8) + [0])) }
                else { throw .invalidArgument(field: "memory", message: "each entry needs hex or text") }
            }

            let r = try Emulator.run(program: p, start: start, options: o) { emu throws(SeeError) in
                for (name, v) in regValues {
                    if let str = v.stringValue, str.hasPrefix("bytes:") {
                        try emu.setRegister(name, bytes: try parseHexBytes(String(str.dropFirst(6)), field: "registers.\(name)"))
                    } else {
                        try emu.setRegister(name, try parseValue(v, field: "registers.\(name)"))
                    }
                }
                for (a, b) in writes { emu.writeMemory(a, b) }
                emu.arguments = arguments
            }

            func reg(_ v: RegisterValue) -> JSONValue { .string(v.hex) }
            var out: [String: JSONValue] = [
                "start": .string(r.start.hex),
                "stop_reason": json(r.stop),
                "steps": .int(Int64(r.steps)),
                "pcode_ops": .int(Int64(r.pcodeOps)),
                "final_pc": .string(r.finalPC.hex),
                "final_location": r.stop == .returned ? .string("returned (sentinel \(r.sentinel.hex))") : .string(p.label(for: r.finalPC)),
                "return_value": r.returnValue.map { ["register": .string($0.name), "value": .string($0.hex)] } ?? .null,
                "changed_registers": .array(r.changedRegisters.map { ["name": .string($0.name), "before": reg($0.before), "after": reg($0.after)] }),
                "memory_writes": .array(r.memoryWrites.map {
                    ["address": .string($0.address.hex), "size": .int(Int64($0.size)), "region": .string($0.region.rawValue),
                     "hex": .string(hex($0.bytes)), "truncated": .bool($0.bytes.count < $0.size)]
                }),
                "memory_write_bytes": .int(Int64(r.memoryWriteBytes)),
                "calls": .array(r.calls.map {
                    ["step": .int(Int64($0.step)), "site": .string($0.site.hex), "target": .string($0.target.hex),
                     "name": $0.name.map { .string($0) } ?? .null, "skipped": .bool($0.skipped),
                     "return_value": $0.returnValue.map { .string($0.hex) } ?? .null, "tail_call": .bool($0.tailCall), "modeled": .bool($0.modeled)]
                }),
                "call_count": .int(Int64(r.callCount)),
                "calling_convention": r.callingConvention.map { .string($0) } ?? .null,
                "skipped_ops": .object(r.skipped.mapValues { .int(Int64($0)) }),
                "elapsed_ms": .double((r.elapsed * 100_000).rounded() / 100),
            ]
            out.merge(osJSON(r)) { a, _ in a }
            if !r.requestedRegisters.isEmpty { out["registers"] = .object(Dictionary(r.requestedRegisters.map { ($0.name, reg($0)) }, uniquingKeysWith: { a, _ in a })) }
            if !r.memoryReads.isEmpty {
                out["memory_reads"] = .array(r.memoryReads.map { ["address": .string($0.address.hex), "hex": $0.bytes.map { .string(hex($0)) } ?? .null,
                                                                  "error": $0.bytes == nil ? "unmapped" : .null] })
            }
            var next: String?
            if includeTrace {
                let ret = r.trace.count
                next = page.offset + ret < r.steps ? String(page.offset + ret) : nil
                out["trace"] = [
                    "entries": .array(r.trace.map { e in
                        ["step": .int(Int64(e.step)), "address": .string(e.address.hex), "instruction": .string(e.text),
                         "writes": .object(Dictionary(e.writes.map { ($0.register, JSONValue.string($0.value)) }, uniquingKeysWith: { _, b in b }))]
                    }),
                    "total": .int(Int64(r.steps)), "offset": .int(Int64(page.offset)), "returned": .int(Int64(ret)),
                    "next_cursor": next.map { .string($0) } ?? .null
                ]
            }
            let rv = r.returnValue.map { " \($0.name)=\($0.hex)" } ?? ""
            return ToolOutput(.object(out), summary: "\(r.stop.code) after \(r.steps) steps\(rv)", nextCursor: next)
        },
        ToolSpec(
            name: "list_calling_conventions", title: "List Calling Conventions",
            description: """
            List the calling conventions `emulate` can use for a binary: the prototypes of its compiler spec (default first) and the default prototype of each other compiler spec of its language, with their integer parameter registers, first stack-parameter offset, return registers and return-address location. Pass a `name` to emulate's calling_convention.
            """,
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let lang = s.image.languageID
            let comp = CallingConventions.split(languageID: lang)?.1 ?? ""
            let list = CallingConventions.available(languageID: lang)
            let items: [JSONValue] = list.map { c in
                var o: [String: JSONValue] = [
                    "name": .string(c.qualifiedName(relativeTo: comp)),
                    "compiler": .string(c.compiler), "spec": .string(c.spec), "default": .bool(c.isDefault && c.compiler == comp),
                    "input_registers": .array(c.inputRegisters.map { .string($0.name) }),
                    "output_registers": .array(c.outputRegisters.map { .string($0.name) }),
                    "stack_offset": c.stackOffset.map { .int($0) } ?? .null,
                    "stack_align": .int(Int64(c.stackAlign)), "stack_shift": .int(c.stackShift),
                    "stack_pointer": .string(c.stackPointer), "stack_grows_down": .bool(c.stackGrowsDown),
                ]
                if !c.aliases.isEmpty { o["aliases"] = .array(c.aliases.map { .string($0) }) }
                switch c.returnAddress {
                case .register(let r)?: o["return_address"] = .string(r)
                case .stack(let off, let size)?: o["return_address"] = .string("stack[\(off)]:\(size)")
                case nil: o["return_address"] = .null
                }
                return .object(o)
            }
            return ToolOutput(.object(["language": .string(lang), "conventions": .array(items)]),
                              summary: "\(list.count) calling conventions for \(lang)")
        },
    ]
}
