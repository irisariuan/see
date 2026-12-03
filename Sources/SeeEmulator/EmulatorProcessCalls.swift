import SeeCore
import SeeLoaders

/// Control transfers a modelled call asks for once the call itself has completed (its return
/// value set and its stack popped): thread switches, longjmp, raised signals and exceptions.
enum PendingAction {
    case yield
    case setJump(UInt64)
    case join(id: UInt64, resultPointer: UInt64)
    case exitThread(UInt64)
    case longjmp(buffer: UInt64, value: UInt64)
    case raiseSignal(Int)
    case raiseException(code: UInt64, parameters: [UInt64])
}

extension Emulator {
    /// Names whose `isNoReturn` stop is lifted because the process model carries them out.
    func modelHandlesNoReturn(_ target: Address) -> Bool {
        guard options.modelLibrary, let p = process, let raw = importName(target) ?? program.name(at: target) else { return false }
        let name = Self.baseName(raw).name
        switch name {
        case "longjmp", "longjmp_chk", "siglongjmp":
            return p.jumpBuffers[argument(0)] != nil
        case "pthread_exit", "ExitThread", "endthreadex", "endthread", "thrd_exit":
            return p.current != 0
        default: return false
        }
    }

    /// Files, threads, TLS, dynamic loading, setjmp/longjmp and signals. nil: not modelled here.
    func processCall(_ name: String) -> UInt64? {
        guard let p = process else { return nil }
        let a = { (i: Int) in self.argument(i) }
        let fail = UInt64(bitPattern: -1) & sizeMaskValue
        func errno(_ v: Int) -> UInt64 { v >= 0 ? UInt64(v) : fail }
        switch name {
        // POSIX files
        case "open", "open64", "openat", "openat64", "creat", "creat64":
            let off = name.hasPrefix("openat") ? 1 : 0
            let path = pathString(a(off))
            if name.hasPrefix("creat") { return errno(vfsOpen(path, write: true, create: true, truncate: true, append: false)) }
            return errno(vfsOpenFlags(path, a(off + 1)))
        case "close": return vfsClose(Int(signed(a(0)))) ? 0 : fail
        case "read":
            guard let b = vfsRead(Int(signed(a(0))), Int(min(a(2), 1 << 26))) else { return fail }
            writeBlock(a(1), b)
            return UInt64(b.count)
        case "lseek", "lseek64": return vfsSeek(Int(signed(a(0))), signed(a(1)), a(2)).map { UInt64($0) } ?? fail
        case "unlink", "remove":
            return p.files.removeValue(forKey: pathString(a(0))) != nil ? 0 : fail
        case "access", "faccessat":
            return vfsLookup(pathString(a(name == "faccessat" ? 1 : 0))) != nil ? 0 : fail
        // stdio
        case "fopen", "fopen64":
            return streamOpen(pathString(a(0)), mode: pathString(a(1)))
        case "fclose":
            guard let fd = streamFD(a(0)) else { return fail }
            _ = vfsClose(fd)
            p.streams.removeValue(forKey: a(0))
            heap?.free(a(0))
            return 0
        case "fread":
            guard let fd = streamFD(a(3)) else { return 0 }
            let size = a(1), n = a(2)
            guard size > 0, let b = vfsRead(fd, Int(min(size &* n, 1 << 26))) else { return 0 }
            if UInt64(b.count) < size &* n { p.eof.insert(fd) }
            writeBlock(a(0), b)
            return UInt64(b.count) / size
        case "fwrite":
            guard let fd = streamFD(a(3)), a(1) > 0, let b = readBlock(a(0), a(1) &* a(2)) else { return 0 }
            return UInt64(vfsWrite(fd, b) ?? 0) / a(1)
        case "fgets":
            guard let fd = streamFD(a(2)), a(1) > 1 else { return 0 }
            var line: [UInt8] = []
            while line.count < Int(a(1)) - 1, let c = vfsRead(fd, 1), let ch = c.first {
                line.append(ch)
                if ch == 10 { break }
            }
            if line.isEmpty { p.eof.insert(fd); return 0 }
            writeBlock(a(0), line + [0])
            return a(0)
        case "fgetc", "getc":
            guard let fd = streamFD(a(0)), let c = vfsRead(fd, 1), let ch = c.first else {
                if let fd = streamFD(a(0)) { p.eof.insert(fd) }
                return fail
            }
            return UInt64(ch)
        case "fputs":
            guard let fd = streamFD(a(1)) else { return fail }
            return vfsWrite(fd, readCString(a(0)) ?? []) != nil ? 1 : fail
        case "fputc", "putc":
            guard let fd = streamFD(a(1)) else { return fail }
            return vfsWrite(fd, [UInt8(truncatingIfNeeded: a(0))]) != nil ? a(0) & 0xff : fail
        case "fseek", "fseeko":
            guard let fd = streamFD(a(0)) else { return fail }
            return vfsSeek(fd, signed(a(1)), a(2)) != nil ? 0 : fail
        case "ftell", "ftello":
            guard let fd = streamFD(a(0)) else { return fail }
            return vfsSeek(fd, 0, 1).map { UInt64($0) } ?? fail
        case "rewind":
            if let fd = streamFD(a(0)) { _ = vfsSeek(fd, 0, 0) }
            return 0
        case "feof": return streamFD(a(0)).map { p.eof.contains($0) ? 1 : 0 } ?? 0
        case "fflush": return 0
        case "fileno": return streamFD(a(0)).map { UInt64($0) } ?? fail
        // Threads
        case "pthread_create":
            guard let id = createThread(start: a(2), arg: a(3)) else { return 11 }   // EAGAIN
            if a(0) != 0 { writePointer(a(0), id) }
            return 0
        case "thrd_create":
            guard let id = createThread(start: a(1), arg: a(2)) else { return 2 }
            if a(0) != 0 { writePointer(a(0), id) }
            return 0
        case "pthread_join", "thrd_join":
            pendingAction = .join(id: a(0), resultPointer: a(1))
            return 0
        case "pthread_self", "thrd_current", "gettid": return p.thread.id
        case "pthread_detach", "thrd_detach", "pthread_attr_init", "pthread_attr_destroy", "pthread_attr_setstacksize",
             "pthread_mutex_init", "pthread_mutex_lock", "pthread_mutex_unlock", "pthread_mutex_destroy", "pthread_mutex_trylock",
             "pthread_cond_init", "pthread_cond_signal", "pthread_cond_broadcast", "pthread_cond_destroy", "pthread_once_unused":
            return 0
        case "pthread_exit", "thrd_exit":
            pendingAction = .exitThread(a(0))
            return 0
        case "sched_yield", "pthread_yield", "thrd_yield", "usleep", "nanosleep", "sleep":
            pendingAction = .yield
            return 0
        // TLS keys
        case "pthread_key_create":
            let k = p.nextKey
            p.nextKey += 1
            writeBlock(a(0), (0..<4).map { UInt8(truncatingIfNeeded: k >> UInt64(8 * $0)) })
            return 0
        case "pthread_key_delete": return 0
        case "pthread_getspecific": return p.thread.tls[a(0)] ?? 0
        case "pthread_setspecific": p.thread.tls[a(0)] = a(1); return 0
        // Dynamic loading
        case "dlopen":
            if a(0) == 0 { return 1 }                               // the main program
            let lib = pathString(a(0))
            return libraryHandle(lib)
        case "dlsym":
            let sym = pathString(a(1))
            if let local = program.resolve(sym) ?? program.resolve("_" + sym), image.isExecutable(local) { return local }
            return stub(for: sym)
        case "dlclose": return 0
        case "dlerror": return 0
        // setjmp / longjmp
        case "setjmp", "_setjmp", "sigsetjmp", "__sigsetjmp":
            pendingAction = .setJump(a(0))
            return 0
        case "longjmp", "longjmp_chk", "siglongjmp":
            pendingAction = .longjmp(buffer: a(0), value: a(1))
            return 0
        // Signals
        case "signal", "bsd_signal", "sysv_signal":
            let old = p.signalHandlers[Int(a(0))] ?? 0
            p.signalHandlers[Int(a(0))] = a(1)
            return old
        case "sigaction":
            let sig = Int(a(0))
            if a(2) != 0 { writePointer(a(2), p.signalHandlers[sig] ?? 0) }
            if a(1) != 0, let h = mem.read(a(1), pointerSize) { p.signalHandlers[sig] = UInt64(truncatingIfNeeded: h) }
            return 0
        case "raise":
            pendingAction = .raiseSignal(Int(a(0)))
            return 0
        case "kill":
            if a(0) == 1000 || a(0) == 0 { pendingAction = .raiseSignal(Int(a(1))) }
            return 0
        case "getpid": return 1000
        case "getppid": return 1
        case "alarm", "sigemptyset", "sigaddset", "sigfillset", "sigprocmask", "pthread_sigmask", "siginterrupt": return 0
        default: return nil
        }
    }

    var sizeMaskValue: UInt64 { argumentSize >= 8 ? .max : (UInt64(1) << UInt64(8 * argumentSize)) - 1 }

    /// A handle for a library loaded at run time (dlopen / LoadLibrary): its symbols resolve to stubs.
    func libraryHandle(_ name: String) -> UInt64 {
        guard let p = process else { return 0 }
        if let h = p.handles.first(where: { $0.value == name })?.key { return h }
        let h = 0x1000 + UInt64(p.handles.count + 1) * 0x10
        p.handles[h] = name
        p.loaded.append(name)
        return h
    }

    /// Carry out a pending control transfer after a modelled call returned to `pc`.
    func performPending(_ action: PendingAction, at pc: Address) -> Result<Address, StopReason> {
        guard let p = process else { return .success(pc) }
        switch action {
        case .yield:
            guard let n = nextRunnable(includingCurrent: false) else { return .success(pc) }
            return .success(switchThread(to: n, resumeAt: pc))
        case .setJump(let buf):
            setJump(buf, resumeAt: pc)            // registers as the call returns 0
            return .success(pc)
        case .join(let id, let ptr):
            return joinThread(id, resultPointer: ptr, resumeAt: pc)
        case .exitThread(let v):
            return finishThread(result: v, at: pc)
        case .longjmp(let buf, let v):
            guard let (r, at) = p.jumpBuffers[buf] else { return .failure(.noReturnCall(pc: pc, target: 0, name: "longjmp")) }
            regs.restore(r)
            setReturn(v == 0 ? 1 : v)
            return .success(at)
        case .raiseSignal(let sig):
            return deliverSignal(sig, faultPC: pc, resumePC: pc, faultAddress: 0, saved: regs.snapshot(), synchronous: true)
        case .raiseException(let code, let params):
            return deliverException(code: code, parameters: params, faultPC: pc, resumePC: pc, saved: regs.snapshot())
        }
    }

    // MARK: Signals

    static func signalNumber(for r: StopReason) -> Int? {
        switch r {
        case .invalidMemory: 11            // SIGSEGV
        case .divisionByZero: 8            // SIGFPE
        case .exception(0x8000_0003, _), .exception(0x8000_0004, _): 5   // SIGTRAP
        case .exception(0xC000_001D, _): 4 // SIGILL
        default: nil
        }
    }

    /// Call the program's handler for `sig` with (sig, siginfo*, ucontext*). On return the
    /// general registers and pc come back from the ucontext (Linux x86-64 / AArch64 layout),
    /// so a handler that edits the context redirects execution.
    func deliverSignal(_ sig: Int, faultPC: Address, resumePC: Address, faultAddress: UInt64, saved: [UInt8],
                       synchronous: Bool) -> Result<Address, StopReason> {
        guard let p = process else { return .failure(.signal(number: sig, pc: faultPC)) }
        let handler = p.signalHandlers[sig] ?? 0
        p.events.append(ExceptionEvent(step: currentStep, pc: faultPC, code: UInt64(sig), signal: true,
                                       handledBy: handler > 1 ? "signal" : nil, handler: handler > 1 ? handler : nil))
        if handler == 1 { return .success(resumePC) }                 // SIG_IGN
        guard handler > 1 else {
            // Default action: ignore SIGCHLD/SIGURG/SIGWINCH, else terminate.
            if [17, 20, 23, 28].contains(sig) && synchronous { return .success(resumePC) }
            return .failure(.signal(number: sig, pc: faultPC))
        }
        regs.restore(saved)
        let base = (spValue() &- 0x1000) & ~UInt64(0xF)
        let info = base, uc = base + 0x100
        writeBlock(info, [UInt8](repeating: 0, count: 0x100 + 0x400))
        _ = mem.write(info, 4, UInt128(sig))
        writePointer(info + 16, faultAddress)
        writeUContext(uc, pc: resumePC)
        p.dispatch = Dispatch(code: UInt64(sig), faultPC: faultPC, resumePC: resumePC, saved: saved, context: uc, stage: .signal,
                              event: p.events.count - 1)
        return .success(enterFunction(handler, args: [UInt64(sig), info, uc], returnTo: handlerSentinel, callerSP: base))
    }

    /// Linux ucontext general registers: x86-64 gregs at 0x28 (R8…R15, RDI, RSI, RBP, RBX,
    /// RDX, RAX, RCX, RSP, RIP), AArch64 regs at 0xB8, sp 0x1B0, pc 0x1B8.
    private var ucontextLayout: (names: [String], base: UInt64, pcOffset: UInt64)? {
        if table.byName["rip"] != nil {
            return (["R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15", "RDI", "RSI", "RBP", "RBX", "RDX", "RAX", "RCX", "RSP"], 0x28, 0x28 + 16 * 8)
        }
        if table.byName["x30"] != nil { return ((0...30).map { "x\($0)" } + ["sp"], 0xB8, 0x1B8) }
        return nil
    }

    private func writeUContext(_ uc: UInt64, pc: Address) {
        guard let l = ucontextLayout else { return }
        for (i, n) in l.names.enumerated() {
            if let v = try? register(n) { writePointer(uc + l.base + UInt64(8 * i), v.uint64) }
        }
        writePointer(uc + l.pcOffset, pc)
    }

    /// Registers and pc after a signal handler returns.
    func readUContext(_ uc: UInt64, saved: [UInt8], defaultPC: Address) -> Address {
        regs.restore(saved)
        guard let l = ucontextLayout else { return defaultPC }
        for (i, n) in l.names.enumerated() {
            if let v = mem.read(uc + l.base + UInt64(8 * i), 8) { try? setRegister(n, UInt64(truncatingIfNeeded: v)) }
        }
        return mem.read(uc + l.pcOffset, 8).map { UInt64(truncatingIfNeeded: $0) } ?? defaultPC
    }
}
