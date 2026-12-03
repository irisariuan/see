import SeeCore
import SeeLoaders
import Foundation

/// A thread of the emulated process. Threads are scheduled cooperatively: one runs until it
/// blocks (join / wait), yields (sleep, sched_yield, SwitchToThread) or finishes.
final class EmuThread {
    let id: UInt64
    let start: Address
    let argument: UInt64
    var regs: [UInt8] = []
    var pc: Address = 0
    var state: ThreadInfo.State = .runnable
    /// Thread this one waits for, and where to store that thread's result (pthread_join).
    var joining: UInt64?
    var joinResult: UInt64 = 0
    var result: UInt64?
    var tls: [UInt64: UInt64] = [:]
    /// Thread control block / TEB (the thread-pointer register's value).
    var tcb: UInt64 = 0
    init(id: UInt64, start: Address, argument: UInt64) {
        self.id = id
        self.start = start
        self.argument = argument
    }
}

/// An open file of the virtual file system.
struct OpenFile {
    var path: String
    var pos: Int
    var append: Bool
    var write: Bool
}

/// State of the modelled process beyond the heap: files, threads, TLS, dynamically loaded
/// modules, signal / exception handlers and setjmp buffers.
final class EmuProcess {
    // Files
    var files: [String: [UInt8]] = [:]
    var written: Set<String> = []
    var fds: [Int: OpenFile] = [:]
    var nextFD = 3
    var stdinPos = 0
    /// FILE* objects (a block of heap memory each) → descriptor.
    var streams: [UInt64: Int] = [:]
    var eof: Set<Int> = []
    // Threads
    var threads: [EmuThread] = []
    var current = 0
    var nextKey: UInt64 = 1
    // Dynamic loading: synthetic function addresses (dlsym / GetProcAddress stubs) and modules.
    var stubNext: UInt64 = 0
    var stubEnd: UInt64 = 0
    var stubByName: [String: UInt64] = [:]
    var loaded: [String] = []
    var handles: [UInt64: String] = [:]
    // Signals and exceptions
    var signalHandlers: [Int: UInt64] = [:]
    var vectored: [UInt64] = []
    var unhandledFilter: UInt64 = 0
    var events: [ExceptionEvent] = []
    var dispatch: Dispatch?
    // setjmp buffers: address → (registers, resume pc)
    var jumpBuffers: [UInt64: ([UInt8], Address)] = [:]
    // Windows
    var lastError: UInt64 = 0
    var ticks: UInt64 = 0x1000
    var windows: WindowsEnvironment?

    var thread: EmuThread { threads[current] }
}

/// An exception or signal being delivered: handlers are called one at a time with a return
/// address the run loop recognises (`Emulator.handlerSentinel`).
struct Dispatch {
    enum Stage {
        case vectored(Int)
        case sehFrame(UInt64)          // x86 EXCEPTION_REGISTRATION record being tried
        case scopeFilter(Int)          // x64 __except handler candidate being tried
        case unhandledFilter
        case signal
    }
    var code: UInt64
    var faultPC: Address
    /// Where execution continues when the handler returns without changing the context.
    var resumePC: Address
    /// Registers at the fault (before the faulting instruction).
    var saved: [UInt8]
    var record: UInt64 = 0
    var context: UInt64 = 0
    var pointers: UInt64 = 0
    var stage: Stage
    var event: Int
    /// The stop to report if no handler takes it.
    var original: StopReason = .returned
    /// x64 scope-table handlers still to try.
    var candidates: [ScopeCandidate] = []
    var triedFilter = false
}

extension Emulator {
    var threadSentinel: Address { sentinel &+ 0x40 }
    var handlerSentinel: Address { sentinel &+ 0x80 }

    /// Set up the process model (with the heap) the first time it is needed.
    func setUpProcess() {
        guard process == nil, heap != nil else { return }
        let p = EmuProcess()
        p.files = options.files
        let main = EmuThread(id: 1, start: 0, argument: 0)
        p.threads = [main]
        process = p
        if let h = heap, let base = h.mmap(0x10000, hint: 0, source: "stubs", hidden: true) {
            p.stubNext = base
            p.stubEnd = base + 0x10000
        }
        setUpThreadPointer(main)
        if image.format == .pe, options.windowsEnvironment, options.modelLibrary { setUpWindows() }
    }

    // MARK: Synthetic functions

    /// A stub address that calls to are carried out as `name` (dlsym, GetProcAddress).
    func stub(for name: String) -> UInt64 {
        guard let p = process else { return 0 }
        if let a = p.stubByName[name] { return a }
        guard p.stubNext + 16 <= p.stubEnd else { return 0 }
        let a = p.stubNext
        p.stubNext += 16
        p.stubByName[name] = a
        syntheticFunctions[a] = name
        writeBlock(a, [0xC3] + [UInt8](repeating: 0xCC, count: 15))
        return a
    }

    // MARK: Calling into the program

    /// Make the registers look like a call to `target` from a caller whose stack pointer is
    /// `callerSP`: arguments per the calling convention, `returnTo` as the return address.
    /// Returns the address to continue at (the target).
    func enterFunction(_ target: Address, args: [UInt64], returnTo: Address, callerSP: UInt64) -> Address {
        let s = (callerSP &- 0x200) & ~UInt64(0xF)
        let entry = spAdjusted(s, pop: -Int64(stackShift))
        setSP(entry)
        let ra = UInt128(returnTo / UInt64(codeWordSize))
        if let slot = raStack {
            _ = mem.write(stackByte(entry &+ UInt64(bitPattern: slot.offset)), slot.size, ra)
        } else if let r = returnAddress {
            regs.store(r.offset, r.size, ra)
        }
        var nextReg = 0
        var stackIndex: Int64 = 0
        for v in args {
            let rest = Array(argRegs[min(nextReg, argRegs.count)...])
            let pieces = Self.pieces(rest, covering: argumentSize)
            if !pieces.isEmpty, pieces.reduce(0, { $0 + $1.size }) >= argumentSize {
                storeJoined(pieces, v)
                nextReg += pieces.count
            } else if let st = stackArgs {
                nextReg = argRegs.count
                let slot = Int64((argumentSize + st.align - 1) / st.align * st.align)
                _ = mem.write(stackByte(entry &+ UInt64(bitPattern: st.offset + stackIndex * slot)), argumentSize, UInt128(v))
                stackIndex += 1
            }
        }
        return target
    }

    // MARK: Threads and TLS

    /// The thread-pointer register of this target and OS, if any.
    private var threadPointerRegister: String? {
        let windows = image.format == .pe
        if table.byName["fs_offset"] != nil {
            if pointerSize == 8 { return windows ? "GS_OFFSET" : (image.format == .machO ? "GS_OFFSET" : "FS_OFFSET") }
            return windows ? "FS_OFFSET" : "GS_OFFSET"
        }
        if table.byName["tpidr_el0"] != nil { return image.format == .machO ? "tpidrro_el0" : "tpidr_el0" }
        if table.byName["tpidruro"] != nil { return "tpidruro" }
        return nil
    }

    /// Give `t` a thread control block and point the thread register at it (unless the
    /// program set the register itself). x86-64 Linux: fs:[0] is the block's own address and
    /// fs:[0x28] a stack-protector canary.
    func setUpThreadPointer(_ t: EmuThread) {
        guard let name = threadPointerRegister, let v = try? registerVN(name), let h = heap,
              let tcb = h.mmap(0x2000, hint: 0, source: "thread \(t.id) control block", hidden: true) else { return }
        t.tcb = tcb
        if image.format != .pe {
            writePointer(tcb, tcb)
            writePointer(tcb + 0x10, tcb)
            writePointer(tcb + 0x28, 0x5EE0_CA9A_4D00_0000 & (pointerSize == 8 ? UInt64.max : 0xFFFF_FFFF))
        }
        if UInt64(truncatingIfNeeded: regs.load(v.offset, v.size)) == 0 || t.id != 1 {
            regs.store(v.offset, v.size, UInt128(tcb))
        }
    }

    /// Create a thread that starts at `start(arg)`; it runs when the current thread blocks or
    /// yields. Returns its id.
    func createThread(start: Address, arg: UInt64) -> UInt64? {
        guard let p = process, let h = heap, let stack = h.mmap(0x40000, hint: 0, source: "thread stack") else { return nil }
        let t = EmuThread(id: UInt64(p.threads.count + 1), start: start, argument: arg)
        let mine = regs.snapshot()
        setUpThreadPointer(t)
        fillTEB(t, stackBase: stack + 0x40000, stackLimit: stack)
        t.pc = enterFunction(start, args: [arg], returnTo: threadSentinel, callerSP: stack + 0x40000)
        t.regs = regs.snapshot()
        regs.restore(mine)
        p.threads.append(t)
        return t.id
    }

    /// Switch to thread index `to`: the current registers and `resumeAt` are saved.
    func switchThread(to: Int, resumeAt: Address) -> Address {
        guard let p = process, to != p.current else { return resumeAt }
        let cur = p.thread
        cur.regs = regs.snapshot()
        cur.pc = resumeAt
        p.current = to
        regs.restore(p.threads[to].regs)
        return p.threads[to].pc
    }

    /// Next runnable thread after the current one (round robin), if any.
    func nextRunnable(includingCurrent: Bool) -> Int? {
        guard let p = process else { return nil }
        let n = p.threads.count
        for k in 1...n {
            let i = (p.current + k) % n
            if i == p.current && !includingCurrent { continue }
            if p.threads[i].state == .runnable { return i }
        }
        return nil
    }

    /// The current thread returned to the thread sentinel (or called pthread_exit /
    /// ExitThread): record its result and switch to a thread that can run.
    func finishThread(result: UInt64, at pc: Address) -> Result<Address, StopReason> {
        guard let p = process else { return .failure(.returned) }
        let t = p.thread
        t.state = .finished
        t.result = result
        for w in p.threads where w.state == .blocked && w.joining == t.id {
            w.state = .runnable
            w.joining = nil
            if w.joinResult != 0 { writePointer(w.joinResult, result); w.joinResult = 0 }
        }
        guard let next = nextRunnable(includingCurrent: false) else { return .failure(.deadlock(pc: pc)) }
        p.current = next
        regs.restore(p.threads[next].regs)
        return .success(p.threads[next].pc)
    }

    /// Block the current thread until thread `id` finishes; returns the pc to continue at.
    func joinThread(_ id: UInt64, resultPointer: UInt64, resumeAt: Address) -> Result<Address, StopReason> {
        guard let p = process, let target = p.threads.first(where: { $0.id == id }) else { return .success(resumeAt) }
        if target.state == .finished {
            if resultPointer != 0 { writePointer(resultPointer, target.result ?? 0) }
            return .success(resumeAt)
        }
        let me = p.thread
        me.state = .blocked
        me.joining = id
        me.joinResult = resultPointer
        guard let next = p.threads.firstIndex(where: { $0 === target && $0.state == .runnable }) ?? nextRunnable(includingCurrent: false) else {
            return .failure(.deadlock(pc: resumeAt))
        }
        return .success(switchThread(to: next, resumeAt: resumeAt))
    }

    // MARK: setjmp / longjmp

    func setJump(_ buf: UInt64, resumeAt: Address) {
        process?.jumpBuffers[buf] = (regs.snapshot(), resumeAt)
    }

    // MARK: Files

    private var macFlags: Bool { options.syscalls == .macos || image.format == .machO }

    /// Content of `path` (the VFS, then mapped host files, then the host root), or nil.
    func vfsLookup(_ path: String) -> [UInt8]? {
        guard let p = process else { return nil }
        if let d = p.files[path] { return d }
        var host: String?
        if let h = options.hostFiles[path] { host = h }
        else if let root = options.hostRoot, path.hasPrefix("/") || path.contains(":\\") {
            let rel = path.replacingOccurrences(of: "\\", with: "/").split(separator: "/").filter { $0 != "." && !$0.isEmpty && !$0.hasSuffix(":") }
            if !rel.contains("..") { host = ([root] + rel.map(String.init)).joined(separator: "/") }
        }
        guard let host, let data = FileManager.default.contents(atPath: (host as NSString).expandingTildeInPath) else { return nil }
        let bytes = [UInt8](data)
        p.files[path] = bytes
        return bytes
    }

    /// Open a file; returns a descriptor or a negative errno.
    func vfsOpen(_ path: String, write: Bool, create: Bool, truncate: Bool, append: Bool, exclusive: Bool = false) -> Int {
        guard let p = process else { return -38 }
        let exists = vfsLookup(path) != nil
        if exists && exclusive { return -17 }                    // EEXIST
        if !exists {
            guard create else { return -2 }                       // ENOENT
            p.files[path] = []
            p.written.insert(path)
        }
        if truncate && write { p.files[path] = []; p.written.insert(path) }
        let fd = p.nextFD
        p.nextFD += 1
        p.fds[fd] = OpenFile(path: path, pos: append ? (p.files[path]?.count ?? 0) : 0, append: append, write: write)
        return fd
    }

    func vfsOpenFlags(_ path: String, _ flags: UInt64) -> Int {
        let acc = flags & 3
        let (creat, trunc, app, excl): (UInt64, UInt64, UInt64, UInt64) = macFlags ? (0x200, 0x400, 0x8, 0x800) : (0x40, 0x200, 0x400, 0x80)
        return vfsOpen(path, write: acc != 0, create: flags & creat != 0, truncate: flags & trunc != 0,
                       append: flags & app != 0, exclusive: flags & excl != 0)
    }

    /// Read up to `n` bytes from `fd` (0 is standard input). nil: bad descriptor.
    func vfsRead(_ fd: Int, _ n: Int) -> [UInt8]? {
        guard let p = process else { return nil }
        if fd == 0 {
            let s = options.stdin
            let take = Array(s[min(p.stdinPos, s.count)..<min(s.count, p.stdinPos + n)])
            p.stdinPos += take.count
            return take
        }
        guard var f = p.fds[fd], let data = p.files[f.path] else { return nil }
        let take = f.pos < data.count ? Array(data[f.pos..<min(data.count, f.pos + n)]) : []
        f.pos += take.count
        p.fds[fd] = f
        return take
    }

    /// Write to `fd` (1 and 2 are captured as output). Returns bytes written or nil.
    func vfsWrite(_ fd: Int, _ bytes: [UInt8]) -> Int? {
        guard let p = process else { return nil }
        if fd == 1 || fd == 2 {
            if output.count < 1 << 20 { output += bytes.prefix((1 << 20) - output.count) }
            return bytes.count
        }
        guard var f = p.fds[fd], f.write, var data = p.files[f.path] else { return nil }
        if f.append { f.pos = data.count }
        if f.pos > data.count { data += [UInt8](repeating: 0, count: f.pos - data.count) }
        let end = f.pos + bytes.count
        if end > data.count { data += [UInt8](repeating: 0, count: end - data.count) }
        data.replaceSubrange(f.pos..<end, with: bytes)
        f.pos = end
        p.files[f.path] = data
        p.written.insert(f.path)
        p.fds[fd] = f
        return bytes.count
    }

    /// Seek; whence 0 set, 1 current, 2 end. Returns the new offset or nil.
    func vfsSeek(_ fd: Int, _ off: Int64, _ whence: UInt64) -> Int? {
        guard let p = process, var f = p.fds[fd] else { return nil }
        let size = p.files[f.path]?.count ?? 0
        let base: Int64 = whence == 1 ? Int64(f.pos) : whence == 2 ? Int64(size) : 0
        let np = base + off
        guard np >= 0 else { return nil }
        f.pos = Int(np)
        p.fds[fd] = f
        p.eof.remove(fd)
        return f.pos
    }

    func vfsClose(_ fd: Int) -> Bool { process?.fds.removeValue(forKey: fd) != nil }

    func vfsSize(_ fd: Int) -> Int? {
        guard let p = process, let f = p.fds[fd] else { return nil }
        return p.files[f.path]?.count
    }

    /// Open a FILE* stream for `fopen` modes ("r", "w+", "ab", …).
    func streamOpen(_ path: String, mode: String) -> UInt64 {
        guard let p = process, let h = heap else { return 0 }
        let m = mode.replacingOccurrences(of: "b", with: "").replacingOccurrences(of: "t", with: "")
        let plus = m.contains("+")
        let fd: Int
        switch m.first {
        case "r": fd = vfsOpen(path, write: plus, create: false, truncate: false, append: false)
        case "w": fd = vfsOpen(path, write: true, create: true, truncate: true, append: false, exclusive: m.contains("x"))
        case "a": fd = vfsOpen(path, write: true, create: true, truncate: false, append: true)
        default: return 0
        }
        guard fd >= 0, let obj = h.malloc(0x100, source: "fopen") else { return 0 }
        p.streams[obj] = fd
        return obj
    }

    /// Descriptor behind a FILE* (heap streams; the stdio globals read as 0/1/2 by name).
    func streamFD(_ f: UInt64) -> Int? {
        if let fd = process?.streams[f] { return fd }
        return nil
    }

    /// Guest path string at `a` (UTF-8, or UTF-16 for the W APIs).
    func pathString(_ a: UInt64, wide: Bool = false) -> String {
        let raw = readCString(a, unit: wide ? 2 : 1, max: 4096) ?? []
        if wide {
            var units: [UInt16] = []
            var i = 0
            while i + 1 < raw.count { units.append(UInt16(raw[i]) | UInt16(raw[i + 1]) << 8); i += 2 }
            return String(decoding: units, as: UTF16.self)
        }
        return String(decoding: raw, as: UTF8.self)
    }
}

/// Lets process-model steps return `Result<Address, StopReason>`.
extension StopReason: Error {}
