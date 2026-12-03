import SeeCore
import SeeLoaders
import Foundation

/// A module in the emulated Windows loader lists.
struct EmuModule {
    var name: String
    var base: UInt64
    var size: UInt64
    /// Export name → address (stubs for synthetic DLLs).
    var exports: [String: UInt64]
    /// Ordinal-ordered export addresses (ordinal = index + 1).
    var ordinals: [UInt64]
    var entry: LDREntry
}

struct LDREntry { var address: UInt64 }

/// The TEB/PEB/loader data of a PE run.
final class WindowsEnvironment {
    var peb: UInt64 = 0
    var ldr: UInt64 = 0
    var modules: [EmuModule] = []
    var hasScopeTables = false
}

extension Emulator {
    private var is64: Bool { pointerSize == 8 }
    private var ptr: UInt64 { UInt64(pointerSize) }

    /// Exports given to the synthetic system DLLs (besides the image's imports from them).
    static let kernel32Exports = [
        "AddVectoredExceptionHandler", "CheckRemoteDebuggerPresent", "CloseHandle", "CreateFileA", "CreateFileW", "CreateThread",
        "DeleteFileA", "DeleteFileW", "ExitProcess", "ExitThread", "FlsAlloc", "FlsFree", "FlsGetValue", "FlsSetValue", "FreeLibrary",
        "GetCurrentProcess", "GetCurrentProcessId", "GetCurrentThread", "GetCurrentThreadId", "GetFileSize", "GetLastError",
        "GetModuleFileNameA", "GetModuleHandleA", "GetModuleHandleExA", "GetModuleHandleExW", "GetModuleHandleW", "GetProcAddress",
        "GetProcessHeap", "GetStdHandle", "GetTickCount", "GetTickCount64", "GlobalAlloc", "GlobalFree", "HeapAlloc", "HeapCreate",
        "HeapFree", "HeapReAlloc", "IsDebuggerPresent", "LoadLibraryA", "LoadLibraryExA", "LoadLibraryExW", "LoadLibraryW",
        "LocalAlloc", "LocalFree", "OutputDebugStringA", "OutputDebugStringW", "QueryPerformanceCounter", "RaiseException",
        "ReadFile", "RemoveVectoredExceptionHandler", "SetFilePointer", "SetLastError", "SetUnhandledExceptionFilter", "Sleep",
        "SleepEx", "SwitchToThread", "TlsAlloc", "TlsFree", "TlsGetValue", "TlsSetValue", "VirtualAlloc", "VirtualFree",
        "VirtualProtect", "WaitForSingleObject", "WinExec", "WriteFile", "lstrcatA", "lstrcmpA", "lstrcmpiA", "lstrcpyA",
        "lstrcpyW", "lstrlenA", "lstrlenW",
    ]
    static let ntdllExports = [
        "LdrGetProcedureAddress", "LdrLoadDll", "NtAllocateVirtualMemory", "NtClose", "NtProtectVirtualMemory",
        "NtQueryInformationProcess", "RtlAddVectoredExceptionHandler", "RtlCopyMemory", "RtlFillMemory", "RtlMoveMemory",
        "RtlRemoveVectoredExceptionHandler", "RtlZeroMemory", "ZwAllocateVirtualMemory", "ZwProtectVirtualMemory", "memcpy",
        "memmove", "memset", "strlen", "strcmp", "wcslen",
    ]

    /// Arguments the extra Win32 APIs take (x86-32 stdcall: the callee pops them).
    static let win32ProcessArgs: [String: Int] = [
        "GetModuleHandleA": 1, "GetModuleHandleW": 1, "GetModuleHandleExA": 3, "GetModuleHandleExW": 3, "LoadLibraryA": 1,
        "LoadLibraryW": 1, "LoadLibraryExA": 3, "LoadLibraryExW": 3, "GetProcAddress": 2, "FreeLibrary": 1,
        "CreateFileA": 7, "CreateFileW": 7, "ReadFile": 5, "WriteFile": 5, "CloseHandle": 1, "GetFileSize": 2,
        "SetFilePointer": 4, "DeleteFileA": 1, "DeleteFileW": 1, "GetStdHandle": 1, "CreateThread": 6,
        "WaitForSingleObject": 2, "GetCurrentThreadId": 0, "GetCurrentProcessId": 0, "GetCurrentThread": 0,
        "GetCurrentProcess": 0, "ExitThread": 1, "Sleep": 1, "SleepEx": 2, "SwitchToThread": 0, "TlsAlloc": 0,
        "TlsGetValue": 1, "TlsSetValue": 2, "TlsFree": 1, "FlsAlloc": 1, "FlsGetValue": 1, "FlsSetValue": 2, "FlsFree": 1,
        "GetLastError": 0, "SetLastError": 1, "IsDebuggerPresent": 0, "CheckRemoteDebuggerPresent": 2, "GetTickCount": 0,
        "GetTickCount64": 0, "QueryPerformanceCounter": 1, "AddVectoredExceptionHandler": 2, "RemoveVectoredExceptionHandler": 1,
        "SetUnhandledExceptionFilter": 1, "RaiseException": 4, "OutputDebugStringA": 1, "OutputDebugStringW": 1,
        "GetModuleFileNameA": 3,
    ]

    // MARK: Setup

    /// TEB, PEB, PEB_LDR_DATA and LDR_DATA_TABLE_ENTRY lists (load, memory and initialisation
    /// order) for the main image, ntdll, kernel32 and every imported DLL. Synthetic DLLs get a
    /// PE header and an export directory whose functions are stubs the library model runs.
    func setUpWindows() {
        guard let p = process, let h = heap, let peb = h.mmap(0x1000, hint: 0, source: "PEB", hidden: true),
              let ldr = h.mmap(0x8000, hint: 0, source: "PEB_LDR_DATA", hidden: true) else { return }
        let w = WindowsEnvironment()
        w.peb = peb
        w.ldr = ldr
        w.hasScopeTables = is64 && image.exceptionTables.functions.contains { $0.scheme == .seh }
        p.windows = w
        // PEB: BeingDebugged 0, ImageBaseAddress, Ldr, ProcessHeap.
        let imageBase = image.segments.filter { $0.vmsize > 0 }.map(\.vmaddr).min() ?? 0
        writePointer(peb + (is64 ? 0x10 : 0x08), imageBase)
        writePointer(peb + (is64 ? 0x18 : 0x0C), ldr)
        writePointer(peb + (is64 ? 0x30 : 0x18), 0x00FE_ED00)
        _ = mem.write(ldr, 4, UInt128(is64 ? 0x58 : 0x30))       // Length
        _ = mem.write(ldr + 4, 1, 1)                              // Initialized
        // Modules: the image, ntdll, kernel32, then the other imported libraries.
        var byLib: [String: [String]] = [:]
        for imp in image.imports {
            let lib = (imp.library ?? "").lowercased()
            guard !lib.isEmpty else { continue }
            byLib[lib, default: []].append(Self.baseName(imp.name).name)
        }
        let exeName = program.url.lastPathComponent.isEmpty ? "main.exe" : program.url.lastPathComponent
        let mainEntry = image.entryPoints.first?.address ?? imageBase
        let imageSize = (image.segments.map { $0.vmaddr &+ $0.vmsize }.max() ?? imageBase) &- imageBase
        addModule(EmuModule(name: exeName, base: imageBase, size: imageSize, exports: [:], ordinals: [], entry: LDREntry(address: 0)), entryPoint: mainEntry)
        _ = syntheticModule("ntdll.dll", exports: Self.ntdllExports + (byLib["ntdll.dll"] ?? []))
        _ = syntheticModule("kernel32.dll", exports: Self.kernel32Exports + (byLib["kernel32.dll"] ?? []))
        for lib in byLib.keys.sorted() where lib != "ntdll.dll" && lib != "kernel32.dll" {
            _ = syntheticModule(lib, exports: byLib[lib] ?? [])
        }
        fillTEB(p.threads[0], stackBase: stackByte(stackTop), stackLimit: stackByte(stackLow))
    }

    /// TEB fields of thread `t`: SEH list head (-1), stack bounds, Self, ClientId, PEB.
    func fillTEB(_ t: EmuThread, stackBase: UInt64, stackLimit: UInt64) {
        guard let w = process?.windows, t.tcb != 0 else { return }
        let teb = t.tcb
        let none: UInt64 = is64 ? .max : 0xFFFF_FFFF
        writePointer(teb, none)                                    // ExceptionList
        writePointer(teb + ptr, stackBase)
        writePointer(teb + 2 * ptr, stackLimit)
        writePointer(teb + (is64 ? 0x30 : 0x18), teb)              // Self
        writePointer(teb + (is64 ? 0x40 : 0x20), 1000)             // ClientId.UniqueProcess
        writePointer(teb + (is64 ? 0x48 : 0x24), t.id * 4)         // ClientId.UniqueThread
        writePointer(teb + (is64 ? 0x60 : 0x30), w.peb)            // ProcessEnvironmentBlock
    }

    /// A synthetic DLL with a PE header and an export directory. Returns its base.
    func syntheticModule(_ name: String, exports raw: [String]) -> UInt64? {
        guard let p = process, let w = p.windows else { return nil }
        let key = Self.moduleKey(name)
        if let m = w.modules.first(where: { Self.moduleKey($0.name) == key }) { return m.base }
        let names = Array(Set(raw.filter { !$0.isEmpty })).sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }.prefix(2048)
        let size: UInt64 = 0x20000
        guard let h = heap, let base = h.mmap(size, hint: 0, source: name, hidden: true) else { return nil }
        // DOS + NT headers.
        writeBlock(base, [0x4D, 0x5A])
        _ = mem.write(base + 0x3C, 4, 0x80)
        let nt = base + 0x80
        writeBlock(nt, [0x50, 0x45, 0, 0])
        _ = mem.write(nt + 4, 2, UInt128(is64 ? 0x8664 : 0x14C))
        _ = mem.write(nt + 20, 2, UInt128(is64 ? 0xF0 : 0xE0))
        _ = mem.write(nt + 22, 2, 0x2102)
        let opt = nt + 24
        _ = mem.write(opt, 2, UInt128(is64 ? 0x20B : 0x10B))
        if is64 { writePointer(opt + 24, base) } else { _ = mem.write(opt + 28, 4, UInt128(base)) }
        _ = mem.write(opt + 56, 4, UInt128(size))
        _ = mem.write(opt + (is64 ? 108 : 92), 4, 16)
        // Export directory at +0x1000; names, ordinals and function RVAs after it; stubs at +0x10000.
        let dir = base + 0x1000
        let n = UInt64(names.count)
        let funcs = dir + 0x40, namePtrs = funcs + 4 * n, ords = namePtrs + 4 * n
        var str = ords + 2 * n + 2
        let dllNameRVA = str - base
        writeBlock(str, Array(name.utf8) + [0])
        str += UInt64(name.utf8.count + 1)
        var exports: [String: UInt64] = [:]
        var ordinals: [UInt64] = []
        for (i, nm) in names.enumerated() {
            let stubAddr = base + 0x10000 + UInt64(i) * 16
            writeBlock(stubAddr, [0xC3])
            syntheticFunctions[stubAddr] = nm
            exports[nm] = stubAddr
            ordinals.append(stubAddr)
            _ = mem.write(funcs + 4 * UInt64(i), 4, UInt128(stubAddr - base))
            _ = mem.write(namePtrs + 4 * UInt64(i), 4, UInt128(str - base))
            _ = mem.write(ords + 2 * UInt64(i), 2, UInt128(i))
            writeBlock(str, Array(nm.utf8) + [0])
            str += UInt64(nm.utf8.count + 1)
        }
        _ = mem.write(dir + 12, 4, UInt128(dllNameRVA))
        _ = mem.write(dir + 16, 4, 1)                               // ordinal base
        _ = mem.write(dir + 20, 4, UInt128(n))
        _ = mem.write(dir + 24, 4, UInt128(n))
        _ = mem.write(dir + 28, 4, UInt128(funcs - base))
        _ = mem.write(dir + 32, 4, UInt128(namePtrs - base))
        _ = mem.write(dir + 36, 4, UInt128(ords - base))
        _ = mem.write(opt + (is64 ? 112 : 96), 4, UInt128(dir - base))
        _ = mem.write(opt + (is64 ? 116 : 100), 4, UInt128(str - dir))
        addModule(EmuModule(name: name, base: base, size: size, exports: exports, ordinals: ordinals, entry: LDREntry(address: 0)), entryPoint: 0)
        return base
    }

    static func moduleKey(_ n: String) -> String {
        var k = n.lowercased().replacingOccurrences(of: "/", with: "\\")
        if let s = k.lastIndex(of: "\\") { k = String(k[k.index(after: s)...]) }
        if !k.contains(".") { k += ".dll" }
        return k
    }

    /// Append an LDR_DATA_TABLE_ENTRY to the three loader lists.
    private func addModule(_ module: EmuModule, entryPoint: UInt64) {
        guard let p = process, let w = p.windows, let h = heap, let e = h.mmap(0x400, hint: 0, source: "LDR_DATA_TABLE_ENTRY", hidden: true) else { return }
        var m = module
        m.entry = LDREntry(address: e)
        writeBlock(e, [UInt8](repeating: 0, count: 0x400))
        writePointer(e + (is64 ? 0x30 : 0x18), m.base)               // DllBase
        writePointer(e + (is64 ? 0x38 : 0x1C), entryPoint)
        _ = mem.write(e + (is64 ? 0x40 : 0x20), 4, UInt128(m.size))   // SizeOfImage
        let full = "C:\\Windows\\System32\\" + m.name
        let strs = e + 0x200
        func unicode(_ at: UInt64, _ s: String, _ buf: UInt64) {
            let u = Array(s.utf16)
            _ = mem.write(at, 2, UInt128(u.count * 2))
            _ = mem.write(at + 2, 2, UInt128(u.count * 2 + 2))
            writePointer(at + (is64 ? 8 : 4), buf)
            writeBlock(buf, u.flatMap { [UInt8(truncatingIfNeeded: $0), UInt8(truncatingIfNeeded: $0 >> 8)] } + [0, 0])
        }
        unicode(e + (is64 ? 0x48 : 0x24), full, strs)
        unicode(e + (is64 ? 0x58 : 0x2C), m.name, strs + 0x100)
        // Insert at the tail of each list (load, memory, initialisation order).
        let heads: [UInt64] = is64 ? [0x10, 0x20, 0x30] : [0x0C, 0x14, 0x1C]
        let links: [UInt64] = is64 ? [0x00, 0x10, 0x20] : [0x00, 0x08, 0x10]
        for (hOff, lOff) in zip(heads, links) {
            let head = w.ldr + hOff
            let node = e + lOff
            let last = UInt64(truncatingIfNeeded: mem.read(head + ptr, pointerSize) ?? 0)
            if last == 0 {                                          // empty list
                writePointer(head, node); writePointer(head + ptr, node)
                writePointer(node, head); writePointer(node + ptr, head)
            } else {
                writePointer(last, node)
                writePointer(node + ptr, last)
                writePointer(node, head)
                writePointer(head + ptr, node)
            }
        }
        w.modules.append(m)
    }

    // MARK: Modelled Win32 process APIs

    /// File handles: 0x1000 + 4 × descriptor; thread handles: 0x2000 + 4 × thread id.
    private func fdForHandle(_ h: UInt64) -> Int? {
        if h >= 0x1000 && h < 0x2000 { return Int((h - 0x1000) / 4) }
        return nil
    }

    func windowsCall(_ name: String) -> UInt64? {
        guard let p = process else { return nil }
        let a = { (i: Int) in self.argument(i) }
        let wide = name.hasSuffix("W")
        switch name {
        case "GetModuleHandleA", "GetModuleHandleW":
            if a(0) == 0 { return p.windows?.modules.first?.base ?? 0 }
            let key = Self.moduleKey(pathString(a(0), wide: wide))
            return p.windows?.modules.first { Self.moduleKey($0.name) == key }?.base ?? 0
        case "GetModuleHandleExA", "GetModuleHandleExW":
            let base = a(1) == 0 ? (p.windows?.modules.first?.base ?? 0)
                : p.windows?.modules.first { Self.moduleKey($0.name) == Self.moduleKey(pathString(a(1), wide: wide)) }?.base ?? 0
            if a(2) != 0 { writePointer(a(2), base) }
            return base == 0 ? 0 : 1
        case "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW":
            let lib = pathString(a(0), wide: wide)
            if p.windows == nil { return libraryHandle(lib) }
            let had = p.windows?.modules.contains { Self.moduleKey($0.name) == Self.moduleKey(lib) } ?? false
            let base = syntheticModule(Self.moduleKey(lib), exports: image.imports.filter { Self.moduleKey($0.library ?? "") == Self.moduleKey(lib) }.map { Self.baseName($0.name).name })
            if !had { p.loaded.append(lib) }
            return base ?? 0
        case "GetProcAddress":
            let module = a(0)
            let byOrdinal = a(1) < 0x10000
            let sym = byOrdinal ? "" : pathString(a(1))
            if let w = p.windows, let m = w.modules.first(where: { $0.base == module }) {
                if m.base == w.modules.first?.base {
                    if let local = program.resolve(sym) { return local }
                    return 0
                }
                if byOrdinal { return Int(a(1)) - 1 < m.ordinals.count && a(1) > 0 ? m.ordinals[Int(a(1)) - 1] : 0 }
                if let addr = m.exports[sym] { return addr }
            }
            return byOrdinal ? 0 : stub(for: sym)
        case "FreeLibrary": return 1
        case "GetModuleFileNameA":
            let s = Array((p.windows?.modules.first?.name ?? "main.exe").utf8)
            let n = Int(min(a(2), 4096))
            guard n > 0 else { return 0 }
            let take = Array(s.prefix(n - 1))
            writeBlock(a(1), take + [0])
            return UInt64(take.count)
        // Files
        case "CreateFileA", "CreateFileW":
            let path = pathString(a(0), wide: wide)
            let access = a(1), disposition = a(4)
            let write = access & 0x4000_0000 != 0 || access & 0x1000_0000 != 0
            let fd: Int
            switch disposition {
            case 1: fd = vfsOpen(path, write: write, create: true, truncate: false, append: false, exclusive: true)
            case 2: fd = vfsOpen(path, write: true, create: true, truncate: true, append: false)
            case 4: fd = vfsOpen(path, write: write, create: true, truncate: false, append: false)
            case 5: fd = vfsOpen(path, write: true, create: false, truncate: true, append: false)
            default: fd = vfsOpen(path, write: write, create: false, truncate: false, append: false)
            }
            if fd < 0 { p.lastError = fd == -17 ? 80 : 2; return UInt64(bitPattern: -1) & sizeMaskValue }
            return 0x1000 + UInt64(fd) * 4
        case "ReadFile":
            guard let fd = fdForHandle(a(0)), let b = vfsRead(fd, Int(min(a(2), 1 << 26))) else { return 0 }
            writeBlock(a(1), b)
            if a(3) != 0 { _ = mem.write(a(3), 4, UInt128(b.count)) }
            return 1
        case "WriteFile":
            guard let fd = fdForHandle(a(0)), let b = readBlock(a(1), a(2)), let n = vfsWrite(fd, b) else { return 0 }
            if a(3) != 0 { _ = mem.write(a(3), 4, UInt128(n)) }
            return 1
        case "CloseHandle":
            if let fd = fdForHandle(a(0)) { _ = vfsClose(fd) }
            return 1
        case "GetFileSize":
            guard let fd = fdForHandle(a(0)), let n = vfsSize(fd) else { return 0xFFFF_FFFF }
            if a(1) != 0 { _ = mem.write(a(1), 4, 0) }
            return UInt64(n)
        case "SetFilePointer":
            guard let fd = fdForHandle(a(0)) else { return 0xFFFF_FFFF }
            return vfsSeek(fd, Int64(Int32(truncatingIfNeeded: a(1))), a(3)).map { UInt64($0) } ?? 0xFFFF_FFFF
        case "DeleteFileA", "DeleteFileW":
            return p.files.removeValue(forKey: pathString(a(0), wide: wide)) != nil ? 1 : 0
        case "GetStdHandle":
            switch UInt32(truncatingIfNeeded: a(0)) {
            case 0xFFFF_FFF6: return 0x1000
            case 0xFFFF_FFF5: return 0x1004
            case 0xFFFF_FFF4: return 0x1008
            default: return UInt64(bitPattern: -1) & sizeMaskValue
            }
        // Threads
        case "CreateThread", "beginthreadex":
            let (start, arg, idPtr) = name == "CreateThread" ? (a(2), a(3), a(5)) : (a(2), a(3), a(5))
            guard let id = createThread(start: start, arg: arg) else { return 0 }
            if idPtr != 0 { _ = mem.write(idPtr, 4, UInt128(id * 4)) }
            return 0x2000 + id * 4
        case "WaitForSingleObject", "WaitForSingleObjectEx":
            let h = a(0)
            guard h >= 0x2000 && h < 0x3000 else { return 0 }
            let id = (h - 0x2000) / 4
            if let t = p.threads.first(where: { $0.id == id }), t.state != .finished {
                if a(1) == 0 { return 0x102 }                       // WAIT_TIMEOUT
                pendingAction = .join(id: id, resultPointer: 0)
            }
            return 0
        case "GetCurrentThreadId": return p.thread.id * 4
        case "GetCurrentProcessId": return 1000
        case "GetCurrentThread": return UInt64(bitPattern: -2) & sizeMaskValue
        case "GetCurrentProcess": return UInt64(bitPattern: -1) & sizeMaskValue
        case "ExitThread", "endthreadex":
            pendingAction = .exitThread(a(0))
            return 0
        case "Sleep", "SleepEx", "SwitchToThread":
            pendingAction = .yield
            return 0
        // TLS / FLS
        case "TlsAlloc", "FlsAlloc":
            let k = p.nextKey
            p.nextKey += 1
            return k
        case "TlsGetValue", "FlsGetValue": return p.thread.tls[a(0)] ?? 0
        case "TlsSetValue", "FlsSetValue": p.thread.tls[a(0)] = a(1); return 1
        case "TlsFree", "FlsFree": return 1
        // Misc
        case "GetLastError": return p.lastError
        case "SetLastError": p.lastError = a(0); return 0
        case "IsDebuggerPresent": return 0
        case "CheckRemoteDebuggerPresent":
            if a(1) != 0 { _ = mem.write(a(1), 4, 0) }
            return 1
        case "GetTickCount", "GetTickCount64":
            p.ticks += 16
            return p.ticks
        case "QueryPerformanceCounter":
            p.ticks += 16
            if a(0) != 0 { _ = mem.write(a(0), 8, UInt128(p.ticks * 1000)) }
            return 1
        case "OutputDebugStringA", "OutputDebugStringW": return 0
        // Exceptions
        case "AddVectoredExceptionHandler", "RtlAddVectoredExceptionHandler":
            if a(0) != 0 { p.vectored.insert(a(1), at: 0) } else { p.vectored.append(a(1)) }
            return a(1)
        case "RemoveVectoredExceptionHandler", "RtlRemoveVectoredExceptionHandler":
            guard let i = p.vectored.firstIndex(of: a(0)) else { return 0 }
            p.vectored.remove(at: i)
            return 1
        case "SetUnhandledExceptionFilter":
            let old = p.unhandledFilter
            p.unhandledFilter = a(0)
            return old
        case "RaiseException":
            let n = Int(min(a(2), 15))
            let params = (0..<n).map { i in UInt64(truncatingIfNeeded: mem.read(a(3) + UInt64(i) * ptr, pointerSize) ?? 0) }
            pendingAction = .raiseException(code: a(0) & 0xFFFF_FFFF, parameters: params)
            return 0
        default: return nil
        }
    }

    // MARK: Exception dispatch

    static func exceptionCode(for r: StopReason) -> (UInt64, [UInt64])? {
        switch r {
        case .invalidMemory(let a, _, let w): (0xC000_0005, [w ? 1 : 0, a])
        case .divisionByZero: (0xC000_0094, [])
        case .exception(let c, _): (c, [])
        default: nil
        }
    }

    /// Whether a fault would reach a handler the program registered (so the run loop keeps
    /// the registers from before each instruction).
    var dispatchArmed: Bool {
        guard options.dispatchExceptions, let p = process, p.dispatch == nil else { return false }
        if !p.vectored.isEmpty || p.unhandledFilter != 0 || !p.signalHandlers.isEmpty { return true }
        guard let w = p.windows else { return false }
        if is64 { return w.hasScopeTables }
        return sehHead() != 0xFFFF_FFFF && sehHead() != 0
    }

    private func sehHead() -> UInt64 {
        guard let p = process else { return 0xFFFF_FFFF }
        return UInt64(truncatingIfNeeded: mem.read(p.thread.tcb, 4) ?? 0xFFFF_FFFF)
    }

    /// Deliver a fault the run loop hit at `pc` (registers `saved` from before it). Returns
    /// where to continue, or nil to stop with the fault.
    func deliverFault(_ r: StopReason, at pc: Address, saved: [UInt8]) -> Address? {
        guard dispatchArmed, let p = process else { return nil }
        if p.windows != nil, let (code, params) = Self.exceptionCode(for: r) {
            if case .success(let next) = deliverException(code: code, parameters: params, faultPC: pc, resumePC: pc, saved: saved, original: r) {
                return next
            }
            return nil
        }
        if let sig = Self.signalNumber(for: r), (p.signalHandlers[sig] ?? 0) > 1 {
            var addr: UInt64 = 0
            if case .invalidMemory(let a, _, _) = r { addr = a }
            if case .success(let next) = deliverSignal(sig, faultPC: pc, resumePC: pc, faultAddress: addr, saved: saved, synchronous: false) {
                return next
            }
        }
        return nil
    }

    /// Start delivering a Windows exception: VEH handlers, then frame handlers (the x86 SEH
    /// chain or the faulting function's x64 scope table), then the unhandled-exception filter.
    func deliverException(code: UInt64, parameters: [UInt64], faultPC: Address, resumePC: Address, saved: [UInt8],
                          original: StopReason? = nil) -> Result<Address, StopReason> {
        let stop = original ?? .exception(code: code, pc: faultPC)
        guard let p = process, options.dispatchExceptions, p.windows != nil else { return .failure(stop) }
        p.events.append(ExceptionEvent(step: currentStep, pc: faultPC, code: code, signal: false, handledBy: nil, handler: nil))
        regs.restore(saved)
        let base = (spValue() &- 0x2000) & ~UInt64(0xF)
        let record = base, context = base + 0x100, pointers = base + 0x700
        writeBlock(base, [UInt8](repeating: 0, count: 0x800))
        _ = mem.write(record, 4, UInt128(code))
        writePointer(record + (is64 ? 0x10 : 0x0C), faultPC)
        _ = mem.write(record + (is64 ? 0x18 : 0x10), 4, UInt128(parameters.count))
        for (i, v) in parameters.prefix(15).enumerated() { writePointer(record + (is64 ? 0x20 : 0x14) + UInt64(i) * ptr, v) }
        writeContext(context, pc: resumePC)
        writePointer(pointers, record)
        writePointer(pointers + ptr, context)
        var d = Dispatch(code: code, faultPC: faultPC, resumePC: resumePC, saved: saved, record: record, context: context,
                         pointers: pointers, stage: .vectored(0), event: p.events.count - 1)
        d.original = stop
        return advance(&d, from: base)
    }

    /// Try handlers from `d.stage` on; calls the next one or finishes.
    private func advance(_ d: inout Dispatch, from sp: UInt64) -> Result<Address, StopReason> {
        guard let p = process else { return .failure(d.original) }
        while true {
            switch d.stage {
            case .vectored(let i):
                if i < p.vectored.count {
                    p.dispatch = d
                    return .success(enterFunction(p.vectored[i], args: [d.pointers], returnTo: handlerSentinel, callerSP: sp))
                }
                if is64 { d.candidates = scopeCandidates(d.faultPC); d.stage = .scopeFilter(0) }
                else { d.stage = .sehFrame(sehHead()) }
            case .sehFrame(let frame):
                if frame == 0xFFFF_FFFF || frame == 0 { d.stage = .unhandledFilter; continue }
                let handler = UInt64(truncatingIfNeeded: mem.read(frame + 4, 4) ?? 0)
                p.dispatch = d
                return .success(enterFunction(handler, args: [d.record, frame, d.context, 0], returnTo: handlerSentinel, callerSP: sp))
            case .scopeFilter(let i):
                guard i < d.candidates.count else { d.stage = .unhandledFilter; continue }
                let c = d.candidates[i]
                if let f = c.filter {
                    p.dispatch = d
                    let frame = UInt64(truncatingIfNeeded: regsValue(d.saved, sp: true))
                    return .success(enterFunction(f, args: [d.pointers, frame], returnTo: handlerSentinel, callerSP: sp))
                }
                switch c.constant {
                case 1: return executeScopeHandler(&d, target: c.target)
                case -1: return .success(resumeFromContext(&d, by: "scope", handler: c.target))
                default: d.stage = .scopeFilter(i + 1)
                }
            case .unhandledFilter:
                if p.unhandledFilter != 0 && !d.triedFilter {
                    d.triedFilter = true
                    p.dispatch = d
                    return .success(enterFunction(p.unhandledFilter, args: [d.pointers], returnTo: handlerSentinel, callerSP: sp))
                }
                p.dispatch = nil
                return .failure(d.original)
            case .signal:
                p.dispatch = nil
                return .failure(d.original)
            }
        }
    }

    /// A handler returned (to `handlerSentinel`) with `value` in the return register.
    func continueDispatch(value: UInt64) -> Result<Address, StopReason> {
        guard let p = process, var d = p.dispatch else { return .failure(.returned) }
        p.dispatch = nil
        let v32 = Int32(truncatingIfNeeded: value)
        let sp = (UInt64(truncatingIfNeeded: regsValue(d.saved, sp: true)) &- 0x2000) & ~UInt64(0xF)
        switch d.stage {
        case .signal:
            p.events[d.event].handledBy = "signal"
            return .success(readUContext(d.context, saved: d.saved, defaultPC: d.resumePC))
        case .vectored(let i):
            if v32 == -1 { return .success(resumeFromContext(&d, by: "veh", handler: p.vectored[min(i, p.vectored.count - 1)])) }
            d.stage = .vectored(i + 1)
        case .sehFrame(let frame):
            if v32 == 0 {
                let h = UInt64(truncatingIfNeeded: mem.read(frame + 4, 4) ?? 0)
                return .success(resumeFromContext(&d, by: "seh", handler: h))
            }
            d.stage = .sehFrame(UInt64(truncatingIfNeeded: mem.read(frame, 4) ?? 0xFFFF_FFFF))
        case .scopeFilter(let i):
            let c = d.candidates[i]
            if v32 == 1 { return executeScopeHandler(&d, target: c.target) }
            if v32 == -1 { return .success(resumeFromContext(&d, by: "scope", handler: c.target)) }
            d.stage = .scopeFilter(i + 1)
        case .unhandledFilter:
            if v32 == -1 { return .success(resumeFromContext(&d, by: "filter", handler: p.unhandledFilter)) }
            return .failure(d.original)
        }
        return advance(&d, from: sp)
    }

    /// x64 `__except` handlers of the function containing `pc` whose try range covers it,
    /// innermost first (no unwinding through callers).
    private func scopeCandidates(_ pc: Address) -> [ScopeCandidate] {
        guard let f = image.exceptionTables.function(containing: pc), f.scheme == .seh else { return [] }
        var out: [ScopeCandidate] = []
        for r in f.regions where r.range.contains(pc) {
            for h in r.handlers where h.kind == .except {
                guard let target = h.address else { continue }
                out.append(ScopeCandidate(filter: h.filter, constant: h.filterConstant, target: target))
            }
        }
        return out
    }

    private func executeScopeHandler(_ d: inout Dispatch, target: Address) -> Result<Address, StopReason> {
        regs.restore(d.saved)
        try? setRegister("RAX", d.code)
        process?.events[d.event].handledBy = "scope"
        process?.events[d.event].handler = target
        process?.dispatch = nil
        return .success(target)
    }

    /// Continue execution with the (possibly edited) CONTEXT.
    private func resumeFromContext(_ d: inout Dispatch, by kind: String, handler: Address) -> Address {
        process?.events[d.event].handledBy = kind
        process?.events[d.event].handler = handler
        process?.dispatch = nil
        regs.restore(d.saved)
        for (n, off) in contextLayout { if let v = mem.read(d.context + off, pointerSize) { try? setRegister(n, UInt64(truncatingIfNeeded: v)) } }
        return UInt64(truncatingIfNeeded: mem.read(d.context + (is64 ? 0xF8 : 0xB8), pointerSize) ?? UInt128(d.resumePC))
    }

    /// CONTEXT general registers (x86: Edi…Esp; x64: Rax…R15).
    private var contextLayout: [(String, UInt64)] {
        if is64 {
            return [("RAX", 0x78), ("RCX", 0x80), ("RDX", 0x88), ("RBX", 0x90), ("RSP", 0x98), ("RBP", 0xA0), ("RSI", 0xA8), ("RDI", 0xB0)]
                + (8...15).map { ("R\($0)", 0xB8 + UInt64($0 - 8) * 8) }
        }
        return [("EDI", 0x9C), ("ESI", 0xA0), ("EBX", 0xA4), ("EDX", 0xA8), ("ECX", 0xAC), ("EAX", 0xB0), ("EBP", 0xB4), ("ESP", 0xC4)]
    }

    private func writeContext(_ c: UInt64, pc: Address) {
        _ = mem.write(c + (is64 ? 0x30 : 0), 4, UInt128(is64 ? 0x10_000B : 0x1_0007))
        _ = mem.write(c + (is64 ? 0x44 : 0xC0), 4, 0x202)          // EFlags
        for (n, off) in contextLayout { if let v = try? register(n) { writePointer(c + off, v.uint64) } }
        writePointer(c + (is64 ? 0xF8 : 0xB8), pc)
    }

    /// The stack pointer in a register snapshot.
    private func regsValue(_ snapshot: [UInt8], sp _: Bool) -> UInt128 {
        UInt128(snapshot.withUnsafeBytes { value(of: sp, name: "sp", in: $0.baseAddress!).uint64 })
    }
}

struct ScopeCandidate {
    var filter: Address?
    var constant: Int32?
    var target: Address
}
