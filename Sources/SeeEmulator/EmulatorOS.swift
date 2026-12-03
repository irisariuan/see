import SeeCore
import SeeLoaders

/// The modelled heap: a bump allocator over a reserved address range, with a free list per
/// exact size (enough for decryptors and unpackers, which allocate a handful of buffers), plus
/// an mmap area that hands out page-aligned blocks and a brk area.
final class EmulatorHeap {
    let heapRange: Range<UInt64>
    let mmapRange: Range<UInt64>
    let brkRange: Range<UInt64>
    var heapNext: UInt64
    var mmapNext: UInt64
    var brk: UInt64
    let limit: UInt64
    var used: UInt64 = 0
    private(set) var allocations: [Allocation] = []
    private var live: [UInt64: Int] = [:]           // address → index in allocations
    private var freeBySize: [UInt64: [UInt64]] = [:]

    init(base: UInt64, size: UInt64, limit: UInt64) {
        let third = size / 4
        heapRange = base..<(base + 2 * third)
        mmapRange = (base + 2 * third)..<(base + 3 * third)
        brkRange = (base + 3 * third)..<(base + size)
        heapNext = heapRange.lowerBound
        mmapNext = mmapRange.lowerBound
        brk = brkRange.lowerBound
        self.limit = limit
    }

    func contains(_ a: UInt64) -> Bool { a >= heapRange.lowerBound && a < brkRange.upperBound }

    static func roundUp(_ v: UInt64, _ a: UInt64) -> UInt64 { (v &+ a &- 1) & ~(a &- 1) }

    func malloc(_ size: UInt64, source: String, align: UInt64 = 16) -> UInt64? {
        let n = Self.roundUp(max(size, 1), 16)
        if align <= 16, var list = freeBySize[n], let a = list.popLast() {
            freeBySize[n] = list
            record(a, size, .heap, source)
            return a
        }
        let a = Self.roundUp(heapNext, max(align, 16))
        guard a &+ n <= heapRange.upperBound, used &+ n <= limit else { return nil }
        heapNext = a + n
        used += n
        record(a, size, .heap, source)
        return a
    }

    /// Page-aligned block; `hint` is honoured when it lies free inside the mmap area.
    func mmap(_ size: UInt64, hint: UInt64, source: String, hidden: Bool = false) -> UInt64? {
        let n = Self.roundUp(max(size, 1), 0x1000)
        guard used &+ n <= limit else { return nil }
        if hint != 0, hint % 0x1000 == 0, hint >= mmapNext, hint &+ n <= mmapRange.upperBound {
            mmapNext = hint + n
            used += n
            if !hidden { record(hint, size, .mmap, source) }
            return hint
        }
        let a = mmapNext
        guard a &+ n <= mmapRange.upperBound else { return nil }
        mmapNext = a + n
        used += n
        if !hidden { record(a, size, .mmap, source) }
        return a
    }

    func size(of a: UInt64) -> UInt64? { live[a].map { allocations[$0].size } }

    @discardableResult
    func free(_ a: UInt64) -> Bool {
        guard let i = live.removeValue(forKey: a) else { return false }
        allocations[i].freed = true
        if allocations[i].kind == .heap { freeBySize[Self.roundUp(max(allocations[i].size, 1), 16), default: []].append(a) }
        return true
    }

    /// Set the program break (0 queries it); returns the new break.
    func setBreak(_ want: UInt64) -> UInt64 {
        if want == 0 || want < brkRange.lowerBound || want > brkRange.upperBound { return brk }
        if want > brk { allocations.append(Allocation(address: brk, size: want - brk, kind: .brk, freed: false, source: "brk")) }
        brk = want
        return brk
    }

    private func record(_ a: UInt64, _ size: UInt64, _ kind: Allocation.Kind, _ source: String) {
        live[a] = allocations.count
        allocations.append(Allocation(address: a, size: size, kind: kind, freed: false, source: source))
    }
}

/// Result of a modelled library call.
struct ModeledCall {
    var value: UInt64
    /// Bytes of stack arguments the callee pops (x86-32 stdcall Win32 APIs).
    var calleePops: UInt64 = 0
}

extension Emulator {
    /// C library and Win32 functions the library model carries out when a call to them is
    /// skipped (names are matched without leading underscores, `__imp_`, `@N` and `_chk`).
    public static let modeledFunctions: [String] = [
        "malloc", "calloc", "realloc", "reallocf", "free", "valloc", "aligned_alloc", "posix_memalign", "strdup", "strndup",
        "operator new/new[]/delete/delete[]",
        "memcpy", "memmove", "memset", "memcmp", "bcmp", "bzero", "memchr", "strlen", "strnlen", "strcpy", "stpcpy", "strncpy",
        "strcat", "strncat", "strcmp", "strncmp", "strchr", "strrchr", "strstr", "wcslen", "wcscpy",
        "mmap", "munmap", "mprotect", "puts", "putchar", "write",
        "VirtualAlloc", "VirtualFree", "VirtualProtect", "HeapAlloc", "HeapReAlloc", "HeapFree", "HeapCreate", "GetProcessHeap",
        "LocalAlloc", "LocalFree", "GlobalAlloc", "GlobalFree", "RtlMoveMemory", "RtlCopyMemory", "RtlZeroMemory",
        "RtlFillMemory", "lstrlenA", "lstrlenW", "lstrcpyA", "lstrcpyW", "lstrcatA", "lstrcmpA", "lstrcmpiA",
    ]

    static let syscallOps: Set<String> = ["syscall", "swi", "callsupervisor", "software_interrupt", "sysenter", "int0x80"]

    // MARK: Setup

    func setUpHeap() {
        guard heap == nil else { return }
        let is64 = pointerSize == 8
        guard pointerSize >= 4 else { return }   // 16-bit targets: no room for a heap
        let size: UInt64 = is64 ? 1 << 32 : 0x1000_0000
        var base = options.heapBase ?? (is64 ? 0x5000_0000_0000 : 0x6000_0000)
        let segs = image.segments
        func clash(_ b: UInt64) -> Bool {
            let r = b..<(b + size)
            return segs.contains { $0.vmsize > 0 && $0.vmaddr < r.upperBound && r.lowerBound < $0.vmaddr &+ $0.vmsize }
                || mem.extraRanges.contains { $0.overlaps(r) } || r.contains(sentinel)
        }
        if options.heapBase == nil {
            for cand in is64 ? [0x5000_0000_0000, 0x6000_0000_0000, 0x4000_0000_0000] as [UInt64] : [0x6000_0000, 0x7000_0000, 0x3000_0000, 0xD000_0000]
            where !clash(cand) { base = cand; break }
        }
        let h = EmulatorHeap(base: base, size: size, limit: options.heapLimit)
        heap = h
        mem.extraRanges.append(base..<(base + size))
    }

    // MARK: Arguments

    /// Integer argument `i` as a callee sees it on entry (registers, then stack slots).
    /// `atCallSite`: the state is just before the call instruction, so a return address the
    /// call pushes (x86) is not on the stack yet.
    public func argument(_ i: Int, atCallSite: Bool = false) -> UInt64 {
        let base = atCallSite ? spAdjusted(spValue(), pop: -Int64(stackShift)) : spValue()
        var reg = 0
        var stackIndex: Int64 = 0
        for k in 0...i {
            let rest = Array(argRegs[min(reg, argRegs.count)...])
            let pieces = Self.pieces(rest, covering: argumentSize)
            if !pieces.isEmpty, pieces.reduce(0, { $0 + $1.size }) >= argumentSize {
                if k == i {
                    var v: UInt128 = 0
                    for r in pieces { v = (v << UInt128(8 * r.size)) | regs.load(r.offset, r.size) }
                    return UInt64(truncatingIfNeeded: v) & sizeMask
                }
                reg += pieces.count
            } else if let st = stackArgs {
                reg = argRegs.count
                let slot = Int64((argumentSize + st.align - 1) / st.align * st.align)
                if k == i {
                    let a = base &+ UInt64(bitPattern: st.offset + stackIndex * slot)
                    return UInt64(truncatingIfNeeded: mem.read(stackByte(a), argumentSize) ?? 0)
                }
                stackIndex += 1
            } else {
                return 0
            }
        }
        return 0
    }

    private var sizeMask: UInt64 { argumentSize >= 8 ? .max : (UInt64(1) << UInt64(8 * argumentSize)) - 1 }

    /// The value as a signed integer of the argument size.
    func signed(_ v: UInt64) -> Int64 {
        let s = UInt64(64 - 8 * min(argumentSize, 8))
        return Int64(bitPattern: v << s) >> Int64(s)
    }

    // MARK: Memory helpers (faults set `fault`)

    func readBlock(_ a: UInt64, _ n: UInt64) -> [UInt8]? {
        guard n <= 1 << 28 else { fault = .invalidMemory(address: a, pc: curPC, write: false); return nil }
        guard let b = mem.readBytes(a, count: Int(n)) else {
            if fault == nil { fault = .invalidMemory(address: mem.faultAddress, pc: curPC, write: false) }
            return nil
        }
        return b
    }

    func writeBlock(_ a: UInt64, _ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        let ok = bytes.withUnsafeBytes { mem.writeBytes(a, from: $0.baseAddress!, count: bytes.count) }
        if !ok, fault == nil { fault = .invalidMemory(address: mem.faultAddress, pc: curPC, write: true) }
    }

    /// NUL-terminated string of `unit`-byte characters (without the terminator), at most `max` units.
    func readCString(_ a: UInt64, unit: Int = 1, max: Int = 1 << 20) -> [UInt8]? {
        var out: [UInt8] = []
        var p = a
        while out.count / unit < max {
            guard let v = mem.read(p, unit) else {
                if fault == nil { fault = .invalidMemory(address: mem.faultAddress, pc: curPC, write: false) }
                return nil
            }
            if v == 0 { return out }
            for k in 0..<unit { out.append(UInt8(truncatingIfNeeded: v >> UInt128(8 * (mem.bigEndian ? unit - 1 - k : k)))) }
            p &+= UInt64(unit)
        }
        return out
    }

    func writePointer(_ a: UInt64, _ v: UInt64) {
        if !mem.write(a, pointerSize, UInt128(v)), fault == nil { fault = .invalidMemory(address: mem.faultAddress, pc: curPC, write: true) }
    }

    // MARK: Library model

    /// Normalised name: no leading underscores, `__imp_`, `@N` stdcall suffix or `_chk` / `__*_chk` wrapper.
    static func baseName(_ raw: String) -> (name: String, stdcallBytes: UInt64?) {
        var n = raw
        if let at = n.lastIndex(of: "@"), n.distance(from: at, to: n.endIndex) > 1 {
            let tail = n[n.index(after: at)...]
            if tail.allSatisfy(\.isNumber) {
                let bytes = UInt64(tail)
                n = String(n[..<at])
                if n.hasPrefix("__imp_") { n.removeFirst(6) }
                while n.hasPrefix("_") { n.removeFirst() }
                return (n, bytes)
            }
        }
        if n.hasPrefix("__imp_") { n.removeFirst(6) }
        if let dot = n.firstIndex(of: "!") { n = String(n[n.index(after: dot)...]) }      // KERNEL32!VirtualAlloc
        while n.hasPrefix("_") { n.removeFirst() }
        if n.hasSuffix("_chk") { n.removeLast(4) }
        if let v = n.range(of: "$") { n = String(n[..<v.lowerBound]) }                     // strlen$UNIX2003
        return (n, nil)
    }

    static let win32StdcallArgs: [String: Int] = [
        "VirtualAlloc": 4, "VirtualFree": 3, "VirtualProtect": 4, "HeapAlloc": 3, "HeapReAlloc": 4, "HeapFree": 3,
        "HeapCreate": 3, "GetProcessHeap": 0, "LocalAlloc": 2, "LocalFree": 1, "GlobalAlloc": 2, "GlobalFree": 1,
        "RtlMoveMemory": 3, "RtlCopyMemory": 3, "RtlZeroMemory": 2, "RtlFillMemory": 3, "lstrlenA": 1, "lstrlenW": 1,
        "lstrcpyA": 2, "lstrcpyW": 2, "lstrcatA": 2, "lstrcmpA": 2, "lstrcmpiA": 2,
    ]

    /// Carry out a skipped call to `rawName` if the model knows it.
    func modelCall(_ rawName: String) -> ModeledCall? {
        let (name, decorated) = Self.baseName(rawName)
        guard let value = libraryCall(name) else { return nil }
        // x86-32 stdcall (Win32 APIs): the callee pops its stack arguments.
        var pops: UInt64 = decorated ?? 0
        if decorated == nil, argRegs.isEmpty, stackShift > 0, pointerSize == 4, image.format == .pe || Self.win32StdcallArgs[name] != nil,
           let n = Self.win32StdcallArgs[name] ?? Self.win32ProcessArgs[name] {
            pops = UInt64(n * argumentSize)
        }
        return ModeledCall(value: value, calleePops: pops)
    }

    private func libraryCall(_ name: String) -> UInt64? {
        guard let h = heap else { return nil }
        let a = { (i: Int) in self.argument(i) }
        let wchar = image.format == .pe ? 2 : 4
        func zero(_ p: UInt64, _ n: UInt64) { writeBlock(p, [UInt8](repeating: 0, count: Int(min(n, 1 << 28)))) }
        func strlenOf(_ p: UInt64, unit: Int = 1) -> UInt64 { UInt64((readCString(p, unit: unit)?.count ?? 0) / unit) }
        func copy(_ d: UInt64, _ s: UInt64, _ n: UInt64) { if n > 0, let b = readBlock(s, n) { writeBlock(d, b) } }
        func cmp(_ x: [UInt8], _ y: [UInt8]) -> UInt64 {
            for (p, q) in zip(x, y) where p != q { return UInt64(bitPattern: Int64(p) - Int64(q)) & sizeMask }
            return x.count == y.count ? 0 : UInt64(bitPattern: x.count < y.count ? -1 : 1) & sizeMask
        }
        func emit(_ b: [UInt8]) { if output.count < 1 << 20 { output += b.prefix((1 << 20) - output.count) } }
        func realloc(_ p: UInt64, _ n: UInt64, _ src: String) -> UInt64 {
            if p == 0 { return h.malloc(n, source: src) ?? 0 }
            guard let new = h.malloc(n, source: src) else { return 0 }
            copy(new, p, min(n, h.size(of: p) ?? n))
            h.free(p)
            return new
        }
        switch name {
        // Heap
        case "malloc", "valloc", "Znwm", "Znam", "Znwj", "Znaj", "ZnwmRKSt9nothrow_t", "ZnamRKSt9nothrow_t", "??2@YAPEAX_K@Z", "??_U@YAPEAX_K@Z", "??2@YAPAXI@Z", "??_U@YAPAXI@Z":
            return h.malloc(a(0), source: name) ?? 0
        case "calloc":
            let n = a(0).multipliedReportingOverflow(by: a(1))
            guard !n.overflow, let p = h.malloc(n.partialValue, source: name) else { return 0 }
            zero(p, n.partialValue)
            return p
        case "realloc", "reallocf": return realloc(a(0), a(1), name)
        case "free", "ZdlPv", "ZdaPv", "ZdlPvm", "ZdaPvm", "??3@YAXPEAX@Z", "??_V@YAXPEAX@Z", "??3@YAXPAX@Z", "??_V@YAXPAX@Z":
            h.free(a(0)); return 0
        case "aligned_alloc", "memalign": return h.malloc(a(1), source: name, align: max(a(0), 16)) ?? 0
        case "posix_memalign":
            guard let p = h.malloc(a(2), source: name, align: max(a(1), 16)) else { return 12 }   // ENOMEM
            writePointer(a(0), p)
            return 0
        case "strdup", "strndup":
            var len = strlenOf(a(0))
            if name == "strndup" { len = min(len, a(1)) }
            guard let p = h.malloc(len + 1, source: name) else { return 0 }
            copy(p, a(0), len)
            zero(p + len, 1)
            return p
        // Memory and strings
        case "memcpy", "memmove", "RtlMoveMemory", "RtlCopyMemory": copy(a(0), a(1), a(2)); return a(0)
        case "memset": writeBlock(a(0), [UInt8](repeating: UInt8(truncatingIfNeeded: a(1)), count: Int(min(a(2), 1 << 28)))); return a(0)
        case "bzero", "RtlZeroMemory": zero(a(0), a(1)); return 0
        case "RtlFillMemory": writeBlock(a(0), [UInt8](repeating: UInt8(truncatingIfNeeded: a(2)), count: Int(min(a(1), 1 << 28)))); return 0
        case "memcmp", "bcmp":
            guard let x = readBlock(a(0), a(2)), let y = readBlock(a(1), a(2)) else { return 0 }
            return cmp(x, y)
        case "memchr":
            guard let x = readBlock(a(0), a(2)) else { return 0 }
            return x.firstIndex(of: UInt8(truncatingIfNeeded: a(1))).map { a(0) + UInt64($0) } ?? 0
        case "strlen", "lstrlenA": return strlenOf(a(0))
        case "strnlen": return min(strlenOf(a(0)), a(1))
        case "wcslen", "lstrlenW": return strlenOf(a(0), unit: wchar)
        case "strcpy", "lstrcpyA", "stpcpy":
            let s = readCString(a(1)) ?? []
            writeBlock(a(0), s + [0])
            return name == "stpcpy" ? a(0) + UInt64(s.count) : a(0)
        case "wcscpy", "lstrcpyW":
            let s = readCString(a(1), unit: wchar) ?? []
            writeBlock(a(0), s + [UInt8](repeating: 0, count: wchar))
            return a(0)
        case "strncpy":
            let s = Array((readCString(a(1)) ?? []).prefix(Int(min(a(2), 1 << 28))))
            writeBlock(a(0), s + [UInt8](repeating: 0, count: Int(min(a(2), 1 << 28)) - s.count))
            return a(0)
        case "strcat", "lstrcatA", "strncat":
            var s = readCString(a(1)) ?? []
            if name == "strncat" { s = Array(s.prefix(Int(min(a(2), 1 << 28)))) }
            writeBlock(a(0) + strlenOf(a(0)), s + [0])
            return a(0)
        case "strcmp", "lstrcmpA": return cmp(readCString(a(0)) ?? [], readCString(a(1)) ?? [])
        case "lstrcmpiA", "strcasecmp":
            func low(_ b: [UInt8]) -> [UInt8] { b.map { $0 >= 65 && $0 <= 90 ? $0 + 32 : $0 } }
            return cmp(low(readCString(a(0)) ?? []), low(readCString(a(1)) ?? []))
        case "strncmp":
            let n = Int(min(a(2), 1 << 28))
            return cmp(Array((readCString(a(0)) ?? []).prefix(n)), Array((readCString(a(1)) ?? []).prefix(n)))
        case "strchr", "strrchr":
            let s = readCString(a(0)) ?? []
            let c = UInt8(truncatingIfNeeded: a(1))
            if c == 0 { return a(0) + UInt64(s.count) }
            let i = name == "strchr" ? s.firstIndex(of: c) : s.lastIndex(of: c)
            return i.map { a(0) + UInt64($0) } ?? 0
        case "strstr":
            let s = readCString(a(0)) ?? [], t = readCString(a(1)) ?? []
            if t.isEmpty { return a(0) }
            guard s.count >= t.count else { return 0 }
            for i in 0...(s.count - t.count) where Array(s[i..<(i + t.count)]) == t { return a(0) + UInt64(i) }
            return 0
        // Output
        case "puts":
            let s = readCString(a(0)) ?? []
            emit(s + [10])
            return UInt64(s.count + 1)
        case "putchar": emit([UInt8(truncatingIfNeeded: a(0))]); return a(0) & 0xff
        case "write":
            guard a(0) == 1 || a(0) == 2, let b = readBlock(a(1), a(2)) else { return UInt64(bitPattern: -1) & sizeMask }
            emit(b)
            return a(2)
        // mmap family (libc wrappers)
        case "mmap", "mmap64":
            if Int32(truncatingIfNeeded: a(4)) >= 0 { return UInt64(bitPattern: -1) & sizeMask }   // file mappings are not modelled
            guard let p = h.mmap(a(1), hint: a(0), source: name) else { return UInt64(bitPattern: -1) & sizeMask }
            return p
        case "munmap", "mprotect": return 0
        // Win32
        case "VirtualAlloc":
            guard let p = h.mmap(a(1), hint: a(0), source: name) else { return 0 }
            return p
        case "VirtualFree": h.free(a(0)); return 1
        case "VirtualProtect":
            if a(3) != 0 { if !mem.write(a(3), 4, 0x40), fault == nil { fault = .invalidMemory(address: a(3), pc: curPC, write: true) } }
            return 1
        case "GetProcessHeap", "HeapCreate": return 0x00FE_ED00
        case "HeapAlloc":
            guard let p = h.malloc(a(2), source: name) else { return 0 }
            if a(1) & 0x8 != 0 { zero(p, a(2)) }
            return p
        case "HeapReAlloc": return realloc(a(2), a(3), name)
        case "HeapFree": h.free(a(2)); return 1
        case "LocalAlloc", "GlobalAlloc":
            guard let p = h.malloc(a(1), source: name) else { return 0 }
            if a(0) & 0x40 != 0 { zero(p, a(1)) }
            return p
        case "LocalFree", "GlobalFree": h.free(a(0)); return 0
        default: return processCall(name) ?? windowsCall(name)
        }
    }

    // MARK: System calls

    enum Sys { case read, write, exit, exitGroup, mmap, mmap2, oldMmap, munmap, mprotect, brk, open, openat, close, lseek, getpid, kill, sigaction }

    /// The syscall number register and argument registers for this language and ABI.
    private func syscallRegisters() -> (number: String, args: [String], ret: String)? {
        let has = { (n: String) in self.table.byName[n] != nil }
        if has("rax") && pointerSize == 8 { return ("rax", ["rdi", "rsi", "rdx", "r10", "r8", "r9"], "rax") }
        if has("eax") { return ("eax", ["ebx", "ecx", "edx", "esi", "edi", "ebp"], "eax") }
        if has("x8") { return (options.syscalls == .macos ? "x16" : "x8", ["x0", "x1", "x2", "x3", "x4", "x5"], "x0") }
        if has("r7") && has("r0") && has("lr") { return (options.syscalls == .macos ? "r12" : "r7", ["r0", "r1", "r2", "r3", "r4", "r5"], "r0") }
        return nil
    }

    private func syscallKind(_ n: UInt64) -> Sys? {
        let x86_64 = table.byName["rax"] != nil && pointerSize == 8
        let i386 = !x86_64 && table.byName["eax"] != nil
        let a64 = table.byName["x8"] != nil
        switch options.syscalls {
        case .none: return nil
        case .macos:
            let num = x86_64 ? (n & ~0x200_0000) : n
            switch num {
            case 1: return .exit
            case 3: return .read
            case 4: return .write
            case 5: return .open
            case 6: return .close
            case 20: return .getpid
            case 37: return .kill
            case 46: return .sigaction
            case 199: return .lseek
            case 463: return .openat
            case 73: return .munmap
            case 74: return .mprotect
            case 197: return .mmap
            default: return nil
            }
        case .linux:
            if x86_64 {
                switch n { case 0: return .read; case 1: return .write; case 9: return .mmap; case 10: return .mprotect
                case 11: return .munmap; case 12: return .brk; case 60: return .exit; case 231: return .exitGroup
                case 2: return .open; case 3: return .close; case 8: return .lseek; case 257: return .openat
                case 39: return .getpid; case 62: return .kill; case 13: return .sigaction; default: return nil }
            }
            if a64 {
                switch n { case 63: return .read; case 64: return .write; case 222: return .mmap; case 226: return .mprotect
                case 215: return .munmap; case 214: return .brk; case 93: return .exit; case 94: return .exitGroup
                case 56: return .openat; case 57: return .close; case 62: return .lseek; case 172: return .getpid
                case 129: return .kill; case 134: return .sigaction; default: return nil }
            }
            // i386 int 0x80 and ARM EABI share these numbers.
            switch n {
            case 1: return .exit
            case 3: return .read
            case 4: return .write
            case 5: return .open
            case 6: return .close
            case 19: return .lseek
            case 20: return .getpid
            case 37: return .kill
            case 67, 174: return .sigaction
            case 322 where !i386, 295 where i386: return .openat
            case 45: return .brk
            case 90: return i386 ? .oldMmap : nil
            case 91: return .munmap
            case 125: return .mprotect
            case 192: return .mmap2
            case 248 where !i386, 252 where i386: return .exitGroup
            default: return nil
            }
        }
    }

    /// Handle a syscall-like CALLOTHER. Returns a stop reason for exit (or failure).
    func handleSyscall(_ op: Op, name: String) -> StopReason? {
        // x86 `int n`: only int 0x80 is a Linux syscall gate.
        if name.lowercased() == "swi", op.nin > 1, table.byName["eax"] != nil, get(op.b) & 0xff != 0x80 {
            if options.callOther == .stop { return .callOther(pc: curPC, name: name) }
            return nil
        }
        guard let sr = syscallRegisters(), let numVN = try? registerVN(sr.number), let retVN = try? registerVN(sr.ret) else {
            return .unimplemented(pc: curPC, detail: "no syscall register layout for \(engine.languageID)")
        }
        let number = UInt64(truncatingIfNeeded: regs.load(numVN.offset, numVN.size))
        let argVNs = sr.args.compactMap { try? registerVN($0) }
        func a(_ i: Int) -> UInt64 { i < argVNs.count ? UInt64(truncatingIfNeeded: regs.load(argVNs[i].offset, argVNs[i].size)) : 0 }
        let mask: UInt64 = numVN.size >= 8 ? .max : (UInt64(1) << UInt64(8 * numVN.size)) - 1
        let neg = { (e: Int64) in UInt64(bitPattern: -e) & mask }
        func ret(_ v: UInt64) { regs.store(retVN.offset, retVN.size, UInt128(v & mask)) }
        guard let kind = syscallKind(number) else {
            syscallCounts["unknown(\(number))", default: 0] += 1
            ret(neg(38))   // ENOSYS
            return nil
        }
        syscallCounts["\(kind)", default: 0] += 1
        if heap == nil { setUpHeap(); setUpProcess() }
        switch kind {
        case .exit, .exitGroup:
            let code = Int64(Int32(truncatingIfNeeded: a(0)))
            return .exited(code: code, pc: curPC)
        case .write:
            guard let b = readBlock(a(1), a(2)) else { return nil }
            if process == nil, a(0) == 1 || a(0) == 2 {
                if output.count < 1 << 20 { output += b.prefix((1 << 20) - output.count) }
                ret(a(2))
            } else if let n = vfsWrite(Int(Int32(truncatingIfNeeded: a(0))), b) { ret(UInt64(n)) }
            else { ret(neg(9)) }                                             // EBADF
        case .read:
            guard let b = vfsRead(Int(Int32(truncatingIfNeeded: a(0))), Int(min(a(2), 1 << 26))) else { ret(process == nil ? 0 : neg(9)); return nil }
            writeBlock(a(1), b)
            ret(UInt64(b.count))
        case .open, .openat:
            let off = kind == .openat ? 1 : 0
            let fd = vfsOpenFlags(pathString(a(off)), a(off + 1))
            ret(fd >= 0 ? UInt64(fd) : neg(Int64(-fd)))
        case .close: ret(vfsClose(Int(Int32(truncatingIfNeeded: a(0)))) ? 0 : neg(9))
        case .lseek:
            if let o = vfsSeek(Int(Int32(truncatingIfNeeded: a(0))), Int64(bitPattern: a(1)), a(2)) { ret(UInt64(o)) } else { ret(neg(22)) }
        case .getpid: ret(1000)
        case .kill:
            if a(0) == 1000 || a(0) == 0 { pendingAction = .raiseSignal(Int(a(1))) }
            ret(0)
        case .sigaction:
            // The handler is the first field of the kernel's struct sigaction.
            if a(2) != 0 { writePointer(a(2), process?.signalHandlers[Int(a(0))] ?? 0) }
            if a(1) != 0, let h = mem.read(a(1), pointerSize) { process?.signalHandlers[Int(a(0))] = UInt64(truncatingIfNeeded: h) }
            ret(0)
        case .mmap, .mmap2, .oldMmap:
            var addr = a(0), len = a(1), fd = a(4)
            if kind == .oldMmap {
                // i386 old_mmap takes a pointer to six arguments.
                guard let blk = readBlock(a(0), 24) else { return nil }
                func w(_ i: Int) -> UInt64 { (0..<4).reduce(0) { $0 | UInt64(blk[i * 4 + $1]) << UInt64(8 * $1) } }
                addr = w(0); len = w(1); fd = w(4)
            }
            if Int32(truncatingIfNeeded: fd) >= 0 { ret(neg(19)); return nil }   // ENODEV: file mappings are not modelled
            guard let p = heap?.mmap(len, hint: addr, source: "syscall mmap") else { ret(neg(12)); return nil }
            ret(p)
        case .munmap, .mprotect: ret(0)
        case .brk: ret(heap?.setBreak(a(0)) ?? 0)
        }
        return nil
    }
}
