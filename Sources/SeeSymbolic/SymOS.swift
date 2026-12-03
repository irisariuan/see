public import SeeCore
public import SeeLoaders
public import SeeSleigh
public import SeeEmulator

/// The operating-system side of symbolic execution: system calls, a heap, models of common libc
/// functions for skipped imports, and the effects of a skipped call on registers and memory.
/// It follows the emulator's syscall layer (`EmulatorOS.swift`) in which calls it knows and how
/// it numbers them, with symbolic inputs instead of fixed ones: `read` fills the buffer with
/// fresh symbols (`stdin[i]`), and calls it does not know return a fresh symbol rather than
/// ENOSYS, so no path is lost.
extension SymbolicEngine {
    static let syscallOps: Set<String> = ["syscall", "swi", "callsupervisor", "software_interrupt", "sysenter", "int0x80"]

    enum Sys { case read, write, exit, exitGroup, mmap, mmap2, oldMmap, munmap, mprotect, brk }

    static func defaultSyscallABI(_ format: BinaryFormat) -> SyscallABI {
        switch format {
        case .machO: .macos
        case .elf: .linux
        default: .none
        }
    }

    /// The convention's caller-saved registers, without the return and stack registers.
    static func callerSaved(emulator: Emulator, engine: SleighEngine, abi: MachineABI) -> [Varnode] {
        guard let cc = emulator.callingConvention else { return [] }
        var names = cc.inputRegisters.map(\.name) + cc.killedByCall
        names.removeAll { n in cc.unaffected.contains { $0.caseInsensitiveCompare(n) == .orderedSame } }
        let keep = abi.returnRegisters + [abi.stackPointer] + (abi.programCounter.map { [$0] } ?? [])
        func overlaps(_ a: Varnode, _ b: Varnode) -> Bool { a.offset < b.offset + UInt64(b.size) && b.offset < a.offset + UInt64(a.size) }
        var out: [Varnode] = []
        for n in names {
            guard let v = engine.registerVarnode(named: n), v.size <= 16,
                  !keep.contains(where: { overlaps($0, v) }), !out.contains(where: { overlaps($0, v) }) else { continue }
            out.append(v)
        }
        return out
    }

    /// A free address for the heap model, away from the stack and the image.
    static func heapBase(abi: MachineABI, image: LoadedImage) -> UInt64 {
        var candidates: [UInt64] = abi.pointerSize >= 8 ? [0x5000_0000_0000, 0x6000_0000_0000, 0x3000_0000_0000] : [0x6000_0000, 0x5000_0000, 0x3000_0000]
        if abi.pointerSize < 4 { candidates = [0x8000] }
        for c in candidates {
            let span: UInt64 = abi.pointerSize >= 4 ? 0x8000_0000 : 0x4000
            let clashStack = c < abi.stackTop &+ 0x10000 && abi.stackLow < c &+ span
            if !clashStack && image.segment(containing: c) == nil && image.segment(containing: c &+ span &- 1) == nil { return c }
        }
        return candidates[0]
    }

    // MARK: Helpers on a view

    func varnode(named n: String) -> Varnode? { engine.registerVarnode(named: n) }

    func readReg(_ v: Varnode, _ view: inout View) -> Expr { view.readRegister(v.offset, min(Int(v.size), 16)) }

    func writeReg(_ v: Varnode, _ e: Expr, _ view: inout View) {
        let w = 8 * min(Int(v.size), 16)
        view.writeRegister(v.offset, e.width == w ? e : (e.width < w ? Expr.zext(e, w) : Expr.extract(e, 0, w)))
    }

    /// One concrete value of `e` on the path, constraining the path to it when `e` is symbolic.
    func concretise(_ e: Expr, _ view: inout View) -> UInt64 {
        if let c = e.constValue { return UInt64(truncatingIfNeeded: c) }
        let (vals, _) = possible(e, in: &view.s, limit: 1)
        let v = vals.first ?? 0
        constrain(&view.s, Expr.eq(e, Expr.const_(v, e.width)))
        return UInt64(truncatingIfNeeded: v)
    }

    /// Upper bound of `e` on the path (no constraint added).
    func maximum(_ e: Expr, _ s: SymState) -> UInt64? {
        if let c = e.constValue { return UInt64(truncatingIfNeeded: c) }
        stats.solverCalls += 1
        return solver.extreme(of: e, assuming: s.constraints, maximum: true).map { UInt64(truncatingIfNeeded: $0) }
    }

    /// Allocate `size` bytes from the heap model.
    func allocate(_ s: inout SymState, _ size: UInt64, fill: MemRegion.Fill, source: String, align: UInt64 = 16) -> UInt64 {
        let base = (s.heapNext &+ align &- 1) & ~(align &- 1)
        let n = max(size, 1)
        s.regions.append(MemRegion(base: base, size: n, fill: fill, source: source))
        s.heapNext = base &+ n &+ 16
        return base
    }

    func pointerExpr(_ e: Expr) -> Expr { e.width > 64 ? Expr.extract(e, 0, 64) : Expr.zext(e, 64) }

    // MARK: System calls

    private func syscallRegisters() -> (number: Varnode, args: [Varnode], ret: Varnode)? {
        func v(_ n: String) -> Varnode? { varnode(named: n) }
        let names: (String, [String], String)?
        if v("rax") != nil && abi.pointerSize == 8 { names = ("rax", ["rdi", "rsi", "rdx", "r10", "r8", "r9"], "rax") }
        else if v("eax") != nil { names = ("eax", ["ebx", "ecx", "edx", "esi", "edi", "ebp"], "eax") }
        else if v("x8") != nil { names = (syscallABI == .macos ? "x16" : "x8", ["x0", "x1", "x2", "x3", "x4", "x5"], "x0") }
        else if v("r7") != nil && v("r0") != nil && v("lr") != nil { names = (syscallABI == .macos ? "r12" : "r7", ["r0", "r1", "r2", "r3", "r4", "r5"], "r0") }
        else { names = nil }
        guard let (n, a, r) = names, let nv = v(n), let rv = v(r) else { return nil }
        return (nv, a.compactMap(v), rv)
    }

    private func sysKind(_ n: UInt64) -> Sys? {
        let x86_64 = varnode(named: "rax") != nil && abi.pointerSize == 8
        let i386 = !x86_64 && varnode(named: "eax") != nil
        let a64 = varnode(named: "x8") != nil
        switch syscallABI {
        case .none: return nil
        case .macos:
            switch x86_64 ? (n & ~0x200_0000) : n {
            case 1: return .exit
            case 3: return .read
            case 4: return .write
            case 73: return .munmap
            case 74: return .mprotect
            case 197: return .mmap
            default: return nil
            }
        case .linux:
            if x86_64 {
                switch n { case 0: return .read; case 1: return .write; case 9: return .mmap; case 10: return .mprotect
                case 11: return .munmap; case 12: return .brk; case 60: return .exit; case 231: return .exitGroup; default: return nil }
            }
            if a64 {
                switch n { case 63: return .read; case 64: return .write; case 222: return .mmap; case 226: return .mprotect
                case 215: return .munmap; case 214: return .brk; case 93: return .exit; case 94: return .exitGroup; default: return nil }
            }
            switch n {
            case 1: return .exit
            case 3: return .read
            case 4: return .write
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

    /// Model a syscall-like CALLOTHER.
    func syscall(_ view: inout View, name: String, inputs: [Expr], outputBytes: Int) -> UserOpOutcome {
        guard syscallABI != .none, Self.syscallOps.contains(name.lowercased()) else { return .unhandled }
        // x86 `int n`: only int 0x80 is a system-call gate.
        if name.lowercased() == "swi", varnode(named: "eax") != nil, let n = inputs.first, n.constValue.map({ $0 & 0xff }) != 0x80 { return .unhandled }
        guard let sr = syscallRegisters() else { return .unhandled }
        let number = concretise(readReg(sr.number, &view), &view)
        func arg(_ i: Int) -> Expr { i < sr.args.count ? readReg(sr.args[i], &view) : Expr.const_(0, 8 * abi.pointerSize) }
        func ret(_ e: Expr) { writeReg(sr.ret, e, &view) }
        let rw = 8 * min(Int(sr.ret.size), 16)
        guard let kind = sysKind(number) else {
            view.s.freshCount += 1
            ret(Expr.sym("sys_\(number)#\(view.s.freshCount)@\(view.s.pc.hex)", rw))
            return .value(nil)
        }
        switch kind {
        case .exit, .exitGroup:
            view.s.exitStatus = arg(0)
            return .halt("exit")
        case .write:
            ret(arg(2))
        case .read:
            let fd = concretise(arg(0), &view)
            let buf = concretise(pointerExpr(arg(1)), &view)
            let n = min(concretise(arg(2), &view), UInt64(options.maxModelBytes))
            let stream = fd == 0 ? "stdin" : "fd\(fd)"
            let off = view.s.streams[stream, default: 0]
            for i in 0..<Int(n) { view.storeConcrete(buf &+ UInt64(i), Expr.sym("\(stream)[\(off + i)]", 8)) }
            view.s.streams[stream] = off + Int(n)
            ret(Expr.const_(n, rw))
        case .mmap, .mmap2, .oldMmap:
            var len = arg(1), fd = arg(4)
            if kind == .oldMmap {
                let blk = pointerExpr(arg(0))
                len = view.load(Expr.add(blk, Expr.const_(4, 64)), 4, space: .ram)
                fd = view.load(Expr.add(blk, Expr.const_(16, 64)), 4, space: .ram)
            }
            let size = min(concretise(len, &view), 1 << 24)
            let anonymous = Int32(truncatingIfNeeded: concretise(Expr.extract(Expr.zext(fd, 32), 0, 32), &view)) < 0
            let p = allocate(&view.s, size, fill: anonymous ? .zero : .symbolic, source: "mmap", align: 0x1000)
            ret(Expr.const_(p, rw))
        case .munmap, .mprotect:
            ret(Expr.const_(0, rw))
        case .brk:
            let a = concretise(pointerExpr(arg(0)), &view)
            if a > view.s.brk {
                view.s.regions.append(MemRegion(base: view.s.brk, size: a - view.s.brk, fill: .zero, source: "brk"))
                view.s.brk = a
            }
            ret(Expr.const_(a == 0 ? view.s.brk : a, rw))
        }
        return .value(nil)
    }

    // MARK: Arguments of a skipped call

    /// Argument `i` at a call site (after the call pushed its return address).
    func argument(_ i: Int, _ view: inout View) -> Expr {
        if i < abi.argumentRegisters.count { return readReg(abi.argumentRegisters[i], &view) }
        guard let (off, align) = abi.stackArguments else { return Expr.const_(0, 8 * abi.pointerSize) }
        let sp = readReg(abi.stackPointer, &view)
        let slot = Int64(i - abi.argumentRegisters.count) * Int64(max(align, abi.argumentSize))
        let a = Expr.add(pointerExpr(sp), Expr.const_(UInt64(bitPattern: off + slot), 64))
        return view.load(a, abi.argumentSize, space: .ram)
    }

    /// Finish a skipped call: pop a pushed return address, set the return register, advance.
    func finishSkip(_ s: SymState, value: Expr?, insn: LInsn, resume: Int) -> Step {
        var n = s
        var view = View(s: n, ctx: self)
        if abi.returnAddressStack != nil {
            let sp = abi.stackPointer
            let cur = view.readRegister(sp.offset, Int(sp.size))
            let shift = Expr.const_(abi.stackShift, cur.width)
            view.writeRegister(sp.offset, abi.stackGrowsDown ? Expr.add(cur, shift) : Expr.sub(cur, shift))
        }
        if let value, let r = abi.returnRegisters.last { writeReg(r, value, &view) }
        n = view.s
        if resume < insn.ops.count && resume > 0 { n.resume = resume } else { n.pc = insn.next; n.resume = 0 }
        return .next([n])
    }

    // MARK: Library models

    /// Run the model of a skipped import, or nil when it has none.
    func modelCall(_ s: SymState, name rawName: String, insn: LInsn, resume: Int) -> Step? {
        var name = Substring(rawName)
        while name.hasPrefix("_") { name = name.dropFirst() }
        if let at = name.firstIndex(of: "@") { name = name[..<at] }
        let pw = 8 * abi.pointerSize
        var view = View(s: s, ctx: self)
        func arg(_ i: Int) -> Expr { argument(i, &view) }
        func done(_ v: Expr?) -> Step { finishSkip(view.s, value: v, insn: insn, resume: resume) }
        func ptr(_ e: Expr) -> UInt64 { concretise(pointerExpr(e), &view) }
        /// Bytes `n` may count, bounded by maxModelBytes (concretised when unbounded).
        func count(_ e: Expr) -> (max: Int, exact: Bool) {
            if let c = e.constValue { return (Int(min(c, UInt128(options.maxModelBytes))), true) }
            if let m = maximum(e, view.s), m <= UInt64(options.maxModelBytes) { return (Int(m), false) }
            return (Int(min(concretise(e, &view), UInt64(options.maxModelBytes))), true)
        }
        /// Write byte `i` (value `b`) when i < n.
        func put(_ base: UInt64, _ i: Int, _ b: Expr, n: Expr, exact: Bool) {
            let a = base &+ UInt64(i)
            if exact { view.storeConcrete(a, b); return }
            let old = view.loadConcrete(a, 1)
            view.storeConcrete(a, Expr.ite(Expr.ult(Expr.const_(i, n.width), n), b, old))
        }
        switch name {
        case "malloc", "valloc", "Znwm", "Znam", "Znwj", "Znaj":
            let size = maximum(arg(0), view.s).map { min($0, 1 << 20) } ?? 0
            return done(Expr.const_(allocate(&view.s, size, fill: .symbolic, source: String(name)), pw))
        case "calloc":
            let size = (maximum(Expr.mul(pointerExpr(arg(0)), pointerExpr(arg(1))), view.s) ?? 0)
            return done(Expr.const_(allocate(&view.s, min(size, 1 << 20), fill: .zero, source: "calloc"), pw))
        case "realloc", "reallocf":
            let old = ptr(arg(0))
            let size = maximum(arg(1), view.s).map { min($0, 1 << 20) } ?? 0
            let p = allocate(&view.s, size, fill: .symbolic, source: "realloc")
            if let r = view.s.regions.first(where: { $0.base == old }) {
                for i in 0..<Int(min(r.size, size, UInt64(options.maxModelBytes))) {
                    view.storeConcrete(p &+ UInt64(i), view.loadConcrete(old &+ UInt64(i), 1))
                }
            }
            return done(Expr.const_(p, pw))
        case "free", "ZdlPv", "ZdaPv", "ZdlPvm", "ZdaPvm":
            return done(nil)
        case "memset":
            let d = ptr(arg(0)), n = arg(2), (m, exact) = count(n)
            let b = Expr.extract(Expr.zext(arg(1), max(arg(1).width, 8)), 0, 8)
            for i in 0..<m { put(d, i, b, n: n, exact: exact) }
            return done(Expr.const_(d, pw))
        case "bzero":
            let d = ptr(arg(0)), n = arg(1), (m, exact) = count(n)
            for i in 0..<m { put(d, i, Expr.const_(0, 8), n: n, exact: exact) }
            return done(nil)
        case "memcpy", "memmove":
            let d = ptr(arg(0)), src = ptr(arg(1)), n = arg(2), (m, exact) = count(n)
            let bytes = (0..<m).map { view.loadConcrete(src &+ UInt64($0), 1) }
            for (i, b) in bytes.enumerated() { put(d, i, b, n: n, exact: exact) }
            return done(Expr.const_(d, pw))
        case "strlen":
            let p = ptr(arg(0))
            let limit = 64
            view.s.freshCount += 1
            var r: Expr = Expr.sym("strlen#\(view.s.freshCount)@\(insn.address.hex)", pw)
            var bytes: [Expr] = []
            for i in 0..<limit {
                let b = view.loadConcrete(p &+ UInt64(i), 1)
                bytes.append(b)
                if b.constValue == 0 { break }
            }
            // The first zero byte decides; past `limit` bytes the length is unknown.
            for (i, b) in bytes.enumerated().reversed() { r = Expr.ite(Expr.eq(b, Expr.const_(0, 8)), Expr.const_(i, pw), r) }
            return done(r)
        default:
            return nil
        }
    }

    // MARK: Skipped calls

    /// A skipped call may write memory behind its pointer arguments and overwrites caller-saved
    /// registers: both become fresh symbols.
    func havocForSkippedCall(_ s: SymState, site: Address) -> SymState {
        var view = View(s: s, ctx: self)
        if options.havocPointerArguments > 0 {
            let nargs = abi.argumentRegisters.count + (abi.stackArguments != nil && abi.argumentRegisters.isEmpty ? 4 : 0)
            let sp = readReg(abi.stackPointer, &view).constValue.map { UInt64(truncatingIfNeeded: $0) }
            let frameTop = view.s.frameTops.last ?? entrySP
            for i in 0..<nargs {
                guard let p = argument(i, &view).constValue.map({ UInt64(truncatingIfNeeded: $0) }) else { continue }
                var end: UInt64 = 0
                let want = p &+ UInt64(options.havocPointerArguments)
                if p >= abi.stackLow && p < abi.stackTop {
                    // The caller's frame only: never its return address or the frames above it.
                    guard abi.stackGrowsDown, let sp, p >= sp, p < frameTop else { continue }
                    end = min(want, frameTop)
                } else if let r = view.s.regions.first(where: { p >= $0.base && p - $0.base < $0.size }) {
                    end = min(want, r.base &+ r.size)
                } else if let seg = program.image.segment(containing: p), seg.protection.contains(.write), !seg.protection.contains(.execute) {
                    end = min(want, seg.range.upperBound)
                } else {
                    continue
                }
                view.s.freshCount += 1
                let tag = "havoc#\(view.s.freshCount)@\(site.hex)"
                var a = p
                while a < end {
                    view.storeConcrete(a, Expr.sym("\(tag)[\(a &- p)]", 8))
                    a &+= 1
                }
            }
        }
        if options.clobberCallerSaved {
            for r in clobberRegisters {
                view.s.freshCount += 1
                let name = registerName(offset: r.offset, size: Int(r.size))?.lowercased() ?? r.offset.hex
                writeReg(r, Expr.sym("clob_\(name)#\(view.s.freshCount)@\(site.hex)", 8 * min(Int(r.size), 16)), &view)
            }
        }
        return view.s
    }
}
