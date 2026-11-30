import Synchronization

/// The SLEIGH AARCH64 register/space layout the native AArch64 lifter emits into, read once per
/// language from a SLEIGH engine so native p-code uses exactly SLEIGH's varnodes (register
/// offsets and sizes, flag registers, user-op indices). Immutable after construction; shared.
public final class AArch64Registers: Sendable {
    public let languageID: String
    /// Architecture description for `NInstructionSource.arch` (same as `SleighInstructionSource`).
    public let arch: NArch
    public let constSpace: Int32
    let registerSpace: Int32
    let uniqueSpace: Int32
    let ramSpace: Int32
    /// Constant carried by LOAD/STORE to select `ram` (registered in `arch.spaceIDs`).
    let ramSpaceID: UInt64

    let pc: Varnode
    let sp: Varnode
    let wsp: Varnode
    /// x0…x30 (8 bytes) and w0…w30 (4 bytes, same offsets).
    let x: [Varnode]
    let w: [Varnode]
    let ng, zr, cy, ov, tmpNG, tmpZR, tmpCY, tmpOV: Varnode
    let tmpLdW, tmpLdX, tmpStW, tmpStX: Varnode
    /// Register-space offset of z0/q0/d0… (vector register n is at `vBase + n * vStride`).
    let vBase: UInt64
    let vStride: UInt64
    /// Full SIMD register size (z registers).
    let vSize: Int32
    /// Offset of SLEIGH's SIMD scratch register TMPQ1 (TMPQk/TMPDk at +0x20 steps).
    let tmpQBase: UInt64

    public let names: [Varnode: String]
    /// Shared one-element input lists for every register and the common constants, so most
    /// single-input ops (COPY/ZEXT of a register, flag commits, SIMD zeroing) allocate nothing.
    let singleInputs: [Varnode: [Varnode]]
    /// Arithmetic-indexed shared input lists (no hashing): temps and GPRs alone or paired with a
    /// constant 0/1 of their size (flag tests, CBZ, masks), and the constants 0/1.
    let tempSingles: [[Varnode]]
    let tempPairs: [[Varnode]]
    let gprSingles: [[Varnode]]
    let gprPairs: [[Varnode]]
    let constSingles: [[Varnode]]
    /// Shared LOAD input lists `[ram space id, address]` for interned temps, X registers, sp and
    /// tmp_ldXn (indexed like `tempIndex` / `gprIndex`).
    let tempLoads: [[Varnode]]
    let gprLoads: [[Varnode]]
    let spLoad: [Varnode]
    let ldXLoad: [Varnode]
    static let tempSizes: [Int32] = [1, 2, 4, 8, 9, 16]
    /// Native temp layout (see `A64Lifter.tmp`):
    /// `tempBase + bank << 16 + sizeClass << 11 + n * tempStep`.
    /// An offset always has one size (as with SLEIGH), and consecutive instructions use different
    /// banks, so an instruction never clobbers a temp the previous ones left a value in (SLEIGH
    /// reuses temps per constructor, which costs the dataflow passes some forwarding). Kept clear
    /// of SLEIGH's unique offsets (< 0x0100_0000) and of passes' `freshTemp` range
    /// (0x1000_0000 and up).
    static let tempBase: UInt64 = 0x0800_0000
    static let tempStep: UInt64 = 0x20
    public static let tempFamilies: UInt32 = 16
    /// Temps per bank/size that have shared (interned) input lists.
    static let internedTemps = 16
    static let internedSizes: [Int32] = [1, 2, 4, 8]
    @inline(__always) static func family(address: UInt64) -> UInt64 { (address >> 2) % UInt64(tempFamilies) }
    @inline(__always) static func tempOffset(_ n: UInt64, size: Int32, family: UInt64) -> UInt64 {
        tempBase &+ (family << 16) &+ (UInt64(tempSizeCode(size) ?? 7) << 11) &+ n &* tempStep
    }
    /// MRS/MSR system registers SLEIGH names, by op0:op1:CRn:CRm:op2 encoding.
    let systemRead: [UInt16: Varnode]
    let systemWrite: [UInt16: Varnode]
    public let userOpNames: [UInt64: String]
    let userOps: [String: UInt64]

    /// Synthetic LOAD/STORE id for ram: the space index tagged so it can never collide with a
    /// SLEIGH `AddrSpace*` value from a live engine.
    static func syntheticSpaceID(_ index: Int32) -> UInt64 { 0xA640_0000_0000_0000 | UInt64(UInt32(bitPattern: index)) }

    public init?(engine: SleighEngine) {
        guard engine.languageID.hasPrefix("AARCH64:LE:64") else { return nil }
        languageID = engine.languageID
        guard let c = engine.spaces.first(where: { $0.kind == .constant })?.index,
              let r = engine.spaces.first(where: { $0.name == "register" })?.index,
              let u = engine.spaces.first(where: { $0.name == "unique" })?.index else { return nil }
        constSpace = c
        registerSpace = r
        uniqueSpace = u
        ramSpace = engine.codeSpace
        ramSpaceID = Self.syntheticSpaceID(engine.codeSpace)

        var byName: [String: Varnode] = [:]
        var names: [Varnode: String] = [:]
        for reg in engine.allRegisters() {
            byName[reg.name] = reg.varnode
            if names[reg.varnode] == nil, let n = engine.registerName(reg.varnode) { names[reg.varnode] = n }
        }
        func reg(_ n: String) -> Varnode? { byName[n] }
        guard let pc = reg("pc"), let sp = reg("sp"), let wsp = reg("wsp"),
              let ng = reg("NG"), let zr = reg("ZR"), let cy = reg("CY"), let ov = reg("OV"),
              let tng = reg("tmpNG"), let tzr = reg("tmpZR"), let tcy = reg("tmpCY"), let tov = reg("tmpOV"),
              let ldw = reg("tmp_ldWn"), let ldx = reg("tmp_ldXn"), let stw = reg("tmp_stWn"), let stx = reg("tmp_stXn"),
              let z0 = reg("z0") ?? reg("q0"), let z1 = reg("z1") ?? reg("q1"),
              let tq1 = reg("TMPQ1"), let tq2 = reg("TMPQ2"), let td2 = reg("TMPD2"),
              tq2.offset == tq1.offset + 0x20, td2.offset == tq2.offset else { return nil }
        var xs: [Varnode] = [], ws: [Varnode] = []
        for i in 0..<31 {
            guard let xv = reg("x\(i)"), let wv = reg("w\(i)"), xv.size == 8, wv.size == 4, wv.offset == xv.offset else { return nil }
            xs.append(xv); ws.append(wv)
        }
        // Vector registers must be laid out uniformly with q/d/s/h/b aliasing the low bytes.
        let stride = z1.offset &- z0.offset
        for i in 0..<32 {
            let base = z0.offset + UInt64(i) * stride
            for (n, s) in [("q", 16), ("d", 8), ("s", 4), ("h", 2), ("b", 1)] as [(String, Int32)] {
                guard let v = reg("\(n)\(i)"), v.offset == base, v.size == s else { return nil }
            }
        }
        self.pc = pc; self.sp = sp; self.wsp = wsp
        self.ng = ng; self.zr = zr; self.cy = cy; self.ov = ov
        tmpNG = tng; tmpZR = tzr; tmpCY = tcy; tmpOV = tov
        tmpLdW = ldw; tmpLdX = ldx; tmpStW = stw; tmpStX = stx
        x = xs; w = ws
        vBase = z0.offset
        vStride = stride
        vSize = z0.size
        tmpQBase = tq1.offset
        // Partial registers the lifter writes (upper W halves, SIMD zeroing pieces): name them
        // exactly as SLEIGH does.
        var extra: [Varnode] = xs.map { Varnode(space: r, offset: $0.offset + 4, size: 4) }
        for i in 0..<32 {
            let base = z0.offset + UInt64(i) * stride
            for (off, size) in [(1, 7), (2, 6), (4, 4), (8, 8), (16, 8), (24, 8)] as [(UInt64, Int32)] where Int32(off) + size <= z0.size {
                extra.append(Varnode(space: r, offset: base + off, size: size))
            }
        }
        for v in extra where names[v] == nil {
            if let n = engine.registerName(v) { names[v] = n }
        }
        self.names = names
        var singles: [Varnode: [Varnode]] = [:]
        for v in names.keys { singles[v] = [v] }
        for size: Int32 in [1, 2, 4, 6, 7, 8] {
            for value: UInt64 in [0, 1] { let k = Varnode(space: c, offset: value, size: size); singles[k] = [k] }
        }
        var temps: [Varnode] = []
        for fam in 0..<UInt64(Self.tempFamilies) {
            for i in 1...Self.internedTemps {
                for size in Self.internedSizes {
                    temps.append(Varnode(space: u, offset: Self.tempOffset(UInt64(i), size: size, family: fam), size: size))
                }
            }
        }
        singleInputs = singles
        tempSingles = temps.map { [$0] }
        tempPairs = temps.flatMap { v in [0, 1].map { [v, Varnode(space: c, offset: UInt64($0), size: v.size)] } }
        gprSingles = (0..<31).flatMap { [[xs[$0]], [ws[$0]]] }
        gprPairs = (0..<31).flatMap { i in [xs[i], ws[i]].flatMap { v in [0, 1].map { [v, Varnode(space: c, offset: UInt64($0), size: v.size)] } } }
        constSingles = (0..<9).flatMap { size in [0, 1].map { [Varnode(space: c, offset: UInt64($0), size: Int32(size))] } }
        let sid = Varnode(space: c, offset: ramSpaceID, size: 8)
        tempLoads = temps.map { [sid, $0] }
        gprLoads = (0..<31).flatMap { [[sid, xs[$0]], [sid, ws[$0]]] }
        spLoad = [sid, sp]
        ldXLoad = [sid, ldx]
        var sr: [UInt16: Varnode] = [:], sw: [UInt16: Varnode] = [:]
        for (enc, l, n) in aarch64SystemRegisters {
            guard let v = byName[n], v.space == r, v.size == 8 else { continue }
            // An L-specific constructor overrides a generic one for the same encoding.
            if l != 0, l == 1 || sr[enc] == nil { sr[enc] = v }
            if l != 1, l == 0 || sw[enc] == nil { sw[enc] = v }
        }
        systemRead = sr
        systemWrite = sw

        var opNames: [UInt64: String] = [:]
        var ops: [String: UInt64] = [:]
        var i: UInt64 = 0, misses = 0
        while misses < 64 {
            if let n = engine.userOpName(i) { opNames[i] = n; ops[n] = i; misses = 0 } else { misses += 1 }
            i += 1
        }
        userOpNames = opNames
        userOps = ops

        var a = NArch(languageID: engine.languageID, pointerSize: engine.pointerSize, constSpace: c,
                      registerSpace: r, tempSpace: u, ramSpace: engine.codeSpace)
        a.stackPointer = engine.stackPointerVarnode
        a.returnAddress = engine.returnAddressVarnode
        a.spaceIDs[ramSpaceID] = engine.codeSpace
        if let s = a.stackPointer, let n = names[s] { a.registerNames[s] = n }
        arch = a
    }

    /// A private copy of `o` with its own array storage (the interned input lists are retained
    /// and released per lifted op; one table per worker thread keeps those reference counts off
    /// shared cache lines).
    public init(copying o: AArch64Registers) {
        func fresh(_ a: [Varnode]) -> [Varnode] { a.map { $0 } }
        func fresh(_ a: [[Varnode]]) -> [[Varnode]] { a.map(fresh) }
        languageID = o.languageID
        arch = o.arch
        constSpace = o.constSpace; registerSpace = o.registerSpace; uniqueSpace = o.uniqueSpace
        ramSpace = o.ramSpace; ramSpaceID = o.ramSpaceID
        pc = o.pc; sp = o.sp; wsp = o.wsp
        x = fresh(o.x); w = fresh(o.w)
        ng = o.ng; zr = o.zr; cy = o.cy; ov = o.ov
        tmpNG = o.tmpNG; tmpZR = o.tmpZR; tmpCY = o.tmpCY; tmpOV = o.tmpOV
        tmpLdW = o.tmpLdW; tmpLdX = o.tmpLdX; tmpStW = o.tmpStW; tmpStX = o.tmpStX
        vBase = o.vBase; vStride = o.vStride; vSize = o.vSize; tmpQBase = o.tmpQBase
        names = o.names
        singleInputs = o.singleInputs.mapValues(fresh)
        tempSingles = fresh(o.tempSingles); tempPairs = fresh(o.tempPairs)
        gprSingles = fresh(o.gprSingles); gprPairs = fresh(o.gprPairs)
        constSingles = fresh(o.constSingles)
        tempLoads = fresh(o.tempLoads); gprLoads = fresh(o.gprLoads)
        spLoad = fresh(o.spLoad); ldXLoad = fresh(o.ldXLoad)
        systemRead = o.systemRead; systemWrite = o.systemWrite
        userOpNames = o.userOpNames; userOps = o.userOps
    }

    // MARK: Shared cache (one table per language)

    private static let cache = Mutex<[String: AArch64Registers]>([:])

    /// The cached table for `languageID`, if one was built.
    public static func cached(_ languageID: String) -> AArch64Registers? { cache.withLock { $0[languageID] } }

    /// The cached table, or one built from `engine` (and cached). nil for non-AArch64 engines.
    public static func shared(engine: SleighEngine) -> AArch64Registers? {
        if let t = cached(engine.languageID) { return t }
        guard let t = AArch64Registers(engine: engine) else { return nil }
        return cache.withLock { c in
            if let existing = c[engine.languageID] { return existing }
            c[engine.languageID] = t
            return t
        }
    }

    @inline(__always) static func tempSizeCode(_ s: Int32) -> Int? {
        switch s {
        case 1: 0
        case 2: 1
        case 4: 2
        case 8: 3
        case 9: 4
        case 16: 5
        default: nil
        }
    }

    /// Index of a temp/GPR varnode in the arithmetic tables (temp: i*6+size; GPR: n*2+(w?1:0)).
    @inline(__always) func tempIndex(_ v: Varnode) -> Int? {
        guard v.space == uniqueSpace, v.offset > Self.tempBase, let sc = Self.tempSizeCode(v.size), sc < 4 else { return nil }
        let rel = v.offset - Self.tempBase
        let fam = rel >> 16, within = rel & 0xffff
        guard fam < UInt64(Self.tempFamilies), within >> 11 == UInt64(sc) else { return nil }
        let n = (within & 0x7ff) / Self.tempStep
        guard within & (Self.tempStep - 1) == 0, n >= 1, n <= UInt64(Self.internedTemps) else { return nil }
        return (Int(fam) * Self.internedTemps + Int(n - 1)) * 4 + sc
    }
    @inline(__always) func gprIndex(_ v: Varnode) -> Int? {
        guard v.space == registerSpace, v.offset >= x[0].offset, v.offset <= x[30].offset,
              (v.offset - x[0].offset) % 8 == 0, v.size == 8 || v.size == 4 else { return nil }
        return Int((v.offset - x[0].offset) / 8) * 2 + (v.size == 4 ? 1 : 0)
    }

    /// Shared one-element input list for `a`, if interned.
    @inline(__always) func single(_ a: Varnode) -> [Varnode]? {
        if let i = gprIndex(a) { return gprSingles[i] }
        if let i = tempIndex(a) { return tempSingles[i] }
        if a.space == constSpace { return a.offset <= 1 && a.size <= 8 ? constSingles[Int(a.size) * 2 + Int(a.offset)] : nil }
        return singleInputs[a]
    }

    /// Shared LOAD input list for address `a`, if interned.
    @inline(__always) func loadInputs(_ a: Varnode) -> [Varnode]? {
        if let i = tempIndex(a) { return tempLoads[i] }
        if let i = gprIndex(a) { return gprLoads[i] }
        if a == sp { return spLoad }
        if a == tmpLdX { return ldXLoad }
        return nil
    }

    /// Shared two-element input list for (`a`, constant 0/1 of `a`'s size), if interned.
    @inline(__always) func pair(_ a: Varnode, _ b: Varnode) -> [Varnode]? {
        guard b.space == constSpace, b.offset <= 1, b.size == a.size else { return nil }
        if let i = gprIndex(a) { return gprPairs[i * 2 + Int(b.offset)] }
        if let i = tempIndex(a), a.size <= 8 { return tempPairs[i * 2 + Int(b.offset)] }
        return nil
    }

    @inline(__always) func v(_ n: Int, _ size: Int32) -> Varnode {
        Varnode(space: registerSpace, offset: vBase &+ UInt64(n) &* vStride, size: size)
    }
}
