import SeeCore
import SeeLoaders
import Foundation

/// Objective-C / C blocks (`^{ … }`): finds block literals and names their invoke functions the
/// way clang does (`__main_block_invoke`, `__main_block_invoke_2`, `__15-[Foo bar:]_block_invoke`),
/// which turns the anonymous `sub_…` bodies of a stripped binary into readable names.
///
/// A block literal starts `{ isa, int32 flags, int32 reserved, invoke, descriptor, captures… }`.
/// - Global blocks live in data with `isa` bound to `_NSConcreteGlobalBlock`; they are found while
///   seeding (`seed`) and their invoke functions become function seeds.
/// - Stack blocks are built in a function's frame: `isa` (loaded from the `_NSConcreteStackBlock`
///   GOT slot) is stored at some slot S and the invoke address at S+16 (`stackBlockInvokes`,
///   AArch64 only). They are found after descent, since they depend on the enclosing function.
///
/// Names are applied once descent finishes (`name`), through `Program.addAutoNames`, so symbol
/// table, Objective-C, metadata and user names always win.
enum Blocks {
    struct GlobalLiteral: Sendable, Hashable {
        var address: Address
        var invoke: Address
        var descriptor: Address?
    }

    /// A block literal built on the stack of `function`; `site` is the instruction storing `isa`.
    struct StackSite: Sendable, Hashable {
        var function: Address
        var site: Address
        var invoke: Address
        var descriptor: Address?
    }

    static let blockIsGlobal: UInt32 = 1 << 28

    static func isRuntimeSymbol(_ name: String, _ base: String) -> Bool {
        name.drop { $0 == "_" } == base
    }

    /// Indices into `image.importNames` bound to the given runtime class (`NSConcreteGlobalBlock`…).
    static func importIndices(_ image: LoadedImage, _ base: String) -> Set<Int> {
        var s = Set<Int>()
        for (i, n) in image.importNames.enumerated() where isRuntimeSymbol(n, base) { s.insert(i) }
        return s
    }

    /// Slots bound to `base` (GOT entries for code, `isa` words for global literals).
    static func boundSlots(_ image: LoadedImage, _ base: String) -> [Address] {
        let idx = importIndices(image, base)
        guard !idx.isEmpty else { return [] }
        var out: [Address] = []
        for (a, f) in image.fixups { if case .bind(let i, _) = f, idx.contains(i) { out.append(a) } }
        return out.sorted()
    }

    // MARK: Global blocks

    static func globalLiterals(in image: LoadedImage) -> [GlobalLiteral] {
        let ptr = UInt64(image.architecture.pointerSize)
        var out: [GlobalLiteral] = []
        for a in boundSlots(image, "NSConcreteGlobalBlock") {
            guard image.section(containing: a)?.kind != .code,
                  let flags = image.readInteger(UInt32.self, at: a + ptr), flags & blockIsGlobal != 0,
                  let invoke = image.pointer(at: a + ptr + 8), image.isExecutable(invoke) else { continue }
            let d = image.pointer(at: a + 2 * ptr + 8)
            out.append(GlobalLiteral(address: a, invoke: invoke, descriptor: d.flatMap { image.isMapped($0) ? $0 : nil }))
        }
        return out
    }

    /// Seeding: global block invoke functions become function seeds. Returns the literals so the
    /// naming pass can attribute them to the functions that reference them.
    static func seed(image: LoadedImage, functionSeeds: inout Set<Address>) -> [GlobalLiteral] {
        let globals = globalLiterals(in: image)
        for g in globals { functionSeeds.insert(g.invoke) }
        return globals
    }

    // MARK: Stack blocks (AArch64)

    private enum Value: Equatable {
        case const(UInt64)
        case stackIsa
        case frame(base: UInt8, offset: Int64) // base 31 = sp, 29 = x29
    }

    private struct Slot: Hashable { var base: UInt8; var offset: Int64 }

    /// Stack block literals built in `functions`. Only functions with a reference to an
    /// `_NSConcreteStackBlock` GOT slot are decoded.
    static func stackSites(image: LoadedImage, results: some Sequence<Analyzer.FunctionResult>) -> [StackSite] {
        guard image.architecture == .arm64 || image.architecture == .arm64e else { return [] }
        let isaSlots = Set(boundSlots(image, "NSConcreteStackBlock"))
        guard !isaSlots.isEmpty else { return [] }
        var out: [StackSite] = []
        for r in results where r.refs.contains(where: { isaSlots.contains($0.to) }) {
            out.append(contentsOf: stackSites(image: image, function: r.function, isaSlots: isaSlots))
        }
        return out.sorted { ($0.function, $0.site) < ($1.function, $1.site) }
    }

    static func stackSites(image: LoadedImage, function f: FunctionInfo, isaSlots: Set<Address>) -> [StackSite] {
        var regs = [Value?](repeating: nil, count: 32)
        // Most recent store per frame slot: (value, sequence number).
        var stores: [Slot: (Value, Int)] = [:]
        // isa stores waiting for their invoke: slot → (site, sequence number).
        var pending: [Slot: (Address, Int)] = [:]
        var found: [Address: StackSite] = [:] // by site
        var seq = 0
        var prevEnd: Address?

        func isCode(_ v: Value?) -> Address? {
            if case .const(let c)? = v, image.isExecutable(c) { return c }
            return nil
        }
        func isData(_ v: Value?) -> Address? {
            if case .const(let c)? = v, image.isMapped(c), !image.isExecutable(c) { return c }
            return nil
        }
        func slot(_ n: UInt32, _ imm: Int64) -> Slot? {
            if n == 31 || n == 29 { return Slot(base: UInt8(n), offset: imm) }
            if case .frame(let b, let o)? = regs[Int(n)] { return Slot(base: b, offset: o + imm) }
            return nil
        }
        // Matched literals by isa slot, so a descriptor stored after the invoke can be attached.
        var matched: [Slot: Address] = [:]
        func match(_ isa: Slot, site: Address, invoke: Address) {
            var d: Address?
            if let (v, _) = stores[Slot(base: isa.base, offset: isa.offset + 24)] { d = isData(v) }
            found[site] = StackSite(function: f.address, site: site, invoke: invoke, descriptor: d)
            pending[isa] = nil
            matched[isa] = site
        }
        func resetFrame() { stores.removeAll(); pending.removeAll(); matched.removeAll() }
        func store(_ s: Slot, _ v: Value?, at a: Address) {
            seq += 1
            guard let v else { stores[s] = nil; return }
            if v == .stackIsa {
                // The invoke may already be in place (stored after this slot's previous isa).
                let inv = Slot(base: s.base, offset: s.offset + 16)
                let prevIsa = stores[s].map { $0.0 == .stackIsa ? $0.1 : 0 } ?? 0
                stores[s] = (v, seq)
                matched[s] = nil
                if let (iv, iseq) = stores[inv], iseq > prevIsa, let c = isCode(iv) { match(s, site: a, invoke: c) }
                else { pending[s] = (a, seq) }
                return
            }
            stores[s] = (v, seq)
            if let c = isCode(v), let (site, _) = pending[Slot(base: s.base, offset: s.offset - 16)] {
                match(Slot(base: s.base, offset: s.offset - 16), site: site, invoke: c)
            } else if let d = isData(v), let site = matched[Slot(base: s.base, offset: s.offset - 24)], found[site]?.descriptor == nil {
                found[site]?.descriptor = d
            }
        }
        func clobberCall() {
            for i in 0...18 { regs[i] = nil }
            regs[30] = nil
        }

        for b in f.blocks.sorted(by: { $0.start < $1.start }) {
            if prevEnd != b.start { regs = [Value?](repeating: nil, count: 32) }
            var a = b.start
            for len in b.lengths {
                defer { a += UInt64(len) }
                guard len == 4, let w = image.readInteger(UInt32.self, at: a) else { continue }
                let rd = Int(w & 31), rn = (w >> 5) & 31, rt2 = Int((w >> 10) & 31)
                if w & 0x9F00_0000 == 0x9000_0000 { // ADRP
                    let imm = (Int64(((w >> 5) & 0x7FFFF) << 2 | (w >> 29) & 3) << 43) >> 31
                    regs[rd] = .const(UInt64(bitPattern: Int64(bitPattern: a & ~0xFFF) &+ imm))
                } else if w & 0x9F00_0000 == 0x1000_0000 { // ADR
                    let imm = (Int64(((w >> 5) & 0x7FFFF) << 2 | (w >> 29) & 3) << 43) >> 43
                    regs[rd] = .const(UInt64(bitPattern: Int64(bitPattern: a) &+ imm))
                } else if w & 0x1F80_0000 == 0x1100_0000, w & 0x8000_0000 != 0 { // ADD/SUB (imm), 64-bit
                    let isSub = w & 0x4000_0000 != 0, setsFlags = w & 0x2000_0000 != 0
                    var imm = Int64((w >> 10) & 0xFFF)
                    if w & 0x0040_0000 != 0 { imm <<= 12 }
                    if isSub { imm = -imm }
                    if setsFlags { if rd != 31 { regs[rd] = nil }; continue }
                    if rd == 31 { // sp changes: frame slots move
                        resetFrame()
                        continue
                    }
                    let src: Value? = (rn == 31 || rn == 29) ? .frame(base: UInt8(rn), offset: 0) : regs[Int(rn)]
                    switch src {
                    case .const(let c)?: regs[rd] = .const(UInt64(bitPattern: Int64(bitPattern: c) &+ imm))
                    case .frame(let base, let o)?: regs[rd] = .frame(base: base, offset: o + imm)
                    default: regs[rd] = nil
                    }
                } else if w & 0xFFE0_FFE0 == 0xAA00_03E0 { // MOV Xd, Xm
                    let rm = Int((w >> 16) & 31)
                    regs[rd] = rm == 31 ? nil : regs[rm]
                } else if w & 0xFFFF_C000 == 0xDAC1_0000 { // PAC*/AUT*: value unchanged
                    continue
                } else if w & 0xFFC0_0000 == 0xF940_0000 { // LDR Xt, [Xn, #imm]
                    var v: Value?
                    let off = Int64((w >> 10) & 0xFFF) * 8
                    if case .const(let c)? = regs[Int(rn)] {
                        if isaSlots.contains(c &+ UInt64(off)) { v = .stackIsa }
                    } else if let s = slot(rn, off) {
                        v = stores[s]?.0 // reload of a spilled value (-O0)
                    }
                    if rd != 31 { regs[rd] = v }
                } else if w & 0xFFE0_0C00 == 0xF840_0000 { // LDUR Xt, [Xn, #simm9]
                    let v = slot(rn, Int64(Int32(bitPattern: w << 11) >> 23)).flatMap { stores[$0]?.0 }
                    if rd != 31 { regs[rd] = v }
                } else if w & 0xFFC0_0000 == 0xF900_0000 { // STR Xt, [Xn, #imm]
                    if let s = slot(rn, Int64((w >> 10) & 0xFFF) * 8) {
                        let v = rd == 31 ? nil : regs[rd]
                        store(s, v, at: a)
                    }
                } else if w & 0xFFE0_0C00 == 0xF800_0000 { // STUR Xt, [Xn, #simm9]
                    if let s = slot(rn, Int64(Int32(bitPattern: w << 11) >> 23)) {
                        let v = rd == 31 ? nil : regs[rd]
                        store(s, v, at: a)
                    }
                } else if w & 0xFE40_0000 == 0xA800_0000 { // STP X (post/offset/pre)
                    let mode = (w >> 23) & 3 // 1 post, 2 offset, 3 pre
                    let imm = Int64(Int32(bitPattern: w << 10) >> 25) * 8
                    if rn == 31 && mode != 2 {
                        resetFrame()
                        continue
                    }
                    if mode == 2, let s = slot(rn, imm) {
                        let v1 = rd == 31 ? nil : regs[rd], v2 = rt2 == 31 ? nil : regs[rt2]
                        store(s, v1, at: a)
                        let s2 = Slot(base: s.base, offset: s.offset + 8)
                        store(s2, v2, at: a)
                    } else if mode != 2, rn != 31 {
                        regs[Int(rn)] = nil
                    }
                } else if w & 0xFC00_0000 == 0x9400_0000 { // BL
                    clobberCall()
                } else if w & 0xFE00_0000 == 0xD600_0000, (w >> 21) & 0xF == 1 { // BLR / BLRAA…
                    clobberCall()
                } else if w & 0x0A00_0000 == 0x0800_0000, w & 0x0040_0000 != 0, w & 0x0400_0000 == 0 { // other GPR loads
                    if rd != 31 { regs[rd] = nil }
                    if w & 0x3800_0000 == 0x2800_0000 { regs[rt2] = nil } // LDP
                } else if w & 0x1C00_0000 == 0x1000_0000 || w & 0x0E00_0000 == 0x0A00_0000 { // other data processing
                    if rd != 31 { regs[rd] = nil }
                }
            }
            prevEnd = b.end
        }
        return found.values.sorted { $0.site < $1.site }
    }

    /// Invoke addresses of stack blocks in `results` (used to seed functions descent missed).
    static func stackBlockInvokes(image: LoadedImage, results: some Sequence<Analyzer.FunctionResult>) -> Set<Address> {
        Set(stackSites(image: image, results: results).map(\.invoke))
    }

    // MARK: Naming

    struct Occurrence: Hashable {
        var enclosing: Address?
        var site: Address
        var invoke: Address
        var descriptor: Address?
        var literal: Address?
    }

    /// The clang base name for blocks inside a function named `name` (`main`, `15-[Foo bar:]`).
    /// A block invoke's own blocks share their top-level function's base.
    static func base(forEnclosingName name: String) -> String {
        if let b = invokeBase(name) { return b }
        if name.hasPrefix("-[") || name.hasPrefix("+[") { return "\(name.utf8.count)\(name)" }
        return name
    }

    /// `__main_block_invoke_2` → `main`; nil if `name` is not a block invoke name.
    static func invokeBase(_ name: String) -> String? {
        var n = Substring(name)
        guard n.hasPrefix("__") else { return nil }
        n = n.dropFirst(2)
        if let r = n.range(of: "_block_invoke", options: .backwards) {
            let tail = n[r.upperBound...]
            guard tail.isEmpty || (tail.first == "_" && tail.dropFirst().allSatisfy(\.isNumber) && tail.count > 1) else { return nil }
            let b = n[..<r.lowerBound]
            return b.isEmpty ? nil : String(b)
        }
        return nil
    }

    static func invokeName(base: String, index: Int) -> String {
        index == 1 ? "__\(base)_block_invoke" : "__\(base)_block_invoke_\(index)"
    }

    /// Names block invoke functions, descriptors and global literals after descent. Nothing that
    /// already has a name other than `sub_…` is renamed.
    static func name(program: Program, globals: [GlobalLiteral], results: [Address: Analyzer.FunctionResult]) {
        let image = program.image
        var occurrences: [Occurrence] = []
        let sorted = results.keys.sorted().map { results[$0]! }
        for s in stackSites(image: image, results: sorted) {
            occurrences.append(Occurrence(enclosing: s.function, site: s.site, invoke: s.invoke, descriptor: s.descriptor, literal: nil))
        }
        if !globals.isEmpty {
            let byLiteral = Dictionary(globals.map { ($0.address, $0) }, uniquingKeysWith: { a, _ in a })
            var referenced = Set<Address>()
            for r in sorted {
                for x in r.refs {
                    guard let g = byLiteral[x.to], !referenced.contains(g.address) else { continue }
                    referenced.insert(g.address)
                    occurrences.append(Occurrence(enclosing: r.function.address, site: x.from, invoke: g.invoke,
                                                  descriptor: g.descriptor, literal: g.address))
                }
            }
            for g in globals where !referenced.contains(g.address) {
                occurrences.append(Occurrence(enclosing: nil, site: g.address, invoke: g.invoke, descriptor: g.descriptor, literal: g.address))
            }
        }
        guard !occurrences.isEmpty else { return }
        let named = assignNames(occurrences, existingName: { a in
            guard let s = program.symbol(at: a) else { return nil }
            return s.source == .auto && s.name.hasPrefix("sub_") ? nil : s.displayName
        }, functionName: { a in program.symbol(at: a)?.displayName ?? "sub_\(String(a, radix: 16))" },
           isTaken: { program.resolve($0) != nil })

        // Data: descriptors and global literals.
        var data: [NamedAddress] = []
        var literalIndex = 0
        for g in globals.sorted(by: { $0.address < $1.address }) {
            literalIndex += 1
            let n = "__block_literal_global_\(literalIndex)"
            data.append(NamedAddress(address: g.address, name: n, displayName: n, source: .auto, isFunction: false))
        }
        var seenDescriptor = Set<Address>()
        for o in occurrences.sorted(by: { $0.site < $1.site }) {
            guard let d = o.descriptor, seenDescriptor.insert(d).inserted else { continue }
            let invoke = named[o.invoke] ?? program.symbol(at: o.invoke)?.displayName ?? ""
            let suffix = invoke.hasPrefix("__") ? String(invoke.dropFirst(2)) : invoke
            guard !suffix.isEmpty else { continue }
            let n = "__block_descriptor_\(suffix)"
            data.append(NamedAddress(address: d, name: n, displayName: n, source: .auto, isFunction: false))
        }
        var fns: [NamedAddress] = []
        for (a, n) in named.sorted(by: { $0.key < $1.key }) {
            fns.append(NamedAddress(address: a, name: n, displayName: n, source: .auto, isFunction: true))
        }
        program.addAutoNames(fns + data)
    }

    /// Pure naming core (unit-tested): clang-style names for every occurrence whose invoke has no
    /// name yet. Blocks are numbered per base in site order; blocks nested in a block invoke are
    /// numbered after their parent's base, once the parent has a name.
    static func assignNames(_ occurrences: [Occurrence], existingName: (Address) -> String?,
                            functionName: (Address) -> String, isTaken: (String) -> Bool) -> [Address: String] {
        // One occurrence per invoke (prefer one with a known enclosing function, then the first site).
        var byInvoke: [Address: Occurrence] = [:]
        for o in occurrences.sorted(by: { ($0.enclosing == nil ? 1 : 0, $0.site) < ($1.enclosing == nil ? 1 : 0, $1.site) })
            where byInvoke[o.invoke] == nil { byInvoke[o.invoke] = o }
        var names: [Address: String] = [:]
        var used = Set<String>()
        var counters: [String: Int] = [:]
        var remaining = byInvoke.values.filter { existingName($0.invoke) == nil }
        func next(_ base: String) -> String {
            var i = counters[base, default: 0]
            while true {
                i += 1
                let n = invokeName(base: base, index: i)
                if !used.contains(n), !isTaken(n) { counters[base] = i; used.insert(n); return n }
            }
        }
        while !remaining.isEmpty {
            let unnamed = Set(remaining.map(\.invoke))
            // Ready: the enclosing function is not itself a still-unnamed invoke.
            var ready = remaining.filter { o in o.enclosing.map { !unnamed.contains($0) || $0 == o.invoke } ?? true }
            if ready.isEmpty { ready = remaining } // cycle: give up on nesting order
            let readySet = Set(ready.map(\.invoke))
            remaining.removeAll { readySet.contains($0.invoke) }
            var groups: [String: [Occurrence]] = [:]
            var orphans: [Occurrence] = []
            for o in ready {
                guard let e = o.enclosing, e != o.invoke else { orphans.append(o); continue }
                let encl = names[e] ?? existingName(e) ?? functionName(e)
                groups[base(forEnclosingName: encl), default: []].append(o)
            }
            for (b, list) in groups.sorted(by: { $0.key < $1.key }) {
                for o in list.sorted(by: { $0.site < $1.site }) { names[o.invoke] = next(b) }
            }
            for o in orphans.sorted(by: { $0.invoke < $1.invoke }) {
                let n = "__block_invoke_\(String(o.invoke, radix: 16))"
                if !isTaken(n) { names[o.invoke] = n }
            }
        }
        return names
    }
}
