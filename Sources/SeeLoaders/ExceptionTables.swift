public import SeeCore
import Foundation
import Synchronization

// Native exception-handling tables, read from the mapped image (docs/exceptions.md):
//
// - Itanium C++ ABI (ELF, Mach-O): `.eh_frame` / `__eh_frame` CIEs and FDEs give each function's
//   range, personality routine and LSDA pointer; Mach-O `__unwind_info` (compact unwind) gives
//   ranges, personalities and LSDAs for the rest and doubles as a function-start table. The LSDA
//   (`.gcc_except_table`, `__gcc_except_tab`) holds the call-site table (try ranges and landing
//   pads), the action table and the type table (typeinfo pointers of catch clauses).
// - Windows x64 / ARM64: `.pdata` RUNTIME_FUNCTIONs and their UNWIND_INFO / `.xdata` records give
//   each function's range and language handler. `__C_specific_handler` scope tables describe
//   `__try`/`__except`/`__finally`; `__CxxFrameHandler3` FuncInfo describes C++ try blocks
//   (IP-to-state map, try-block map, catch handler arrays with TypeDescriptors).
//
// Everything here is addresses and raw names; SeeAnalysis turns names into C++ types.

/// Which runtime convention a function's exception data follows.
public enum EHScheme: String, Sendable, Codable, Hashable {
    /// Itanium C++ ABI LSDA (GCC/Clang on ELF and Mach-O).
    case itanium
    /// Windows structured exception handling scope table (`__C_specific_handler`).
    case seh
    /// MSVC C++ `__CxxFrameHandler3` FuncInfo.
    case msvcCXX = "msvc-c++"
    /// MSVC C++ `__CxxFrameHandler4` (compressed FuncInfo4; try blocks are not decoded).
    case msvcFH4 = "msvc-c++-fh4"
    /// A personality / language handler whose data format See does not know.
    case unknown
}

public enum EHHandlerKind: String, Sendable, Codable, Hashable {
    /// `catch (T)`.
    case `catch`
    /// `catch (...)`.
    case catchAll = "catch_all"
    /// Destructors / cleanups run while unwinding (Itanium action 0 or filter 0).
    case cleanup
    /// Dynamic exception specification (`throw(A, B)`; Itanium negative filter).
    case exceptionSpec = "exception_spec"
    /// SEH `__except (filter) { body }`.
    case except
    /// SEH `__finally { body }`.
    case finally
}

public struct EHHandler: Sendable, Codable, Hashable {
    public var kind: EHHandlerKind
    /// Where control goes: the Itanium landing pad, the MSVC catch funclet, the SEH `__except`
    /// body or `__finally` funclet.
    public var address: Address?
    /// SEH filter function (nil when the filter is a constant).
    public var filter: Address?
    /// SEH constant filter (1 = EXCEPTION_EXECUTE_HANDLER, 0 = CONTINUE_SEARCH, -1 = CONTINUE_EXECUTION).
    public var filterConstant: Int32?
    /// Itanium `std::type_info` object or MSVC TypeDescriptor of the caught type.
    public var typeInfo: Address?
    /// Raw name of the caught type: a typeinfo symbol (`_ZTISt9exception`), an import name, a
    /// `_ZTS…` type-name string, or an MSVC decorated descriptor name (`.?AVfoo@@`).
    public var typeName: String?
    /// MSVC: frame offset of the catch object (`dispCatchObj`).
    public var catchObjectOffset: Int32?
    /// MSVC: HandlerType adjectives (const/volatile/reference bits).
    public var adjectives: UInt32?

    public init(kind: EHHandlerKind, address: Address? = nil, filter: Address? = nil, filterConstant: Int32? = nil,
                typeInfo: Address? = nil, typeName: String? = nil, catchObjectOffset: Int32? = nil, adjectives: UInt32? = nil) {
        self.kind = kind
        self.address = address
        self.filter = filter
        self.filterConstant = filterConstant
        self.typeInfo = typeInfo
        self.typeName = typeName
        self.catchObjectOffset = catchObjectOffset
        self.adjectives = adjectives
    }
}

/// One protected range and what happens when an exception leaves it.
public struct EHTryRegion: Sendable, Codable, Hashable {
    public var start: Address
    public var end: Address
    /// Itanium: the landing pad all handlers share. Nil for other schemes.
    public var landingPad: Address?
    /// Handlers in the order the runtime tries them.
    public var handlers: [EHHandler]
    /// MSVC C++: the try block's state range (`tryLow...tryHigh`).
    public var states: ClosedRange<Int32>?

    public init(start: Address, end: Address, landingPad: Address? = nil, handlers: [EHHandler], states: ClosedRange<Int32>? = nil) {
        self.start = start
        self.end = end
        self.landingPad = landingPad
        self.handlers = handlers
        self.states = states
    }

    public var range: Range<Address> { start..<max(start, end) }
    /// Every address control can reach from this region by an exception.
    public var targets: [Address] {
        var out: [Address] = []
        if let l = landingPad { out.append(l) }
        for h in handlers { if let a = h.address, !out.contains(a) { out.append(a) } }
        return out
    }
}

/// The exception-handling facts for one function.
public struct FunctionEHInfo: Sendable, Codable, Hashable {
    public var start: Address
    public var end: Address
    public var scheme: EHScheme
    /// Personality routine (Itanium) or language-specific handler (Windows), when it resolves.
    public var personality: Address?
    /// Its name (symbol or import), when known.
    public var personalityName: String?
    /// LSDA (Itanium) or language-specific data (Windows: scope table / FuncInfo).
    public var lsda: Address?
    /// Where the function's unwind record came from: `eh_frame`, `unwind_info` or `pdata`.
    public var source: String
    public var regions: [EHTryRegion]
    /// Windows: the function whose try block this funclet (catch, `__finally`, filter) handles.
    public var parent: Address?

    public init(start: Address, end: Address, scheme: EHScheme, personality: Address? = nil, personalityName: String? = nil,
                lsda: Address? = nil, source: String, regions: [EHTryRegion] = [], parent: Address? = nil) {
        self.start = start
        self.end = end
        self.scheme = scheme
        self.personality = personality
        self.personalityName = personalityName
        self.lsda = lsda
        self.source = source
        self.regions = regions
        self.parent = parent
    }

    public var range: Range<Address> { start..<max(start, end) }
    /// Every handler / landing pad address, deduplicated, in region order.
    public var handlerAddresses: [Address] {
        var seen = Set<Address>(), out: [Address] = []
        for r in regions { for t in r.targets where seen.insert(t).inserted { out.append(t) } }
        return out
    }
}

/// Every function's exception data plus the unwind tables' function ranges.
public struct ExceptionTables: Sendable {
    /// Functions with a personality, LSDA, handler or funclet role, sorted by start.
    public var functions: [FunctionEHInfo] = []
    /// Every function range the unwind tables describe (with or without EH data), sorted.
    public var unwindRanges: [Range<Address>] = []
    /// Function starts the unwind tables add (compact unwind entries, handler funclets).
    public var functionStarts: [Address] = []
    /// Problems found while parsing (truncated tables, unknown encodings).
    public var warnings: [String] = []
    /// Handler code recursive descent must start inside each function (see `computeDescentRoots`).
    public var descentRoots: [Address: [Address]] = [:]

    public init() {}

    public var isEmpty: Bool { functions.isEmpty }

    /// The EH record of the function starting at `start`.
    public func function(at start: Address) -> FunctionEHInfo? {
        let i = lowerBound(start)
        return i < functions.count && functions[i].start == start ? functions[i] : nil
    }

    /// The EH record whose range contains `address`.
    public func function(containing address: Address) -> FunctionEHInfo? {
        var i = lowerBound(address &+ 1) - 1
        var steps = 0
        while i >= 0, steps < 4 {
            if functions[i].range.contains(address) || functions[i].start == address { return functions[i] }
            i -= 1; steps += 1
        }
        return nil
    }

    /// The unwind range containing `address`.
    public func unwindRange(containing address: Address) -> Range<Address>? {
        var lo = 0, hi = unwindRanges.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if unwindRanges[mid].lowerBound <= address { lo = mid + 1 } else { hi = mid }
        }
        guard lo > 0, unwindRanges[lo - 1].contains(address) else { return nil }
        return unwindRanges[lo - 1]
    }

    private func lowerBound(_ a: Address) -> Int {
        var lo = 0, hi = functions.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if functions[mid].start < a { lo = mid + 1 } else { hi = mid }
        }
        return lo
    }

    /// Handler code recursive descent must start inside each function, keyed by the function
    /// start that owns it: landing pads and `__except` bodies inside the function's own unwind
    /// range, or inside another range (hot/cold splits) when they are not that range's start.
    func computeDescentRoots() -> [Address: [Address]] {
        var out: [Address: [Address]] = [:]
        for f in functions {
            for t in f.handlerAddresses {
                let owner: Address
                if f.range.contains(t) { owner = f.start }
                else if let r = unwindRange(containing: t), r.lowerBound != t { owner = r.lowerBound }
                else { continue }
                guard t != owner else { continue }
                if !(out[owner]?.contains(t) ?? false) { out[owner, default: []].append(t) }
            }
        }
        return out
    }
}

extension LoadedImage {
    /// Exception-handling tables (parsed on first access; empty for formats without them).
    public var exceptionTables: ExceptionTables { exceptionBox.value(for: self) }
}

public final class ExceptionTablesBox: Sendable {
    private let state = Mutex<ExceptionTables?>(nil)
    public init() {}

    func value(for image: LoadedImage) -> ExceptionTables {
        if let v = state.withLock({ $0 }) { return v }
        var parser = ExceptionTableParser(image)
        let parsed = parser.parse()
        return state.withLock { s in
            if let v = s { return v }
            s = parsed
            return parsed
        }
    }
}

// MARK: - Parser

struct ExceptionTableParser {
    let image: LoadedImage
    let ptrSize: Int
    var warnings: [String] = []
    let symbolNames: [Address: String]

    init(_ image: LoadedImage) {
        self.image = image
        ptrSize = image.architecture.pointerSize
        var names: [Address: String] = [:]
        for s in image.symbols where names[s.address] == nil { names[s.address] = s.name }
        symbolNames = names
    }

    mutating func parse() -> ExceptionTables {
        var t = ExceptionTables()
        switch image.format {
        case .elf, .machO:
            parseItanium(&t)
        case .pe:
            parseWindows(&t)
        default:
            return t
        }
        t.functions.sort { $0.start < $1.start }
        var unique: [FunctionEHInfo] = []
        for f in t.functions where unique.last?.start != f.start { unique.append(f) }
        t.functions = unique
        t.unwindRanges.sort { $0.lowerBound < $1.lowerBound }
        t.functionStarts = Array(Set(t.functionStarts.filter { image.isExecutable($0) })).sorted()
        t.warnings += warnings
        t.descentRoots = t.computeDescentRoots()
        return t
    }

    // MARK: Byte access

    func u8(_ a: Address) -> UInt8? { image.bytes(at: a, count: 1)?[0] }
    func u16(_ a: Address) -> UInt16? { image.readInteger(UInt16.self, at: a) }
    func u32(_ a: Address) -> UInt32? { image.readInteger(UInt32.self, at: a) }
    func u64(_ a: Address) -> UInt64? { image.readInteger(UInt64.self, at: a) }
    func i32(_ a: Address) -> Int32? { u32(a).map { Int32(bitPattern: $0) } }

    func uleb(_ a: inout Address) -> UInt64? {
        var v: UInt64 = 0, shift: UInt64 = 0
        for _ in 0..<10 {
            guard let b = u8(a) else { return nil }
            a &+= 1
            if shift < 64 { v |= UInt64(b & 0x7f) << shift }
            shift += 7
            if b & 0x80 == 0 { return v }
        }
        return nil
    }

    func sleb(_ a: inout Address) -> Int64? {
        var v: Int64 = 0, shift: Int64 = 0
        var b: UInt8 = 0
        for _ in 0..<10 {
            guard let x = u8(a) else { return nil }
            b = x
            a &+= 1
            if shift < 64 { v |= Int64(b & 0x7f) << shift }
            shift += 7
            if b & 0x80 == 0 { break }
        }
        if shift < 64, b & 0x40 != 0 { v |= -(Int64(1) << shift) }
        return v
    }

    /// Size in bytes of a fixed-size DW_EH_PE value (0 for LEB128 / omit).
    func encodedSize(_ enc: UInt8) -> Int {
        switch enc & 0x0f {
        case 0x00: ptrSize
        case 0x02, 0x0a: 2
        case 0x03, 0x0b: 4
        case 0x04, 0x0c: 8
        default: 0
        }
    }

    /// A DW_EH_PE-encoded value at `a` (advanced past it). Returns the value after applying the
    /// pc-relative / data-relative / function-relative base, and the raw (unbased) value so
    /// callers can tell "0 = none". The indirect bit (0x80) is left to the caller.
    func readEncoded(_ enc: UInt8, at a: inout Address, dataBase: Address = 0, funcBase: Address = 0) -> (value: UInt64, raw: UInt64)? {
        guard enc != 0xff else { return nil }
        let field = a
        var v: UInt64
        switch enc & 0x0f {
        case 0x00:
            if ptrSize == 8 { guard let x = u64(a) else { return nil }; v = x; a &+= 8 }
            else { guard let x = u32(a) else { return nil }; v = UInt64(x); a &+= 4 }
        case 0x01: guard let x = uleb(&a) else { return nil }; v = x
        case 0x02: guard let x = u16(a) else { return nil }; v = UInt64(x); a &+= 2
        case 0x03: guard let x = u32(a) else { return nil }; v = UInt64(x); a &+= 4
        case 0x04: guard let x = u64(a) else { return nil }; v = x; a &+= 8
        case 0x09: guard let x = sleb(&a) else { return nil }; v = UInt64(bitPattern: x)
        case 0x0a: guard let x = u16(a) else { return nil }; v = UInt64(bitPattern: Int64(Int16(bitPattern: x))); a &+= 2
        case 0x0b: guard let x = u32(a) else { return nil }; v = UInt64(bitPattern: Int64(Int32(bitPattern: x))); a &+= 4
        case 0x0c: guard let x = u64(a) else { return nil }; v = x; a &+= 8
        default: return nil
        }
        let raw = v
        switch enc & 0x70 {
        case 0x00:
            // Absolute pointers were linked before the loader's slide (ELF images mapped elsewhere).
            if v != 0, image.addressSlide != 0 { v &+= image.addressSlide }
        case 0x10: v = v &+ field
        case 0x30: v = v &+ dataBase
        case 0x40: v = v &+ funcBase
        default: return nil
        }
        if ptrSize == 4 { v &= 0xffff_ffff }
        return (v, raw)
    }

    /// Name of a code address: its symbol, or the import an import stub / `jmp [slot]` reaches.
    func codeName(_ a: Address) -> String? {
        if let n = symbolNames[a] { return n }
        if let i = image.imports.first(where: { $0.address == a && $0.site == .stub }) { return i.name }
        // x86-64 `jmp qword [rip+disp32]` (optionally REX.W) thunk.
        if image.architecture == .x86_64, let b = image.bytes(at: a, count: 7) {
            let off = b[0] == 0x48 ? 1 : 0
            if b[off] == 0xff, b[off + 1] == 0x25 {
                let disp = Int64(Int32(bitPattern: UInt32(b[off + 2]) | UInt32(b[off + 3]) << 8 | UInt32(b[off + 4]) << 16 | UInt32(b[off + 5]) << 24))
                let slot = a &+ UInt64(off + 6) &+ UInt64(bitPattern: disp)
                return slotName(slot)
            }
        }
        return nil
    }

    /// Name of what a pointer slot holds: a bound import, a pointer-site import, or a symbol.
    func slotName(_ slot: Address) -> String? {
        if let n = image.boundImport(at: slot) { return n }
        if let i = image.imports.first(where: { $0.address == slot && $0.site == .pointer }) { return i.name }
        if let p = image.pointer(at: slot), let n = symbolNames[p] { return n }
        return nil
    }

    // MARK: Itanium (.eh_frame, __unwind_info, LSDA)

    struct FDE {
        var start: Address
        var end: Address
        var personality: Address?
        var personalityName: String?
        var lsda: Address?
        var source = "eh_frame"
    }

    struct CIE {
        var fdeEnc: UInt8 = 0
        var lsdaEnc: UInt8 = 0xff
        var personality: Address?
        var personalityName: String?
        var hasAugData = false
    }

    mutating func parseItanium(_ t: inout ExceptionTables) {
        var byStart: [Address: FDE] = [:]
        var ranges: [Range<Address>] = []
        let machO = image.format == .machO
        let ehName = machO ? "__eh_frame" : ".eh_frame"
        for s in image.sections where s.name == ehName && s.size > 8 {
            for f in parseEHFrame(start: s.address, size: s.size) {
                ranges.append(f.start..<max(f.start, f.end))
                if f.lsda != nil || f.personality != nil || f.personalityName != nil {
                    if byStart[f.start]?.lsda == nil { byStart[f.start] = f }
                }
            }
        }
        if machO, let s = image.sections.first(where: { $0.name == "__unwind_info" }) {
            let (entries, starts) = parseCompactUnwind(section: s)
            t.functionStarts += starts
            for e in entries {
                ranges.append(e.start..<max(e.start, e.end))
                if e.lsda != nil || e.personality != nil || e.personalityName != nil {
                    if let old = byStart[e.start], old.lsda != nil { continue }
                    byStart[e.start] = e
                }
            }
        }
        t.unwindRanges = ranges
        for f in byStart.values {
            var info = FunctionEHInfo(start: f.start, end: f.end, scheme: .itanium, personality: f.personality,
                                      personalityName: f.personalityName, lsda: f.lsda, source: f.source)
            if let l = f.lsda { info.regions = parseLSDA(l, functionStart: f.start) }
            t.functions.append(info)
        }
    }

    mutating func parseCIE(_ start: Address, cache: inout [Address: CIE]) -> CIE? {
        if let c = cache[start] { return c }
        var c = CIE()
        guard var len = u32(start).map(UInt64.init) else { return nil }
        var p = start + 4
        if len == 0xffff_ffff { guard let l = u64(p) else { return nil }; len = l; p += 8 }
        let idSize: UInt64 = p - start == 12 ? 8 : 4
        let end = p &+ len
        p += idSize
        guard let version = u8(p) else { return nil }
        p += 1
        guard let aug = image.cString(at: p, limit: 32) else { return nil }
        p += UInt64(aug.utf8.count + 1)
        if aug.contains("eh") { p += UInt64(ptrSize) }
        guard uleb(&p) != nil, sleb(&p) != nil else { return nil }
        if version == 1 { p += 1 } else { guard uleb(&p) != nil else { return nil } }
        if aug.hasPrefix("z") {
            c.hasAugData = true
            guard uleb(&p) != nil else { return nil }
            for ch in aug.utf8.dropFirst() {
                guard p < end else { break }
                switch ch {
                case UInt8(ascii: "R"): guard let e = u8(p) else { return nil }; c.fdeEnc = e; p += 1
                case UInt8(ascii: "L"): guard let e = u8(p) else { return nil }; c.lsdaEnc = e; p += 1
                case UInt8(ascii: "P"):
                    guard let e = u8(p) else { return nil }
                    p += 1
                    guard let (v, _) = readEncoded(e & 0x7f, at: &p) else { break }
                    if e & 0x80 != 0 {
                        c.personalityName = slotName(v)
                        c.personality = image.pointer(at: v).flatMap { $0 != 0 ? $0 : nil }
                    } else {
                        c.personality = v
                        c.personalityName = codeName(v)
                    }
                case UInt8(ascii: "S"), UInt8(ascii: "B"), UInt8(ascii: "G"): break
                default: break
                }
            }
        }
        cache[start] = c
        return c
    }

    mutating func parseEHFrame(start base: Address, size: UInt64) -> [FDE] {
        var out: [FDE] = []
        var cies: [Address: CIE] = [:]
        let end = base &+ size
        var p = base
        var count = 0
        while p &+ 8 <= end, count < 1 << 22 {
            count += 1
            guard var len = u32(p).map(UInt64.init) else { break }
            if len == 0 { break }
            var idField = p + 4
            if len == 0xffff_ffff { guard let l = u64(idField) else { break }; len = l; idField += 8 }
            guard len <= end - idField else { break }
            let recEnd = idField + len
            let idSize: UInt64 = idField - p == 12 ? 8 : 4
            let id = idSize == 8 ? (u64(idField) ?? 0) : UInt64(u32(idField) ?? 0)
            if id != 0, id <= idField - base, let cie = parseCIE(idField - id, cache: &cies) {
                var q = idField + idSize
                if let (pc, raw) = readEncoded(cie.fdeEnc & 0x7f, at: &q), raw != 0,
                   let (range, _) = readEncoded(cie.fdeEnc & 0x0f, at: &q) {
                    var fde = FDE(start: pc, end: pc &+ range, personality: cie.personality, personalityName: cie.personalityName)
                    if cie.hasAugData, uleb(&q) != nil, cie.lsdaEnc != 0xff {
                        var lq = q
                        if let (l, lraw) = readEncoded(cie.lsdaEnc & 0x7f, at: &lq), lraw != 0 {
                            fde.lsda = cie.lsdaEnc & 0x80 != 0 ? image.pointer(at: l) : l
                        }
                    }
                    out.append(fde)
                }
            }
            p = recEnd
        }
        return out
    }

    /// Mach-O compact unwind: every entry's function, plus personality and LSDA when present.
    func parseCompactUnwind(section s: Section) -> ([FDE], [Address]) {
        let sec = s.address
        guard u32(sec) == 1, s.size >= 28,
              let commonOff = u32(sec + 4), let commonCount = u32(sec + 8),
              let persOff = u32(sec + 12), let persCount = u32(sec + 16),
              let indexOff = u32(sec + 20), let indexCount = u32(sec + 24), indexCount > 0, indexCount < 1 << 20 else { return ([], []) }
        let base = image.segments.first { $0.name == "__TEXT" }?.vmaddr ?? image.imageBase
        let isArm = image.architecture.processor == "AARCH64"
        let dwarfMode: UInt32 = isArm ? 0x0300_0000 : 0x0400_0000
        func common(_ i: UInt32) -> UInt32? { i < commonCount ? u32(sec + UInt64(commonOff) + UInt64(i) * 4) : nil }
        var personalities: [Address?] = []
        var personalityNames: [String?] = []
        for i in 0..<min(persCount, 4) {
            guard let off = u32(sec + UInt64(persOff) + UInt64(i) * 4) else { break }
            let slot = base + UInt64(off)
            personalityNames.append(slotName(slot))
            personalities.append(image.pointer(at: slot).flatMap { $0 != 0 ? $0 : nil })
        }
        // LSDA index: (function offset, LSDA offset) pairs between the first and the last
        // index entry's LSDA array offsets.
        var lsdas: [UInt32: UInt32] = [:]
        if let first = u32(sec + UInt64(indexOff) + 8),
           let last = u32(sec + UInt64(indexOff) + UInt64(indexCount - 1) * 12 + 8), last > first, last - first < 1 << 26 {
            var q = sec + UInt64(first)
            while q < sec + UInt64(last) {
                if let f = u32(q), let l = u32(q + 4) { lsdas[f] = l }
                q += 8
            }
        }
        var raw: [(Address, UInt32)] = []
        var sentinel: Address?
        for i in 0..<indexCount {
            let e = sec + UInt64(indexOff) + UInt64(i) * 12
            guard let fnOff = u32(e), let pageOff = u32(e + 4) else { break }
            if pageOff == 0 { sentinel = base + UInt64(fnOff); continue }
            let page = sec + UInt64(pageOff)
            guard let kind = u32(page) else { continue }
            if kind == 2, let entOff = u16(page + 4), let n = u16(page + 6) {
                for j in 0..<UInt64(n) {
                    let q = page + UInt64(entOff) + j * 8
                    guard let f = u32(q), let enc = u32(q + 4) else { break }
                    raw.append((base + UInt64(f), enc))
                }
            } else if kind == 3, let entOff = u16(page + 4), let n = u16(page + 6), let encOff = u16(page + 8), let encCount = u16(page + 10) {
                for j in 0..<UInt64(n) {
                    guard let w = u32(page + UInt64(entOff) + j * 4) else { break }
                    let idx = w >> 24
                    let enc: UInt32?
                    if idx < commonCount { enc = common(idx) }
                    else if idx - commonCount < UInt32(encCount) { enc = u32(page + UInt64(encOff) + UInt64(idx - commonCount) * 4) }
                    else { enc = nil }
                    raw.append((base + UInt64(fnOff) + UInt64(w & 0x00ff_ffff), enc ?? 0))
                }
            }
        }
        raw.sort { $0.0 < $1.0 }
        var out: [FDE] = []
        var starts: [Address] = []
        for (k, (start, enc)) in raw.enumerated() {
            let end = k + 1 < raw.count ? raw[k + 1].0 : (sentinel ?? start)
            guard enc != 0 else { continue }
            if enc & 0x8000_0000 == 0 { starts.append(start) } // UNWIND_IS_NOT_FUNCTION_START
            var fde = FDE(start: start, end: end, source: "unwind_info")
            let pi = Int((enc >> 28) & 3)
            if pi > 0, pi <= personalities.count {
                fde.personality = personalities[pi - 1]
                fde.personalityName = personalityNames[pi - 1]
            }
            if enc & 0x4000_0000 != 0, let l = lsdas[UInt32(truncatingIfNeeded: start - base)] { fde.lsda = base + UInt64(l) }
            // DWARF-mode entries carry their data in __eh_frame (parsed separately).
            if enc & 0x0f00_0000 == dwarfMode, fde.lsda == nil, fde.personality == nil { continue }
            out.append(fde)
        }
        return (out, starts)
    }

    /// Call-site, action and type tables of one LSDA.
    mutating func parseLSDA(_ lsda: Address, functionStart: Address) -> [EHTryRegion] {
        var p = lsda
        guard let lpStartEnc = u8(p) else { return [] }
        p += 1
        var lpStart = functionStart
        if lpStartEnc != 0xff {
            guard let (v, _) = readEncoded(lpStartEnc, at: &p) else { return [] }
            lpStart = v
        }
        guard let ttypeEnc = u8(p) else { return [] }
        p += 1
        var ttypeBase: Address?
        if ttypeEnc != 0xff {
            guard let off = uleb(&p) else { return [] }
            ttypeBase = p &+ off
        }
        guard let csEnc = u8(p) else { return [] }
        p += 1
        guard let csLen = uleb(&p), csLen < 1 << 24 else { return [] }
        let csEnd = p + csLen
        let actionTable = csEnd
        var out: [EHTryRegion] = []
        var guardCount = 0
        while p < csEnd, guardCount < 1 << 16 {
            guardCount += 1
            guard let (start, _) = readEncoded(csEnc & 0x0f, at: &p),
                  let (len, _) = readEncoded(csEnc & 0x0f, at: &p),
                  let (lp, _) = readEncoded(csEnc & 0x0f, at: &p),
                  let action = uleb(&p) else {
                warnings.append("LSDA at \(lsda.hex): truncated call-site table")
                break
            }
            guard lp != 0 else { continue } // no landing pad: exceptions propagate
            let pad = lpStart &+ lp
            var handlers: [EHHandler] = []
            if action == 0 {
                handlers.append(EHHandler(kind: .cleanup, address: pad))
            } else {
                var a = actionTable &+ action &- 1
                var steps = 0
                while steps < 64 {
                    steps += 1
                    guard let filter = sleb(&a) else { break }
                    let dispField = a
                    guard let disp = sleb(&a) else { break }
                    if filter > 0 {
                        handlers.append(catchClause(index: filter, base: ttypeBase, enc: ttypeEnc, pad: pad))
                    } else if filter == 0 {
                        handlers.append(EHHandler(kind: .cleanup, address: pad))
                    } else {
                        handlers.append(EHHandler(kind: .exceptionSpec, address: pad))
                    }
                    if disp == 0 { break }
                    a = dispField &+ UInt64(bitPattern: disp)
                }
            }
            let region = EHTryRegion(start: functionStart &+ start, end: functionStart &+ start &+ len, landingPad: pad, handlers: handlers)
            // Adjacent call sites with the same landing pad and actions form one try range.
            if let last = out.last, last.end == region.start, last.landingPad == pad, last.handlers == handlers {
                out[out.count - 1].end = region.end
            } else {
                out.append(region)
            }
        }
        return out
    }

    func catchClause(index: Int64, base: Address?, enc: UInt8, pad: Address) -> EHHandler {
        let size = encodedSize(enc)
        guard let base, size > 0, index < 1 << 16 else { return EHHandler(kind: .catch, address: pad) }
        var q = base &- UInt64(index) * UInt64(size)
        guard let (v, raw) = readEncoded(enc & 0x7f, at: &q) else { return EHHandler(kind: .catch, address: pad) }
        if raw == 0 { return EHHandler(kind: .catchAll, address: pad) }
        var ti: Address? = v
        var name: String?
        if enc & 0x80 != 0 {
            name = slotName(v)
            ti = image.pointer(at: v).flatMap { $0 != 0 ? $0 : nil }
        }
        if name == nil, let ti {
            if let n = symbolNames[ti] { name = n }
            else if let np = image.pointer(at: ti &+ UInt64(ptrSize)), let s = image.cString(at: np, limit: 512), !s.isEmpty {
                name = "_ZTS" + s
            } else if let n = image.boundImport(at: ti) { name = n }
        }
        if ti == nil && name == nil { return EHHandler(kind: .catchAll, address: pad) }
        return EHHandler(kind: .catch, address: pad, typeInfo: ti, typeName: name)
    }

    // MARK: Windows (.pdata, UNWIND_INFO, scope tables, FuncInfo)

    mutating func parseWindows(_ t: inout ExceptionTables) {
        let x64 = image.architecture == .x86_64
        let arm64 = image.architecture.processor == "AARCH64"
        guard x64 || arm64, let pdata = image.sections.first(where: { $0.name == ".pdata" }) else { return }
        let base = image.imageBase
        let entSize: UInt64 = x64 ? 12 : 8
        let n = min(pdata.size / entSize, 1 << 22)
        var funcInfos: [Address: [EHTryRegion]] = [:]
        var parsedFH: Set<Address> = []
        var infos: [FunctionEHInfo] = []
        for i in 0..<n {
            let e = pdata.address + i * entSize
            guard let beginRVA = u32(e), beginRVA != 0, let unwind = u32(e + entSize - 4) else { continue }
            let begin = base + UInt64(beginRVA)
            var end: Address
            var handlerRVA: UInt32?
            var langData: Address = 0
            if x64 {
                guard let endRVA = u32(e + 4) else { continue }
                end = base + UInt64(endRVA)
                t.unwindRanges.append(begin..<max(begin, end))
                if unwind & 1 != 0 { continue } // indirect: shares another entry's info
                let ui = base + UInt64(unwind)
                guard let b0 = u8(ui), let codes = u8(ui + 2) else { continue }
                let flags = b0 >> 3
                if flags & 0x4 != 0 { continue } // UNW_FLAG_CHAININFO
                guard flags & 0x3 != 0 else { continue }
                let off = ui + 4 + 2 * UInt64((Int(codes) + 1) & ~1)
                handlerRVA = u32(off)
                langData = off + 4
            } else {
                if unwind & 3 != 0 {
                    end = begin + UInt64((unwind >> 2) & 0x7ff) * 4
                    t.unwindRanges.append(begin..<end)
                    continue // packed: no handler
                }
                let x = base + UInt64(unwind)
                guard let h = u32(x) else { continue }
                end = begin + UInt64(h & 0x3ffff) * 4
                t.unwindRanges.append(begin..<end)
                guard (h >> 20) & 1 != 0 else { continue } // X: exception data present
                var epilogs = UInt64((h >> 22) & 0x1f), words = UInt64((h >> 27) & 0x1f)
                var q = x + 4
                if epilogs == 0, words == 0, let ext = u32(q) {
                    epilogs = UInt64(ext & 0xffff); words = UInt64((ext >> 16) & 0xff); q += 4
                }
                if (h >> 21) & 1 == 0 { q += epilogs * 4 } // E = 0: epilog scopes follow
                q += words * 4
                handlerRVA = u32(q)
                langData = q + 4
            }
            guard let hr = handlerRVA, hr != 0 else { continue }
            let handler = base + UInt64(hr)
            let hname = codeName(handler)
            let plain = hname.map { Self.plainHandlerName($0) } ?? ""
            var info = FunctionEHInfo(start: begin, end: end, scheme: .unknown, personality: handler, personalityName: hname,
                                      lsda: langData, source: "pdata")
            var scheme = Self.scheme(forHandler: plain)
            if scheme == .unknown { scheme = guessScheme(langData, begin: begin, end: end) }
            switch scheme {
            case .seh:
                info.scheme = .seh
                info.regions = parseScopeTable(langData)
            case .msvcCXX:
                info.scheme = .msvcCXX
                guard let fiRVA = u32(langData), fiRVA != 0 else { break }
                let fi = base + UInt64(fiRVA)
                info.lsda = fi
                if !parsedFH.contains(fi) {
                    parsedFH.insert(fi)
                    funcInfos[fi] = parseFuncInfo(fi, functionEnd: end)
                }
                info.regions = (funcInfos[fi] ?? []).filter { begin..<max(begin, end) ~= $0.start }
            case .msvcFH4:
                info.scheme = .msvcFH4
                if let fiRVA = u32(langData), fiRVA != 0 { info.lsda = base + UInt64(fiRVA) }
            default:
                break
            }
            if plain.contains("GSHandlerCheck"), scheme == .unknown { continue } // stack-cookie check only
            infos.append(info)
        }
        // Handlers outside their function are funclets (C++ catch blocks, `__finally`, filters):
        // function starts, tagged with the function whose try block they handle.
        var parentOf: [Address: Address] = [:]
        for f in infos {
            for r in f.regions {
                for h in r.handlers {
                    for a in [h.address, h.filter].compactMap({ $0 }) where !f.range.contains(a) {
                        parentOf[a] = parentOf[a] ?? f.start
                        t.functionStarts.append(a)
                    }
                }
            }
        }
        for i in infos.indices {
            if let p = parentOf[infos[i].start], infos[i].regions.isEmpty { infos[i].parent = p }
        }
        let known = Set(infos.map(\.start))
        for (a, p) in parentOf where !known.contains(a) {
            infos.append(FunctionEHInfo(start: a, end: t.unwindRanges.first { $0.lowerBound == a }?.upperBound ?? a,
                                        scheme: infos.first { $0.start == p }?.scheme ?? .unknown, source: "pdata", parent: p))
        }
        t.functions += infos
    }

    static func plainHandlerName(_ n: String) -> String {
        var s = n
        if let r = s.range(of: "!") { s = String(s[r.upperBound...]) }
        while s.hasPrefix("_") { s.removeFirst() }
        if let at = s.firstIndex(of: "@") { s = String(s[..<at]) }
        return s
    }

    static func scheme(forHandler n: String) -> EHScheme {
        if n.contains("C_specific_handler") || n.hasSuffix("GSHandlerCheck_SEH") || n.contains("C_specific_handler_noexcept") { return .seh }
        if n.contains("CxxFrameHandler4") || n.hasSuffix("GSHandlerCheck_EH4") { return .msvcFH4 }
        if n.contains("CxxFrameHandler3") || n.contains("CxxFrameHandler2") || n.contains("CxxFrameHandler")
            || n.hasSuffix("GSHandlerCheck_EH") { return .msvcCXX }
        return .unknown
    }

    /// Stripped images: tell a FuncInfo RVA (magic 0x1993052x) from a scope table (a small count
    /// of entries whose ranges fall inside the function).
    func guessScheme(_ data: Address, begin: Address, end: Address) -> EHScheme {
        let base = image.imageBase
        if let rva = u32(data), rva != 0, let magic = u32(base + UInt64(rva)), magic & 0xffff_fff0 == 0x1993_0520 { return .msvcCXX }
        if let count = u32(data), count > 0, count <= 64 {
            for k in 0..<UInt64(count) {
                guard let b = u32(data + 4 + k * 16), let e = u32(data + 8 + k * 16) else { return .unknown }
                let ba = base + UInt64(b), ea = base + UInt64(e)
                guard ba >= begin, ea <= max(end, begin) &+ 1, ba < ea else { return .unknown }
            }
            return .seh
        }
        return .unknown
    }

    func parseScopeTable(_ data: Address) -> [EHTryRegion] {
        let base = image.imageBase
        guard let count = u32(data), count <= 4096 else { return [] }
        var out: [EHTryRegion] = []
        for k in 0..<UInt64(count) {
            let r = data + 4 + k * 16
            guard let b = u32(r), let e = u32(r + 4), let h = u32(r + 8), let j = u32(r + 12) else { break }
            let start = base + UInt64(b), end = base + UInt64(e)
            var handler: EHHandler
            if j == 0 {
                handler = EHHandler(kind: .finally, address: base + UInt64(h))
            } else {
                handler = EHHandler(kind: .except, address: base + UInt64(j))
                let hs = Int32(bitPattern: h)
                if hs >= -1 && hs <= 1 { handler.filterConstant = hs } else { handler.filter = base + UInt64(h) }
            }
            out.append(EHTryRegion(start: start, end: end, handlers: [handler]))
        }
        return out
    }

    /// `__CxxFrameHandler3` FuncInfo (x64/ARM64 layout: RVAs, 4-byte fields).
    mutating func parseFuncInfo(_ fi: Address, functionEnd: Address) -> [EHTryRegion] {
        let base = image.imageBase
        guard let magic = u32(fi), magic & 0xffff_fff0 == 0x1993_0520,
              let nTry = u32(fi + 12), let tryMap = u32(fi + 16),
              let nIP = u32(fi + 20), let ipMap = u32(fi + 24), nTry < 4096, nIP < 1 << 20 else {
            warnings.append("FuncInfo at \(fi.hex): bad magic or sizes")
            return []
        }
        var ips: [(Address, Int32)] = []
        for k in 0..<UInt64(nIP) {
            let q = base + UInt64(ipMap) + k * 8
            guard let ip = u32(q), let st = i32(q + 4) else { break }
            ips.append((base + UInt64(ip), st))
        }
        let ipEnd = max(functionEnd, (ips.last?.0 ?? 0) + 1)
        var out: [EHTryRegion] = []
        for k in 0..<UInt64(nTry) {
            let tb = base + UInt64(tryMap) + k * 20
            guard let low = i32(tb), let high = i32(tb + 4), let nCatch = i32(tb + 12), let arr = u32(tb + 16),
                  low <= high, nCatch >= 0, nCatch < 256 else { continue }
            var handlers: [EHHandler] = []
            for c in 0..<UInt64(nCatch) {
                let h = base + UInt64(arr) + c * 20
                guard let adj = u32(h), let ptype = u32(h + 4), let disp = i32(h + 8), let addr = u32(h + 12) else { break }
                var hd = EHHandler(kind: ptype == 0 ? .catchAll : .catch, address: addr == 0 ? nil : base + UInt64(addr),
                                   catchObjectOffset: disp, adjectives: adj)
                if adj & 0x40 != 0 { hd.kind = .catchAll } // HT_IsStdDotDot
                if ptype != 0 {
                    let td = base + UInt64(ptype)
                    hd.typeInfo = td
                    hd.typeName = image.cString(at: td + 2 * UInt64(ptrSize), limit: 1024)
                }
                handlers.append(hd)
            }
            // IP ranges whose state lies in the try block's state range.
            var runStart: Address?
            for (idx, (ip, st)) in ips.enumerated() {
                let inTry = st >= low && st <= high
                if inTry, runStart == nil { runStart = ip }
                if !inTry, let s = runStart {
                    out.append(EHTryRegion(start: s, end: ip, handlers: handlers, states: low...high))
                    runStart = nil
                }
                if idx == ips.count - 1, let s = runStart {
                    out.append(EHTryRegion(start: s, end: max(ipEnd, s + 1), handlers: handlers, states: low...high))
                }
            }
        }
        return out.sorted { ($0.start, $1.end) < ($1.start, $0.end) }
    }
}
