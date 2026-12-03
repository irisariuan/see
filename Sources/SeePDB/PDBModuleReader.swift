import SeeCore
import Foundation

/// What one module stream declares.
struct PDBModuleSymbols {
    var functions: [PDBFunction] = []
    var globals: [PDBGlobal] = []
    var thunks: [PDBThunk] = []
    var constants: [PDBConstant] = []
    var userTypes: [PDBUserType] = []
    var unmapped = 0
}

/// Walks a module's symbol records with a scope stack: procedures and the blocks, inline sites
/// and variables inside them, thunks, module-local data, constants and UDTs.
struct PDBModuleReader {
    let module: Int
    let machine: UInt16
    let imageBase: UInt64
    let rva: (UInt16, UInt32) -> UInt32?
    let ids: PDBIdTable
    let lines: ModuleLineInfo

    private enum Scope { case function(Int), block(Int, Int), inline(Int, Int), other }

    func read(_ s: MSFStream, from start: Int, to end: Int) -> PDBModuleSymbols {
        var out = PDBModuleSymbols()
        var stack: [Scope] = []
        var pending: (v: PDBVariable, ranges: [PDBRangedLocation], fullScope: Int32?)?

        func reg(_ n: UInt16) -> String? { PDBRegisters.name(n, machine: machine) }
        func address(_ seg: UInt16, _ off: UInt32) -> UInt64? { rva(seg, off).map { imageBase &+ UInt64($0) } }
        func add(_ v: PDBVariable) {
            for scope in stack.reversed() {
                switch scope {
                case .function(let f):
                    if v.isParameter { out.functions[f].parameters.append(v) } else { out.functions[f].locals.append(v) }
                    return
                case .block(let f, let b): out.functions[f].blocks[b].locals.append(v); return
                case .inline(let f, let i):
                    if v.isParameter { out.functions[f].inlineSites[i].parameters.append(v) } else { out.functions[f].inlineSites[i].locals.append(v) }
                    return
                case .other: continue
                }
            }
        }
        func flush() {
            guard let p = pending else { return }
            var v = p.v
            if v.flags & 0x100 != 0 { v.location = .optimizedOut }
            else if let o = p.fullScope { v.location = .framePointerRelative(offset: o) }
            else if !p.ranges.isEmpty { v.location = .ranges(p.ranges) }
            add(v)
            pending = nil
        }
        func currentFunction() -> Int? {
            for scope in stack.reversed() {
                switch scope {
                case .function(let f), .block(let f, _), .inline(let f, _): return f
                case .other: continue
                }
            }
            return nil
        }
        func range(_ r: inout RecordReader) -> (start: UInt64, length: UInt32, gaps: [PDBRangeGap])? {
            let off = r.u32(), seg = r.u16(), len = r.u16()
            var gaps: [PDBRangeGap] = []
            while r.remaining >= 4 { gaps.append(PDBRangeGap(offset: r.u16(), length: r.u16())) }
            return address(seg, off).map { ($0, UInt32(len), gaps) }
        }

        s.forEachRecord(from: start, to: end) { kind, _, data in
            var r = data
            let isDefRange = (S.defrange...S.defrangeRegisterRel).contains(kind)
            if !isDefRange { flush() }
            switch kind {
            case S.gproc32, S.lproc32, S.gprocID, S.lprocID, S.gproc32_16t, S.lproc32_16t, S.gproc32_st, S.lproc32_st:
                r.skip(12) // parent, end, next
                let len = r.u32()
                r.skip(8) // debug start/end
                var type: UInt32, off: UInt32, seg: UInt16
                if kind == S.gproc32_16t || kind == S.lproc32_16t {
                    off = r.u32(); seg = r.u16(); type = UInt32(r.u16())
                } else {
                    type = r.u32(); off = r.u32(); seg = r.u16()
                }
                _ = r.u8()
                let legacy = kind == S.gproc32_16t || kind == S.lproc32_16t || kind == S.gproc32_st || kind == S.lproc32_st
                let name = legacy ? r.pascalString() : r.cString()
                var id: UInt32?
                if kind == S.gprocID || kind == S.lprocID {
                    if let t = ids.functionTypes[type] { type = t } else { id = type; type = 0 }
                }
                guard let v = rva(seg, off) else { out.unmapped += 1; stack.append(.other); return true }
                let global = [S.gproc32, S.gprocID, S.gproc32_16t, S.gproc32_st].contains(kind)
                out.functions.append(PDBFunction(name: name, address: imageBase &+ UInt64(v), rva: v, size: len, typeIndex: type,
                                                 functionID: id, isGlobal: global, module: module, segment: seg, offset: off))
                stack.append(.function(out.functions.count - 1))
            case S.block32:
                r.skip(8) // parent, end
                let len = r.u32(), off = r.u32(), seg = r.u16()
                let name = r.cString()
                guard let f = currentFunction(), let a = address(seg, off) else { stack.append(.other); return true }
                let depth = stack.filter { if case .block = $0 { true } else { false } }.count + 1
                out.functions[f].blocks.append(PDBBlock(name: name.isEmpty ? nil : name, address: a, size: len, depth: depth, locals: []))
                stack.append(.block(f, out.functions[f].blocks.count - 1))
            case S.inlinesite, S.inlinesite2:
                r.skip(8) // parent, end
                let inlinee = r.u32()
                if kind == S.inlinesite2 { _ = r.u32() } // invocation count
                guard let f = currentFunction() else { stack.append(.other); return true }
                let base = lines.inlinees[inlinee]
                let annotations = Array(r.bytes[r.offset...])
                let decoded = Self.decodeAnnotations(annotations, line: base?.line ?? 0)
                let start = out.functions[f].address
                let depth = stack.filter { if case .inline = $0 { true } else { false } }.count + 1
                out.functions[f].inlineSites.append(PDBInlineSite(
                    name: ids.functionNames[inlinee] ?? String(format: "<inlinee 0x%x>", inlinee), inlinee: inlinee,
                    typeIndex: ids.functionTypes[inlinee] ?? 0,
                    ranges: decoded.map { PDBAddressRange(address: start &+ UInt64($0.offset), size: $0.length) },
                    file: base?.file, line: base?.line, depth: depth, parameters: [], locals: []))
                stack.append(.inline(f, out.functions[f].inlineSites.count - 1))
            case S.thunk32:
                r.skip(12)
                let off = r.u32(), seg = r.u16(), len = r.u16(), ord = r.u8()
                let name = r.cString()
                var adjust: Int16?, target: String?
                if ord == 1 { adjust = Int16(bitPattern: r.u16()); target = r.cString() }
                let kinds: [PDBThunk.Kind] = [.noType, .adjustor, .vcall, .pcode, .load, .trampolineIncremental, .trampolineBranchIsland]
                if let v = rva(seg, off) {
                    out.thunks.append(PDBThunk(name: name, address: imageBase &+ UInt64(v), rva: v, size: len,
                                               kind: Int(ord) < kinds.count ? kinds[Int(ord)] : .other, adjustment: adjust, target: target, module: module))
                } else { out.unmapped += 1 }
                stack.append(.other)
            case 0x1104, 0x1132, 0x1155, 0x1156, 0x112a, 0x112b: // S_WITH32, S_SEPCODE, DPC procs, managed procs
                stack.append(.other)
            case S.end, S.inlinesiteEnd, S.procIDEnd:
                _ = stack.popLast()
            case S.frameproc:
                guard let f = currentFunction() else { return true }
                let size = r.u32()
                r.skip(18)
                let flags = r.u32()
                out.functions[f].frameSize = size
                out.functions[f].localBase = PDBRegisters.frameBase((flags >> 14) & 3, machine: machine)
                out.functions[f].parameterBase = PDBRegisters.frameBase((flags >> 16) & 3, machine: machine)
            case S.regrel32:
                let off = r.i32(), type = r.u32(), n = r.u16()
                add(PDBVariable(name: r.cString(), typeIndex: type, isParameter: false, location: .registerRelative(register: n, name: reg(n), offset: off), flags: 0))
            case S.bprel32:
                let off = r.i32(), type = r.u32()
                add(PDBVariable(name: r.cString(), typeIndex: type, isParameter: false, location: .framePointerRelative(offset: off), flags: 0))
            case S.register:
                let type = r.u32(), n = r.u16()
                add(PDBVariable(name: r.cString(), typeIndex: type, isParameter: false, location: .register(n, name: reg(n)), flags: 0))
            case S.local:
                let type = r.u32(), flags = r.u16()
                pending = (PDBVariable(name: r.cString(), typeIndex: type, isParameter: flags & 1 != 0, location: .optimizedOut, flags: flags), [], nil)
            case S.defrangeRegister, S.defrangeSubfieldRegister:
                let n = r.u16()
                _ = r.u16() // may-have-no-name attribute
                let parent: UInt32? = kind == S.defrangeSubfieldRegister ? r.u32() & 0xfff : nil
                guard pending != nil, let rg = range(&r) else { return true }
                let loc: PDBLocation = parent.map { .subfieldRegister(n, name: reg(n), parentOffset: $0) } ?? .register(n, name: reg(n))
                pending!.ranges.append(PDBRangedLocation(start: rg.start, length: rg.length, gaps: rg.gaps, location: loc))
            case S.defrangeFramePointerRel:
                let off = r.i32()
                guard pending != nil, let rg = range(&r) else { return true }
                pending!.ranges.append(PDBRangedLocation(start: rg.start, length: rg.length, gaps: rg.gaps, location: .framePointerRelative(offset: off)))
            case S.defrangeFramePointerRelFullScope:
                if pending != nil { pending!.fullScope = r.i32() }
            case S.defrangeRegisterRel:
                let n = r.u16()
                _ = r.u16() // spilled-UDT flag, offset in parent
                let off = r.i32()
                guard pending != nil, let rg = range(&r) else { return true }
                pending!.ranges.append(PDBRangedLocation(start: rg.start, length: rg.length, gaps: rg.gaps,
                                                         location: .registerRelative(register: n, name: reg(n), offset: off)))
            case S.defrange, S.defrangeSubfield:
                break // program-evaluated ranges (DIA programs): no static location
            case S.gdata32, S.ldata32, S.gtls32, S.ltls32:
                let type = r.u32(), off = r.u32(), seg = r.u16()
                let name = r.cString()
                guard let v = rva(seg, off) else { out.unmapped += 1; return true }
                out.globals.append(PDBGlobal(name: name, address: imageBase &+ UInt64(v), rva: v, typeIndex: type,
                                             isGlobal: kind == S.gdata32 || kind == S.gtls32, module: module, segment: seg, offset: off,
                                             isThreadLocal: kind == S.gtls32 || kind == S.ltls32))
            case S.gdata32_16t, S.ldata32_16t, S.gdata32_st, S.ldata32_st, S.gtls32_st, S.ltls32_st:
                let tls = kind == S.gtls32_st || kind == S.ltls32_st
                guard let g = PDBDebugInfo.legacyData(tls ? S.gdata32_st : kind, &r) else { return true }
                guard let v = rva(g.seg, g.off) else { out.unmapped += 1; return true }
                out.globals.append(PDBGlobal(name: g.name, address: imageBase &+ UInt64(v), rva: v, typeIndex: g.type,
                                             isGlobal: [S.gdata32_16t, S.gdata32_st, S.gtls32_st].contains(kind), module: module,
                                             segment: g.seg, offset: g.off, isThreadLocal: tls))
            case S.constant, S.udt, S.udt_st, S.udt_16t:
                if let c = Self.constantOrUDT(kind, &r, module: module) {
                    switch c {
                    case .constant(let k): out.constants.append(k)
                    case .udt(let u): out.userTypes.append(u)
                    }
                }
            default:
                break
            }
            return true
        }
        flush()
        return out
    }

    enum ConstantOrUDT { case constant(PDBConstant), udt(PDBUserType) }

    /// `S_CONSTANT` (type, numeric value, name) or `S_UDT` (type, name; `_ST` and `_16t` forms too).
    static func constantOrUDT(_ kind: UInt16, _ r: inout RecordReader, module: Int?) -> ConstantOrUDT? {
        switch kind {
        case S.constant:
            let type = r.u32()
            guard let v = r.numeric() else { return nil }
            return .constant(PDBConstant(name: r.cString(), typeIndex: type, value: v, module: module))
        case S.udt: let type = r.u32(); return .udt(PDBUserType(name: r.cString(), typeIndex: type, module: module))
        case S.udt_st: let type = r.u32(); return .udt(PDBUserType(name: r.pascalString(), typeIndex: type, module: module))
        case S.udt_16t: let type = UInt32(r.u16()); return .udt(PDBUserType(name: r.pascalString(), typeIndex: type, module: module))
        default: return nil
        }
    }

    /// Code ranges of an inline site, relative to the procedure start, from its binary
    /// annotations (`BA_OP_*`).
    static func decodeAnnotations(_ a: [UInt8], line: Int) -> [(offset: UInt32, length: UInt32)] {
        var i = 0
        func next() -> UInt32? {
            guard i < a.count else { return nil }
            let b0 = UInt32(a[i])
            if b0 & 0x80 == 0 { i += 1; return b0 }
            if b0 & 0xc0 == 0x80, i + 1 < a.count { defer { i += 2 }; return (b0 & 0x3f) << 8 | UInt32(a[i + 1]) }
            if b0 & 0xe0 == 0xc0, i + 3 < a.count {
                defer { i += 4 }
                return (b0 & 0x1f) << 24 | UInt32(a[i + 1]) << 16 | UInt32(a[i + 2]) << 8 | UInt32(a[i + 3])
            }
            return nil
        }
        var code: UInt32 = 0
        var entries: [(offset: UInt32, end: UInt32?)] = []
        while let op = next(), op != 0, entries.count < 100_000 {
            switch op {
            case 1, 2: guard let v = next() else { break }; code = v // CodeOffset, ChangeCodeOffsetBase
            case 3: guard let d = next() else { break }; code &+= d; entries.append((code, nil)) // ChangeCodeOffset
            case 4: // ChangeCodeLength: ends the current entry
                guard let len = next() else { break }
                if !entries.isEmpty, entries[entries.count - 1].end == nil { entries[entries.count - 1].end = entries[entries.count - 1].offset &+ len }
                code &+= len
            case 5, 6, 7, 8, 9, 10, 13: _ = next() // file, line, range kind and column changes carry one operand
            case 11: guard let v = next() else { break }; code &+= v & 0xf; entries.append((code, nil)) // code + line offset
            case 12: // ChangeCodeLengthAndCodeOffset
                guard let len = next(), let d = next() else { break }
                code &+= d
                entries.append((code, code &+ len))
                code &+= len
            default: return merge(entries)
            }
        }
        return merge(entries)
    }

    private static func merge(_ entries: [(offset: UInt32, end: UInt32?)]) -> [(offset: UInt32, length: UInt32)] {
        var out: [(offset: UInt32, length: UInt32)] = []
        for (k, e) in entries.enumerated() {
            let end = e.end ?? (k + 1 < entries.count ? entries[k + 1].offset : e.offset)
            guard end > e.offset else { continue }
            if let last = out.last, last.offset &+ last.length == e.offset {
                out[out.count - 1].length += end - e.offset
            } else {
                out.append((e.offset, end - e.offset))
            }
        }
        return out
    }
}
