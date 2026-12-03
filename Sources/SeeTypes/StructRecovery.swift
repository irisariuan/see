public import SeeCore
public import SeeAnalysis
public import SeeDecompiler
import SeeSleigh
import CSeeGhidra
import Foundation

/// One access through a pointer variable, as seen by the decompiler.
public struct FieldAccess: Sendable, Hashable, Codable {
    public enum Kind: String, Sendable, Codable {
        case load, store, array, call
        /// The pointer (plus `offset`) was stored in the global at `callee`.
        case escape
    }
    public var offset: Int
    public var size: Int
    public var kind: Kind
    /// Instruction address of the access.
    public var address: Address
    public var isFloat: Bool
    public var isPointer: Bool
    public var signedness: Bool?
    public var isChar: Bool
    /// For `.call`: callee and 0-based argument slot the pointer was passed in. For `.escape`:
    /// the global the pointer was stored in.
    public var callee: Address?
    public var argument: Int?
    /// For `.call` with an implicit argument: the register still holding the pointer.
    public var register: String?
    /// Function the access was found in (the variable's function, or a callee).
    public var function: Address
}

/// Result of struct recovery (always a proposal; `applied` tells whether it was stored).
public struct RecoveredStruct: Sendable {
    public var definition: TypeDefinition
    public var accesses: [FieldAccess]
    public var function: Address
    public var variable: String
    /// Type given to the variable when applied (`struct_x *`).
    public var variableType: TypeRef
    public var applied: Bool
    /// Accesses that overlapped an earlier field and were not turned into members.
    public var conflicts: [FieldAccess]
}

/// Ghidra's "Auto Create Structure": gather the field accesses made through a pointer
/// variable (high p-code: loads, stores and pointer arithmetic with constant offsets,
/// optionally following the pointer into callees) and infer a structure.
public enum StructRecovery {
    public static func recover(archive: TypeArchive, decompiler: Decompiler?, function: Address, variable: String,
                               name: String? = nil, followCallees: Bool = true, followGlobals: Bool = true,
                               followCallers: Bool = true, apply: Bool = false) throws(SeeError) -> RecoveredStruct {
        guard let program = archive.program else { throw .unsupported("struct recovery needs an archive attached to a program") }
        guard program.function(at: function) != nil else { throw .notFound("no function starts at \(function.hex)") }
        var accesses = try collect(program: program, decompiler: decompiler, function: function, variable: variable)
        if followCallees {
            var visited: Set<String> = ["\(function):\(variable)"]
            var frontier = accesses.filter { $0.kind == .call }
            for _ in 0..<2 where !frontier.isEmpty {
                var next: [FieldAccess] = []
                for call in frontier {
                    guard let callee = call.callee, let f = program.function(at: callee), f.kind == .normal else { continue }
                    let pname: String
                    if let arg = call.argument, arg >= 0 {
                        pname = archive.signature(at: callee)?.parameters[safe: arg]?.name ?? "param_\(arg + 1)"
                    } else if let reg = call.register {
                        pname = "@" + reg
                    } else { continue }
                    guard visited.insert("\(callee):\(pname)").inserted else { continue }
                    guard let inner = try? collect(program: program, decompiler: decompiler, function: callee, variable: pname) else { continue }
                    let shifted = inner.map { a -> FieldAccess in var a = a; a.offset += call.offset; return a }
                    accesses += shifted.filter { $0.kind != .call }
                    next += shifted.filter { $0.kind == .call }
                }
                frontier = next
            }
        }
        if followGlobals { accesses += throughGlobals(accesses, program: program, decompiler: decompiler, from: function) }
        if followCallers { accesses += throughCallers(archive: archive, program: program, decompiler: decompiler, function: function, variable: variable) }
        let typeName = try name.map { n throws(SeeError) -> String in
            guard isIdentifier(n) else { throw .invalidArgument(field: "name", message: "'\(n)' is not a C identifier") }
            return n
        } ?? defaultName(archive: archive, program: program, function: function, variable: variable)
        let (layout, conflicts) = infer(accesses, archive: archive)
        guard !layout.members.isEmpty else {
            throw .notFound("no field accesses through '\(variable)' in \(program.label(for: function)); is it a pointer to a structure?")
        }
        let def = TypeDefinition(name: typeName, body: .structure(layout), origin: .recovered,
                                 comment: "Recovered from \(variable) in \(program.label(for: function))")
        let varType = TypeRef.pointer(.named(typeName))
        if apply {
            archive.perform([.setType(name: typeName, def), .setLocal(function: function, variable: variable, varType)], anchor: function)
        }
        return RecoveredStruct(definition: def, accesses: accesses.sorted { ($0.offset, $0.address) < ($1.offset, $1.address) },
                               function: function, variable: variable, variableType: varType, applied: apply, conflicts: conflicts)
    }

    /// Accesses through `variable` in `function` (decompiler names: param_1, local_18, ...).
    public static func collect(program: Program, decompiler: Decompiler?, function: Address, variable: String) throws(SeeError) -> [FieldAccess] {
        let body: (AnyObject) throws -> [FieldAccess] = { obj in
            guard let e = obj as? SleighEngine, let h = EngineHandle.of(e) else { throw SeeError.engine("no native engine") }
            var out: UnsafeMutablePointer<see_access>?
            var count: Int32 = 0
            var err: UnsafeMutablePointer<CChar>?
            guard see_arch_collect_accesses(h, function, variable, &out, &count, &err) == 0 else {
                throw SeeError.invalidArgument(field: "variable", message: EngineTypeBuilder.takeError(err))
            }
            defer { see_free(out) }
            return (0..<Int(count)).map { i in
                let a = out![i]
                let f = a.flags
                let kind: FieldAccess.Kind = f & UInt32(SEE_ACCESS_ESCAPE) != 0 ? .escape
                    : f & UInt32(SEE_ACCESS_CALL) != 0 ? .call : f & UInt32(SEE_ACCESS_ARRAY) != 0 ? .array
                    : f & UInt32(SEE_ACCESS_STORE) != 0 ? .store : .load
                let signed: Bool? = f & UInt32(SEE_ACCESS_SIGNED) != 0 ? true : f & UInt32(SEE_ACCESS_UNSIGNED) != 0 ? false : nil
                return FieldAccess(offset: Int(a.offset), size: Int(a.size), kind: kind, address: a.address,
                                   isFloat: f & UInt32(SEE_ACCESS_FLOAT) != 0, isPointer: f & UInt32(SEE_ACCESS_POINTER) != 0,
                                   signedness: signed, isChar: f & UInt32(SEE_ACCESS_CHAR) != 0,
                                   callee: (kind == .call || kind == .escape) && a.callee != .max ? a.callee : nil,
                                   argument: kind == .call && a.arg_index >= 0 ? Int(a.arg_index) : nil,
                                   register: kind == .call ? registerName(a) : nil, function: function)
            }
        }
        do {
            if let g = decompiler?.ghidraBackend { return try g.withSyncedEngine(body) }
            return try program.engines.withEngine { try body($0) }
        } catch let e as SeeError {
            throw e
        } catch {
            throw .engine("\(error)")
        }
    }

    /// Accesses made through the pointer after other functions reload it from a global it was
    /// stored in (`g_ctx = p;` here, `g_ctx->count++` there).
    static func throughGlobals(_ accesses: [FieldAccess], program: Program, decompiler: Decompiler?, from function: Address) -> [FieldAccess] {
        var out: [FieldAccess] = []
        var visited = Set<String>()
        for esc in accesses where esc.kind == .escape {
            guard let g = esc.callee else { continue }
            let readers = Set(program.xrefs(to: g).compactMap { program.function(containing: $0.from)?.address })
            for reader in readers.sorted() where visited.insert("\(reader):\(g):\(esc.offset)").inserted {
                let spec = "@global:0x" + String(g, radix: 16)
                guard let inner = try? collect(program: program, decompiler: decompiler, function: reader, variable: spec) else { continue }
                out += inner.filter { $0.kind != .call && $0.kind != .escape }.map { var a = $0; a.offset += esc.offset; return a }
            }
        }
        return out
    }

    /// Accesses callers make through the value they pass for a parameter (`param_N` or a
    /// signature's parameter name) of `function`.
    static func throughCallers(archive: TypeArchive, program: Program, decompiler: Decompiler?, function: Address, variable: String) -> [FieldAccess] {
        var index: Int?
        if variable.hasPrefix("param_"), let n = Int(variable.dropFirst(6)), n >= 1 { index = n - 1 }
        else if let sig = archive.signature(at: function) { index = sig.parameters.firstIndex { $0.name == variable } }
        guard let index else { return [] }
        var out: [FieldAccess] = []
        let sites = program.xrefs(to: function).filter { $0.kind == .call }.map(\.from)
        for site in sites.prefix(32) {
            guard let caller = program.function(containing: site)?.address, caller != function else { continue }
            let spec = "@callarg:0x" + String(site, radix: 16) + ":\(index)"
            guard let inner = try? collect(program: program, decompiler: decompiler, function: caller, variable: spec) else { continue }
            out += inner.filter { $0.kind != .call && $0.kind != .escape }
        }
        return out
    }

    static func registerName(_ a: see_access) -> String? {
        var reg = a.reg
        let s = withUnsafeBytes(of: &reg) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
        return s.isEmpty ? nil : s
    }

    /// Turn accesses into members: one per distinct offset (largest access wins), holes left
    /// as undefined bytes, types from usage (float ops → float/double, dereferenced pointer-size
    /// values → pointers, character/integer types the decompiler inferred).
    public static func infer(_ accesses: [FieldAccess], archive: TypeArchive) -> (StructLayout, [FieldAccess]) {
        let ptr = archive.dataModel.pointerSize
        var byOffset: [Int: [FieldAccess]] = [:]
        for a in accesses where a.offset >= 0 && a.offset < 1 << 20 {
            switch a.kind {
            case .load, .store: if a.size > 0 { byOffset[a.offset, default: []].append(a) }
            case .array: if a.size > 0 { byOffset[a.offset, default: []].append(a) }
            case .call, .escape: break
            }
        }
        var members: [Member] = []
        var conflicts: [FieldAccess] = []
        var end = 0
        let offsets = byOffset.keys.sorted()
        for (i, off) in offsets.enumerated() {
            let group = byOffset[off]!
            let plain = group.filter { $0.kind != .array }
            if off < end { conflicts += group; continue }
            let size = (plain.isEmpty ? group : plain).map(\.size).max() ?? 1
            let at = plain.filter { $0.size == size }
            var type: TypeRef
            if at.contains(where: \.isFloat), size == 4 || size == 8 || size == 16 {
                type = .float(size: size)
            } else if size == ptr, at.contains(where: \.isPointer) {
                type = .pointer(.void)
            } else if size == 1, at.contains(where: \.isChar) {
                type = .char
            } else if let s = at.compactMap(\.signedness).first, [1, 2, 4, 8].contains(size) {
                type = .int(size: size, signed: s)
            } else {
                type = .undefined(size: size)
            }
            var memberSize = size
            if plain.isEmpty {
                // Only indexed accesses: an array running up to the next known field.
                let next = i + 1 < offsets.count ? offsets[i + 1] : off + size
                let count = max(1, min(4096, (next - off) / max(1, size)))
                if count > 1 { type = .array(type, count: count); memberSize = count * size }
            }
            members.append(Member(name: "field_0x" + String(off, radix: 16), offset: off, type: type))
            end = off + memberSize
        }
        let align = members.compactMap { try? archive.alignment(of: $0.type) }.max() ?? 1
        let size = end % align == 0 ? end : end + align - end % align
        return (StructLayout(size: max(size, 1), alignment: align, members: members), conflicts)
    }

    static func defaultName(archive: TypeArchive, program: Program, function: Address, variable: String) -> String {
        let fn = program.name(at: function).map(sanitize) ?? "sub_" + String(function, radix: 16)
        let base = "struct_\(sanitize(variable))_\(fn)"
        var n = base, k = 1
        while archive.definition(named: n) != nil { k += 1; n = "\(base)_\(k)" }
        return n
    }

    static func sanitize(_ s: String) -> String {
        let mapped = s.unicodeScalars.map { c -> Character in
            (c.isASCII && (c.properties.isAlphabetic || ("0"..."9").contains(c))) || c == "_" ? Character(c) : "_"
        }
        var r = String(mapped)
        while r.hasPrefix("_") && r.count > 1 { r.removeFirst() }
        return String(r.prefix(48))
    }

    static func isIdentifier(_ s: String) -> Bool {
        guard let f = s.unicodeScalars.first, f == "_" || (f.isASCII && f.properties.isAlphabetic) else { return false }
        return s.unicodeScalars.allSatisfy { $0 == "_" || ($0.isASCII && ($0.properties.isAlphabetic || ("0"..."9").contains($0))) }
    }
}

extension Array {
    subscript(safe i: Int) -> Element? { indices.contains(i) ? self[i] : nil }
}
