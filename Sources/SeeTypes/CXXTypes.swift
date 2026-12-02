public import SeeCore
public import SeeLoaders
public import SeeAnalysis
import CSeeGhidra
import Foundation

/// Types derived from C++ RTTI (`CXXMetadata`): for every class `C` with a vtable,
///
/// - `C_vtbl`: one function-pointer field per primary-vtable slot (named after the method when
///   a symbol names it, else `vfunc_N`), each `undefinedN (*)(T *this, ...)` with `T` the class
///   the slot's function belongs to;
/// - `C`: `vptr` (`C_vtbl *`) at offset 0 and `vptr_<off>` for each secondary vtable (typed with
///   the base's `_vtbl` when known), sized to cover the vptrs and known base offsets and padded
///   to at least eight pointers (RTTI records no object size).
///
/// Plus decompiler hints: the first parameter of every virtual function and structor is
/// recommended as `T *` (not locked, so the parameter list is still recovered), and each
/// vtable address point is typed as its `_vtbl`. With `this->vptr` typed, an indirect call
/// through the vtable reads `(*this->vptr->draw)(this, …)`.
///
/// These are automatic: not user edits, never persisted or undoable; a user type of the same
/// name, a builtin, or a user signature/global at the same address wins.
public struct CXXAutomaticTypes: Sendable {
    public var types: [String: TypeDefinition] = [:]
    /// Function → recommended `this` type.
    public var thisTypes: [Address: TypeRef] = [:]
    /// Vtable address point → its `_vtbl` type.
    public var vtableGlobals: [Address: TypeRef] = [:]
    /// Calling convention whose first parameter carries `this` (32-bit MSVC: `__thiscall`).
    public var thisModel: String?

    public var isEmpty: Bool { types.isEmpty && thisTypes.isEmpty }

    public static func vtblName(_ cls: String) -> String { cls + "_vtbl" }

    public static func build(_ meta: CXXMetadata, image: LoadedImage) -> CXXAutomaticTypes {
        var out = CXXAutomaticTypes()
        guard !meta.isEmpty else { return out }
        let ptr = image.architecture.pointerSize
        let thisClass = CXXNaming.thisClasses(meta)
        let symbolNames: [Address: String] = {
            var d: [Address: String] = [:]
            for c in meta.classes { for m in c.methods { d[m.address] = m.name } }
            return d
        }()
        // Indexed once: `classNamed` and `subclasses(of:)` scan every class, and the search below
        // runs per unnamed slot of every class (minutes on large C++ binaries such as Music).
        // Primary slot index → method name, per class (first slot with that index wins), and
        // each class's derived classes along the primary base.
        var namedSlots: [String: [Int: String]] = [:]
        var primaryChildren: [String: [String]] = [:]
        for c in meta.classes {
            if let b = c.bases.first?.name { primaryChildren[b, default: []].append(c.name) }
            guard namedSlots[c.name] == nil else { continue }
            var named: [Int: String] = [:]
            var taken = Set<Int>()
            for s in c.primaryVTable?.slots ?? [] where taken.insert(s.index).inserted {
                if let t = s.target, let m = symbolNames[t], let parts = CXXNames.split(m) { named[s.index] = parts.member }
            }
            namedSlots[c.name] = named
        }
        var slotMemo: [String: [Int: String?]] = [:]
        /// The method name of primary slot `index` in `cls` or, for pure or unnamed slots, in the
        /// nearest derived class that names it.
        func slotMember(_ cls: String, _ index: Int) -> String? {
            if let hit = slotMemo[cls]?[index] { return hit }
            var queue = [namedSlots[cls] != nil ? cls : meta.classNamed(cls)?.name ?? cls]
            var head = 0
            var seen = Set<String>()
            var found: String?
            while head < queue.count {
                let n = queue[head]; head += 1
                guard seen.insert(n).inserted, seen.count < 256, let named = namedSlots[n] else { continue }
                if let m = named[index] { found = m; break }
                queue += primaryChildren[n] ?? []
            }
            slotMemo[cls, default: [:]][index] = .some(found)
            return found
        }
        func slotField(_ s: CXXVTableSlot, used: inout Set<String>, owner: String, primary: Bool) -> Member {
            var name = "vfunc_\(s.index)"
            if let t = s.target, let n = symbolNames[t], let parts = CXXNames.split(n) {
                name = CXXNames.fieldName(parts.member)
            } else if primary, let m = slotMember(owner, s.index) {
                name = CXXNames.fieldName(m)
            } else if s.isPure {
                name = "pure_\(s.index)"
            }
            if !used.insert(name).inserted { name += "_\(s.index)"; used.insert(name) }
            let thisT = TypeRef.pointer(.named(s.target.flatMap { thisClass[$0] } ?? owner))
            let fn = FunctionPrototype(returnType: .undefined(size: ptr), parameters: [.init(name: "this", type: thisT)], variadic: true)
            return Member(name: name, offset: s.index * ptr, type: .pointer(.function(fn)))
        }
        for c in meta.classes where !c.vtables.isEmpty {
            var members: [Member] = []
            var size = ptr
            for v in c.vtables where v.kind != .construction {
                let vname = v.kind == .primary ? vtblName(c.name) : vtblName(c.name) + "_\(v.subobjectOffset)"
                var used = Set<String>()
                let fields = v.slots.map { slotField($0, used: &used, owner: v.kind == .primary ? c.name : (v.baseName ?? c.name), primary: v.kind == .primary) }
                out.types[vname] = TypeDefinition(name: vname, body: .structure(StructLayout(size: max(ptr, v.slots.count * ptr), alignment: ptr, members: fields)),
                                                  origin: .recovered, comment: "C++ vtable of \(c.name)" + (v.kind == .secondary ? " at +\(v.subobjectOffset)" : ""))
                out.vtableGlobals[v.addressPoint] = .named(vname)
                guard v.subobjectOffset >= 0, v.subobjectOffset < 1 << 20, !members.contains(where: { $0.offset == Int(v.subobjectOffset) }) else { continue }
                members.append(Member(name: v.kind == .primary ? "vptr" : "vptr_\(v.subobjectOffset)", offset: Int(v.subobjectOffset), type: .pointer(.named(vname))))
                size = max(size, Int(v.subobjectOffset) + ptr)
            }
            for b in c.bases where !b.isVirtual && b.offset >= 0 && b.offset < 1 << 20 { size = max(size, Int(b.offset) + ptr) }
            members.sort { $0.offset < $1.offset }
            // RTTI carries no object size. Pad so fields past the vptrs read as `this->field_0x8`
            // instead of `this[1]` (the decompiler indexes past the end of a struct).
            size = max(size, 8 * ptr)
            if out.types[c.name] == nil {
                out.types[c.name] = TypeDefinition(name: c.name, body: .structure(StructLayout(size: size, alignment: ptr, members: members)),
                                                   origin: .recovered, comment: "C++ class (RTTI)" + (c.bases.isEmpty ? "" : ": " + c.bases.map(\.name).joined(separator: ", ")))
            }
        }
        for (a, cls) in thisClass where out.types[cls] != nil { out.thisTypes[a] = .pointer(.named(cls)) }
        if meta.abi == .msvc, image.architecture == .x86 { out.thisModel = "__thiscall" }
        return out
    }
}

extension TypeArchive {
    /// The archive's automatic C++ types and hints (empty for non-C++ programs).
    public func cxxAutomaticTypes() -> CXXAutomaticTypes {
        if let c = cxxCache.withLock({ $0 }) { return c }
        guard let program else { return CXXAutomaticTypes() }
        cxxBuildLock.lock(); defer { cxxBuildLock.unlock() }
        if let c = cxxCache.withLock({ $0 }) { return c }
        let built = CXXAutomaticTypes.build(CXXMetadata.of(program.image), image: program.image)
        cxxCache.withLock { $0 = built }
        return built
    }
}

extension EngineTypeBuilder {
    /// Push `this` hints and vtable types into the engine. Failures stay silent (automatic).
    mutating func pushCXX(_ cxx: CXXAutomaticTypes, userSignatures: [Address: FunctionPrototype],
                          userGlobals: [Address: GlobalVariableType], program: Program?) {
        guard !cxx.isEmpty else { return }
        for (a, t) in cxx.thisTypes.sorted(by: { $0.key < $1.key }) where userSignatures[a] == nil {
            guard let dt = try? build(t) else { continue }
            var err: UnsafeMutablePointer<CChar>?
            if see_arch_set_this_type(handle, a, dt, cxx.thisModel, &err) != 0 { _ = Self.takeError(err) }
        }
        for (a, t) in cxx.vtableGlobals.sorted(by: { $0.key < $1.key }) where userGlobals[a] == nil {
            try? setGlobal(t, at: a, name: program?.name(at: a))
        }
    }
}
