public import SeeCore
import SeeAnalysis
public import SeeDecompiler
import SeeSleigh
import CSeeGhidra
import Foundation
import Synchronization

/// What one engine has received from the archive.
struct EngineSyncState: @unchecked Sendable {
    weak var engine: AnyObject?
    var revision: Int
    var generation: Int
    /// Names of typed functions when pushed (renames re-create the engine's function symbol).
    var names: [Address: String]
    /// Engine types built for `generation`, by archive name.
    var cache: [String: OpaquePointer]
}

extension TypeArchive: DecompilerTypeProvider {
    public var typeRevision: Int { revision }

    /// Push signatures, global and variable types (and the types they need) into one engine.
    /// Incremental per engine: nothing happens unless the archive or a typed function's name
    /// changed since this engine's last push.
    public func syncTypes(into engineObject: AnyObject) {
        guard let engine = engineObject as? SleighEngine, let h = EngineHandle.of(engine) else { return }
        let s = state.withLock { $0 }
        let key = ObjectIdentifier(engine)
        var previous = engineStates.withLock { $0[key] }
        if previous?.engine !== engine { previous = nil }  // a new engine at a recycled address
        let automatic = automaticSignatures(generation: s.definitionGeneration).filter { s.signatures[$0.key] == nil }
        let typedFunctions = Array(Set(s.signatures.keys).union(s.locals.keys).union(automatic.keys))
        var names: [Address: String] = [:]
        if let program {
            for (a, n) in zip(typedFunctions, program.names(at: typedFunctions)) { names[a] = n ?? "" }
        }
        if let p = previous, p.revision == s.revision, p.names == names { return }
        let cxx = cxxAutomaticTypes()
        if previous == nil, s.signatures.isEmpty, s.globals.isEmpty, s.locals.isEmpty, automatic.isEmpty, cxx.isEmpty { return }

        if previous != nil { see_arch_reset_user_types(h) }
        var builder = EngineTypeBuilder(handle: h, archive: self, generation: s.definitionGeneration,
                                        cache: previous?.generation == s.definitionGeneration ? previous!.cache : [:])
        var issues: [String] = []
        // Automatic ObjC prototypes first; failures are not the user's problem (e.g. an
        // implementation the analysis did not make a function) and stay silent.
        for (a, proto) in automatic.sorted(by: { $0.key < $1.key }) {
            do throws(SeeError) { try builder.setPrototype(proto, at: a) } catch {}
        }
        builder.pushCXX(cxx, userSignatures: s.signatures, userGlobals: s.globals, program: program)
        for (a, proto) in s.signatures.sorted(by: { $0.key < $1.key }) {
            do throws(SeeError) { try builder.setPrototype(proto, at: a) } catch { issues.append("signature \(a.hex): \(error.message)") }
        }
        for (a, g) in s.globals.sorted(by: { $0.key < $1.key }) {
            let name = g.name ?? program?.name(at: a)
            do throws(SeeError) { try builder.setGlobal(g.type, at: a, name: name) } catch { issues.append("global \(a.hex): \(error.message)") }
        }
        var learned: [(Address, String, VariableStorageKey)] = []
        for (f, vars) in s.locals.sorted(by: { $0.key < $1.key }) {
            for (v, t) in vars.sorted(by: { $0.key < $1.key }) {
                let key = s.localStorage[f]?[v]
                do throws(SeeError) {
                    try builder.setVariable(t, function: f, name: v)
                    if key == nil, let k = builder.storageKey(function: f, name: v) { learned.append((f, v, k)) }
                } catch {
                    // Renamed by a code change: find the variable again by where it lives.
                    if let key, let now = builder.variableName(function: f, at: key), now != v {
                        do throws(SeeError) {
                            try builder.setVariable(t, function: f, name: now)
                            issues.append("variable \(v) in \(f.hex) is now \(now) (found by storage \(key.description)); its type was applied")
                            continue
                        } catch {}
                    }
                    issues.append("variable \(v) in \(f.hex): \(error.message)")
                }
            }
        }
        if !learned.isEmpty {
            state.withLock { st in for (f, v, k) in learned where st.locals[f]?[v] != nil { st.localStorage[f, default: [:]][v] = k } }
            persist()
        }
        let st = EngineSyncState(engine: engine, revision: s.revision, generation: s.definitionGeneration, names: names, cache: builder.cache)
        engineStates.withLock { $0[key] = st }
        syncIssues.withLock { $0 = issues }
    }
}

/// The native handle behind a `SleighEngine` (internal to SeeSleigh; read by reflection so
/// SeeTypes needs no change there).
enum EngineHandle {
    static func of(_ engine: SleighEngine) -> OpaquePointer? {
        for child in Mirror(reflecting: engine).children where child.label == "handle" {
            return child.value as? OpaquePointer
        }
        return nil
    }
}

/// Builds archive types in one engine's TypeFactory.
struct EngineTypeBuilder {
    let handle: OpaquePointer
    let archive: TypeArchive
    let generation: Int
    var cache: [String: OpaquePointer]

    /// Engine id for a named type: stable per definition generation, so a changed definition
    /// gets a fresh engine type with the same display name.
    func engineID(_ name: String) -> UInt64 {
        var h: UInt64 = 0xcbf2_9ce4_8422_2325
        for b in "see.types:\(name)#\(generation)".utf8 { h = (h ^ UInt64(b)) &* 0x0000_0100_0000_01b3 }
        return h | 1
    }

    static func takeError(_ err: UnsafeMutablePointer<CChar>?) -> String {
        guard let err else { return "unknown engine error" }
        defer { see_free(err) }
        return String(cString: err)
    }

    mutating func build(_ t: TypeRef) throws(SeeError) -> OpaquePointer {
        let h = handle
        let r: OpaquePointer?
        switch t {
        case .void: r = see_type_base(h, Int32(SEE_TYPE_VOID), 0)
        case .bool: r = see_type_base(h, Int32(SEE_TYPE_BOOL), 1)
        case .char: r = see_type_base(h, Int32(SEE_TYPE_CHAR), 1)
        case .int(let s, let signed): r = see_type_base(h, Int32(signed ? SEE_TYPE_INT : SEE_TYPE_UINT), Int32(s))
        case .float(let s): r = see_type_base(h, Int32(SEE_TYPE_FLOAT), Int32(s))
        case .undefined(let s): r = see_type_base(h, Int32(SEE_TYPE_UNKNOWN), Int32(s))
        case .pointer(let p):
            let inner = try build(p)
            r = see_type_pointer(h, inner, 0)
        case .array(let e, let n):
            let inner = try build(e)
            r = see_type_array(h, inner, Int32(max(1, n)))
        case .named(let n): r = try named(n)
        case .function(let f): r = try function(f)
        case .qualified(let inner, _):
            // Ghidra's decompiler has no const/volatile datatypes: qualifiers stop here.
            return try build(inner)
        }
        guard let r else { throw .engine("cannot build \(t.cName(archive)) in the decompiler") }
        return r
    }

    mutating func function(_ f: FunctionPrototype) throws(SeeError) -> OpaquePointer {
        let ret = try build(f.returnType)
        var params: [OpaquePointer?] = []
        for p in f.parameters { params.append(try build(p.type)) }
        var err: UnsafeMutablePointer<CChar>?
        let r = params.withUnsafeBufferPointer { buf in
            see_type_function(handle, ret, buf.baseAddress, Int32(buf.count), f.variadic ? 1 : 0, f.callingConvention, &err)
        }
        guard let r else { throw .engine(Self.takeError(err)) }
        return r
    }

    mutating func named(_ name: String) throws(SeeError) -> OpaquePointer {
        if let c = cache[name] { return c }
        guard let d = archive.definition(named: name) else { throw .notFound("unknown type '\(name)'") }
        let h = handle
        let id = engineID(name)
        var err: UnsafeMutablePointer<CChar>?
        switch d.body {
        case .structure(let l), .union(let l):
            let isUnion = d.kind == .union
            guard let stub = see_type_declare_struct(h, name, id, isUnion ? 1 : 0, &err) else { throw .engine(Self.takeError(err)) }
            cache[name] = stub
            if l.isOpaque { return stub }
            // Field names and types must outlive the call.
            var types: [OpaquePointer] = []
            for m in l.members { types.append(try build(m.type)) }
            let names = l.members.map { strdup($0.name) }
            defer { names.forEach { free($0) } }
            var fields: [see_field] = []
            for (i, m) in l.members.enumerated() {
                fields.append(see_field(name: UnsafePointer(names[i]), offset: Int32(m.offset), type: types[i],
                                        bit_offset: Int32(m.bitOffset ?? 0), bit_size: Int32(m.bitSize ?? 0)))
            }
            // Ghidra wants fields in offset order; overlapping members (unions inside a struct
            // declared flat) are dropped by the engine with a warning.
            let order = fields.indices.sorted { (fields[$0].offset, fields[$0].bit_offset) < (fields[$1].offset, fields[$1].bit_offset) }
            let sorted = order.map { fields[$0] }
            let rc = sorted.withUnsafeBufferPointer { buf in
                see_type_define_struct(h, stub, Int32(l.size), Int32(l.packed ? 1 : l.alignment), buf.baseAddress, Int32(buf.count), &err)
            }
            guard rc == 0 else { throw .engine("\(name): " + Self.takeError(err)) }
            return stub
        case .enumeration(let e):
            let names = e.values.map { strdup($0.name) }
            defer { names.forEach { free($0) } }
            var cnames = names.map { UnsafePointer<CChar>($0) }
            let values = e.values.map(\.value)
            let r = cnames.withUnsafeMutableBufferPointer { nb in
                values.withUnsafeBufferPointer { vb in
                    see_type_enum(h, name, id, Int32(e.size), e.signed ? 1 : 0, nb.baseAddress, vb.baseAddress, Int32(values.count), &err)
                }
            }
            guard let r else { throw .engine("\(name): " + Self.takeError(err)) }
            cache[name] = r
            return r
        case .typedef(let target):
            let base = try build(target)
            guard let r = see_type_typedef(h, base, name, id, &err) else { throw .engine("\(name): " + Self.takeError(err)) }
            cache[name] = r
            return r
        case .function(let f):
            let r = try function(f)
            cache[name] = r
            return r
        }
    }

    mutating func setPrototype(_ f: FunctionPrototype, at address: Address) throws(SeeError) {
        let ret = try build(f.returnType)
        var params: [OpaquePointer?] = []
        for p in f.parameters { params.append(try build(p.type)) }
        let names = f.parameters.enumerated().map { strdup($0.element.name ?? "param_\($0.offset + 1)") }
        defer { names.forEach { free($0) } }
        var cnames = names.map { UnsafePointer<CChar>($0) }
        var err: UnsafeMutablePointer<CChar>?
        let rc = params.withUnsafeBufferPointer { pb in
            cnames.withUnsafeMutableBufferPointer { nb in
                see_arch_set_prototype(handle, address, f.callingConvention, ret, pb.baseAddress, nb.baseAddress, Int32(pb.count), f.variadic ? 1 : 0, &err)
            }
        }
        guard rc == 0 else { throw .engine(Self.takeError(err)) }
    }

    mutating func setGlobal(_ t: TypeRef, at address: Address, name: String?) throws(SeeError) {
        let ct = try build(t)
        var err: UnsafeMutablePointer<CChar>?
        guard see_arch_set_global_type(handle, address, ct, name, &err) == 0 else { throw .engine(Self.takeError(err)) }
    }

    /// Where the variable `name` of `function` lives (its first symbol entry).
    func storageKey(function: Address, name: String) -> VariableStorageKey? {
        var err: UnsafeMutablePointer<CChar>?
        guard let p = see_arch_variable_info(handle, function, name, &err) else { _ = Self.takeError(err); return nil }
        defer { see_free(p) }
        guard let info = try? JSONDecoder().decode(DecompilerVariableInfo.self, from: Data(String(cString: p).utf8)),
              let e = info.entries?.first else { return nil }
        if e.dynamic { return VariableStorageKey(space: nil, offset: 0, size: e.size, hash: e.hash.map { UInt64(hexString: $0) }) }
        return VariableStorageKey(space: e.space, offset: e.offset.map { UInt64(hexString: $0) } ?? 0, size: e.size)
    }

    /// The current name of the variable of `function` stored at `key`.
    func variableName(function: Address, at key: VariableStorageKey) -> String? {
        var err: UnsafeMutablePointer<CChar>?
        guard let p = see_arch_find_variable(handle, function, key.space, key.offset, Int32(key.size), key.hash ?? 0, &err) else {
            _ = Self.takeError(err)
            return nil
        }
        defer { see_free(p) }
        return String(cString: p)
    }

    mutating func setVariable(_ t: TypeRef, function: Address, name: String) throws(SeeError) {
        let ct = try build(t)
        var err: UnsafeMutablePointer<CChar>?
        guard see_arch_set_variable_type(handle, function, name, ct, &err) == 0 else { throw .engine(Self.takeError(err)) }
    }
}

extension TypeArchive {
    /// Calling conventions the decompiler knows for this program (default first).
    public func callingConventions(using decompiler: Decompiler?) -> [String] {
        let read: (AnyObject) -> [String] = { obj in
            guard let e = obj as? SleighEngine, let h = EngineHandle.of(e), let p = see_arch_model_names(h) else { return [] }
            defer { see_free(p) }
            return String(cString: p).split(separator: "\n").map(String.init)
        }
        if let g = decompiler?.ghidraBackend, let r = try? g.withSyncedEngine(read) { return r }
        if let program, let r = try? program.engines.withEngine({ read($0) }) { return r }
        return []
    }
}

extension TypeArchive {
    /// Prototypes derived from the program's Objective-C method type encodings
    /// (`-[C openFiles:fromFinderExtension:]` → `void (id self, SEL _cmd, id files, BOOL fromFinderExtension)`).
    /// Selector stubs (`objc_msgSend$sel`) get `ObjCPrototypes.stubPrototype`.
    /// Pushed into engines alongside user signatures, which override them.
    public func automaticSignatures() -> [Address: FunctionPrototype] {
        automaticSignatures(generation: state.withLock { $0.definitionGeneration })
    }

    func automaticSignatures(generation: Int) -> [Address: FunctionPrototype] {
        if let c = automaticSignatureCache.withLock({ $0 }), c.generation == generation { return c.signatures }
        guard let program else { return [:] }
        let objc = program.image.objc
        var sigs: [Address: FunctionPrototype] = [:]
        let decoder = ObjCTypeDecoder(pointerSize: dataModel.pointerSize) { [self] in definition(named: $0) != nil }
        if !objc.classes.isEmpty {
            sigs = ObjCPrototypes.prototypes(for: objc, decoder: decoder)
        }
        // Selector stubs: receiver in, result out, so chained sends keep their data flow.
        let stubs = ObjCStubs.scan(program.image)
        if !stubs.isEmpty {
            let agreed = ObjCPrototypes.agreedPrototypes(for: objc, decoder: decoder)
            for stub in stubs where sigs[stub.address] == nil {
                sigs[stub.address] = ObjCPrototypes.stubPrototype(selector: stub.selector, agreed: agreed[stub.selector], decoder: decoder)
            }
        }
        automaticSignatureCache.withLock { $0 = (generation, sigs) }
        return sigs
    }
}
