import Foundation

/// Bundle recovery: decide how a file packages its code and split bundles into modules.
enum JSBundles {
    static func recover(_ file: JSFile) {
        let text = file.bytes
        if let r = webpack(file, text) {
            file.format = r.format
            file.modules = r.modules
        } else if let mods = browserify(file), !mods.isEmpty {
            file.format = .browserify
            file.modules = mods
        } else if let mods = esbuild(file, text), !mods.isEmpty {
            file.format = .esbuild
            file.modules = mods
        }
        // Every file is also a module of its own (the whole program): bundles keep it as the
        // container, so code outside any recovered module (the runtime, the entry) has a home.
        let program = file.parse.program
        let fileFormat: JSBundleFormat
        if file.format.isBundle {
            fileFormat = file.format
        } else {
            fileFormat = plainFormat(file, text)
            file.format = fileFormat
        }
        let whole = JSModule(id: file.path, key: nil, name: file.path, file: file.path, format: fileFormat,
                             start: 0, end: max(1, file.size), node: program)
        whole.dependencies = fileDependencies(file, within: program, excluding: file.modules)
        whole.exports = esmExports(program) + cjsExports(module: file.scopes.globals["module"] ?? [], exports: file.scopes.globals["exports"] ?? [], within: nil)
        file.modules.insert(whole, at: 0)
    }

    static func contains(_ bytes: [UInt8], _ needle: String) -> Bool {
        let n = Array(needle.utf8)
        guard !n.isEmpty, n.count <= bytes.count else { return false }
        return bytes.withUnsafeBytes { h in
            n.withUnsafeBytes { nd in memmem(h.baseAddress, h.count, nd.baseAddress, nd.count) != nil }
        }
    }

    static func plainFormat(_ file: JSFile, _ text: [UInt8]) -> JSBundleFormat {
        let p = file.parse.program
        if p.name == "module" {
            if contains(text, "__vitePreload") || contains(text, "/@vite/") { return .vite }
            // Rollup chunks import siblings like "./chunk-ab12cd34.js" or "./index-ab12cd34.js".
            for s in p.list where s.kind == .importDeclaration || s.kind == .exportNamedDeclaration || s.kind == .exportAllDeclaration {
                if let src = s.source?.staticString, isHashedChunk(src) { return .rollup }
            }
            return .esm
        }
        if contains(text, "_interopDefaultLegacy") || contains(text, "_interopNamespaceDefault") { return .rollup }
        if file.scopes.globals["require"] != nil || file.scopes.globals["module"] != nil || file.scopes.globals["exports"] != nil { return .commonjs }
        return .script
    }

    static func isHashedChunk(_ spec: String) -> Bool {
        let name = (spec as NSString).lastPathComponent
        guard spec.hasPrefix("."), let dash = name.lastIndex(of: "-"), name.hasSuffix(".js") || name.hasSuffix(".mjs") else { return false }
        let hash = name[name.index(after: dash)...].prefix { $0 != "." }
        return hash.count >= 8 && hash.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" }
    }

    // MARK: Dependencies of plain files

    /// require()/import/import()/export-from inside `root`, skipping recovered bundle modules.
    static func fileDependencies(_ file: JSFile, within root: JSNode, excluding: [JSModule]) -> [JSDependency] {
        var out: [JSDependency] = []
        // Section modules (esbuild scope hoisting) own statements of the container, not a node.
        let skip = Set(excluding.flatMap { $0.statements.isEmpty ? [ObjectIdentifier($0.node)] : $0.statements.map(ObjectIdentifier.init) })
        let requireIsGlobal = file.scopes.globals["require"] != nil
        root.walk { n in
            if n !== root, skip.contains(ObjectIdentifier(n)) { return false }
            switch n.kind {
            case .importDeclaration:
                if let s = n.a?.staticString { out.append(JSDependency(specifier: s, kind: .import, offset: n.start)) }
            case .exportNamedDeclaration, .exportAllDeclaration:
                if let s = n.b?.staticString { out.append(JSDependency(specifier: s, kind: .reexport, offset: n.start)) }
            case .importExpression:
                if let s = n.a?.staticString { out.append(JSDependency(specifier: s, kind: .dynamicImport, offset: n.start)) }
            case .callExpression:
                if requireIsGlobal, let s = n.requireSpecifier, let callee = n.a, file.scopes.binding(for: callee) == nil {
                    out.append(JSDependency(specifier: s, kind: .require, offset: n.start))
                }
            default: break
            }
            return true
        }
        return dedupe(out)
    }

    /// One edge per (specifier, kind), at its first occurrence.
    static func dedupe(_ deps: [JSDependency]) -> [JSDependency] {
        var seen = Set<String>()
        return deps.filter { seen.insert("\($0.kind.rawValue)\u{0}\($0.specifier)").inserted }
    }

    // MARK: Exports

    static func esmExports(_ program: JSNode) -> [String] {
        var out: [String] = []
        for s in program.list {
            switch s.kind {
            case .exportDefaultDeclaration: out.append("default")
            case .exportAllDeclaration: out.append(s.a.flatMap { $0.name ?? $0.staticString }.map { $0 } ?? "*")
            case .exportNamedDeclaration:
                if let d = s.a {
                    switch d.kind {
                    case .functionDeclaration, .classDeclaration: if let n = d.a?.name { out.append(n) }
                    case .variableDeclaration:
                        for decl in d.list {
                            var ids: [JSNode] = []
                            if let id = decl.a { JSScopeAnalysis.patternIdentifiers(id, into: &ids) }
                            out += ids.compactMap(\.name)
                        }
                    default: break
                    }
                }
                for sp in s.list { if let n = sp.b?.name ?? sp.b?.staticString { out.append(n) } }
            default: break
            }
        }
        return out
    }

    /// CommonJS exports from references to `module` and `exports` (globals in files, wrapper params in bundles).
    static func cjsExports(module: [JSReference], exports: [JSReference], within root: JSNode?) -> [String] {
        var out: [String] = []
        func inside(_ n: JSNode) -> Bool { root.map { n.start >= $0.start && n.end <= $0.end } ?? true }
        func assignedKeys(_ value: JSNode?) {
            guard let v = value, v.kind == .objectExpression else { return }
            for p in v.list where p.kind == .property { if let k = p.keyName { out.append(k) } }
        }
        func memberAssignment(_ m: JSNode) {
            // `<exports>.foo = …`
            guard m.kind == .memberExpression, let name = m.memberName, let asg = m.parent, asg.kind == .assignmentExpression, asg.a === m else { return }
            out.append(name)
        }
        for r in module where inside(r.node) {
            guard let m = r.node.parent, m.kind == .memberExpression, m.a === r.node, m.memberName == "exports" else { continue }
            if let asg = m.parent, asg.kind == .assignmentExpression, asg.a === m {
                // module.exports = {…} / = function / = class
                if asg.b?.kind == .objectExpression { assignedKeys(asg.b) } else { out.append("default") }
            } else if let outer = m.parent, outer.kind == .memberExpression, outer.a === m {
                memberAssignment(outer)
            }
        }
        for r in exports where inside(r.node) {
            if let m = r.node.parent, m.kind == .memberExpression, m.a === r.node { memberAssignment(m) }
            // Object.defineProperty(exports, "foo", …)
            if let call = r.node.parent, call.kind == .callExpression, call.list.first === r.node, call.a?.dottedPath == "Object.defineProperty",
               call.list.count >= 2, let k = call.list[1].staticString, k != "__esModule" {
                out.append(k)
            }
        }
        var seen = Set<String>()
        return out.filter { seen.insert($0).inserted }
    }
}
