import Foundation

extension JSBundles {
    // MARK: Browserify

    /// `({1: [function(require, module, exports){…}, {"./a": 2}], …}, {}, [1])`.
    static func browserify(_ file: JSFile) -> [JSModule]? {
        var table: JSNode?
        file.parse.program.walk { n in
            guard table == nil else { return false }
            if n.kind == .objectExpression, !n.list.isEmpty, n.list.allSatisfy({ p in
                p.kind == .property && p.keyName != nil && p.b?.kind == .arrayExpression && p.b!.list.count >= 2
                    && moduleFunction(p.b!.list[0]) != nil && p.b!.list[1].kind == .objectExpression
            }), let call = n.parent, call.kind == .callExpression, call.list.first === n {
                table = n
                return false
            }
            return true
        }
        guard let t = table else { return nil }
        var mods: [JSModule] = []
        var names: [String: String] = [:]
        for p in t.list {
            guard let key = p.keyName, let arr = p.b, let fn = moduleFunction(arr.list[0]) else { continue }
            let m = JSModule(id: "\(file.path)#\(key)", key: key, name: key, file: file.path, format: .browserify, start: fn.start, end: fn.end, node: fn)
            m.wrapperParams = fn.list.compactMap(\.name)
            for dep in arr.list[1].list where dep.kind == .property {
                guard let spec = dep.keyName else { continue }
                let target = dep.b.flatMap(literalKey)
                var d = JSDependency(specifier: spec, kind: .require, offset: fn.start)
                if let target { d.resolved = "\(file.path)#\(target)"; if names[target] == nil { names[target] = spec } }
                m.dependencies.append(d)
            }
            let params = fn.list.map { file.scopes.binding(for: $0) }
            m.exports = cjsExports(module: params.count > 1 ? params[1]?.references ?? [] : [],
                                   exports: params.count > 2 ? params[2]?.references ?? [] : [], within: fn)
            mods.append(m)
        }
        for m in mods { if let k = m.key, let n = names[k] { m.name = n } }
        return mods
    }

    // MARK: esbuild

    enum EsbuildHelper { case commonJS, esm }

    static func esbuildHelperKind(_ d: JSNode) -> EsbuildHelper? {
        guard d.kind == .variableDeclarator, let name = d.a?.name, let i = d.b else { return nil }
        if name == "__commonJS" { return .commonJS }
        if name == "__esm" { return .esm }
        guard i.kind.isFunction, i.list.count == 2, let body = i.b else { return nil }
        // Returns a function: `(e,t)=>()=>(…)` or `(e,t)=>function(){…}`.
        let returnsFunction = body.kind.isFunction || body.kind == .blockStatement && body.list.count == 1 && body.list[0].kind == .returnStatement && body.list[0].a?.kind.isFunction == true
        guard returnsFunction else { return nil }
        var record = false, zero = false
        i.walk { n in
            if isModuleRecord(n) { record = true }
            if n.kind == .assignmentExpression, case .number(0)? = n.b?.value { zero = true }
            return true
        }
        return record ? .commonJS : zero ? .esm : nil
    }

    static func esbuild(_ file: JSFile, _ text: [UInt8]) -> [JSModule]? {
        let scopes = file.scopes
        var helpers: [ObjectIdentifier: EsbuildHelper] = [:]
        file.parse.program.walk { n in
            if n.kind == .variableDeclarator, let k = esbuildHelperKind(n), let id = n.a, let b = scopes.binding(for: id) { helpers[ObjectIdentifier(b)] = k }
            return true
        }
        var mods: [JSModule] = []
        var moduleBindings: [ObjectIdentifier: String] = [:] // binding of `var require_x = __commonJS(…)` → module id
        for b in scopes.bindings where helpers[ObjectIdentifier(b)] != nil {
            for r in b.references {
                guard let call = r.node.parent, call.kind == .callExpression, call.a === r.node, let arg = call.list.first else { continue }
                var fn: JSNode?
                var path: String?
                if arg.kind == .objectExpression, arg.list.count == 1, let p = arg.list.first, p.kind == .property {
                    fn = p.b?.kind.isFunction == true ? p.b : nil
                    path = p.keyName
                } else if arg.kind.isFunction {
                    fn = arg
                }
                guard let f = fn else { continue }
                var varName: String?
                var declBinding: JSBinding?
                if let d = call.parent, d.kind == .variableDeclarator, d.b === call, let id = d.a {
                    varName = id.name
                    declBinding = scopes.binding(for: id)
                }
                let key = path ?? varName ?? "\(f.start)"
                let name = path ?? varName.map { $0.replacingOccurrences(of: "require_", with: "").replacingOccurrences(of: "init_", with: "") } ?? key
                let m = JSModule(id: "\(file.path)#\(key)", key: key, name: name, file: file.path, format: .esbuild, start: f.start, end: f.end, node: f)
                m.wrapperParams = f.list.compactMap(\.name)
                if helpers[ObjectIdentifier(b)] == .commonJS {
                    let params = f.list.map { scopes.binding(for: $0) }
                    m.exports = cjsExports(module: params.count > 1 ? params[1]?.references ?? [] : [],
                                           exports: params.count > 0 ? params[0]?.references ?? [] : [], within: f)
                }
                if let db = declBinding { moduleBindings[ObjectIdentifier(db)] = m.id }
                mods.append(m)
            }
        }
        mods += esbuildSections(file)
        guard !mods.isEmpty else { return nil }
        // Dependencies: calls to other modules' `require_x()` / `init_x()`, plus external require("…"),
        // and for sections the imports esbuild kept (externals) and dynamic imports.
        for m in mods {
            for s in m.statements {
                if s.kind == .importDeclaration, let src = s.a?.staticString { m.dependencies.append(JSDependency(specifier: src, kind: .import, offset: s.start)) }
                if s.kind == .exportNamedDeclaration || s.kind == .exportAllDeclaration, let src = s.b?.staticString {
                    m.dependencies.append(JSDependency(specifier: src, kind: .reexport, offset: s.start))
                }
            }
            let nested = mods.filter { $0 !== m && $0.start >= m.start && $0.end <= m.end && ($0.start, $0.end) != (m.start, m.end) }
            let roots = m.statements.isEmpty ? [m.node] : m.statements
            for root in roots {
                root.walk { n in
                    if nested.contains(where: { $0.node === n }) { return false }
                    guard n.kind == .callExpression, let callee = n.a, callee.kind == .identifier else { return true }
                    if let b = scopes.binding(for: callee), let target = moduleBindings[ObjectIdentifier(b)] {
                        let key = target.components(separatedBy: "#").last ?? target
                        var d = JSDependency(specifier: key, kind: .bundleRequire, offset: n.start)
                        d.resolved = target
                        m.dependencies.append(d)
                    } else if callee.name == "require" || callee.name == "__require", let s = n.list.first?.staticString {
                        m.dependencies.append(JSDependency(specifier: s, kind: .require, offset: n.start))
                    }
                    return true
                }
                root.walk { n in
                    if n.kind == .importExpression, let s = n.a?.staticString { m.dependencies.append(JSDependency(specifier: s, kind: .dynamicImport, offset: n.start)) }
                    return true
                }
            }
            m.dependencies = dedupe(m.dependencies)
        }
        return mods
    }

    static func isSourcePathComment(_ c: JSComment) -> Bool {
        guard !c.isBlock else { return false }
        let t = c.text.trimmingCharacters(in: .whitespaces)
        guard !t.contains(" "), t.contains("/") || t.contains("."), t.count < 300 else { return false }
        let exts = [".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".json", ".css", ".vue", ".svelte"]
        return exts.contains { t.hasSuffix($0) }
    }

    /// esbuild scope-hoisted ESM: `// src/a.ts` comments start each original file's statements.
    static func esbuildSections(_ file: JSFile) -> [JSModule] {
        let program = file.parse.program
        var container = program
        var statements = program.list
        // `(() => { … })();` (iife format) — sections live in the function body.
        if statements.count <= 3, let s = statements.first(where: { $0.kind == .expressionStatement }), let call = s.a, call.kind == .callExpression,
           let fn = call.a, fn.kind.isFunction, let body = fn.b, body.kind == .blockStatement {
            container = fn
            statements = body.list
        }
        let markers = file.parse.comments.filter { c in
            isSourcePathComment(c) && c.start >= container.start && c.end <= container.end
                && !statements.contains { $0.start < c.start && $0.end > c.end } // not inside a statement
        }
        guard markers.count >= 2 else { return [] }
        var out: [JSModule] = []
        for (i, mk) in markers.enumerated() {
            let end = i + 1 < markers.count ? markers[i + 1].start : container.end
            let stmts = statements.filter { $0.start >= mk.end && $0.start < end }
            guard let first = stmts.first, let last = stmts.last else { continue }
            let path = mk.text.trimmingCharacters(in: .whitespaces)
            let m = JSModule(id: "\(file.path)#\(path)", key: path, name: path, file: file.path, format: .esbuild,
                             start: first.start, end: last.end, node: container)
            m.statements = stmts
            // `__export(x_exports, { a: () => a })`.
            for s in stmts {
                s.walk { n in
                    if n.kind == .callExpression, n.a?.name == "__export", n.list.count == 2, n.list[1].kind == .objectExpression {
                        m.exports += n.list[1].list.compactMap(\.keyName)
                    }
                    return !n.kind.isFunction
                }
            }
            out.append(m)
        }
        return out
    }
}
