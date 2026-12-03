import Foundation

/// Webpack 4/5 bundles and chunks: a table of module functions `(module, exports, require)` keyed by
/// id, plus a runtime that calls them. Chunk files push their table onto `webpackChunk*`/`webpackJsonp`.
extension JSBundles {
    struct Entry { var key: String; var keyNode: JSNode?; var fn: JSNode }

    static func moduleFunction(_ v: JSNode?) -> JSNode? {
        guard let v, v.kind == .functionExpression || v.kind == .arrowFunctionExpression, v.list.count <= 3,
              v.list.allSatisfy({ $0.kind == .identifier }) else { return nil }
        return v
    }

    /// Entries if every member of an object/array literal is a module-shaped function.
    static func tableEntries(_ n: JSNode) -> [Entry]? {
        var out: [Entry] = []
        if n.kind == .objectExpression {
            for p in n.list {
                guard p.kind == .property, let k = p.keyName, let fn = moduleFunction(p.b) else { return nil }
                out.append(Entry(key: k, keyNode: p.a, fn: fn))
            }
        } else if n.kind == .arrayExpression {
            for (i, e) in n.list.enumerated() {
                if e.kind == .hole { continue }
                guard let fn = moduleFunction(e) else { return nil }
                out.append(Entry(key: String(i), keyNode: nil, fn: fn))
            }
        } else { return nil }
        return out.isEmpty ? nil : out
    }

    /// `{exports: {}}` (webpack/esbuild/browserify module records).
    static func isModuleRecord(_ n: JSNode) -> Bool {
        n.kind == .objectExpression && n.list.contains { $0.kind == .property && $0.keyName == "exports" && $0.b?.kind == .objectExpression && $0.b?.list.isEmpty == true }
    }

    static func webpack(_ file: JSFile, _ text: [UInt8]) -> (format: JSBundleFormat, modules: [JSModule])? {
        let hasRequireName = contains(text, "__webpack_require__") || contains(text, "__webpack_modules__")
        let hasChunk = contains(text, "webpackChunk")
        let hasJsonp = contains(text, "webpackJsonp")
        var hasRuntime = false
        var tables: [(node: JSNode, entries: [Entry], pushed: Bool)] = []
        file.parse.program.walk { n in
            if !hasRuntime, isModuleRecord(n) { hasRuntime = true }
            if n.kind == .objectExpression || n.kind == .arrayExpression, let e = tableEntries(n) {
                // A table pushed by a chunk: `(self.webpackChunkX = …).push([[ids], {…}, runtime?])`.
                let pushed = n.parent?.kind == .arrayExpression && n.parent?.parent?.kind == .callExpression
                    && n.parent?.parent?.a?.memberName == "push" && n.parent?.list.first !== n
                tables.append((n, e, pushed))
                return false
            }
            return true
        }
        guard hasRequireName || hasChunk || hasJsonp || hasRuntime else { return nil }
        var chosen = tables.filter(\.pushed)
        let isChunkFile = !chosen.isEmpty
        if chosen.isEmpty {
            // The runtime's table: the largest module-shaped table (at least two modules, or one with webpack names).
            if let best = tables.max(by: { $0.entries.count < $1.entries.count }),
               best.entries.count >= 2 || (hasRequireName && best.entries.count >= 1) {
                // A lone `{exports:{}}` runtime is also how esbuild and browserify start: insist on webpack-ish parameters.
                if hasRequireName || hasChunk || hasJsonp || best.entries.allSatisfy({ $0.fn.list.count >= 1 }) && looksLikeWebpackRuntime(file, table: best.node) {
                    chosen = [best]
                }
            }
        }
        guard !chosen.isEmpty else { return nil }
        let usesArrows = chosen.contains { $0.entries.contains { $0.fn.kind == .arrowFunctionExpression } }
        let format: JSBundleFormat = isChunkFile && !hasRuntime ? .webpackChunk : (hasJsonp && !hasChunk && !usesArrows ? .webpack4 : (hasChunk || usesArrows || contains(text, "__webpack_modules__") ? .webpack5 : .webpack4))
        var modules: [JSModule] = []
        for t in chosen {
            for e in t.entries {
                modules.append(webpackModule(file, e, format: format))
            }
        }
        return (format, modules)
    }

    /// `function n(r){…e[r].call(…)…}` or `e[r](i, i.exports, n)` somewhere references the table's variable.
    static func looksLikeWebpackRuntime(_ file: JSFile, table: JSNode) -> Bool {
        var tableBinding: JSBinding?
        if let d = table.parent, d.kind == .variableDeclarator, d.b === table, let id = d.a { tableBinding = file.scopes.binding(for: id) }
        // IIFE argument: `(function(e){…})([…])` binds the table to the first parameter.
        if tableBinding == nil, let call = table.parent, call.kind == .callExpression, call.list.first === table,
           let fn = call.a, fn.kind.isFunction, let p = fn.list.first {
            tableBinding = file.scopes.binding(for: p)
        }
        guard let b = tableBinding else { return false }
        return b.references.contains { r in
            guard let m = r.node.parent, m.kind == .memberExpression, m.isComputed, m.a === r.node else { return false }
            if let c = m.parent, c.kind == .callExpression, c.a === m { return true }
            if let cm = m.parent, cm.kind == .memberExpression, cm.memberName == "call" { return true }
            return false
        }
    }

    static func webpackModule(_ file: JSFile, _ e: Entry, format: JSBundleFormat) -> JSModule {
        let fn = e.fn
        let name = moduleName(file, e) ?? e.key
        let m = JSModule(id: "\(file.path)#\(e.key)", key: e.key, name: name, file: file.path, format: format,
                         start: fn.start, end: fn.end, node: fn)
        m.wrapperParams = fn.list.compactMap(\.name)
        let params = fn.list.map { file.scopes.binding(for: $0) }
        let moduleRefs = params.count > 0 ? params[0]?.references ?? [] : []
        let exportRefs = params.count > 1 ? params[1]?.references ?? [] : []
        var exports = cjsExports(module: moduleRefs, exports: exportRefs, within: fn)
        if params.count > 2, let req = params[2] {
            for r in req.references {
                guard let parent = r.node.parent else { continue }
                if parent.kind == .callExpression, parent.a === r.node, let id = parent.list.first.flatMap(literalKey) {
                    m.dependencies.append(JSDependency(specifier: id, kind: .bundleRequire, offset: parent.start))
                } else if parent.kind == .memberExpression, parent.a === r.node, let call = parent.parent, call.kind == .callExpression, call.a === parent {
                    switch parent.memberName {
                    case "t", "n": // createFakeNamespaceObject / getDefaultExport
                        if let id = call.list.first.flatMap(literalKey) { m.dependencies.append(JSDependency(specifier: id, kind: .bundleRequire, offset: call.start)) }
                    case "bind": // lazy: n.e(1).then(n.bind(n, 123))
                        if call.list.count >= 2, let id = literalKey(call.list[1]) { m.dependencies.append(JSDependency(specifier: id, kind: .lazy, offset: call.start)) }
                    case "d": // n.d(exports, {name: () => value}) / n.d(exports, "name", getter)
                        if call.list.count >= 2 {
                            if call.list[1].kind == .objectExpression { exports += call.list[1].list.compactMap(\.keyName) }
                            else if let k = call.list[1].staticString { exports.append(k) }
                        }
                    default: break
                    }
                }
            }
        }
        // eval-source-map / eval devtools: the module body is a string.
        if m.dependencies.isEmpty, let code = evalString(fn) {
            m.dependencies = evalDependencies(code, offset: fn.start)
        }
        var seen = Set<String>()
        m.exports = exports.filter { seen.insert($0).inserted }
        return m
    }

    static func literalKey(_ n: JSNode) -> String? {
        if case .number(let d)? = n.value { return d == d.rounded() ? String(Int64(d)) : String(d) }
        return n.staticString
    }

    /// Path-like keys are names; otherwise `/*! ./src/a.js */`-style comments before the function,
    /// or `//# sourceURL=webpack:///./src/a.js` inside an eval'd body.
    static func moduleName(_ file: JSFile, _ e: Entry) -> String? {
        if e.key.contains("/") || e.key.contains(".js") { return cleanWebpackPath(e.key) }
        let from = e.keyNode?.start ?? e.fn.start
        let lo = max(0, from - 600)
        for c in file.parse.comments where c.start >= lo && c.end <= e.fn.start + 400 && c.start < e.fn.end {
            if let r = c.text.range(of: #"\*\*\* (.+?) \*\*\*"#, options: .regularExpression) {
                let inner = c.text[r].dropFirst(4).dropLast(4)
                return cleanWebpackPath(String(inner))
            }
        }
        if let code = evalString(e.fn), let r = code.range(of: #"sourceURL=webpack://[^\s"'?]*"#, options: .regularExpression) {
            return cleanWebpackPath(String(code[r].dropFirst("sourceURL=".count)))
        }
        return nil
    }

    static func cleanWebpackPath(_ s: String) -> String {
        var p = s
        if p.hasPrefix("webpack://") { p = String(p.dropFirst("webpack://".count)) }
        while p.hasPrefix("/") { p.removeFirst() }
        if let q = p.firstIndex(of: "?") { p = String(p[..<q]) }
        return p
    }

    /// The string passed to `eval(...)` when that is the module's whole body.
    static func evalString(_ fn: JSNode) -> String? {
        guard let body = fn.b, body.kind == .blockStatement else { return nil }
        for s in body.list {
            if s.kind == .expressionStatement, let c = s.a, c.kind == .callExpression, c.a?.name == "eval", let str = c.list.first?.staticString { return str }
        }
        return nil
    }

    static func evalDependencies(_ code: String, offset: Int) -> [JSDependency] {
        var out: [JSDependency] = []
        let re = try! NSRegularExpression(pattern: #"__webpack_require__\(\s*(?:/\*[^*]*\*/\s*)?(?:"([^"]+)"|'([^']+)'|(\d+))\s*\)"#)
        let ns = code as NSString
        for m in re.matches(in: code, range: NSRange(location: 0, length: ns.length)) {
            for g in 1...3 where m.range(at: g).location != NSNotFound {
                out.append(JSDependency(specifier: ns.substring(with: m.range(at: g)), kind: .bundleRequire, offset: offset))
            }
        }
        return out
    }
}
