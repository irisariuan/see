public import Foundation

public struct JSLocation: Sendable, Codable, Hashable {
    public var file: String
    public var module: String
    public var line: Int
    public var column: Int
    public var offset: Int
    public var end: Int
    /// definition, read, write, readwrite, property
    public var access: String
    /// Enclosing function name.
    public var context: String
    /// Source text around the location (one line, trimmed for minified code).
    public var snippet: String
}

public struct JSXRefResult: Sendable, Codable {
    public var name: String
    /// Binding kind (var, let, const, function, class, parameter, import, catch), "global", or "property".
    public var kind: String
    public var definitions: [JSLocation]
    public var references: [JSLocation]
}

public enum JSXRefs {
    static func snippet(_ file: JSFile, _ offset: Int, _ end: Int) -> String {
        let bytes = file.bytes
        var s = offset, e = end
        var budget = 50
        while s > 0, budget > 0, bytes[s - 1] != 0x0A { s -= 1; budget -= 1 }
        // One line: up to the node's end plus some context, never past a newline.
        e = offset
        budget = min(end - offset, 90) + 70
        while e < bytes.count, budget > 0, bytes[e] != 0x0A { e += 1; budget -= 1 }
        var t = String(decoding: bytes[s..<min(e, bytes.count)], as: UTF8.self).trimmingCharacters(in: .whitespaces)
        if s > 0, bytes[s - 1] != 0x0A { t = "…" + t }
        if e < bytes.count, bytes[e] != 0x0A { t += "…" }
        return t
    }

    static func location(_ file: JSFile, _ n: JSNode, access: String) -> JSLocation {
        let p = file.position(n.start)
        return JSLocation(file: file.path, module: file.module(at: n.start)?.id ?? file.path, line: p.line, column: p.column,
                          offset: n.start, end: n.end, access: access,
                          context: JSSymbols.enclosingFunctionName(file, offset: n.start), snippet: snippet(file, n.start, n.end))
    }

    public static func result(for b: JSBinding, in file: JSFile) -> JSXRefResult {
        JSXRefResult(name: b.name, kind: b.kind.rawValue,
                     definitions: b.declarations.map { location(file, $0, access: "definition") },
                     references: b.references.map { location(file, $0.node, access: $0.isReadWrite ? "readwrite" : $0.isWrite ? "write" : "read") })
    }

    /// Cross references for the identifier at an offset: its binding (definition and uses), the
    /// global of that name, or — for `obj.name` and `{name: …}` — every property use of the name.
    public static func at(_ offset: Int, in file: JSFile, project: JSProject?) -> JSXRefResult? {
        let n = JSSymbols.node(at: offset, in: file)
        if n.kind == .identifier, let b = file.scopes.binding(for: n) { return result(for: b, in: file) }
        if n.kind == .identifier, let name = n.name {
            if let p = n.parent, (p.kind == .memberExpression && p.b === n && !p.isComputed)
                || ((p.kind == .property || p.kind == .methodDefinition || p.kind == .propertyDefinition) && p.a === n && !p.isComputed) {
                return property(name, project: project, files: project == nil ? [file] : nil)
            }
            if let refs = file.scopes.globals[name] {
                return JSXRefResult(name: name, kind: "global", definitions: [],
                                    references: refs.map { location(file, $0.node, access: $0.isWrite ? "write" : "read") })
            }
        }
        if n.kind == .privateIdentifier, let name = n.name { return property(name, project: project, files: [file]) }
        return nil
    }

    /// Every binding with this name (optionally only in one file), plus globals.
    public static func named(_ name: String, project: JSProject, file: JSFile? = nil) -> [JSXRefResult] {
        var out: [JSXRefResult] = []
        for f in file.map({ [$0] }) ?? project.files {
            for b in f.scopes.bindings where b.name == name { out.append(result(for: b, in: f)) }
            if let refs = f.scopes.globals[name] {
                out.append(JSXRefResult(name: name, kind: "global", definitions: [],
                                        references: refs.map { location(f, $0.node, access: $0.isWrite ? "write" : "read") }))
            }
        }
        return out
    }

    /// Property-name uses: `x.name`, `x["name"]`, `{name: …}`, class members. Property names survive
    /// minification, so this is often the most useful xref in a bundle.
    public static func property(_ name: String, project: JSProject?, files: [JSFile]? = nil, limit: Int = 5000) -> JSXRefResult {
        var defs: [JSLocation] = []
        var uses: [JSLocation] = []
        for f in files ?? project?.files ?? [] {
            f.parse.program.walk { n in
                guard defs.count + uses.count < limit else { return false }
                switch n.kind {
                case .memberExpression where n.memberName == name:
                    let isWrite = n.parent?.kind == .assignmentExpression && n.parent?.a === n
                    uses.append(location(f, n.b ?? n, access: isWrite ? "write" : "property"))
                case .property, .methodDefinition, .propertyDefinition:
                    if n.keyName == name, let k = n.a { defs.append(location(f, k, access: "definition")) }
                default: break
                }
                return true
            }
        }
        return JSXRefResult(name: name, kind: "property", definitions: defs, references: uses)
    }
}
