public import SeeCore
public import SeeDecompiler

/// Puts `const`, `volatile` and `restrict` back into pseudocode declarations.
///
/// Ghidra's decompiler has no qualified datatypes, so the engine receives every type with its
/// qualifiers stripped (EngineSync.swift). The archive still knows them: this pass finds the
/// declarations of typed variables, parameters and globals in the finished output and inserts
/// the qualifier keywords at the C position (`const char *s`, `char *const p`,
/// `int *restrict dst`), leaving the engine's spelling of the type itself alone.
public enum QualifierRendering {
    /// Typed names in one function: locals and parameters by the backend's name, globals by
    /// address.
    public struct Context: Sendable {
        public var variables: [String: TypeRef] = [:]
        public var globals: [Address: TypeRef] = [:]
        public init(variables: [String: TypeRef] = [:], globals: [Address: TypeRef] = [:]) {
            self.variables = variables
            self.globals = globals
        }
        var isEmpty: Bool { variables.isEmpty && globals.isEmpty }
    }

    /// Qualifier sets of a type, read the way C prints them: `base` before the base type, then
    /// one entry per `*` from left (innermost pointer) to right (outermost).
    struct Shape: Equatable {
        var base: TypeQualifiers
        var stars: [TypeQualifiers]
        var isEmpty: Bool { base.isEmpty && stars.allSatisfy(\.isEmpty) }
    }

    static func shape(of t: TypeRef) -> Shape? {
        var outerFirst: [TypeQualifiers] = []
        var cur = t
        while true {
            let q = cur.qualifiers
            switch cur.unqualified {
            case .pointer(let inner):
                outerFirst.append(q)
                cur = inner
            case .array, .function:
                return nil  // printed with a suffix after the name: left alone
            default:
                return Shape(base: q, stars: outerFirst.reversed())
            }
        }
    }

    public static func apply(_ result: inout DecompiledFunction, context: Context) {
        guard !context.isEmpty else { return }
        for li in result.lines.indices {
            var tokens = result.lines[li].tokens
            var i = 0
            var changed = false
            while i < tokens.count {
                if let t = type(of: tokens[i], context), let s = shape(of: t), !s.isEmpty,
                   let rewritten = rewrite(tokens, nameAt: i, shape: s) {
                    i += rewritten.count - tokens.count
                    tokens = rewritten
                    changed = true
                }
                i += 1
            }
            if changed { result.lines[li].tokens = tokens }
        }
    }

    static func type(of token: CodeToken, _ c: Context) -> TypeRef? {
        switch token.kind {
        case .variable, .parameter: c.variables[token.baseName]
        case .global: token.target.flatMap { c.globals[$0] }
        default: nil
        }
    }

    static func isBlank(_ t: CodeToken) -> Bool { t.kind != .type && t.text.allSatisfy { $0 == " " } }
    static func isStars(_ t: CodeToken) -> Bool { t.kind != .type && !t.text.isEmpty && t.text.allSatisfy { $0 == "*" || $0 == " " } }

    /// The tokens with qualifiers inserted, when the name at `nameAt` is being declared (type
    /// tokens directly before it, a declarator end after it) and the printed pointer depth
    /// matches the type's; nil otherwise.
    static func rewrite(_ tokens: [CodeToken], nameAt i: Int, shape: Shape) -> [CodeToken]? {
        // After the name: the end of a declarator.
        if i + 1 < tokens.count {
            let after = tokens[i + 1].text.trimmingCharacters(in: .whitespaces)
            guard after.isEmpty || [";", ",", ")", "=", "[", ";"].contains(where: { after.hasPrefix($0) }) else { return nil }
        }
        // Before it: blanks and stars, then the type tokens.
        var j = i - 1
        var starTokens: [Int] = []
        while j >= 0, isBlank(tokens[j]) || isStars(tokens[j]) {
            if tokens[j].text.contains("*") { starTokens.append(j) }
            j -= 1
        }
        guard j >= 0, tokens[j].kind == .type else { return nil }
        var typeStart = j
        while typeStart - 1 >= 0, tokens[typeStart - 1].kind == .type || (isBlank(tokens[typeStart - 1]) && typeStart - 2 >= 0 && tokens[typeStart - 2].kind == .type) {
            typeStart -= 1
        }
        // Something that is not part of a declaration before the type: `(` `,` or line start.
        if typeStart > 0 {
            let before = tokens[typeStart - 1].text.trimmingCharacters(in: .whitespaces)
            guard before.isEmpty || before.hasSuffix("(") || before.hasSuffix(",") || before.hasSuffix("{") || before.hasSuffix(";") else { return nil }
        }
        let starCount = starTokens.reduce(0) { $0 + tokens[$1].text.filter { $0 == "*" }.count }
        guard starCount == shape.stars.count else { return nil }
        // Rebuild the declaration's type part: base qualifiers, the type tokens, then the stars
        // with their qualifiers (`*const `).
        var out = Array(tokens[..<typeStart])
        if !shape.base.isEmpty {
            out.append(CodeToken(kind: .keyword, text: shape.base.cText, address: tokens[typeStart].address))
            out.append(CodeToken(kind: .text, text: " "))
        }
        out += tokens[typeStart...j]
        if shape.stars.isEmpty {
            out += tokens[(j + 1)..<i]
        } else {
            out.append(CodeToken(kind: .text, text: " "))
            for q in shape.stars {
                out.append(CodeToken(kind: .text, text: "*"))
                if !q.isEmpty {
                    out.append(CodeToken(kind: .keyword, text: q.cText))
                    out.append(CodeToken(kind: .text, text: " "))
                }
            }
        }
        out += tokens[i...]
        return out
    }
}

extension TypeArchive {
    /// The archive's qualified types for one function's output.
    func qualifierContext(function: Address) -> QualifierRendering.Context {
        var c = QualifierRendering.Context()
        let s = state.withLock { $0 }
        func keep(_ t: TypeRef) -> Bool { t != t.strippingQualifiers }
        if let sig = s.signatures[function] {
            for (k, p) in sig.parameters.enumerated() where keep(p.type) {
                c.variables[p.name ?? "param_\(k + 1)"] = p.type
            }
        }
        for (n, t) in s.locals[function] ?? [:] where keep(t) { c.variables[n] = t }
        for (a, g) in s.globals where keep(g.type) { c.globals[a] = g.type }
        return c
    }

    public func adjustOutput(_ result: inout DecompiledFunction) {
        QualifierRendering.apply(&result, context: qualifierContext(function: result.address))
        applyLibraryEquates(&result)
    }
}
