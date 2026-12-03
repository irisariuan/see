public import SeeCore
public import SeeLoaders
import SeeAnalysis

/// Try/catch structure in pseudocode, for every backend (docs/exceptions.md). Neither the Ghidra
/// nor the native decompiler models exception edges, so the facade rewrites their output: the
/// lines produced from a try region's instructions are wrapped in `try { … }` (`__try` for SEH)
/// followed by one `catch (T) { … }` / `__except` / `__finally` clause per handler, each naming
/// the handler address. When the region's lines do not form a nestable run (they cross a brace
/// the backend emitted, or no line carries the region's addresses) a structured
/// `// try 0x…–0x… → catch (…)` comment is placed instead.
public enum ExceptionPseudocode {
    public static func apply(_ result: inout DecompiledFunction, info: FunctionEHInfo) {
        if let parent = info.parent {
            result.lines.insert(CodeLine(indent: 0, tokens: [CodeToken(kind: .comment, text: "// exception funclet of ", address: info.start),
                                                             CodeToken(kind: .label, text: parent.hex, target: parent)]), at: 0)
        }
        // Inner (smaller) regions first; each pass recomputes line positions.
        let regions = info.regions.filter { !$0.handlers.isEmpty && $0.end > $0.start }
            .sorted { ($0.end - $0.start, $0.start) < ($1.end - $1.start, $1.start) }
        for r in regions { wrap(&result, region: r, scheme: info.scheme, objc: info.language == "objc") }
    }

    static func lineInRegion(_ l: CodeLine, _ r: EHTryRegion, edgeVars: Set<String> = []) -> Bool {
        if isEdgeLine(l, edgeVars: edgeVars) { return false }
        return l.tokens.contains { t in t.kind != .comment && t.address.map { r.range.contains($0) } == true }
    }

    /// The exception-edge test both backends print (`b = __exception_thrown();`, `if (b) {`,
    /// `if (__exception_thrown()) {`): it carries the call's address but is not try-body code.
    static func isEdgeLine(_ l: CodeLine, edgeVars: Set<String>) -> Bool {
        let text = l.tokens.map(\.text).joined()
        if text.contains("__exception_thrown") { return true }
        let t = text.trimmingCharacters(in: .whitespaces)
        guard t.hasPrefix("if (") || t.hasPrefix("} else if (") || t.hasPrefix("else if (") else { return false }
        return edgeVars.contains { t.contains("(\($0))") || t.contains("(!\($0))") }
    }

    /// Variables assigned from `__exception_thrown()`.
    static func edgeVariables(_ lines: [CodeLine]) -> Set<String> {
        var out = Set<String>()
        for l in lines {
            let text = l.tokens.map(\.text).joined().trimmingCharacters(in: .whitespaces)
            guard text.contains("= __exception_thrown()"), let eq = text.range(of: " =") else { continue }
            out.insert(String(text[..<eq.lowerBound]).trimmingCharacters(in: .whitespaces))
        }
        return out
    }

    static func braceDelta(_ l: CodeLine) -> (min: Int, end: Int) {
        var d = 0, lo = 0
        for t in l.tokens where t.kind != .comment && t.kind != .constant {
            for c in t.text {
                if c == "{" { d += 1 } else if c == "}" { d -= 1; lo = min(lo, d) }
            }
        }
        return (lo, d)
    }

    static func wrap(_ result: inout DecompiledFunction, region r: EHTryRegion, scheme: EHScheme, objc: Bool = false) {
        let label: (Address) -> String = { $0.hex }
        let catches = r.handlers.filter { $0.kind != .cleanup && $0.kind != .exceptionSpec }
        let cleanups = r.handlers.filter { $0.kind == .cleanup }
        let edgeVars = edgeVariables(result.lines)
        let hits = result.lines.indices.filter { lineInRegion(result.lines[$0], r, edgeVars: edgeVars) }
        func comment(at index: Int, indent: Int) {
            let text = "// " + ExceptionText.describe(r, label: label) + (r.landingPad.map { " (landing pad \($0.hex))" } ?? "")
            result.lines.insert(CodeLine(indent: indent, tokens: [CodeToken(kind: .comment, text: text, address: r.start)]), at: index)
        }
        guard let first = hits.first, let last = hits.last else {
            // Nothing printed from the region: say so after the signature line.
            let at = result.lines.firstIndex { $0.tokens.contains { $0.text.contains("{") } }.map { $0 + 1 } ?? 0
            comment(at: min(at, result.lines.count), indent: at > 0 ? 4 : 0)
            return
        }
        let base = result.lines[first].indent
        var depth = 0, ok = first > 0 && !catches.isEmpty
        for i in first...last where ok {
            let (lo, end) = braceDelta(result.lines[i])
            if depth + lo < 0 { ok = false }
            depth += end
            if result.lines[i].indent < base { ok = false }
        }
        if depth != 0 { ok = false }
        guard ok else {
            comment(at: first, indent: base)
            return
        }
        for i in first...last { result.lines[i].indent += 4 }
        let seh = scheme == .seh
        var out: [CodeLine] = []
        out.append(CodeLine(indent: base, tokens: [CodeToken(kind: .keyword, text: seh ? "__try" : (objc ? "@try" : "try"), address: r.start),
                                                   CodeToken(kind: .text, text: " {")]))
        out += result.lines[first...last]
        out.append(CodeLine(indent: base, tokens: [CodeToken(kind: .text, text: "}")]))
        for h in catches {
            var head: [CodeToken] = []
            switch h.kind {
            case .catch, .catchAll:
                let text = ExceptionText.describe(h, label: label) // "catch (T)"
                head = [CodeToken(kind: .keyword, text: objc ? "@catch" : "catch", address: h.clause ?? h.address),
                        CodeToken(kind: .text, text: text.dropFirst("catch".count) + " {")]
            case .except:
                head = [CodeToken(kind: .keyword, text: "__except", address: h.address),
                        CodeToken(kind: .text, text: ExceptionText.describe(h, label: label).dropFirst("__except".count) + " {")]
            case .finally:
                head = [CodeToken(kind: .keyword, text: "__finally", address: h.address), CodeToken(kind: .text, text: " {")]
            default: continue
            }
            out.append(CodeLine(indent: base, tokens: head))
            if let c = h.clause, let pad = r.landingPad {
                // The clause's own handler block, after the landing pad's selector dispatch.
                out.append(CodeLine(indent: base + 4, tokens: [CodeToken(kind: .comment, text: "// clause "),
                                                               CodeToken(kind: .label, text: c.hex, target: c),
                                                               CodeToken(kind: .comment, text: " (landing pad "),
                                                               CodeToken(kind: .label, text: pad.hex, target: pad),
                                                               CodeToken(kind: .comment, text: ")")]))
            } else if let a = h.address {
                let what = r.landingPad != nil ? "landing pad " : (h.kind == .except ? "handler at " : "funclet ")
                out.append(CodeLine(indent: base + 4, tokens: [CodeToken(kind: .comment, text: "// " + what),
                                                               CodeToken(kind: .label, text: a.hex, target: a)]))
            }
            out.append(CodeLine(indent: base, tokens: [CodeToken(kind: .text, text: "}")]))
        }
        if let pad = cleanups.first?.address ?? (cleanups.isEmpty ? nil : r.landingPad) {
            out.append(CodeLine(indent: base, tokens: [CodeToken(kind: .comment, text: "// on unwind: cleanup at landing pad "),
                                                       CodeToken(kind: .label, text: pad.hex, target: pad)]))
        }
        result.lines.replaceSubrange(first...last, with: out)
    }
}
