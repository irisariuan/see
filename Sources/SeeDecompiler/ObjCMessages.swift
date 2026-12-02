import SeeCore
import SeeAnalysis

/// Presents Objective-C selector stubs (`ObjCStubs`) as message sends, for every backend:
/// a stub's own body becomes `return [self sel:arg1];`, and a call to a stub,
/// `objc_msgSend$sel:with:(recv, x1, a, b)`, becomes `[recv sel:a with:b]`.
enum ObjCMessages {
    /// Pseudocode for the stub itself (no engine needed: the body is always the same).
    static func stubFunction(_ stub: ObjCStubs.Stub, name: String, backend: String) -> DecompiledFunction {
        let a = stub.address
        func t(_ kind: CodeTokenKind, _ text: String, target: Address? = nil) -> CodeToken {
            CodeToken(kind: kind, text: text, address: a, target: target)
        }
        let args = (0..<stub.argumentCount).map { "arg\($0 + 1)" }
        var header = [t(.type, "id"), t(.text, " "), t(.function, name, target: a), t(.text, "(")]
        header += [t(.type, "id"), t(.text, " "), t(.parameter, "self")]
        for arg in args { header += [t(.text, ", "), t(.type, "id"), t(.text, " "), t(.parameter, arg)] }
        header.append(t(.text, ")"))

        var send = [t(.keyword, "return"), t(.text, " "), t(.text, "[")]
        send.append(t(.parameter, "self"))
        send += selectorParts(stub, arguments: args.map { [t(.parameter, $0)] }, address: a)
        send += [t(.text, "]"), t(.text, ";")]

        let lines = [
            CodeLine(indent: 0, tokens: header),
            CodeLine(indent: 0, tokens: [t(.text, "{")]),
            CodeLine(indent: 2, tokens: [t(.comment, "// Selector stub: sends \(stub.selector) through objc_msgSend.")]),
            CodeLine(indent: 2, tokens: send),
            CodeLine(indent: 0, tokens: [t(.text, "}")]),
        ]
        return DecompiledFunction(address: a, name: name, backend: backend, lines: lines, ir: nil,
                                  warnings: [], dependencies: [a], elapsed: 0)
    }

    /// Rewrite calls to selector stubs as message sends. `stub` maps a callee token to its stub
    /// (engines do not always attach a target address, so the name is passed too). A call the
    /// engine wrapped over several lines is joined back onto its first line.
    static func rewriteCalls(in result: inout DecompiledFunction, stub: (_ name: String, _ target: Address?) -> ObjCStubs.Stub?) {
        var lines = result.lines
        var li = 0
        while li < lines.count {
            var tokens = lines[li].tokens
            var i = 0
            while i < tokens.count {
                guard tokens[i].kind == .function, let s = stub(tokens[i].text, tokens[i].target) else { i += 1; continue }
                var call = parseCall(tokens, nameIndex: i)
                var joined = 0
                while call == nil, joined < 4, li + joined + 1 < lines.count {
                    joined += 1
                    tokens += lines[li + joined].tokens
                    call = parseCall(tokens, nameIndex: i)
                }
                guard let call else {
                    tokens.removeLast(tokens.count - lines[li].tokens.count)  // undo the trial join
                    i += 1
                    continue
                }
                if joined > 0 {
                    lines.removeSubrange((li + 1)...(li + joined))
                }
                let send = message(s, call: call, address: tokens[i].address)
                tokens.replaceSubrange(i..<call.end, with: send)
                lines[li].tokens = tokens
                i += send.count
            }
            li += 1
        }
        result.lines = lines
    }

    private struct Call {
        var arguments: [[CodeToken]]
        /// Index just past the closing parenthesis.
        var end: Int
    }

    /// The argument list after the callee at `nameIndex`: `name ( a , b )`, nested parentheses allowed.
    private static func parseCall(_ tokens: [CodeToken], nameIndex: Int) -> Call? {
        var j = nameIndex + 1
        while j < tokens.count, tokens[j].text.allSatisfy(\.isWhitespace), !tokens[j].text.isEmpty { j += 1 }
        // Backends space punctuation differently (Ghidra "," vs the native emitter ", ").
        func punct(_ t: CodeToken) -> String { t.text.trimmingCharacters(in: .whitespaces) }
        guard j < tokens.count, punct(tokens[j]) == "(" else { return nil }
        var depth = 0
        var args: [[CodeToken]] = []
        var current: [CodeToken] = []
        for k in (j + 1)..<tokens.count {
            let text = punct(tokens[k])
            if tokens[k].kind != .constant, tokens[k].kind != .comment {
                if text == "(" { depth += 1 }
                if text == ")" {
                    if depth == 0 {
                        if !trimmed(current).isEmpty || !args.isEmpty { args.append(trimmed(current)) }
                        return Call(arguments: args, end: k + 1)
                    }
                    depth -= 1
                }
                if text == ",", depth == 0 {
                    args.append(trimmed(current))
                    current = []
                    continue
                }
            }
            current.append(tokens[k])
        }
        return nil
    }

    private static func trimmed(_ tokens: [CodeToken]) -> [CodeToken] {
        var t = tokens[...]
        while let f = t.first, f.text.allSatisfy(\.isWhitespace) { t = t.dropFirst() }
        while let l = t.last, l.text.allSatisfy(\.isWhitespace) { t = t.dropLast() }
        return Array(t)
    }

    /// `[receiver part1:arg1 part2:arg2]`. The engine passes x1 (the selector register, which
    /// the stub overwrites) as the second argument; it is dropped when present.
    private static func message(_ stub: ObjCStubs.Stub, call: Call, address: Address?) -> [CodeToken] {
        let args = call.arguments
        let first = args.count >= stub.argumentCount + 2 ? 2 : 1
        var rest = args.count > first ? Array(args[first...]) : []
        let selectorArgs = (0..<stub.argumentCount).map { k in
            k < rest.count ? rest[k] : [CodeToken(kind: .error, text: "?", address: address)]
        }
        rest = rest.count > stub.argumentCount ? Array(rest[stub.argumentCount...]) : []
        let receiver = args.first.flatMap { $0.isEmpty ? nil : $0 } ?? [CodeToken(kind: .error, text: "?", address: address)]
        var out = [CodeToken(kind: .text, text: "[", address: address)]
        out += receiver
        out += selectorParts(stub, arguments: selectorArgs, address: address)
        for extra in rest { out.append(CodeToken(kind: .text, text: ", ", address: address)); out += extra }  // variadic
        out.append(CodeToken(kind: .text, text: "]", address: address))
        return out
    }

    /// ` part1:arg1 part2:arg2`, or ` selector` for a unary selector. Selector parts are
    /// function tokens pointing at the stub, so they stay navigable.
    private static func selectorParts(_ stub: ObjCStubs.Stub, arguments: [[CodeToken]], address: Address?) -> [CodeToken] {
        let space = CodeToken(kind: .text, text: " ", address: address)
        guard stub.argumentCount > 0 else {
            return [space, CodeToken(kind: .function, text: stub.selector, address: address, target: stub.address)]
        }
        var out: [CodeToken] = []
        var parts = stub.selector.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        parts.removeLast()  // after the final colon
        for (k, part) in parts.enumerated() {
            out.append(space)
            out.append(CodeToken(kind: .function, text: part + ":", address: address, target: stub.address))
            if k < arguments.count { out += arguments[k] }
        }
        return out
    }
}
