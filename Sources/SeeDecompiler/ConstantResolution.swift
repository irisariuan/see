public import SeeCore
public import SeeAnalysis

/// Shows integer constants that are addresses as what they point to: a string literal, a
/// function or a named symbol (`LMutex(…, 0x103ad4d52, 1)` → `LMutex(…, "WebExtDisableManager.cpp:…", 1)`).
/// Runs on every returned result, for every backend, so names stay current and the
/// pseudocode-pane toggle needs no re-decompilation.
enum ConstantResolution {
    /// Constants below this are counts, flags and offsets, never addresses worth resolving.
    static let minimumAddress: UInt64 = 0x1000

    static func apply(_ result: DecompiledFunction, program: Program, resolve: Bool) -> DecompiledFunction {
        var out = result
        for li in out.lines.indices {
            for ti in out.lines[li].tokens.indices where out.lines[li].tokens[ti].kind == .constant {
                if resolve {
                    resolveToken(&out.lines[li].tokens[ti], program: program)
                } else {
                    unresolveToken(&out.lines[li].tokens[ti])
                }
            }
        }
        return out
    }

    /// The address an integer literal names, when it is mapped in the image.
    static func address(_ text: String, program: Program) -> Address? {
        guard let lit = IntegerLiteral(text), !lit.negative, lit.magnitude >= minimumAddress,
              program.image.isMapped(lit.magnitude) else { return nil }
        return lit.magnitude
    }

    private static func resolveToken(_ t: inout CodeToken, program: Program) {
        guard let a = address(t.text, program: program) else { return }
        if let s = program.string(at: a)?.value {
            t.text = "\"" + NEmitter.escape(s) + "\""
        } else if program.function(at: a) != nil {
            t.kind = .function
            t.text = NativeBackend.functionName(program, a)
        } else if let n = program.name(at: a) {
            t.kind = .global
            t.text = n
        } else {
            return
        }
        t.target = a
        t.constantSite = nil
    }

    /// A string literal whose address the backend recorded prints as that address.
    private static func unresolveToken(_ t: inout CodeToken) {
        guard t.text.hasPrefix("\""), let a = t.target else { return }
        t.text = "0x" + String(a, radix: 16)
    }
}
