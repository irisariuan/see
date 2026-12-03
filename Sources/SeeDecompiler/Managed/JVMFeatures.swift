import SeeCore
import SeeLoaders

/// Generic signatures (JVMS §4.7.9.1) as Java source text: `Ljava/util/List<Ljava/lang/String;>;`
/// → `List<String>`, `TT;` → `T`, method signatures split into type parameters, parameters and
/// return type. `inner` maps an internal class name to its display name (inner classes).
struct JavaSignature {
    let text: [Character]
    var pos = 0
    let inner: (String) -> String

    init(_ s: String, inner: @escaping (String) -> String) { text = Array(s); self.inner = inner }

    var atEnd: Bool { pos >= text.count }
    mutating func next() -> Character? { guard pos < text.count else { return nil }; defer { pos += 1 }; return text[pos] }
    func peek() -> Character? { pos < text.count ? text[pos] : nil }

    static let primitives: [Character: String] = ["B": "byte", "C": "char", "D": "double", "F": "float", "I": "int", "J": "long",
                                                  "S": "short", "Z": "boolean", "V": "void"]

    mutating func type() -> String {
        guard let c = next() else { return "?" }
        if let p = Self.primitives[c] { return p }
        switch c {
        case "[": return type() + "[]"
        case "T":
            var n = ""
            while let ch = next(), ch != ";" { n.append(ch) }
            return n
        case "L":
            var path = "", args = ""
            var out = ""
            while let ch = next() {
                if ch == ";" { break }
                if ch == "<" {
                    var list: [String] = []
                    while let p = peek(), p != ">" { list.append(typeArgument()) }
                    pos += 1
                    args = "<" + list.joined(separator: ", ") + ">"
                } else if ch == "." {
                    out = (out.isEmpty ? inner(path) : out) + args + "."
                    args = ""
                    path += "$"
                    var seg = ""
                    while let p = peek(), p != "<", p != ";", p != "." { seg.append(p); pos += 1 }
                    path += seg
                    out += seg
                } else { path.append(ch) }
            }
            return (out.isEmpty ? inner(path) : out) + args
        default: return "?"
        }
    }

    mutating func typeArgument() -> String {
        switch peek() {
        case "*": pos += 1; return "?"
        case "+": pos += 1; return "? extends " + type()
        case "-": pos += 1; return "? super " + type()
        default: return type()
        }
    }

    /// `<T:Ljava/lang/Object;U::Ljava/lang/Comparable<TU;>;>` → `<T, U extends Comparable<U>>`.
    mutating func typeParameters() -> String {
        guard peek() == "<" else { return "" }
        pos += 1
        var out: [String] = []
        while let p = peek(), p != ">" {
            var name = ""
            while let ch = next(), ch != ":" { name.append(ch) }
            var bounds: [String] = []
            if peek() != ":" { let b = type(); if b != "Object" { bounds.append(b) } }
            while peek() == ":" { pos += 1; bounds.append(type()) }
            out.append(bounds.isEmpty ? name : name + " extends " + bounds.joined(separator: " & "))
        }
        pos += 1
        return "<" + out.joined(separator: ", ") + ">"
    }

    /// Method signature → (type parameters, parameter types, return type).
    static func method(_ s: String, inner: @escaping (String) -> String) -> (typeParams: String, params: [String], ret: String) {
        var p = JavaSignature(s, inner: inner)
        let tps = p.typeParameters()
        var params: [String] = []
        if p.peek() == "(" {
            p.pos += 1
            while let c = p.peek(), c != ")" { params.append(p.type()) }
            p.pos += 1
        }
        return (tps, params, p.atEnd ? "void" : p.type())
    }

    static func field(_ s: String, inner: @escaping (String) -> String) -> String {
        var p = JavaSignature(s, inner: inner)
        return p.type()
    }
}

extension JVMPseudocode {
    /// Display name of a class (internal name): simple name, with member classes as
    /// `Outer.Inner` from InnerClasses; anonymous and local classes keep `Outer$1`.
    func typeText(_ name: String, depth: Int = 0) -> String {
        if depth < 8, let e = innerClassEntry(name), let outer = e.outer, let name = e.simpleName {
            return typeText(outer, depth: depth + 1) + "." + name
        }
        return ManagedText.simpleName(JavaDescriptor.dottedClass(name))
    }

    func innerClassEntry(_ name: String) -> JavaClassFile.InnerClass? {
        if let e = cf.innerClasses.first(where: { $0.inner == name }) { return e }
        for u in meta.units { if let e = u.classFile?.innerClasses.first(where: { $0.inner == name }) { return e } }
        return nil
    }

    /// Display type of a field/method descriptor element (`Lpkg/Outer$Inner;` → `Outer.Inner`).
    func descriptorText(_ d: String) -> String {
        JavaSignature.field(d, inner: { typeText($0) })
    }

    var classMember: JavaClassFile.Member? { cf.methods.first { $0.name == method.name && $0.descriptor == method.descriptor } }

    /// Local declarations from the LocalVariableTable (parameters excluded): one per name, typed
    /// from LocalVariableTypeTable generics when present.
    func localDeclarations(firstLocalSlot: Int) -> [[CodeToken]] {
        var seen = Set<String>(), out: [[CodeToken]] = []
        for v in code.locals.sorted(by: { ($0.startPC, $0.index) < ($1.startPC, $1.index) }) where v.index >= firstLocalSlot {
            guard seen.insert(v.name).inserted else { continue }
            let type = v.signature.map { JavaSignature.field($0, inner: { typeText($0) }) } ?? descriptorText(v.descriptor)
            out.append([CodeToken(kind: .type, text: type), CodeToken(kind: .text, text: " "), CodeToken(kind: .variable, text: v.name),
                        CodeToken(kind: .text, text: ";")])
        }
        return out
    }

    // MARK: invokedynamic

    /// A lambda, method reference or string concatenation for an `invokedynamic` call site.
    func invokeDynamic(index: Int, args: [MExpr], at a: Address) -> MExpr? {
        guard case .invokeDynamic(let bi, _) = cf.constant(index), bi < cf.bootstrapMethods.count else { return nil }
        let bsm = cf.bootstrapMethods[bi]
        guard case .methodHandle(_, let ref) = cf.constant(bsm.handle), let boot = cf.memberRef(ref) else { return nil }
        func t(_ kind: CodeTokenKind, _ s: String, target: Address? = nil) -> CodeToken { CodeToken(kind: kind, text: s, address: a, target: target) }
        switch (boot.owner, boot.name) {
        case ("java/lang/invoke/StringConcatFactory", "makeConcatWithConstants"):
            guard let r0 = bsm.arguments.first, case .string(let u) = cf.constant(r0), let recipe = cf.utf8(u) else { return nil }
            var parts: [MExpr] = [], lit = "", argIndex = 0, constIndex = 1
            func flush() { if !lit.isEmpty { parts.append(.atom(.constant, JVMBytecode.quoted(lit), at: a)); lit = "" } }
            for ch in recipe {
                if ch == "\u{1}" {
                    flush()
                    parts.append(argIndex < args.count ? args[argIndex] : .atom(.error, "?", at: a)); argIndex += 1
                } else if ch == "\u{2}" {
                    if constIndex < bsm.arguments.count, case .string(let cu) = cf.constant(bsm.arguments[constIndex]), let cs = cf.utf8(cu) { lit += cs }
                    constIndex += 1
                } else { lit.append(ch) }
            }
            flush()
            return concat(parts, at: a)
        case ("java/lang/invoke/StringConcatFactory", "makeConcat"):
            return concat(args, at: a)
        case ("java/lang/invoke/LambdaMetafactory", _):
            guard bsm.arguments.count >= 3, case .methodHandle(let kind, let implRef) = cf.constant(bsm.arguments[1]),
                  let impl = cf.memberRef(implRef), case .methodType(let mt) = cf.constant(bsm.arguments[2]),
                  let instantiated = cf.utf8(mt) else { return nil }
            let owner = typeText(impl.owner)
            let target = meta.methodTarget(owner: impl.owner, name: impl.name, descriptor: impl.descriptor)
            var e: MExpr
            if impl.name.hasPrefix("lambda$") {
                // (a, b) -> Owner.lambda$m$0(captured…, a, b)
                let n = JavaDescriptor.split(method: instantiated).params.count
                let names = (0..<n).map { "arg\($0)" }
                var toks = [t(.text, "(" + names.joined(separator: ", ") + ") -> ")]
                let isStatic = kind == 6
                var callArgs = args
                var recv: MExpr?
                if !isStatic, !callArgs.isEmpty { recv = callArgs.removeFirst() }
                callArgs += names.map { MExpr.atom(.variable, $0, at: a) }
                toks += MExpr.call(receiver: recv, owner: isStatic ? owner : nil, name: impl.name, target: target, args: callArgs, at: a, wide: false).tokens
                e = MExpr(tokens: toks, prec: 0)
            } else {
                // Method reference: Owner::m, recv::m, Owner::new.
                let lhs: [CodeToken] = args.count == 1 ? args[0].wrapped(16, at: a) : [t(.type, owner)]
                e = MExpr(tokens: lhs + [t(.text, "::"), t(.function, impl.name == "<init>" ? "new" : impl.name, target: target)], prec: 16)
            }
            e.sideEffect = true
            return e
        default:
            return nil
        }
    }

    func concat(_ parts: [MExpr], at a: Address) -> MExpr {
        guard var e = parts.first else { return .atom(.constant, "\"\"", at: a) }
        if parts.count == 1 { e = .binary(.atom(.constant, "\"\"", at: a), "+", e, prec: 12, at: a) }
        for p in parts.dropFirst() { e = .binary(e, "+", p, prec: 12, at: a) }
        e.sideEffect = parts.contains { $0.sideEffect }
        return e
    }

    // MARK: Enum switch

    /// `Outer$1.$SwitchMap$pkg$E[x.ordinal()]` → key `x` and case labels (map value → constant).
    func enumSwitchKey(_ key: [CodeToken]) -> ([CodeToken], [Int: String])? {
        guard let mi = key.firstIndex(where: { $0.text.hasPrefix("$SwitchMap$") }), mi + 1 < key.count, key[mi + 1].text == "[",
              key.last?.text == "]", key.count >= mi + 7 else { return nil }
        // … [ recv . ordinal ( ) ]
        let n = key.count
        guard key[n - 2].text == ")", key[n - 3].text == "(", key[n - 4].text == "ordinal", key[n - 5].text == "." else { return nil }
        let field = key[mi].text
        let classes = meta.units.compactMap(\.classFile).filter { c in c.fields.contains { $0.name == field } }
        guard let cls = classes.first(where: { $0.thisClass.hasPrefix(cf.thisClass + "$") }) ?? classes.first else { return nil }
        let labels = enumSwitchMap(owner: cls.thisClass, field: field)
        guard !labels.isEmpty else { return nil }
        return (Array(key[(mi + 2)..<(n - 5)]), labels)
    }

    /// javac's enum switch map: the `<clinit>` of the synthetic class holding `$SwitchMap$…`
    /// stores `map[E.X.ordinal()] = k`; returns k → constant name `X`.
    func enumSwitchMap(owner: String, field: String) -> [Int: String] {
        guard let cls = meta.units.lazy.compactMap({ $0.classFile }).first(where: { $0.thisClass == owner }),
              let clinit = cls.methods.first(where: { $0.name == "<clinit>" }), let body = clinit.code else { return [:] }
        let insns = JVMBytecode.decode(body.bytes)
        var out: [Int: String] = [:]
        var k = 0
        while k + 4 < insns.count {
            // getstatic map; getstatic E.X; invokevirtual ordinal; iconst/bipush v; iastore
            if insns[k].opcode == 0xb2, cls.memberRef(insns[k].index)?.name == field, insns[k + 1].opcode == 0xb2,
               let constant = cls.memberRef(insns[k + 1].index), insns[k + 2].opcode == 0xb6, insns[k + 4].opcode == 0x4f,
               let v = Self.intConstant(insns[k + 3]) {
                out[v] = constant.name
                k += 5
            } else { k += 1 }
        }
        return out
    }

    /// Ordinal → constant name of an enum in the loaded classes (ACC_ENUM fields in declaration
    /// order, which javac uses for ordinals).
    func enumOrdinals(_ name: String) -> [Int: String] {
        guard let cls = meta.units.lazy.compactMap({ $0.classFile }).first(where: { $0.thisClass == name }) else { return [:] }
        let constants = cls.fields.filter { $0.access & 0x4000 != 0 }
        return Dictionary(uniqueKeysWithValues: constants.enumerated().map { ($0.offset, $0.element.name) })
    }

    static func intConstant(_ i: JVMInstruction) -> Int? {
        switch i.opcode {
        case 0x02...0x08: return Int(i.opcode) - 3
        case 0x10, 0x11: return i.value
        default: return nil
        }
    }
}
