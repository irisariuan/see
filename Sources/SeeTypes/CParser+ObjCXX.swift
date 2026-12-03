// Objective-C and C++ declarations for CParser.
//
// Objective-C: `@interface` (classes, categories, ivars, properties, methods), `@protocol`,
// `@class`, `@compatibility_alias`; `@implementation` blocks are skipped. A class becomes a
// structure (superclass first as `super`, or `isa` for a root class, then the ivars) and every
// method a prototype named `-[Class sel]` with `self` and `_cmd` first.
//
// C++ (a practical subset): namespaces, classes and structs with data members, methods,
// constructors and destructors, access specifiers, single and multiple inheritance, virtual
// methods (a `<Class>_vtbl` structure and a `_vptr` member), nested types, references (as
// pointers), default arguments, and class templates instantiated on use (`Box<int>` parses the
// template body with `T = int`). Names are qualified (`ns::Widget`, `ns::Widget::draw`).

/// A class template: its parameters and the tokens of its body (from `struct`/`class` to `;`).
struct CXXTemplate {
    struct Param { var name: String; var isType: Bool; var defaultTokens: [CToken] }
    var name: String
    var params: [Param]
    var body: [CToken]
}

private let objcSkippableWords: Set<String> = [
    "in", "out", "inout", "bycopy", "byref", "oneway", "nullable", "nonnull", "null_unspecified", "null_resettable",
    "__nullable", "__nonnull", "__null_unspecified", "_Nullable", "_Nonnull", "_Null_unspecified", "__kindof", "const",
]

private let cxxMemberSkippable: Set<String> = ["inline", "explicit", "constexpr", "mutable", "consteval", "constinit", "extern"]

extension Engine {
    // MARK: Detection

    /// C++ keywords used the C++ way: `namespace N {`, `class C {`/`class C :`, `template <`,
    /// or a `::` between identifiers.
    static func looksLikeCXX(_ t: [CToken]) -> Bool {
        guard t.count > 3 else { return false }
        for i in 0..<(t.count - 3) where t[i].kind == .ident {
            switch t[i].text {
            case "namespace": if t[i + 1].kind == .ident && t[i + 2].text == "{" { return true }
            case "class": if t[i + 1].kind == .ident && (t[i + 2].text == "{" || (t[i + 2].text == ":" && t[i + 3].text != ":")) { return true }
            case "template": if t[i + 1].text == "<" { return true }
            default: if t[i + 1].text == ":", t[i + 2].text == ":", t[i + 3].kind == .ident, t[i + 1].column + 1 == t[i + 2].column { return true }
            }
        }
        return false
    }

    // MARK: Names

    func isScopeSeparator(at k: Int = 0) -> Bool {
        let a = peekToken(k), b = peekToken(k + 1)
        return a.kind == .punct && a.text == ":" && b.kind == .punct && b.text == ":" && a.line == b.line && a.column + 1 == b.column
    }

    /// `name` qualified by the enclosing namespaces and classes.
    func qualify(_ name: String) -> String { nsStack.isEmpty ? name : (nsStack + [name]).joined(separator: "::") }

    /// A type name as written, resolved from the innermost scope outwards.
    func lookupCXX(_ name: String, absolute: Bool = false) -> String? {
        if absolute { return scope.definition(named: name) != nil ? name : nil }
        for k in stride(from: nsStack.count, through: 0, by: -1) {
            let n = (Array(nsStack.prefix(k)) + [name]).joined(separator: "::")
            if scope.definition(named: n) != nil { return n }
        }
        return nil
    }

    func lookupTemplate(_ name: String) -> String? {
        for k in stride(from: nsStack.count, through: 0, by: -1) {
            let n = (Array(nsStack.prefix(k)) + [name]).joined(separator: "::")
            if templates[n] != nil { return n }
        }
        return nil
    }

    func binding(_ name: String) -> TypeRef? {
        for b in typeBindings.reversed() { if let t = b[name] { return t } }
        return nil
    }

    /// A (possibly qualified or templated) C++ type name at the cursor, consumed only when it
    /// names a known type.
    mutating func cxxTypeSpecifier() throws(CParseError) -> TypeRef? {
        let save = pos
        var absolute = false
        if isScopeSeparator() { absolute = true; pos += 2 }
        var parts: [String] = []
        while cur.kind == .ident {
            let part = next().text
            let written = (parts + [part]).joined(separator: "::")
            if isPunct("<"), let tmpl = absolute ? (templates[written] != nil ? written : nil) : lookupTemplate(written) {
                parts = [try instantiate(tmpl)]
                absolute = true
            } else {
                parts.append(part)
            }
            if isScopeSeparator(), peekToken(2).kind == .ident { pos += 2; continue }
            break
        }
        if !parts.isEmpty, let r = lookupCXX(parts.joined(separator: "::"), absolute: absolute) { return .named(r) }
        pos = save
        return nil
    }

    // MARK: Top level

    /// C++ and Objective-C constructs at file or namespace scope; false when none starts here.
    mutating func extendedTopLevel() throws(CParseError) -> Bool {
        if isPunct("@") { try objcDirective(); return true }
        guard cxx else { return false }
        if isIdent("namespace") {
            pos += 1
            var names: [String] = []
            while cur.kind == .ident { names.append(next().text); if isScopeSeparator() { pos += 2 } else { break } }
            if accept("=") { while !isPunct(";") && cur.kind != .end { pos += 1 }; _ = accept(";"); return true }  // alias
            try skipTrailingAttributes()
            try expect("{")
            // An anonymous namespace adds no name: close it like an `extern "C"` block.
            if names.isEmpty { blockStack.append(false); return true }
            nsStack += names
            for _ in names.indices { blockStack.append(true) }
            return true
        }
        if isIdent("template") { try templateDeclaration(); return true }
        if isIdent("using") || isIdent("friend") {
            if isIdent("using"), peekToken().kind == .ident, peekToken(2).text == "=" {
                // `using Name = type;`
                pos += 1
                let name = next().text
                pos += 1
                let t = try typeName()
                try expect(";")
                scope.define(TypeDefinition(name: qualify(name), body: .typedef(t)))
                return true
            }
            try skipStatement()
            return true
        }
        return false
    }

    /// Close a `}` at file scope: a namespace, or an `extern "C"` block.
    mutating func closeBlock() {
        guard let isNamespace = blockStack.popLast() else { return }
        if isNamespace, !nsStack.isEmpty { nsStack.removeLast() }
    }

    mutating func skipStatement() throws(CParseError) {
        while !isPunct(";") {
            guard cur.kind != .end else { return }
            if isPunct("{") { try skipBalanced(open: "{", close: "}"); if isPunct(";") { break }; return }
            if isPunct("(") { try skipBalanced(open: "(", close: ")"); continue }
            pos += 1
        }
        pos += 1
    }

    // MARK: Templates

    mutating func templateDeclaration() throws(CParseError) {
        pos += 1
        try expect("<")
        var params: [CXXTemplate.Param] = []
        while !isPunct(">") {
            guard cur.kind != .end else { throw error("unterminated template parameter list") }
            var isType = false
            if isIdent("typename") || isIdent("class") { isType = true; pos += 1 }
            else {
                // A non-type parameter: its type.
                var td = false
                _ = try specifiers(isTypedef: &td)
            }
            _ = accept("...")
            let name = cur.kind == .ident ? next().text : "_\(params.count)"
            var def: [CToken] = []
            if accept("=") {
                var depth = 0
                while cur.kind != .end, !(depth == 0 && (isPunct(",") || isPunct(">"))) {
                    if isPunct("<") || isPunct("(") { depth += 1 }
                    if isPunct(">") || isPunct(")") { depth -= 1 }
                    def.append(next())
                }
            }
            params.append(.init(name: name, isType: isType, defaultTokens: def))
            if !accept(",") { break }
        }
        try expect(">")
        // Only class templates with a body can be instantiated; anything else is skipped.
        let isRecord = isIdent("struct") || isIdent("class") || isIdent("union")
        guard isRecord, peekToken().kind == .ident, !params.isEmpty else {
            if isRecord, peekToken().kind == .ident, peekToken(2).text == "<" {
                result.warnings.append("\(cur.line):\(cur.column): template specialization skipped")
            }
            try skipStatement()
            return
        }
        let name = qualify(peekToken().text)
        let start = pos
        var depth = 0
        while cur.kind != .end {
            if isPunct("{") { depth += 1 }
            if isPunct("}") { depth -= 1 }
            if depth == 0, isPunct(";") { break }
            pos += 1
        }
        var body = Array(tokens[start...min(pos, tokens.count - 1)])
        body.append(CToken(kind: .end, text: "", line: cur.line, column: cur.column, file: cur.file))
        _ = accept(";")
        templates[name] = CXXTemplate(name: name, params: params, body: body)
    }

    /// Parse `<args>` after a template name and define the instance (once); returns its name.
    mutating func instantiate(_ name: String) throws(CParseError) -> String {
        guard let tmpl = templates[name] else { throw error("unknown template '\(name)'") }
        try expect("<")
        var types: [String: TypeRef] = [:]
        var values: [String: Int64] = [:]
        var spelled: [String] = []
        var i = 0
        while !isPunct(">") && !isPunct(">>") {
            guard i < tmpl.params.count else { throw error("too many arguments for template '\(name)'") }
            let p = tmpl.params[i]
            if p.isType {
                let t = try typeName()
                types[p.name] = t
                spelled.append(CRender.declaration(t, name: "", resolver: nil))
            } else {
                let v = try conditionalNoGreater()
                values[p.name] = v
                spelled.append(String(v))
            }
            i += 1
            if !accept(",") { break }
        }
        if isPunct(">>") { tokens[pos].text = ">"; tokens.insert(CToken(kind: .punct, text: ">", line: cur.line, column: cur.column + 1, file: cur.file), at: pos + 1) }
        try expect(">")
        // Defaults for the rest, evaluated with the earlier arguments bound.
        for p in tmpl.params[i...] {
            guard !p.defaultTokens.isEmpty else { throw error("missing argument '\(p.name)' for template '\(name)'") }
            let saved = (tokens, pos)
            tokens = p.defaultTokens + [CToken(kind: .end, text: "", line: cur.line, column: cur.column)]
            pos = 0
            typeBindings.append(types)
            for (k, v) in values { constants[k] = v }
            if p.isType { let t = try typeName(); types[p.name] = t; spelled.append(CRender.declaration(t, name: "", resolver: nil)) }
            else { let v = try constantExpression(); values[p.name] = v; spelled.append(String(v)) }
            typeBindings.removeLast()
            (tokens, pos) = saved
        }
        let instance = name + "<" + spelled.joined(separator: ", ") + ">"
        guard scope.definition(named: instance) == nil else { return instance }
        // Parse the body with the parameters bound, defining the instance's record.
        let saved = (tokens, pos, nsStack, instanceNameOverride)
        let savedConstants = constants
        tokens = tmpl.body
        pos = 0
        nsStack = Array(name.components(separatedBy: "::").dropLast())
        instanceNameOverride = instance
        typeBindings.append(types)
        for (k, v) in values { constants[k] = v }
        defer {
            typeBindings.removeLast()
            (tokens, pos, nsStack, instanceNameOverride) = saved
            constants = savedConstants
        }
        let keyword = next().text
        _ = try cxxRecordSpecifier(keyword: keyword)
        return instance
    }

    /// A constant expression that stops at `>` (template arguments).
    mutating func conditionalNoGreater() throws(CParseError) -> Int64 {
        // Shifts and comparisons need parentheses inside template arguments, as in C++.
        try binary(Self.precedence.firstIndex(of: ["<<", ">>"]) ?? 7)
    }

    // MARK: C++ records

    func sanitizeMemberName(_ s: String) -> String {
        String(s.map { $0.isLetter || $0.isNumber || $0 == "_" ? $0 : "_" })
    }

    var isMSVC: Bool { dm.wcharSize == 2 }

    /// `struct`/`class`/`union` in C++: bases, access specifiers, methods, virtual functions.
    mutating func cxxRecordSpecifier(keyword: String) throws(CParseError) -> (TypeRef, String?) {
        let isUnion = keyword == "union"
        var packed = false
        var forcedAlign: Int?
        try attributes(packed: &packed, aligned: &forcedAlign)
        var written: [String] = []
        while cur.kind == .ident, !isIdent("final") || peekToken().text == "{" && written.isEmpty {
            if isIdent("alignas") || isIdent("__attribute__") || isIdent("__declspec") { try attributes(packed: &packed, aligned: &forcedAlign); continue }
            written.append(next().text)
            if isScopeSeparator() { pos += 2 } else { break }
        }
        _ = accept("final")
        try attributes(packed: &packed, aligned: &forcedAlign)
        let override = instanceNameOverride
        instanceNameOverride = nil
        if isPunct("<"), override == nil {
            // An explicit specialization's name, or a use of an instance: instantiate.
            if let tmpl = lookupTemplate(written.joined(separator: "::")) {
                let inst = try instantiate(tmpl)
                if !isPunct("{") { return (.named(inst), nil) }
                written = [inst]
            }
        }
        guard isPunct("{") || isPunct(":") else {
            guard !written.isEmpty else { throw error("expected a class name or '{'") }
            let n = written.joined(separator: "::")
            if let known = lookupCXX(n) { return (.named(known), nil) }
            let q = qualify(n)
            scope.define(TypeDefinition(name: q, body: isUnion ? .union(.init(size: 0, alignment: 1, members: []))
                                                              : .structure(.init(size: 0, alignment: 1, members: []))))
            return (.named(q), nil)
        }
        var anon: String?
        let typeName: String
        if let override { typeName = override }
        else if written.isEmpty { anonCounter += 1; typeName = qualify("anon_\(isUnion ? "union" : "struct")_\(anonCounter)"); anon = typeName }
        else if written.count > 1, let known = lookupCXX(written.joined(separator: "::")) { typeName = known }
        else { typeName = qualify(written.joined(separator: "::")) }
        // Bases.
        var bases: [String] = []
        if accept(":") {
            repeat {
                while isIdent("public") || isIdent("private") || isIdent("protected") || isIdent("virtual") { pos += 1 }
                guard let t = try cxxTypeSpecifier(), case .named(let b) = t else {
                    throw error("unknown base class '\(cur.text)'")
                }
                bases.append(b)
            } while accept(",")
        }
        let open = cur
        try expect("{")
        if scope.defined[typeName] == nil || scope.defined[typeName]?.layout?.isOpaque == true {
            scope.define(TypeDefinition(name: typeName, body: isUnion ? .union(.init(size: 0, alignment: 1, members: []))
                                                                  : .structure(.init(size: 0, alignment: 1, members: []))))
        }
        let savedNS = nsStack
        nsStack = typeName.components(separatedBy: "::")
        defer { nsStack = savedNS }
        let shortName = nsStack.last ?? typeName
        let thisType = TypeRef.pointer(.named(typeName))
        var fields: [Member] = []
        var methods: [FunctionPrototype] = []
        var virtuals: [FunctionPrototype] = []
        func method(_ name: String, _ f: FunctionPrototype, isStatic: Bool, isConst: Bool) -> FunctionPrototype {
            var m = f
            m.name = typeName + "::" + name
            if !isStatic {
                let this = isConst ? TypeRef.pointer(TypeRef.named(typeName).qualified(.const)) : thisType
                m.parameters.insert(.init(name: "this", type: this), at: 0)
                if dm.pointerSize == 4, isMSVC, !m.variadic, m.callingConvention == nil { m.callingConvention = "__thiscall" }
            }
            return m
        }
        while !isPunct("}") {
            guard cur.kind != .end else { throw error("unterminated '{' (opened at \(open.line):\(open.column))") }
            if accept(";") { continue }
            if (isIdent("public") || isIdent("private") || isIdent("protected")), peekToken().text == ":" { pos += 2; continue }
            if isIdent("friend") || isIdent("using") || isIdent("static_assert") || isIdent("_Static_assert") {
                if isIdent("using"), peekToken().kind == .ident, peekToken(2).text == "=" { _ = try extendedTopLevel(); continue }
                try skipStatement(); continue
            }
            if isIdent("template") { try skipTemplateMember(); continue }
            if isIdent("__see_pragma_pack") { try pragmaPack(); continue }
            var isVirtual = false, isStatic = false
            while cur.kind == .ident, cxxMemberSkippable.contains(cur.text) || cur.text == "virtual" || cur.text == "static" {
                if cur.text == "virtual" { isVirtual = true }
                if cur.text == "static" { isStatic = true }
                pos += 1
            }
            try skipTrailingAttributes()
            // Constructors and destructors.
            let isDtor = isPunct("~")
            if isDtor || (isIdent(shortName) && peekToken().text == "(") || (isIdent(shortName.components(separatedBy: "<").first ?? "") && peekToken().text == "(") {
                if isDtor { pos += 1 }
                pos += 1  // the name
                try expect("(")
                var f = try parameters()
                f.returnType = .void
                try skipMethodTail()
                let name = (isDtor ? "~" : "") + shortName
                let m = method(name, f, isStatic: false, isConst: false)
                methods.append(m)
                if isDtor && isVirtual {
                    if isMSVC { virtuals.append(m) } else {
                        virtuals.append(m)
                        var deleting = m
                        deleting.name = typeName + "::~" + shortName + "_deleting"
                        virtuals.append(deleting)
                    }
                }
                continue
            }
            // Conversion operators have no return type before the name.
            if isIdent("operator") {
                pos += 1
                let t = try self.typeName()
                try expect("(")
                var f = try parameters()
                f.returnType = t
                let isConst = try skipMethodTail()
                let m = method("operator " + t.cName(scope), f, isStatic: isStatic, isConst: isConst)
                methods.append(m)
                if isVirtual { virtuals.append(m) }
                continue
            }
            var td = false
            let memberStart = cur
            let spec = try specifiers(isTypedef: &td)
            guard let base = spec.type else { throw error("expected a member declaration") }
            if isPunct(";") { pos += 1; continue }  // a nested type definition
            repeat {
                if accept(":") {
                    let width = try constantExpression()
                    fields.append(Member(name: "_pad\(fields.count)", offset: 0, type: base, bitSize: Int(width)))
                    continue
                }
                let (mname, t) = try declarator(base, abstract: false)
                guard let mname else { throw error("expected a member name", at: memberStart) }
                if td {
                    scope.define(TypeDefinition(name: qualify(mname), body: .typedef(t)))
                    continue
                }
                if case .function(let f) = t {
                    let isConst = try skipMethodTail()
                    let m = method(mname, f, isStatic: isStatic, isConst: isConst)
                    methods.append(m)
                    if isVirtual { virtuals.append(m) }
                    else if inheritedVirtual(mname, bases: bases) { virtuals.append(m) }
                    break
                }
                var bits: Int?
                if accept(":") { bits = Int(try constantExpression()) }
                if accept("=") || isPunct("{") { try skipMemberInitializer() }
                if !isStatic { fields.append(Member(name: mname, offset: 0, type: t, bitSize: bits)) }
            } while accept(",")
            _ = accept(";")
        }
        pos += 1
        try attributes(packed: &packed, aligned: &forcedAlign)
        // Layout: primary (first polymorphic) base or `_vptr`, other bases, then the fields.
        let polymorphicBases = bases.filter { isPolymorphic($0) }
        let primary = polymorphicBases.first
        var ordered = bases
        if let primary { ordered.removeAll { $0 == primary }; ordered.insert(primary, at: 0) }
        var members: [Member] = []
        let vtblName = CXXAutomaticTypes.vtblName(typeName)
        let polymorphic = !virtuals.isEmpty || primary != nil
        if polymorphic, primary == nil, !isUnion {
            members.append(Member(name: "_vptr", offset: 0, type: .pointer(.named(vtblName))))
        }
        for b in ordered {
            guard let l = scope.definition(named: b)?.layout, !l.members.isEmpty else { continue }  // empty base
            members.append(Member(name: "super_" + sanitizeMemberName(b), offset: 0, type: .named(b)))
        }
        members += fields
        let layout: StructLayout
        do throws(TypeLayoutError) {
            layout = try isUnion ? scope.layoutUnion(members, packed: packed, maxFieldAlignment: pack)
                                 : scope.layoutStruct(members, packed: packed, alignment: forcedAlign, maxFieldAlignment: pack)
        } catch {
            throw self.error("in class \(typeName): \(error)", at: open)
        }
        if polymorphic { defineVtable(vtblName, own: virtuals, primary: primary) }
        scope.define(TypeDefinition(name: typeName, body: isUnion ? .union(layout) : .structure(layout)))
        result.functions += methods
        result.cxxClasses.append(CXXClassDeclaration(name: typeName, bases: bases,
                                                     virtualMethods: vtableEntries(vtblName), methods: methods))
        return (.named(typeName), anon)
    }

    func isPolymorphic(_ cls: String) -> Bool {
        scope.definition(named: CXXAutomaticTypes.vtblName(cls)) != nil
    }

    func vtableEntries(_ vtbl: String) -> [String] {
        scope.definition(named: vtbl)?.layout?.members.map(\.name) ?? []
    }

    /// Whether a base's vtable has a slot named `name` (an override without `virtual`).
    func inheritedVirtual(_ name: String, bases: [String]) -> Bool {
        bases.contains { vtableEntries(CXXAutomaticTypes.vtblName($0)).contains(name) }
    }

    /// `<Class>_vtbl`: the primary base's slots (overrides retyped), then new virtual methods.
    func defineVtable(_ name: String, own: [FunctionPrototype], primary: String?) {
        var slots: [Member] = primary.flatMap { scope.definition(named: CXXAutomaticTypes.vtblName($0))?.layout?.members } ?? []
        for f in own {
            let short = String((f.name ?? "").split(separator: ":").last ?? "")
            var proto = f
            proto.name = nil
            let entry = Member(name: sanitizeMemberName(short), offset: 0, type: .pointer(.function(proto)))
            if let i = slots.firstIndex(where: { $0.name == entry.name || (short.hasPrefix("~") && $0.name.hasPrefix("_") && $0.name.dropFirst() == entry.name.dropFirst()) }) {
                slots[i].type = entry.type
            } else {
                slots.append(entry)
            }
        }
        guard let layout = try? scope.layoutStruct(slots, packed: false) else { return }
        scope.define(TypeDefinition(name: name, body: .structure(layout)))
    }

    /// After a method's parameter list: `const`, `noexcept(…)`, `override`, `= 0`, a body, …
    /// Returns whether it was a `const` method.
    @discardableResult
    mutating func skipMethodTail() throws(CParseError) -> Bool {
        var isConst = false
        while true {
            if isIdent("const") { isConst = true; pos += 1; continue }
            if isIdent("volatile") || isIdent("override") || isIdent("final") || isPunct("&") || isPunct("&&") { pos += 1; continue }
            if isIdent("noexcept") || isIdent("throw") {
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            if isPunct("->") { pos += 1; _ = try typeName(); continue }
            if cur.kind == .ident, cur.text.hasPrefix("__") || cur.text.uppercased() == cur.text {
                // Attributes and annotation macros (`__attribute__((…))`, `NS_SWIFT_NAME(…)`).
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            break
        }
        if accept("=") { pos += 1 }  // = 0, = default, = delete
        if accept(":") {
            // Constructor initializer list.
            while !isPunct("{") && cur.kind != .end {
                if isPunct("(") { try skipBalanced(open: "(", close: ")"); continue }
                if isPunct("{") { break }
                pos += 1
            }
        }
        if isPunct("{") { try skipBalanced(open: "{", close: "}") } else { _ = accept(";") }
        return isConst
    }

    /// `const`, `noexcept(…)`, `override` and the like after a function declarator.
    mutating func skipFunctionQualifiers() throws(CParseError) {
        while true {
            if isIdent("const") || isIdent("volatile") || isIdent("override") || isIdent("final") || isPunct("&") || isPunct("&&") { pos += 1; continue }
            if isIdent("noexcept") || isIdent("throw") {
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            break
        }
        if isPunct("="), peekToken().kind == .ident || peekToken().text == "0" { pos += 2 }  // = delete, = default, = 0
    }

    mutating func skipMemberInitializer() throws(CParseError) {
        if isPunct("{") { try skipBalanced(open: "{", close: "}"); return }
        var depth = 0
        while cur.kind != .end {
            if depth == 0, isPunct(",") || isPunct(";") { return }
            if isPunct("{") || isPunct("(") || isPunct("[") { depth += 1 }
            if isPunct("}") || isPunct(")") || isPunct("]") { depth -= 1 }
            pos += 1
        }
    }

    mutating func skipTemplateMember() throws(CParseError) {
        pos += 1
        if isPunct("<") {
            var depth = 0
            repeat {
                if isPunct("<") { depth += 1 } else if isPunct(">") { depth -= 1 } else if isPunct(">>") { depth -= 2 }
                pos += 1
            } while depth > 0 && cur.kind != .end
        }
        try skipStatement()
    }

    /// Default argument in a C++ parameter list: up to the next `,` or `)` at depth 0.
    mutating func skipDefaultArgument() {
        var depth = 0
        while cur.kind != .end {
            if depth == 0, isPunct(",") || isPunct(")") { return }
            if isPunct("(") || isPunct("{") || isPunct("[") { depth += 1 }
            if isPunct(")") || isPunct("}") || isPunct("]") { depth -= 1 }
            pos += 1
        }
    }

    /// Skip `<…>` after a type (Objective-C protocol lists and lightweight generics).
    mutating func skipAngles() {
        var depth = 0
        repeat {
            if isPunct("<") { depth += 1 } else if isPunct(">") { depth -= 1 } else if isPunct(">>") { depth -= 2 }
            pos += 1
        } while depth > 0 && cur.kind != .end
    }

    // MARK: Objective-C

    /// `id`, `Class`, `SEL` and `BOOL` when the resolver does not know them.
    func ensureObjCBasics() {
        if scope.definition(named: "objc_object") == nil {
            scope.define(TypeDefinition(name: "objc_class", body: .structure(.init(size: 0, alignment: 1, members: [])), origin: .builtin))
            let obj = (try? scope.layoutStruct([Member(name: "isa", offset: 0, type: .pointer(.named("objc_class")))], packed: false))
                ?? StructLayout(size: dm.pointerSize, alignment: dm.pointerSize, members: [])
            scope.define(TypeDefinition(name: "objc_object", body: .structure(obj), origin: .builtin))
            scope.define(TypeDefinition(name: "objc_selector", body: .structure(.init(size: 0, alignment: 1, members: [])), origin: .builtin))
        }
        if scope.definition(named: "id") == nil { scope.define(TypeDefinition(name: "id", body: .typedef(.pointer(.named("objc_object"))), origin: .builtin)) }
        if scope.definition(named: "Class") == nil { scope.define(TypeDefinition(name: "Class", body: .typedef(.pointer(.named("objc_class"))), origin: .builtin)) }
        if scope.definition(named: "SEL") == nil { scope.define(TypeDefinition(name: "SEL", body: .typedef(.pointer(.named("objc_selector"))), origin: .builtin)) }
        if scope.definition(named: "BOOL") == nil {
            scope.define(TypeDefinition(name: "BOOL", body: .typedef(options64BitBool ? .bool : .int(size: 1, signed: true)), origin: .builtin))
        }
    }

    /// arm64 uses `bool` for BOOL; x86 uses `signed char`. The data model does not say which
    /// architecture, so 64-bit models without the SysV va_list (Darwin arm64) get `bool`.
    var options64BitBool: Bool { dm.pointerSize == 8 && dm.vaList == nil }

    mutating func objcDirective() throws(CParseError) {
        pos += 1  // '@'
        guard cur.kind == .ident else { pos += 1; return }
        let kw = next().text
        switch kw {
        case "class":
            ensureObjCBasics()
            repeat {
                guard cur.kind == .ident else { break }
                let n = next().text
                if isPunct("<") { skipAngles() }
                if scope.definition(named: n) == nil {
                    scope.define(TypeDefinition(name: n, body: .structure(.init(size: 0, alignment: 1, members: []))))
                }
            } while accept(",")
            _ = accept(";")
        case "compatibility_alias":
            let alias = next().text, target = next().text
            _ = accept(";")
            if scope.definition(named: target) != nil { scope.define(TypeDefinition(name: alias, body: .typedef(.named(target)))) }
        case "protocol":
            ensureObjCBasics()
            let name = cur.kind == .ident ? next().text : ""
            if isPunct(";") || isPunct(",") {  // forward declaration(s)
                while !isPunct(";") && cur.kind != .end { pos += 1 }
                pos += 1
                return
            }
            if isPunct("(") { try skipBalanced(open: "(", close: ")"); return }  // @protocol(Name) expression
            var protocols: [String] = []
            if isPunct("<") { protocols = objcNameList() }
            try objcContainer(name: name, isProtocol: true, superclass: nil, category: nil, protocols: protocols)
        case "interface":
            ensureObjCBasics()
            let name = next().text
            var superclass: String?
            var category: String?
            if isPunct("<") { skipAngles() }  // generic parameters
            if accept("(") {
                category = cur.kind == .ident ? next().text : ""
                try expect(")")
            }
            if accept(":") {
                superclass = next().text
                if isPunct("<"), peekToken().kind == .ident, scope.definition(named: peekToken().text) != nil || peekToken(2).text != ">" && peekToken(2).text != "," {
                    skipAngles()  // superclass generic arguments
                }
            }
            var protocols: [String] = []
            if isPunct("<") { protocols = objcNameList() }
            try objcContainer(name: name, isProtocol: false, superclass: superclass, category: category, protocols: protocols)
        case "implementation":
            while cur.kind != .end, !(isPunct("@") && peekToken().text == "end") { pos += 1 }
            if cur.kind != .end { pos += 2 }
        case "import":
            while !isPunct(";") && cur.kind != .end { pos += 1 }
            _ = accept(";")
        default:
            // @end, @optional, … at file scope.
            break
        }
    }

    mutating func objcNameList() -> [String] {
        var out: [String] = []
        pos += 1
        while !isPunct(">") && cur.kind != .end {
            if cur.kind == .ident { out.append(cur.text) }
            pos += 1
        }
        pos += 1
        return out
    }

    /// The members of an `@interface`/`@protocol` up to `@end`.
    mutating func objcContainer(name: String, isProtocol: Bool, superclass: String?, category: String?, protocols: [String]) throws(CParseError) {
        let selfObject: TypeRef = isProtocol ? .named("id") : .pointer(.named(name))
        let owner = isProtocol ? name : name
        var ivars: [Member] = []
        if !isProtocol, category == nil, isPunct("{") {
            pos += 1
            while !isPunct("}") {
                guard cur.kind != .end else { throw error("unterminated instance variable block of \(name)") }
                if accept(";") { continue }
                if isPunct("@") { pos += 2; continue }  // @public, @private, …
                var td = false
                let spec = try specifiers(isTypedef: &td)
                guard let base = spec.type else { throw error("expected an instance variable") }
                repeat {
                    let (n, t) = try declarator(base, abstract: false)
                    guard let n else { throw error("expected an instance variable name") }
                    var bits: Int?
                    if accept(":") { bits = Int(try constantExpression()) }
                    try skipTrailingAttributes()
                    ivars.append(Member(name: n, offset: 0, type: t, bitSize: bits))
                } while accept(",")
                try expect(";")
            }
            pos += 1
        }
        if !isProtocol, scope.definition(named: name) == nil {
            // Methods may mention the class before its layout is known.
            scope.define(TypeDefinition(name: name, body: .structure(.init(size: 0, alignment: 1, members: []))))
        }
        var methods: [FunctionPrototype] = []
        var properties: [String] = []
        var accessors: [(FunctionPrototype, String)] = []
        while !(isPunct("@") && peekToken().text == "end") {
            guard cur.kind != .end else { throw error("missing @end for \(name)") }
            if accept(";") { continue }
            if isPunct("@") {
                pos += 1
                if isIdent("property") {
                    pos += 1
                    let (props, acc) = try objcProperty(owner: owner, selfObject: selfObject)
                    properties += props
                    accessors += acc
                } else {
                    pos += 1  // @optional, @required, @public, …
                }
                continue
            }
            if isPunct("-") || isPunct("+") {
                let isClass = next().text == "+"
                methods.append(try objcMethod(owner: owner, isClassMethod: isClass, selfObject: selfObject))
                continue
            }
            // C declarations inside an interface (enums, functions) are legal.
            try declaration()
        }
        pos += 2  // @end
        // Explicit methods win over synthesized accessors.
        let explicit = Set(methods.compactMap(\.name))
        for (a, _) in accessors where !explicit.contains(a.name ?? "") { methods.append(a) }
        if !isProtocol, category == nil {
            var members: [Member] = []
            if let s = superclass, let l = scope.definition(named: s)?.layout, !l.isOpaque {
                members.append(Member(name: "super", offset: 0, type: .named(s)))
            } else if superclass == nil, ivars.first?.name == "isa" {
                // A root class declaring its own isa.
            } else {
                members.append(Member(name: "isa", offset: 0, type: .named("Class"),
                                      comment: superclass.map { "superclass \($0) layout unknown" }))
            }
            members += ivars
            let layout: StructLayout
            do throws(TypeLayoutError) { layout = try scope.layoutStruct(members, packed: false) } catch {
                throw self.error("in @interface \(name): \(error)")
            }
            scope.define(TypeDefinition(name: name, body: .structure(layout)))
        } else if !isProtocol, scope.definition(named: name) == nil {
            scope.define(TypeDefinition(name: name, body: .structure(.init(size: 0, alignment: 1, members: []))))
        }
        if !isProtocol { result.functions += methods }
        result.objcInterfaces.append(ObjCInterfaceDeclaration(name: name, isProtocol: isProtocol, superclass: superclass, category: category,
                                                              protocols: protocols, methods: methods, properties: properties))
    }

    /// `(type)` in a method declaration; `instancetype` is the class, no parentheses `id`.
    mutating func objcParenType(selfObject: TypeRef) throws(CParseError) -> TypeRef {
        guard accept("(") else { return .named("id") }
        while cur.kind == .ident, objcSkippableWords.contains(cur.text), !(cur.text == "const" && peekToken().text == ")") { pos += 1 }
        let t: TypeRef
        if isIdent("instancetype") {
            pos += 1
            t = selfObject == .named("id") ? .named("id") : selfObject
            while accept("*") {}
        } else {
            t = try typeName()
        }
        try expect(")")
        return t
    }

    mutating func objcMethod(owner: String, isClassMethod: Bool, selfObject: TypeRef) throws(CParseError) -> FunctionPrototype {
        let ret = try objcParenType(selfObject: selfObject)
        var params: [FunctionPrototype.Parameter] = [
            .init(name: "self", type: isClassMethod ? .named("Class") : selfObject), .init(name: "_cmd", type: .named("SEL")),
        ]
        var selector = ""
        var variadic = false
        guard cur.kind == .ident else { throw error("expected a selector") }
        let first = next().text
        if isPunct(":") {
            var part = first
            while true {
                guard accept(":") else { break }
                selector += part + ":"
                let t = try objcParenType(selfObject: selfObject)
                try skipTrailingAttributes()
                let pname = cur.kind == .ident ? next().text : "arg\(params.count - 1)"
                params.append(.init(name: pname, type: t))
                try skipTrailingAttributes()
                if accept(",") {
                    if accept("...") { variadic = true; break }
                    // C-style extra parameters (rare): `, int x`
                    var td = false
                    if let b = try specifiers(isTypedef: &td).type { let (n, t2) = try declarator(b, abstract: true); params.append(.init(name: n, type: t2)) }
                    continue
                }
                if cur.kind == .ident, peekToken().text == ":" { part = next().text; continue }
                if isPunct(":") { part = ""; continue }
                break
            }
        } else {
            selector = first
        }
        try skipTrailingAttributes()
        while cur.kind == .ident, cur.text.uppercased() == cur.text || cur.text.hasPrefix("NS_") || cur.text.hasPrefix("API_") {
            pos += 1
            if isPunct("(") { try skipBalanced(open: "(", close: ")") }
        }
        if isPunct("{") { try skipBalanced(open: "{", close: "}") } else { try expect(";") }
        return FunctionPrototype(returnType: ret, parameters: params, variadic: variadic,
                                 name: (isClassMethod ? "+[" : "-[") + owner + " " + selector + "]")
    }

    /// `@property (attributes) type name, name2;` → accessor prototypes.
    mutating func objcProperty(owner: String, selfObject: TypeRef) throws(CParseError) -> ([String], [(FunctionPrototype, String)]) {
        var getterName: String?, setterName: String?
        var readonly = false, isClass = false
        if accept("(") {
            while !isPunct(")") && cur.kind != .end {
                let w = next().text
                switch w {
                case "readonly": readonly = true
                case "class": isClass = true
                case "getter": _ = accept("="); getterName = next().text
                case "setter":
                    _ = accept("=")
                    var s = next().text
                    if accept(":") { s += ":" }
                    setterName = s
                default: break
                }
                _ = accept(",")
            }
            try expect(")")
        }
        var td = false
        let spec = try specifiers(isTypedef: &td)
        guard let base = spec.type else { throw error("expected a property type") }
        var names: [String] = []
        var out: [(FunctionPrototype, String)] = []
        repeat {
            let (n, t) = try declarator(base, abstract: false)
            guard let n else { throw error("expected a property name") }
            try skipTrailingAttributes()
            names.append(n)
            let prefix = isClass ? "+[" : "-["
            let selfParam = FunctionPrototype.Parameter(name: "self", type: isClass ? .named("Class") : selfObject)
            let cmd = FunctionPrototype.Parameter(name: "_cmd", type: .named("SEL"))
            let g = getterName ?? n
            out.append((FunctionPrototype(returnType: t, parameters: [selfParam, cmd], name: prefix + owner + " " + g + "]"), n))
            if !readonly {
                let s = setterName ?? "set" + n.prefix(1).uppercased() + n.dropFirst() + ":"
                out.append((FunctionPrototype(returnType: .void, parameters: [selfParam, cmd, .init(name: n, type: t)],
                                              name: prefix + owner + " " + s + "]"), n))
            }
        } while accept(",")
        while !isPunct(";") && cur.kind != .end { pos += 1 }  // trailing availability macros
        _ = accept(";")
        return (names, out)
    }
}
