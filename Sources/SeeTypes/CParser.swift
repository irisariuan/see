/// A C parse error with a 1-based line and column, in `file` when the error is in an included
/// header (or the main source was given a name).
public struct CParseError: Error, Sendable, Equatable, CustomStringConvertible {
    public var file: String?
    public var line: Int
    public var column: Int
    public var message: String
    public init(line: Int, column: Int, message: String, file: String? = nil) {
        self.file = file
        self.line = line
        self.column = column
        self.message = message
    }
    public var description: String { (file.map { "\($0):" } ?? "") + "\(line):\(column): \(message)" }
}

/// Everything a chunk of C declarations defines.
public struct CDeclarations: Sendable {
    /// New named types in definition order (forward declarations included).
    public var types: [TypeDefinition] = []
    /// Function prototypes (`size_t strlen(const char *s);`), with `name` set.
    public var functions: [FunctionPrototype] = []
    /// Variable declarations (`int counter;`).
    public var variables: [(name: String, type: TypeRef)] = []
    /// Non-fatal notes (skipped constructs, missing includes, `#warning`).
    public var warnings: [String] = []
    /// Objective-C `@interface`s (classes and categories) and `@protocol`s. Class methods and
    /// property accessors are also in `functions`, named `-[Class selector]`.
    public var objcInterfaces: [ObjCInterfaceDeclaration] = []
    /// C++ classes: bases, virtual and other methods (also in `functions` as `Class::method`).
    public var cxxClasses: [CXXClassDeclaration] = []
}

/// One parsed Objective-C `@interface` or `@protocol`.
public struct ObjCInterfaceDeclaration: Sendable, Hashable {
    public var name: String
    public var isProtocol: Bool
    public var superclass: String?
    public var category: String?
    public var protocols: [String]
    /// Methods with `self`/`_cmd` first, named `-[Class sel]` / `+[Class sel]`.
    public var methods: [FunctionPrototype]
    public var properties: [String]
}

/// One parsed C++ class (`struct`/`class`), by qualified name (`ns::Widget`).
public struct CXXClassDeclaration: Sendable, Hashable {
    public var name: String
    public var bases: [String]
    /// Virtual methods in vtable order (`<name>_vtbl` lays them out).
    public var virtualMethods: [String]
    /// Every method, named `Class::method` with `this` first (static methods without it).
    public var methods: [FunctionPrototype]
}

/// Parser for C declarations as found in headers: struct/union/enum/typedef definitions,
/// function prototypes, pointers, arrays, function pointers, bitfields, `const`/`volatile`,
/// `__attribute__((packed))`, `#pragma pack` and integer constant expressions (incl. `sizeof`
/// and `offsetof`). Source goes through `Preprocessor` first (macros, conditionals, includes);
/// attributes, `__asm` labels, availability annotations, nullability, `_Static_assert` and
/// function bodies are skipped.
public struct CParser {
    public let resolver: any TypeResolver
    /// Preprocessor settings (search paths, defines, target). Defaults: no search paths, the
    /// Darwin macro set for the resolver's data model.
    public var options: PreprocessorOptions

    public init(resolver: any TypeResolver, options: PreprocessorOptions? = nil) {
        self.resolver = resolver
        self.options = options ?? PreprocessorOptions(target: .forDataModel(resolver.dataModel))
    }

    public func parse(_ source: String) throws(CParseError) -> CDeclarations {
        var p = try Engine(source: source, base: resolver, options: options)
        return try p.translationUnit()
    }

    /// Parse a type name such as `struct point *`, `char[16]` or `int (*)(void *)`.
    public func parseTypeName(_ source: String) throws(CParseError) -> TypeRef {
        var p = try Engine(source: source, base: resolver, options: options)
        let t = try p.typeName()
        try p.expectEnd()
        return t
    }

    /// Parse a prototype such as `size_t strlen(const char *s)` (the name is optional).
    public func parsePrototype(_ source: String) throws(CParseError) -> FunctionPrototype {
        var p = try Engine(source: source, base: resolver, options: options)
        let proto = try p.prototype()
        try p.expectEnd()
        return proto
    }
}

// MARK: Tokens

struct CToken: Equatable {
    enum Kind: Equatable { case ident, number, string, char, punct, end }
    var kind: Kind
    var text: String
    var value: Int64 = 0
    var line: Int
    var column: Int
    var file: String? = nil
}

enum CLexer {
    static func parseInteger(_ raw: String) -> Int64? {
        var s = Substring(raw)
        while let l = s.last, "uUlLzZ".contains(l) { s = s.dropLast() }
        guard !s.isEmpty else { return nil }
        let neg = s.hasPrefix("-")
        if neg { s = s.dropFirst() }
        var v: UInt64?
        if s.hasPrefix("0x") || s.hasPrefix("0X") { v = UInt64(s.dropFirst(2), radix: 16) }
        else if s.hasPrefix("0b") || s.hasPrefix("0B") { v = UInt64(s.dropFirst(2), radix: 2) }
        else if s.count > 1, s.hasPrefix("0") { v = UInt64(s.dropFirst(), radix: 8) }
        else { v = UInt64(s) }
        guard let v else { return nil }
        let r = Int64(bitPattern: v)
        return neg ? -r : r
    }
}

// MARK: Parser

/// Resolver over the types being defined by one parse, falling back to the archive.
final class ParseScope: TypeResolver {
    let base: any TypeResolver
    var defined: [String: TypeDefinition] = [:]
    var order: [String] = []
    init(base: any TypeResolver) { self.base = base }
    var dataModel: DataModel { base.dataModel }
    func definition(named name: String) -> TypeDefinition? { defined[name] ?? base.definition(named: name) }
    func define(_ d: TypeDefinition) {
        if defined[d.name] == nil { order.append(d.name) }
        defined[d.name] = d
    }
    /// Removal leaves the name in `order` (pruned by `orderedTypes`): headers rename thousands
    /// of anonymous aggregates, and removing from the array each time would be quadratic.
    func remove(_ name: String) {
        defined.removeValue(forKey: name)
    }
    var orderedTypes: [TypeDefinition] {
        var seen = Set<String>()
        return order.compactMap { n in seen.insert(n).inserted ? defined[n] : nil }
    }
}

/// Built-in spellings of base types that are not C keywords.
enum CoreTypeNames {
    static func lookup(_ name: String, _ dm: DataModel) -> TypeRef? {
        switch name {
        case "int8_t", "__int8_t", "sbyte", "SInt8": return .int(size: 1, signed: true)
        case "uint8_t", "__uint8_t", "u_int8_t", "byte", "uchar", "u_char", "UInt8": return .int(size: 1, signed: false)
        case "int16_t", "__int16_t", "SInt16": return .int(size: 2, signed: true)
        case "uint16_t", "__uint16_t", "u_int16_t", "ushort", "u_short", "word", "UInt16": return .int(size: 2, signed: false)
        case "int32_t", "__int32_t", "SInt32": return .int(size: 4, signed: true)
        case "uint32_t", "__uint32_t", "u_int32_t", "uint", "u_int", "dword", "UInt32": return .int(size: 4, signed: false)
        case "int64_t", "__int64_t", "longlong", "SInt64", "__int64": return .int(size: 8, signed: true)
        case "uint64_t", "__uint64_t", "u_int64_t", "ulonglong", "qword", "UInt64": return .int(size: 8, signed: false)
        case "ulong", "u_long": return .int(size: dm.longSize, signed: false)
        case "int128_t", "__int128_t", "__int128": return .int(size: 16, signed: true)
        case "uint128_t", "__uint128_t": return .int(size: 16, signed: false)
        case "char16_t", "unichar", "UniChar": return .int(size: 2, signed: false)
        case "char32_t": return .int(size: 4, signed: false)
        case "wchar_t": return .int(size: dm.wcharSize, signed: true)
        case "_Bool", "bool": return .bool
        case "__builtin_va_list", "__gnuc_va_list": return dm.vaList?.type ?? .pointer(.char)
        case "_Float16", "__fp16", "__bf16": return .float(size: 2)
        case "undefined", "undefined1": return .undefined(size: 1)
        case "undefined2": return .undefined(size: 2)
        case "undefined3": return .undefined(size: 3)
        case "undefined4": return .undefined(size: 4)
        case "undefined5": return .undefined(size: 5)
        case "undefined6": return .undefined(size: 6)
        case "undefined7": return .undefined(size: 7)
        case "undefined8": return .undefined(size: 8)
        case "undefined16": return .undefined(size: 16)
        case "float4": return .float(size: 4)
        case "float8": return .float(size: 8)
        case "float10": return .float(size: 10)
        case "float16": return .float(size: 16)
        default: return nil
        }
    }
}

let ignoredKeywords: Set<String> = [
    "static", "extern", "inline", "__inline",
    "__inline__", "register", "auto", "_Nonnull", "_Nullable", "_Null_unspecified", "__nonnull", "__nullable",
    "__null_unspecified", "_Atomic", "__unused", "__strong", "__weak", "__unsafe_unretained", "__autoreleasing",
    "__kindof", "__extension__", "__signed__", "_Noreturn", "__dead2",
    "__pure2", "__private_extern__", "__thread", "_Thread_local", "__block", "__covariant", "__contravariant",
    "__ptr64", "__ptr32", "__w64", "__unaligned", "noreturn", "__noreturn",
]

/// `const`/`volatile` spellings (modelled, unlike the keywords above).
let qualifierKeywords: [String: TypeQualifiers] = [
    "const": .const, "__const": .const, "__const__": .const, "volatile": .volatile, "__volatile": .volatile, "__volatile__": .volatile,
    "restrict": .restrict, "__restrict": .restrict, "__restrict__": .restrict,
]

func isSkippable(_ w: String) -> Bool { ignoredKeywords.contains(w) || qualifierKeywords[w] != nil }

let callingConventions: Set<String> = ["__cdecl", "__stdcall", "__fastcall", "__thiscall", "__vectorcall", "__pascal", "__regcall"]

let typeKeywords: Set<String> = [
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "__signed", "struct", "union", "enum",
    "_Bool", "bool", "_Complex", "__complex__",
]

/// One parse: tokens, the scratch type scope and the integer constants seen so far.
struct Engine {
    var tokens: [CToken]
    var pos = 0
    let scope: ParseScope
    var constants: [String: Int64]
    var result = CDeclarations()
    var anonCounter = 0
    var pendingCC: String?
    var anonRenames: [String: String] = [:]
    /// `#pragma pack` state: current maximum member alignment and the push stack.
    var pack: Int?
    var packStack: [Int?] = []
    /// C++ (CParser+ObjCXX.swift): keywords on, the enclosing namespace/class names, open
    /// blocks (true: a namespace, false: `extern "C"`), templates and their parameter bindings.
    var cxx = false
    var nsStack: [String] = []
    var blockStack: [Bool] = []
    var templates: [String: CXXTemplate] = [:]
    var typeBindings: [[String: TypeRef]] = []
    var instanceNameOverride: String?

    init(source: String, base: any TypeResolver, options: PreprocessorOptions) throws(CParseError) {
        let (t, warnings) = try Preprocessor.parserTokens(source, options: options)
        tokens = t
        constants = [:]
        scope = ParseScope(base: base)
        result.warnings = warnings
        cxx = options.language.contains(.cplusplus) || Self.looksLikeCXX(t)
    }

    var dm: DataModel { scope.dataModel }
    var cur: CToken { tokens[pos] }
    func peekToken(_ k: Int = 1) -> CToken { tokens[min(pos + k, tokens.count - 1)] }
    mutating func next() -> CToken { let t = tokens[pos]; if pos < tokens.count - 1 { pos += 1 }; return t }
    func isPunct(_ s: String) -> Bool { cur.kind == .punct && cur.text == s }
    func isIdent(_ s: String) -> Bool { cur.kind == .ident && cur.text == s }
    mutating func accept(_ s: String) -> Bool {
        if (cur.kind == .punct || cur.kind == .ident) && cur.text == s { pos += 1; return true }
        return false
    }
    func error(_ msg: String, at t: CToken? = nil) -> CParseError {
        let t = t ?? cur
        return CParseError(line: t.line, column: t.column, message: msg, file: t.file)
    }
    mutating func expect(_ s: String) throws(CParseError) {
        guard accept(s) else {
            throw error("expected '\(s)'" + (cur.kind == .end ? " before end of input" : ", found '\(cur.text)'"))
        }
    }
    mutating func expectEnd() throws(CParseError) {
        _ = accept(";")
        guard cur.kind == .end else { throw error("unexpected '\(cur.text)' after declaration") }
    }

    // MARK: Top level

    mutating func translationUnit() throws(CParseError) -> CDeclarations {
        while cur.kind != .end {
            if accept(";") { continue }
            if isIdent("extern"), peekToken().kind == .string {
                // extern "C" { ... } — parse the inside as ordinary declarations.
                pos += 2
                if accept("{") { blockStack.append(false) }
                continue
            }
            if isPunct("}") { pos += 1; closeBlock(); continue }  // closing an extern "C" block or namespace
            if try extendedTopLevel() { continue }
            if isIdent("__see_pragma_pack") { try pragmaPack(); continue }
            if isIdent("_Static_assert") || isIdent("static_assert") { try skipStaticAssert(); continue }
            if isIdent("__asm") || isIdent("__asm__") || isIdent("asm") {
                // Top-level asm statement.
                pos += 1
                while cur.kind == .ident, isSkippable(cur.text) { pos += 1 }
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            try declaration()
        }
        result.types = scope.orderedTypes
        return result
    }

    /// `#pragma pack(...)`, handed over by the preprocessor as `__see_pragma_pack ( ... )`.
    mutating func pragmaPack() throws(CParseError) {
        pos += 1
        guard accept("(") else { return }
        var items: [CToken] = []
        while !isPunct(")") {
            guard cur.kind != .end else { throw error("expected ')' in '#pragma pack'") }
            let t = next()
            if !(t.kind == .punct && t.text == ",") { items.append(t) }
        }
        pos += 1
        let number = items.last(where: { $0.kind == .number }).map { Int($0.value) }
        switch items.first?.text {
        case "push":
            packStack.append(pack)
            if let number { pack = number }
        case "pop":
            if let saved = packStack.popLast() { pack = saved }
        case "show": break
        default: pack = number.flatMap { $0 > 0 ? $0 : nil }
        }
    }

    mutating func skipStaticAssert() throws(CParseError) {
        pos += 1
        if isPunct("(") { try skipBalanced(open: "(", close: ")") }
        _ = accept(";")
    }

    mutating func declaration() throws(CParseError) {
        let start = cur
        var isTypedef = false
        let orderStart = scope.order.count
        let spec = try specifiers(isTypedef: &isTypedef)
        guard let base = spec.type else { throw error("expected a type", at: start) }
        if accept(";") {
            if isTypedef { result.warnings.append("\(start.line):\(start.column): typedef without a name ignored") }
            return
        }
        var declared: [(String, TypeRef)] = []
        repeat {
            let (name, t) = try declarator(base, abstract: false)
            guard let name else { throw error("expected a name in declaration") }
            try skipTrailingAttributes()
            if cxx, case .function = t { try skipFunctionQualifiers() }
            if accept("=") { try skipInitializer() }
            if isPunct("{") {
                // A function definition: keep the prototype, skip the body.
                try skipBalanced(open: "{", close: "}")
                declared.append((name, t))
                record(name, t, isTypedef: isTypedef, anonymous: spec.anonymousName, orderStart: orderStart)
                return
            }
            declared.append((name, t))
        } while accept(",")
        try expect(";")
        for (name, t) in declared { record(name, t, isTypedef: isTypedef, anonymous: spec.anonymousName, orderStart: orderStart) }
    }

    mutating func record(_ written: String, _ t: TypeRef, isTypedef: Bool, anonymous: String?, orderStart: Int = 0) {
        let name = cxx ? qualify(written) : written
        if cxx, !isTypedef, written.contains("::"), result.functions.contains(where: { $0.name == name }) {
            return  // an out-of-line method definition: the in-class prototype (with `this`) stays
        }
        if isTypedef {
            // `typedef struct { ... } name;` names the anonymous struct itself.
            if let anon = anonymous, t == .named(anon), let def = scope.defined[anon] {
                scope.remove(anon)
                var d = def
                d.name = name
                scope.define(d)
                renameAnonymous(anon, to: name, from: orderStart)
                anonRenames[anon] = name
                return
            }
            if let anon = anonymous, let renamed = anonRenames[anon] {
                // A later declarator of the same typedef (`*foo_p`) refers to the renamed type.
                scope.define(TypeDefinition(name: name, body: .typedef(substitute(t, anon, renamed))))
                return
            }
            // `typedef struct foo foo;` is the identity in a single namespace.
            if t == .named(name) { return }
            scope.define(TypeDefinition(name: name, body: .typedef(t)))
            return
        }
        if case .function(var f) = t {
            f.name = name
            result.functions.append(f)
        } else {
            result.variables.append((name, t))
        }
    }

    /// References to an anonymous aggregate can only come from types defined since its
    /// specifier started (`orderStart` in `scope.order`).
    mutating func renameAnonymous(_ anon: String, to name: String, from orderStart: Int) {
        for n in scope.order[min(orderStart, scope.order.count)...] {
            guard var d = scope.defined[n] else { continue }
            let replaced = substituteDefinition(d, anon, name)
            if replaced != d { d = replaced; scope.defined[n] = d }
        }
    }

    func substituteDefinition(_ d: TypeDefinition, _ from: String, _ to: String) -> TypeDefinition {
        var d = d
        switch d.body {
        case .structure(var l): l.members = l.members.map { var m = $0; m.type = substitute(m.type, from, to); return m }; d.body = .structure(l)
        case .union(var l): l.members = l.members.map { var m = $0; m.type = substitute(m.type, from, to); return m }; d.body = .union(l)
        case .typedef(let t): d.body = .typedef(substitute(t, from, to))
        case .function(let f): d.body = .function(substituteProto(f, from, to))
        case .enumeration: break
        }
        return d
    }

    func substitute(_ t: TypeRef, _ from: String, _ to: String) -> TypeRef {
        switch t {
        case .named(let n): return n == from ? .named(to) : t
        case .pointer(let p): return .pointer(substitute(p, from, to))
        case .array(let e, let c): return .array(substitute(e, from, to), count: c)
        case .function(let f): return .function(substituteProto(f, from, to))
        case .qualified(let inner, let q): return substitute(inner, from, to).qualified(q)
        default: return t
        }
    }

    func substituteProto(_ f: FunctionPrototype, _ from: String, _ to: String) -> FunctionPrototype {
        var f = f
        f.returnType = substitute(f.returnType, from, to)
        f.parameters = f.parameters.map { var p = $0; p.type = substitute(p.type, from, to); return p }
        return f
    }

    mutating func typeName() throws(CParseError) -> TypeRef {
        var td = false
        let spec = try specifiers(isTypedef: &td)
        guard let base = spec.type else { throw error("expected a type name") }
        let (name, t) = try declarator(base, abstract: true)
        if let name { throw error("unexpected name '\(name)' in a type name") }
        return t
    }

    mutating func prototype() throws(CParseError) -> FunctionPrototype {
        var td = false
        let spec = try specifiers(isTypedef: &td)
        guard let base = spec.type else { throw error("expected a return type") }
        let (name, t) = try declarator(base, abstract: true)
        try skipTrailingAttributes()
        guard case .function(var f) = t else { throw error("expected a function prototype such as 'int f(char *s)'") }
        f.name = name
        return f
    }

    // MARK: Specifiers

    struct Spec {
        var type: TypeRef?
        var anonymousName: String?
    }

    mutating func specifiers(isTypedef: inout Bool) throws(CParseError) -> Spec {
        var spec = Spec()
        var signed: Bool?
        var shorts = 0, longs = 0
        var sawInt = false, sawChar = false, sawVoid = false, sawFloat = false, sawDouble = false, sawBool = false
        var named: TypeRef?
        var any = false
        var quals: TypeQualifiers = []
        let start = cur
        loop: while cur.kind == .ident {
            let w = cur.text
            if w == "typedef" { isTypedef = true; pos += 1; continue }
            if let q = qualifierKeywords[w] { quals.formUnion(q); pos += 1; continue }
            if w == "_Atomic", peekToken().kind == .punct, peekToken().text == "(", named == nil, !any {
                // _Atomic(T) type specifier.
                pos += 2
                named = try typeName()
                try expect(")")
                any = true
                continue
            }
            if ignoredKeywords.contains(w) { pos += 1; continue }
            if callingConventions.contains(w) { pendingCC = w; pos += 1; continue }
            if w == "__attribute__" || w == "__attribute" || w == "__declspec" || w == "__asm" || w == "__asm__" || w == "asm" || w == "alignas" || w == "_Alignas" {
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            if named != nil || (any && !typeKeywords.contains(w)) {
                break loop  // a declarator name follows the type
            }
            switch w {
            case "void": sawVoid = true
            case "char": sawChar = true
            case "short": shorts += 1
            case "int": sawInt = true
            case "long": longs += 1
            case "float": sawFloat = true
            case "double": sawDouble = true
            case "signed", "__signed": signed = true
            case "unsigned": signed = false
            case "_Bool", "bool": sawBool = true
            case "_Complex", "__complex__": break
            case "typename" where cxx: break
            case "struct", "union", "class":
                if w == "class", !cxx { break loop }
                pos += 1
                let (t, anon) = cxx ? try cxxRecordSpecifier(keyword: w) : try structSpecifier(isUnion: w == "union")
                named = t
                spec.anonymousName = anon
                any = true
                continue
            case "enum":
                pos += 1
                let (t, anon) = try enumSpecifier()
                named = t
                spec.anonymousName = anon
                any = true
                continue
            default:
                if let bound = binding(w) {
                    named = bound  // a template parameter
                } else if cxx, let t = try cxxTypeSpecifier() {
                    named = t
                    any = true
                    if isPunct("<") { skipAngles() }
                    continue
                } else if let core = CoreTypeNames.lookup(w, dm) {
                    named = core
                    // Only a target's `va_list` record refers to a named type.
                    if !core.referencedNames.isEmpty { ensureVaListRecord() }
                } else if scope.definition(named: w) != nil {
                    named = .named(w)
                    // Objective-C protocol lists and generics: `id<NSCopying>`, `NSArray<NSString *>`.
                    if peekToken().kind == .punct, peekToken().text == "<" { pos += 1; skipAngles(); any = true; continue }
                } else if !any, peekToken().kind == .ident || (peekToken().kind == .punct && peekToken().text == "*") {
                    throw error("unknown type '\(w)'")
                } else {
                    break loop
                }
            }
            any = true
            pos += 1
        }
        if let named {
            if sawVoid || sawChar || shorts > 0 || longs > 0 || sawInt || sawFloat || sawDouble || sawBool || signed != nil {
                throw error("conflicting type specifiers", at: start)
            }
            spec.type = named.qualified(quals)
            return spec
        }
        guard any else { return spec }
        let base: TypeRef
        if sawVoid { base = .void }
        else if sawBool { base = .bool }
        else if sawFloat { base = .float(size: 4) }
        else if sawDouble { base = .float(size: longs > 0 ? 16 : 8) }
        else if sawChar { base = signed == nil ? .char : .int(size: 1, signed: signed!) }
        else if shorts > 0 { base = .int(size: 2, signed: signed ?? true) }
        else if longs >= 2 { base = .int(size: 8, signed: signed ?? true) }
        else if longs == 1 { base = .int(size: dm.longSize, signed: signed ?? true) }
        else { base = .int(size: 4, signed: signed ?? true) }
        spec.type = base.qualified(quals)
        return spec
    }

    /// Define the target's `va_list` record (`__va_list_tag`, `__va_list`) unless it is known.
    func ensureVaListRecord() {
        guard let abi = dm.vaList, scope.definition(named: abi.recordName) == nil else { return }
        let fields: [Member]
        switch abi {
        case .sysvX86_64:
            fields = [Member(name: "gp_offset", offset: 0, type: .int(size: 4, signed: false)),
                      Member(name: "fp_offset", offset: 0, type: .int(size: 4, signed: false)),
                      Member(name: "overflow_arg_area", offset: 0, type: .pointer(.void)),
                      Member(name: "reg_save_area", offset: 0, type: .pointer(.void))]
        case .aapcs64:
            fields = [Member(name: "__stack", offset: 0, type: .pointer(.void)),
                      Member(name: "__gr_top", offset: 0, type: .pointer(.void)),
                      Member(name: "__vr_top", offset: 0, type: .pointer(.void)),
                      Member(name: "__gr_offs", offset: 0, type: .int(size: 4, signed: true)),
                      Member(name: "__vr_offs", offset: 0, type: .int(size: 4, signed: true))]
        case .aapcs32:
            fields = [Member(name: "__ap", offset: 0, type: .pointer(.void))]
        }
        guard let layout = try? scope.layoutStruct(fields, packed: false) else { return }
        scope.define(TypeDefinition(name: abi.recordName, body: .structure(layout), origin: .builtin))
    }

    mutating func structSpecifier(isUnion: Bool) throws(CParseError) -> (TypeRef, String?) {
        var packed = false
        var forcedAlign: Int?
        try attributes(packed: &packed, aligned: &forcedAlign)
        var name: String?
        var anon: String?
        if cur.kind == .ident { name = next().text }
        try attributes(packed: &packed, aligned: &forcedAlign)
        guard isPunct("{") else {
            guard let name else { throw error("expected a structure name or '{'") }
            // Reference or forward declaration: create an opaque type when unknown.
            if scope.definition(named: name) == nil {
                scope.define(TypeDefinition(name: name, body: isUnion ? .union(.init(size: 0, alignment: 1, members: []))
                                                                  : .structure(.init(size: 0, alignment: 1, members: []))))
            }
            return (.named(name), nil)
        }
        let open = next()
        if name == nil {
            anonCounter += 1
            anon = "anon_\(isUnion ? "union" : "struct")_\(anonCounter)"
            name = anon
        }
        let typeName = name!
        // Register a stub first so members may point at the type being defined.
        if scope.defined[typeName] == nil || scope.defined[typeName]?.layout?.isOpaque == true {
            scope.define(TypeDefinition(name: typeName, body: isUnion ? .union(.init(size: 0, alignment: 1, members: []))
                                                                  : .structure(.init(size: 0, alignment: 1, members: []))))
        }
        var members: [Member] = []
        var flatten: [String: String] = [:]  // placeholder member → anonymous aggregate to inline
        while !isPunct("}") {
            guard cur.kind != .end else { throw error("unterminated '{' (opened at \(open.line):\(open.column))") }
            if accept(";") { continue }
            if isIdent("__see_pragma_pack") { try pragmaPack(); continue }
            if isIdent("_Static_assert") || isIdent("static_assert") { try skipStaticAssert(); continue }
            var td = false
            let memberStart = cur
            let spec = try specifiers(isTypedef: &td)
            guard let base = spec.type else { throw error("expected a member type") }
            if isPunct(";"), let anonMember = spec.anonymousName {
                // C11 anonymous struct/union member: its members belong to the parent.
                pos += 1
                let placeholder = "\u{1}flatten\(members.count)"
                flatten[placeholder] = anonMember
                members.append(Member(name: placeholder, offset: 0, type: .named(anonMember)))
                continue
            }
            repeat {
                if accept(":") {
                    // Unnamed bitfield (padding).
                    let width = try constantExpression()
                    members.append(Member(name: "_pad\(members.count)", offset: 0, type: base, bitSize: Int(width)))
                    continue
                }
                let (mname, t) = try declarator(base, abstract: false)
                guard let mname else { throw error("expected a member name", at: memberStart) }
                var bits: Int?
                if accept(":") {
                    let w = try constantExpression()
                    guard w >= 0, w <= 128 else { throw error("invalid bitfield width \(w)") }
                    bits = Int(w)
                }
                try skipTrailingAttributes()
                var finalType = t
                if case .named(let n) = t, let anonName = spec.anonymousName, n == anonName, scope.defined[anonName] != nil {
                    // Give nested anonymous aggregates a stable name: parent_member.
                    let newName = uniqueName("\(typeName)_\(mname)")
                    if var d = scope.defined[anonName] {
                        scope.remove(anonName)
                        d.name = newName
                        scope.define(d)
                    }
                    finalType = .named(newName)
                }
                if case .function = finalType { throw error("member '\(mname)' cannot have a function type") }
                members.append(Member(name: mname, offset: 0, type: finalType, bitSize: bits))
            } while accept(",")
            try expect(";")
        }
        pos += 1  // '}'
        try attributes(packed: &packed, aligned: &forcedAlign)
        // Explicit gap fillers printed by CRender (`undefined1 _gap_0x4[2];`) keep their space but
        // are not members.
        let layout: StructLayout
        do throws(TypeLayoutError) {
            let laid = try isUnion ? scope.layoutUnion(members, packed: packed, maxFieldAlignment: pack)
                                   : scope.layoutStruct(members, packed: packed, alignment: forcedAlign, maxFieldAlignment: pack)
            layout = finishLayout(laid, flatten: flatten)
        } catch {
            throw self.error("in \(isUnion ? "union" : "struct") \(typeName): \(error)", at: open)
        }
        scope.define(TypeDefinition(name: typeName, body: isUnion ? .union(layout) : .structure(layout)))
        return (.named(typeName), anon)
    }

    func finishLayout(_ l: StructLayout, flatten: [String: String]) -> StructLayout {
        var out = l
        var members: [Member] = []
        for m in l.members {
            if m.name.hasPrefix("_gap_"), case .array(.undefined, _) = m.type { continue }
            if m.name.hasPrefix("_gap_"), case .undefined = m.type { continue }
            if let anon = flatten[m.name] {
                if let inner = scope.defined[anon]?.layout {
                    for var im in inner.members { im.offset += m.offset; members.append(im) }
                }
                scope.remove(anon)
                continue
            }
            members.append(m)
        }
        out.members = members
        return out
    }

    func uniqueName(_ base: String) -> String {
        var n = base, k = 1
        while scope.definition(named: n) != nil { k += 1; n = "\(base)_\(k)" }
        return n
    }

    mutating func enumSpecifier() throws(CParseError) -> (TypeRef, String?) {
        var packed = false
        var al: Int?
        try attributes(packed: &packed, aligned: &al)
        if cxx, isIdent("class") || isIdent("struct") { pos += 1 }  // scoped enum
        var name: String?
        if cur.kind == .ident { name = next().text }
        if cxx, let n = name {
            // A reference resolves through the scopes; a new enum gets the qualified name.
            name = isPunct("{") || isPunct(":") ? qualify(n) : (lookupCXX(n) ?? qualify(n))
        }
        var fixed: TypeRef?
        if accept(":") {
            var td = false
            fixed = try specifiers(isTypedef: &td).type
        }
        guard isPunct("{") else {
            guard let name else { throw error("expected an enum name or '{'") }
            if scope.definition(named: name) == nil {
                let size = fixed.flatMap { scope.sizeIfKnown($0) } ?? dm.enumSize
                scope.define(TypeDefinition(name: name, body: .enumeration(.init(size: size, signed: true, values: []))))
            }
            return (.named(name), nil)
        }
        pos += 1
        var values: [EnumLayout.Value] = []
        var nextValue: Int64 = 0
        while !isPunct("}") {
            guard cur.kind == .ident else { throw error("expected an enumerator name") }
            let n = next().text
            try skipTrailingAttributes()
            if accept("=") { nextValue = try constantExpression() }
            values.append(.init(name: n, value: nextValue))
            constants[n] = nextValue
            nextValue &+= 1
            if !accept(",") { break }
        }
        try expect("}")
        try attributes(packed: &packed, aligned: &al)
        var anon: String?
        let typeName: String
        if let name { typeName = name } else { anonCounter += 1; typeName = "anon_enum_\(anonCounter)"; anon = typeName }
        let negative = values.contains { $0.value < 0 }
        let wide = values.contains { $0.value > Int64(UInt32.max) || $0.value < Int64(Int32.min) }
        var size = fixed.flatMap { scope.sizeIfKnown($0) } ?? (wide ? 8 : dm.enumSize)
        if packed { size = values.allSatisfy { $0.value >= -128 && $0.value <= 255 } ? 1 : 2 }
        var signed = true
        if let f = fixed, case .int(_, let s) = scope.resolveTypedefs(f) { signed = s }
        else if !negative, values.contains(where: { $0.value > Int64(Int32.max) }) { signed = false }
        scope.define(TypeDefinition(name: typeName, body: .enumeration(.init(size: size, signed: signed, values: values))))
        return (.named(typeName), anon)
    }

    // MARK: Declarators

    /// Parse a (possibly abstract) declarator applied to `base`.
    mutating func declarator(_ base: TypeRef, abstract: Bool) throws(CParseError) -> (String?, TypeRef) {
        var t = base
        while true {
            if accept("*") || accept("^") {  // blocks are treated as pointers
                t = .pointer(t)
                continue
            }
            if cxx, accept("&") || accept("&&") {  // C++ references are pointers underneath
                t = .pointer(t)
                continue
            }
            // Qualifiers apply to what is declared so far: `char *const p` qualifies the pointer.
            if cur.kind == .ident, let q = qualifierKeywords[cur.text] { t = t.qualified(q); pos += 1; continue }
            if cur.kind == .ident, ignoredKeywords.contains(cur.text) { pos += 1; continue }
            if cur.kind == .ident, callingConventions.contains(cur.text) { pendingCC = cur.text; pos += 1; continue }
            if isIdent("__attribute__") || isIdent("__attribute") || isIdent("__declspec") {
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            break
        }
        var name: String?
        var inner: (String?, TypeRef)?
        let hole = "\u{0}hole"
        if isPunct("("), isGroupingParen(abstract: abstract) {
            pos += 1
            inner = try declarator(.named(hole), abstract: abstract)
            try expect(")")
        } else if cur.kind == .ident, !isIdent("__attribute__"), !isIdent("__asm"), !isIdent("__asm__") {
            name = next().text
            if cxx {
                // `Class::member`, `ns::f`, `operator+`.
                while isScopeSeparator(), peekToken(2).kind == .ident || peekToken(2).text == "~" {
                    pos += 2
                    let tilde = accept("~") ? "~" : ""
                    name! += "::" + tilde + next().text
                }
                if name == "operator" || name!.hasSuffix("::operator") {
                    if isPunct("("), peekToken().text == ")" { pos += 2; name! += "()" }
                    while !isPunct("("), cur.kind != .end { name! += next().text }
                }
            }
        }
        // Suffixes: arrays and parameter lists, applied right to left.
        var suffixes: [Suffix] = []
        while true {
            if accept("[") {
                if accept("]") { suffixes.append(.array(0)); continue }
                while cur.kind == .ident, isSkippable(cur.text) { pos += 1 }
                if accept("]") { suffixes.append(.array(0)); continue }
                if isPunct("*"), peekToken().kind == .punct, peekToken().text == "]" { pos += 2; suffixes.append(.array(0)); continue }
                let n = try constantExpression()
                guard n >= 0 else { throw error("negative array size") }
                try expect("]")
                suffixes.append(.array(Int(n)))
                continue
            }
            if isPunct("(") {
                pos += 1
                suffixes.append(.function(try parameters()))
                continue
            }
            break
        }
        for s in suffixes.reversed() {
            switch s {
            case .array(let n): t = .array(t, count: n)
            case .function(var f):
                f.returnType = t
                if let cc = pendingCC { f.callingConvention = cc; pendingCC = nil }
                t = .function(f)
            }
        }
        if let (innerName, innerType) = inner {
            return (innerName, substitute(innerType, hole, placeholderFor: t))
        }
        return (name, t)
    }

    enum Suffix { case array(Int), function(FunctionPrototype) }

    func substitute(_ t: TypeRef, _ hole: String, placeholderFor value: TypeRef) -> TypeRef {
        switch t {
        case .named(let n): return n == hole ? value : t
        case .pointer(let p): return .pointer(substitute(p, hole, placeholderFor: value))
        case .array(let e, let c): return .array(substitute(e, hole, placeholderFor: value), count: c)
        case .function(var f):
            f.returnType = substitute(f.returnType, hole, placeholderFor: value)
            return .function(f)
        case .qualified(let inner, let q): return substitute(inner, hole, placeholderFor: value).qualified(q)
        default: return t
        }
    }

    func isGroupingParen(abstract: Bool) -> Bool {
        let n = peekToken()
        if n.kind == .punct { return n.text == "*" || n.text == "^" || n.text == "(" }
        if n.kind == .ident {
            if callingConventions.contains(n.text) || isSkippable(n.text) || n.text == "__attribute__" { return true }
            if abstract { return false }
            return CoreTypeNames.lookup(n.text, dm) == nil && scope.definition(named: n.text) == nil && !typeKeywords.contains(n.text)
        }
        return false
    }

    /// Parameter list after '('. Arrays and functions decay to pointers.
    mutating func parameters() throws(CParseError) -> FunctionPrototype {
        var f = FunctionPrototype(returnType: .void)
        if accept(")") { return f }  // `f()`: unspecified; treated as no parameters
        if isIdent("void"), peekToken().kind == .punct, peekToken().text == ")" { pos += 2; return f }
        while true {
            if accept("...") { f.variadic = true; break }
            var td = false
            let spec = try specifiers(isTypedef: &td)
            guard let base = spec.type else { throw error("expected a parameter type") }
            var (pname, t) = try declarator(base, abstract: true)
            try skipTrailingAttributes()
            if cxx, accept("=") { skipDefaultArgument() }
            switch t {
            case .array(let e, _): t = .pointer(e)
            case .function: t = .pointer(t)
            default: break
            }
            f.parameters.append(.init(name: pname, type: t))
            if !accept(",") { break }
        }
        try expect(")")
        return f
    }

    // MARK: Attributes and skipping

    mutating func attributes(packed: inout Bool, aligned: inout Int?) throws(CParseError) {
        while isIdent("__attribute__") || isIdent("__attribute") || isIdent("__declspec") || isIdent("alignas") || isIdent("_Alignas") {
            let kw = next().text
            guard isPunct("(") else { continue }
            let start = pos
            try skipBalanced(open: "(", close: ")")
            let inner = tokens[start..<pos].map(\.text)
            if inner.contains("packed") || inner.contains("__packed__") { packed = true }
            if kw == "alignas" || kw == "_Alignas", let n = tokens[start..<pos].first(where: { $0.kind == .number }) { aligned = Int(n.value) }
            if let i = inner.firstIndex(where: { $0 == "aligned" || $0 == "__aligned__" }) {
                let rest = tokens[(start + i)..<pos]
                if let n = rest.first(where: { $0.kind == .number }) { aligned = Int(n.value) } else { aligned = 16 }
            }
        }
    }

    mutating func skipTrailingAttributes() throws(CParseError) {
        while cur.kind == .ident {
            let w = cur.text
            if w == "__attribute__" || w == "__attribute" || w == "__asm" || w == "__asm__" || w == "asm" || w.hasPrefix("__") && peekToken().text == "(" && peekToken().kind == .punct {
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            if ignoredKeywords.contains(w) || w.hasPrefix("__") && w.uppercased() == w || w.hasPrefix("API_") || w.hasSuffix("_AVAILABLE") || w.hasSuffix("_DEPRECATED") {
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            break
        }
    }

    mutating func skipBalanced(open: String, close: String) throws(CParseError) {
        let start = cur
        var depth = 0
        repeat {
            if cur.kind == .end { throw error("unbalanced '\(open)'", at: start) }
            if isPunct(open) { depth += 1 } else if isPunct(close) { depth -= 1 }
            pos += 1
        } while depth > 0
    }

    mutating func skipInitializer() throws(CParseError) {
        var depth = 0
        while cur.kind != .end {
            if depth == 0, isPunct(",") || isPunct(";") { return }
            if isPunct("{") || isPunct("(") || isPunct("[") { depth += 1 }
            if isPunct("}") || isPunct(")") || isPunct("]") { depth -= 1 }
            pos += 1
        }
    }

    // MARK: Constant expressions

    mutating func constantExpression() throws(CParseError) -> Int64 { try conditional() }

    mutating func conditional() throws(CParseError) -> Int64 {
        let c = try binary(0)
        guard accept("?") else { return c }
        let a = try conditional()
        try expect(":")
        let b = try conditional()
        return c != 0 ? a : b
    }

    static let precedence: [[String]] = [["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!="], ["<", ">", "<=", ">="], ["<<", ">>"], ["+", "-"], ["*", "/", "%"]]

    mutating func binary(_ level: Int) throws(CParseError) -> Int64 {
        guard level < Self.precedence.count else { return try unary() }
        var lhs = try binary(level + 1)
        while cur.kind == .punct, Self.precedence[level].contains(cur.text) {
            let op = next()
            let rhs = try binary(level + 1)
            switch op.text {
            case "||": lhs = (lhs != 0 || rhs != 0) ? 1 : 0
            case "&&": lhs = (lhs != 0 && rhs != 0) ? 1 : 0
            case "|": lhs |= rhs
            case "^": lhs ^= rhs
            case "&": lhs &= rhs
            case "==": lhs = lhs == rhs ? 1 : 0
            case "!=": lhs = lhs != rhs ? 1 : 0
            case "<": lhs = lhs < rhs ? 1 : 0
            case ">": lhs = lhs > rhs ? 1 : 0
            case "<=": lhs = lhs <= rhs ? 1 : 0
            case ">=": lhs = lhs >= rhs ? 1 : 0
            case "<<": lhs = rhs >= 0 && rhs < 64 ? lhs << rhs : 0
            case ">>": lhs = rhs >= 0 && rhs < 64 ? lhs >> rhs : 0
            case "+": lhs = lhs &+ rhs
            case "-": lhs = lhs &- rhs
            case "*": lhs = lhs &* rhs
            case "/", "%":
                guard rhs != 0 else { throw error("division by zero in constant expression", at: op) }
                lhs = op.text == "/" ? lhs / rhs : lhs % rhs
            default: break
            }
        }
        return lhs
    }

    mutating func unary() throws(CParseError) -> Int64 {
        if accept("-") { return 0 &- (try unary()) }
        if accept("+") { return try unary() }
        if accept("~") { return ~(try unary()) }
        if accept("!") { return (try unary()) == 0 ? 1 : 0 }
        if isIdent("sizeof") || isIdent("_Alignof") || isIdent("alignof") || isIdent("__alignof__") {
            let isSize = next().text == "sizeof"
            let parenthesised = accept("(")
            let at = cur
            let t = try typeName()
            if parenthesised { try expect(")") }
            do throws(TypeLayoutError) {
                return Int64(try isSize ? scope.size(of: t) : scope.alignment(of: t))
            } catch {
                throw self.error("\(error)", at: at)
            }
        }
        if isIdent("__builtin_offsetof") || isIdent("__offsetof") {
            return try offsetOf()
        }
        if accept("(") {
            // Cast or parenthesised expression; integer casts truncate.
            if startsTypeName() {
                let t = try typeName()
                try expect(")")
                let v = try unary()
                if case .int(let size, let signed) = scope.resolveTypedefs(t), size < 8 {
                    let bits = Int64(size * 8)
                    let masked = v & ((1 << bits) - 1)
                    return signed && masked & (1 << (bits - 1)) != 0 ? masked - (1 << bits) : masked
                }
                return v
            }
            let v = try constantExpression()
            try expect(")")
            return v
        }
        let t = cur
        switch t.kind {
        case .number:
            pos += 1
            guard CLexer.parseInteger(t.text) != nil else { throw error("expected an integer constant, found '\(t.text)'", at: t) }
            return t.value
        case .char:
            pos += 1
            return t.value
        case .ident:
            if let v = constants[t.text] { pos += 1; return v }
            throw error("'\(t.text)' is not a known constant", at: t)
        default:
            throw error(t.kind == .end ? "expected a constant expression" : "unexpected '\(t.text)' in constant expression", at: t)
        }
    }

    func startsTypeName() -> Bool {
        guard cur.kind == .ident else { return false }
        let w = cur.text
        return typeKeywords.contains(w) || isSkippable(w) || CoreTypeNames.lookup(w, dm) != nil || scope.definition(named: w) != nil
    }

    /// `__builtin_offsetof(type, member.path[index])`.
    mutating func offsetOf() throws(CParseError) -> Int64 {
        let at = next()
        try expect("(")
        var type = try typeName()
        try expect(",")
        var offset = 0
        repeat {
            guard cur.kind == .ident else { throw error("expected a member name in offsetof") }
            let nameTok = next()
            guard case .named(let n) = scope.resolveTypedefs(type), let layout = scope.definition(named: n)?.layout,
                  let m = layout.members.first(where: { $0.name == nameTok.text }) else {
                throw error("no member named '\(nameTok.text)' in offsetof", at: nameTok)
            }
            offset += m.offset
            type = m.type
            while accept("[") {
                let index = try constantExpression()
                try expect("]")
                guard case .array(let e, _) = scope.resolveTypedefs(type) else { throw error("subscript of a non-array in offsetof", at: nameTok) }
                offset += Int(index) * (scope.sizeIfKnown(e) ?? 0)
                type = e
            }
        } while accept(".")
        try expect(")")
        _ = at
        return Int64(offset)
    }
}
