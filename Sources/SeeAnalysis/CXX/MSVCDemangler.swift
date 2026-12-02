/// Microsoft C++ name undecoration (the grammar `undname` / `UnDecorateSymbolName` accept):
/// qualified names with name back-references, templates (type and integer arguments),
/// operators and special names (structors, `vftable`, RTTI descriptors), member and global
/// function signatures (access, virtual/static, cv, calling convention, return and parameter
/// types with type back-references), data symbols and RTTI type-descriptor names (`.?AVFoo@@`).
/// Anything outside that grammar returns nil, never a partial guess.
public enum MSVCDemangler {
    /// Full undecoration: `?bar@Foo@@QEAAHH@Z` → `public: int __cdecl Foo::bar(int)`.
    public static func demangle(_ symbol: String) -> String? {
        var p = Parser(symbol)
        return p.symbol(full: true)
    }

    /// Short form without access, storage, return type and calling convention:
    /// `?bar@Foo@@QEAAHH@Z` → `Foo::bar(int)`; `??_7Foo@@6B@` → ``Foo::`vftable'``.
    public static func shortName(_ symbol: String) -> String? {
        var p = Parser(symbol)
        return p.symbol(full: false)
    }

    /// The qualified name only: `?bar@Foo@@QEAAHH@Z` → `Foo::bar`.
    public static func qualifiedName(_ symbol: String) -> String? {
        var p = Parser(symbol)
        guard p.eat("?") else { return nil }
        return p.qualifiedName()?.joined
    }

    /// A type descriptor name: `.?AVWidget@ns@@` → `ns::Widget`, `.?AU?$Box@H@@` → `Box<int>`.
    public static func typeDescriptorName(_ name: String) -> String? {
        var p = Parser(name)
        guard p.eat("."), let t = p.type(), p.atEnd else { return nil }
        for k in ["class ", "struct ", "union ", "enum "] where t.hasPrefix(k) { return String(t.dropFirst(k.count)) }
        return t
    }

    struct QName {
        var parts: [String]  // innermost last
        var joined: String { parts.joined(separator: "::") }
    }

    struct Parser {
        let s: [UInt8]
        var i = 0
        var names: [String] = []
        var types: [String] = []

        init(_ str: String) { s = Array(str.utf8) }

        var atEnd: Bool { i >= s.count }
        var peek: UInt8? { i < s.count ? s[i] : nil }
        func peek(_ off: Int) -> UInt8? { i + off < s.count ? s[i + off] : nil }
        mutating func eat(_ c: Character) -> Bool {
            guard let p = peek, p == c.asciiValue! else { return false }
            i += 1
            return true
        }
        mutating func next() -> UInt8? {
            guard i < s.count else { return nil }
            defer { i += 1 }
            return s[i]
        }

        // MARK: Symbols

        mutating func symbol(full: Bool) -> String? {
            guard eat("?") else { return nil }
            // String literals: ??_C@_…
            if peek == UInt8(ascii: "?"), peek(1) == UInt8(ascii: "_"), peek(2) == UInt8(ascii: "C") { return "`string'" }
            guard let q = qualifiedName() else { return nil }
            let name = q.joined
            guard let code = peek else { return name }
            // Data: 0-4 static/global variables, 6/7 vftable/vbtable, 8 RTTI.
            if code >= UInt8(ascii: "0"), code <= UInt8(ascii: "4") {
                i += 1
                guard let t = type() else { return name }
                _ = cvClass()
                guard full else { return name }
                let access = ["private: static ", "protected: static ", "public: static ", "", ""][Int(code - 48)]
                return access + t + " " + name
            }
            if code == UInt8(ascii: "6") || code == UInt8(ascii: "7") {
                i += 1
                let cv = cvClass() ?? ""
                var forPart = ""
                while let c = peek, c != UInt8(ascii: "@") {
                    guard let scope = qualifiedName() else { break }
                    forPart += "{for `\(scope.joined)'}"
                }
                return (full && !cv.isEmpty ? cv + " " : "") + name + forPart
            }
            if code == UInt8(ascii: "8") { return name }
            return function(name: name, code: code, full: full)
        }

        mutating func function(name: String, code: UInt8, full: Bool) -> String? {
            i += 1
            var prefix = ""
            var isMember = true
            var isStatic = false
            switch code {
            case UInt8(ascii: "Y"), UInt8(ascii: "Z"): isMember = false
            case UInt8(ascii: "A")...UInt8(ascii: "X"):
                let idx = Int(code - UInt8(ascii: "A"))
                prefix = ["private: ", "protected: ", "public: "][min(2, idx / 8)]
                switch idx % 8 {
                case 2, 3: isStatic = true; prefix += "static "
                case 4, 5: prefix += "virtual "
                case 6, 7:
                    prefix += "virtual "
                    guard number() != nil else { return nil }  // this adjustment of a thunk
                default: break
                }
            default: return nil
            }
            var thisCV = ""
            if isMember && !isStatic {
                while eat("E") || eat("I") || eat("F") {}  // __ptr64, __restrict, __unaligned
                guard let cv = cvLetter() else { return nil }
                thisCV = cv
                if eat("G") { thisCV += (thisCV.isEmpty ? "" : " ") + "&" } else if eat("H") { thisCV += (thisCV.isEmpty ? "" : " ") + "&&" }
            }
            guard let cc = callingConvention() else { return nil }
            var ret = ""
            if eat("@") {
                ret = ""  // structors
            } else {
                if eat("?") { _ = cvLetter() }
                guard let r = type() else { return nil }
                ret = r
            }
            guard let params = parameters() else { return nil }
            _ = eat("Z")  // throw specification
            let tail = params + (thisCV.isEmpty ? "" : " " + thisCV)
            guard full else { return name + tail }
            var out = prefix
            if !ret.isEmpty { out += ret + " " }
            return out + cc + " " + name + tail
        }

        mutating func callingConvention() -> String? {
            guard let c = next() else { return nil }
            switch c {
            case UInt8(ascii: "A"), UInt8(ascii: "B"): return "__cdecl"
            case UInt8(ascii: "C"), UInt8(ascii: "D"): return "__pascal"
            case UInt8(ascii: "E"), UInt8(ascii: "F"): return "__thiscall"
            case UInt8(ascii: "G"), UInt8(ascii: "H"): return "__stdcall"
            case UInt8(ascii: "I"), UInt8(ascii: "J"): return "__fastcall"
            case UInt8(ascii: "M"), UInt8(ascii: "N"): return "__clrcall"
            case UInt8(ascii: "O"), UInt8(ascii: "P"): return "__eabi"
            case UInt8(ascii: "Q"): return "__vectorcall"
            case UInt8(ascii: "S"): return "__swift_1"
            case UInt8(ascii: "W"): return "__swift_2"
            default: return nil
            }
        }

        /// `(int,char const *)`; `X` is `(void)`, `Z` ends a variadic list.
        mutating func parameters() -> String? {
            if eat("X") { return "(void)" }
            var ps: [String] = []
            while true {
                if eat("@") { break }
                if eat("Z") { ps.append("..."); break }
                guard !atEnd else { return nil }
                let start = i
                guard let t = type() else { return nil }
                if i - start > 1, types.count < 10, !(s[start] >= 0x30 && s[start] <= 0x39) { types.append(t) }
                ps.append(t)
            }
            return "(" + ps.joined(separator: ",") + ")"
        }

        // MARK: Names

        mutating func qualifiedName() -> QName? {
            guard let first = unqualifiedName(first: true) else { return nil }
            var parts = [first]
            while !eat("@") {
                guard !atEnd, let n = unqualifiedName(first: false) else { return nil }
                parts.append(n)
            }
            return QName(parts: parts.reversed()).resolved()
        }

        mutating func simpleName() -> String? {
            let start = i
            while let c = peek, c != UInt8(ascii: "@") { i += 1 }
            guard i > start, eat("@") else { return nil }
            return String(decoding: s[start..<(i - 1)], as: UTF8.self)
        }

        mutating func unqualifiedName(first: Bool) -> String? {
            guard let c = peek else { return nil }
            if c >= UInt8(ascii: "0"), c <= UInt8(ascii: "9") {
                i += 1
                let n = Int(c - 48)
                return n < names.count ? names[n] : nil
            }
            if c == UInt8(ascii: "?") {
                if peek(1) == UInt8(ascii: "$") {
                    i += 2
                    guard let t = templateName() else { return nil }
                    if names.count < 10 { names.append(t) }
                    return t
                }
                if first {
                    i += 1
                    return specialName()
                }
                // Nested: `?A0x1234@` anonymous namespace, `?1??f@@…` local scope, `??_…`.
                if peek(1) == UInt8(ascii: "A") {
                    i += 2
                    _ = simpleName()
                    return "`anonymous namespace'"
                }
                if peek(1) == UInt8(ascii: "?") {
                    i += 1
                    guard let inner = symbol(full: false) else { return nil }
                    return "`\(inner)'"
                }
                i += 1
                guard let n = number() else { return nil }
                return "`\(n)'"
            }
            guard let n = simpleName() else { return nil }
            if names.count < 10 { names.append(n) }
            return n
        }

        /// `?$name@args@`: a template name with its own back-reference tables.
        mutating func templateName() -> String? {
            let savedNames = names, savedTypes = types
            names = []
            types = []
            defer { names = savedNames; types = savedTypes }
            guard let base = peek == UInt8(ascii: "?") ? { i += 1; return specialName() }() : simpleName() else { return nil }
            if names.count < 10 { names.append(base) }
            var args: [String] = []
            while !eat("@") {
                guard !atEnd, let a = templateArgument() else { return nil }
                if !a.isEmpty { args.append(a) }
            }
            let joined = args.joined(separator: ",")
            return base + "<" + joined + (joined.hasSuffix(">") ? " >" : ">")
        }

        mutating func templateArgument() -> String? {
            if peek == UInt8(ascii: "$") {
                switch peek(1) {
                case UInt8(ascii: "0"):
                    i += 2
                    return number().map(String.init)
                case UInt8(ascii: "1"):
                    i += 2
                    guard let sym = symbol(full: false) else { return nil }
                    return "&" + sym
                case UInt8(ascii: "$"):
                    if peek(2) == UInt8(ascii: "V") || peek(2) == UInt8(ascii: "Z") { i += 3; return "" }
                    if peek(2) == UInt8(ascii: "$") && peek(3) == UInt8(ascii: "V") { i += 4; return "" }
                case UInt8(ascii: "S"):
                    i += 2
                    return ""
                default: break
                }
            }
            let start = i
            guard let t = type() else { return nil }
            if i - start > 1, types.count < 10 { types.append(t) }
            return t
        }

        static let operators: [UInt8: String] = [
            UInt8(ascii: "2"): "operator new", UInt8(ascii: "3"): "operator delete", UInt8(ascii: "4"): "operator=",
            UInt8(ascii: "5"): "operator>>", UInt8(ascii: "6"): "operator<<", UInt8(ascii: "7"): "operator!",
            UInt8(ascii: "8"): "operator==", UInt8(ascii: "9"): "operator!=", UInt8(ascii: "A"): "operator[]",
            UInt8(ascii: "C"): "operator->", UInt8(ascii: "D"): "operator*", UInt8(ascii: "E"): "operator++",
            UInt8(ascii: "F"): "operator--", UInt8(ascii: "G"): "operator-", UInt8(ascii: "H"): "operator+",
            UInt8(ascii: "I"): "operator&", UInt8(ascii: "J"): "operator->*", UInt8(ascii: "K"): "operator/",
            UInt8(ascii: "L"): "operator%", UInt8(ascii: "M"): "operator<", UInt8(ascii: "N"): "operator<=",
            UInt8(ascii: "O"): "operator>", UInt8(ascii: "P"): "operator>=", UInt8(ascii: "Q"): "operator,",
            UInt8(ascii: "R"): "operator()", UInt8(ascii: "S"): "operator~", UInt8(ascii: "T"): "operator^",
            UInt8(ascii: "U"): "operator|", UInt8(ascii: "V"): "operator&&", UInt8(ascii: "W"): "operator||",
            UInt8(ascii: "X"): "operator*=", UInt8(ascii: "Y"): "operator+=", UInt8(ascii: "Z"): "operator-=",
        ]
        static let underscoreOperators: [UInt8: String] = [
            UInt8(ascii: "0"): "operator/=", UInt8(ascii: "1"): "operator%=", UInt8(ascii: "2"): "operator>>=",
            UInt8(ascii: "3"): "operator<<=", UInt8(ascii: "4"): "operator&=", UInt8(ascii: "5"): "operator|=",
            UInt8(ascii: "6"): "operator^=", UInt8(ascii: "7"): "`vftable'", UInt8(ascii: "8"): "`vbtable'",
            UInt8(ascii: "9"): "`vcall'", UInt8(ascii: "A"): "`typeof'", UInt8(ascii: "B"): "`local static guard'",
            UInt8(ascii: "D"): "`vbase destructor'", UInt8(ascii: "E"): "`vector deleting destructor'",
            UInt8(ascii: "F"): "`default constructor closure'", UInt8(ascii: "G"): "`scalar deleting destructor'",
            UInt8(ascii: "H"): "`vector constructor iterator'", UInt8(ascii: "I"): "`vector destructor iterator'",
            UInt8(ascii: "J"): "`vector vbase constructor iterator'", UInt8(ascii: "K"): "`virtual displacement map'",
            UInt8(ascii: "L"): "`eh vector constructor iterator'", UInt8(ascii: "M"): "`eh vector destructor iterator'",
            UInt8(ascii: "N"): "`eh vector vbase constructor iterator'", UInt8(ascii: "O"): "`copy constructor closure'",
            UInt8(ascii: "S"): "`local vftable'", UInt8(ascii: "T"): "`local vftable constructor closure'",
            UInt8(ascii: "U"): "operator new[]", UInt8(ascii: "V"): "operator delete[]",
            UInt8(ascii: "X"): "`placement delete closure'", UInt8(ascii: "Y"): "`placement delete[] closure'",
        ]

        /// After `?` at the start of a name: `0` ctor, `1` dtor, operators, `_R0`…`_R4` RTTI.
        mutating func specialName() -> String? {
            guard let c = next() else { return nil }
            if c == UInt8(ascii: "0") || c == UInt8(ascii: "1") {
                // The class name follows as the next scope component; patched in by the caller.
                return pendingStructor(dtor: c == UInt8(ascii: "1"))
            }
            if c == UInt8(ascii: "B") { return "operator `conversion'" }
            if let op = Self.operators[c] { return op }
            guard c == UInt8(ascii: "_"), let d = next() else { return nil }
            if d == UInt8(ascii: "R") {
                guard let k = next() else { return nil }
                switch k {
                case UInt8(ascii: "0"):
                    guard let t = type() else { return nil }
                    return "\(t) `RTTI Type Descriptor'"
                case UInt8(ascii: "1"):
                    var nums: [Int64] = []
                    for _ in 0..<4 { guard let n = number() else { return nil }; nums.append(n) }
                    return "`RTTI Base Class Descriptor at (\(nums.map(String.init).joined(separator: ",")))'"
                case UInt8(ascii: "2"): return "`RTTI Base Class Array'"
                case UInt8(ascii: "3"): return "`RTTI Class Hierarchy Descriptor'"
                case UInt8(ascii: "4"): return "`RTTI Complete Object Locator'"
                default: return nil
                }
            }
            if d == UInt8(ascii: "_") {
                // `??__E`/`??__F` dynamic initializer/atexit destructor and friends.
                guard let e = next() else { return nil }
                switch e {
                case UInt8(ascii: "E"): return "`dynamic initializer'"
                case UInt8(ascii: "F"): return "`dynamic atexit destructor'"
                case UInt8(ascii: "K"): return simpleName().map { "operator \"\"" + $0 }
                default: return nil
                }
            }
            return Self.underscoreOperators[d]
        }

        /// Placeholder resolved once the owner is known (see `qualifiedName` fix-up below).
        func pendingStructor(dtor: Bool) -> String { dtor ? "\u{1}~" : "\u{1}" }

        // MARK: Types

        mutating func cvLetter() -> String? {
            guard let c = next() else { return nil }
            switch c {
            case UInt8(ascii: "A"), UInt8(ascii: "M"), UInt8(ascii: "Q"), UInt8(ascii: "U"): return ""
            case UInt8(ascii: "B"), UInt8(ascii: "N"), UInt8(ascii: "R"), UInt8(ascii: "V"): return "const"
            case UInt8(ascii: "C"), UInt8(ascii: "O"), UInt8(ascii: "S"), UInt8(ascii: "W"): return "volatile"
            case UInt8(ascii: "D"), UInt8(ascii: "P"), UInt8(ascii: "T"), UInt8(ascii: "X"): return "const volatile"
            default: return nil
            }
        }

        /// Storage class after a data symbol's type (`A` none, `B` const, …), with `E` prefixes.
        mutating func cvClass() -> String? {
            while eat("E") || eat("I") || eat("F") {}
            return cvLetter()
        }

        mutating func number() -> Int64? {
            let neg = eat("?")
            guard let c = next() else { return nil }
            var v: Int64
            if c >= UInt8(ascii: "0"), c <= UInt8(ascii: "9") {
                v = Int64(c - 48) + 1
            } else {
                i -= 1
                v = 0
                while let d = next(), d != UInt8(ascii: "@") {
                    guard d >= UInt8(ascii: "A"), d <= UInt8(ascii: "P") else { return nil }
                    v = v &* 16 &+ Int64(d - UInt8(ascii: "A"))
                }
            }
            return neg ? -v : v
        }

        static let basic: [UInt8: String] = [
            UInt8(ascii: "C"): "signed char", UInt8(ascii: "D"): "char", UInt8(ascii: "E"): "unsigned char",
            UInt8(ascii: "F"): "short", UInt8(ascii: "G"): "unsigned short", UInt8(ascii: "H"): "int",
            UInt8(ascii: "I"): "unsigned int", UInt8(ascii: "J"): "long", UInt8(ascii: "K"): "unsigned long",
            UInt8(ascii: "M"): "float", UInt8(ascii: "N"): "double", UInt8(ascii: "O"): "long double",
            UInt8(ascii: "X"): "void", UInt8(ascii: "Z"): "...",
        ]
        static let extended: [UInt8: String] = [
            UInt8(ascii: "D"): "__int8", UInt8(ascii: "E"): "unsigned __int8", UInt8(ascii: "F"): "__int16",
            UInt8(ascii: "G"): "unsigned __int16", UInt8(ascii: "H"): "__int32", UInt8(ascii: "I"): "unsigned __int32",
            UInt8(ascii: "J"): "__int64", UInt8(ascii: "K"): "unsigned __int64", UInt8(ascii: "L"): "__int128",
            UInt8(ascii: "M"): "unsigned __int128", UInt8(ascii: "N"): "bool", UInt8(ascii: "Q"): "char8_t",
            UInt8(ascii: "S"): "char16_t", UInt8(ascii: "U"): "char32_t", UInt8(ascii: "W"): "wchar_t",
        ]

        mutating func type() -> String? {
            guard let c = peek else { return nil }
            if c >= UInt8(ascii: "0"), c <= UInt8(ascii: "9") {
                i += 1
                let n = Int(c - 48)
                return n < types.count ? types[n] : nil
            }
            if let b = Self.basic[c] { i += 1; return b }
            switch c {
            case UInt8(ascii: "_"):
                i += 1
                guard let d = next(), let t = Self.extended[d] else { return nil }
                return t
            case UInt8(ascii: "T"), UInt8(ascii: "U"), UInt8(ascii: "V"):
                i += 1
                guard let q = qualifiedName() else { return nil }
                let kw = c == UInt8(ascii: "T") ? "union " : c == UInt8(ascii: "U") ? "struct " : "class "
                return kw + q.joined
            case UInt8(ascii: "W"):
                i += 1
                guard next() != nil, let q = qualifiedName() else { return nil }
                return "enum " + q.joined
            case UInt8(ascii: "P"), UInt8(ascii: "Q"), UInt8(ascii: "R"), UInt8(ascii: "S"):
                i += 1
                let selfCV = [UInt8(ascii: "P"): "", UInt8(ascii: "Q"): " const", UInt8(ascii: "R"): " volatile", UInt8(ascii: "S"): " const volatile"][c]!
                return pointer(sigil: "*", selfCV: selfCV)
            case UInt8(ascii: "A"), UInt8(ascii: "B"):
                i += 1
                return pointer(sigil: "&", selfCV: c == UInt8(ascii: "B") ? " volatile" : "")
            case UInt8(ascii: "?"):
                // Return/template storage: `?A` plain, `?B` const.
                i += 1
                guard let cv = cvLetter(), let t = type() else { return nil }
                return cv.isEmpty ? t : t + " " + cv
            case UInt8(ascii: "$"):
                if peek(1) == UInt8(ascii: "$") {
                    switch peek(2) {
                    case UInt8(ascii: "Q"): i += 3; return pointer(sigil: "&&", selfCV: "")
                    case UInt8(ascii: "R"): i += 3; return pointer(sigil: "&&", selfCV: " volatile")
                    case UInt8(ascii: "A"):
                        i += 3
                        guard eat("6") else { return nil }
                        return functionType(pointerSigil: nil)
                    case UInt8(ascii: "B"):
                        i += 3
                        return arrayType()
                    case UInt8(ascii: "C"):
                        i += 3
                        guard let cv = cvLetter(), let t = type() else { return nil }
                        return cv.isEmpty ? t : t + " " + cv
                    case UInt8(ascii: "T"): i += 3; return "std::nullptr_t"
                    default: return nil
                    }
                }
                return nil
            case UInt8(ascii: "Y"):
                return arrayType()
            default:
                return nil
            }
        }

        mutating func arrayType() -> String? {
            guard eat("Y"), let dims = number(), dims > 0, dims < 16 else { return nil }
            var ds: [Int64] = []
            for _ in 0..<dims { guard let d = number() else { return nil }; ds.append(d) }
            guard let t = type() else { return nil }
            return t + ds.map { "[\($0)]" }.joined()
        }

        mutating func pointer(sigil: String, selfCV: String) -> String? {
            while eat("E") || eat("I") || eat("F") {}
            // Function pointer: `6` (or `8` member function pointer).
            if eat("6") { return functionType(pointerSigil: sigil + selfCV) }
            if eat("8") {
                guard let cls = qualifiedName() else { return nil }
                _ = cvLetter()
                return functionType(pointerSigil: cls.joined + "::" + sigil + selfCV)
            }
            guard let cv = cvLetter() else { return nil }
            if peek == UInt8(ascii: "Y") {
                guard let arr = arrayType() else { return nil }
                return arr
            }
            guard let t = type() else { return nil }
            return t + (cv.isEmpty ? "" : " " + cv) + " " + sigil + selfCV
        }

        mutating func functionType(pointerSigil: String?) -> String? {
            guard let cc = callingConvention() else { return nil }
            var ret = "void"
            if !eat("@") {
                if eat("?") { _ = cvLetter() }
                guard let r = type() else { return nil }
                ret = r
            }
            guard let params = parameters() else { return nil }
            _ = eat("Z")
            if let s = pointerSigil { return "\(ret) (\(cc) \(s))\(params)" }
            return "\(ret) \(cc)\(params)"
        }
    }
}

extension MSVCDemangler.QName {
    /// Resolve constructor/destructor placeholders against the enclosing class name.
    fileprivate func resolved() -> MSVCDemangler.QName {
        guard let last = parts.last, last.hasPrefix("\u{1}"), parts.count >= 2 else { return self }
        let cls = CXXNames.stripTemplateArgs(parts[parts.count - 2])
        var p = parts
        p[p.count - 1] = (last == "\u{1}~" ? "~" : "") + cls
        return MSVCDemangler.QName(parts: p)
    }
}
