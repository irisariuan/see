import Darwin
import Foundation

/// Native demangling for Swift (libswiftCore's `swift_demangle`) and C++ (`__cxa_demangle`),
/// resolved with dlsym so no external tool is spawned.
public enum Demangler {
    private typealias SwiftDemangle = @convention(c) (UnsafePointer<CChar>?, Int, UnsafeMutablePointer<CChar>?, UnsafeMutablePointer<Int>?, UInt32) -> UnsafeMutablePointer<CChar>?
    private typealias CxaDemangle = @convention(c) (UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<Int32>?) -> UnsafeMutablePointer<CChar>?

    private static let swiftFn: SwiftDemangle? = {
        let h = dlopen(nil, RTLD_NOW)
        guard let s = dlsym(h, "swift_demangle") else { return nil }
        return unsafeBitCast(s, to: SwiftDemangle.self)
    }()

    private static let cxaFn: CxaDemangle? = {
        let h = dlopen(nil, RTLD_NOW)
        guard let s = dlsym(h, "__cxa_demangle") else { return nil }
        return unsafeBitCast(s, to: CxaDemangle.self)
    }()

    /// Strip the Mach-O leading underscore from C symbols.
    public static func stripUnderscore(_ name: String) -> String {
        name.hasPrefix("_") ? String(name.dropFirst()) : name
    }

    public static func isSwift(_ name: String) -> Bool {
        let n = stripUnderscore(name)
        return n.hasPrefix("$s") || n.hasPrefix("$S") || n.hasPrefix("_T0") || n.hasPrefix("$e")
    }

    /// Full demangled form, or nil if not a mangled name.
    public static func demangle(_ name: String) -> String? {
        let n = stripUnderscore(name)
        // Rust (legacy `_ZN…17h<hash>E` and v0 `_R…`) before Itanium, which would keep `$LT$` escapes.
        if let r = RustDemangler.demangle(name) { return r }
        if isSwift(name), let f = swiftFn {
            guard let out = n.withCString({ f($0, strlen($0), nil, nil, 0) }) else { return nil }
            defer { free(out) }
            return String(cString: out)
        }
        // MSVC decorated names (`?bar@Foo@@QEAAHH@Z` → `Foo::bar(int)`).
        if name.hasPrefix("?") { return MSVCDemangler.shortName(name) }
        // Itanium names: Mach-O adds a leading underscore (`__Z…`), ELF/PE do not (`_Z…`).
        let itanium = name.hasPrefix("_Z") ? name : n
        if itanium.hasPrefix("_Z"), let f = cxaFn {
            var status: Int32 = 0
            guard let out = itanium.withCString({ f($0, nil, nil, &status) }), status == 0 else { return nil }
            defer { free(out) }
            return String(cString: out)
        }
        return nil
    }

    /// Short display form: demangled when mangled, else the C name without underscore.
    public static func displayName(_ name: String) -> String {
        if let d = demangle(name) { return d }
        return stripUnderscore(name)
    }

    // MARK: Editable part of a demangled name

    /// A demangled name split into the part a user may rename and the context around it.
    /// For `protocol witness for Swift.Hashable._rawHashValue(seed: Swift.Int) -> Swift.Int in
    /// conformance Search.AIProvider : Swift.Hashable` the core is `Swift.Hashable._rawHashValue`;
    /// the "protocol witness for" prefix, the signature and the conformance stay fixed.
    public struct EditableName: Sendable, Hashable {
        public var prefix: String
        public var core: String
        public var suffix: String
        public var full: String { prefix + core + suffix }
        /// True when only part of the name is editable.
        public var isPartial: Bool { !prefix.isEmpty || !suffix.isEmpty }
        public func replacingCore(with core: String) -> String { prefix + core + suffix }
    }

    /// Accessor suffixes that belong to the context, not the name (`Foo.bar.getter`).
    static let accessorSuffixes = [".getter", ".setter", ".modify", ".read", ".didset", ".willset", ".unsafeAddressor",
                                   ".unsafeMutableAddressor", ".materializeForSet", ".nativeOwningAddressor"]

    /// Split `text` into prefix, editable core and suffix. The core is the first qualified
    /// entity name (identifier characters with at least one `.`) outside any brackets, without a
    /// trailing accessor. Plain identifiers, and names with no qualified entity (C, Objective-C
    /// `-[Class sel]`), are editable whole.
    public static func editableParts(_ text: String) -> EditableName {
        let whole = EditableName(prefix: "", core: text, suffix: "")
        let chars = Array(text)
        guard chars.contains(where: { $0 == " " || $0 == "(" || $0 == "<" }) else { return whole }
        func isIdent(_ c: Character) -> Bool { c.isLetter || c.isNumber || c == "_" || c == "$" || c == "." || c == "`" }
        func closing(_ open: Character) -> Character? {
            switch open { case "(": ")"; case "[": "]"; case "{": "}"; case "<": ">"; default: nil }
        }
        /// Index after the bracket group starting at `i`, or nil when unbalanced.
        func skipGroup(from i: Int) -> Int? {
            var stack: [Character] = []
            var j = i
            while j < chars.count {
                let c = chars[j]
                if c == "-", j + 1 < chars.count, chars[j + 1] == ">" { j += 2; continue }  // arrow, not a bracket
                if let close = closing(c) { stack.append(close) }
                else if c == stack.last { stack.removeLast(); if stack.isEmpty { return j + 1 } }
                j += 1
            }
            return nil
        }
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c == "-", i + 1 < chars.count, chars[i + 1] == ">" { i += 2; continue }
            if closing(c) != nil {
                guard let next = skipGroup(from: i) else { return whole }
                i = next
                continue
            }
            guard isIdent(c) else { i += 1; continue }
            // A run of identifier characters, with generic arguments inside it (`Box<A>.get`).
            var j = i
            while j < chars.count {
                if isIdent(chars[j]) { j += 1; continue }
                if chars[j] == "<", j > i, let after = skipGroup(from: j), after < chars.count, chars[after] == "." { j = after; continue }
                break
            }
            var run = String(chars[i..<j])
            if run.contains("."), run.first != ".", run.contains(where: \.isLetter) {
                var end = j
                if let acc = accessorSuffixes.first(where: { run.hasSuffix($0) && run.count > $0.count }) {
                    run.removeLast(acc.count)
                    end -= acc.count
                }
                while run.hasSuffix(".") { run.removeLast(); end -= 1 }
                guard !run.isEmpty else { i = j; continue }
                return EditableName(prefix: String(chars[..<i]), core: run, suffix: String(chars[end...]))
            }
            i = j
        }
        return whole
    }
}
