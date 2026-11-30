import Darwin
import Foundation
import Synchronization

/// Minimal Swift demangling for the loader layer (SeeLoaders cannot depend on SeeAnalysis's
/// `Demangler`). Uses libswiftCore's `swift_demangle` resolved with dlsym, with a small cache:
/// field types repeat a lot.
public enum SwiftDemangle {
    private typealias Fn = @convention(c) (UnsafePointer<CChar>?, Int, UnsafeMutablePointer<CChar>?, UnsafeMutablePointer<Int>?, UInt32) -> UnsafeMutablePointer<CChar>?

    private static let fn: Fn? = {
        let h = dlopen(nil, RTLD_NOW)
        guard let s = dlsym(h, "swift_demangle") else { return nil }
        return unsafeBitCast(s, to: Fn.self)
    }()

    private static let cache = Mutex<[String: String]>([:])
    /// Marks placeholder identifiers that stand for resolved symbolic references.
    static let marker = "SEE_"

    /// Demangle a full symbol (`$s...`, `_$s...`, `_Tt...`). Nil when it is not a Swift mangling.
    public static func symbol(_ name: String) -> String? {
        var n = Substring(name)
        if n.hasPrefix("_$") || n.hasPrefix("__T") { n = n.dropFirst() }
        guard n.hasPrefix("$s") || n.hasPrefix("$S") || n.hasPrefix("$e") || n.hasPrefix("_T"), let f = fn else { return nil }
        let key = String(n)
        if let c = cache.withLock({ $0[key] }) { return c }
        guard let out = key.withCString({ f($0, strlen($0), nil, nil, 0) }) else { return nil }
        defer { free(out) }
        let s = String(cString: out)
        cache.withLock { c in
            if c.count > 200_000 { c.removeAll(keepingCapacity: true) }
            c[key] = s
        }
        return s
    }

    /// Demangle a type mangling as stored in reflection metadata (no `$s` prefix). Falls back to
    /// the mangled text when the demangler rejects it.
    public static func typeName(_ mangled: String) -> String {
        guard !mangled.isEmpty else { return "" }
        let full = mangled.hasPrefix("$s") ? mangled : "$s" + mangled
        guard var d = symbol(full).flatMap({ $0 == full ? nil : $0 })
                ?? (mangled.hasSuffix("P") ? symbol(full + "_p").flatMap({ $0 == full + "_p" ? nil : $0 }) : nil) else { return mangled }
        guard d.contains(marker) else { return d }
        let prologue = SymbolicMangling.prologueText(mangled)
        if !prologue.isEmpty, d.hasPrefix(prologue) { d.removeFirst(prologue.count) }
        return d.replacingOccurrences(of: "__C." + marker, with: "").replacingOccurrences(of: marker, with: "")
    }

    /// Strip a known "xxx descriptor for " style prefix from a demangled symbol.
    static func entity(fromSymbol name: String) -> String? {
        guard let d = symbol(name) else { return nil }
        for p in ["nominal type descriptor for ", "protocol descriptor for ", "method descriptor for ", "module descriptor ",
                  "extension descriptor ", "anonymous descriptor ", "type metadata for ", "ObjC metadata update function for ",
                  "full type metadata for ", "protocol conformance descriptor for ", "associated type descriptor for ",
                  "base conformance descriptor for ", "dispatch thunk of ", "protocol requirements base descriptor for "] where d.hasPrefix(p) {
            return String(d.dropFirst(p.count))
        }
        return d
    }

    /// Display name of a generic parameter as the Swift demangler prints it (A, B, ..., A1, B1, ...).
    public static func genericParamName(depth: Int, index: Int) -> String {
        let letters = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        let base = String(letters[index % 26]) + (index >= 26 ? String(index / 26) : "")
        return depth == 0 ? base : base + String(depth)
    }
}
