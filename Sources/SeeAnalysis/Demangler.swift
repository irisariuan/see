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
        if isSwift(name), let f = swiftFn {
            guard let out = n.withCString({ f($0, strlen($0), nil, nil, 0) }) else { return nil }
            defer { free(out) }
            return String(cString: out)
        }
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
}
