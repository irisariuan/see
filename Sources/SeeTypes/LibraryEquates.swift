public import SeeCore
public import SeeDecompiler

/// Type-library constants as equates in pseudocode: an integer literal passed to a library
/// function's argument that takes named constants (`open(path, 0x241)` →
/// `open(path, O_WRONLY | O_CREAT | O_TRUNC)`) is replaced by the constant names from the loaded
/// libraries. Which arguments take which constants comes from `ConstantFamily` rules: each names
/// a function, a 0-based argument, the constant name prefixes and whether the value is a set
/// of flags (decomposed into an OR) or one value.
///
/// The literal's `ConstantSite` stays on the first replacement token, so a user display format
/// (hex, decimal, …) still applies: `Decompiler` re-renders that token from the site, and the
/// pseudocode shows the number again. User equates and enum-typed arguments are unaffected.
public struct ConstantFamily: Sendable, Hashable, Codable {
    public var function: String
    public var argument: Int
    public var prefixes: [String]
    public var flags: Bool
    public init(function: String, argument: Int, prefixes: [String], flags: Bool = false) {
        self.function = function
        self.argument = argument
        self.prefixes = prefixes
        self.flags = flags
    }
}

extension ConstantFamily {
    static func f(_ fn: String, _ arg: Int, _ prefixes: [String], flags: Bool = false) -> ConstantFamily {
        ConstantFamily(function: fn, argument: arg, prefixes: prefixes, flags: flags)
    }

    /// The built-in rules (POSIX/libc, Linux and Windows API).
    public static let builtin: [ConstantFamily] = [
        // POSIX files and memory.
        f("open", 1, ["O_"], flags: true), f("openat", 2, ["O_"], flags: true), f("creat", 1, ["S_I"], flags: true),
        f("fcntl", 1, ["F_"]), f("lseek", 2, ["SEEK_"]), f("fseek", 2, ["SEEK_"]), f("fseeko", 2, ["SEEK_"]),
        f("access", 1, ["R_OK", "W_OK", "X_OK", "F_OK"], flags: true), f("chmod", 1, ["S_I"], flags: true),
        f("mkdir", 1, ["S_I"], flags: true), f("umask", 0, ["S_I"], flags: true),
        f("mmap", 2, ["PROT_"], flags: true), f("mmap", 3, ["MAP_"], flags: true), f("mprotect", 2, ["PROT_"], flags: true),
        f("msync", 2, ["MS_"], flags: true), f("madvise", 2, ["MADV_"]), f("flock", 1, ["LOCK_"], flags: true),
        f("dlopen", 1, ["RTLD_"], flags: true), f("waitpid", 2, ["WNOHANG", "WUNTRACED", "WCONTINUED"], flags: true),
        // Signals.
        f("signal", 0, ["SIG"]), f("kill", 1, ["SIG"]), f("raise", 0, ["SIG"]), f("sigaction", 0, ["SIG"]),
        f("pthread_kill", 1, ["SIG"]), f("sigprocmask", 0, ["SIG_"]), f("pthread_sigmask", 0, ["SIG_"]),
        // Sockets.
        f("socket", 0, ["AF_", "PF_"]), f("socket", 1, ["SOCK_"], flags: true), f("socket", 2, ["IPPROTO_"]),
        f("setsockopt", 1, ["SOL_", "IPPROTO_"]), f("setsockopt", 2, ["SO_", "TCP_", "IP_"]),
        f("getsockopt", 1, ["SOL_", "IPPROTO_"]), f("getsockopt", 2, ["SO_", "TCP_", "IP_"]),
        f("send", 3, ["MSG_"], flags: true), f("recv", 3, ["MSG_"], flags: true), f("sendto", 3, ["MSG_"], flags: true),
        f("recvfrom", 3, ["MSG_"], flags: true), f("shutdown", 1, ["SHUT_"]),
        // Linux.
        f("prctl", 0, ["PR_"]), f("ptrace", 0, ["PTRACE_"]), f("clock_gettime", 0, ["CLOCK_"]),
        // Windows.
        f("VirtualAlloc", 2, ["MEM_"], flags: true), f("VirtualAlloc", 3, ["PAGE_"], flags: true),
        f("VirtualAllocEx", 3, ["MEM_"], flags: true), f("VirtualAllocEx", 4, ["PAGE_"], flags: true),
        f("VirtualFree", 2, ["MEM_"], flags: true), f("VirtualProtect", 2, ["PAGE_"], flags: true),
        f("VirtualProtectEx", 3, ["PAGE_"], flags: true),
        f("CreateFileA", 1, ["GENERIC_", "FILE_", "DELETE", "SYNCHRONIZE"], flags: true), f("CreateFileW", 1, ["GENERIC_", "FILE_", "DELETE", "SYNCHRONIZE"], flags: true),
        f("CreateFileA", 2, ["FILE_SHARE_"], flags: true), f("CreateFileW", 2, ["FILE_SHARE_"], flags: true),
        f("CreateFileA", 4, ["CREATE_", "OPEN_", "TRUNCATE_"]), f("CreateFileW", 4, ["CREATE_", "OPEN_", "TRUNCATE_"]),
        f("CreateFileA", 5, ["FILE_ATTRIBUTE_", "FILE_FLAG_"], flags: true), f("CreateFileW", 5, ["FILE_ATTRIBUTE_", "FILE_FLAG_"], flags: true),
        f("OpenProcess", 0, ["PROCESS_", "SYNCHRONIZE"], flags: true), f("WaitForSingleObject", 1, ["INFINITE"]),
        f("MessageBoxA", 3, ["MB_"], flags: true), f("MessageBoxW", 3, ["MB_"], flags: true),
        f("ShowWindow", 1, ["SW_"]), f("GetStdHandle", 0, ["STD_"]), f("SetFilePointer", 3, ["FILE_BEGIN", "FILE_CURRENT", "FILE_END"]),
        f("RegOpenKeyExA", 0, ["HKEY_"]), f("RegOpenKeyExW", 0, ["HKEY_"]), f("RegOpenKeyExA", 3, ["KEY_"], flags: true),
        f("RegOpenKeyExW", 3, ["KEY_"], flags: true), f("LoadLibraryExA", 2, ["LOAD_"], flags: true), f("LoadLibraryExW", 2, ["LOAD_"], flags: true),
        f("CreateToolhelp32Snapshot", 0, ["TH32CS_"], flags: true), f("HeapAlloc", 1, ["HEAP_"], flags: true),
    ]
}

/// Picks constant names for one literal (pure: unit-tested without a decompiler).
public enum LibraryEquates {
    /// The constants of `constants` whose name starts with a family prefix, best names first.
    static func candidates(_ constants: [String: Int64], prefixes: [String]) -> [(name: String, value: Int64)] {
        guard !prefixes.isEmpty else { return [] }
        let generic = ["MASK", "ACCMODE", "_ALL", "_DEFAULT", "_MAX", "_MIN", "_NUM", "_LAST"]
        return constants.filter { c in prefixes.contains { c.key == $0 || c.key.hasPrefix($0) } }
            .map { (name: $0.key, value: $0.value) }
            .sorted { a, b in
                let ga = generic.contains { a.name.contains($0) }, gb = generic.contains { b.name.contains($0) }
                if ga != gb { return !ga }
                return a.name.count != b.name.count ? a.name.count < b.name.count : a.name < b.name
            }
    }

    /// The expression naming `value`: one constant, or for flags an OR of constants covering
    /// every set bit (largest first). Nil when the constants cannot spell it exactly.
    public static func expression(for value: Int64, constants: [String: Int64], family: ConstantFamily) -> String? {
        let cands = candidates(constants, prefixes: family.prefixes)
        if let exact = cands.first(where: { $0.value == value }) { return exact.name }
        guard family.flags, value > 0 else { return nil }
        var rest = UInt64(bitPattern: value)
        var parts: [String] = []
        let usable = cands.filter { $0.value > 0 }.sorted { UInt64(bitPattern: $0.value).nonzeroBitCount > UInt64(bitPattern: $1.value).nonzeroBitCount || (UInt64(bitPattern: $0.value).nonzeroBitCount == UInt64(bitPattern: $1.value).nonzeroBitCount && $0.value > $1.value) }
        for c in usable {
            let bits = UInt64(bitPattern: c.value)
            guard bits & rest == bits else { continue }
            parts.append(c.name)
            rest &= ~bits
            if rest == 0 { break }
        }
        guard rest == 0, !parts.isEmpty else { return nil }
        // Print in ascending value order, as headers list them.
        let byValue = Dictionary(uniqueKeysWithValues: cands.map { ($0.name, $0.value) })
        return parts.sorted { (byValue[$0] ?? 0) < (byValue[$1] ?? 0) }.joined(separator: " | ")
    }

    /// `_open`, `open$NOCANCEL`, `__imp_open`, `open@8` → `open`.
    public static func normalize(_ name: String) -> String {
        var n = Substring(name)
        if n.hasPrefix("__imp_") { n = n.dropFirst(6) }
        while n.hasPrefix("_") { n = n.dropFirst() }
        if let d = n.firstIndex(where: { $0 == "$" || $0 == "@" }) { n = n[..<d] }
        return String(n)
    }

    /// Rewrite literal arguments of calls whose family is known.
    public static func apply(_ result: inout DecompiledFunction, families: [String: [ConstantFamily]], constants: [String: Int64]) {
        guard !families.isEmpty, !constants.isEmpty else { return }
        for li in result.lines.indices {
            var tokens = result.lines[li].tokens
            var changed = false
            var i = 0
            while i < tokens.count {
                defer { i += 1 }
                guard tokens[i].kind == .function, let fams = families[normalize(tokens[i].baseName)] else { continue }
                var k = i + 1
                while k < tokens.count, tokens[k].text.allSatisfy({ $0 == " " }) { k += 1 }
                guard k < tokens.count, tokens[k].text == "(" else { continue }
                // Argument token ranges at depth 1.
                var args: [[Int]] = [[]]
                var depth = 0
                var m = k
                while m < tokens.count {
                    let t = tokens[m].text
                    if t == "(" { depth += 1; if depth == 1 { m += 1; continue } }
                    if t == ")" { depth -= 1; if depth == 0 { break } }
                    if depth == 1, t == "," { args.append([]); m += 1; continue }
                    if depth >= 1 { args[args.count - 1].append(m) }
                    m += 1
                }
                for fam in fams where fam.argument < args.count {
                    let parts = args[fam.argument].filter { !tokens[$0].text.allSatisfy { $0 == " " } }
                    guard parts.count == 1 else { continue }
                    let at = parts[0]
                    guard tokens[at].kind == .constant, let lit = IntegerLiteralValue.parse(tokens[at].text),
                          let expr = expression(for: lit, constants: constants, family: fam) else { continue }
                    tokens[at].text = expr
                    changed = true
                }
            }
            if changed { result.lines[li].tokens = tokens }
        }
    }
}

/// Integer literal text as the decompiler prints it (`0x241`, `-1`, `4U`, `0x80000000L`).
enum IntegerLiteralValue {
    static func parse(_ text: String) -> Int64? {
        var s = Substring(text.trimmingCharacters(in: .whitespaces))
        while let l = s.last, "uUlL".contains(l) { s = s.dropLast() }
        let neg = s.hasPrefix("-")
        if neg { s = s.dropFirst() }
        let v: UInt64?
        if s.hasPrefix("0x") || s.hasPrefix("0X") { v = UInt64(s.dropFirst(2), radix: 16) }
        else { v = UInt64(s) }
        guard let v else { return nil }
        let r = Int64(bitPattern: v)
        return neg ? 0 &- r : r
    }
}

extension TypeArchive {
    /// Families for this archive: the built-in rules plus `extraConstantFamilies`, by function.
    func constantFamiliesByFunction() -> [String: [ConstantFamily]] {
        var out: [String: [ConstantFamily]] = [:]
        for f in ConstantFamily.builtin + extraConstantFamilies.withLock({ $0 }) { out[f.function, default: []].append(f) }
        return out
    }

    /// Add rules naming the constants an argument takes (e.g. for a library you built).
    public func addConstantFamilies(_ families: [ConstantFamily]) {
        extraConstantFamilies.withLock { $0 += families }
        state.withLock { $0.revision += 1 }
        if let program { DecompilerTypeHooks.typesChanged(program, addresses: nil) }
    }

    /// Constants of the loaded libraries (first library defining a name wins).
    func libraryConstantTable() -> [String: Int64] {
        var out: [String: Int64] = [:]
        for l in loadedLibraries { for (n, v) in l.constants where out[n] == nil { out[n] = v } }
        return out
    }

    func applyLibraryEquates(_ result: inout DecompiledFunction) {
        let constants = libraryConstantTable()
        guard !constants.isEmpty else { return }
        LibraryEquates.apply(&result, families: constantFamiliesByFunction(), constants: constants)
    }
}
