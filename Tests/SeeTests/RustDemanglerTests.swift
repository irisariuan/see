import Testing
import Foundation
@testable import SeeAnalysis

@Suite struct RustDemanglerTests {
    @Test func legacyVectors() {
        #expect(RustDemangler.demangle("_ZN4core3fmt5write17h0123456789abcdefE", hideHash: false) == "core::fmt::write::h0123456789abcdef")
        #expect(RustDemangler.demangle("_ZN4core3fmt5write17h0123456789abcdefE", hideHash: true) == "core::fmt::write")
        // Mach-O leading underscore and escapes.
        #expect(RustDemangler.demangle("__ZN42_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt17h0cf325d2811ddfd9E", hideHash: true)
                == "<&T as core::fmt::Debug>::fmt")
        #expect(RustDemangler.demangle("_ZN3std2rt10lang_start28_$u7b$$u7b$closure$u7d$$u7d$17hec1250a95d1c46c1E", hideHash: true)
                == "std::rt::lang_start::{{closure}}")
        // .llvm. suffixes are dropped.
        #expect(RustDemangler.demangle("_ZN3foo3bar17h0123456789abcdefE.llvm.1234", hideHash: true) == "foo::bar")
        // Plain C++ names are left to the Itanium demangler.
        #expect(RustDemangler.demangle("_ZN3foo3barEv") == nil)
        #expect(!RustDemangler.isRust("_ZN3foo3barEv"))
        #expect(RustDemangler.isRust("_ZN3foo3bar17h0123456789abcdefE"))
    }

    @Test func v0Vectors() {
        #expect(RustDemangler.demangle("_RNvC6_123foo3bar") == "123foo[0]::bar")
        #expect(RustDemangler.demangle("_RNvC6_123foo3bar", hideHash: true) == "123foo::bar")
        #expect(RustDemangler.demangle("_RNCNCNgCs6DXkGYLi8lr_2cc5spawn00B5_", hideHash: true) == "cc::spawn::{closure#0}::{closure#0}")
        #expect(RustDemangler.demangle("_RINbNbCskIICzLVDPPb_5alloc5alloc8box_freeDINbNiB4_5boxed5FnBoxuEp6OutputuEL_ECs1iopQbuBiw2_3std", hideHash: true)
                == "alloc::alloc::box_free::<dyn alloc::boxed::FnBox<(), Output = ()>>")
        #expect(RustDemangler.demangle("_RNqCs4fqI2P2rA04_11utf8_identsu30____7hkackfecea1cbdathfdh9qlhad", hideHash: true)
                == "utf8_idents::ამელად_გემიეჭჭლი_ჭაფდილი")  // as llvm-cxxfilt prints it
        #expect(RustDemangler.demangle("_RNvMNtCs7qp2U7fqm6G_3std4pathNtB2_4Path4join", hideHash: true) == "<std::path::Path>::join")
        #expect(RustDemangler.demangle("_RNvXs_NtCs7qp2U7fqm6G_3std4pathNtB4_4PathNtNtCs1_4core3fmt7Display3fmt", hideHash: true)
                == "<std::path::Path as core::fmt::Display>::fmt")
        #expect(RustDemangler.demangle("_RNvNtCs1_4core3fmt5write.llvm.99", hideHash: true) == "core::fmt::write")
        #expect(RustDemangler.demangle("_RINvCs1_4core4swapjKj2a_E", hideHash: true) == "core::swap::<usize, 42>")
        #expect(RustDemangler.demangle("_RNvC7mycrate3foo", hideHash: false) == "mycrate[0]::foo")
        #expect(RustDemangler.demangle("not_rust") == nil)
    }

    @Test func demanglerRoutesRust() {
        #expect(Demangler.demangle("__RNvC6_123foo3bar") == "123foo[0]::bar")
        #expect(Demangler.demangle("_ZN4core3fmt5write17h0123456789abcdefE") == "core::fmt::write::h0123456789abcdef")
        #expect(Demangler.demangle("__ZN3foo3barEv") == "foo::bar()")
    }

    /// Every v0 and legacy symbol of a freshly built binary demangles like LLVM's demangler
    /// (alternate, hash-free form). Skipped without rustc or llvm-cxxfilt.
    @Test func matchesLLVMOnRustcFixture() throws {
        guard let rustc = RustFixtures.tool("rustc"), let filt = RustFixtures.llvmCxxfilt() else { return }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-rust-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let src = dir.appendingPathComponent("main.rs")
        try RustFixtures.source.write(to: src, atomically: true, encoding: .utf8)
        let bin = dir.appendingPathComponent("v0bin")
        guard RustFixtures.run(rustc, ["-O", "-C", "symbol-mangling-version=v0", "-o", bin.path, src.path]) != nil,
              let nm = RustFixtures.run("/usr/bin/nm", [bin.path]) else { return }
        let syms = Set(nm.split(separator: "\n").compactMap { $0.split(separator: " ").last.map(String.init) }
            .filter { $0.hasPrefix("__R") })
        #expect(syms.count > 50)
        let sorted = syms.sorted()
        guard let oracle = RustFixtures.run(filt, sorted.map { String($0.dropFirst()) }) else { return }
        let expected = oracle.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var mismatches: [String] = []
        for (i, s) in sorted.enumerated() where i < expected.count {
            // LLVM gives up on Mach-O `$tlv$init` thread-local symbols and echoes them.
            if expected[i] == String(s.dropFirst()) { continue }
            let ours = RustDemangler.demangle(s, hideHash: true)
            if ours != expected[i] { mismatches.append("\(s)\n  ours:  \(ours ?? "nil")\n  llvm:  \(expected[i])") }
        }
        #expect(mismatches.isEmpty, "\(mismatches.prefix(5).joined(separator: "\n"))")
    }
}

enum RustFixtures {
    static let source = """
    use std::collections::HashMap;
    struct Wrapper<T>(T);
    impl<T: std::fmt::Debug> Wrapper<T> { #[inline(never)] fn show(&self) -> String { format!("{:?}", self.0) } }
    static GREETING: &str = "rust says hi from see";
    fn main() {
        println!("{}", std::hint::black_box(&GREETING));
        let mut m: HashMap<&str, Vec<u32>> = HashMap::new();
        m.insert("key", vec![1, 2]);
        let w = Wrapper(m);
        let s = w.show();
        let f = |x: u32| x + s.len() as u32;
        println!("{} {}", s, f(3));
        if s.len() > 1000 { panic!("too long: {}", s); }
    }
    """

    static func tool(_ name: String) -> String? {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        for dir in ["\(home)/.cargo/bin", "/opt/homebrew/bin", "/usr/local/bin", "/usr/local/go/bin", "/usr/bin"] {
            let p = dir + "/" + name
            if FileManager.default.isExecutableFile(atPath: p) { return p }
        }
        return nil
    }

    static func llvmCxxfilt() -> String? {
        let p = "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/llvm-cxxfilt"
        if FileManager.default.isExecutableFile(atPath: p) { return p }
        guard let out = run("/usr/bin/xcrun", ["-f", "llvm-cxxfilt"])?.trimmingCharacters(in: .whitespacesAndNewlines),
              FileManager.default.isExecutableFile(atPath: out) else { return nil }
        return out
    }

    /// Runs a tool; nil when it fails. Output is stdout.
    @discardableResult
    static func run(_ exe: String, _ args: [String], env: [String: String] = [:], cwd: URL? = nil) -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        var e = ProcessInfo.processInfo.environment
        for (k, v) in env { e[k] = v }
        p.environment = e
        if let cwd { p.currentDirectoryURL = cwd }
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { return nil }
        return String(decoding: data, as: UTF8.self)
    }
}
