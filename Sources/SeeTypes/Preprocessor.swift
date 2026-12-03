// A C preprocessor feeding CParser: object-like and function-like macros (`#`, `##`,
// `__VA_ARGS__`, `__VA_OPT__`, hide sets per C's rescanning rules), conditionals with constant
// expressions (`defined`, `__has_include`, `__has_feature`, …), `#include`/`#include_next`/
// `#import` over configurable search paths, `#pragma once` and include guards, `#error`,
// `#line`, `#pragma pack` (passed on to the parser) and a predefined Darwin macro set.
// Every token keeps the file, line and column it came from (macro expansions take the
// location of the invocation), so parse errors point into the original header.

import Foundation
import Synchronization

// MARK: Options

/// How C source is preprocessed before parsing.
public struct PreprocessorOptions: Sendable, Hashable {
    /// The Darwin target whose predefined macros are used.
    public enum Target: String, Sendable, Hashable, CaseIterable, Codable {
        case arm64, x86_64, i386, armv7

        public var pointerSize: Int { self == .arm64 || self == .x86_64 ? 8 : 4 }

        /// arm64 for 64-bit data models, i386 for 32-bit ones.
        public static func forDataModel(_ dm: DataModel) -> Target { dm.pointerSize == 4 ? .i386 : .arm64 }

        /// Accepts architecture spellings such as "arm64", "arm64e", "aarch64", "x86_64", "x86", "arm".
        public init?(architectureName: String) {
            switch architectureName.lowercased() {
            case "arm64", "arm64e", "aarch64", "arm64_32": self = .arm64
            case "x86_64", "x86-64", "amd64", "x64": self = .x86_64
            case "i386", "x86", "i686": self = .i386
            case "arm", "armv7", "armv7s", "armv7k": self = .armv7
            default: return nil
            }
        }
    }

    /// Source languages beyond C. Objective-C defines `__OBJC__`/`__OBJC2__`, C++ defines
    /// `__cplusplus` (201703L), so headers take their Objective-C and C++ branches. The parser
    /// understands `@interface`/`@protocol` and C++ classes, namespaces and templates either way;
    /// C++ keywords (`class`, `namespace`, `template`) are recognised when C++ is on or the
    /// source plainly uses them.
    public struct Language: OptionSet, Sendable, Hashable {
        public let rawValue: Int
        public init(rawValue: Int) { self.rawValue = rawValue }
        public static let objectiveC = Language(rawValue: 1)
        public static let cplusplus = Language(rawValue: 2)
        public static let c: Language = []
    }

    public var target: Target
    /// Languages besides C (see `Language`).
    public var language: Language = .c
    /// Directories searched for both `#include "…"` and `#include <…>` (like `-I`).
    public var includePaths: [String]
    /// Directories searched after `includePaths` (like `-isystem`).
    public var systemIncludePaths: [String]
    /// Directories holding `Name.framework` bundles (`#include <Name/Header.h>`), like `-F`.
    public var frameworkPaths: [String]
    /// Macro definitions in `-D` syntax: `NAME`, `NAME=VALUE` or `NAME(a,b)=VALUE`.
    public var defines: [String]
    /// Macros to undefine after the predefined set (like `-U`).
    public var undefines: [String]
    /// Search the active macOS SDK (`xcrun --show-sdk-path`): its `usr/include` and frameworks.
    /// The SDK is looked up only when this is set (once per process, cached).
    public var useSDK: Bool
    /// An explicit SDK root, used instead of asking `xcrun` (implies `useSDK`).
    public var sdkPath: String?
    /// Predefine the Darwin macro set for `target` (`__APPLE__`, `__LP64__`, `__arm64__`, …).
    public var predefineTarget: Bool
    /// Supply small replacements for the compiler's own headers (`stdarg.h`, `stdbool.h`,
    /// `stdalign.h`, `stdnoreturn.h`, `ptrauth.h`), searched last.
    public var builtinHeaders: Bool
    /// When false (the default), an `#include` that cannot be found is skipped with a warning,
    /// so snippets with `#include <stdio.h>` still parse without search paths.
    public var missingIncludesAreErrors: Bool
    /// Name of the main source in diagnostics (nil: errors read `line:column: …`).
    public var fileName: String?
    /// Directory searched first for `#include "…"` from the main source.
    public var currentDirectory: String?
    public var maxIncludeDepth: Int

    public init(target: Target = .arm64, includePaths: [String] = [], systemIncludePaths: [String] = [],
                frameworkPaths: [String] = [], defines: [String] = [], undefines: [String] = [],
                useSDK: Bool = false, sdkPath: String? = nil, predefineTarget: Bool = true,
                builtinHeaders: Bool = true, missingIncludesAreErrors: Bool = false,
                fileName: String? = nil, currentDirectory: String? = nil, maxIncludeDepth: Int = 200) {
        self.target = target
        self.includePaths = includePaths
        self.systemIncludePaths = systemIncludePaths
        self.frameworkPaths = frameworkPaths
        self.defines = defines
        self.undefines = undefines
        self.useSDK = useSDK
        self.sdkPath = sdkPath
        self.predefineTarget = predefineTarget
        self.builtinHeaders = builtinHeaders
        self.missingIncludesAreErrors = missingIncludesAreErrors
        self.fileName = fileName
        self.currentDirectory = currentDirectory
        self.maxIncludeDepth = maxIncludeDepth
    }
}

/// The active macOS SDK, found with `xcrun --show-sdk-path` (or `$SDKROOT`) on first use.
public enum DarwinSDK {
    private static let cached = Mutex<String??>(nil)

    /// The SDK root, or nil when there is no SDK (no Xcode or command line tools).
    public static func path() -> String? {
        if let c = cached.withLock({ $0 }) { return c }
        let p = lookup()
        cached.withLock { $0 = .some(p) }
        return p
    }

    static func lookup() -> String? {
        let fm = FileManager.default
        if let env = ProcessInfo.processInfo.environment["SDKROOT"], fm.fileExists(atPath: env + "/usr/include") { return env }
        guard fm.isExecutableFile(atPath: "/usr/bin/xcrun") else { return nil }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        proc.arguments = ["--sdk", "macosx", "--show-sdk-path"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do { try proc.run() } catch { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else { return nil }
        let s = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return !s.isEmpty && fm.fileExists(atPath: s + "/usr/include") ? s : nil
    }
}

// MARK: Output

/// The result of preprocessing: tokens ready for the parser, plus warnings.
public struct PreprocessedSource: Sendable {
    public struct Token: Sendable, Hashable {
        public enum Kind: String, Sendable, Hashable { case identifier, number, string, character, punctuator, other }
        public var kind: Kind
        public var text: String
        /// Presumed file name (nil for the unnamed main source).
        public var file: String?
        public var line: Int
        public var column: Int
    }
    public var tokens: [Token]
    public var warnings: [String]
    /// Files that were read, in first-inclusion order.
    public var includedFiles: [String]
    /// The tokens separated by single spaces.
    public var text: String { tokens.map(\.text).joined(separator: " ") }
}

public enum Preprocessor {
    /// Preprocess C source.
    public static func run(_ source: String, options: PreprocessorOptions = PreprocessorOptions()) throws(CParseError) -> PreprocessedSource {
        let r = PPRun(options: options)
        let toks = try r.run(source)
        let kinds: [PPToken.Kind: PreprocessedSource.Token.Kind] = [
            .ident: .identifier, .number: .number, .string: .string, .char: .character, .punct: .punctuator, .other: .other,
        ]
        return PreprocessedSource(
            tokens: toks.map { .init(kind: kinds[$0.kind] ?? .other, text: $0.text, file: r.fileNames[Int($0.file)],
                                     line: Int($0.line), column: Int($0.column)) },
            warnings: r.warnings, includedFiles: r.includedFiles)
    }

    /// Preprocess and convert to parser tokens (internal: CParser's input).
    static func parserTokens(_ source: String, options: PreprocessorOptions) throws(CParseError) -> (tokens: [CToken], warnings: [String]) {
        let r = PPRun(options: options)
        let toks = try r.run(source)
        return (parserTokens(toks, run: r), r.warnings)
    }

    /// Convert preprocessed tokens of run `r` to parser tokens (end token appended).
    static func parserTokens(_ toks: [PPToken], run r: PPRun) -> [CToken] {
        var out: [CToken] = []
        out.reserveCapacity(toks.count + 1)
        for t in toks {
            let file = r.fileNames[Int(t.file)]
            let line = Int(t.line), col = Int(t.column)
            switch t.kind {
            case .ident: out.append(CToken(kind: .ident, text: t.text, line: line, column: col, file: file))
            case .number:
                out.append(CToken(kind: .number, text: t.text, value: CLexer.parseInteger(t.text) ?? 0, line: line, column: col, file: file))
            case .string:
                out.append(CToken(kind: .string, text: PPLexer.literalBody(t.text).text, line: line, column: col, file: file))
            case .char:
                out.append(CToken(kind: .char, text: PPLexer.literalBody(t.text).text, value: PPLexer.charValue(t.text), line: line, column: col, file: file))
            case .punct, .other: out.append(CToken(kind: .punct, text: t.text, line: line, column: col, file: file))
            case .placemarker: break
            }
        }
        let last = toks.last
        out.append(CToken(kind: .end, text: "", line: Int(last?.line ?? 1), column: Int(last?.column ?? 1) + (last?.text.count ?? 0),
                          file: last.flatMap { r.fileNames[Int($0.file)] }))
        return out
    }
}

// MARK: Tokens and lexer

struct PPToken {
    enum Kind: UInt8 { case ident, number, string, char, punct, other, placemarker }
    var kind: Kind
    var text: String
    var file: Int32
    var line: Int32
    var column: Int32
    /// Preceded by whitespace.
    var space = false
    /// First token on its (logical) line; only file tokens can start a directive.
    var bol = false
    /// Macros that must not expand this token (C's "painted blue" rule).
    var hide: Set<String> = []

    func isPunct(_ s: String) -> Bool { kind == .punct && text == s }
}

enum PPLexer {
    static let threeCharPuncts: Set<String> = ["...", "<<=", ">>="]
    static let twoCharPuncts: Set<String> = ["->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "*=", "/=", "%=",
                                             "+=", "-=", "&=", "^=", "|=", "##"]
    static let singlePuncts = Set("[](){}.&*+-~!/%<>^|?:;=,#@".unicodeScalars)

    static func isIdentStart(_ c: Unicode.Scalar) -> Bool {
        (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || c == "_" || c == "$" || c.value > 0x7F
    }
    static func isIdentChar(_ c: Unicode.Scalar) -> Bool { isIdentStart(c) || (c >= "0" && c <= "9") }
    static func isDigit(_ c: Unicode.Scalar?) -> Bool { c.map { $0 >= "0" && $0 <= "9" } ?? false }

    /// Tokenize one file. Line splices are removed first (positions keep the physical lines),
    /// comments become whitespace and unterminated quotes are lexed leniently (they only matter
    /// if the parser reaches them).
    static func tokenize(_ source: String, file: Int32, fileName: String?) throws(CParseError) -> [PPToken] {
        let src = Array(source.unicodeScalars)
        var chars: [Unicode.Scalar] = []
        var lines: [Int32] = []
        var cols: [Int32] = []
        chars.reserveCapacity(src.count)
        lines.reserveCapacity(src.count)
        cols.reserveCapacity(src.count)
        var line: Int32 = 1, col: Int32 = 1
        var i = 0
        while i < src.count {
            let c = src[i]
            if c == "\\" {
                var j = i + 1
                while j < src.count, src[j] == " " || src[j] == "\t" { j += 1 }
                if j < src.count, src[j] == "\n" { i = j + 1; line += 1; col = 1; continue }
                if j + 1 < src.count, src[j] == "\r", src[j + 1] == "\n" { i = j + 2; line += 1; col = 1; continue }
            }
            if c == "\r" {
                if i + 1 < src.count, src[i + 1] == "\n" { i += 1; continue }
                chars.append("\n"); lines.append(line); cols.append(col)
                line += 1; col = 1; i += 1
                continue
            }
            chars.append(c); lines.append(line); cols.append(col)
            if c == "\n" { line += 1; col = 1 } else { col += 1 }
            i += 1
        }
        let n = chars.count
        var out: [PPToken] = []
        out.reserveCapacity(n / 4)
        var bol = true, space = false
        var k = 0
        @inline(__always) func at(_ o: Int) -> Unicode.Scalar? { k + o < n ? chars[k + o] : nil }
        func text(_ a: Int, _ b: Int) -> String { String(String.UnicodeScalarView(chars[a..<b])) }
        func emit(_ kind: PPToken.Kind, _ a: Int, _ b: Int) {
            out.append(PPToken(kind: kind, text: text(a, b), file: file, line: lines[a], column: cols[a], space: space, bol: bol))
            space = false
            bol = false
        }
        /// Index after a quoted literal starting at `q` (the quote), or nil when unterminated.
        func literalEnd(_ q: Int) -> Int? {
            let quote = chars[q]
            var j = q + 1
            while j < n {
                let d = chars[j]
                if d == "\n" { return nil }
                if d == "\\" { j += 2; continue }
                if d == quote { return j + 1 }
                j += 1
            }
            return nil
        }
        while k < n {
            let c = chars[k]
            if c == "\n" { bol = true; space = false; k += 1; continue }
            if c == " " || c == "\t" || c == "\u{0B}" || c == "\u{0C}" { space = true; k += 1; continue }
            if c == "/", at(1) == "/" {
                while k < n, chars[k] != "\n" { k += 1 }
                space = true
                continue
            }
            if c == "/", at(1) == "*" {
                let start = k
                k += 2
                while k < n, !(chars[k] == "*" && at(1) == "/") { k += 1 }
                guard k < n else {
                    throw CParseError(line: Int(lines[start]), column: Int(cols[start]), message: "unterminated comment", file: fileName)
                }
                k += 2
                space = true
                continue
            }
            let start = k
            if isIdentStart(c) {
                while k < n, isIdentChar(chars[k]) { k += 1 }
                // Encoding prefixes: L"…", u8"…", u'…', U"…".
                if k < n, chars[k] == "\"" || chars[k] == "'" {
                    let p = text(start, k)
                    if p == "L" || p == "u" || p == "U" || p == "u8", let end = literalEnd(k) {
                        emit(chars[k] == "'" ? .char : .string, start, end)
                        k = end
                        continue
                    }
                }
                emit(.ident, start, k)
                continue
            }
            if isDigit(c) || (c == "." && isDigit(at(1))) {
                k += 1
                while k < n {
                    let d = chars[k]
                    if (d == "+" || d == "-"), "eEpP".unicodeScalars.contains(chars[k - 1]) { k += 1; continue }
                    if isIdentChar(d) || d == "." { k += 1; continue }
                    break
                }
                emit(.number, start, k)
                continue
            }
            if c == "\"" || c == "'" {
                if let end = literalEnd(k) {
                    emit(c == "'" ? .char : .string, start, end)
                    k = end
                } else {
                    emit(.other, start, k + 1)
                    k += 1
                }
                continue
            }
            if k + 3 <= n, threeCharPuncts.contains(text(k, k + 3)) { emit(.punct, k, k + 3); k += 3; continue }
            if k + 2 <= n, twoCharPuncts.contains(text(k, k + 2)) { emit(.punct, k, k + 2); k += 2; continue }
            emit(singlePuncts.contains(c) ? .punct : .other, k, k + 1)
            k += 1
        }
        return out
    }

    /// Prefix and unescaped contents of a string or character literal token.
    static func literalBody(_ token: String) -> (prefix: String, text: String) {
        let scalars = Array(token.unicodeScalars)
        guard let q = scalars.firstIndex(where: { $0 == "\"" || $0 == "'" }), scalars.count >= q + 2 else { return ("", token) }
        let prefix = String(String.UnicodeScalarView(scalars[..<q]))
        let body = Array(scalars[(q + 1)..<(scalars.count - 1)])
        var s = String.UnicodeScalarView()
        var i = 0
        while i < body.count {
            let c = body[i]
            guard c == "\\", i + 1 < body.count else { s.append(c); i += 1; continue }
            let e = body[i + 1]
            i += 2
            switch e {
            case "n": s.append("\n")
            case "t": s.append("\t")
            case "r": s.append("\r")
            case "a": s.append("\u{07}")
            case "b": s.append("\u{08}")
            case "f": s.append("\u{0C}")
            case "v": s.append("\u{0B}")
            case "e": s.append("\u{1B}")
            case "x":
                var v: UInt32 = 0
                while i < body.count, let d = UInt32(String(body[i]), radix: 16) {
                    v = v &* 16 &+ d
                    i += 1
                }
                s.append(Unicode.Scalar(v & 0x10FFFF) ?? "?")
            case "0"..."7":
                var v = UInt32(String(e), radix: 8)!
                var digits = 1
                while digits < 3, i < body.count, let d = UInt32(String(body[i]), radix: 8) { v = v * 8 + d; i += 1; digits += 1 }
                s.append(Unicode.Scalar(v) ?? "?")
            default: s.append(e)
            }
        }
        return (prefix, String(s))
    }

    /// Value of a character constant: multi-character constants pack bytes big-endian
    /// (`'abcd'` == 0x61626364), as clang does on Darwin.
    static func charValue(_ token: String) -> Int64 {
        let (prefix, body) = literalBody(token)
        let scalars = Array(body.unicodeScalars)
        guard let first = scalars.first else { return 0 }
        if !prefix.isEmpty || scalars.count == 1 {
            if prefix.isEmpty { return Int64(Int8(truncatingIfNeeded: first.value)) }  // plain char is signed
            return Int64(first.value)
        }
        var v: Int64 = 0
        for c in scalars { v = (v << 8) | Int64(c.value & 0xFF) }
        return Int64(Int32(truncatingIfNeeded: v))
    }
}

// MARK: The run

struct PPMacro {
    var name: String
    /// nil for object-like macros.
    var params: [String]?
    /// The last parameter takes the variable arguments (`...` is named `__VA_ARGS__`).
    var variadic: Bool
    var body: [PPToken]
}

final class PPRun {
    let options: PreprocessorOptions
    var macros: [String: PPMacro] = [:]
    var fileNames: [String?] = []
    var includedFiles: [String] = []
    var warnings: [String] = []

    struct Cond {
        var active: Bool
        var taken: Bool
        var sawElse: Bool
        var parentActive: Bool
        var line: Int32
        var column: Int32
        var guardName: String?
    }
    struct FileCtx {
        var tokens: [PPToken]
        var pos = 0
        var key: String?
        var dir: String?
        var searchIndex: Int
        var lineDelta: Int32 = 0
        var presumedFile: Int32
        var conds: [Cond] = []
    }
    var stack: [FileCtx] = []
    /// Tokens to read before the current file (macro expansions to rescan), last = next.
    var pending: [PPToken] = []
    var inIf = false
    var onceFiles: Set<String> = []
    var guards: [String: String] = [:]
    var lexCache: [String: [PPToken]] = [:]
    var fileIndexByKey: [String: Int32] = [:]
    var pushedMacros: [String: [PPMacro?]] = [:]
    var counter = 0

    enum SearchEntry { case dir(String), framework(String), builtin }
    lazy var searchList: [SearchEntry] = {
        var list: [SearchEntry] = options.includePaths.map { .dir($0) } + options.systemIncludePaths.map { .dir($0) }
        var fws: [SearchEntry] = options.frameworkPaths.map { .framework($0) }
        if options.useSDK || options.sdkPath != nil, let sdk = options.sdkPath ?? DarwinSDK.path() {
            list.append(.dir(sdk + "/usr/include"))
            fws.append(.framework(sdk + "/System/Library/Frameworks"))
        }
        list += fws
        if options.builtinHeaders { list.append(.builtin) }
        return list
    }()

    init(options: PreprocessorOptions) { self.options = options }

    func error(_ t: PPToken, _ message: String) -> CParseError {
        CParseError(line: Int(t.line), column: Int(t.column), message: message, file: fileNames[Int(t.file)])
    }
    func location(_ t: PPToken) -> String {
        (fileNames[Int(t.file)].map { "\($0):" } ?? "") + "\(t.line):\(t.column)"
    }

    func fileIndex(named name: String?) -> Int32 {
        fileNames.append(name)
        return Int32(fileNames.count - 1)
    }

    func fileIndex(forKey key: String, display: String) -> Int32 {
        if let i = fileIndexByKey[key] { return i }
        let i = fileIndex(named: display)
        fileIndexByKey[key] = i
        return i
    }

    // MARK: Driver

    func run(_ source: String) throws(CParseError) -> [PPToken] {
        // Predefined macros, -D and -U, as a <built-in> file processed first.
        var preamble = options.predefineTarget ? PPPredefined.text(for: options.target) : ""
        if options.language.contains(.objectiveC) { preamble += "#define __OBJC__ 1\n#define __OBJC2__ 1\n" }
        if options.language.contains(.cplusplus) { preamble += "#define __cplusplus 201703L\n" }
        for d in options.defines {
            let (lhs, value) = d.firstIndex(of: "=").map { (String(d[..<$0]), String(d[d.index(after: $0)...])) } ?? (d, "1")
            preamble += "#define \(lhs) \(value)\n"
        }
        for u in options.undefines { preamble += "#undef \(u)\n" }
        let builtinIndex = fileIndex(named: "<built-in>")
        stack.append(FileCtx(tokens: try PPLexer.tokenize(preamble, file: builtinIndex, fileName: "<built-in>"),
                             key: nil, dir: nil, searchIndex: -1, presumedFile: builtinIndex))
        var discard: [PPToken] = []
        try expandLoop(into: &discard, isolated: false)

        let mainIndex = fileIndex(named: options.fileName)
        stack.append(FileCtx(tokens: try PPLexer.tokenize(source, file: mainIndex, fileName: options.fileName),
                             key: nil, dir: options.currentDirectory, searchIndex: -1, presumedFile: mainIndex))
        var out: [PPToken] = []
        try expandLoop(into: &out, isolated: false)
        return out
    }

    var active: Bool { stack.last?.conds.last?.active ?? true }

    /// Next token to expand: pending rescans first, then the current file (directives are
    /// handled here, inactive regions skipped, files popped at their end).
    func next(_ isolated: Bool) throws(CParseError) -> PPToken? {
        if let t = pending.popLast() { return t }
        if isolated { return nil }
        while !stack.isEmpty {
            let top = stack.count - 1
            if stack[top].pos >= stack[top].tokens.count {
                let ctx = stack.removeLast()
                if let c = ctx.conds.last {
                    throw CParseError(line: Int(c.line), column: Int(c.column), message: "unterminated conditional directive",
                                      file: fileNames[Int(ctx.presumedFile)])
                }
                continue
            }
            let t = stack[top].tokens[stack[top].pos]
            stack[top].pos += 1
            if t.bol, t.isPunct("#") {
                try directive(t)
                if let p = pending.popLast() { return p }  // `#pragma pack` hands the parser tokens
                continue
            }
            if !active { continue }
            var e = t
            e.line += stack[top].lineDelta
            e.file = stack[top].presumedFile
            return e
        }
        return nil
    }

    /// The rest of the current directive line (locations mapped like ordinary tokens).
    func lineTokens() -> [PPToken] {
        let top = stack.count - 1
        var out: [PPToken] = []
        while stack[top].pos < stack[top].tokens.count {
            let t = stack[top].tokens[stack[top].pos]
            if t.bol { break }
            stack[top].pos += 1
            var e = t
            e.line += stack[top].lineDelta
            e.file = stack[top].presumedFile
            out.append(e)
        }
        return out
    }

    // MARK: Expansion

    func expandLoop(into sink: inout [PPToken], isolated: Bool) throws(CParseError) {
        while let t = try next(isolated) {
            guard t.kind == .ident else {
                if t.kind != .placemarker { sink.append(t) }
                continue
            }
            // `defined` works in #if only; `__has_attribute(x)` and friends expand anywhere,
            // as with clang (headers paste them into macro names).
            if inIf || Self.conditionBuiltins.contains(t.text), let v = try conditionOperator(t, isolated) { sink.append(v); continue }
            if t.hide.contains(t.text) { sink.append(t); continue }
            if let v = dynamicMacro(t) { sink.append(v); continue }
            if t.text == "_Pragma", !inIf, try pragmaOperator(t, isolated) { continue }
            guard let m = macros[t.text] else { sink.append(t); continue }
            if m.params != nil {
                guard let lp = try next(isolated) else { sink.append(t); break }
                guard lp.isPunct("(") else {
                    pending.append(lp)
                    sink.append(t)
                    continue
                }
                let (args, rparen) = try collectArguments(m, t, isolated)
                let hs = t.hide.intersection(rparen.hide).union([m.name])
                pending.append(contentsOf: try substitute(m, args: args, hide: hs, at: t).reversed())
            } else {
                var hs = t.hide
                hs.insert(m.name)
                pending.append(contentsOf: try substitute(m, args: [], hide: hs, at: t).reversed())
            }
        }
    }

    /// Fully macro-expand a token list on its own (macro arguments, `#if` lines, `#include`).
    func expandIsolated(_ tokens: [PPToken]) throws(CParseError) -> [PPToken] {
        let saved = pending
        pending = tokens.reversed()
        defer { pending = saved }
        var out: [PPToken] = []
        try expandLoop(into: &out, isolated: true)
        return out
    }

    func collectArguments(_ m: PPMacro, _ name: PPToken, _ isolated: Bool) throws(CParseError) -> ([[PPToken]], PPToken) {
        let nparams = m.params?.count ?? 0
        var args: [[PPToken]] = [[]]
        var depth = 0
        while true {
            guard var t = try next(isolated) else {
                throw error(name, "unterminated argument list invoking macro '\(m.name)'")
            }
            if t.kind == .punct {
                if t.text == "(" { depth += 1 }
                else if t.text == ")" {
                    if depth == 0 {
                        if nparams == 0 {
                            guard args.count == 1, args[0].isEmpty else { throw error(name, "too many arguments provided to macro '\(m.name)'") }
                            return ([], t)
                        }
                        if args.count < nparams {
                            if m.variadic, args.count == nparams - 1 { args.append([]) }
                            else { throw error(name, "macro '\(m.name)' requires \(nparams) argument\(nparams == 1 ? "" : "s"), but only \(args.count) given") }
                        }
                        if args.count > nparams { throw error(name, "too many arguments provided to macro '\(m.name)'") }
                        return (args, t)
                    }
                    depth -= 1
                } else if t.text == ",", depth == 0, !(m.variadic && args.count == nparams) {
                    args.append([])
                    continue
                }
            }
            t.bol = false
            args[args.count - 1].append(t)
        }
    }

    func substitute(_ m: PPMacro, args: [[PPToken]], hide: Set<String>, at site: PPToken) throws(CParseError) -> [PPToken] {
        let params = m.params ?? []
        var body = m.body
        if m.variadic, body.contains(where: { $0.kind == .ident && $0.text == "__VA_OPT__" }) {
            body = applyVaOpt(body, vaEmpty: args.last?.isEmpty ?? true, site: site)
        }
        func paramIndex(_ t: PPToken) -> Int? { t.kind == .ident && !params.isEmpty ? params.firstIndex(of: t.text) : nil }
        var expanded: [Int: [PPToken]] = [:]
        var r: [PPToken] = []
        var i = 0
        let placemarker = PPToken(kind: .placemarker, text: "", file: site.file, line: site.line, column: site.column)
        while i < body.count {
            let t = body[i]
            if m.params != nil, t.isPunct("#"), i + 1 < body.count, let p = paramIndex(body[i + 1]) {
                var s = stringize(args[p], site)
                s.space = t.space
                r.append(s)
                i += 2
                continue
            }
            if t.isPunct("##"), !r.isEmpty, i + 1 < body.count {
                i += 1
                let rt = body[i]
                var rhs: [PPToken]
                var isVaArgs = false
                if let p = paramIndex(rt) {
                    rhs = args[p]
                    isVaArgs = m.variadic && p == params.count - 1
                } else if m.params != nil, rt.isPunct("#"), i + 1 < body.count, let p = paramIndex(body[i + 1]) {
                    rhs = [stringize(args[p], site)]
                    i += 1
                } else {
                    rhs = [rt]
                }
                i += 1
                // GNU `, ## __VA_ARGS__`: drop the comma when there are no variable arguments.
                if isVaArgs, let last = r.last, last.isPunct(",") {
                    if rhs.isEmpty { r.removeLast() } else { r.append(contentsOf: rhs) }
                    continue
                }
                if rhs.isEmpty { continue }
                let lhs = r.removeLast()
                if lhs.kind == .placemarker { r.append(contentsOf: rhs); continue }
                r.append(contentsOf: paste(lhs, rhs[0], site))
                r.append(contentsOf: rhs.dropFirst())
                continue
            }
            if let p = paramIndex(t) {
                if i + 1 < body.count, body[i + 1].isPunct("##") {
                    if args[p].isEmpty { r.append(placemarker) } else {
                        var a = args[p]
                        a[0].space = t.space
                        r.append(contentsOf: a)
                    }
                } else {
                    let e: [PPToken]
                    if let cached = expanded[p] { e = cached } else {
                        e = try expandIsolated(args[p])
                        expanded[p] = e
                    }
                    if !e.isEmpty {
                        var e2 = e
                        e2[0].space = t.space
                        r.append(contentsOf: e2)
                    }
                }
                i += 1
                continue
            }
            r.append(t)
            i += 1
        }
        var out: [PPToken] = []
        out.reserveCapacity(r.count)
        for var t in r where t.kind != .placemarker {
            t.file = site.file
            t.line = site.line
            t.column = site.column
            t.bol = false
            t.hide.formUnion(hide)
            out.append(t)
        }
        if !out.isEmpty { out[0].space = site.space }
        return out
    }

    /// Splice or drop `__VA_OPT__(…)` regions.
    func applyVaOpt(_ body: [PPToken], vaEmpty: Bool, site: PPToken) -> [PPToken] {
        var out: [PPToken] = []
        var i = 0
        while i < body.count {
            let t = body[i]
            if t.kind == .ident, t.text == "__VA_OPT__", i + 1 < body.count, body[i + 1].isPunct("(") {
                var depth = 0
                var j = i + 1
                var inner: [PPToken] = []
                while j < body.count {
                    if body[j].isPunct("(") { depth += 1; if depth == 1 { j += 1; continue } }
                    if body[j].isPunct(")") { depth -= 1; if depth == 0 { break } }
                    inner.append(body[j])
                    j += 1
                }
                if vaEmpty {
                    out.append(PPToken(kind: .placemarker, text: "", file: site.file, line: site.line, column: site.column))
                } else {
                    if !inner.isEmpty { inner[0].space = t.space }
                    out.append(contentsOf: inner)
                }
                i = j + 1
                continue
            }
            out.append(t)
            i += 1
        }
        return out
    }

    func stringize(_ arg: [PPToken], _ site: PPToken) -> PPToken {
        var s = "\""
        for (k, t) in arg.enumerated() {
            if k > 0, t.space { s += " " }
            if t.kind == .string || t.kind == .char {
                for c in t.text.unicodeScalars {
                    if c == "\"" || c == "\\" { s += "\\" }
                    s.unicodeScalars.append(c)
                }
            } else {
                s += t.text
            }
        }
        s += "\""
        return PPToken(kind: .string, text: s, file: site.file, line: site.line, column: site.column)
    }

    func paste(_ lhs: PPToken, _ rhs: PPToken, _ site: PPToken) -> [PPToken] {
        let joined = lhs.text + rhs.text
        if let toks = try? PPLexer.tokenize(joined, file: site.file, fileName: nil), toks.count == 1 {
            var t = lhs
            t.kind = toks[0].kind
            t.text = toks[0].text
            t.hide = lhs.hide.intersection(rhs.hide)
            return [t]
        }
        warnings.append("\(location(site)): pasting formed '\(joined)', an invalid preprocessing token")
        return [lhs, rhs]
    }

    func number(_ v: Int64, like t: PPToken) -> PPToken {
        var n = t
        n.kind = .number
        n.text = String(v)
        n.hide = []
        return n
    }

    /// `__LINE__`, `__FILE__`, `__COUNTER__`, `__INCLUDE_LEVEL__`, `__BASE_FILE__`.
    func dynamicMacro(_ t: PPToken) -> PPToken? {
        switch t.text {
        case "__LINE__": return number(Int64(t.line), like: t)
        case "__COUNTER__": counter += 1; return number(Int64(counter - 1), like: t)
        case "__INCLUDE_LEVEL__": return number(Int64(max(0, stack.count - 1)), like: t)
        case "__FILE__", "__BASE_FILE__":
            var s = t
            s.kind = .string
            let name = t.text == "__FILE__" ? (fileNames[Int(t.file)] ?? "<input>") : (options.fileName ?? "<input>")
            s.text = "\"" + name.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
            return s
        default: return nil
        }
    }
    static let dynamicMacroNames: Set<String> = ["__LINE__", "__FILE__", "__COUNTER__", "__INCLUDE_LEVEL__", "__BASE_FILE__"]
    static let conditionBuiltins: Set<String> = [
        "__has_include", "__has_include_next", "__has_feature", "__has_extension", "__has_attribute", "__has_c_attribute",
        "__has_cpp_attribute", "__has_declspec_attribute", "__has_builtin", "__has_warning", "__is_target_arch", "__is_target_os",
        "__is_target_vendor", "__is_target_environment", "__is_target_variant_os", "__is_target_variant_environment",
        "__building_module", "__is_identifier", "__has_constexpr_builtin",
    ]

    func isDefined(_ name: String) -> Bool {
        macros[name] != nil || Self.dynamicMacroNames.contains(name) || Self.conditionBuiltins.contains(name) || name == "_Pragma"
    }

    // MARK: Conditions

    /// `defined`, `__has_include`, `__has_feature`, … inside `#if`; nil for other identifiers.
    func conditionOperator(_ t: PPToken, _ isolated: Bool) throws(CParseError) -> PPToken? {
        if t.text == "defined" {
            guard var n = try next(isolated) else { throw error(t, "macro name missing after 'defined'") }
            let paren = n.isPunct("(")
            if paren {
                guard let m = try next(isolated) else { throw error(t, "macro name missing after 'defined('") }
                n = m
            }
            guard n.kind == .ident else { throw error(n, "macro name must be an identifier") }
            if paren {
                guard let close = try next(isolated), close.isPunct(")") else { throw error(n, "missing ')' after 'defined'") }
            }
            return number(isDefined(n.text) ? 1 : 0, like: t)
        }
        guard Self.conditionBuiltins.contains(t.text) else { return nil }
        let lp = try next(isolated)
        guard let lp, lp.isPunct("(") else {
            if inIf { throw error(t, "missing '(' after '\(t.text)'") }
            if let lp { pending.append(lp) }
            return nil
        }
        var inner: [PPToken] = []
        var depth = 0
        while true {
            guard let x = try next(isolated) else { throw error(t, "missing ')' after '\(t.text)'") }
            if x.isPunct("(") { depth += 1 }
            if x.isPunct(")") { if depth == 0 { break }; depth -= 1 }
            inner.append(x)
        }
        let word = inner.filter { $0.kind == .ident }.map(\.text).last.map(Self.stripUnderscores) ?? ""
        let v: Bool
        switch t.text {
        case "__has_include", "__has_include_next":
            var header = Self.headerName(inner)
            if header == nil { header = Self.headerName(try expandIsolated(inner)) }
            guard let (name, angled) = header else { throw error(t, "expected \"FILENAME\" or <FILENAME> in '\(t.text)'") }
            v = resolve(name, angled: angled, next: t.text == "__has_include_next") != nil
        case "__has_feature", "__has_extension": v = PPPredefined.hasFeature(word)
        case "__has_attribute": v = !word.isEmpty
        case "__has_builtin":
            var b = Substring(word)
            while b.hasPrefix("_") { b = b.dropFirst() }
            v = b.hasPrefix("builtin_") || b.hasPrefix("is_target_") || b == "has_builtin" || b.hasPrefix("sync_")
                || b.hasPrefix("atomic_") || b.hasPrefix("c11_atomic")
        case "__is_target_arch": v = PPPredefined.isTargetArch(word, options.target)
        case "__is_target_os": v = ["macos", "macosx", "osx", "darwin"].contains(word.lowercased())
        case "__is_target_vendor": v = word == "apple"
        case "__is_identifier": v = true
        default: v = false
        }
        return number(v ? 1 : 0, like: t)
    }

    static func stripUnderscores(_ s: String) -> String {
        guard s.count > 4, s.hasPrefix("__"), s.hasSuffix("__") else { return s }
        return String(s.dropFirst(2).dropLast(2))
    }

    func evaluate(_ line: [PPToken], at hash: PPToken) throws(CParseError) -> Bool {
        inIf = true
        defer { inIf = false }
        let toks = try expandIsolated(line)
        guard !toks.isEmpty else { throw error(hash, "expected value in expression") }
        var e = PPExpression(tokens: toks, run: self)
        let v = try e.parse(at: hash)
        return v.v != 0
    }

    // MARK: Directives

    func directive(_ hash: PPToken) throws(CParseError) {
        var hashTok = hash
        hashTok.line += stack[stack.count - 1].lineDelta
        hashTok.file = stack[stack.count - 1].presumedFile
        let atFileStart = stack[stack.count - 1].pos == 1
        let toks = lineTokens()
        guard let first = toks.first else { return }  // null directive
        let rest = Array(toks.dropFirst())
        let top = stack.count - 1
        switch first.text {
        case "if", "ifdef", "ifndef":
            let parentActive = active
            var value = false
            var guardName: String?
            if parentActive {
                if first.text == "if" {
                    value = try evaluate(rest, at: first)
                    if atFileStart, stack[top].conds.isEmpty { guardName = Self.notDefinedName(rest) }
                } else {
                    guard let n = rest.first, n.kind == .ident else { throw error(first, "macro name missing after '#\(first.text)'") }
                    value = isDefined(n.text) == (first.text == "ifdef")
                    if first.text == "ifndef", atFileStart, stack[top].conds.isEmpty { guardName = n.text }
                }
            }
            stack[top].conds.append(Cond(active: parentActive && value, taken: !parentActive || value, sawElse: false,
                                         parentActive: parentActive, line: first.line, column: first.column, guardName: guardName))
            return
        case "elif", "elifdef", "elifndef":
            guard var c = stack[top].conds.popLast() else { throw error(first, "#\(first.text) without #if") }
            guard !c.sawElse else { throw error(first, "#\(first.text) after #else") }
            if c.taken {
                c.active = false
            } else {
                let v: Bool
                if first.text == "elif" { v = try evaluate(rest, at: first) } else {
                    guard let n = rest.first, n.kind == .ident else { throw error(first, "macro name missing after '#\(first.text)'") }
                    v = isDefined(n.text) == (first.text == "elifdef")
                }
                c.active = v
                c.taken = v
            }
            c.guardName = nil
            stack[top].conds.append(c)
            return
        case "else":
            guard var c = stack[top].conds.popLast() else { throw error(first, "#else without #if") }
            guard !c.sawElse else { throw error(first, "#else after #else") }
            c.active = c.parentActive && !c.taken
            c.taken = true
            c.sawElse = true
            c.guardName = nil
            stack[top].conds.append(c)
            return
        case "endif":
            guard let c = stack[top].conds.popLast() else { throw error(first, "#endif without #if") }
            if let g = c.guardName, let key = stack[top].key, stack[top].pos >= stack[top].tokens.count {
                guards[key] = g
            }
            return
        default: break
        }
        guard active else { return }
        if first.kind == .number {
            try lineDirective(toks, hash: hashTok)
            return
        }
        switch first.text {
        case "define": try define(rest, at: first)
        case "undef":
            guard let n = rest.first, n.kind == .ident else { throw error(first, "macro name missing after '#undef'") }
            macros.removeValue(forKey: n.text)
        case "include", "include_next", "import": try include(rest, at: first, kind: first.text)
        case "error":
            throw error(first, "#error" + (rest.isEmpty ? "" : " " + Self.spell(rest)))
        case "warning":
            warnings.append("\(location(first)): #warning" + (rest.isEmpty ? "" : " " + Self.spell(rest)))
        case "line": try lineDirective(rest, hash: hashTok)
        case "pragma": try pragma(rest, at: first)
        case "ident", "sccs", "assert", "unassert", "include_macros": break
        default:
            throw error(first, "invalid preprocessing directive '#\(first.text)'")
        }
    }

    /// `X` for `!defined(X)` / `!defined X` (an include guard written with #if).
    static func notDefinedName(_ t: [PPToken]) -> String? {
        let s = t.map(\.text)
        if s.count == 3, s[0] == "!", s[1] == "defined", t[2].kind == .ident { return s[2] }
        if s.count == 5, s[0] == "!", s[1] == "defined", s[2] == "(", s[4] == ")", t[3].kind == .ident { return s[3] }
        return nil
    }

    static func spell(_ toks: [PPToken]) -> String {
        var s = ""
        for (i, t) in toks.enumerated() {
            if i > 0, t.space { s += " " }
            s += t.text
        }
        return s
    }

    func define(_ toks: [PPToken], at directive: PPToken) throws(CParseError) {
        guard let nameTok = toks.first, nameTok.kind == .ident else { throw error(directive, "macro name missing after '#define'") }
        let name = nameTok.text
        if name == "defined" { throw error(nameTok, "'defined' cannot be used as a macro name") }
        var i = 1
        var params: [String]?
        var variadic = false
        if i < toks.count, toks[i].isPunct("("), !toks[i].space {
            var ps: [String] = []
            i += 1
            if i < toks.count, toks[i].isPunct(")") { i += 1 } else {
                while true {
                    guard i < toks.count else { throw error(nameTok, "missing ')' in macro parameter list") }
                    let p = toks[i]
                    if p.isPunct("...") {
                        ps.append("__VA_ARGS__")
                        variadic = true
                        i += 1
                    } else if p.kind == .ident {
                        ps.append(p.text)
                        i += 1
                        if i < toks.count, toks[i].isPunct("...") { variadic = true; i += 1 }  // GNU named variadic
                    } else {
                        throw error(p, "invalid token in macro parameter list")
                    }
                    guard i < toks.count else { throw error(nameTok, "missing ')' in macro parameter list") }
                    if toks[i].isPunct(")") { i += 1; break }
                    guard toks[i].isPunct(","), !variadic else { throw error(toks[i], "expected ',' or ')' in macro parameter list") }
                    i += 1
                }
            }
            params = ps
        }
        var body = Array(toks[i...])
        if !body.isEmpty { body[0].space = false }
        if let first = body.first, first.isPunct("##") { throw error(first, "'##' cannot appear at either end of a macro expansion") }
        if let last = body.last, last.isPunct("##") { throw error(last, "'##' cannot appear at either end of a macro expansion") }
        macros[name] = PPMacro(name: name, params: params, variadic: variadic, body: body)
    }

    func lineDirective(_ toks: [PPToken], hash: PPToken) throws(CParseError) {
        let expanded = try expandIsolated(toks)
        guard let n = expanded.first, n.kind == .number, let value = Int32(n.text) else {
            throw error(toks.first ?? hash, "#line directive requires a positive integer argument")
        }
        let top = stack.count - 1
        // Physical line of the directive's last line; the next line gets `value`.
        let lastPhysical = (toks.last?.line ?? hash.line) - stack[top].lineDelta
        stack[top].lineDelta = value - (lastPhysical + 1)
        if expanded.count > 1, expanded[1].kind == .string {
            stack[top].presumedFile = fileIndex(named: PPLexer.literalBody(expanded[1].text).text)
        }
    }

    func pragma(_ toks: [PPToken], at directive: PPToken) throws(CParseError) {
        guard let f = toks.first else { return }
        switch f.text {
        case "once":
            if let key = stack.last?.key { onceFiles.insert(key) }
        case "pack":
            // The parser applies packing; hand it the arguments as `__see_pragma_pack ( … )`.
            var out = [PPToken(kind: .ident, text: "__see_pragma_pack", file: directive.file, line: directive.line,
                               column: directive.column, space: true)]
            out.append(contentsOf: toks.dropFirst().map { var t = $0; t.bol = false; return t })
            pending.append(contentsOf: out.reversed())
        case "push_macro", "pop_macro":
            guard let s = toks.first(where: { $0.kind == .string }) else { return }
            let name = PPLexer.literalBody(s.text).text
            if f.text == "push_macro" {
                pushedMacros[name, default: []].append(macros[name])
            } else if let saved = pushedMacros[name]?.popLast() {
                macros[name] = saved
            }
        case "GCC":
            if toks.count > 1, toks[1].text == "error" {
                throw error(f, "#pragma GCC error" + (toks.count > 2 ? " " + Self.spell(Array(toks.dropFirst(2))) : ""))
            }
            if toks.count > 1, toks[1].text == "warning" {
                warnings.append("\(location(f)): #pragma GCC warning " + Self.spell(Array(toks.dropFirst(2))))
            }
        default:
            break  // clang/GCC/mark/diagnostic/… pragmas are ignored
        }
    }

    /// `_Pragma("…")`: run the pragma and drop the operator; false if malformed (kept as text).
    func pragmaOperator(_ t: PPToken, _ isolated: Bool) throws(CParseError) -> Bool {
        guard let lp = try next(isolated) else { return false }
        guard lp.isPunct("(") else { pending.append(lp); return false }
        guard let s = try next(isolated), s.kind == .string, let rp = try next(isolated), rp.isPunct(")") else {
            throw error(t, "_Pragma takes a parenthesized string literal")
        }
        let text = PPLexer.literalBody(s.text).text
        let toks = try PPLexer.tokenize(text, file: t.file, fileName: fileNames[Int(t.file)]).map {
            var x = $0
            x.line = t.line
            x.column = t.column
            x.bol = false
            return x
        }
        try pragma(toks, at: t)
        return true
    }

    // MARK: Includes

    static func headerName(_ toks: [PPToken]) -> (String, Bool)? {
        guard let first = toks.first else { return nil }
        if first.kind == .string, toks.count == 1 {
            let (prefix, body) = PPLexer.literalBody(first.text)
            return prefix.isEmpty ? (body, false) : nil
        }
        guard first.isPunct("<") else { return nil }
        var s = ""
        for t in toks.dropFirst() {
            if t.isPunct(">") { return (s, true) }
            if t.space, !s.isEmpty { s += " " }
            s += t.text
        }
        return nil
    }

    struct Resolved {
        var key: String
        var display: String
        var dir: String?
        var searchIndex: Int
        var builtinText: String?
    }

    func resolve(_ name: String, angled: Bool, next: Bool) -> Resolved? {
        let fm = FileManager.default
        func isFile(_ p: String) -> Bool {
            var dir: ObjCBool = false
            return fm.fileExists(atPath: p, isDirectory: &dir) && !dir.boolValue
        }
        func found(_ path: String, _ index: Int) -> Resolved {
            let std = URL(fileURLWithPath: path).standardizedFileURL.path
            return Resolved(key: std, display: std, dir: (std as NSString).deletingLastPathComponent, searchIndex: index)
        }
        if name.hasPrefix("/") { return isFile(name) ? found(name, -1) : nil }
        var start = 0
        if next, let cur = stack.last, cur.searchIndex >= 0 { start = cur.searchIndex + 1 }
        if !angled, !next, let dir = stack.last?.dir ?? (stack.count <= 1 ? options.currentDirectory : nil) {
            let p = (dir as NSString).appendingPathComponent(name)
            if isFile(p) { return found(p, -1) }
        }
        // Sub-frameworks of an umbrella framework (CoreServices → AE, CarbonCore, …), visible
        // from headers inside it.
        if !next, let slash = name.firstIndex(of: "/"), let cur = stack.last?.key, cur.contains(".framework/") {
            let fw = String(name[..<slash]), rest = String(name[name.index(after: slash)...])
            var dirs: [String] = []
            var search = cur[...]
            while let r = search.range(of: ".framework/") {
                let root = String(cur[..<r.lowerBound]) + ".framework"
                dirs.append(root + "/Frameworks")
                let parent = (root as NSString).deletingLastPathComponent
                if parent.hasSuffix("/Frameworks") { dirs.append(parent) }
                search = cur[r.upperBound...]
            }
            for d in dirs.reversed() {
                let p = "\(d)/\(fw).framework/Headers/\(rest)"
                if isFile(p) { return found(p, -1) }
            }
        }
        let list = searchList
        var i = start
        while i < list.count {
            switch list[i] {
            case .dir(let d):
                let p = (d as NSString).appendingPathComponent(name)
                if isFile(p) { return found(p, i) }
            case .framework(let d):
                if let slash = name.firstIndex(of: "/") {
                    let fw = String(name[..<slash]), rest = String(name[name.index(after: slash)...])
                    for sub in ["Headers", "PrivateHeaders"] {
                        let p = "\(d)/\(fw).framework/\(sub)/\(rest)"
                        if isFile(p) { return found(p, i) }
                    }
                }
            case .builtin:
                if let text = PPBuiltinHeaders.files[name] {
                    return Resolved(key: "<builtin>/" + name, display: "<builtin>/" + name, dir: nil, searchIndex: i, builtinText: text)
                }
            }
            i += 1
        }
        return nil
    }

    func include(_ rest: [PPToken], at directive: PPToken, kind: String) throws(CParseError) {
        var header = Self.headerName(rest)
        if header == nil { header = Self.headerName(try expandIsolated(rest)) }
        guard let (name, angled) = header else { throw error(directive, "expected \"FILENAME\" or <FILENAME>") }
        guard let r = resolve(name, angled: angled, next: kind == "include_next") else {
            if options.missingIncludesAreErrors { throw error(directive, "'\(name)' file not found") }
            warnings.append("\(location(directive)): '\(name)' file not found; #\(kind) skipped")
            return
        }
        if onceFiles.contains(r.key) { return }
        if let g = guards[r.key], macros[g] != nil { return }
        if kind == "import" { onceFiles.insert(r.key) }
        guard stack.count < options.maxIncludeDepth else { throw error(directive, "#include nested too deeply") }
        let index = fileIndex(forKey: r.key, display: r.display)
        let tokens: [PPToken]
        if let cached = lexCache[r.key] {
            tokens = cached
        } else {
            let text: String
            if let b = r.builtinText {
                text = b
            } else {
                guard let data = FileManager.default.contents(atPath: r.key) else {
                    throw error(directive, "cannot read '\(r.key)'")
                }
                text = String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
            }
            tokens = try PPLexer.tokenize(text, file: index, fileName: r.display)
            lexCache[r.key] = tokens
            includedFiles.append(r.display)
        }
        stack.append(FileCtx(tokens: tokens, key: r.key, dir: r.dir, searchIndex: r.searchIndex, presumedFile: index))
    }
}

// MARK: #if expressions

/// Integer constant expressions in `#if`, with C's unsigned arithmetic rules and
/// short-circuit evaluation (errors in unevaluated operands are ignored).
struct PPExpression {
    struct Value { var v: Int64; var unsigned: Bool }
    let tokens: [PPToken]
    var pos = 0
    let run: PPRun

    init(tokens: [PPToken], run: PPRun) {
        self.tokens = tokens
        self.run = run
    }

    var cur: PPToken? { pos < tokens.count ? tokens[pos] : nil }
    func isPunct(_ s: String) -> Bool { cur?.isPunct(s) ?? false }

    mutating func parse(at hash: PPToken) throws(CParseError) -> Value {
        let v = try comma(true)
        if let t = cur { throw run.error(t, "token is not a valid binary operator in a preprocessor subexpression") }
        _ = hash
        return v
    }

    mutating func comma(_ live: Bool) throws(CParseError) -> Value {
        var v = try conditional(live)
        while isPunct(",") { pos += 1; v = try conditional(live) }
        return v
    }

    mutating func conditional(_ live: Bool) throws(CParseError) -> Value {
        let c = try binary(0, live)
        guard isPunct("?") else { return c }
        pos += 1
        let a = try comma(live && c.v != 0)
        guard isPunct(":") else { throw run.error(cur ?? tokens[tokens.count - 1], "expected ':' in conditional expression") }
        pos += 1
        let b = try conditional(live && c.v == 0)
        let u = a.unsigned || b.unsigned
        return Value(v: c.v != 0 ? a.v : b.v, unsigned: u)
    }

    static let levels: [[String]] = [["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!="], ["<", ">", "<=", ">="], ["<<", ">>"], ["+", "-"], ["*", "/", "%"]]

    mutating func binary(_ level: Int, _ live: Bool) throws(CParseError) -> Value {
        guard level < Self.levels.count else { return try unary(live) }
        var lhs = try binary(level + 1, live)
        while let t = cur, t.kind == .punct, Self.levels[level].contains(t.text) {
            pos += 1
            let rhsLive = live && !(t.text == "||" && lhs.v != 0) && !(t.text == "&&" && lhs.v == 0)
            let rhs = try binary(level + 1, rhsLive)
            let u = lhs.unsigned || rhs.unsigned
            let a = UInt64(bitPattern: lhs.v), b = UInt64(bitPattern: rhs.v)
            func bool(_ x: Bool) -> Value { Value(v: x ? 1 : 0, unsigned: false) }
            switch t.text {
            case "||": lhs = bool(lhs.v != 0 || rhs.v != 0)
            case "&&": lhs = bool(lhs.v != 0 && rhs.v != 0)
            case "|": lhs = Value(v: lhs.v | rhs.v, unsigned: u)
            case "^": lhs = Value(v: lhs.v ^ rhs.v, unsigned: u)
            case "&": lhs = Value(v: lhs.v & rhs.v, unsigned: u)
            case "==": lhs = bool(lhs.v == rhs.v)
            case "!=": lhs = bool(lhs.v != rhs.v)
            case "<": lhs = bool(u ? a < b : lhs.v < rhs.v)
            case ">": lhs = bool(u ? a > b : lhs.v > rhs.v)
            case "<=": lhs = bool(u ? a <= b : lhs.v <= rhs.v)
            case ">=": lhs = bool(u ? a >= b : lhs.v >= rhs.v)
            case "<<": lhs = Value(v: rhs.v >= 0 && rhs.v < 64 ? lhs.v << rhs.v : 0, unsigned: lhs.unsigned)
            case ">>":
                let s = rhs.v >= 0 && rhs.v < 64 ? rhs.v : 63
                lhs = Value(v: lhs.unsigned ? Int64(bitPattern: a >> UInt64(s)) : lhs.v >> s, unsigned: lhs.unsigned)
            case "+": lhs = Value(v: lhs.v &+ rhs.v, unsigned: u)
            case "-": lhs = Value(v: lhs.v &- rhs.v, unsigned: u)
            case "*": lhs = Value(v: lhs.v &* rhs.v, unsigned: u)
            default:  // / %
                if rhs.v == 0 {
                    if live { throw run.error(t, "division by zero in preprocessor expression") }
                    lhs = Value(v: 0, unsigned: u)
                } else if u {
                    lhs = Value(v: Int64(bitPattern: t.text == "/" ? a / b : a % b), unsigned: true)
                } else if lhs.v == .min, rhs.v == -1 {
                    lhs = Value(v: t.text == "/" ? .min : 0, unsigned: false)
                } else {
                    lhs = Value(v: t.text == "/" ? lhs.v / rhs.v : lhs.v % rhs.v, unsigned: false)
                }
            }
        }
        return lhs
    }

    mutating func unary(_ live: Bool) throws(CParseError) -> Value {
        guard let t = cur else {
            throw run.error(tokens[tokens.count - 1], "expected value in expression")
        }
        if t.kind == .punct {
            switch t.text {
            case "-": pos += 1; let v = try unary(live); return Value(v: 0 &- v.v, unsigned: v.unsigned)
            case "+": pos += 1; return try unary(live)
            case "~": pos += 1; let v = try unary(live); return Value(v: ~v.v, unsigned: v.unsigned)
            case "!": pos += 1; let v = try unary(live); return Value(v: v.v == 0 ? 1 : 0, unsigned: false)
            case "(":
                pos += 1
                let v = try comma(live)
                guard isPunct(")") else { throw run.error(cur ?? t, "expected ')' in preprocessor expression") }
                pos += 1
                return v
            default: break
            }
        }
        pos += 1
        switch t.kind {
        case .number:
            guard let v = Self.integer(t.text) else { throw run.error(t, "invalid integer constant '\(t.text)' in preprocessor expression") }
            return v
        case .char:
            return Value(v: PPLexer.charValue(t.text), unsigned: false)
        case .ident:
            if isPunct("(") {
                if live { throw run.error(t, "function-like macro '\(t.text)' is not defined") }
                var depth = 0
                while let x = cur {
                    pos += 1
                    if x.isPunct("(") { depth += 1 }
                    if x.isPunct(")") { depth -= 1; if depth == 0 { break } }
                }
            }
            return Value(v: 0, unsigned: false)  // C: remaining identifiers are 0
        default:
            throw run.error(t, "invalid token '\(t.text)' in preprocessor expression")
        }
    }

    static func integer(_ raw: String) -> Value? {
        var s = Substring(raw.replacingOccurrences(of: "'", with: ""))
        var suffix = ""
        while let l = s.last, "uUlLzZ".contains(l) { suffix.append(l); s = s.dropLast() }
        guard !s.isEmpty else { return nil }
        var v: UInt64?
        var decimal = false
        if s.hasPrefix("0x") || s.hasPrefix("0X") { v = UInt64(s.dropFirst(2), radix: 16) }
        else if s.hasPrefix("0b") || s.hasPrefix("0B") { v = UInt64(s.dropFirst(2), radix: 2) }
        else if s.count > 1, s.hasPrefix("0") { v = UInt64(s.dropFirst(), radix: 8) }
        else { v = UInt64(s); decimal = true }
        guard let v else { return nil }
        _ = decimal
        let u = suffix.lowercased().contains("u") || v > UInt64(Int64.max)
        return Value(v: Int64(bitPattern: v), unsigned: u)
    }
}

// MARK: Predefined macros

enum PPPredefined {
    static func isTargetArch(_ word: String, _ t: PreprocessorOptions.Target) -> Bool {
        switch t {
        case .arm64: ["arm64", "aarch64"].contains(word)
        case .x86_64: ["x86_64", "amd64"].contains(word)
        case .i386: ["i386", "x86"].contains(word)
        case .armv7: ["arm", "armv7", "thumb"].contains(word)
        }
    }

    static let features: Set<String> = [
        "blocks", "nullability", "nullability_on_arrays", "nullability_nullable_result", "nullability_on_classes", "tls",
        "enumerator_attributes", "c_alignas", "c_alignof", "c_atomic", "c_generic_selections", "c_static_assert",
        "c_thread_local", "c_fixed_enum", "statement_attributes_with_gnu_syntax", "attribute_overloadable",
        "gnu_asm", "gnu_asm_goto_with_outputs",
    ]

    static func hasFeature(_ name: String) -> Bool {
        features.contains(name) || name.hasPrefix("attribute_availability") || name.hasPrefix("attribute_deprecated")
            || name.hasPrefix("attribute_unavailable") || name.hasPrefix("attribute_cf_") || name.hasPrefix("attribute_ns_")
    }

    /// Darwin's predefined macros for a target, as `#define` lines.
    static func text(for t: PreprocessorOptions.Target) -> String {
        let lp64 = t.pointerSize == 8
        let long = lp64 ? "8" : "4"
        var d: [(String, String)] = [
            ("__STDC__", "1"), ("__STDC_VERSION__", "201710L"), ("__STDC_HOSTED__", "1"), ("__STDC_UTF_16__", "1"),
            ("__STDC_UTF_32__", "1"), ("__GNUC__", "4"), ("__GNUC_MINOR__", "2"), ("__GNUC_PATCHLEVEL__", "1"),
            ("__GNUC_STDC_INLINE__", "1"), ("__GXX_ABI_VERSION", "1002"), ("__VERSION__", "\"Apple LLVM 17.0.0 (See)\""),
            ("__clang__", "1"), ("__clang_major__", "17"), ("__clang_minor__", "0"), ("__clang_patchlevel__", "0"),
            ("__clang_version__", "\"17.0.0 (See)\""), ("__apple_build_version__", "17000000"),
            ("__APPLE_CC__", "6000"), ("__APPLE__", "1"), ("__MACH__", "1"), ("__DYNAMIC__", "1"), ("__PIC__", "2"),
            ("__pic__", "2"), ("__BLOCKS__", "1"), ("__CONSTANT_CFSTRINGS__", "1"), ("__NO_MATH_ERRNO__", "1"),
            ("__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__", "140000"), ("__ENVIRONMENT_OS_VERSION_MIN_REQUIRED__", "140000"),
            ("__LITTLE_ENDIAN__", "1"), ("__ORDER_LITTLE_ENDIAN__", "1234"), ("__ORDER_BIG_ENDIAN__", "4321"),
            ("__ORDER_PDP_ENDIAN__", "3412"), ("__BYTE_ORDER__", "__ORDER_LITTLE_ENDIAN__"), ("__CHAR_BIT__", "8"),
            ("__SIZEOF_SHORT__", "2"), ("__SIZEOF_INT__", "4"), ("__SIZEOF_LONG__", long), ("__SIZEOF_LONG_LONG__", "8"),
            ("__SIZEOF_POINTER__", long), ("__SIZEOF_SIZE_T__", long), ("__SIZEOF_PTRDIFF_T__", long),
            ("__SIZEOF_FLOAT__", "4"), ("__SIZEOF_DOUBLE__", "8"),
            ("__SIZEOF_LONG_DOUBLE__", t == .x86_64 ? "16" : t == .i386 ? "16" : "8"),
            ("__SIZEOF_WCHAR_T__", "4"), ("__SIZEOF_WINT_T__", "4"), ("__POINTER_WIDTH__", lp64 ? "64" : "32"),
            ("__BIGGEST_ALIGNMENT__", t == .arm64 || t == .armv7 ? "8" : "16"),
            ("__SIZE_TYPE__", lp64 ? "long unsigned int" : "long unsigned int"), ("__PTRDIFF_TYPE__", lp64 ? "long int" : "int"),
            ("__INTPTR_TYPE__", "long int"), ("__UINTPTR_TYPE__", "long unsigned int"), ("__WCHAR_TYPE__", "int"),
            ("__WINT_TYPE__", "int"), ("__INTMAX_TYPE__", lp64 ? "long int" : "long long int"),
            ("__UINTMAX_TYPE__", lp64 ? "long unsigned int" : "long long unsigned int"), ("__CHAR16_TYPE__", "unsigned short"),
            ("__CHAR32_TYPE__", "unsigned int"), ("__INT8_TYPE__", "signed char"), ("__INT16_TYPE__", "short"),
            ("__INT32_TYPE__", "int"), ("__INT64_TYPE__", "long long int"), ("__UINT8_TYPE__", "unsigned char"),
            ("__UINT16_TYPE__", "unsigned short"), ("__UINT32_TYPE__", "unsigned int"), ("__UINT64_TYPE__", "long long unsigned int"),
            ("__SCHAR_MAX__", "127"), ("__SHRT_MAX__", "32767"), ("__INT_MAX__", "2147483647"),
            ("__LONG_MAX__", lp64 ? "9223372036854775807L" : "2147483647L"), ("__LONG_LONG_MAX__", "9223372036854775807LL"),
            ("__WCHAR_MAX__", "2147483647"), ("__INT8_MAX__", "127"), ("__INT16_MAX__", "32767"), ("__INT32_MAX__", "2147483647"),
            ("__INT64_MAX__", "9223372036854775807LL"), ("__UINT8_MAX__", "255"), ("__UINT16_MAX__", "65535"),
            ("__UINT32_MAX__", "4294967295U"), ("__UINT64_MAX__", "18446744073709551615ULL"),
            ("__SIZE_MAX__", lp64 ? "18446744073709551615UL" : "4294967295UL"),
            ("__PTRDIFF_MAX__", lp64 ? "9223372036854775807L" : "2147483647"),
            ("__INTPTR_MAX__", lp64 ? "9223372036854775807L" : "2147483647L"),
            ("__UINTPTR_MAX__", lp64 ? "18446744073709551615UL" : "4294967295UL"),
            ("__INTMAX_MAX__", lp64 ? "9223372036854775807L" : "9223372036854775807LL"),
            ("__UINTMAX_MAX__", lp64 ? "18446744073709551615UL" : "18446744073709551615ULL"),
            ("__USER_LABEL_PREFIX__", "_"), ("__REGISTER_PREFIX__", ""), ("__FLT_RADIX__", "2"), ("__FLT_MANT_DIG__", "24"),
            ("__DBL_MANT_DIG__", "53"), ("__FLT_DIG__", "6"), ("__DBL_DIG__", "15"), ("__FLT_EVAL_METHOD__", "0"),
        ]
        if lp64 { d += [("__LP64__", "1"), ("_LP64", "1")] } else { d += [("__ILP32__", "1"), ("_ILP32", "1")] }
        switch t {
        case .arm64:
            d += [("__arm64__", "1"), ("__arm64", "1"), ("__aarch64__", "1"), ("__AARCH64EL__", "1"), ("__AARCH64_SIMD__", "1"),
                  ("__ARM64_ARCH_8__", "1"), ("__ARM_ARCH", "8"), ("__ARM_64BIT_STATE", "1"), ("__ARM_PCS_AAPCS64", "1"),
                  ("__ARM_NEON", "1"), ("__ARM_NEON__", "1"), ("__ARM_FP", "0xE"), ("__ARM_ACLE", "200"),
                  ("__ARM_ARCH_PROFILE", "'A'"), ("__ARM_ALIGN_MAX_STACK_PWR", "4"), ("__LDBL_MANT_DIG__", "53")]
        case .x86_64:
            d += [("__x86_64__", "1"), ("__x86_64", "1"), ("__amd64__", "1"), ("__amd64", "1"), ("__SSE__", "1"), ("__SSE2__", "1"),
                  ("__SSE3__", "1"), ("__SSSE3__", "1"), ("__SSE4_1__", "1"), ("__SSE_MATH__", "1"), ("__SSE2_MATH__", "1"),
                  ("__MMX__", "1"), ("__LDBL_MANT_DIG__", "64")]
        case .i386:
            d += [("__i386__", "1"), ("__i386", "1"), ("__SSE__", "1"), ("__SSE2__", "1"), ("__SSE3__", "1"), ("__MMX__", "1"),
                  ("__LDBL_MANT_DIG__", "64")]
        case .armv7:
            d += [("__arm__", "1"), ("__arm", "1"), ("__ARM_ARCH", "7"), ("__ARM_ARCH_7A__", "1"), ("__ARM_NEON__", "1"),
                  ("__ARM_NEON", "1"), ("__ARM_ARCH_PROFILE", "'A'"), ("__LDBL_MANT_DIG__", "53")]
        }
        return d.map { "#define \($0.0) \($0.1)\n" }.joined()
    }
}

// MARK: Builtin compiler headers

/// Stand-ins for headers that ship with the compiler rather than the SDK.
enum PPBuiltinHeaders {
    static let files: [String: String] = [
        "stdarg.h": """
        #ifndef __SEE_STDARG_H
        #define __SEE_STDARG_H
        typedef __builtin_va_list va_list;
        typedef __builtin_va_list __gnuc_va_list;
        #define va_start(ap, param) __builtin_va_start(ap, param)
        #define va_end(ap) __builtin_va_end(ap)
        #define va_arg(ap, type) __builtin_va_arg(ap, type)
        #define va_copy(dest, src) __builtin_va_copy(dest, src)
        #define __va_copy(d, s) __builtin_va_copy(d, s)
        #endif
        """,
        "stdbool.h": """
        #ifndef __STDBOOL_H
        #define __STDBOOL_H
        #define bool _Bool
        #define true 1
        #define false 0
        #define __bool_true_false_are_defined 1
        #endif
        """,
        "stdalign.h": """
        #ifndef __STDALIGN_H
        #define __STDALIGN_H
        #define alignas _Alignas
        #define alignof _Alignof
        #define __alignas_is_defined 1
        #define __alignof_is_defined 1
        #endif
        """,
        "stdnoreturn.h": """
        #ifndef __STDNORETURN_H
        #define __STDNORETURN_H
        #define noreturn _Noreturn
        #endif
        """,
        "ptrauth.h": """
        #ifndef __PTRAUTH_H
        #define __PTRAUTH_H
        typedef enum { ptrauth_key_asia = 0, ptrauth_key_asib = 1, ptrauth_key_asda = 2, ptrauth_key_asdb = 3,
          ptrauth_key_process_independent_code = 0, ptrauth_key_process_dependent_code = 1,
          ptrauth_key_process_independent_data = 2, ptrauth_key_process_dependent_data = 3,
          ptrauth_key_function_pointer = 0, ptrauth_key_return_address = 1, ptrauth_key_frame_pointer = 3,
          ptrauth_key_block_function = 0, ptrauth_key_cxx_vtable_pointer = 2 } ptrauth_key;
        typedef unsigned long ptrauth_extra_data_t;
        typedef unsigned long ptrauth_generic_signature_t;
        #define ptrauth_strip(__value, __key) (__value)
        #define ptrauth_blend_discriminator(__pointer, __integer) ((ptrauth_extra_data_t)0)
        #define ptrauth_sign_constant(__value, __key, __data) (__value)
        #define ptrauth_sign_unauthenticated(__value, __key, __data) (__value)
        #define ptrauth_auth_and_resign(__value, __old_key, __old_data, __new_key, __new_data) (__value)
        #define ptrauth_auth_function(__value, __old_key, __old_data) (__value)
        #define ptrauth_auth_data(__value, __old_key, __old_data) (__value)
        #define ptrauth_string_discriminator(__string) ((ptrauth_extra_data_t)0)
        #define ptrauth_type_discriminator(__type) ((ptrauth_extra_data_t)0)
        #define ptrauth_function_pointer_type_discriminator(__type) ((ptrauth_extra_data_t)0)
        #define ptrauth_sign_generic_data(__value, __data) ((ptrauth_generic_signature_t)0)
        #define ptrauth_nop_cast(__type, __value) ((__type)(__value))
        #define __ptrauth(__key, __address_discriminated, __discriminator)
        #define __ptrauth_restricted_intptr(__key, __address_discriminated, __discriminator)
        #define __ptrauth_function_pointer
        #define __ptrauth_return_address
        #define __ptrauth_block_invocation_pointer
        #define __ptrauth_block_copy_helper
        #define __ptrauth_block_destroy_helper
        #define __ptrauth_block_byref_copy_helper
        #define __ptrauth_block_byref_destroy_helper
        #define __ptrauth_objc_method_list_imp
        #define __ptrauth_cxx_vtable_pointer
        #define __ptrauth_cxx_vtt_vtable_pointer
        #define __ptrauth_swift_heap_object_destructor
        #define __ptrauth_cxx_virtual_function_pointer(__declkey)
        #define __ptrauth_swift_function_pointer(__typekey)
        #define __ptrauth_swift_class_method_pointer(__declkey)
        #define __ptrauth_swift_protocol_witness_function_pointer(__declkey)
        #define __ptrauth_swift_value_witness_function_pointer(__key)
        #endif
        """,
    ]
}
