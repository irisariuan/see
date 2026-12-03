import Foundation
public import SeeCore

/// Builds `.seetil` type libraries from C headers with the archive's own `Preprocessor` and
/// `CParser`. Unlike `TypeArchive.define(cSource:)`, building is tolerant: a declaration that
/// does not parse is skipped (and reported) instead of failing the whole library, because SDK
/// headers contain the odd construct the parser does not model. Object-like `#define`s that
/// evaluate to integer constants are kept as constants.
public enum TypeLibraryBuilder {
    /// What to build.
    public struct Recipe: Sendable, Hashable {
        public var name: String
        public var title: String
        public var platform: TypeLibraryFile.Platform
        public var modules: [String]
        /// C source: usually `#include` lines, or a whole header.
        public var source: String
        public var targets: [PreprocessorOptions.Target]
        public var includePaths: [String]
        public var defines: [String]
        /// Resolve `#include <…>` against the macOS SDK.
        public var useSDK: Bool
        public var sdkPath: String?
        /// Keep only declarations from these files (path suffixes, e.g. "stdio.h", "sys/stat.h";
        /// empty keeps everything). Types they use from other headers are kept as well.
        public var onlyFiles: [String]
        /// Description of where the declarations came from.
        public var provenance: String

        public init(name: String, title: String? = nil, platform: TypeLibraryFile.Platform, modules: [String] = [], source: String,
                    targets: [PreprocessorOptions.Target], includePaths: [String] = [], defines: [String] = [],
                    useSDK: Bool = false, sdkPath: String? = nil, onlyFiles: [String] = [], provenance: String = "") {
            self.name = name
            self.title = title ?? name
            self.platform = platform
            self.modules = modules
            self.source = source
            self.targets = targets
            self.includePaths = includePaths
            self.defines = defines
            self.useSDK = useSDK
            self.sdkPath = sdkPath
            self.onlyFiles = onlyFiles
            self.provenance = provenance
        }
    }

    public struct Report: Sendable {
        public var skipped: [String] = []
        public var warnings: [String] = []
    }

    /// The C data model of a platform and target: LP64/ILP32, except Windows (LLP64: `long` is
    /// 4 bytes, `wchar_t` 2).
    public static func dataModel(platform: TypeLibraryFile.Platform, target: PreprocessorOptions.Target) -> DataModel {
        let os: TargetOS = switch platform {
        case .windows: .windows
        case .macos: .darwin
        case .linux: .linux
        case .any: .other
        }
        if os == .other { return DataModel(pointerSize: target.pointerSize) }
        return DataModel.forTarget(architecture: target.rawValue, os: os)
    }

    private struct Empty: TypeResolver {
        let dataModel: DataModel
        func definition(named name: String) -> TypeDefinition? { nil }
    }

    public static func build(_ recipe: Recipe) throws(SeeError) -> (library: TypeLibraryFile, report: Report) {
        // SDK headers nest deeply (expressions, includes): parse on a thread with a large stack,
        // never on a cooperative-pool thread (512 KB).
        let box = ResultBox()
        let done = DispatchSemaphore(value: 0)
        let thread = Thread {
            do throws(SeeError) { box.result = .success(try buildOnCurrentThread(recipe)) } catch { box.result = .failure(error) }
            done.signal()
        }
        thread.stackSize = 64 << 20
        thread.start()
        done.wait()
        switch box.result! {
        case .success(let r): return r
        case .failure(let e): throw e
        }
    }

    private final class ResultBox: @unchecked Sendable {
        var result: Result<(library: TypeLibraryFile, report: Report), SeeError>?
    }

    static func buildOnCurrentThread(_ recipe: Recipe) throws(SeeError) -> (library: TypeLibraryFile, report: Report) {
        var report = Report()
        var variants: [TypeLibraryFile.Variant] = []
        for target in recipe.targets {
            let (v, r) = try buildVariant(recipe, target: target)
            variants.append(v)
            report.skipped += r.skipped.map { "\(target.rawValue): \($0)" }
            report.warnings += r.warnings.map { "\(target.rawValue): \($0)" }
        }
        let lib = TypeLibraryFile(name: recipe.name, title: recipe.title, platform: recipe.platform, modules: recipe.modules,
                                  source: recipe.provenance, variants: variants)
        return (lib, report)
    }

    static func buildVariant(_ recipe: Recipe, target: PreprocessorOptions.Target) throws(SeeError) -> (TypeLibraryFile.Variant, Report) {
        let dm = dataModel(platform: recipe.platform, target: target)
        var options = PreprocessorOptions(target: target, includePaths: recipe.includePaths, defines: recipe.defines,
                                          useSDK: recipe.useSDK, sdkPath: recipe.sdkPath)
        options.fileName = "<\(recipe.name)>"
        let run = PPRun(options: options)
        let toks: [PPToken]
        do throws(CParseError) { toks = try run.run(recipe.source) } catch {
            throw .invalidArgument(field: "headers", message: "\(error)")
        }
        var engine = Engine(tokens: Preprocessor.parserTokens(toks, run: run), warnings: run.warnings, base: Empty(dataModel: dm))
        var report = Report()
        var fileOf: [String: String] = [:]
        let decls = engine.tolerantTranslationUnit(skipped: &report.skipped, files: &fileOf)
        report.warnings = decls.warnings

        // #define constants: object-like macros from the headers (not predefined ones) whose
        // expansion is an integer constant expression.
        var constants: [TypeLibraryFile.Constant] = []
        let builtinFile = run.fileIndex(named: "<built-in>")
        for (name, m) in run.macros.sorted(by: { $0.key < $1.key }) where m.params == nil && !m.body.isEmpty {
            guard !name.hasPrefix("__"), m.body.first?.file != builtinFile else { continue }
            guard keep(file: run.fileNames[Int(m.body[0].file)], recipe.onlyFiles) else { continue }
            if m.body.count == 1, m.body[0].kind == .ident, engine.constants[m.body[0].text] == nil, run.macros[m.body[0].text] == nil { continue }
            guard let expanded = try? run.expandIsolated([PPToken(kind: .ident, text: name, file: m.body[0].file, line: 0, column: 0)]),
                  !expanded.isEmpty, !expanded.contains(where: { $0.kind == .string }) else { continue }
            if let v = engine.evaluateConstant(Preprocessor.parserTokens(expanded, run: run)) {
                constants.append(.init(name: name, value: v))
            }
        }
        // Enum constants too: they are what code compares against.
        for (n, v) in engine.constants.sorted(by: { $0.key < $1.key }) where !constants.contains(where: { $0.name == n }) {
            constants.append(.init(name: n, value: v))
        }
        constants.sort { $0.name < $1.name }

        var types = decls.types
        var functions = decls.functions.filter { $0.name != nil }
        var globals = decls.variables.map { TypeLibraryFile.Global(name: $0.name, type: $0.type) }
        if !recipe.onlyFiles.isEmpty {
            functions = functions.filter { keep(file: fileOf["f:" + ($0.name ?? "")], recipe.onlyFiles) }
            globals = globals.filter { keep(file: fileOf["v:" + $0.name], recipe.onlyFiles) }
            var roots = Set(types.filter { keep(file: fileOf["t:" + $0.name], recipe.onlyFiles) }.map(\.name))
            for f in functions { roots.formUnion(f.referencedNames) }
            for g in globals { roots.formUnion(g.type.referencedNames) }
            let byName = Dictionary(types.map { ($0.name, $0) }, uniquingKeysWith: { _, b in b })
            var keepNames = Set<String>()
            var work = Array(roots)
            while let n = work.popLast() {
                guard keepNames.insert(n).inserted, let d = byName[n] else { continue }
                work.append(contentsOf: d.referencedNames)
            }
            types = types.filter { keepNames.contains($0.name) }
            let usedConstants = Set(types.compactMap { d -> [String]? in
                if case .enumeration(let e) = d.body { return e.values.map(\.name) }
                return nil
            }.flatMap { $0 })
            constants = constants.filter { c in
                usedConstants.contains(c.name) || keep(file: run.macros[c.name]?.body.first.flatMap { run.fileNames[Int($0.file)] }, recipe.onlyFiles)
            }
        }
        for i in types.indices { types[i].origin = .library }
        // Drop duplicate prototypes (redeclarations), keeping the first.
        var seen = Set<String>()
        functions = functions.filter { seen.insert($0.name!).inserted }
        let v = TypeLibraryFile.Variant(target: target.rawValue, dataModel: dm, types: types, functions: functions,
                                        globals: globals, constants: constants)
        return (v, report)
    }

    static func keep(file: String?, _ only: [String]) -> Bool {
        guard !only.isEmpty else { return true }
        guard let file else { return false }
        return only.contains { o in
            if o.hasSuffix("/") {
                // "CoreFoundation/" also matches the framework's headers (…/CoreFoundation.framework/Headers/…).
                return file.hasPrefix(o) || file.contains("/" + o) || file.contains("/" + o.dropLast() + ".framework/")
            }
            return file == o || file.hasSuffix("/" + o)
        }
    }
}

extension Engine {
    init(tokens: [CToken], warnings: [String], base: any TypeResolver) {
        self.tokens = tokens
        constants = [:]
        scope = ParseScope(base: base)
        result.warnings = warnings
        cxx = Self.looksLikeCXX(tokens)
    }

    /// `translationUnit`, but a declaration that fails to parse is skipped up to its `;` and
    /// reported, instead of ending the parse. `files` receives the file of each top-level
    /// declaration ("t:name", "f:name", "v:name").
    mutating func tolerantTranslationUnit(skipped: inout [String], files: inout [String: String]) -> CDeclarations {
        while cur.kind != .end {
            let start = pos
            let file = cur.file
            let before = (types: scope.order.count, functions: result.functions.count, variables: result.variables.count)
            do throws(CParseError) {
                if accept(";") { continue }
                if isIdent("extern"), peekToken().kind == .string {
                    pos += 2
                    if accept("{") { blockStack.append(false) }
                    continue
                }
                if isPunct("}") { pos += 1; closeBlock(); continue }
                // An Objective-C container or C++ construct is parsed whole: fall through to
                // record the file of what it declared.
                if try !extendedTopLevel() {
                    if isIdent("__see_pragma_pack") { try pragmaPack(); continue }
                    if isIdent("_Static_assert") || isIdent("static_assert") { try skipStaticAssert(); continue }
                    if isIdent("__asm") || isIdent("__asm__") || isIdent("asm") {
                        pos += 1
                        while cur.kind == .ident, isSkippable(cur.text) { pos += 1 }
                        if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                        continue
                    }
                    try declaration()
                }
            } catch {
                if skipped.count < 500 { skipped.append("\(error)") }
                pos = start
                var depth = 0
                while cur.kind != .end {
                    let t = next()
                    if t.kind == .punct {
                        if t.text == "{" || t.text == "(" || t.text == "[" { depth += 1 }
                        if t.text == "}" || t.text == ")" || t.text == "]" { depth -= 1 }
                        if t.text == ";" && depth <= 0 { break }
                    }
                }
                if pos == start { pos += 1 }
                continue
            }
            if let file {
                for n in scope.order[before.types...] where files["t:" + n] == nil { files["t:" + n] = file }
                for f in result.functions[before.functions...] { if let n = f.name { files["f:" + n] = file } }
                for v in result.variables[before.variables...] { files["v:" + v.name] = file }
            }
        }
        result.types = scope.orderedTypes
        return result
    }

    /// Evaluate a macro's expansion as an integer constant expression (nil when it is not one).
    mutating func evaluateConstant(_ toks: [CToken]) -> Int64? {
        let savedTokens = tokens, savedPos = pos
        defer { tokens = savedTokens; pos = savedPos }
        tokens = toks
        pos = 0
        guard tokens.count > 1 else { return nil }
        do throws(CParseError) {
            let v = try constantExpression()
            return cur.kind == .end ? v : nil
        } catch { return nil }
    }
}
