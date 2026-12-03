# JavaScript and Electron apps

See analyses JavaScript natively — no Node.js, no external parser. The `SeeJS` module
(`Sources/SeeJS`) parses plain `.js`/`.mjs`/`.cjs`/`.jsx` files or whole folders (an unpacked
Electron app's `resources/app`, a `dist/` directory), recovers the modules inside bundles,
resolves the module graph, reads source maps, and maps Electron IPC between processes.

| Surface | Entry |
|---|---|
| MCP tools | `js_open`, `js_modules`, `js_symbols`, `js_xrefs`, `js_ipc_map`, `js_source` |
| CLI | `see js open|modules|symbols|xrefs|ipc|source|beautify <path>` |
| App | **File › Open JavaScript…** (file or folder); opening a `.js` file also lands here |

## Parser

`JSLexer` and `JSParser` are a hand-written ECMAScript 2022+ tokenizer and recursive-descent
parser in the spirit of acorn. They produce an ESTree-shaped AST (`JSNode`) where every node has
UTF-8 byte `start`/`end` offsets; `JSLineIndex` turns offsets into 1-based line / 0-based column.

Covered: `let`/`const`, classes (fields, `#private`, static blocks, accessors), destructuring,
default and rest parameters, spread, arrow and async functions, generators, `for await`,
optional chaining, `??` and the logical assignment operators, `**`, template literals and tagged
templates, regex literals (division vs. regex is decided by the parser, not guessed),
BigInt and numeric separators, `import`/`export` in every form including string export names and
import attributes, `import()`, `import.meta`, top-level `await`, labels, ASI, hashbangs, and
decorators (skipped). JSX elements, fragments, attributes, spreads and text are parsed when they
appear in expression position (`<` is never a binary operator there).

Error tolerance: a syntax error aborts only the current top-level statement; the parser records
the error (`JSParseResult.errors`), skips to a recovery point (a `;` or `}` at bracket depth 0, or
a new line that starts a statement) and continues. The rest of a bundle still gets analysed.

Deep nesting: minified code nests far deeper than a secondary thread's 512 KiB stack allows, so
parsing and tree walks run on threads with a 256 MiB stack (`JSStack`), and `JSNode` releases
deep trees iteratively.

`JSScopeAnalysis` builds scopes (program, function, block, for, switch, catch, class) with
hoisting (`var` and sloppy function declarations to the function scope, `let`/`const`/`class`
block scoped), declares every binding, then resolves every identifier in reference position to
its binding, marking reads, writes and read-writes (`x += 1`, `x++`). Names that resolve to
nothing are globals (`require`, `module`, `window`…).

## Beautifier

`JSBeautifier` is token based, so it also works on files that do not parse. It re-indents
blocks, breaks statements and object members onto lines, spaces operators (unary vs. binary from
the previous token), keeps comments, indents `case` bodies, and preserves line breaks where ASI
depends on them. It returns a token-level offset map (`JSBeautified.newOffset(forOriginal:)` and
`originalOffset(forNew:)`), which is how the app shows analysis results found in the original
text inside the beautified view and how clicks map back.

## Bundles and the module graph

Every file is a module. When a file is a bundle, `JSBundles` also splits it into modules with ids
(`file#key`) and names:

| Format | Recognised by | Module id / name |
|---|---|---|
| webpack 5 | a table of `(module, exports, require)` functions plus a runtime (`{exports:{}}` record, `__webpack_require__`, `e[r](…)`) | table key; name from path keys, `/*! *** ./src/a.js *** */` comments, or `//# sourceURL=webpack:///…` in eval devtools |
| webpack 4 | the same with an array or object passed to the bootstrap IIFE, `webpackJsonp` | index or key |
| webpack chunk | a table pushed with `(self.webpackChunk… ).push([[ids], {…}])` | key |
| esbuild | `__commonJS`/`__esm` helpers (also minified: `(e,t)=>()=>(t||e((t={exports:{}}).exports,t),t.exports)`), and `// src/a.ts` section comments of scope-hoisted ESM | the helper's path key, the `require_x` variable, or the section path |
| browserify | `{1: [function(require, module, exports){…}, {"./b": 2}], …}` | numeric id; name is the specifier other modules use |
| rollup / vite | ESM importing hashed chunks (`./index-ab12cd34.js`), rollup interop helpers, `__vitePreload` | the file |

Dependencies inside a webpack module are calls of its `require` parameter (scope-resolved, so a
shadowing local never counts): `n(123)`, `n.t(123)`, and lazy `n.bind(n, 123)`. Exports come from
`n.d(exports, {name: () => …})` / `n.d(exports, "name", …)`, `module.exports = {…}`,
`exports.name =` and `Object.defineProperty(exports, "name", …)`; esbuild sections export through
`__export(x_exports, {…})`.

Plain files depend on `require("…")`, `import`, `export … from` and `import("…")`. Specifiers
resolve Node-style inside the project: relative paths with `.js/.mjs/.cjs/.jsx` and `index.*`,
`package.json` `main`/`module`, and bare names through `node_modules` (parsed only with
`include_node_modules`). Unresolved specifiers (`electron`, `fs`, packages not shipped) are
external. Bundle requires resolve by id, preferring the same file (chunks of one build share ids).
Each module also lists its dependents.

## Source maps

For every script, `JSSourceMap.load` reads the trailing `//# sourceMappingURL=` (or `//@`): an
inline `data:` URL (base64 or percent-encoded), or a file resolved relative to the script through
the file provider; `script.js.map` beside the script is tried when there is no comment. Revision 3
maps and index maps (`sections`) are supported; the `)]}'` XSSI prefix is skipped; `sourceRoot` is
applied. Remote (`https://`) maps are reported, not fetched.

With a map, symbols carry their original location (`src/a.ts:12:4`) and, when the map's `names`
differ from the minified name, the original name. `js_source original=<path>` returns sources
embedded in `sourcesContent`.

## Navigation

`JSSymbols` lists functions (names inferred from declarations, `const f = () =>`, assignments
such as `module.exports.run = function`, object keys `api.load`, class members `Store#add` /
`Store.create`, getters, `export default`, and callbacks such as `ipcMain.handle("x") callback`),
classes (with superclass), exports per module and string literals (property keys excluded).

`JSXRefs.at(offset)` resolves the identifier under a position to its binding and returns its
definitions and every use with access kind, enclosing function and a snippet. On a property
(`obj.name`, `{name: …}`, class member) it returns property uses across the project instead —
property names survive minification, so in a bundle they are often the best cross reference.

## Electron IPC map and sinks

`JSIPCMap.build` scans every file for:

- `ipcMain.handle/handleOnce/on/once/addListener/removeHandler` (main process)
- `ipcRenderer.invoke/send/sendSync/sendTo/postMessage/on/once` (renderer, or preload when the
  file also uses `contextBridge`)
- `webContents.send/postMessage` (`win.webContents`, `event.sender`) and `event.reply` inside an
  `ipcMain.on` handler
- `contextBridge.exposeInMainWorld(key, api)` with each member's channels, and renderer calls
  through it (`window.api.open(…)` → the channels `open` uses)

Receivers resolve through aliases: `const { ipcMain: o } = require("electron")`, `import`,
`require("electron").ipcMain`, and bundled re-exports (`r.ipcMain.handle` where `r = n(1)`).
Objects that merely have a `.handle` method do not count. Channel names resolve through string
literals, constant templates, `const X = "…"` (never reassigned), `C.KEY` of a constant object
literal, and `+` of constants; anything else is reported as a dynamic channel with its source text.

Channels group handlers and callers; `directions` says renderer→main and/or main→renderer, and
`linked` is false when a renderer call has no main handler (or a main handler no caller, or a main
send no renderer listener).

Sinks, sorted high → low:

| Kind | Flags |
|---|---|
| `eval`, `function-constructor`, `string-timer` | `eval(…)` (high when computed), `Function(…)`/`new Function`, `setTimeout("code")` |
| `child_process` | `exec/execSync/spawn/execFile/fork…` on `require("child_process")` or an alias |
| `shell.openExternal` / `openPath` | high when the target is computed |
| `webPreferences` | `nodeIntegration: true` (also `!0`), `contextIsolation: false` (also `!1`), `sandbox: false`, `webSecurity: false`, `allowRunningInsecureContent`, `enableRemoteModule`, `nodeIntegrationInWorker/SubFrames`, `webviewTag`, `experimentalFeatures` — inside `webPreferences` or `new BrowserWindow` options |
| `remote`, `executeJavaScript`, `vm` | `@electron/remote`, `webContents.executeJavaScript(computed)`, `vm.runIn*`, `new vm.Script` |
| `html-injection`, `dynamic-require` | `innerHTML`/`outerHTML` = computed, `document.write`, `insertAdjacentHTML`, `dangerouslySetInnerHTML`, `require(computed)` |

## File providers (ASAR and other containers)

Input goes through `JSFileProvider` (`paths()` and `data(at:)`). `DirectoryFileProvider` reads a
folder or one file (skipping `node_modules` unless asked); `MemoryFileProvider` holds files in
memory. A container format plugs in by registering a factory:

```swift
JSProviderRegistry.register { path, includeNodeModules in
    guard path.hasSuffix(".asar") else { return nil }
    return try ASARFileProvider(path: path)   // conforms to JSFileProvider
}
```

`js_open`, the CLI and the app's Open JavaScript… all go through `JSProviderRegistry`, so the
archive then opens everywhere with no other change.

## MCP tools

- `js_open(path, include_node_modules?)` → `js_id`, file and module counts, formats, source maps
  and their errors, syntax errors, `package.json` main.
- `js_modules(js_id, file?, query?, module?, bundled_only?)` → modules with format, name, line
  range, dependencies (specifier, kind, resolved id or null), dependents and exports.
- `js_symbols(js_id, kind=functions|classes|exports|strings|all, file?, module?, query?, min_length?)`.
- `js_xrefs(js_id, file + line/column or offset | name, property?)`.
- `js_ipc_map(js_id, channel?, sinks?, endpoints?)` → channels, exposed APIs, processes, dynamic
  channels, unlinked channels, sinks.
- `js_source(js_id, file | module | original, beautify?, start_line?, max_lines?)`.

Results carry target text (strings, snippets, names) and are marked as untrusted content.

## CLI

```
see js open app/
see js modules dist/main.js --bundled-only
see js modules app/ --module src/ipc.ts
see js symbols app/ --kind functions --query open
see js xrefs app/ --file main.js --line 12 --column 8
see js xrefs app/ --name webContents --property
see js ipc app/
see js source app/ --module "dist/main.js#123"
see js beautify bundle.min.js > bundle.js
```

All take `--format json|ndjson` and `--include-node-modules`.

## App

**File › Open JavaScript…** opens a file or folder; `.js` files opened normally open the same
window. The navigator has three segments: **Modules** (files, with recovered bundle modules
nested under their bundle), **Symbols** (functions, methods and classes of the shown code, with
original names from source maps), and **IPC** (channels with link status and their endpoints,
exposed APIs, sinks by severity). The code view shows the selected file or module highlighted,
beautified by default (toolbar toggle). Clicking an identifier lists its cross references in the
panel below; ⌘-click jumps to the definition; clicking any listed location jumps there. Files over
3 MiB open module by module.

## Limitations

- No TypeScript or Flow syntax (compiled output only). JSX is accepted in expression position.
- The beautifier is token based: it does not re-wrap long expressions.
- Module recovery covers the bundlers above in their common output shapes; custom runtimes,
  Parcel and SystemJS are treated as plain files. Webpack `eval` devtools give names and
  dependencies but the eval'd module bodies are not parsed.
- Scope analysis ignores `with` and sloppy-mode direct `eval` (it reports `eval` as a sink).
- Channels built at run time (`"prefix:" + name`) are listed as dynamic, not linked.
- Remote source maps are not fetched; V8 code caches and ASAR archives are handled by their own
  modules and plug in through the provider registry.
