# Electron apps and ASAR archives

See inspects Electron applications at the container and app level. It reads `app.asar`
archives, finds the Electron and Chromium versions, decodes the fuses compiled into the
Electron binary, checks the ASAR integrity hash, scans the app's JavaScript for
`BrowserWindow` `webPreferences` and preload scripts, lists native `.node` addons and writes a
security summary. Native addons open as ordinary Mach-O, ELF or PE binaries.

JavaScript analysis (bundles, source maps, module graph) and V8 bytecode are separate modules;
they read app files through the API described under [Public API](#public-api).

## Inputs

| Input | Layout | Notes |
|---|---|---|
| `Foo.app` | `mac-bundle` | `Contents/Resources/app.asar` (or `Resources/app/`), `Contents/Info.plist`, fuses in `Contents/Frameworks/Electron Framework.framework` |
| install folder | `install-folder` | Windows/Linux layout: `resources/app.asar` next to the executable; fuses in the largest executable that carries the fuse sentinel; `version` file |
| `app.asar` | `asar` | the rest of the app is located from the archive's position (`…/Resources` or `…/resources`) |
| app folder | `folder` | an unpacked app with `package.json` (no archive) |

## Using it

CLI:

```bash
see electron info /Applications/Foo.app
```

```bash
see electron ls Foo.app --query .node
```

```bash
see electron extract Foo.app/Contents/Resources/app.asar dist/main.js
```

```bash
see electron extract Foo.app -o /tmp/foo-src
```

`see members app.asar` lists the archive like any container, and
`see analyze app.asar --member native.node` opens a native addon.

MCP:

```jsonc
{"name": "electron_info", "arguments": {"path": "/Applications/Foo.app"}}
{"name": "asar_list", "arguments": {"path": "/Applications/Foo.app", "query": "preload"}}
{"name": "asar_extract", "arguments": {"path": "/Applications/Foo.app", "file": "dist/main.js"}}
{"name": "asar_extract", "arguments": {"path": "/Applications/Foo.app", "output_directory": "/tmp/foo-src"}}
{"name": "open_binary", "arguments": {"path": "/Applications/Foo.app/Contents/Resources/app.asar", "member": "build/Release/addon.node"}}
```

- `electron_info`: layout, versions (with where each came from), `package.json` (name, version,
  `main`, dependencies), the main entry, fuses, ASAR integrity, the JS scan (windows,
  webPreferences, preloads, `exposeInMainWorld` names, `ELECTRON_RUN_AS_NODE` references),
  native addons and findings sorted by severity. `include_node_modules` also scans
  `node_modules`.
- `asar_list`: entries with size, packed offset or `unpacked`, `executable`, link target,
  detected format and whether a per-file integrity record exists; also the header hash.
- `asar_extract`: one file inline (UTF-8 text, or base64 for binary data) or many files to a
  directory. Per-file integrity is checked when the archive records it.
- `list_members` and `open_binary {member}` treat an ASAR as a container. Only Mach-O, ELF and
  PE files are loadable members; other files are read with `asar_extract`.

App: opening an Electron `.app` or an `.asar` file shows the Electron navigator instead of the
main executable. The left column is the app's file tree. A JavaScript, JSON or other text file
opens as plain text (the first 4 MB). A native addon shows **Open as Binary**, which opens it in
its own document window (unpacked addons from disk, packed ones from a temporary copy). With
nothing selected, or after **Summary**, the right side shows versions, fuses, webPreferences and
findings. **Open Main Executable** and **Open Electron Binary** open those binaries.

## ASAR format

```
UInt32 4                       size pickle: the size S of the header pickle
UInt32 S
UInt32 payload size            header pickle (S bytes)
UInt32 JSON length L
L bytes JSON, padded to 4
file data                      starts at 8 + S
```

The JSON index is a tree under `"files"`. A directory has `files`; a packed file has `size`
and `offset` (a decimal string, relative to the data start); an unpacked file has
`"unpacked": true` and lives in `app.asar.unpacked/<path>`; a link has `link` (a path relative
to the archive root). Files can have `executable` and `integrity`
(`{algorithm: "SHA256", hash, blockSize, blocks}`, a whole-file hash plus one hash per block).

**ASAR integrity.** Electron compares the SHA-256 of the JSON string with
`ElectronAsarIntegrity` in `Info.plist` (`{"Resources/app.asar": {algorithm, hash}}`) when the
`EnableEmbeddedAsarIntegrityValidation` fuse is on. See computes the same hash
(`ASARArchive.headerHash`) and reports a mismatch as a high finding. Per-file hashes of up to
200 files are checked too.

## Fuses

The fuse wire is the sentinel `dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX`, a version byte, a length byte,
and one ASCII byte per fuse: `0` disabled, `1` enabled, `r` removed. On macOS it is in
`Electron Framework`; elsewhere in the app executable. Universal binaries carry one copy per
slice (`copies`); the first is reported. Wire version 1 names:

| # | Fuse | Risk when |
|---|---|---|
| 0 | `RunAsNode` | enabled: `ELECTRON_RUN_AS_NODE=1` runs the signed binary as plain Node.js |
| 1 | `EnableCookieEncryption` | disabled (info) |
| 2 | `EnableNodeOptionsEnvironmentVariable` | enabled: `NODE_OPTIONS=--require …` |
| 3 | `EnableNodeCliInspectArguments` | enabled: `--inspect` debugger |
| 4 | `EnableEmbeddedAsarIntegrityValidation` | disabled: app.asar can be changed |
| 5 | `OnlyLoadAppFromAsar` | disabled: `resources/app` can replace the archive |
| 6 | `LoadBrowserProcessSpecificV8Snapshot` | — |
| 7 | `GrantFileProtocolExtraPrivileges` | enabled |
| 8 | `WasmTrapHandlers` | — |

## Versions

- Electron: `Electron Framework.framework/Resources/Info.plist` `CFBundleVersion`, else the
  `version` file next to the executable, else an `Electron/x.y.z` string in the binary, else the
  `electron` range in `package.json` (marked as a declared range).
- Chromium: the most frequent `Chrome/a.b.c.d` string in the binary.
- Node.js: `node.js/vX.Y.Z` (or `node/v…`) in the binary.

## JavaScript scan

A lexical scan over `.js`, `.cjs` and `.mjs` files (not `node_modules` unless asked, at most
64 MB of text). It finds:

- `new BrowserWindow(` and `new x.BrowserWindow(`;
- literal `webPreferences` options (`contextIsolation`, `nodeIntegration`,
  `nodeIntegrationInWorker`, `nodeIntegrationInSubFrames`, `sandbox`, `webSecurity`,
  `allowRunningInsecureContent`, `enableRemoteModule`, `webviewTag`, `experimentalFeatures`,
  `enableBlinkFeatures`), including minified `!0`/`!1`;
- `preload:` expressions, the script names quoted in them and the app files with those names;
- `contextBridge.exposeInMainWorld("name", …)`, `app.enableSandbox()` and
  `ELECTRON_RUN_AS_NODE`.

Each hit has a file, line, column and snippet. When windows exist and an option is never set,
the version's default is reported (`contextIsolation` off before Electron 12, `nodeIntegration`
on before 5, no renderer sandbox before 20).

## Public API

`Sources/SeeLoaders`:

- `ASARArchive` (`ASAR.swift`): `init(url:)`, `entries`, `files`, `entry(_:)`, `children(of:)`,
  `resolve(_:)` (follows links), `contents(of:)`, `text(of:)`, `extract(to:paths:)`,
  `headerJSON`, `headerHash`, `verifyIntegrity(of:)`, `members()`, `isASAR(_:)`.
- `ElectronApp` (`ElectronApp.swift`): `init(url:)` for any input above, `layout`, `asar`,
  `appFolder`, `frameworkBinary`, `infoPlist`, `filePaths()`, `readFile(_:)`, `readText(_:)`,
  `jsFiles(includeNodeModules:)`, `packageInfo()`, `mainEntry()`.
- `ElectronAnalysis.swift`: `ElectronFuses.read(_:)`, `versions()`, `fuses()`,
  `checkIntegrity()`, `nativeAddons()`.
- `ElectronSecurity.swift`: `scanJavaScript()`, `report()` (everything `electron_info`
  returns, `Codable`).

`readFile` works the same for packed, unpacked and folder apps, so other modules need not care
how the app is shipped.

## Limitations

- The JS scan is lexical. Options computed at run time (`sandbox: isDev`), windows created
  through wrappers or renamed constructors, and preferences spread from variables are not seen.
  Identifier values are not reported. JS analysis proper belongs to the JavaScript module.
- Windows ASAR integrity (stored in an `ElectronAsar` resource of the executable) is not read;
  only macOS `Info.plist` records are compared.
- Fuse names are known for wire version 1 only; other versions are reported as `FuseN`.
- Versions come from strings and plists. A stripped or patched binary may show none.
- Only the first fuse wire copy is decoded; slices of a universal binary are assumed to agree.
- Electron's own `default_app.asar` and other archives in `Resources` are not listed by
  `electron_info`; open them directly.
- Packed addons opened from the app are temporary copies, so their analysis is saved against
  the copy, not the archive.
