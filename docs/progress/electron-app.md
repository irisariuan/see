# Progress: electron-app (branch claude/electron-app-b7198c)

State: complete and committed. `swift build` and the Xcode app build pass. The 10 tests in
ElectronTests pass, as do FormatTests, LocalizationTests, MetadataTests, EngineTests and
PluginTests. Not merged into main.

## Done
- `ASARArchive` (Sources/SeeLoaders/ASAR.swift): Pickle header and JSON index; packed, unpacked
  and linked files; per-file integrity; header hash; extraction. Registered as a container
  (`Containers.Kind.asar`), so native addons open with `member`.
- `ElectronApp` (ElectronApp.swift, ElectronAnalysis.swift, ElectronSecurity.swift): accepts
  .app, install folder, app.asar or app folder. Reports versions, package.json, fuses,
  ElectronAsarIntegrity check, a lexical JS scan (webPreferences, preloads, exposeInMainWorld,
  ELECTRON_RUN_AS_NODE), native addons and security findings.
- MCP tools `electron_info`, `asar_list` and `asar_extract`; CLI `see electron info|ls|extract`.
- App: Electron navigator (Sources/SeeUI/ElectronNavigator.swift) with zh-Hant strings.
- Tests (Tests/SeeTests/ElectronTests.swift) and docs/electron.md.

## Half-done
- None.

## Next steps (optional)
1. Read the Windows ASAR integrity record (the `ElectronAsar` resource in the exe, via PEMetadata
   resources) in `ElectronApp.checkIntegrity`.
2. Replace the lexical webPreferences scan with the JS-analysis module once electron-js merges.
3. In the navigator, swap the plain-text view for the JS analysis view.
4. Add a UIScript command to select a navigator row, so the text and addon panes can be
   snapshot-tested.
