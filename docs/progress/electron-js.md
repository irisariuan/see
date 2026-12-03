# electron-js progress

Branch `claude/electron-js-5dfeb7` (not merged into main). Commits: e6c2007, 94e46c4, 7821d1f, plus this note.

## Done
- `Sources/SeeJS`: ES2022+/JSX lexer and parser with source ranges and error recovery, scope analysis, beautifier with an offset map.
- Bundle recovery: webpack 4/5 (and chunks), esbuild (`__commonJS`, `__esm`, scope-hoisted sections), rollup/vite, browserify. Module ids and names, a resolved require/import graph.
- Source maps: inline, external `.map`, sections. Remote maps are reported but not fetched.
- Navigation: functions, classes, exports, strings, scope and property xrefs.
- Electron IPC map (ipcMain/ipcRenderer/contextBridge/webContents.send, linked by channel) and dangerous sinks.
- `JSFileProvider` and `JSProviderRegistry`: the ASAR hook. SeeJS has no dependency on SeeLoaders.
- MCP tools `js_open`, `js_modules`, `js_symbols`, `js_xrefs`, `js_ipc_map`, `js_source`.
- CLI `see js …`.
- App JavaScript window: a navigator, a highlighted and beautified view, an xref panel, ⌘-click to the definition.
- `docs/javascript.md`.
- Tests: JSParserTests, JSBeautifierTests, JSAnalysisTests, JSToolsTests.
- Build status:
  - `swift build` passes.
  - The JS test suites passed before the last commit.
  - Full `swift test` at 7821d1f: 1029 tests, 14 issues, none in a JS suite. They are in NativeAutoTests, ParallelTests, PluginTests and SelectionFollowTests, plus timing budgets in PaneSwitchTests and LazyListTests. These areas are not touched by this branch; the failures are likely load- or timing-related or already on main, but this is not verified against main.

## Half-done or not verified
- I have not checked the app's JavaScript window visually. It builds, but it has not been run with a `.js` file.
- The 14 non-JS test failures have not been compared with main.

## Next steps
1. Run the failing non-JS suites on main to confirm the failures are not caused by this branch.
2. After the merge, run `cd App && xcodegen` and build the app.
3. Open the window with `SEE_UI_SCRIPT` (`open <file.js>`, `wait 3`, `snap js`, `quit`) and check it.
4. Optional: register an ASAR `JSFileProvider` in SeeLoaders or SeeTools to call `ElectronApp.readFile`. The hand-over note `electron-js.md` in the side-session notes shows how.
5. Limitations to address later:
   - no TypeScript syntax;
   - eval-devtool webpack module bodies are not parsed;
   - remote source maps are not fetched;
   - each file is parsed on a single thread.
