# UI verification (session ui-verify, branch claude/ui-verify-d567d0)

Status: builds (`xcodebuild -scheme See -configuration Debug`). `swift test` not run.

## How the app was driven
No Screen Recording or Accessibility permission in the session, so a developer hook was added:
`SEE_UI_SCRIPT=<script> SEE_UI_SNAPDIR=<dir> See.app/Contents/MacOS/See <binary>` (Sources/SeeUI/UIScript.swift).
Commands: wait, open, goto, method (.NET), pane, split, nav, tool, menu, seg, click/dclick (window points),
key, caret/select (text view), symbolic path|values, deobf all|none, backend, tokens, appearance, win, snap, views, quit.
Caveats: snapshots use cacheDisplay, so glass/vibrancy (selected rows, toolbar, inspector) render black or white;
synthetic key equivalents don't reach SwiftUI menu items while the app is inactive (verify shortcuts in code).

## Checked
- Scanners window: crypto constants (dyld, 12 hits) and YARA (bundled example rule, 5 hits). ⌥⌘X mapping verified in code only.
- Pseudocode occurrence highlights and selection, light and dark: readable; editor self-test passes except one item (below).
- Symbolic "Possible Values…" sheet runs and lists a value set; "Find Path Here…" sheet opens (Run not confirmed).
- IL levels: Raw p-code, Mid-level IL (stages), High p-code tabs render.
- Deobfuscation: toggles set the model and the backend label shows "· Deobf".
- Exception handling: try/landing-pad annotations in the listing, exception edge in the CFG, try/catch in pseudocode.
- .NET Pseudocode pane (SeeSample.dll Greet) light and dark.

## Fixed (commit 4344183)
- Ghidra `&name` tokens split so occurrences/renames/slices match (GhidraBackend.convert).
- LOAD/STORE p-code shows the space name instead of a pointer (SleighEngine.describe).
- Sheets no longer silently drop when the app has no key window (DecompilerControlsUI.presentSheet).
- YARA scope picker label no longer duplicates "Scan".
- Backend menu titles "CIL" / "Bytecode".

## Resumed session: checked
- JVM Flow.class and DEX Pseudocode render through the bytecode backend (after the Auto fix below).
- Debugger: launch, record, step over, step back (to main+0x4); Watch and Trace panes with correct disabled states.
  One launch was refused by the OS (Developer Mode / DevToolsSecurity), an earlier one worked.
- Team Server: in-process server; push ("Pushed 4 functions … 4 new") and the pull review sheet (3 renames on a stripped copy).
  The Settings window opens; the Team tab itself could not be selected by synthetic clicks.
- Import/Export Analysis: menu wiring checked in code; the panel-free paths round-trip in the app
  (Ghidra XML export: 6 functions, 2 prototypes; import into the stripped copy, no error sheet).
- Hex binary templates panel, function tags (`tag:crypto` filter, `#crypto #hot` rows, tag sheet), Notebook Run All (JS + Python).
- Base-address suggestions: the raw-blob language picker opens with the Detect button; Detect needs a selected row,
  which synthetic clicks could not select in that standalone window. BaseDetector covered by LoaderGapTests.
- Emulator decrypt/dump workflows have no UI (MCP/CLI only, Tools+EmulatorWorkflows.swift).

## Resumed session: fixed
- Auto backend routes JVM/DEX methods to the bytecode backend (Decompiler.prepare).
- Hex templates panel fills the pane height; with the inspector also shown, both share one 320 pt column (VSplitView)
  instead of squeezing the bytes to a few columns.
- Debugger target picker: segmented control uses fixedSize (a fixed 240 pt overflowed the window padding).
- Team pull review sheet: Apply is the default action and is disabled with nothing selected.
- UIScript: openas, exportanalysis, importanalysis, teamserver/push/pull, field, default, tags commands.

## Broken, not fixed
- EH pseudocode: catch body is emitted after `return` instead of inside the catch block.
- Editor self-test: FAIL "inline comment on its own line".
- Flattening pass doesn't recover a clang -O0 stack-state dispatcher.
- Possible: navigator selected-row title invisible in snapshots (likely vibrancy artifact; check on screen).

## Unchecked (next steps)
1. Settings → Team tab and the raw-blob Detect button need a real click (synthetic clicks don't land in those windows while the app is inactive).
2. Find Path Here… Run result.
3. Navigator selected-row title visibility on a real screen.
