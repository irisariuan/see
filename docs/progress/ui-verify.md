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

## Broken, not fixed
- JVM Flow.class: first function (0x10000) in Auto fails with Ghidra "Missing dynamic inject" instead of the bytecode backend.
- EH pseudocode: catch body is emitted after `return` instead of inside the catch block.
- Editor self-test: FAIL "inline comment on its own line".
- Flattening pass doesn't recover a clang -O0 stack-state dispatcher.
- Possible: navigator selected-row title invisible in snapshots (likely vibrancy artifact; check on screen).

## Unchecked (next steps)
1. JVM/DEX Pseudocode panes (hello.jar, classes.dex): go to a method (add a `method`-like command for JVM names).
2. Debugger watchpoints, trace, record/step-back (tool debugger; needs a launched target, e.g. /tmp test binary).
3. Emulator decrypt/dump workflows (tool emulator).
4. Team Server settings tab and push/pull sheets (Settings → Team; File/Edit menu Team commands).
5. File → Import/Export Analysis (menu path; panels are modal NSOpen/SavePanel).
6. Hex view binary templates (HexTemplatePanel), function tags in navigator, notebook console (tool script → Notebook).
7. Base-address suggestions: open a raw blob → LanguagePicker Detect button.
8. Run `swift test` for SeeDecompiler/SeeSleigh changes.
