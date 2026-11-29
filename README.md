# See

See is a native macOS disassembler and decompiler written in Swift.

- It embeds Ghidra's C++ decompiler and SLEIGH engine.
- Everything Ghidra does in Java (loaders, analysis, the program database, the UI) is rewritten in Swift.
- It runs three ways: as a Liquid Glass app for macOS 26, as a headless CLI (`see`), and as an MCP server for agents.

## Build

You need macOS 26 and Xcode 26.

```bash
Scripts/build-sla.sh
```

```bash
swift build -c release
```

```bash
cd App && xcodegen && xcodebuild -project See.xcodeproj -scheme See -configuration Release build
```

`build-sla.sh` compiles the SLEIGH processor specs with the bundled native `sleighc`. Run it only when the specs change.

`swift test` runs the engine, tool and editor tests against binaries that ship with macOS.

## The app

### Panes

Each window is a tree of panes. A pane shows one of four views: Disassembly, Pseudocode, Graph or Hex.

- **Split:** ⌘\ splits side by side, ⇧⌘\ splits stacked. Splits nest up to 8 levels deep.
- **Resize:** drag a divider. Double-click a divider to even it out.
- **Change view:** use the toolbar picker or ⌘1–⌘4. These change the view in the focused pane.
- **Move to a window:** ⌥⌘N moves the focused pane into its own window. The window shares the document and cursor, and its panes can split and move again.
- **Close:** ⌥⌘W closes the pane.
- **Pane handle:** rest the pointer in a pane's top-left corner and its traffic lights appear. Red closes the pane, yellow splits it (⌥-click or right-click to split down), green moves it to a new window. The capsule next to them switches the view. While hidden, the handle doesn't take clicks, so text under the corner stays selectable.
- **Saved layout:** the main window's layout is restored at next launch.

### Pseudocode editor

The pseudocode is a read-only editor. It has a normal caret, selection, ⌘F find and copy.

- **Rename:**
  - Put the caret in a variable, parameter, global, function or label and type. Only that name is edited.
  - Return or Enter also start a rename, and so does double-clicking a name. Return commits the rename, and so does moving the caret away. Esc cancels.
  - Renamed locals belong to their function. Globals, functions and labels are renamed program-wide.
  - Renamed tokens are dotted-underlined. Right-click a renamed token and choose **Restore** to get the generated name back.
- **Comment:** type `;` on any line to add a `//` comment, attached to that line's instruction. Return saves it. An empty comment removes it. Return on an existing comment line edits that comment.
- **Navigate:**
  - ⌘-click a name, or press ⌘↓ on it, to go to its definition.
  - The listing follows the caret. Clicking in the listing moves the caret to the matching line.
  - The token under the caret is framed, and other uses of the same name are tinted.

All edits go through the program's undo stack (⌘Z), which is shared with attached agents. Edits are saved to the project automatically.

### Bookmarks

- ⌘D toggles a bookmark at the cursor.
- ⇧⌘D opens the bookmark editor. There you can add a note and tags. Tags are lower-cased, and spaces become dashes. Tags already in use are offered as suggestions.
- The Bookmarks tab shows tag chips with counts. Selecting several chips shows only bookmarks that have all of those tags. The sidebar search also matches notes and tags.

### Tools menu

Each tool opens in its own window for the current binary. A tool's windows tab together and close with the binary's document.

| Tool | Shortcut | What it does |
|---|---|---|
| Debugger | ⌥⌘Y | Drives LLDB: launch or attach, breakpoints at See's static addresses with the ASLR slide applied, stepping, registers, backtrace |
| Emulator | ⌥⌘E | Runs a function in the p-code emulator, with arguments, call policies and a trace |
| Patches | ⌥⌘P | Assembles instructions and patches them in (undoable), and exports a re-signed copy |
| Signatures | ⌥⌘G | Creates and applies `.seesig` function-signature databases |
| Compare Binaries | ⌥⌘B | Diffs two binaries, function by function, down to instruction-level diffs |
| Script Console | ⌥⌘J | Runs JavaScript against the tool layer (`see.tools.*`) |

Each tool is also available headless as MCP tools and as CLI commands: `see debug`, `see emulate`, `see patch`, `see sigs`, `see diff`, `see script` and `see cache`. See [docs/](docs/).

## Headless CLI

```bash
see info /bin/ls
```

```bash
see decompile /bin/ls --function main
```

```bash
see decompile /usr/lib/dyld --all --out out/
```

```bash
see call bookmark '{"binary_id":"…","address":"main","tags":["crypto","todo"]}'
```

```bash
see mcp
```

- `see decompile --all --out <dir>` can resume and writes `manifest.json`.
- `see mcp` serves MCP over stdio.
- `see mcp --attach` attaches to the running app, so the agent and the user share cursor, edits and undo.

`see tools` lists every tool. The CLI, the MCP server and scripts all call the same tool layer (`Sources/SeeTools`).

### Tool additions in this release

- `bookmark`: accepts `tags`. When updating, omitted note and tags keep their values.
- `list_bookmarks`: filters with `tags`; a bookmark must carry all of them.
- `list_bookmark_tags`: lists the tags in use.
- `rename_variable`: renames a decompiler local or parameter in one function, the same edit as renaming in the pseudocode editor.

## Architecture

| Layer | Module |
|---|---|
| Ghidra C++ decompiler + SLEIGH, C ABI bridge | `CSeeGhidra` |
| Mach-O (fat, chained fixups, ObjC, exports), raw | `SeeLoaders` |
| SLEIGH engine pool, p-code | `SeeSleigh` |
| Parallel analysis, program model, undoable edits | `SeeAnalysis` |
| Decompiler facade + pluggable backends | `SeeDecompiler` |
| Tools, workspace, project store | `SeeTools` |
| MCP server (stdio + app attach socket) | `SeeMCP` |
| App UI | `SeeUI`, `App/` |

The decompiler is modular. `DecompilerBackend` is the only contract. Ghidra is one backend, and a custom engine can be registered next to it with `Decompiler.register(_:)`.

The facade adds things the backends don't know about:

- caching with per-function dependency invalidation;
- local-variable renames;
- user names for globals.

See [PLAN.md](PLAN.md) for the full design and milestones. Notes on each M7 subsystem are in [docs/](docs/).
