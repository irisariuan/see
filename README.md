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

Each window is a tree of panes. A pane shows one of seven views: Disassembly, Pseudocode, Graph, Hex, Call Graph, Proximity or P-code (raw or high p-code, see [docs/decompiler-controls.md](docs/decompiler-controls.md)).

- **Split:** ⌘\ splits side by side, ⇧⌘\ splits stacked. Splits nest up to 8 levels deep.
- **Resize:** drag a divider. Double-click a divider to even it out.
- **Change view:** use the toolbar picker or ⌘1–⌘6. These change the view in the focused pane.
- **Line numbers:** toggle **View → Show Line Numbers** for Disassembly and Pseudocode.
- **Move to a window:** ⌥⌘N moves the focused pane into its own window. The window shares the document and cursor, and its panes can split and move again.
- **Close:** ⌥⌘W closes the pane.
- **Pane handle:** rest the pointer in a pane's top-left corner to reveal the traffic lights. Drag the lights onto another pane in the same window to swap their positions. Click red to close, yellow to split (⌥-click or right-click to split down), or green to move the pane to a new window. The capsule next to the lights switches the view.
- **Saved layout:** the main window's layout is restored at next launch.

### Graphs

There are three graph panes: the control-flow **Graph** (⌘3, or Space in the listing), the **Call Graph** (⌘5) and the **Proximity** browser (⌘6, ⌥⇧⌘P). See [docs/graphs.md](docs/graphs.md).

- **CFG:** loop back-edges are orange, dashed and labelled. ⌘-click blocks to select several, then **Group…** to collapse them into one titled node. Double-click the group to expand it again. Right-click a block to give it a colour tag, or to highlight every path from or to it. Groups and colours are undoable and saved in the project.
- **Proximity browser:** shows what references an address (function, global, string) and what it references, code and data. Expand nodes either way with the chevrons. **Path to…** finds the shortest reference chain between two nodes.
- **Overview:** M, or **View → Show Graph Overview**, shows a minimap. Space in a graph returns to the listing.
- **Export:** **File → Export Graph…** (⌥⇧⌘E) writes DOT, GML or JSON, or an SVG or PDF image of the view.

### Pseudocode editor

The pseudocode is a read-only editor. It has a normal caret, selection, ⌘F find and copy.

- **Rename:**
  - Put the caret in a variable, parameter, global, function or label and type. Only that name is edited.
  - Return or Enter also start a rename, and so does double-clicking a name. Return commits the rename, and so does moving the caret away. Esc cancels.
  - Renamed locals belong to their function. Globals, functions and labels are renamed program-wide.
  - In a demangled Swift name, only the entity name is editable. In `protocol witness for Swift.Hashable._rawHashValue(seed: Swift.Int) -> Swift.Int in conformance Search.AIProvider : Swift.Hashable` you edit `Swift.Hashable._rawHashValue`; the prefix, signature and conformance stay. The Rename sheet (N) shows that context around the field.
  - Renamed tokens are dotted-underlined. Right-click a renamed token and choose **Restore** to get the generated name back.
- **Comment:** type `;` on any line to add a `//` comment, attached to that line's instruction. Return saves it. An empty comment removes it. Return on an existing comment line edits that comment.
- **Navigate:**
  - ⌘-click a name, or press ⌘↓ on it, to go to its definition.
  - The listing follows the caret. Clicking in the listing moves the caret to the matching line.
  - The token under the caret is framed, and other uses of the same name are tinted.
- **Integer constants:** right-click a literal and choose **Show Constant As**. The menu previews hexadecimal, binary, decimal, and signed or unsigned widths.
- **Decompiler controls:** right-click to split or merge variables, choose a union member, override a call, or open the signature editor (return type, parameters, calling convention, varargs, no-return, inline). See [docs/decompiler-controls.md](docs/decompiler-controls.md).

All edits go through the program's undo stack (⌘Z), which is shared with attached agents. Edits are saved to the project automatically.

### Analysis options

Auto-analysis is a registry of analyzers (symbols, function starts, Objective-C and Swift metadata, disassembly, constant references, non-returning functions, strings and any that plugins add). Each analyzer can be turned on or off and has typed options.

- **Analysis → Options…** (⌥⇧⌘A) sets them for the binary. They are saved in its project. **Settings → Analysis** sets the defaults and can ask before analysing each binary that opens.
- **Analysis → Re-analyze Program** (⌃⌘R), **Re-analyze Function** and **Re-analyze Selection** run analysis again. **One Shot** runs a single analyzer once.
- Re-runs keep your names, comments, types and the functions you defined or undefined. Each re-run that changes something is one ⌘Z.
- Progress and **Cancel** are in the toolbar's activity popover.

CLI: `see analyzers`, `--analyzers`, `--disable-analyzer`, `--enable-analyzer`, `--analysis-option`, `--no-analysis`. Tools: `list_analyzers`, `set_analysis_options`, `reanalyze`. See [docs/analysis.md](docs/analysis.md), which also explains how to register an analyzer.

### Bookmarks

- ⌘D toggles a bookmark at the cursor.
- ⇧⌘D opens the bookmark editor. There you can add a note and tags. Tags are lower-cased, and spaces become dashes. Tags already in use are offered as suggestions.
- The Bookmarks tab shows tag chips with counts. Selecting several chips shows only bookmarks that have all of those tags. The sidebar search also matches notes and tags.

### Defining code and data

Tell analysis what bytes are, as in IDA or Ghidra. Select a listing row and press a key:

| Key | Action |
|---|---|
| **C** | Disassemble from here (a code flow; **Define Function** creates a function) |
| **D** | Cycle data size: byte → word → dword → qword |
| **A** | Make a string (C or UTF-16, guessed from the bytes) |
| **\*** | Make an array (asks for the count) |
| **U** | Undefine: back to raw bytes |

**Set Type at Address…** types the bytes with any C type from the archive, such as `struct stat` or `char *[4]`. These actions are also in the row's context menu, under **Annotate → Code and Data**, and in the command palette.

- **In the listing:** structs show indented members that you can collapse. Arrays show element indexes, strings are quoted, and pointers show their target's name.
- **In analysis:** analysis never disassembles over defined data, and pointers inside items become cross references.
- **Undo and saving:** all of this is undoable and saved with the project.
- **Listing scope:** the listing now shows data sections too.

Agents use `define_code`, `define_data`, `undefine` and `list_data_items`. See [docs/data-definition.md](docs/data-definition.md).

### Stack frames

**Annotate → Edit Stack Frame…** (⌃K, also in the listing's context menu, the command palette and the inspector) opens the frame of the current function: locals, saved registers, the return address and incoming stack arguments by offset from the entry stack pointer, with gaps and the instructions that read, write or take the address of each member.

- **Edit:** rename, retype with a C type (`char[32]`, `struct stat`), resize, define arrays and structs in the frame, delete, or mark a member as an argument. Edits are undoable and saved.
- **Listing:** stack operands show member names, `[sp, #0x28]` → `[sp, #var_28]` or your name. The inspector lists the members the selected instruction touches.
- **Decompilers:** names and types reach Ghidra and the native backend, and renames or retypes in the pseudocode show up in the frame.

Agents use `get_stack_frame`, `set_stack_variable` and `delete_stack_variable`; the CLI has `see frame`. See [docs/stack-frames.md](docs/stack-frames.md).

### Operand and listing annotations

Name constants, show struct members, and mark up lines, as in IDA or Ghidra. Select an instruction and press a key:

| Key | Action |
|---|---|
| **M** | Set Equate…: name a constant. Suggests enum members and `#define`s with the same value. Can apply to every use in the function. |
| **T** | Struct Offset…: show a displacement as `stat.st_size`, `pt.in.b`, `pt.arr[1]` or `-node.link` |
| **H** / **R** / **O** | Decimal ↔ hex, character (`'A'`), offset (a symbol name) |
| **-** / **~** | Negate, bitwise invert |

- **Pseudocode:** equates show there too. The Ghidra engine prints them through its equate symbols, and an overlay covers the native backend. Struct offsets print as `offsetof(T, member)`.
- **Colours:** the row's **Colour** menu tints a line or a whole function, and the navigator shows a function's colour. Graph blocks keep their colour tags.
- **Comments:** besides `;` comments there are **repeatable** comments (shown at every reference), **pre** and **post** comments (lines above and below), and **plate** comments (a framed block, above the header at a function entry).
- **Where to find them:** the row's context menu, **Annotate → Operand and Line**, and the command palette.

All of these are undoable and saved with the project. Agents use `set_equate`, `list_equates`, `suggest_equates`, `set_struct_offset`, `set_operand_format`, `set_color`, `list_annotations` and `set_comment` with `kind`. See [docs/annotations.md](docs/annotations.md).

### Memory map

**Tools → Memory Map** (⌥⌘L) lists the program's memory blocks, like Ghidra's Memory Map or IDA's Segments. You can change them:

- **Add a block:** uninitialised RAM, BSS or MMIO, a fill byte, or a range of the file.
- **Load another file at an address:** for example a bootloader and an application, or a ROM and a RAM dump.
- **Change a block:** split, merge, move (rebase), rename or delete it.
- **Set attributes:** R/W/X, volatile (memory-mapped I/O), overlay (its own address space), or SLEIGH context, such as a Thumb region on ARM.
- **Import a CMSIS-SVD file:** this creates peripheral blocks, struct types, labels and register comments.

Every change is one undo step and is saved in the project. The listing and the navigation band update at once, and the panel offers to re-analyse the changed range. The decompiler keeps every access to volatile blocks.

Intel HEX and S-record files open with the full language picker and a base address.

CLI: `see memmap`. Tools: `list_memory_blocks`, `add_memory_block`, `edit_memory_block`, `split_memory_block`, `merge_memory_blocks`, `delete_memory_block`, `load_file_at` and `import_svd`. See [docs/memory-map.md](docs/memory-map.md).

### Importing and exporting analysis

File → Import Analysis… reads names, comments, bookmarks, types, prototypes and data definitions from a Ghidra XML export, an IDC script, an IDA database (`.idb`/`.i64`: names, comments and functions) or a Binary Ninja database (`.bndb`, heuristic). The whole import is one undo step. File → Export Analysis… writes BinExport v2 for BinDiff, Ghidra XML, an IDC script or an IDAPython script. CLI: `see import-analysis`, `see export-analysis`. Tools: `import_analysis`, `export_analysis`. See [docs/interop.md](docs/interop.md).

### Project files (`.seeproj`)

**File → Save Project As…** (⇧⌘S) writes a `.seeproj` file. It holds names, comments, bookmarks, types, constant formats, byte patches and the undo/redo history.

- Open a `.seeproj` like any document. See loads the binary it was saved from, restores the annotations, and ⌘Z / ⇧⌘Z continue where you left off.
- Edits made while a project is open save into that `.seeproj`, not into the automatic project.
- The binary is found by its bookmark, then its saved path, then a file of the same name next to the project. If the binary has changed since the project was saved, See refuses to open it.
- Up to 5,000 undo and 5,000 redo steps are kept. Every automatic project also keeps its history now.
- Agents: `save_project` writes a `.seeproj`, and `open_binary` with a `.seeproj` path opens one.

### Tools menu

Use **Tools** in the document toolbar or menu bar to open a resizable panel below the code panes. Switch tools from the toolbar while keeping open tool state. The window button also opens a tool in a separate window.

| Tool | Shortcut | What it does |
|---|---|---|
| Type Editor | ⌥⌘T | Edits structure and union layouts and accepts C declarations. |
| Debug Info | ⌥⌘U | Browses DWARF functions and types from the binary or a matching dSYM. Applies names and imports types into the project. |
| Debugger | ⌥⌘Y | Drives LLDB: launch or attach locally, connect to gdb-remote stubs (gdbserver, qemu `-g`, OpenOCD, J-Link, debugserver) or LLDB platforms, or open a core file (**File → Open Core File…**: Mach-O, ELF, minidump). Breakpoints at See's static addresses with the slide applied, stepping, registers, backtrace. Recent remote targets are remembered |
| Emulator | ⌥⌘E | Runs a function in the p-code emulator, with arguments, call policies and a trace |
| Patches | ⌥⌘P | Assembles instructions and patches them in (undoable), and exports a re-signed copy |
| Signatures | ⌥⌘G | Creates and applies `.seesig` function-signature databases |
| Similarity | ⌥⌘M | Finds similar functions in a local corpus of indexed binaries, compares pseudocode side by side, and applies names, prototypes and comments one at a time or in batch ([docs](docs/similarity.md)) |
| Compare Binaries | ⌥⌘B | Diffs two binaries, function by function, down to instruction-level diffs |
| Version Tracking | ⌥⌘V | Correlates an annotated build (`.seeproj` or binary) with this one and carries its names, signatures, locals, comments, bookmarks, labels and types over, one undo step per apply ([docs/version-tracking.md](docs/version-tracking.md)) |
| Scanners | ⌥⌘X | YARA rules (native engine, bundled packer/compiler/crypto sets) and FindCrypt-style crypto constants; click a hit to go to it ([YARA](docs/yara.md), [crypto constants](docs/analysis.md#crypto-constants)) |
| Script Console | ⌥⌘J | Runs JavaScript or Python against the tool layer (`see.tools.*`) |
| Plugins | ⌥⌘K | Plugin panels (tables, trees, text), running analysis passes with progress and Cancel, plugin output |

Click the gutter beside an instruction or a linked pseudocode line to toggle a breakpoint.
The Emulator and Debugger share those breakpoints. The Emulator uses them on the next run,
and the Debugger uses them at launch and when execution resumes from a stop.
Right-click code and use **Code Tools** to open the Emulator, Debugger, Patches, or Debug Info at that address.
Swift types are no longer a tool: they live in the navigator's **Swift** segment (⌥⌘S).
Signature, similarity and diff matches follow the selected function, and console scripts receive the cursor
address as `see.selectedAddress` (`see.selected_address` and `see.here()` in Python).

### Python and plugins

Scripts can be Python 3 as well as JavaScript: `see run script.py`, the console's language switch,
or `run_script` with `language: "python"`. Python runs in your own `python3`, so your packages
import as usual, with a bundled `see` package (`see.tools.*`, `see.current()`, and IDA-style
`here()`, `get_name`, `set_name`, `xrefs_to`, `decompile`). See [docs/python.md](docs/python.md).

Plugins are folders with a `plugin.json` in `~/Library/Application Support/See/Plugins`. A plugin
(JavaScript or Python) can add menu and palette commands, address context-menu actions, analysis
passes that run after auto-analysis, panels, hooks (open, rename, cursor move, analysis done) and
tools that agents and the CLI can call. Each plugin asks once before it runs; manage them in
**Settings → Plugins** or with `see plugins`. See [docs/plugins.md](docs/plugins.md) and
[Examples/plugins](Examples/plugins).

The headless CLI and MCP server expose the same analysis tools. See [docs/](docs/) for commands and tool arguments.

### Binary formats, metadata and bytes

- **Processors.** 17 SLEIGH families from Ghidra 12.2 are bundled (114 languages): x86/x86-64/16-bit, ARM (all versions, LE/BE), AArch64 (LE/BE), MIPS (32/64, microMIPS), PowerPC (32/64, LE/BE), RISC-V, SPARC, 68000, AVR8, MSP430, SuperH, V850, 8051, Xtensa, TriCore and eBPF. ELF/PE/Mach-O loaders pick the language from Ghidra's `.opinion` files; raw files open with **File → Open As…** (⇧⌘O), `--language`/`--compiler`, or `open_binary` `language`. `see languages` / `list_languages` list them. See [processors](docs/processors.md).
- See loads Mach-O, ELF, native Windows PE and raw binaries. The window subtitle shows the format, architecture and file type, for example `Mach-O · arm64e · executable`. PE images can be rebased to any load address (`--base`, or `base` in `open_binary`), and their PDBs are read natively to name functions and globals and to import types (`see pdb`, `pdb_*` tools). It also opens COFF objects (`.obj`, bigobj) and Mach-O `.o` files with their relocations applied, `ar` archives (`.a`, `.lib`, universal static libraries) one member at a time, Apple kernelcaches (IMG4/IM4P, LZFSE or LZSS) and kernel collections one kext at a time, and Intel HEX / S-record firmware; WebAssembly modules get a native listing ([other formats](docs/formats.md)). Electron apps and `app.asar` archives open in an Electron navigator (file tree, JS as text, native addons as binaries, fuses and a security summary; [Electron](docs/electron.md)). .NET assemblies (managed and mixed-mode) open as PE files with their CLI metadata parsed and CIL disassembled natively: a .NET navigator tab, CIL in the listing, managed xrefs, `see dotnet` and `dotnet_*` tools ([.NET](docs/dotnet.md)). The app asks which member to open, or which processor to use for firmware and unrecognised files. See the [ELF loader](docs/elf.md), [PE loader](docs/pe.md), [DWARF and dSYM](docs/dwarf.md) and [PDB](docs/pdb.md) documentation.
- **Navigator segments.** View → Navigator switches segments with ⌃⌘1–⌃⌘9: Functions, Symbols, Strings, Imports, Objective-C, Swift, C++, Types and Bookmarks.
  - **Objective-C** expands classes, categories and protocols. Select a method to jump to its implementation. [Metadata](docs/metadata.md)
  - **Swift** (⌥⌘S) groups types by module and kind. Expand a type to see its fields or cases, vtable methods, overrides, protocol requirements and conformances. Select a row to go to its address.
  - **C++** shows classes recovered from RTTI (Itanium typeinfo and vtables on Mach-O and ELF, MSVC RTTI on PE) as an inheritance tree. Expand a class to see derived classes, each vtable with its slots, and constructors, destructors and methods. Works on stripped binaries. [C++](docs/cpp.md)
  - **Types** lists the project's type archive: recovered structures, imported headers and debug info types. Select a type to open it in the Type Editor.
- **Readable names.** Swift classes registered with the Objective-C runtime show their Swift names everywhere, for example `-[Calculator.CalculatorView viewDidLoad]` instead of `-[_TtC10Calculator14CalculatorView viewDidLoad]`. The inspector shows the raw name.
- **Inspector.** For the selected address the inspector adds:
  - the owning Objective-C class and method, or the Swift type with its vtable slot, override or protocol witness. Click the type to reveal it in the Swift navigator;
  - for C++, the owning class and vtable slot of a virtual function, a structor's kind, or the class of a vtable, typeinfo or RTTI descriptor. Click the class to reveal it in the C++ navigator;
  - DWARF source file and line, the function's declaration and parameters (when debug info is loaded);
  - binary facts: segment and section, exported or local symbol, entry point, import thunks and pointers, and relocations at the address;
  - the data type at the address with its fields and values. Use **Edit Type…** or **Set Type…** to change it.
  - With the pseudocode caret on a local or parameter, a variable section shows its type with **Retype…** (⇧⌘Y), **Recover Structure**, and a button that opens the structure it points to.
- **Debug info.** When See finds a matching dSYM or embedded DWARF, a banner above the panes offers **Apply Debug Info**. It names unnamed functions and globals (undoable) and turns on source lines. The banner does not block the window. The sidebar footer shows where the debug info came from.
  - **File → Load Symbols…** (⌥⌘O) picks a dSYM bundle or DWARF file. **File → Import C Header…** imports a header's types into the archive.
  - **View → Show Source Lines** annotates instructions that start a source line with `▸ file.c:42`.
- **Go and Rust.** Go binaries, stripped or not, are named from their pclntab. They get source lines without DWARF, recovered type descriptors and itabs, `{ptr, len}` strings, and decompile with Ghidra's Go register-ABI compiler spec (`go_info`, `go_types`). Rust symbols, legacy and v0, are demangled everywhere. **Settings → General → Rust names** hides their hashes. `rust_info` reports the rustc version or commit and panic locations. [Go and Rust](docs/go-rust.md)
- **Types in pseudocode.** ⌘-click a structure type, or right-click it and choose **Edit Type…**, to open it in the Type Editor. Right-click a local or parameter for **Retype…** and **Recover Structure…**. Recovery infers the layout, applies the pointer type and opens the result. Use ⌘Z to undo. [Types and recovery](docs/types.md)
- **Type libraries.** Imports are typed out of the box: when analysis finishes, See applies the type libraries that fit the binary (libc/POSIX, pthread, dispatch, the Objective-C runtime, CoreFoundation, CommonCrypto and Security generated from the local macOS SDK; Linux glibc; Windows kernel32, user32, advapi32, ntdll and ws2_32), so calls like `getopt_long(argc, argv, …)` or `CreateFileW(…)` decompile with typed arguments. One undoable edit, recorded in the project. **Libraries…** in the Types navigator adds or removes libraries; `see til build` makes `.seetil` libraries from your own headers. [Type libraries](docs/type-libraries.md)
- **Hex.** Open **Hex** with ⌘4 for synchronized hex and ASCII views, byte or text search with ⌘F, and a data inspector. Enable **Allow Editing** in the pane to overwrite bytes through undoable patches.
  - The hex view and the listing share the cursor and the selected byte range. Click an instruction to select its bytes in the hex view. Drag in the hex view to tint the matching listing rows.
  - **Navigate → Show in Hex** (⇧⌘H) and **Show in Disassembly** (⇧⌘L) reveal the cursor in a hex or listing pane, splitting one off if needed. Both are also in the context menus.
- **Command palette.** ⌘K lists document commands, including all of the above, with their shortcuts.

### Diagnostics

See records its own performance (launch time, analysis stages, decompile latency, main-thread hangs, memory), warnings and crash reports on your Mac, in `~/Library/Application Support/See/Diagnostics`. Nothing is uploaded, and nothing from the binaries you open is recorded: no file names, paths, symbols, strings, addresses or code. **Settings → Diagnostics** turns recording off, shows what was recorded, and exports or deletes it. [Diagnostics](docs/telemetry.md)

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

```bash
see run Examples/scripts/triage.py --binary /bin/ls
```

```bash
see plugins list
```

- `see decompile --all --out <dir>` can resume and writes `manifest.json`.
- `see decompile --all --export-c out.c` writes one C file and a header (`out.h`) with types, globals and every function. In the app, use **File → Export → C Source…**.
- `see mcp` serves MCP over stdio.
- `see mcp --attach` attaches to the running app, so the agent and the user share cursor, edits and undo.

In the app, **Settings → Agents → One-click setup** adds the server to Claude, Claude Code, ChatGPT/Codex, LM Studio, Cursor or VS Code.

`see tools` lists every tool. The CLI, the MCP server and scripts all call the same tool layer (`Sources/SeeTools`).

### Tool additions in this release

- `bookmark`: accepts `tags`. When updating, omitted note and tags keep their values.
- `list_bookmarks`: filters with `tags`; a bookmark must carry all of them.
- `list_bookmark_tags`: lists the tags in use.
- `list_members`: lists archive members, kernel collection entries and kernelcache entries; `open_binary` takes `member` (CLI: `see members FILE`, `--member`).
- `wasm_info`, `wasm_disassemble`: WebAssembly modules (CLI: `see wasm info|disasm`).
- `electron_info`, `asar_list`, `asar_extract`: Electron apps and ASAR archives: versions, fuses, ASAR integrity, webPreferences, native addons (CLI: `see electron info|ls|extract`; [Electron](docs/electron.md)).
- `cpp_classes`, `cpp_class`, `cpp_vtable_at`: C++ classes, bases, vtables and slots from RTTI (also `see cpp`). [C++](docs/cpp.md)
- `rename_variable`: renames a decompiler local or parameter in one function, the same edit as renaming in the pseudocode editor.
- `vt_create`, `vt_correlate`, `vt_matches`, `vt_accept`, `vt_apply_markup`: Version Tracking, with `see vt …` (for example
  `see vt port old.seeproj new/app --save-project new.seeproj`) to port a whole project to a new build headlessly. See
  [docs/version-tracking.md](docs/version-tracking.md).
- `graph_export`: exports a CFG (with the user's groups and colours), call graph or proximity graph as DOT, GML or JSON. See [docs/graphs.md](docs/graphs.md).
- `define_code`, `define_data`, `undefine`, `list_data_items`: define code and typed data (integers, floats, pointers, strings, arrays, struct instances) and turn it back into raw bytes ([docs](docs/data-definition.md)).
- `yara_scan`, `find_crypto`: YARA rules over the file or its sections, and crypto/hash/compression constants with labels and `crypto` bookmarks (also `see yara`, `see crypto`). See [docs/yara.md](docs/yara.md) and [docs/analysis.md](docs/analysis.md#crypto-constants).
- `list_analyzers`, `set_analysis_options`, `reanalyze`: analyzer options and re-runs ([docs/analysis.md](docs/analysis.md)). `open_binary` accepts `analyze`, `analyzers`, `disable_analyzers` and `analysis_options`.
- `go_info`, `go_types`, `rust_info`: Go build info, types, itabs and C struct import; Rust compiler and panic metadata ([docs/go-rust.md](docs/go-rust.md)).
- `demangle`: also demangles Rust symbols; `hide_hash` drops Rust hashes.
- `list_type_libraries`, `load_type_library`, `apply_type_library`: bundled and installed type libraries; `see til` builds, inspects and applies them ([Type libraries](docs/type-libraries.md)).
- `set_equate`, `list_equates`, `suggest_equates`, `set_struct_offset`, `set_operand_format`, `set_color`, `list_annotations`, and `set_comment` with `kind` (repeatable, pre, post, plate): operand and listing annotations ([docs/annotations.md](docs/annotations.md)).
- `split_variable`, `merge_variables`, `set_union_field`, `override_call`, `set_function_flags`, `list_decompiler_overrides` and `export_c`: decompiler controls. All are undoable and persisted. See [docs/decompiler-controls.md](docs/decompiler-controls.md).
- `similarity_index`, `similarity_query`, `similarity_apply`, `similarity_corpus_info` (and `see sim index|query|apply|info|eval`): a local function-similarity corpus in the style of BSim and Lumina. Index named binaries, then recover names, prototypes and comments in stripped ones. See [docs/similarity.md](docs/similarity.md), which includes precision/recall measurements.
- `similarity_push`, `similarity_pull`, `team_server_status`, `team_project_sync` (and `see server serve|add-user|login|status`, `see sim push|pull`): an opt-in team server that shares function names, prototypes, comments and types, with token auth, per-user attribution and live project sharing. See [docs/team-server.md](docs/team-server.md).
- `get_stack_frame`, `set_stack_variable`, `delete_stack_variable`: stack frames (members, gaps, accesses; rename, retype, resize, delete). Undoable and persisted. See [docs/stack-frames.md](docs/stack-frames.md).

## Architecture

| Layer | Module |
|---|---|
| Ghidra C++ decompiler + SLEIGH, C ABI bridge | `CSeeGhidra` |
| Mach-O (fat, chained fixups, Objective-C and Swift metadata), ELF, PE, COFF objects, archives, kernelcaches, Intel HEX/S-record, raw; WebAssembly and .NET CLI metadata parsers and decoders | `SeeLoaders` |
| DWARF and dSYM debug information | `SeeDWARF` |
| Type archive, C declarations, structure recovery and type libraries | `SeeTypes` |
| SLEIGH engine pool, p-code | `SeeSleigh` |
| Parallel analysis (analyzer registry), program model, undoable edits | `SeeAnalysis` |
| Decompiler facade + pluggable backends | `SeeDecompiler` |
| Function-similarity features, LSH and the SQLite corpus | `SeeSimilarity` |
| Tools, workspace, project store | `SeeTools` |
| MCP server (stdio + app attach socket) | `SeeMCP` |
| App UI | `SeeUI`, `App/` |

The decompiler is modular. `DecompilerBackend` is the only contract. Ghidra is one backend, and a custom engine can be registered next to it with `Decompiler.register(_:)`.

A second built-in backend, `native`, is See's own Swift decompiler: pick it with `--backend native` (CLI), `backend: "native"` (MCP) or the pseudocode pane's backend menu, and see [docs/native-decompiler.md](docs/native-decompiler.md) for its pipeline and the speed/memory bench against Ghidra. Its optional deobfuscation passes (MBA simplification, opaque predicate removal, control-flow flattening recovery) are described in [docs/deobfuscation.md](docs/deobfuscation.md).

The facade adds things the backends don't know about:

- caching with per-function dependency invalidation;
- local-variable renames;
- user names for globals.

See [PLAN.md](PLAN.md) for the full design and milestones and [docs/](docs/) for subsystem documentation.
