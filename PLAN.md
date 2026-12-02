# See — native Swift disassembler/decompiler for macOS 26+

Working name **See** (from the folder name; can be changed). It is a native SwiftUI + AppKit app with:
- a built-in analysis engine,
- a Ghidra-class decompiler,
- a built-in MCP server,
- a headless CLI for agents and CI.

No Java anywhere.

---

## 1. Research summary (what we're borrowing)

| Source | What we take |
|---|---|
| **Ghidra 12.2** (Apache-2.0) | **SLEIGH** processor specs → p-code IR (~40 CPU families); the **C++ decompiler** (`funcdata`, `heritage` SSA, `coreaction`/`ruleaction` rule pipeline, `blockaction` structuring, `printc`); analyzer catalogue (function starts, noreturn, constant propagation, switch recovery, refs, DWARF, ObjC, Swift); program-DB model (address spaces, listing, symbols, refs, types, equates, bookmarks, transactional undo); p-code emulator; `analyzeHeadless` semantics. **Java parts get rewritten in Swift.** |
| **Hopper 6** | Mac-native UX: left navigator (Labels / Procedures / Strings), centre switching between Assembly, CFG and Pseudocode (side by side), context-adaptive inspector, ObjC/Swift awareness, patch + "produce new executable", bundled MCP helper launched over stdio. |
| **Binary Ninja 6 / IDA 9.4** | Tiered SSA IL exposed to users; analysis-pipeline "workflows"; type archives; command palette; FLIRT/WARP-style function signatures; GUI + headless MCP. |
| **ida-pro-mcp / GhidraMCP** | Tool shapes agents already know: `list_funcs`, `decompile`, `disasm`, `xrefs_to`, `rename`, `set_comment`, `set_type`, `find_bytes`, `int_convert`. Explicit DB handle on every call. Cursor pagination with hard caps. |
| **REA** | Agent-first contract: provenance marking of untrusted target content (`_meta.provenance.untrusted_content`), budgeted outputs with a summary plus a pager instead of truncation, content-addressed evidence IDs, typed errors with remediation, unknowns ledger, `batch_decompile`. Its weaknesses are external engines, process bridges, cold starts, ~290 tools and memory-only evidence. **See fixes these by being one in-process engine with an on-disk index and about 40 focused tools.** |
| **Apple (macOS 27.2 SDK, verified)** | Liquid Glass: standard `NavigationSplitView` + `.inspector` float in glass; glass only on the controls layer, never on content; `ToolbarItemGroup`/`ToolbarSpacer`/`sharedBackgroundVisibility`; `backgroundExtensionEffect()` on detail content; `GlassEffectContainer` for custom glass; `NSSplitViewItem.automaticallyAdjustsSafeAreaInsets`; `.glass`/`.glassProminent` buttons; Icon Composer `.icon`. Swift 6.4 with MainActor default isolation, `@concurrent` for CPU work, `Sendable` model types. |

---

## 2. Architecture

```
┌──────────────── See.app (SwiftUI + AppKit, MainActor) ────────────────┐
│ Navigator │ Listing / CFG / Pseudocode / Hex (split) │ Inspector     │
│           │ Agent activity strip (live MCP calls, shared cursor)      │
└──────────────┬───────────────────────────────────────────────────────┘
               │ SeeUI (view models, @Observable)
┌──────────────▼───────────────┐   ┌──────────────────────────────────┐
│ SeeTools  (one tool registry)│◄──┤ SeeMCP  (stdio / UDS-attach /    │
│ typed requests → typed results│   │ loopback HTTP; swift-sdk 0.12.x) │
└──────────────┬───────────────┘   └──────────────────────────────────┘
               │                    ▲  `see` CLI (swift-argument-parser)
┌──────────────▼──────────────────────────────────────────────────────┐
│ SeeAnalysis  — Program DB, analyzers, scheduler, incremental invalid.│
├──────────────────────────────────────────────────────────────────────┤
│ SeeDecompiler — Swift façade over Ghidra C++ decompiler (C++ interop)│
│ SeeSleigh     — SLEIGH runtime (C++) + Swift p-code types            │
├──────────────────────────────────────────────────────────────────────┤
│ SeeLoaders — Mach-O (fat, chained fixups, stubs), ELF, PE, raw       │
│ SeeCore    — mmap'd BinaryImage, Address/AddressSpace, Span parsing  │
└──────────────────────────────────────────────────────────────────────┘
```

### Modules
Each module is a SwiftPM target. Model and engine targets are `nonisolated` and `Sendable`.

- **SeeCore**
  - `BinaryImage` maps the file with mmap; parsing is zero-copy, through `RawSpan`/`Span`.
  - Typed `Address(space, offset)`.
  - Interval maps and compact sorted arrays.
- **SeeLoaders** (native Swift, no deps)
  - Mach-O: fat/universal, LC_FUNCTION_STARTS, chained fixups, binds and rebases, stubs and imports, exports trie, ObjC/Swift sections, code signature.
  - ELF and PE come in phase 6.
  - The dyld shared cache comes later.
  - Parser references: Ghidra's loaders and MachOKit (MIT). I write it ourselves to keep it zero-copy.
- **SeeSleigh** — vendored Ghidra C++ SLEIGH runtime plus the native `slgh_compile`.
  - `.slaspec` files are compiled to `.sla` **at build time with the C++ compiler**, so no Java is involved.
  - Swift wrapper: `decode(at:) -> Instruction` (mnemonic, operands, length, flow), `lift(at:) -> [PcodeOp]`.
  - This is one engine for both disassembly and the IR on every architecture.
  - Hot paths use an instruction cache keyed by address and context.
- **SeeDecompiler** — the vendored Ghidra C++ decompiler, driven in-process through Swift 6 C++ interop. Swift implements the callbacks that Ghidra's Java side normally provides: `Architecture`, `LoadImage`, symbol `Scope`, type factory, comment DB and constant pool. There is no IPC and no XML round-trip.
- **SeeAnalysis** — **the Ghidra Java analyzers, ported to Swift**:
  - the program DB;
  - an analysis scheduler built as a priority queue of analyzer jobs.

  The analyzers:
  - entry and symbol seeding
  - function starts (Mach-O metadata, then symbols, then a prologue pattern search)
  - recursive-descent disassembly
  - non-returning function propagation
  - constant propagation and operand refs over p-code
  - switch and jump tables (using the decompiler's jumptable recovery)
  - stack frames and calling conventions (`.cspec`)
  - ASCII/UTF-16/CFString strings
  - ObjC class/selector/ivar/protocol metadata and `objc_msgSend` target resolution
  - Swift type descriptors and metadata, demangling through `swift_demangle` in libswiftCore
  - DWARF (phase 6)
- **SeeTools** — the one registry of operations, used by the GUI command palette, the CLI subcommands and MCP. Each tool has a typed `Codable` input and output, a JSON Schema, annotations (`readOnly`, `destructive`, `idempotent`) and an output budget.
- **SeeMCP** — MCP server on the official `modelcontextprotocol/swift-sdk` (0.12.x, spec 2025-11-25). It is designed around **stateless handles** (`binary_id` on every call) so it can move to the 2026-07-28 stateless spec cheaply.
- **SeeUI / See.app** — SwiftUI scenes; AppKit for the heavy views.
- **see (CLI)** — `AsyncParsableCommand` subcommands over SeeTools.

### Ghidra porting stance
| Component | Approach |
|---|---|
| Decompiler (C++) | **Vendor as-is** and integrate via C++ interop. It is already native. r2ghidra shows it embeds cleanly. |
| SLEIGH runtime + compiler (C++) | **Vendor as-is**; compile `.sla` at build time. |
| Program DB, analyzers, loaders, `.cspec`/`.pspec`/`.ldefs` parsing, p-code emulator, SLEIGH assembler, function graph layout, data type manager (Java) | **Rewrite in Swift.** |
| UI, scripting (Java/Jython), BSim, Version Tracking, debugger | Replace with native equivalents (later phases). Version Tracking: `Sources/SeeVT`, see docs/version-tracking.md. |

---

## 3. Project storage & data model

- **`.seeproj` package:**
  - `analysis.sqlite` (SQLite C API directly, WAL mode, no ORM);
  - a security-scoped bookmark to the binary, plus its SHA-256 (an optional embedded copy);
  - a `cache/` folder for decompiled output keyed by function hash and analysis revision.
- **In-memory working set:** compact columnar `ContiguousArray`s for instructions, functions, refs and symbols, indexed by address with sorted arrays and binary search. SQLite is used for persistence and full-text search (FTS5 over names and strings), not for hot-path reads.
- **Edits** (rename, retype, comment, define or undefine code, patch) go through a `Transaction` that records an inverse operation. This drives:
  - `UndoManager` in the GUI;
  - the agent undo tools;
  - incremental invalidation, so only dependent functions are re-decompiled.
- **Analysis revisions:** every mutation bumps a revision number. Cached results carry the revision they were computed at, so stale results are never served.

---

## 4. Efficiency plan (designed in, not bolted on)

1. **Zero-copy I/O.** The file is mmap'd and parsed through `RawSpan`. No `Data` copies of segments.
2. **Parallel analysis.**
   - Per-function work (disassembly, lifting, decompiling) runs on one worker per active core (P and E), on dispatch threads rather than the cooperative pool. Work is handed out in small chunks from a lock-free cursor, so skewed function sizes and slower E-cores do not stretch the tail. Decompile batches start the largest functions first. Async entry points (`@concurrent`, cancellable) wrap these batches for the UI and agents.
   - Each worker gets its own decompiler `Architecture` instance, since the C++ decompiler is not thread-safe per instance. Engines are built in parallel: only the XML/p-code spec parsers stay behind the global creation lock.
   - DB writes for one change are batched into one transaction.
3. **Lazy plus prioritised work.**
   - `open` returns immediately. Auto-analysis runs in the background as a cancellable task. The engine pool serves borrowers by priority (interactive, normal, background), so the function on screen or requested by an agent gets the next free engine, and analysis workers hand their engine over between chunks.
   - Decompilation runs on demand and is cached in an LRU in memory plus on disk.
4. **Incremental invalidation.** A rename or retype marks only the dependent functions (callers, xref users) dirty; it does not trigger full re-analysis.
5. **Virtualised UI.**
   - The listing is a custom layer-backed `NSView`: Core Text line rendering, draws only visible rows, fixed row height, its own line index with O(log n) address↔row mapping, and a glyph cache per token type.
   - Side lists use `NSTableView`/`Table` with lazy data sources.
   - The CFG view lays out off the main thread and draws with CALayers, with level-of-detail rendering when zoomed out.
6. **Hot-loop discipline.** No `Foundation` or existentials in decoders and analyzers. Use `@inlinable`, `InlineArray` and value types, with reusable buffers and no per-instruction allocation.
7. **MCP and CLI.**
   - Outputs are budgeted (about 10k tokens) and come back as a summary plus an exact `next` cursor, never truncated without notice.
   - Batch tools (`decompile_many`, `rename_many`) avoid round-trips.
   - Results are content-addressed, so repeated calls hit the cache.
8. **Measured.**
   - `os_signpost` intervals on every pipeline stage.
   - A hidden `see bench` command times load, each analysis stage and decompile-all on real binaries and prints an analysis fingerprint (see [docs/performance.md](docs/performance.md)).
   - Starting budgets, tuned once real baselines exist: open plus initial auto-analysis of a 50 MB arm64 Mach-O under about 10 s on M-series hardware; median single-function decompile under 50 ms; listing scroll at 120 fps.

---

## 5. UI — macOS 26+ Liquid Glass

- **Window:** the document scene is a `NavigationSplitView`.
  - **Sidebar** (floating glass, standard). A segmented navigator for Procedures, Symbols, Strings, Imports/Exports, Segments, ObjC, Swift and Bookmarks, with `.searchable` filtering backed by FTS.
  - **Detail** (content layer, opaque, no glass). Listing, CFG, Pseudocode and Hex are switchable or shown side by side in synchronised split panes. A shared cursor links them: clicking pseudocode highlights the matching instructions.
  - **Inspector** (`.inspector`, glass). Context-adaptive: instruction encoding and p-code, xrefs to and from, function signature and locals editor, type info, comments, colour tags.
- **Toolbar.**
  - Grouped `ToolbarItemGroup`s, at most 3: navigation (back/forward), view mode (segmented), analysis status.
  - One `.glassProminent` trailing action, on demand.
  - Icon-only, each with an accessibility label.
- **Detail content** uses `backgroundExtensionEffect()` and `NSSplitViewItem.automaticallyAdjustsSafeAreaInsets` so text never hides under the floating sidebar or inspector.
- **Overlays.**
  - Command palette (⌘K) and Go to address/symbol (G) use `GlassEffectContainer` popovers.
  - The agent-activity strip is a `safeAreaBar` at the bottom: it shows live MCP calls and lets you follow the agent's cursor.
- **System behaviour.**
  - `@Environment(\.appearsActive)` dimming.
  - Reduce Transparency and Increase Contrast tested.
  - Full keyboard navigation in IDA/Hopper style: `N` rename, `;` comment, `X` xrefs, `Space` toggles listing/CFG, `Tab` toggles asm/pseudocode, `C`/`D`/`U` code/data/undefine.
- **Other scenes.** A `Settings` scene (analysis options, MCP server toggle and token, fonts and themes). An Icon Composer `.icon` app icon.
- **APIs that need macOS 27.** These sit behind `#available(macOS 27, *)`: `NSView.cornerConfiguration` (concentric corners in AppKit views) and `NSGlassEffectView.effectIsInteractive`.

---

## 6. MCP server & headless mode

**Transports**
- `see mcp`: a stdio server running its own in-process engine (headless). This is the default for agents and CI.
- `see mcp --attach`: a stdio proxy to the **running GUI** over a Unix domain socket in Application Support (0600 permissions plus a token). Agent and human then share the same document, cursor and undo stack. This follows the Hopper pattern.
- Optional, off by default: a loopback Streamable HTTP server (127.0.0.1, bearer token, Origin validation) for clients that want a URL.

**Tool set** (~40 tools). Names follow ida-pro-mcp/GhidraMCP conventions so agents already know them.

| Group | Tools |
|---|---|
| Session | `open_binary` (returns `binary_id`), `list_binaries`, `close_binary`, `save`, `analysis_status`, `wait_for_analysis` (progress + task) |
| Overview | `binary_info`, `list_segments`, `list_imports`, `list_exports`, `entry_points` |
| Functions | `list_functions`, `search_functions`, `function_info`, `function_at` |
| Code | `disassemble`, `decompile`, `decompile_many`, `get_pcode`, `basic_blocks`, `cfg` |
| Xrefs/graph | `xrefs_to`, `xrefs_from`, `callers`, `callees`, `call_graph`, `call_path` |
| Data | `read_bytes`, `read_string`, `list_strings`, `search_strings`, `find_bytes`, `find_instructions` |
| Apple | `objc_classes`, `objc_class`, `swift_types`, `demangle` |
| Edit | `rename`, `rename_many`, `set_comment`, `set_function_signature`, `set_variable`, `declare_type`, `define_code`, `define_data`, `undefine`, `bookmark`, `undo`, `redo` |
| Utility | `int_convert`, `resolve` (name ↔ address), `current_location` (GUI attach only), `goto` (GUI attach only) |

**Contract rules (taken from REA and ida-pro-mcp)**
- `binary_id` is required on every call. There is no implicit global "current binary".
- Addresses are always strings (`"0x100003f20"`). Inputs also accept symbol names; outputs return both address and name.
- `structuredContent` plus an `outputSchema` per tool, and a one-line text summary.
- Lists use cursor pagination with defaults and hard caps. An over-budget result returns a summary plus a `next` cursor or a `see://` resource link.
- Every result that contains target-derived text carries `_meta.provenance.untrusted_content = true`.
- Typed errors: `invalid_argument` (with the field path), `not_found` (kept distinct from "not yet analysed"), `analysis_pending`, `timeout`, `capability_unavailable`. Each carries remediation text and a `retryable` flag.
- Annotations on every tool. Mutating tools are separate and marked `destructive`/`idempotent` honestly.
- Resources: `see://binary/{id}/info`, `.../function/{addr}/decompiled`, `.../segments`. Prompts: a few guided triage workflows.

**Headless CLI (`see`)**, an analogue of `analyzeHeadless`:
```
see analyze <file> [--project DIR] [--no-analysis] [--timeout s] [--jobs N]
see info|segments|functions|strings|imports <target> [--limit N --cursor C] [--format text|json|ndjson]
see disasm <target> (--at 0x… [--count N] | --function NAME)
see decompile <target> (--function NAME | --all --out DIR)   # resumable
see xrefs <target> --to 0x…
see run <target> script.js [-- args]                            # phase 7 (JavaScriptCore)
see mcp [--attach] [--http PORT]
```
- Records go to stdout; logs and progress go to stderr.
- Stable exit codes: 0 ok, 2 usage, 3 timeout, 4 not found.
- The CLI ships in `See.app/Contents/Helpers/see`, with an "Install Command Line Tool…" menu item that creates a symlink.
- Distribution is Developer ID with hardened runtime and **no App Sandbox**. This is the practical choice for a disassembler opening arbitrary files and for a CLI launched by agents.

---

## 7. Repository layout

```
see/
  Package.swift                 # all libraries + CLI + tests (swift-tools 6.2+)
  Sources/SeeCore, SeeLoaders, SeeSleigh(+CSleigh C++), SeeDecompiler(+CDecomp C++),
          SeeAnalysis, SeeTools, SeeMCP, SeeUI, see-cli
  Vendor/ghidra-decompiler/     # pinned Ghidra 12.2 C++ sources, Apache-2.0, NOTICE kept
  Processors/                   # .slaspec/.sinc/.cspec/.pspec/.ldefs (data, not Java)
  Plugins/SleighCompilePlugin   # SwiftPM build plugin: slgh_compile → .sla
  App/See.xcodeproj             # thin app target: scenes, assets, .icon, entitlements
  Tests/                        # Swift Testing; fixtures built by clang at test time
  Benchmarks/                   # package-benchmark suites
```
Processors to start with: **AArch64 (incl. Apple extensions), x86-64/x86, ARMv7/Thumb.** The others come along for free later, since each is just `.sla` data.

Third-party code:
- swift-sdk (MCP);
- swift-argument-parser;
- swift-log, swift-nio and swift-system, pulled in transitively by the MCP SDK;
- the vendored Ghidra C++ code.

No GPL code anywhere: no Keystone, Unicorn or binutils.

---

## 8. Milestones

| # | Deliverable | Done when |
|---|---|---|
| **M0** | Scaffolding: Package.swift, Xcode app shell with Liquid Glass split view, CI build, test and benchmark harness | Empty app launches; `see --help` works |
| **M1** | SeeCore + Mach-O loader + vendored SLEIGH, with `.sla` built natively; linear and recursive disassembly of arm64/x86-64 | `see disasm` matches `otool -tV` on fixtures |
| **M2** | Program DB, `.seeproj` persistence, analyzers (functions, refs, strings, noreturn, stubs/imports), parallel scheduler, undo transactions | `see analyze` on a real app binary; function count within a few % of Ghidra's |
| **M3** | GUI: virtualised listing, navigator, inspector, xrefs, go-to, rename/comment with undo, command palette | Usable for manual RE of arm64 Mach-O |
| **M4** | Decompiler integration (C++ interop, Swift Architecture callbacks), pseudocode view with linked cursor, CFG view, decompile cache | Pseudocode for fixtures matches Ghidra's |
| **M5** | SeeTools registry, MCP (stdio, GUI attach, optional HTTP), full CLI parity, provenance and budgets | An agent drives triage → decompile → rename end to end, headless and attached |
| **M6** | ObjC/Swift metadata analyzers, DWARF, ELF and PE loaders, hex view, type editor, struct recovery | Swift/ObjC apps show classes and methods |
| **M7** (later) | JavaScriptCore scripting, p-code emulator (Swift port), assembler and patching (Swift port of Ghidra's SLEIGH assembler), function signatures, binary diffing, LLDB debugger (SB API), dyld shared cache | — |

I propose building **M0 → M5** first as the vertical slice, then iterating.

---

## 9. Decisions I need from you

1. **Ghidra C++ code:** *(recommended)* vendor the Ghidra **C++** decompiler and SLEIGH runtime unchanged through Swift–C++ interop, and rewrite every **Java** part in Swift. The alternative is to rewrite the decompiler in Swift too, which is roughly 150k lines of C++ and many months of work before the pseudocode is good.
2. **Minimum OS:** *(recommended)* **macOS 26**, with macOS 27 extras behind `#available`. Documents use AppKit `NSDocument` hosting SwiftUI, which gives URL access for mmap. The alternative is **macOS 27 only**, which allows the new SwiftUI `DocumentGroup(viewer:makeReadableDocument:)` URL-reader API.
3. **Name:** keep "See" (CLI `see`)?
4. **Distribution:** Developer ID, unsandboxed (recommended), or the Mac App Store, which forces the sandbox and limits the CLI and MCP.
