# Auto-analysis and analyzers

Auto-analysis is a set of **analyzers** held in a registry (`AnalyzerRegistry`, `Sources/SeeAnalysis`). Each analyzer can be turned on or off, has typed options, and can be re-run on its own. This works like Ghidra's Auto Analysis dialog and IDA's analysis options.

With every built-in analyzer on and default options, the pipeline gives exactly the same output as the fixed pipeline it replaced. The `see bench` fingerprints for ls, dyld, Calculator, sqlite3 and Music are unchanged.

## Stages

Analyzers run stage by stage. Inside a stage they run by `priority` (lower first), then by `id`. Each analyzer runs after the analyzers it lists in `after`. The runner commits results between stages:

| Stage | What runs | What is committed when the stage ends |
|---|---|---|
| `seeding` | Names and function entry points from symbols and metadata (`context.names`, `context.functionSeeds`) | Automatic names, import stub functions |
| `disassembly` | Recursive descent creates functions, blocks, and call/jump/constant references | Functions (committed every round) |
| `functions` | Passes over whole functions (non-returning propagation) | Functions |
| `data` | Strings and other data passes. These run **beside** the reference index commit, so they must not read cross references | References, strings |
| `late` | Everything above is committed. Use the `Program` API. Plugin, type-library and RTTI analyzers belong here | — |

## Built-in analyzers

`see analyzers` and the `list_analyzers` tool list the analyzers with all their options.

| Id | Stage | Options |
|---|---|---|
| `symbols` | seeding | |
| `objc-methods` | seeding | |
| `metadata-names` | seeding | |
| `entry-points` | seeding | |
| `function-starts` | seeding | |
| `exception-handling` ([exceptions.md](exceptions.md)) | seeding (ELF, Mach-O, PE) | |
| `objc-blocks` | seeding | |
| `imports` | seeding | `noreturn-imports` (true) |
| `objc-stubs` | seeding (Mach-O) | |
| `disassembly` | disassembly | `max-instructions` (100000), `max-rounds` (64) |
| `constant-references` | disassembly | Runs inside descent. On its own (one-shot) it re-disassembles |
| `noreturn` | functions | `iterations` (4) |
| `strings` | data | `const-data` (true), `min-data-length` (5), `utf16` (true), `cfstrings` (true) |

Analyzers that support scope (`disassembly`, `constant-references`, `noreturn`, `strings`) can re-run on a function or an address range. A scoped run skips every other analyzer.

## Options

`AnalysisOptions` stores only the differences from the registry defaults:

- `enabled`: analyzer id → on or off.
- `values`: analyzer id → option key → value.

A new analyzer, or a changed default, therefore takes effect in old projects. Ids of analyzers that are not registered in this process, such as a plugin's, are kept unchanged.

The options for a binary are resolved in this order. The first one found wins:

1. An override for this open only: CLI flags, or `open_binary`'s `analyzers`, `enable_analyzers`, `disable_analyzers` and `analysis_options`. An override is not saved.
2. The options stored in the binary's project (the `.seeproj` file or the automatic project, in its `meta` table as `analysis_options`).
3. The workspace defaults. In the app these are **Settings → Analysis**.

## Re-runs

| Re-run | App | Tool | What it does |
|---|---|---|---|
| Whole program | Analysis → Re-analyze Program (⌃⌘R) | `reanalyze` | Runs the full pipeline again with the current options. Functions no analyzer produces any more are removed, and so are a disabled analyzer's strings |
| Function | Analysis → Re-analyze Function | `reanalyze` with `scope: "function"` | Runs the scoped analyzers on the function at the cursor |
| Selection | Analysis → Re-analyze Selection | `reanalyze` with `scope: "range"` | Runs the scoped analyzers on the hex/listing byte selection |
| One Shot | Analysis → One Shot ▸ *analyzer* | `reanalyze` with `analyzers: [...]` | Runs exactly those analyzers once, whether they are enabled or not. Runs start from the current results: a one-shot of `noreturn` re-disassembles the functions it needs. New entry points that a one-shot seeding analyzer finds are disassembled |

Every re-run keeps user edits. User names, comments, bookmarks, types and local names are stored apart from automatic results, so a re-run does not touch them. The undo history records which functions the user defined or undefined. A re-run keeps the functions the user defined and does not bring back the ones the user undefined. This also applies to the analysis when a project opens.

A re-run that changes anything is **one undo step**. The step holds the changed functions, automatic names, reference sites and strings, compressed. It is stored in the project's history like other edits, as `Edit.external(domain: "analysis", …)`. Changes larger than 400,000 entries or 16 MB compressed are not undoable, and the report says so (`undoable: false`).

Progress appears in the toolbar's activity ring and popover. Cancel a run from the popover's ✕ or with Analysis → Cancel Analysis (⌥⌘.). Work done before the cancel is kept, and it is undoable.

## The app

- **Analysis → Options…** (⌥⇧⌘A) edits the binary's options: analyzers grouped by stage, a toggle each, and the selected analyzer's description and option controls. Analyzers that do not apply to the binary are dimmed. **Save and Re-analyze** applies the changes immediately.
- **Settings → Analysis** sets the defaults and the **Show analysis options when opening a binary** toggle. When it is on, a binary opens without analysis and the options sheet asks **Analyze** or **Don't Analyze**. This is Ghidra's "Analyze now?" prompt.

## CLI

```bash
see analyzers
```

```bash
see analyze /bin/ls --disable-analyzer strings --analysis-option noreturn.iterations=8
```

```bash
see functions /bin/ls --analyzers symbols,imports,entry-points,function-starts,disassembly
```

```bash
see disasm /bin/ls --no-analysis --at 0x100003f20
```

- `--analyzers a,b` runs exactly those analyzers.
- `--disable-analyzer id` and `--enable-analyzer id` can be repeated.
- `--analysis-option analyzer.key=value` can be repeated.
- `--no-analysis` loads the binary without analysing it.

The flags apply to this run only. They are not saved in the project.

## Tools

- `list_analyzers` lists the analyzers: stage, description, default, formats and typed options with their ranges. With `binary_id` it also reports `applicable`, `enabled` and the current values for that binary.
- `set_analysis_options` takes `binary_id` and any of `enable`, `disable`, `analyzers` (exactly these), `options` (`{"strings": {"min-data-length": 8}}`) and `reset`. It saves the options in the project and runs nothing.
- `reanalyze` takes `binary_id` and optionally `scope` (`program`, `function`, `range`), `address`, `end`/`length`, `analyzers` (one shot), `options` (for this run only) and `wait_seconds`. It returns the analyzers that ran, change counts, `undoable`, notes and the stage profile.
- `open_binary` also accepts `analyze`, `analyzers`, `enable_analyzers`, `disable_analyzers` and `analysis_options`.

## Writing an analyzer

Register a descriptor once, before analysis starts. A good place is the setup code of the module that owns the analyzer, run before the workspace opens binaries. Registering again with the same id replaces the analyzer.

```swift
import SeeAnalysis

AnalyzerRegistry.register(AnalyzerDescriptor(
    id: "cpp-rtti",                       // stable, kebab-case: used in projects, tools and flags
    name: "C++ RTTI",
    summary: "Names vtables and typeinfo from Itanium RTTI and recovers class hierarchies.",
    stage: .late,                         // runs when functions, references and strings are committed
    priority: 1000,                       // built-ins use 100…800 inside their stages
    after: ["strings"],                   // optional ordering constraints
    defaultEnabled: true,
    formats: [.machO, .elf],              // nil = every format
    architectures: nil,                   // nil = every architecture
    isApplicable: { image in image.symbols.contains { $0.name.hasPrefix("__ZTV") } },
    options: [
        .bool("name-vtables", "Name vtables", default: true, "Give vtables and their slots names."),
        .int("max-depth", "Hierarchy depth", default: 16, range: 1...64, "Deepest base-class chain followed."),
    ],
    supportsScope: false                  // true if it can run on a function or a range
) { ctx in
    guard ctx.bool("name-vtables") else { return }
    for (i, slot) in findVTables(ctx.program).enumerated() {
        if ctx.isCancelled { return }     // check between chunks of work
        if i % 1000 == 0 { ctx.progress("RTTI: \(i) vtables") }
        ctx.addNames([NamedAddress(address: slot.address, name: slot.name, displayName: slot.name,
                                   source: .auto, isFunction: false)])
    }
    ctx.defineFunctions(virtualMethodAddresses)   // disassembled now and committed with references
    ctx.addReferences(vtableReferences)
    ctx.note("named \(count) vtables")            // shown in reanalyze reports
})
```

What the `AnalysisContext` offers:

- **Inputs.** `program`, `image`, `scope` (check `scope.contains(_:)` if you support scope), `isFullRun`, and `runs(id)` to ask whether another analyzer runs in this run.
- **Options.** `option(key)`, `bool`, `int`, `double` and `string` read the current analyzer's values.
- **Results.**
  - `addNames(_:replace:)`: automatic names. User names always win when names are shown.
  - `defineFunctions(_:)`: during seeding the addresses become seeds. Later they are disassembled at once.
  - `addReferences(_:)`.
  - A `seeding` analyzer can also write `context.names` and `context.functionSeeds` directly.
- **Progress.** `progress(_:fraction:)`, `note(_:)` and `isCancelled`.

What a re-run does with an analyzer's results:

- Results go through the program, so a re-run is undoable without extra work from the analyzer.
- In a one-shot or scoped run an analyzer sees the program's current state. Make it idempotent: add a name only when it is missing, or pass `replace: true`.
- A full re-run replaces automatic names wholesale at the end of seeding. A `late` analyzer that runs in the same pass adds its names again.

Choosing a stage:

- Use `.seeding` to add entry points or names from metadata that recursive descent should see.
- Use `.late` for anything that needs functions or cross references: types, RTTI, signatures and scripts.
- Use `.data` only for work that is independent of references.
