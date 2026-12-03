# Version Tracking

Version Tracking carries the work done on one build of a program to another build, in the style
of Ghidra's Version Tracking. The **source** is the annotated build: usually a `.seeproj` project,
or a binary whose automatic project holds the annotations. The **destination** is the new build.
Correlators propose matches between the two. You accept the right ones, and then apply their
**markup** (names, signatures, locals, comments, bookmarks, labels and types) to the destination.

The engine lives in `Sources/SeeVT` (`VTSession`). The tools are in
`Sources/SeeTools/Tools+VersionTracking.swift`, the CLI is `see vt` (`Sources/see/Command+VT.swift`),
and the window is `Sources/SeeUI/M7/VersionTrackingView.swift`.

## Workflow

1. **Create** a session from the source and the destination.
2. **Correlate.** Each correlator proposes source → destination pairs. A pair proposed by
   several correlators is one match that lists all of them.
3. **Accept** matches, by hand or automatically by confidence. Reject wrong ones.
4. **Correlate again** with `reference_propagation`. The accepted matches seed new matches:
   their callees and the functions that reference their data.
5. **Preview and apply markup** of the accepted matches. One apply is one undo step on the
   destination.
6. **Save** the session as a `.seevt` file so the work can resume later.

## Correlators

| Correlator | Kind | Proposes | Confidence |
|---|---|---|---|
| `exact_bytes` | function | byte-identical functions (all blocks, unmasked), unique on both sides | 1.0 |
| `exact_instructions` | function | identical after masking relocatable operands (the SeeDiff `exact_hash`), unique on both sides | 0.98 |
| `symbol_name` | function, data | the same non-automatic symbol name (imports by import name), unique on both sides | 0.95 × similarity factor |
| `data_match` | data | the same string literal (4+ characters), unique on both sides | 0.9 |
| `see_diff` | function | every match of the BinDiff-style matcher ([diffing.md](diffing.md)) | the matcher's confidence |
| `reference_propagation` | function | neighbours of **accepted** matches (see below) | 0.6–0.75 × similarity factor |

Reference propagation works from the accepted matches only:

- For a function match, the call sites of both functions are listed in address order. If both
  have the same number of calls, the i-th call targets are paired. Otherwise, targets called
  exactly once on each side are paired in order.
- For a data match, if exactly one function references the datum on each side, those two
  functions are paired.

When several correlators propose the same pair, their confidences combine as a noisy-OR:
`1 − (1 − c₁)(1 − c₂)`, capped at 0.99 unless one of them is exact. **Similarity** is the SeeDiff
feature score (1 only for identical code). It is 1 for data matches. **Score** is
`(similarity + confidence) / 2`.

## Match status

| Status | Meaning |
|---|---|
| `available` | Proposed and not decided yet. |
| `accepted` | The pair is right. Its markup can be applied, and it seeds reference propagation. |
| `rejected` | The pair is wrong. Rejected matches never count as conflicts. |
| `blocked` | Derived. An available match whose source or destination already belongs to an accepted match. It cannot be accepted until that match is cleared. |

**Conflicts** are other non-rejected matches of the same kind that share the source or the
destination. Auto-accept takes available matches by confidence, best first, and skips blocked
ones. With `unique_only` it also skips any match that has a conflict.

## Markup

| Kind | From the source | Applied to the destination as |
|---|---|---|
| `function_name` | a user or symbol-table name of the function (not `sub_…`, not imports) | `rename` |
| `signature` | the function's prototype from the type archive | type archive signature |
| `local_name` | decompiler local and parameter renames, keyed by original name (`param_1`, `local_18`) | `renameLocal` |
| `local_type` | decompiler variable types | type archive local type |
| `comment`, `inline_comment` | comments anywhere inside the function, or at the data address | `comment` / `inlineComment` |
| `bookmark` | bookmarks with their notes and tags | `bookmark` |
| `label` | user names at addresses inside the function other than its entry, or at the data address | `rename` |
| `data_type` | the global variable type at a data address | type archive global |
| `struct_type` | every user type (struct, union, enum, typedef) that the signature, local or global types refer to, closed transitively | type definition |

Addresses inside a function are mapped as follows. For identical functions, the offset from
the entry is kept. For changed functions, SeeDiff's instruction diff is used: an address maps
through `equal` and `change` operations. An annotation on an instruction that was deleted is
`unmapped` and is never applied.

Each item has a status against the destination's current value:

| Status | Meaning | Applied? |
|---|---|---|
| `new` | The destination has no user value there. | yes |
| `conflict` | The destination has a different user value. | only with `overwrite` |
| `same` | The destination already has this value. | no |
| `applied` | This session applied it, and it is still in place. | no |
| `unmapped` | No counterpart address in the destination. | no |

### Undo

An apply collects every edit into one `Edit.external(domain: "batch")`, using
`Program.applyBatch`. Type operations go first, so a signature finds its struct. The whole
transfer is then one entry on the destination's undo stack. Edit ▸ Undo in the app, or the
`undo` tool, reverts it, and redo restores it. Like any edit, the batch is saved in the
destination's project and in its undo history.

## The `.seevt` file

A `.seevt` file is pretty-printed JSON (`VTSessionState`) that holds:

- the session name;
- for each side, the binary path, the `.seeproj` it was opened from (if any) and the architecture;
- every match, with its correlators, scores, stored status and the ids of the markup items
  already applied;
- the correlators that have run;
- creation and modification dates.

Annotations are not copied into the file. They stay in the source project, and the applied
markup goes to the destination's project. Resuming reopens both sides: the `.seeproj` when one
is recorded, otherwise the binary and its automatic project.

## Tools

All the tools take `vt_id`, except `vt_create`. Results contain names from the targets, so they
are marked `untrusted_content`.

| Tool | Arguments | Result |
|---|---|---|
| `vt_create` | `source`, `destination` (binary ids), optional `path` (save to this `.seevt` after every change) and `name`; or `session_file` alone to resume | `vt_id`, `summary`, `correlators_run`, `file` |
| `vt_correlate` | `correlators` (default all), `wait_seconds` | `added`, `proposed` per correlator, `summary` |
| `vt_matches` | `status`, `kind`, `correlator`, `conflicts_only`, `min_score`, `query`, `sort` (`score`/`address`/`confidence`), `limit`, `cursor`; or `match_id` | a page of matches (`id`, `kind`, `source`, `destination`, names, `correlators`, `similarity`, `confidence`, `score`, `status`, `conflicts`, `markup_applied`); with `match_id`, the match and its `markup` items |
| `vt_accept` | `match_ids` + `action` (`accept`/`reject`/`clear`); or `auto` with `min_confidence` (0.9), `min_similarity`, `unique_only`, `kind` | `changed` and `refused` (id → reason), or `accepted` |
| `vt_apply_markup` | `match_ids` (default: every accepted match), `kinds`, `item_ids`, `overwrite`, `dry_run`, `limit` | `applied_count`, `skipped_count`, `applied`, `skipped` (conflicts and unmapped), `applied_by_kind` |

A typical agent session:

```
open_binary {path: "old.seeproj"}                         → b1
open_binary {path: "new/app"}                             → b2
vt_create {source: "b1", destination: "b2", path: "app.seevt"}   → vt1
vt_correlate {vt_id: "vt1"}
vt_accept {vt_id: "vt1", auto: true, min_confidence: 0.9}
vt_correlate {vt_id: "vt1", correlators: ["reference_propagation"]}
vt_matches {vt_id: "vt1", status: "available", sort: "score"}   → review, accept by id
vt_matches {vt_id: "vt1", match_id: 42}                    → markup preview
vt_apply_markup {vt_id: "vt1", dry_run: true}
vt_apply_markup {vt_id: "vt1"}
save_project {binary_id: "b2", path: "new.seeproj"}
```

## CLI

```
see vt create <source> <destination> -o session.seevt [--correlate] [--arch-source A] [--arch-destination A] [--name N]
see vt correlate <session.seevt> [--correlator NAME …]
see vt matches <session.seevt> [--status S] [--kind K] [--correlator C] [--query Q] [--min-score X] [--conflicts] [--sort S]
see vt matches <session.seevt> --match ID
see vt accept <session.seevt> ID… [--reject | --clear]
see vt accept <session.seevt> --auto [--min-confidence 0.9] [--min-similarity 0] [--unique-only]
see vt apply <session.seevt> [--match ID …] [--kind K …] [--overwrite] [--dry-run] [--save-project out.seeproj]
see vt port <source> <destination> [-o session.seevt] [--save-project out.seeproj] [--min-confidence 0.9]
            [--min-propagated-confidence 0.6] [--rounds 3] [--overwrite] [--dry-run]
```

Sources and destinations can be binaries or `.seeproj` files. Each step reopens and re-analyses
both sides from the session file, so the steps can be scripted. Applied markup is saved in the
destination's project. That is the `.seeproj` it was opened from, or otherwise its automatic
project. `--save-project` also writes a standalone `.seeproj`.

`see vt port` performs the whole headless port in one step:

1. It runs every correlator.
2. It accepts matches with confidence ≥ `--min-confidence`.
3. It repeats reference propagation up to `--rounds` times. Each round accepts the matches
   that have no conflict and reach `--min-propagated-confidence`.
4. It applies every markup item of the accepted matches as one undo step.

Use `--dry-run` to see what would be applied.

## App

Open **Tools ▸ Version Tracking** (⌥⌘V) in the window of the **destination** binary.

- **Choose Source…** opens a `.seeproj` or a binary, analyses it, and runs every correlator.
  **Open Session…** resumes a `.seevt` file, with this document as the destination.
  **Save Session…** writes the session. After that, every change saves to the chosen file.
- **Correlate** runs all correlators or a chosen one. Run *Reference Propagation* after you
  accept matches. **Auto-Accept** accepts available matches with confidence ≥ 0.9.
- The match table shows status, kind, score, confidence, similarity, both names and addresses,
  the correlators, the number of conflicts (**!**) and the markup already applied. You can
  filter it by status (including *Conflicts*), kind, name and minimum score. Accept, Reject and
  Clear work on the selection, from the buttons or the context menu. Double-click a match to
  go to the destination.
- The lower left pane shows the source and the destination side by side, as a listing or as
  pseudocode.
- The markup pane lists the selected match's items with their status. Tick items and use
  **Apply Selected**, or use **Apply All** or **Apply All Accepted**. **Overwrite** also replaces
  conflicting destination values. Edit ▸ Undo reverts one apply.

## Tests

`Tests/SeeTests/VersionTrackingTests.swift` compiles two builds of a small C program at test
time. The builds differ in one function, and both are stripped. The tests:

- annotate the source with names, comments, a bookmark, a local name and type, and a signature
  that uses a struct;
- check that each correlator lands on the right counterpart, and that reference propagation
  finds the changed function;
- check the blocked and conflict rules;
- preview markup, dry-run it, and apply it as one undo step, then undo and redo;
- check conflict handling with `overwrite`;
- round-trip the `.seevt` file and resume it from a `.seeproj` source in a fresh workspace.

## Limitations

- Local names and types are keyed by storage. A parameter keeps its index, and other variables
  are found through their defining instruction, mapped by the instruction diff. A variable whose
  defining instructions were all rewritten falls back to its decompiler name.
- Unnamed globals that have a type, a comment or a bookmark are proposed as data matches by
  reference propagation. They need an accepted function match whose mapped instruction refers
  to exactly one datum.
- Cross-architecture sessions use the diff's p-code features (see the
  [diffing limitations](diffing.md#limitations)). Matches still need review.
- The CLI re-analyses both binaries on every step. Caching analysis on disk would need a
  persisted analysis snapshot in the core (functions, references, defined data and analyser
  outputs), which is beyond version tracking. Use `see vt port` for a single-process run, or
  the tools or the app for long interactive work.
