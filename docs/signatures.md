# Function signatures (`.seesig`)

See identifies library code in stripped binaries with function signatures, in the spirit of
Ghidra's FunctionID (FID) and IDA's FLIRT. Everything is native Swift (`Sources/SeeSignatures`).

## How a function is fingerprinted

Each function is hashed over its instructions in address order (blocks sorted by start), with
relocatable operands masked so the same code linked at a different address hashes the same.

| Field | Meaning |
|---|---|
| **full hash** | Structural hash. For ordinary instructions it is the SLEIGH p-code: opcodes, flow kind, register varnodes and operand sizes. Constants, RAM addresses and `unique` temporaries (whose offsets derive from the instruction address) are masked. Instructions that carry a relocated operand contribute their masked encoding instead, because relocation can change the p-code shape (for example, a page offset of 0 removes an add). |
| **specific hash** | The instruction encodings with relocatable fields zeroed, plus each intra-function branch target as an offset from the entry. It keeps every non-relocatable immediate, so it separates functions that share a shape. |
| size, instruction count | Bytes covered by the blocks; decoded instructions. |
| callee names | Names of directly called functions that have real names (import stubs always do), with the Mach-O leading underscore removed. Also the callee count. |
| callee hashes | Full hashes of the direct callees ("child hashes", as in Ghidra FID). They separate bodies that differ only in which unnamed functions they call. Create and apply hash every function of the program so these are available. |

### What is masked

**arm64 / arm64e** (encoding masks):

- `B`/`BL` imm26; `B.cond`/`BC.cond`, `CBZ`/`CBNZ` imm19; `TBZ`/`TBNZ` imm14.
- `ADR`/`ADRP` immhi:immlo.
- `LDR` (literal) and `PRFM` (literal) imm19.
- The imm12 page offset of `ADD (immediate)` and `LDR`/`STR (unsigned offset)` (integer and
  SIMD) when the base register was loaded by an `ADRP` in this function. The tracker forgets a
  register when an ADD or load overwrites it.

**x86-64 and other architectures** (driven by SLEIGH decode information): every value the
instruction's p-code refers to that lands on a mapped address (branch and call targets,
constants, RAM varnodes) is searched for in the instruction bytes. It is masked as a rel32
displacement from the next instruction (RIP-relative operands, `call`/`jmp`/`jcc rel32`), a
rel8 short-branch displacement, or an absolute 32- or 64-bit value.

Over-masking only lowers specificity. Under-masking would make the same function hash
differently in two binaries, so the masks lean toward masking.

## Database format

A `.seesig` file is a single SQLite database (system `SQLite3`, rollback journal, so the file is
self-contained):

```
meta(key TEXT PRIMARY KEY, value TEXT)                 -- format = 1, created
libraries(id, name, version, architecture)             -- UNIQUE(name, version, architecture)
functions(id, library, name, full_hash, specific_hash, size, instructions,
          callee_count, callees, callee_hashes, ambiguous) -- UNIQUE(library, name, full_hash, specific_hash)
INDEX functions(full_hash), INDEX functions(specific_hash)
```

- `architecture` is the family: `arm64` (covers arm64e), `x86_64`, `x86`, `arm`. Lookups never
  cross families.
- `callees` is a newline-separated list of callee names; `callee_hashes` a comma-separated
  list of hex full hashes.
- `ambiguous = 1` when rows that cannot be told apart (same architecture, full hash, specific
  hash, callee names and callee hashes) carry more than one name. Identical rows are stored once. Ambiguity is recomputed after every insert, merge
  or delete.
- Lookups by full hash, specific hash or name use the indexes. An apply run loads the
  architecture's rows into an in-memory `SignatureIndex` (full hash → signatures).

## Creating signatures

`SignatureCreator` takes analysed programs that still have symbols. For each function it:

- skips import stubs, automatic names (`sub_*`, `FUN_*`, …) and functions under the size
  threshold (default: fewer than 5 instructions or under 16 bytes);
- uses names from the symbol table, ObjC metadata, entry points and user renames;
- hashes all eligible functions in parallel and inserts them in one transaction.

Running create again on the same output extends the database. Use another library name or
version to keep releases apart.

## Matching and applying

`SignatureMatcher` considers functions without a real name (all functions with
`include_named`/`onlyUnnamed: false`, for verification). Steps:

1. Hash all targets in parallel (`DispatchQueue.concurrentPerform`, one SLEIGH engine per
   worker from the program's `EnginePool`). Per-instruction work does not allocate, apart from
   the decoder's p-code array.
2. Look up candidates by **full hash**.
3. If any candidate also matches the **specific hash**, drop the candidates that do not.
4. Score each distinct name by **callee agreement**. A named target callee agrees when its name
   is among the signature's callee names (half credit when only its hash matches) and conflicts
   otherwise. An unnamed target callee agrees when its full hash is among the signature's callee
   hashes and counts half against otherwise. Score = agree / (agree + conflict), 0.5 without
   evidence; a callee-count mismatch scales it by 0.8.
5. Confidence = 0.85 (specific) or 0.6 (full only), ±0.15 from the callee score, −0.15 under 6
   instructions (−0.05 under 10), −0.1 on a size mismatch. Clamped to 0…1.
6. If several names remain, the top name wins only when its callee score is better by more than
   0.15 (confidence −0.1). Otherwise every candidate is marked **ambiguous**, capped at 0.3 and
   never applied.
7. Repeat (up to 8 rounds) for the callers of functions named in the previous round, using the
   new names as callee evidence. Names propagate from leaves up the call graph.

When the run is not a dry run, matches at or above `min_confidence` (default 0.5) are renamed
through `program.apply(.rename(address, name))`, one undoable edit each. The applied name is the
display form (demangled, Mach-O underscore removed); the raw stored name is reported as
`symbol`. A match is skipped (`name_in_use`) when the name already labels another address, or
when an earlier match in the same run took it.

Match statuses: `applied`, `would_apply` (dry run), `below_threshold`, `ambiguous`,
`name_in_use`, `unchanged`.

## MCP tools

| Tool | Arguments | Notes |
|---|---|---|
| `signatures_create` | `binary_ids`, `output`, `library`, `version?`, `min_instructions?` | Creates or extends; adds `.seesig` if missing. Waits for analysis. |
| `signatures_apply` | `binary_id`, `path`, `dry_run?`, `min_confidence?`, `include_named?`, `limit?` | Returns counts and the best `limit` matches. |
| `signatures_match` | `binary_id`, `address`, `path` | One function: hashes plus ranked candidates. Read-only. |
| `signatures_info` | `path`, `merge_from?` | Stats; merges another database first when `merge_from` is given. |

## CLI

```
see sigs create libfoo-app another-app -o libfoo.seesig --library libfoo --version 1.2
see sigs apply stripped-app -s libfoo.seesig --dry-run
see sigs apply stripped-app -s libfoo.seesig --min-confidence 0.8 --save
see sigs info libfoo.seesig --merge libbar.seesig --merge libbaz.seesig
```

`apply --save` opens the binary in the default workspace so renames persist to its project
annotations. Without `--save`, the run is ephemeral. All subcommands accept `--format json|ndjson`.

## Limitations

- Exact matching still needs bodies identical apart from relocations. With `fuzzy: true`,
  register-tolerant (loose p-code) hashes and MinHash similarity (at least
  `minFuzzySimilarity`, default 0.75) also match. A different compiler or heavy inlining can
  still move a function below the threshold.
- Identical code is told apart by its callers, callees and referenced strings. Twins with the
  same context (for example template instantiations used the same way) stay ambiguous and are
  not applied.
- Callee and caller evidence depends on import names and on earlier matches. Matches spread
  through the call graph, but a run with an empty or tiny database still gives mostly
  hash-only matches.
- arm64 masking covers `ADRP` with every page-offset form on the same base (`ADD`, loads and
  stores of any size, pairs) and `MOVZ`/`MOVK` chains. x86-64 masks rel32 fields always, and
  absolute fields when the value looks like an address, even outside mapped segments. A small
  absolute address that looks like a constant stays in the hash.
- Names go to a separate `signature` symbol source. It ranks below user and symbol-table names,
  is undoable, and is saved with the project. `as_user_names: true` applies them as user
  renames instead.
