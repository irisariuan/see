# Function similarity search

See keeps a local corpus of functions from binaries you have indexed and finds similar functions
across it, in the spirit of Ghidra BSim and IDA Lumina. Index binaries that have names (symbols,
debug info, or your own renames, prototypes and comments). Then, in a stripped or unfamiliar
binary, see which corpus functions each function resembles and copy their names, prototypes and
comments.

Everything runs on your Mac. Nothing is uploaded. The engine is native Swift
(`Sources/SeeSimilarity`). To share names, prototypes and comments with a team, see the opt-in
[team server](team-server.md).

[Signatures](signatures.md) only name functions whose code is identical apart from relocations.
Similarity search also matches code built by another compiler version, at another optimisation
level, or from a slightly changed source.

## Using it

### App

**Tools → Similarity** (⌥⌘M) opens the panel.

- The panel follows the selected function and lists the most similar corpus functions. Each row
  shows the name, the binary it came from, the similarity, the confidence and the size. `=` marks
  an exact match: the same p-code with only addresses or registers changed.
- Select a match to compare the pseudocode side by side. See opens and analyses the corpus binary
  from the path recorded when it was indexed. It warns when the file has changed since then.
- **Apply Match** renames the function and copies the match's prototype and comment. Each edit is
  undoable with ⌘Z.
- **Index This Binary** adds the open binary, with its current renames, prototypes and comments.
  Indexing the same file again replaces its earlier entry.
- **Batch Apply…** lists the best match for every unnamed function. The rows at or above the
  confidence slider are ticked. Untick any you don't want, choose whether to copy prototypes and
  comments, and apply.
- **Corpus** chooses another corpus file, goes back to the default one, or reveals it in Finder.

### CLI

```
see sim index <binaries…> [--corpus P] [--name N] [--min-instructions 5] [--include-unnamed]
see sim index --remove <id|sha256-prefix|name|path> [--corpus P]
see sim query <binary> [--function F] [--top-k 5] [--min-similarity 0.5] [--include-self] [--limit N]
see sim apply <binary> [--function F] [--min-confidence 0.6] [--dry-run] [--no-prototypes] [--no-comments] [--save]
see sim info [--corpus P] [--vacuum]
see sim eval <binary-with-symbols> [--corpus P]
```

- `query` without `--function` queries every unnamed function and prints those with matches,
  most confident first.
- `apply --save` writes the edits to the binary's project annotations. Without it the run is
  ephemeral.
- `eval` measures name recovery. It queries every named function of a binary as if the binary were
  stripped, then compares the best answers with the real names. Corpus copies of that same file are
  ignored. The output is the evaluation table below.
- Every subcommand accepts `--format text|json|ndjson`.

### MCP tools

| Tool | Arguments | Result |
|---|---|---|
| `similarity_index` | `binary_id` or `path` (+ `arch`), `corpus?`, `name?`, `min_instructions?`, `include_unnamed?`; or `remove` | Index report: functions indexed and skipped, with prototypes and comments, replaced or not |
| `similarity_query` | `binary_id`, `address?`, `corpus?`, `top_k?`, `min_similarity?`, `min_instructions?`, `cross_architecture?`, `include_self?`, `limit?`, `cursor?` | With `address`: one function and its `matches`. Without: one page of `results` for the unnamed functions |
| `similarity_apply` | `binary_id`, `address?`, `corpus_function_id?`, `corpus?`, `min_confidence?` (0.6), `names?`, `prototypes?`, `comments?`, `overwrite_names?`, `dry_run?`, `limit?` | Counts and one `outcome` per function |
| `similarity_corpus_info` | `corpus?`, `vacuum?` | Binaries, function counts, distinct names, LSH parameters, file size |

Each match has `name`, `similarity` (0–1), `confidence` (0–1), `exact`, `binary`, `binary_id`,
`corpus_function_id`, `address` (in the corpus binary), `instructions`, and `prototype`, `comment`
and `symbol` (the raw symbol) when present. Query and apply results carry names from analysed
binaries, so they are marked `untrusted_content`.

`similarity_apply` statuses are `applied`, `would_apply` (dry run), `below_threshold`,
`name_in_use` (the name already labels another address, or an earlier function in the run took it),
`unchanged` and `no_match`.

### The corpus file

The default corpus is `~/Library/Application Support/See/Similarity/corpus.seecorpus`. Set
`$SEE_SIMILARITY_CORPUS`, or pass `corpus`/`--corpus`, to use another file. A corpus is created the
first time something is indexed into it.

## How it works

### Features

Each function becomes a sparse, weighted feature vector. All features come from SLEIGH p-code, so
the method is the same on every architecture See decodes. The features are chosen to survive what
changes between builds: addresses, register allocation, instruction scheduling and stack layout.

| Category | Weight | What it is |
|---|---|---|
| data flow | 1.0 | For each p-code op: the opcode, how each of its first two inputs was produced (the opcode that defined it earlier in the block, or "register", "constant", "small constant", "memory", "stack slot"), and the output size. Register names never appear. |
| opcodes | 0.4 | p-code opcode trigrams within a block |
| CFG | 0.8 | One graphlet per block (out-degree, in-degree, log₂ size, how the block ends), plus block count, edge count and loop (back-edge) count |
| imports | 2.5 | Names of the imported functions called (directly or through a thunk) |
| strings | 3.0 | Referenced string literals |
| constants | 1.8 | Constants of at least 0x100 that are not addresses: masks, magic numbers, sizes |
| size | 1.2 | log₂ instruction count, log₂ call count, no-return |

Three normalisations do most of the work:

- **Register copies pass through.** A `COPY` between registers records the source's origin for
  the destination and emits nothing. Register moves that differ between allocations then vanish.
- **Unused flags are dropped.** Ops that write a 1-byte register (the flags on x86 and arm64) emit
  no feature. Their origin is still recorded, so a conditional branch on a comparison stays
  visible.
- **Stack traffic is forwarded.** Address arithmetic on the stack or frame pointer, stores to stack
  slots, loads from them, and stack-pointer adjustments emit nothing. A load from a slot takes the
  origin of the value last stored there. At -O0 every value takes a trip through the stack, so this
  roughly doubled -O0↔-O2 recovery (top-1 from 0.18 to 0.35).

Each feature's weight is its category weight × (1 + ln count). The vector keeps the 512 heaviest
features and is L2-normalised.

Functions under 5 instructions are skipped. They match too many unrelated functions to be useful.

### Similarity and confidence

**Similarity** is the cosine of the two vectors, scaled down by up to 20% when the two functions
differ a lot in size:

```
similarity = cosine × (0.8 + 0.2 × √(min(insns) / max(insns)))
```

Two functions with the same register-abstracted p-code hash and the same instruction count are an
exact match, with similarity 1.

**Confidence** estimates the chance that the name is right:

```
size       = min(1, log₂(insns + 1) / 6)                  -- 1.0 at 63+ instructions
confidence = similarity² × (0.5 + 0.5 × size)
exact      → at least 0.75 + 0.25 × size
margin     = similarity − best similarity of a candidate with another name
margin < 0.08 → × (0.55 + 0.45 × margin / 0.08)
copies ≥ 2 → + 0.05   (two or more corpus binaries agree on the name)
```

These constants were calibrated on the evaluation below. At the default threshold of 0.6,
precision was at least 0.91 in every scenario.

### Locality-sensitive hashing

Candidates come from random-hyperplane LSH (SimHash) over the vectors: 20 bands of 10 sign bits.
The hyperplanes are never stored. Feature f adds ±w to bit b, with the sign taken from a hash of
(f, b). Every build and every machine therefore computes the same buckets.

Two functions with cosine c share at least one band with probability
1 − (1 − (1 − acos(c)/π)¹⁰)²⁰. That is 0.99 at c = 0.9, 0.88 at c = 0.8, 0.67 at c = 0.7 and 0.11
at c = 0.3. Pairs below about 0.7 cosine are therefore often never scored. That costs little, because
such pairs rarely reach the default confidence threshold.

A query works in four steps (batch queries do the lookups in memory; see Scale):

1. Look up the function's 20 buckets.
2. Add functions with the same exact hash.
3. Rank the candidates by the number of shared bands. Keep the top 400.
4. Re-rank those by full similarity.

Buckets holding more than 4,096 functions are skipped, because they only hold generic code.

### Storage

The corpus is one SQLite database in WAL mode:

```
meta(key, value)                       -- format, features, bands, bits, created
binaries(id, name, path, sha256, architecture, format, functions, feature_version, added)
                                       -- UNIQUE(sha256, architecture)
functions(id, binary, address, name, symbol, prototype, comment, instructions, blocks,
          exact_hash, vector BLOB, buckets BLOB)
          INDEX(binary), INDEX(exact_hash), INDEX(name)
lsh(bucket, func) WITHOUT ROWID        -- PRIMARY KEY(bucket, func); bucket = band << 32 | key
```

- Adding a binary is one transaction.
- Re-adding a file with the same SHA-256 and architecture replaces its entry.
- Removal deletes exactly the `lsh` rows listed in each function's `buckets` blob. No second
  index is needed.
- Vectors are stored as (u32 id, f32 weight) pairs, about 2.4 KB per function including the index.
- The LSH parameters are fixed when a corpus is created. Each binary records the version of the
  feature extractor that indexed it, and queries skip binaries from another version.

Names are stored in display form (demangled, without the Mach-O underscore), together with the raw
symbol. Prototypes come from the indexed program's type archive: functions you typed, or that got
types from applied debug info. They are stored as C text and parsed again in the target's type
archive when applied. If the target lacks a type the prototype uses, the prototype is reported and
skipped.

## Evaluation

All numbers come from `see sim eval`, release build, on Apple Silicon (arm64).

- **Ground truth:** the symbol names of the query binary. Static functions keep their names as
  local symbols.
- **Relevant:** query functions whose name also exists in the corpus.
- **Precision:** correct ÷ predicted, at a confidence threshold.
- **Recall:** correct ÷ relevant.

The Lua sources (5.3.6, 5.4.6, 5.4.7) were built as dylibs with `clang -dynamiclib -DLUA_USE_MACOSX`
(Apple clang, Xcode 26), with no other flags. Each corpus holds one build.

| Corpus → query | Queried | Relevant | Top-1 | Top-5 | P / R @ 0.5 | P / R @ 0.6 | P / R @ 0.7 | P / R @ 0.8 |
|---|---|---|---|---|---|---|---|---|
| 5.4.6 -O2 → 5.4.6 -O1 | 644 | 628 | 0.94 | 0.98 | 0.97 / 0.92 | 0.99 / 0.89 | 0.99 / 0.82 | 0.99 / 0.78 |
| 5.4.6 -O2 → 5.4.6 -O3 | 628 | 622 | 0.92 | 0.97 | 0.97 / 0.89 | 0.99 / 0.85 | 0.99 / 0.81 | 1.00 / 0.70 |
| 5.4.6 -O2 → 5.4.6 -Os | 720 | 618 | 0.76 | 0.84 | 0.92 / 0.71 | 0.96 / 0.66 | 0.97 / 0.62 | 0.99 / 0.54 |
| 5.4.6 -O2 → 5.4.6 -O0 | 1,049 | 606 | 0.35 | 0.45 | 0.76 / 0.20 | 0.91 / 0.11 | 0.93 / 0.04 | 1.00 / 0.01 |
| 5.4.6 -O0 → 5.4.6 -O2 | 632 | 606 | 0.34 | 0.45 | 0.81 / 0.18 | 0.91 / 0.12 | 0.96 / 0.04 | 1.00 / 0.01 |
| 5.4.6 -O2 → 5.4.7 -O2 (patch release) | 632 | 626 | 0.96 | 0.99 | 0.98 / 0.95 | 0.99 / 0.93 | 0.99 / 0.88 | 0.99 / 0.85 |
| 5.4.6 -O0 → 5.4.7 -O0 | 1,051 | 1,043 | 0.96 | 0.99 | 0.97 / 0.95 | 0.99 / 0.92 | 0.99 / 0.89 | 0.99 / 0.84 |
| 5.4.6 -O2 → 5.3.6 -O2 (minor release) | 531 | 494 | 0.78 | 0.85 | 0.89 / 0.69 | 0.94 / 0.59 | 0.97 / 0.51 | 0.99 / 0.40 |

Most of the confident misses are near-twins that differ only in a constant or a callee:
`math_floor`/`math_ceil`, `str_upper`/`str_lower`, `io_write`/`io_read`. Others are functions
renamed between versions, such as 5.3's `typeerror`, which became `luaL_typeerror`.

### What the numbers say

- **Same source, nearby flags** (-O1/-O2/-O3, patch releases). Most functions are recovered with
  high confidence: recall 0.85–0.93 at precision 0.99.
- **-Os against -O2** loses about a quarter, mainly to different inlining decisions.
- **Minor releases** (5.3 → 5.4) recover about 60% at precision 0.94.
- **-O0 against -O2** is hard for every method of this kind. 42% of the -O0 functions do not exist
  at -O2 because they were inlined. The surviving ones have very different code. Confidence stays
  honest: few answers clear 0.6, and those that do are right 91% of the time.

### A large real-world pair: libLTO against swift-frontend

`libLTO.dylib` and `swift-frontend` from Xcode 26 both contain LLVM, built separately. The corpus
was `libLTO.dylib` plus `swift-frontend` (242,183 functions). `eval` queried the 103,388 libLTO
functions and ignored libLTO's own copy, so every answer came from swift-frontend. 41,571 of the
libLTO names also occur in swift-frontend.

| Min confidence | Predicted | Correct | Precision | Recall | Precision (relevant) |
|---|---|---|---|---|---|
| 0.5 | 17,223 | 4,190 | 0.24 | 0.10 | 0.45 |
| 0.6 | 8,860 | 3,492 | 0.39 | 0.08 | 0.70 |
| 0.7 | 5,351 | 2,799 | 0.52 | 0.07 | 0.83 |
| 0.8 | 3,038 | 1,795 | 0.59 | 0.04 | 0.89 |
| 0.9 | 1,078 | 667 | 0.62 | 0.02 | 0.93 |

"Precision (relevant)" counts only the query functions whose name exists in the corpus. The other
functions cannot be answered correctly.

Most confident "misses" are C++ template instantiations and `std::` helpers. Their code is
byte-for-byte that of a differently named instantiation, such as `__sort4<…InsertElementInst…>` and
`__sort4<…swift::Decl…>`, and nothing can tell such functions apart. For C++-heavy code, use 0.8 or
higher before batch-applying, and treat the result as "this is an instance of that template".

### Scale

All measurements use the release build on Apple Silicon:

| Operation | Size | Time |
|---|---|---|
| Index `/usr/lib/dyld` | 2,804 functions | 0.13 s |
| Index `libLTO.dylib` | 103,388 functions | 4.4 s |
| Index `swift-frontend` into that corpus | +138,795 (242,183 total, 580 MB) | 18 s |
| Batch-query all of libLTO against it | 103,388 queries | 33 s (0.3 ms each), 2.9 GB peak including analysis |
| Batch-query a Lua build (632 functions) | 632 queries | 0.12–0.2 s |

Feature extraction runs in parallel, with one SLEIGH engine per core. Insertion is a single
transaction.

- **Single-function queries** (the panel, `similarity_query` with `address`) make 20 indexed bucket
  lookups and re-rank at most 400 vectors.
- **Batch queries** (64 or more functions) load the LSH table into memory once, as sorted arrays
  (about 16 bytes per bucket row). They gather candidates in parallel, fetch each group's
  candidate vectors in one pass, and score in parallel.
- **Database access** uses mmap, so large corpora are not limited by SQLite's page cache.

## Limitations

- The default features are syntactic (p-code). `high_level: true` (on `similarity_index` and
  `similarity_query`) adds decompiler high-IL data-flow features. They are slower to index and are
  used only when both sides have them. Inlining still separates -O0 code from -O2 code.
- Functions inlined into their callers cannot be found.
- Functions of 2–4 instructions are indexed. They match only on exact feature agreement, and their
  confidence is capped.
- Cross-architecture matches (`cross_architecture`) use only the architecture-neutral
  categories: strings, imports, constants, CFG shape, size and high-IL features when present.
  Without high-IL features they stay rough.
- Near-identical functions with different names (`math_floor`/`math_ceil`) are separated by the
  names of their callers and callees when the corpus has them. Without that context they can
  still swap; the margin term lowers their confidence.
- A corpus binary that has moved is found again by SHA-256: by name next to the corpus, near its
  old path, or in the usual user folders. The new path is recorded. A renamed and moved file is
  not found.
- Prototypes come from the type archive. Where it has none, they come straight from the binary's
  DWARF or PDB.
