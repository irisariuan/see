# Binary diffing

See compares two analysed binaries in the style of BinDiff. It pairs up the functions of the two
binaries, says how similar each pair is, and lists the functions found on only one side. For any
single pair it can also show which basic blocks match, an instruction-level edit script, and a
diff of the decompiled pseudocode.

The engine is native Swift (`Sources/SeeDiff`). It reads only the program database, so neither
side has to be decompiled. The pseudocode diff is optional.

## Using it

### CLI

```
see diff <a> <b> [--arch-a A] [--arch-b B] [--filter F] [--min-similarity X] [--limit N] [--cursor C]
                 [--function NAME [--function-b NAME]] [--all] [--no-pseudocode] [--no-fuzzy]
                 [--format text|json] [--ephemeral] [--timeout S]
```

- With no `--function`, the CLI prints a summary and then the matches, most changed first. The
  default filter is `changed`.
  - `--filter all|changed|identical|unmatched|unmatched_a|unmatched_b` chooses which rows to print.
- `--function _parse` diffs one function. The name or address refers to binary A. The counterpart
  in B is taken from the match, and failing that from the same symbol name in B. Use
  `--function-b` to choose the B function yourself.
  - The output gives the block statistics and an edit script: `-` deleted, `+` inserted, `~`
    changed (A → B). `--all` also prints the instructions that did not change.
  - A unified pseudocode diff follows the edit script.
- `--arch-a/--arch-b` pick a slice of a universal binary, for example
  `see diff /bin/ls /bin/ls --arch-a arm64e --arch-b x86_64`.

### MCP tools

Both tools are read-only and idempotent. Their results contain names and code from the target, so
they are marked `untrusted_content`.

| Tool | Arguments | Result |
|---|---|---|
| `diff_binaries` | `binary_a`, `binary_b` (handles from `open_binary`), `filter`, `min_similarity`, `max_similarity`, `pass`, `sort` (`similarity` or `address`), `fuzzy`, `wait_seconds`, `limit`, `cursor` | `summary` plus one page of `matches` (or of `unmatched` rows, each with `side`), and `next_cursor` |
| `diff_function` | `binary_a`, `address_a`, `binary_b`, optional `address_b`, `include_equal`, `include_pseudocode`, `limit`, `cursor` | `similarity`, `identical`, `stats`, `blocks`, `unmatched_blocks_a/b`, a page of `operations` (`equal/insert/delete/change` with `text_a/text_b`), the `match` row, and `pseudocode_diff` (first page only) |

Each match row has these fields: `address_a`, `address_b`, `name_a`, `name_b`, `similarity` (0–1),
`confidence` (0–1), `pass`, `identical`, `instructions_a/b` and `blocks_a/b`.

Results are cached per program pair and analysis revision. Paging through a diff, or running
`diff_function` without `address_b` afterwards, does not run the matcher again. Any rename on
either side bumps the revision and so invalidates the cached diff.

### Swift API

```swift
import SeeDiff
let r = BinaryDiffer.diff(programA, programB)          // BinaryDiffResult (cached)
let m = r.match(forA: someAddress)
let d = FunctionDiffer.diff(programA, fA, programB, fB) // FunctionDiffResult
print(d.renderText())
SequenceDiff.unified(linesA, linesB, normalize: SequenceDiff.normalizeAddresses)
```

## How matching works

### Features

Features are extracted once per function, in parallel with `DispatchQueue.concurrentPerform`.

- **Masked byte hash.** Each instruction is hashed after its relocatable operands are masked.
  - On arm64:
    - the immediates of B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ and LDR (literal);
    - ADR/ADRP page immediates;
    - the `imm12` of ADD, LDR and STR whose base register was set by ADRP.
  - On x86/x86-64:
    - the displacements of CALL/JMP/Jcc, short and near;
    - any 4- or 8-byte field that encodes a known reference target of the instruction, which
      covers RIP-relative displacements and absolute addresses.
  - On 32-bit ARM: the B/BL `imm24`.

  This masking is separate from SeeSignatures' masking.
- **Opcode class** of each instruction, a mnemonic proxy that needs no decoding. On arm64 it is
  the top 10 bits of the masked word; on x86 it is the opcode byte (or `0F xx`) plus REX.W.
- **Structural hash** over the number of blocks, the number of intra-function edges, the number of
  instructions, the opcode-class histogram and the number of callees.
- **MinHash** (16 slots) over opcode-class trigrams, for fuzzy candidates.
- **Reference set**: hashes of the strings the function references, plus the names of the
  imported functions it calls.
- **Call graph**: callee and caller indices.

### Passes

The passes run in this order, most reliable first:

1. **name**: the same non-automatic symbol name (`sub_*` names never count) or, for stubs, the
   same import. The name must be unique on both sides.
2. **exact_hash**: a masked byte hash, together with an instruction count, that is unique on both
   sides.
3. **structural**: a structural hash that is unique on both sides, for functions of 6 or more
   instructions with similarity ≥ 0.5.
4. **call_graph**: a worklist over the matched pairs. Unmatched callees and callers of a pair are
   scored against each other and paired greedily, best score first. The threshold is 0.3 when
   each side has exactly one candidate, and 0.4 otherwise. Hub functions with more than 4096
   candidate pairs only take exact-code neighbours. This pass runs again after every later pass.
5. **strings**: a set of referenced strings that is unique on both sides, with similarity ≥ 0.3.
6. **hash_group**: leftovers from groups of byte-identical functions, paired in address order.
7. **fuzzy**: LSH over 4 bands × 4 rows of MinHash, plus the 12 nearest functions by size, gives
   the candidates. The best 3 candidates of each function are kept. Assignment is one-to-one and
   greedy, by similarity descending, with a threshold of 0.4. Fuzzy runs twice, each time
   followed by call-graph propagation.

Every pass is hash- or bucket-based, so the cost is roughly O(n log n) in the number of functions.
The fuzzy pass is O(n · k) with a bounded k.

**Similarity** is 1.0 only for identical functions: the same masked hash, the same number of
instructions and the same number of blocks. For other pairs it is the following score, capped at
0.99:

```
0.35 · histogram overlap  +  0.30 · MinHash agreement  +  0.20 · shape (insn/block/edge ratios)  +  0.15 · reference-set Jaccard
```

If neither function references anything, the score is renormalised over the first three terms.
When the two binaries use different instruction sets (arm64 against x86_64), the opcode-based
terms are dropped. The score then uses shape (including the callee count) and references only.

**Confidence** combines the reliability of the pass (name 0.99, exact 0.98, structural 0.85,
strings and hash group 0.8, call graph 0.75, fuzzy 0.5) with the similarity of the pair.
Identical name and exact matches get 1.0.

### Function diff

`FunctionDiffer` matches the blocks of the two functions in four steps:

1. block hashes that are unique on both sides;
2. the entry blocks;
3. CFG propagation: successors and predecessors by position when the counts agree, otherwise the
   best-scoring pair;
4. a global greedy match by block similarity, windowed by position for very large functions.

For each matched block pair it then runs an LCS over the masked instruction hashes. Runs of
deletes and inserts between equal instructions are paired up into `change` ops. Deleted A blocks
and inserted B blocks are placed into the edit script in block order. The instruction text comes
from SLEIGH.

The pseudocode diff is a line LCS, with common prefix and suffix trimmed, over the decompiler's
output for both functions. Addresses embedded in generated names (`FUN_1000…`, `DAT_…`, `0x…`)
are normalised before lines are compared.

## Performance

Measured on Apple Silicon with a release build, excluding analysis:

| Pair | Functions | Diff time |
|---|---|---|
| `/usr/lib/dyld` against itself | 3,376 × 3,376 | ~32 ms |
| `/usr/lib/dyld` arm64e against x86_64 | 3,376 × 3,245 | ~64 ms |
| `swift-frontend` (174 MB) against itself, same handle | 171,165 × 171,165 | ~4.0 s |
| `swift-frontend` against a copy (two programs) | 171,165 × 171,165 | ~6.6 s |

With a single handle, features are extracted only once. The full CLI run on two copies of
swift-frontend, analysis included, took 19 s and peaked at about 7 GB RSS; nearly all of that
memory is the two analysed program databases.

Feature extraction is linear in the number of instructions and parallel. Matching memory is a few
hundred bytes per function.

## Limitations

- Mnemonics come from the SLEIGH decoder. Data references are masked when an operand's value lands
  in a mapped segment, with or without an xref. Values that point outside the image (absolute
  addresses into other modules) stay in the hash.
- Thumb masking covers branches, CBZ/CBNZ, literal loads, ADR and MOVW/MOVT of addresses. Other
  PC-relative forms (for example table branches with inline offsets) are hashed as they are.
- `filter: "sections"` diffs data sections (aligned pointers into mapped segments are masked) and
  code that no function owns, by content-defined chunks. It reports byte ranges, not typed
  data; the section must have the same name on both sides.
- Cross-architecture pairs use p-code histograms and MinHash, constants, references and CFG shape.
  They are much better than shape alone, but compiler differences between instruction sets
  still leave some functions to name matches.
- Changed instructions inside a rewritten block are paired by an LCS over mnemonics. When the
  same mnemonic repeats, the pairing can still differ from the one a human would pick.
