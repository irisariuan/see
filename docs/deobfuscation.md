# Deobfuscation

The native decompiler has three deobfuscation passes. Each one is off by default and is
switched on separately. They run only in the `native` backend, and in `auto` when it uses
native. A Ghidra result made with passes requested carries the warning "Deobfuscation passes
run only in the native decompiler".

| Pass | Name | What it undoes |
| --- | --- | --- |
| MBA simplification | `mba` | Mixed Boolean-Arithmetic expressions, such as `(x ^ y) + 2*(x & y)` for `x + y` |
| Opaque predicate removal | `opaque_predicates` | Branches whose condition is always true or always false, such as `x*(x+1) % 2 == 0` |
| Flattening recovery | `flattening` | Control-flow flattening: a dispatcher loop that switches on a state variable |

## Switching passes on

- **App:** the decompiler menu in the top-right corner of the pseudocode pane has a
  **Deobfuscation (native)** section with three toggles: **Simplify MBA Expressions**,
  **Remove Opaque Predicates** and **Recover Flattened Control Flow**. The choice is stored in
  UserDefaults (`decompilerDeobfuscation`) and applies to every document. Changing it
  re-decompiles the function on screen. When a pass is on, the menu label ends in "· Deobf"
  and the menu shows a one-line summary of what changed. The activity log shows it too.
- **Tools / MCP:** `decompile` and `decompile_many` take `deobfuscate`, an array of pass names
  (`"mba"`, `"opaque_predicates"`, `"flattening"`) or `"all"`. A comma-separated string also
  works.
- **CLI:** `see decompile BIN --function f --backend native --deobfuscate all` (or a
  comma-separated list). The report is printed as a comment above the code.
- **Swift:** `DecompileOptions(deobfuscation: [.mba, .opaquePredicates, .flattening])`. The
  options are part of the cache key, so results with and without passes are cached
  separately. `NPipeline.deobfuscating(_:)` returns a pipeline with the passes inserted.

```bash
see call decompile '{"binary_id":"…","address":"main","backend":"native","deobfuscate":["all"]}'
```

## Report

`DecompiledFunction.deobfuscation` (`deobfuscation` in tool output) says what the passes
changed:

| Field | Meaning |
| --- | --- |
| `passes` | Passes that ran |
| `mba_simplified` | Expressions replaced by a simpler equivalent |
| `opaque_predicates_removed` | Conditional branches folded |
| `dispatchers_removed` | Flattening dispatchers removed |
| `state_transitions_recovered` | Edges into a dispatcher sent directly to their case block |
| `blocks_removed` | Blocks that became unreachable (dead arms, dispatcher blocks) |
| `changes` | One entry per change: `pass`, `address`, `detail` |

Example details:

```
mba @ 0x100003f20: linear: (x0 ^ x1) + ((x0 & x1) << 1) → x0 + x1
opaque_predicates @ 0x100003f40: (x8 * (x8 + 1)) & 1 == 0 is always true (known bits); edge to 0x100003f60 removed
flattening @ 0x100003f80: dispatcher on local_14 (3 blocks): 7 transitions recovered, dispatcher removed
flattening @ 0x100003f80: 0x100003fa0: local_14 = 0x7a3c19e2 → 0x100003fd0
```

## Where the passes run

```
lift → stack-frame → [unflatten] → abi → ssa → simplify → [mba] → [opaque-predicates]
     → [simplify] → coalesce → switch → lower → structure → …
```

- **Flattening recovery** runs before SSA, just after the stack-frame pass. At that point a
  state variable kept in a stack slot is a plain location, and an edge can be redirected
  without updating phi nodes. The structurer then sees the rebuilt control flow.
- **MBA** and **opaque predicates** run on SSA after the first simplify pass, so constants
  are already propagated. A second simplify pass then removes the ops they left dead.

## MBA simplification

Every op that computes an integer of at most 8 bytes is a candidate root. Its expression
tree is read through the defining ops of the same width: add, sub, mult, negate, not, and,
or, xor, shift left by a constant and copy (up to 96 nodes). A tree that mixes bitwise and
arithmetic operators is replaced when a strictly cheaper equivalent (by node count) is found.

**Linear MBA (signature vectors).** A linear MBA expression is a sum of constant multiples of
bitwise functions of its variables. Bit *j* of the result depends only on bit *j* of every
variable, so the expression is fixed by its values at x<sub>i</sub> ∈ {0, −1}. For those
inputs every bitwise term is 0 or −1. The signature g(b) = −E(−b) over b ∈ {0,1}<sup>n</sup>
is a truth-table-like vector. Its Möbius transform gives E in the conjunction basis
Σ c<sub>S</sub>·(x<sub>S1</sub> & x<sub>S2</sub> & …), with the empty conjunction equal to
−1. From g the simplifier picks the shortest of:

- a constant,
- one scaled bitwise function plus a constant (`a*h(x) + k`), where h is the cheapest
  bitwise expression for its truth table. All 256 three-variable functions are precomputed
  by a cost-ordered search; four variables use a Shannon expansion,
- a linear combination of the variables plus one bitwise term,
- the conjunction basis itself.

**Polynomial MBA (basis expansion).** Every bitwise subterm is written in the conjunction
basis, and products are expanded as polynomials over the conjunctions, which are treated as
free variables. The expansion is an identity in Z/2<sup>w</sup>, so what cancels does so
soundly. For example, `(x&y)*(x|y) + (x&~y)*(~x&y)` expands to `x*y`. A non-bitwise operand
inside a bitwise operator (`(x + y) & z`) becomes a fresh variable, after being simplified
on its own.

**Rewrite rules.** A rule table covers common polynomial and linear forms, among them
`(x&y)*(x|y) + (x&~y)*(~x&y) = x*y`, `x*y − (x&~y)*(~x&y) = (x&y)*(x|y)`,
`(x^y) + 2*(x&y) = x+y`, `(x|y) − (x&y) = x^y`, `~x + 1 = −x` and `x + ~y + 1 = x−y`. Rules
bind metavariables to whole subtrees and match commutative operators in either order. They
therefore also apply when the operands are large expressions and there are too many leaves
for the signature method.

The basis methods are exact. As a guard against bugs, every replacement is also checked on
48 random and corner-case inputs before it is used.

## Opaque predicate removal

A conditional branch whose condition has the same value on every run is folded. If the
condition is always true, the branch becomes a goto; if always false, it is removed. The
edge that is never taken is deleted. Blocks that only that edge reached are removed, and
phi nodes lose the inputs for deleted edges (a phi left with one input becomes a copy).

Conditions are decided by three analyses. All of them are sound for machine arithmetic,
which wraps mod 2<sup>w</sup>:

- **Known bits.** For each value, the bits known to be 0 or 1. This covers masks, shifts,
  zero and sign extensions, truncation, unsigned remainder and division by constants, signed
  remainder by a power of two, popcount, comparisons, and phis (the meet of their inputs).
- **Ranges.** Unsigned and signed bounds that follow from the known bits. For example,
  `(x & 0xff) < 0x100` is always true.
- **Low-bit enumeration.** The low *k* bits of a tree of + − × & | ^ ~ << depend only on the
  low *k* bits of its leaves. With at most 4 leaves, the analysis enumerates the leaves mod
  2<sup>k</sup> (k = 4, or 3 with four leaves). This proves `x*(x+1)` even, x² mod 4 ∈ {0, 1},
  and `7*y*y − 1 != x*x` (the residues never meet mod 8). An equality is proven false when
  the low bits never match. It is proven true only when they always match and the high bits
  of both sides are known to be zero.

## Control-flow flattening recovery

This follows the published OLLVM unflattening approach: find the dispatcher, recover each
case block's next state, and reconnect the case blocks directly.

1. **Dispatcher.** The head is a block whose code reads only one location S (the state
   variable, in a register, a stack slot or a global) and ends in a conditional branch. The
   head is grown into a region of side-effect-free blocks that compare values derived from
   S. These can be comparison chains, binary-search trees, or jump tables in read-only
   memory. Every region block other than the head is reached only from the region and never
   writes S. The blocks the region branches out to are the case blocks. A stack slot whose
   address is taken is not accepted as a state variable.
2. **Transitions.** For every edge back to the head, the pass finds the value of S at the
   end of the source block by constant propagation inside that block. Edges that pass
   through blocks that only move values and jump are included. For a block that only the
   dispatcher reaches, through an `S == k` test, propagation starts from S = k, so updates
   such as `S = S + c` work. `S = c` gives one successor. `S = cond ? a : b` (a select, x86
   `cmov` or AArch64 `csel`) gives a conditional branch on `cond`.
3. **Rebuild.** Running the dispatcher on the constant gives the case block it selects. The
   edge is redirected there unless something the skipped blocks wrote (dispatcher temps,
   flags, copies) is live on entry to that block. The pass changes the function only when
   it finds at least two such transitions, so an ordinary counted loop is left alone. When
   no edge reaches the dispatcher any more, its blocks are removed. The writes of S are
   removed too, if nothing else reads S.

Up to 8 dispatchers are handled per function (nested flattening).

## Limitations

- **Native only.** The passes do not run in the Ghidra backend. In `auto`, a function that
  falls back to Ghidra is not deobfuscated.
- **MBA:** the signature and basis methods handle at most 4 distinct leaves (variables and
  opaque subterms) per expression. Polynomials are limited to degree 4 and 128 terms. Bitwise
  operations with constants other than 0 and −1 (`x & 0xff`, `x ^ 0x5a`) are treated as
  opaque subterms, so MBA built on constant masks is not simplified. Shifts by a non-constant
  amount, right shifts, division and comparisons stop the tree. Expressions are read only
  through same-width ops, so MBA spread across zero extensions is missed. The replacement can
  read a leaf later than the original did; coalescing then adds a copy, which can show as an
  extra variable.
- **Opaque predicates:** only conditions decidable by known bits, ranges or mod-2<sup>k</sup>
  enumeration are folded. Predicates that rely on facts mod an odd number (for example
  `x*(x+1)*(x+2) % 3 == 0`), on pointer or global values, or on more than 4 leaves are not
  recognized. Predicates on values loaded from memory are not folded, since the loaded value
  is unknown.
- **Flattening:**
  - The dispatcher must read the state from one location, and its blocks may hold no stores,
    calls or loads from writable memory.
  - x86 flag-based tests (`sub` then `je`) are evaluated, but they do not enable the
    `S == k` seeding that handles state updates relative to S.
  - The next state must be a constant, or a select between two constants, computable inside
    the source block (or from the seeded state). State values loaded from tables, or
    computed through calls or memory, leave that edge unresolved: it keeps going through the
    dispatcher, and the dispatcher stays.
  - Liveness ignores registers that calls and returns read implicitly. A dispatcher that
    leaves a value in an argument or return register for a case block to use is not
    detected.
  - Edges are redirected but blocks are not duplicated. A shared tail block that sets the
    state from a value computed differently in each predecessor is resolved per predecessor
    only when the tail just moves values and jumps.
- The passes change what the decompiler shows, not the binary. The listing, cross references
  and the Ghidra backend still see the original code.
