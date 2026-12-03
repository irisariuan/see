# Deobfuscation

The native decompiler has three deobfuscation passes. Each one is off by default and is
switched on separately. They are part of the native pipeline, and every backend choice can
use them:

- **`native`** runs them.
- **`auto`** with passes requested keeps the native output even when it would normally fall
  back to Ghidra (Ghidra cannot run the passes). The result then starts its warnings with
  "Kept the native output because deobfuscation passes run only in the native decompiler; it
  may be incomplete: …" and the fallback reason. Only when the native decompiler fails
  outright does `auto` return Ghidra's output, with the warning "Deobfuscation passes run only
  in the native decompiler; the ghidra backend ignored them".
- **`ghidra`** with passes requested is decompiled by `auto` instead: the result's `backend`
  is `native` and a warning says "decompiled with native instead of ghidra". Without passes,
  Ghidra runs as before. A function whose decompiler overrides need Ghidra (split variables,
  union fields, call-site prototypes) stays with Ghidra, and the passes are not applied.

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
| `edges` | Control-flow edges in binary addresses: `pass`, `kind` (`recovered`: the branch at `from` really continues at `to`; `never_taken`: the branch at `from` never goes to `to`), `from`, `to` |

Example details:

```
mba @ 0x100003f20: linear: (x0 ^ x1) + ((x0 & x1) << 1) → x0 + x1
opaque_predicates @ 0x100003f40: (x8 * (x8 + 1)) & 1 == 0 is always true (known bits); edge to 0x100003f60 removed
flattening @ 0x100003f80: dispatcher on local_14 (3 blocks): 7 transitions recovered, dispatcher removed
flattening @ 0x100003f80: 0x100003fa0: local_14 = 0x7a3c19e2 → 0x100003fd0
```

## Writing the result back to the listing

The `annotate_deobfuscation` tool runs the passes (all by default, or the `deobfuscate` list)
on one function and writes what they found to the listing:

- a **post comment** at every changed branch: "deobf: continues at `target` (flattening
  dispatcher skipped)" or "deobf: never branches to `target` (opaque predicate)". Comments are
  saved with the project and can be undone. Running the tool again adds nothing twice.
- a **jump cross reference** from each recovered branch to its real successor, so
  `xrefs` and the listing's reference markers show where a case block actually continues.
  These references live in the session's reference index: they are rebuilt by reanalysis and
  are not saved, so run the tool again after reopening the binary.

```bash
see call annotate_deobfuscation '{"binary_id":"…","address":"main"}'
```

The binary is not patched, by design. A recovered edge often cannot become one instruction
at its branch site: a conditional transition needs a compare and two jumps where the
original had one jump to the dispatcher, replayed dispatcher stores need room, and a far
case block may be out of a short branch's range. Patching would also change the bytes that
hashes, signatures and the debugger see. The comment-and-reference write-back gives the
listing the same information without touching the file. To make a transition permanent, use
the patch tools (docs/patching.md) on the branch sites `edges` lists.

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

**More than 4 leaves.** One bitwise subtree may have up to 6 leaves (its truth table has 64
rows). The whole expression may have up to 16 variables:

- **Variable partitioning.** After the basis expansion, the monomials are split into groups
  that share no variable (union-find over the variables each monomial reads). Each group of
  at most 4 variables is rendered by the signature method on its own, and the groups are
  added up. A larger group stays in the conjunction basis. For example,
  `((a^b) + 2(a&b)) + ((c|d) − (c&d)) + ((e^f) + 2(e&f))` becomes `a + b + (c^d) + e + f`.
- **Sub-expression solving.** When the whole tree has more than 4 leaves and no method
  improves it, each operand is simplified on its own and the rebuilt tree is tried again. A
  product of two 3-variable MBA factors becomes the product of their simplified forms.

The basis methods are exact. As a guard against bugs, every replacement is also checked on
48 random and corner-case inputs before it is used.

## Opaque predicate removal

A conditional branch whose condition has the same value on every run is folded. If the
condition is always true, the branch becomes a goto; if always false, it is removed. The
edge that is never taken is deleted. Blocks that only that edge reached are removed, and
phi nodes lose the inputs for deleted edges (a phi left with one input becomes a copy).

Conditions are decided by these analyses, in order. All of them are sound for machine
arithmetic, which wraps mod 2<sup>w</sup>:

- **Known bits.** For each value, the bits known to be 0 or 1. This covers masks, shifts,
  zero and sign extensions, truncation, unsigned remainder and division by constants, signed
  remainder by a power of two, popcount, comparisons, and phis (the meet of their inputs).
- **Ranges.** Unsigned and signed bounds that follow from the known bits. For example,
  `(x & 0xff) < 0x100` is always true.
- **Low-bit enumeration.** The low *k* bits of a tree of + − × & | ^ ~ << depend only on the
  low *k* bits of its leaves. The analysis enumerates the leaves mod 2<sup>k</sup>: k = 4
  with up to 3 leaves, 3 with four, and (for comparisons) 2 with five or six. This proves
  `x*(x+1)` even, x² mod 4 ∈ {0, 1}, and `7*y*y − 1 != x*x` (the residues never meet mod 8).
  An equality is proven false when the low bits never match. It is proven true only when
  they always match and the high bits of both sides are known to be zero.
- **Odd moduli without overflow.** For `t % n == k` with a small n that is not a power of
  two (3 ≤ n ≤ 64, unsigned remainder, or signed with t known non-negative), interval
  arithmetic over the + − × tree of t, starting from each leaf's known-bit range, checks
  that no step can wrap. Then t is the true integer value, residues mod n are homomorphic,
  and enumerating the leaves mod n (up to 6 leaves, 65536 cases) decides the comparison.
  `x*(x+1)*(x+2) % 3 == 0` is folded when x is, for example, a zero-extended 16-bit value. With
  a full 64-bit x the product can wrap and the predicate is really not constant, so it stays.
- **Bit-vector prover.** A condition still open (up to 96 nodes, at least 3 operators) is
  sent to the SeeSymbolic solver, which bit-blasts it to SAT. It is always false when the
  condition is unsatisfiable and always true when its negation is. Each query has a budget
  of 5000 conflicts and at most about two 64-bit multiplications (a division counts double),
  so a decompile with passes on stays fast. The report says "bit-vector solver". The prover
  is installed by SeeTools (app, CLI and MCP sessions); Swift code that uses SeeDecompiler
  alone can install one with `NPredicateSolver.install(_:)`.

## Control-flow flattening recovery

This follows the published OLLVM unflattening approach: find the dispatcher, recover each
case block's next state, and reconnect the case blocks directly.

1. **Dispatcher.** The head is a block whose code reads only the state S and ends in a
   conditional branch. S is one location, or a state spread over up to 3 locations (two
   halves, a state and a key, `switch (s1 ^ s2)`), each in a register, a stack slot or a
   global. The head is grown into a region of blocks that compare values derived from S.
   These can be comparison chains, binary-search trees, or jump tables in read-only memory.
   Region blocks may also store to memory (for example spill the state to a global): those
   stores are replayed, see step 3. Every region block other than the head is reached only
   from the region and never writes S. The blocks the region branches out to are the case
   blocks. A stack slot whose address is taken is not accepted as a state location.
2. **Transitions.** For every edge back to the head, the pass finds the value of S at the
   end of the source block by propagation inside that block. Edges that pass through blocks
   that only move values and jump are included, and so is the single predecessor of a block
   that has one. Loads from read-only memory are evaluated, so `S = table[i]` with a known i
   works. A value that depends on one unknown condition is tracked as a pair (its value when
   the condition holds, and when not) through arithmetic, selects and table loads:
   `S = c`, `S = S + c` and `S = table[k]` give one successor; `S = cond ? a : b` (a select,
   x86 `cmov`, AArch64 `csel`), `S = b + (a − b) * cond` and `S = table[cond]` give a
   conditional branch on `cond`. For a block that only the dispatcher reaches, through a test
   of S against k, propagation starts from S = k. The test can be `S == k`, a flag test such
   as x86 `cmp`/`sub` then `je` (ZF = (S − k) == 0), `jne` (a negated flag), an `xor`- or
   `add −k`-based test, or AArch64 `subs` then `b.eq`.
3. **Rebuild.** Running the dispatcher on the state gives the case block it selects. The
   edge is redirected there unless something the skipped blocks wrote (dispatcher temps,
   flags, copies) is live on entry to that block. Liveness counts the registers calls and
   returns read implicitly: the argument registers and stack pointer at a call, and the
   return registers, callee-saved registers and stack pointer at a return (all registers on
   targets without a calling convention). Stores the dispatcher would have made on the way
   are inserted, with their constant addresses and values, before the redirected branch. The
   pass changes the function only when it finds at least two such transitions, so an
   ordinary counted loop is left alone. When no edge reaches the dispatcher any more, its
   blocks are removed. The writes of each state location are removed too, if nothing else
   reads it.

**Shared tails.** When a case block does real work (stores, loads, arithmetic) and then sets
the state from a value its predecessors computed differently, its state is unknown on its
own. If every predecessor makes it a known constant, the tail is duplicated once per
predecessor (up to 8 predecessors, 48 ops and 32 copies per dispatcher; no calls, returns or
computed jumps), and each copy is resolved separately. A copy gets a synthetic start address
(0xFD in the top byte, then the copy number and the original 48-bit address); the report's
`edges` give the original address.

Up to 8 dispatchers are handled per function (nested flattening).

## Limitations

What remains, and why:

- **Backends.** The passes work on the native decompiler's IR; Ghidra's decompiler has its
  own IR and no hook for them. So when the native decompiler fails outright on a function,
  `auto` and `ghidra` return Ghidra's output without the passes (there is no native output
  to keep). A function whose decompiler overrides need Ghidra (split or merged variables,
  union fields, call-site prototypes) also stays with Ghidra, because only Ghidra implements
  those overrides.
- **MBA:**
  - Partitioning handles up to 16 variables, and one bitwise subtree up to 6 leaves. A group
    of variables that cannot be separated and has more than 4 of them stays in the
    conjunction basis instead of the shortest signature form: the signature method needs
    2<sup>n</sup> evaluations and its tables grow exponentially. Polynomials are limited to
    degree 4 and 128 terms for the same reason.
  - Not covered by this round, and still open: bitwise operations with constants other than
    0 and −1 (`x & 0xff`, `x ^ 0x5a`) are opaque subterms, so MBA built on constant masks is
    not simplified; shifts by a non-constant amount, right shifts, division and comparisons
    stop the tree; expressions are read only through same-width ops, so MBA spread across
    zero extensions is missed; the replacement can read a leaf later than the original did,
    and coalescing then adds a copy, which can show as an extra variable.
- **Opaque predicates:**
  - Values loaded from writable memory (globals, through pointers) are treated as unknown.
    Any store, callee or other thread may change them, so folding a predicate that holds only
    for their current value would need whole-program alias analysis and is unsound in
    general. Predicates that hold for every value (`g*(g+1)` even) are still folded.
  - The bit-vector prover is bounded (5000 conflicts, about two 64-bit multiplications per
    query) so decompiling stays interactive; harder conditions are left alone. It is
    available where SeeTools installs it (app, CLI, MCP), not in bare SeeDecompiler use
    unless the caller installs one.
- **Flattening:**
  - A dispatcher may not contain calls: a callee can change any state, and its effects
    cannot be replayed on each redirected edge. A dispatcher store whose address or value is
    not a constant for the given state blocks that edge for the same reason.
  - A state computed through calls or loaded from writable memory leaves that edge
    unresolved (as for opaque predicates, the value is not knowable statically): it keeps
    going through the dispatcher, and the dispatcher stays.
  - A state spread over more than 3 locations is not detected (a head reading many values is
    almost always ordinary code, and the false-positive guard needs every location constant).
  - Shared tails with calls, returns or computed jumps are not duplicated, nor tails whose
    predecessors give a conditional (two-way) state: the copy would need its own branch
    rebuilt, and calls would be executed from several copies of one call site, which the
    call and ABI tables key by op.
- **Listing.** `annotate_deobfuscation` writes comments and references; it does not patch the
  binary (see "Writing the result back to the listing" for why). Its references are kept in
  memory only, because the reference index is rebuilt from the code on reanalysis.
