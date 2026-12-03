# Symbolic execution and value-set analysis

`SeeSymbolic` runs over SLEIGH p-code, like the emulator (docs/emulator.md), but with every value a
bit-vector expression instead of an integer. It answers three questions: which inputs reach an
address, whether a branch can go each way, and which values a register can hold at an address. A
second analysis, value-set analysis (VSA), bounds register and stack values over a function's
CFG and resolves indirect jumps and calls. There is no external solver: See has its own SAT
solver and bit-blaster, written in Swift.

## Pieces

| File | What it does |
|---|---|
| `Expr.swift` | Bit-vector expressions, 1–128 bits (width 1 is a boolean). The constructors fold constants and rewrite locally. For example, `x+c1+c2` becomes `x+(c1+c2)`, `eq(x+c, k)` becomes `eq(x, k-c)`, extracts of `zext`/`concat` are taken from the inner value, and adjacent extracts are merged again. So concrete p-code evaluates to constants, and a register read back byte by byte is the original symbol again. `upperBound` gives a cheap upper bound, so `(x & 7) < 8` folds to true. |
| `SAT.swift` | CDCL SAT solver: two watched literals, 1-UIP learning with clause minimisation, VSIDS on a binary heap, phase saving, Luby restarts, learned-clause reduction, incremental solving under assumptions, and a conflict budget. |
| `BitBlaster.swift` | `BVSolver`. Tseitin encoding with structural hashing of AND/XOR gates and constant propagation. Adders are ripple-carry; multiplication is shift-add; division is restoring division (SMT-LIB semantics for division by zero); shifts are barrel shifters. Path constraints are passed as assumptions, so each expression is blasted once and the CNF is shared by every query. Queries: `check`, `model`, `values(of:limit:)` (enumeration with blocking clauses behind an activation literal), and `extreme(of:maximum:)` (unsigned min or max, bit by bit from the MSB). |
| `Pcode.swift` | `PcodeDecoder` decodes through SLEIGH and resolves each varnode's space once per address. `PcodeEvaluator` gives the semantics of every op over `Expr`, mirroring `Emulator.arith`. Carry, scarry and sborrow are written as expressions. P-code-relative branches stay inside the instruction. Float ops, `insert`/`zpull`/`spull` and wide (>16 bytes) operations produce fresh symbols. A BRANCHIND to the output of a CALLOTHER (AArch64 `brk`) is a trap. |
| `Executor.swift` | `SymbolicEngine`: path exploration. |
| `ValueSet.swift`, `VSA.swift` | The abstract domain and `ValueSetAnalysis`. |

`Emulator+ABI.swift` (SeeEmulator) exposes the frame facts the emulator reads from the compiler
spec: the stack pointer, the return-address location, the stack shift, the argument and return
registers, the sentinel return address, the stack range and the top-level registers. Both
analyses set up the frame exactly as `emulate` does. Concrete memory is read through the
emulator's paged memory, so loader fixups (rebases, bound imports) apply.

## Symbolic execution

- **State.** Registers and memory are byte maps of expressions. A register byte that nobody
  wrote reads as part of a symbol named after its top-level register (`x0`, `rdi`; reading
  `edi` gives `rdi:32`). Memory nobody wrote is concrete image bytes when the address is mapped.
  The stack reads as `stack[±off]`, relative to the entry SP (x86-32 arguments show up as
  `stack[+0x4]` and so on). Other memory reads as `mem_ADDR`. `symbolic_memory` buffers are
  per-byte symbols `name[i]`. The stack pointer and the return address are concrete (the emulator's
  stack top and sentinel). Concrete `registers` and `memory` override this.
- **Symbolic pointers.** A load through a symbolic address enumerates its values. With at most
  `maxPointerValues` (8) of them, the result is an if-then-else over the possible addresses (this
  is how a jump table on a symbolic index becomes exact). With more, the load is concretised to
  one address and that choice is added to the path condition. Stores are always concretised.
- **Forking.** Every path carries a *witness*, a model of its path condition. At a CBRANCH, the
  side that the witness satisfies needs no solver call; the other side takes one. BRANCHIND,
  CALLIND and RETURN with a symbolic target fork once per value (`maxIndirectTargets`). Reaching
  the sentinel return address ends the path as `returned`.
- **Calls.** The policy is the emulator's `CallPolicy`. By default local functions are stepped
  into up to `maxCallDepth` levels, and imports are skipped. A skipped call pops a pushed return
  address and gives the return register a fresh symbol `ret_<name>#n@site`, or a concrete value from
  a `skip` hook. A call to a non-returning function (`exit`, `abort`, `__stack_chk_fail`, …) ends
  the path.
- **Search.** DFS or BFS over a worklist. Bounds: `loopBound` (times one instruction may run on
  a path), `maxPathSteps`, `maxSteps`, `maxStates`, `timeout`, and the SAT conflict budget per call.
  Paths stop at the target (collected), at `avoid` addresses, or at a bound. The stats count how
  each path ended. `exhaustive` is true only when no bound cut the search, and only then is
  "not found" a proof of unreachability.

## Value-set analysis

- **Domain.** An `AbsValue` is ⊤, a `NumSet`, or `stack(NumSet)` (entry SP plus offsets). A
  `NumSet` is an exact sorted set of at most 64 values, or a strided interval `s[lo, hi]`.
  Arithmetic on two sets is computed element by element (modulo 2^width), so tables of offsets
  stay exact. Intervals that would leave `[0, 2^w)` become ⊤.
- **Transfer.** A block runs through the same `PcodeEvaluator` as symbolic execution. Every
  location the block reads before writing it becomes a symbol bound to that location's entry
  value. A narrower read of a register (`w0`) uses a narrower entry when there is one. The
  block's output expressions are then evaluated in the abstract domain. Loads from `entry SP +
  k` read stack slots. A load through a set of at most 1024 addresses in read-only memory
  (non-writable or executable segments, `__const`, `.rodata`, GOT slots) reads every entry and
  gives the set of values. Other loads are ⊤. Stores to non-stack memory are not tracked.
- **Refinement.** The block's branch condition is broken into unsigned atoms (`<u`, `<=u`, `==`,
  through `!`, `&&`, `||`). Each edge gets the bounds that hold on it. The bounds apply to the
  sub-expression they constrain (for example `x0:32` after `cmp w0, #3`), both inside the exit
  values and as narrower entries of locations the block left unchanged.
- **Fixpoint.** Worklist over the function's blocks. Joins keep the locations both sides know.
  After `widenAfter` (3) visits a growing bound goes to the extreme. Targets of resolved indirect
  jumps that are blocks of the function are followed as successors. Calls make the return
  registers ⊤ and pop a pushed return address.
- **Results.** Each indirect jump or call site gets its abstract target value. When that value is
  a finite set of executable addresses (or bound imports), the site is `resolved`.
  `ValueSetAnalysis.references` turns the targets into `XRef`s. `value_set apply=true` adds them
  with `Program.addXRefs`, so they show up in `xrefs_to` and the references view.

## Tools and CLI

- `symbolic_reach`: `target`, `address` (start; default: the function containing the target),
  `strategy`, `loop_bound`, `max_steps`, `max_states`, `max_call_depth`, `call_policy`,
  `skip_calls`, `avoid`, `registers`, `memory`, `symbolic_memory`, `max_solutions`,
  `timeout_ms`. It returns, per reaching path, the inputs (argument registers, buffers, and every
  symbol of the path condition, marked `constrained`), the branch decisions, the path condition
  (rendered) and a trace.
- `symbolic_solve`: `at` plus `query`. With `values` (and `register`, or
  `memory_address` + `memory_size`), it returns an exact value list, or min/max when there are more
  than `max_values` values, per path and combined, together with the expression. With `branch`,
  it reports whether the taken and fall-through sides are feasible, with example inputs. It
  takes the same exploration options.
- `value_set`: `address` (function), `register` (or `stack[+0x10]`, `stack[-0x8:4]`) with `at`,
  `apply`, `include_states`.

```sh
see symbolic reach bin --target 0x100003f40 --symbolic-mem 0x200000:16:key
see symbolic solve bin --at 0x100003f38 --branch
see symbolic solve bin --at 0x100003f40 --register x0
see value-set bin --function _dispatch --register w8 --at 0x100003f20
```

## UI

Right-click an instruction in the listing and choose **Find Path Here…** (symbolic_reach to that
address) or **Possible Values…** (symbolic_solve on a register, the return register by default).
The sheet has fields for the start function and the loop bound. It lists the inputs and the
branch decisions (with **Go** buttons), or the values and their expression.

## Limitations

- Little-endian languages only. Values wider than 16 bytes (ymm/zmm/SVE) are fresh symbols,
  except plain copies.
- Floating-point ops produce unconstrained values. There is no OS model: syscalls are CALLOTHER,
  and a CALLOTHER output is its first operand (when the sizes match) or a fresh symbol.
- Stores through symbolic pointers are concretised to one address, and loads through more
  than 8 possible addresses are concretised too, so paths that depend on other aliasing are
  missed. Symbolic memory sizes (`malloc(n)` with symbolic `n`) are not modelled.
- Skipped calls do not clobber caller-saved registers or memory.
- The solver is complete but naive about non-linear arithmetic: wide multiplications and
  divisions between two symbols can exhaust the conflict budget, which shows as `solver_limit`
  path ends and a non-exhaustive search.
- VSA is not sound for aliasing: stores through non-stack pointers are ignored, and a load from
  writable memory is ⊤ (function-pointer variables in `__data`/`__bss` stay unresolved). Signed
  comparisons (`b.gt`, `jl`) do not refine values; only unsigned bounds and equality do.
  Callees are not analysed (no interprocedural summaries).
- Resolved targets are added as references, but the functions' CFGs are not re-disassembled
  from them; blocks that analysis never discovered stay undiscovered.
