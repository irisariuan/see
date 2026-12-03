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
| `BitBlaster.swift` | `BVSolver`. Tseitin encoding with structural hashing of AND/XOR gates and constant propagation. Adders are ripple-carry. Multiplication is shift-add over the narrower operand (by zero bits); a constant factor uses its non-adjacent form, so a 64-bit constant costs a few adders. `zext(a)*zext(b)` is narrowed to the width of the product. Division by a constant is replaced by fresh `q`, `r` with `x = q·k + r`, `r < k` (no divider circuit); other division is restoring division (SMT-LIB semantics for division by zero). Shifts are barrel shifters. A query that runs out of budget is retried under-approximated (wide symbols restricted to their low quarter, then half, of the bits); a model found that way is a real model. Unsat answers are cached by assumption set. Path constraints are passed as assumptions, so each expression is blasted once and the CNF is shared by every query. Queries: `check`, `model`, `values(of:limit:)` (enumeration with blocking clauses behind an activation literal), and `extreme(of:maximum:)` (unsigned min or max, bit by bit from the MSB). |
| `Pcode.swift` | `PcodeDecoder` decodes through SLEIGH and resolves each varnode's space once per address. `PcodeEvaluator` gives the semantics of every op over `Expr`, mirroring `Emulator.arith`. Carry, scarry and sborrow are written as expressions. P-code-relative branches stay inside the instruction. Byte order follows the language (big-endian stores put the most significant byte first). `insert`, `zpull` and `spull` are exact. A CALLOTHER goes to the machine's `userOp` hook (the syscall model) first. A BRANCHIND to the output of a CALLOTHER (AArch64 `brk`) is a trap. |
| `PcodeWide.swift` | Values wider than 16 bytes (ymm, zmm, SVE) as lists of ≤128-bit pieces: copies, extensions, bitwise ops, add/sub with a carry chain, comparisons, constant shifts, `piece`/`subpiece`, popcount. |
| `FloatOps.swift` | Bit-precise IEEE 754 binary16/32/64 over `Expr`, round to nearest even: add, sub, mul, div, sqrt, compares, NaN tests, int↔float, float↔float, truncation, floor/ceil/round. Subnormals, infinities, signed zeros and NaN propagation are exact. |
| `Executor.swift` | `SymbolicEngine`: path exploration and symbolic memory. |
| `SymOS.swift` | The OS model: syscalls (Linux AArch64/x86-64 numbering by default), a heap, and models of common libc calls; caller-saved clobbering and pointer-argument havoc for skipped calls. |
| `ValueSet.swift`, `VSA.swift` | The abstract domain and `ValueSetAnalysis`. |
| `VSARecovery.swift` | `analyzeRecovering`: grows a function's CFG from resolved indirect-jump targets and re-runs the analysis. |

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
  `maxPointerValues` (32) of them, the result is an if-then-else over the possible addresses (this
  is how a jump table on a symbolic index becomes exact). With more, the load is concretised to
  one address and that choice is added to the path condition. A store through a pointer with at
  most `maxPointerValues` values is a conditional write at each address. A store through an
  unbounded pointer is logged as a symbolic write with its solver-computed address range (up to
  `maxSymbolicWrites`, 16, per path): every later load of a byte in that range becomes
  `ite(ptr == a, stored, old)`, until a concrete store to that byte supersedes it. Past that
  limit the store is concretised.
- **Byte order and width.** Big-endian languages are supported (registers, memory, sub-register
  reads). Values wider than 16 bytes are piecewise (`PcodeWide.swift`).
- **Floating point.** FLOAT_* ops are bit-precise IEEE 754 for half, single and double
  (`FloatOps.swift`), so the solver can invert float arithmetic and compares (`x * 2.0 == 6.0`
  gives `x = 3.0`).
- **OS model.** `syscalls` (`.linux`, `.macos`, `.none`; default from the file format) maps a
  syscall CALLOTHER by the convention's number register: `read` fills the buffer with symbols
  `stdin[i]` (fd 0) or `fd<N>[i]`, numbered on along the stream, and returns the full count
  (fd, buffer and count are concretised), `write` returns its length, `exit`/`exit_group` end
  the path as `exited` (`SymState.exitStatus`), `mmap` hands out memory from a heap above the
  image (zero for anonymous maps, symbols for file maps), `brk` grows a zeroed break,
  `munmap`/`mprotect` return 0.
  Other syscalls return a fresh `sys_N` symbol, so no path is lost.
- **Forking.** Every path carries a *witness*, a model of its path condition. At a CBRANCH, the
  side that the witness satisfies needs no solver call; the other side takes one. BRANCHIND,
  CALLIND and RETURN with a symbolic target fork once per value (`maxIndirectTargets`). Reaching
  the sentinel return address ends the path as `returned`.
- **Calls.** The policy is the emulator's `CallPolicy`. By default local functions are stepped
  into up to `maxCallDepth` levels, and imports are skipped. A skipped call pops a pushed return
  address and gives the return register a fresh symbol `ret_<name>#n@site`, or a concrete value from
  a `skip` hook. A call to a non-returning function (`exit`, `abort`, `__stack_chk_fail`, …) ends
  the path. With `modelLibrary` (default on), skipped `malloc`/`calloc`/`realloc`/`free`
  (and C++ `new`/`delete`), `memset`, `bzero`, `memcpy`/`memmove` and `strlen` run a model:
  allocations return fresh heap regions (a symbolic size reserves its maximum, up to 1 MB), and
  the memory functions write or read bytes as the real ones do, up to `maxModelBytes`. Any other
  skipped call overwrites the convention's caller-saved registers with fresh symbols
  (`clobberCallerSaved`) and havocs `havocPointerArguments` (64) bytes of writable memory behind
  each concrete pointer argument.
- **Search.** DFS or BFS over a worklist. Bounds: `loopBound` (times one instruction may run on
  a path), `maxPathSteps`, `maxSteps`, `maxStates`, `timeout`, and the SAT conflict budget per call.
  Paths stop at the target (collected), at `avoid` addresses, or at a bound. The stats count how
  each path ended. `exhaustive` is true only when no bound cut the search, and only then is
  "not found" a proof of unreachability.

## Value-set analysis

- **Domain.** An `AbsValue` is ⊤, a `NumSet`, `stack(NumSet)` (entry SP plus offsets), or
  `heap(site, NumSet)` (offsets into the block an allocator call at `site` returned). A
  `NumSet` is an exact sorted set of at most 64 values, or a strided interval `s[lo, hi]`.
  Arithmetic on two sets is computed element by element (modulo 2^width), so tables of offsets
  stay exact. Intervals that would leave `[0, 2^w)` become ⊤.
- **Transfer.** A block runs through the same `PcodeEvaluator` as symbolic execution. Every
  location the block reads before writing it becomes a symbol bound to that location's entry
  value. A narrower read of a register (`w0`) uses a narrower entry when there is one. The
  block's output expressions are then evaluated in the abstract domain. Loads from `entry SP +
  k` read stack slots. A load through a set of at most 1024 addresses in read-only memory
  (non-writable or executable segments, `__const`, `.rodata`, GOT slots) reads every entry and
  gives the set of values.
- **A-locs.** Memory locations are abstract locations: stack slots, globals (`global(addr,
  size)`) and heap cells (`heap(site, offset, size)`). A store to a single known address is a
  strong update; a store to a set of addresses joins into each (weak update); a store through ⊤
  havocs all non-stack memory. A global nobody in the function wrote reads as its image
  initialiser (`globalsFromImage`) when no instruction outside the function writes it (by
  write references), else ⊤. Heap cells use the most recent allocation at each site (strong
  updates).
- **Refinement.** The block's branch condition is broken into atoms (`<u`, `<=u`, `==`, `<s`,
  `<=s`, sign bits, through `!`, `&&`, `||`). Flag idioms (`SF != OF` after a subtract, as in
  `jl` / `b.lt`, and `b.gt`'s `!Z && N == V`) are rewritten to signed comparisons first
  (`signedRefinement`, default on). Each edge gets the bounds that hold on it. The bounds apply to the
  sub-expression they constrain (for example `x0:32` after `cmp w0, #3`), both inside the exit
  values and as narrower entries of locations the block left unchanged.
- **Fixpoint.** Worklist over the function's blocks. Joins keep the locations both sides know.
  After `widenAfter` (3) visits a growing bound goes to the extreme. Targets of resolved indirect
  jumps that are blocks of the function are followed as successors. A call pops a pushed return
  address; its return register gets `heap(site, 0)` for allocators, else the callee's return
  summary (the callee analysed up to `summaryDepth`, 2, levels deep; frame-relative or
  non-converged summaries are ⊤). Stack memory from a pointer argument upward and heap blocks
  passed as arguments are havocked, and so are globals that other functions write.
- **CFG recovery.** `analyzeRecovering` (the default for the `value_set` tool) disassembles
  resolved jump targets that the function lacks, splits blocks entered mid-way, adds the
  targets as successors, and re-runs the analysis until nothing new turns up (at most 4
  rounds). Jumps to other functions' entries are tail calls and are left alone. Resolved call
  targets that are code but not functions are reported as new functions.
- **Results.** Each indirect jump or call site gets its abstract target value. When that value is
  a finite set of executable addresses (or bound imports), the site is `resolved`.
  `ValueSetAnalysis.references` turns the targets into `XRef`s. `value_set apply=true` adds them
  with `Program.addXRefs`, so they show up in `xrefs_to` and the references view, writes the
  recovered CFG back (`Program.replaceFunctionBlocks`) and defines the new functions.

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
  `apply`, `recover` (default true), `include_states`. It returns `added_blocks`,
  `new_functions`, `rounds` and `return_value` besides the resolutions.

```sh
see symbolic reach bin --target 0x100003f40 --symbolic-mem 0x200000:16:key
see symbolic solve bin --at 0x100003f38 --branch
see symbolic solve bin --at 0x100003f40 --register x0
see value-set bin --function _dispatch --register w8 --at 0x100003f20
see value-set bin --function _dispatch --apply        # commit recovered blocks and references
see value-set bin --function _dispatch --no-recover   # one pass, no CFG growth
```

## UI

Right-click an instruction in the listing and choose **Find Path Here…** (symbolic_reach to that
address) or **Possible Values…** (symbolic_solve on a register, the return register by default).
The sheet has fields for the start function and the loop bound. It lists the inputs and the
branch decisions (with **Go** buttons), or the values and their expression.

## Limitations

What remains, and why:

- x87 80-bit and IEEE quad floats are fresh symbols: their intermediate significands (2×64 or
  2×113 bits plus guard bits) do not fit the 128-bit `Expr` width that every op is built on.
- Multiply, divide and variable shifts on values wider than 16 bytes are fresh symbols, for the
  same reason (a 256-bit product needs a 512-bit intermediate). Vector code does these lane-wise
  through `subpiece`/`piece`, which are exact, so this mainly affects scalar 256-bit maths.
- An invalid float operation gives the positive default NaN (`0x7fc00000`), as AArch64 and SSE do;
  x86 x87's negative "indefinite" NaN is not reproduced (x87 is not modelled anyway).
- A load through an unbounded symbolic pointer (more than `maxPointerValues` values) is still
  concretised to one address. An if-then-else over the whole address space, or an array theory,
  would make every such load unsolvable in practice; symbolic *stores* are kept (above), and a
  load through a bounded pointer is exact. Past `maxSymbolicWrites` per path, stores concretise
  too.
- The OS model is a model: the syscall and libc calls listed above, with concretised fds and
  sizes. Files, signals, threads and the environment are not modelled (unknown syscalls return
  fresh symbols, so no path is lost, but their side effects are missing). A symbolic `malloc`
  size reserves its maximum, capped at 1 MB.
- The solver is complete, so a hard non-linear query (e.g. factoring a 128-bit product) can still
  exhaust the conflict budget, which shows as `solver_limit` path ends and a non-exhaustive
  search. This is inherent to bit-blasting.
- VSA's mod/ref for globals relies on write references: a global written only through a computed
  pointer elsewhere is assumed unchanged across calls. Heap a-locs are per allocation site with
  strong updates to the most recent allocation, so two live blocks from one site in a loop are
  conflated. Summaries cover return values only, not side effects (callees' writes go through
  the escape and havoc rules above).
