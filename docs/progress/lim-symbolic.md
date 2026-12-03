# lim-symbolic progress (branch claude/lim-symbolic-8ca73b)

State: `swift build` passes; existing `SymbolicTests` pass. All work is committed. Not merged.

## Done (code, in Sources/SeeSymbolic unless noted)
- Big-endian: `ByteStore.bigEndian` + `bitOffset`; executor and VSA honour `abi.bigEndian`
  (BE guard removed from both inits); VSA sub-register/extract mapping is byte-order aware.
- Values > 16 bytes: `PcodeWide.swift` (`WideValue` pieces) — copy/load/store, and/or/xor/not,
  add/sub/neg, compares, constant shifts, zext/sext, piece/subpiece, popcount. Wide mul/div → fresh.
- IEEE float: `FloatOps.swift` — bit-precise half/single/double add, sub, mul, div, sqrt,
  compare, nan, neg, abs, int2float, float2float, trunc (saturating), ceil/floor/round. RNE.
  x87/quad still fresh symbols (intermediates exceed the 128-bit Expr cap).
- insert/zpull/spull modelled in `PcodeEvaluator.compute`.
- Syscall/OS model: `SymOS.swift` — `SymbolicOptions.syscalls` (nil = auto from format), read
  (symbolic `stdin[i]`), write, exit (new `PathEnd.exited`, `SymState.exitStatus`), mmap/brk/
  munmap/mprotect, unknown → fresh symbol. PcodeMachine `userOp` hook + `PcodeExit.halt`.
- libc models for skipped imports (`modelLibrary`): malloc/calloc/realloc/free/new/delete,
  memset/bzero/memcpy/memmove (bounded symbolic sizes via conditional writes), strlen (64-byte ite).
- Symbolic pointers: loads ≤ `maxPointerValues` (now 32) exact ite; stores to bounded sets are
  conditional writes; unbounded stores go to a lazy array log (`symWrites`, `maxSymbolicWrites`,
  with `memGen` ordering); unbounded loads still concretise.
- Skipped calls: clobber caller-saved regs from the cspec (`clobberCallerSaved`) and havoc
  `havocPointerArguments` bytes behind concrete pointer args (stack limited to the caller frame).
- Solver: mul narrowing rewrite (`Expr.significantWidth`), NAF constant multiplier, division
  by constant via fresh q/r, under-approximation refinement for non-linear cones, unsat cache.
- VSA: a-locs `.global`/`.heap(site)`, flags `.framePrivate`/`.globalsIntact`, `AbsValue.heap`,
  strong/weak updates, havoc on unknown stores, image initialisers for globals not written
  elsewhere (write xrefs), escape on calls, callee return summaries (`summaryDepth`),
  signed refinement incl. SF!=OF / N!=V idiom (`Refinement.Bound`, `normalize`).
- CFG recovery: `VSARecovery.swift` (`analyzeRecovering`, `commit`, `mergeBlocks`);
  `Sources/SeeAnalysis/Program+RecoveredFlow.swift` (`replaceFunctionBlocks`, new file);
  `value_set` tool gets `recover` (default true) / `apply` commits CFG; CLI `--apply`, `--no-recover`.

## Half-done / not done
- No new tests yet. No docs/symbolic.md update yet. `cd App && xcodegen` not run yet
  (new files: PcodeWide.swift, FloatOps.swift, SymOS.swift, VSARecovery.swift,
  SeeAnalysis/Program+RecoveredFlow.swift).

## Next steps
1. `cd App && xcodegen`.
2. Tests in Tests/SeeTests/SymbolicTests.swift: FloatOps vs Swift Float/Double on random +
   special values (evaluate with constants); WideValue add/shift/piece; big-endian
   ByteStore round trip; SAT with constant division and 32×32 mul (check
   `underApproximationHits`); symbolic store through bounded/unbounded pointer then load;
   syscall read/exit on an x86-64 ELF-like raw program (set `syscalls: .linux`); skipped-call
   clobber; VSA global fn-pointer store+indirect call resolved, heap site store+call,
   signed `b.lt` refinement; `analyzeRecovering` on jumpTableFunction with blocks
   0x1014…0x102c removed → addedBlocks non-empty.
3. Rewrite docs/symbolic.md Pieces/Limitations. Remaining limitations with reasons:
   x87/quad floats (128-bit Expr cap), wide mul/div, unbounded symbolic loads concretise,
   NaN payload of generated NaNs is the default NaN, VSA mod/ref relies on write references.
4. swift test --filter Symbolic, commit.
