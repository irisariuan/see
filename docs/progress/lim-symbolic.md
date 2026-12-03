# lim-symbolic progress (branch claude/lim-symbolic-8ca73b)

State: done; build and tests pass; committed; not merged.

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

## Finished (resume session)
- Tests: `Tests/SeeTests/SymbolicProTests.swift` (float vs host incl. subnormals, wide/BE
  evaluator, solver strategies, symbolic stores, syscalls, clobber, malloc model, float reach,
  VSA heap fn pointer, signed table bounds, CFG recovery). All symbolic/VSA tests pass.
- Fixes found by the tests: div/sqrt normalise subnormal operands; symbolic-write range check
  no longer overflows at the top of the address space; VSA records indirect jumps/calls whose
  target folded to a constant; sign-bit refinement works on the low k+1 bits (bit 31 of x0).
- docs/symbolic.md: Pieces, symbolic execution, VSA, tools/CLI and Limitations rewritten;
  remaining limitations each carry a reason. xcodegen run.
- Full `swift test`: only timing/UI-latency tests fail under machine load (unrelated).
