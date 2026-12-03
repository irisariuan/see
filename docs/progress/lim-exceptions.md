# lim-exceptions: progress (paused)

Branch `claude/lim-exceptions-524ef6`. Goal: close every item in `docs/exceptions.md` Limitations.
State: `swift build` passes and the existing `ExceptionTests` (7) pass. New features are verified by
hand with the CLI (`see eh`, `see decompile`, `see disasm`) on clang-built binaries, but have no new
tests yet. The docs are not updated yet.

## Done (code)
- **FH4**: `parseFuncInfo4` and its helpers (`fh4Unsigned`, `parseHandlerMap4`, `parseUnwindMap4`) in
  SeeLoaders/ExceptionTables.swift decode try blocks, catch handlers (types, adjectives, catch object
  offset) and the unwind map. Unwind-map states become cleanup regions (`cleanupRegions`). FH3
  unwind maps now become cleanup regions too.
- **Exception directory**: read from PE data directory 3 (`peDirectory`), falling back to the `.pdata` section.
- **x86 SEH**: `parseX86SEH` finds frames from `push size; push table; call __SEH_prolog*` (the prolog
  routine is found by name or by its body) and from the inline `push ebp…push -1/-2; push table; push
  handler; mov eax, fs:[0]` prologue. It reads handler3/handler4 scope tables, and try ranges from
  `mov [ebp-4], n` stores. Filters become funclets. The load-config SafeSEH table goes to
  `ExceptionTables.safeSEHHandlers` and the function starts.
- **ARM EHABI** (also listed in Limitations): `parseARMExidx` for the generic model (personality + LSDA)
  and the compact model, plus `parseARMDescriptors` for pr1/pr2. ARM LSDA type entries are decoded as
  R_ARM_TARGET2. ELFRelocatable now applies TARGET2 (41) as absolute in objects (a one-token edit in a
  shared loader file).
- **Personalities**: `personalityLanguage` covers C++, ObjC, Rust, C (`__gcc_personality_v0`), Ada and
  Swift. The result is stored in `FunctionEHInfo.language`. A named personality See does not know is
  set to scheme `unknown` and its LSDA is not decoded. ObjC `OBJC_EHTYPE_$_X` catch types print as
  `X *`. ObjC regions print as `@try`/`@catch`.
- **Per-clause handlers**: `EHHandler.selector` holds the Itanium filter value. `Program.resolvedExceptionInfo`
  follows the landing pad's `cmp sel,k; b.eq/ne` chain and fills `EHHandler.clause`. ARM predicated
  code is correctly left without clauses. Clauses appear in the listing notes, the pseudocode
  (`// clause 0x… (landing pad 0x…)`), `exception_info` (`clause`, `selector`, `destructor`, `language`)
  and `see eh`.
- **Decompiler edges**: `Program.exceptionEdgeSites` gives (call in try → handler block) pairs and skips
  no-return calls.
  - Native backend: `NLifter.lift(exceptionEdges:)` splits blocks and adds
    `if (__exception_thrown()) goto pad` as IR (NSwitchDiscovery passes the edges in).
  - Ghidra backend: a new `Override::ExceptionEdge` p-code record plus the builtin userop
    `BUILTIN_EXCEPTION_THROWN` (vendored ghidra override.*, userop.*). They are installed with
    `see_arch_set_exception_edge` / `SleighEngine.setExceptionEdge` from `GhidraBackend.markTailCalls`.
  - Both backends now print the landing-pad and catch code. ExceptionPseudocode keeps the edge test
    out of the try body (`isEdgeLine`).
- **Path highlighting**: `GraphLayout.pathAnalysis` adds the exception edges. Loops and dominators are unchanged.
- **Annotation cache**: `ExceptionAnnotations` uses `program.label(for:)` names and is keyed on
  `program.revision`. ListingView rebuilds its rows on annotation changes when the image has exception tables.

## Not done / next steps
1. Add tests to Tests/SeeTests/ExceptionTests.swift (designs were worked out; see the commit history and this list):
   - A byte-built x64 PE with a `__CxxFrameHandler4` thunk and FuncInfo4. Put the RUNTIME_FUNCTION table
     inside `.rdata` (dir 3, no `.pdata` section) to cover the exception-directory change. Expect
     try 0x1008–0x1020, `catch (Widget&)`→0x10d0, `catch (...)`, and a cleanup region with funclet
     0x1100. Also unit-test `fh4Unsigned` on 1/2/3/4/5-byte encodings.
   - A byte-built PE32 (machine 0x14c, base32): one inline handler4 frame and one `__SEH_prolog4` call
     frame with nested levels (a `__finally` and an `__except`). Add a load config (dir 10, size 0x48,
     SEHandlerTable at +0x40). Check the regions, the handlers, the funclet parent and `safeSEHHandlers`.
   - ARM: `--target=armv7-linux-gnueabihf -c -fPIC`. Expect source `arm_exidx`, `catch (F)`, `catch (E)`
     and a cleanup region.
   - ObjC: link with `-framework Foundation` using `@try/@catch (NSException *)`. Expect language `objc`
     and type `NSException *`. C: `-x c -fexceptions` with `__attribute__((cleanup))`. Expect language `c`.
   - A unit test of `personalityLanguage`, including rust, swift and unknown names.
   - In `analysisListingCFGAndPseudocode`: both backends print `__exception_thrown` and `__cxa_begin_catch`,
     the clauses resolve (F, E, ...), and `exceptionEdgeSites` is non-empty.
   - Rename test: `p.apply(.rename(pad, "lp"))`, then `exceptionNotes` shows the new name.
2. Run `swift test --filter ExceptionTests` and the decompiler/PE test suites (to catch native-lifter split regressions).
3. Rewrite the `docs/exceptions.md` Limitations section. Possible remaining items:
   - x86 C++ EH (`__CxxFrameHandler3` via `_EH_prolog` on 32-bit) is not decoded. It was not in scope.
   - x86 SEH frames that store the try level through a register, not `mov [ebp-4], imm`, are missed.
   - ARM predicated selector dispatch leaves `clause` nil.
   - The pseudocode wrapper is still text-level. The handler code shows inside `if (__exception_thrown())`,
     not moved into the catch bodies.
   Also update the What-is-read, Analysis and Where-it-shows sections for the new features.
4. Run `cd App && xcodegen`. No files were added, so this may not be needed.
