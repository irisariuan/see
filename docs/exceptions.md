# Native exception handling

See reads the exception tables of native binaries, so landing pads and handlers are code of their
function instead of dead bytes after a `ret`. Try regions show in the listing, the CFG and the
pseudocode.

## What is read

- **Itanium C++ ABI (ELF, Mach-O)**
  - `.eh_frame` / `__eh_frame`: CIEs (augmentation `zPLR`: personality routine, LSDA encoding, FDE
    encoding) and FDEs (function range, LSDA pointer).
  - Mach-O `__unwind_info` (compact unwind): regular and compressed second-level pages, common and
    page encodings, the personality array (GOT slots) and the LSDA index. Each entry is a function
    range; entries without `UNWIND_IS_NOT_FUNCTION_START` are also function starts. DWARF-mode
    entries defer to `__eh_frame`.
  - The LSDA (`.gcc_except_table`, `__gcc_except_tab`): the LPStart, the call-site table (try range
    and landing pad), the action chain, and the type table. Indirect `DW_EH_PE` entries go through
    their GOT slot. A null typeinfo is `catch (...)`, filter 0 or action 0 is a cleanup, and a
    negative filter is an exception specification. Adjacent call sites with the same landing pad
    and actions merge into one region.
  - Each catch clause keeps its selector (the type-table filter the landing pad compares).
  - Personalities: `__gxx_personality_v0` (C++), `__objc_personality_v0` (Objective-C; catch types
    `OBJC_EHTYPE_$_NSException` print as `NSException *`, `OBJC_EHTYPE_id` as `id`),
    `rust_eh_personality`, `__gcc_personality_v0` (C `cleanup` attribute with `-fexceptions`),
    `__gnat_personality_v0` (Ada) and Swift personalities all use the GCC LSDA layout and are
    decoded; the record's `language` says which. A named personality See does not know gets scheme
    `unknown` and a warning, and its data is not decoded as C++.
- **ARM EHABI (32-bit ARM ELF)**
  - `.ARM.exidx` (prel31 function, `EXIDX_CANTUNWIND` / inline compact entry / prel31 to
    `.ARM.extab`) gives every function range. Generic-model `.ARM.extab` entries give the personality
    and the LSDA after the unwind opcode words. Type-table entries are `R_ARM_TARGET2`
    (GOT-relative in linked Linux images, absolute in objects).
  - Compact-model `__aeabi_unwind_cpp_pr1`/`pr2` entries (armcc) carry descriptor scopes: cleanup,
    catch (type or `catch (...)`) and exception-specification descriptors with their landing pads.
- **Windows x64 and ARM64 (PE)**
  - The exception directory (data directory 3) wherever the linker put it, `.pdata` or another
    section; the `.pdata` section when the directory is empty. `RUNTIME_FUNCTION`s. x64 `UNWIND_INFO` with `UNW_FLAG_EHANDLER`/`UHANDLER` (chained
    and indirect entries are skipped). ARM64 `.xdata` records with the X bit (normal and extended
    headers, epilog scopes, code words). Packed ARM64 entries carry no handler.
  - The language handler is named from its symbol, its import stub, or a `jmp [IAT]` thunk.
    - `__C_specific_handler` and `__GSHandlerCheck_SEH`: the scope table. `JumpTarget == 0` is a
      `__finally` funclet. Otherwise the entry is an `__except` body with a filter function or a
      constant filter.
    - `__CxxFrameHandler3` and `__GSHandlerCheck_EH`: the FuncInfo (magic `0x1993052x`). Try ranges
      come from the IP-to-state map runs whose state is in `tryLow...tryHigh`. Catch handlers come
      from HandlerType arrays (adjectives, TypeDescriptor, catch object offset, funclet address).
      The unwind map gives each state's cleanup funclet: one cleanup region per run of IP-to-state
      entries in that state.
    - `__CxxFrameHandler4` and `__GSHandlerCheck_EH4`: the compressed FuncInfo4 (header byte with
      isCatch, isSeparated, BBT, UnwindMap, TryBlockMap flags; separated functions find their
      IP-to-state map in the segment table). Counts, IP deltas and states (stored plus one) are FH4
      compressed integers; displacements are 4-byte RVAs. Try blocks, HandlerType4 records (type,
      adjectives, catch object, funclet, continuations) and UnwindMap4 entries (cleanup funclets,
      and destructors run on an object, reported as `destructor`) become regions as for FH3.
    - In stripped images, a FuncInfo is found by its magic and a scope table by its shape.
- **Windows x86 (PE32)**
  - Frames are registered at run time, so they are found from their prologues:
    `push size; push scopetable; call __SEH_prolog[4][_GS]` (the prolog routine is known by symbol or
    by its body, `push offset handler; push fs:[0]` or `mov eax, fs:[0]`), and the inline
    `push ebp; mov ebp, esp; push -1/-2; push scopetable; push handler; mov eax, fs:[0]`.
  - `_except_handler3` scope tables (`{enclosing level, filter, handler}`) and `_except_handler4`
    ones (16-byte cookie header first). The version comes from the handler's name, else from the
    table (handler4's top level is -2). A null filter is a `__finally`.
  - Try ranges come from the try-level stores (`mov dword [ebp-4], n`, `and dword [ebp-4], 0`)
    between the prologue and the function's end; each region lists its level's handler and the
    enclosing levels'. `__except` and `__finally` bodies are code of the function; filters are
    funclets.
  - The load config's SafeSEH table (`SEHandlerTable`/`SEHandlerCount`) gives every registered
    handler: `ExceptionTables.safeSEHHandlers`, and function starts.
  - Handlers outside their function (C++ catch funclets, `__finally`, filters) become function
    starts. Each records its `parent`.

The loader parses all of this once per image, on first use: `LoadedImage.exceptionTables`
(SeeLoaders/ExceptionTables.swift).

## Model

`ExceptionTables` holds:

- `functions`: one `FunctionEHInfo` per function, sorted by start. Each has a range, a `scheme`
  (`itanium`, `seh`, `msvc-c++`, `msvc-c++-fh4`, `unknown`), the personality or handler and its
  name, the LSDA or language data, a `source` (`eh_frame`, `unwind_info`, `pdata`), the `parent` of
  a funclet, and its `regions`.
- `unwindRanges`: every function range the unwind tables describe.
- `functionStarts`: starts from compact unwind and handler funclets.
- `descentRoots`: handler addresses per owning function.
- `warnings`.

An `EHTryRegion` holds a start, an end, the Itanium `landingPad`, the MSVC `states` and its
handlers. An `EHHandler` holds:

- a `kind`: `catch`, `catch_all`, `cleanup`, `exception_spec`, `except` or `finally`;
- the target `address`;
- the SEH `filter` or `filterConstant`;
- the `typeInfo` and raw `typeName`;
- the MSVC `catchObjectOffset` and `adjectives`;
- the Itanium `selector` and `clause` (the handler block the landing pad dispatches the clause to);
- the MSVC unwind-map destructor (`callee`).

`FunctionEHInfo.language` names the personality's language (`c++`, `objc`, `rust`, `c`, `swift`,
`ada`), and `ExceptionTables.safeSEHHandlers` lists the x86 SafeSEH table.

`ExceptionText.typeName` turns raw type names into C++ names. It handles `_ZTI…` symbols, Mach-O
`__ZTI…` imports, `_ZTS…` type-name strings read from the typeinfo, and MSVC `.?AV…@@`
TypeDescriptor names. Typeinfo objects that `Sources/SeeAnalysis/CXX` names come out the same.

## Analysis

- The **Exception handling** analyzer (`exception-handling`, seeding stage, ELF/Mach-O/PE) seeds
  `functionStarts`. It also reports counts and parse warnings in the analysis report.
- Recursive descent (`Analyzer.analyzeFunction`) starts a function's walk at its entry and at
  every `descentRoots` address it owns. A handler is owned by the function whose unwind range
  contains it (hot/cold splits: the range containing a cold landing pad). Landing pads and
  `__except` bodies thus become blocks of the function, never separate functions or dead code.
  This is part of disassembly, so it applies whether or not the seeding analyzer is enabled.
- `Program.exceptionInfo(for:)` returns the record of a function, or of the function containing an
  address, with each Itanium catch clause's `clause` filled in (`resolvedExceptionInfo`): from the
  landing pad, the `cmp selector, k` + `b.eq`/`b.ne` (`je`/`jne`) chain sends value `k` to its
  clause block, and the chain's final fall-through is the last clause when no cleanup shares the
  pad. Resolution decodes instructions, so it happens once analysis has finished.
  `Program.exceptionEdges(of:)` returns the (block → handler block) pairs, and
  `Program.exceptionEdgeSites(of:)` the (instruction → handler block) pairs the decompilers use:
  every direct call in a try region that returns, or for a region without one (SEH: any faulting
  instruction) its first plain instruction.

## Where it shows

- **Listing**: pre-comment lines (`ExceptionAnnotations`) appear in the app above each try start
  (`try {   // until 0x… → 0x…: catch (E), cleanup`), each try end, each landing pad or handler, each
  filter, each catch clause block (`catch (F) clause of try …`) and each funclet entry. Handler,
  funclet and filter addresses print as names (`work+0x20`, or a user name), and the notes are
  rebuilt when the program's revision changes, so they follow renames (the app's listing rebuilds
  its rows on annotation changes when the image has exception data). The `disassemble` tool
  returns them per instruction as `exceptions`, and `see disasm` prints them.
- **CFG**: exception edges (block in a try region → handler block of the same function). The app's
  graph draws them dashed in purple, labelled `exception`, and uses them to place handlers below
  their try blocks. Path highlighting follows them (a try block reaches its handlers); they stay
  out of the loop and dominator analysis. `graph`/`cfg` exports (DOT, GML, JSON) give them
  `kind: "exception"`.
- **Decompilers**: each edge site ends with `if (__exception_thrown()) goto handler`, so the landing
  pad and `__except` / `__finally` code is reached code of the function in both backends.
  - Native: the lifter splits the block after the site and adds the conditional branch to the IR
    (`NLifter.lift(exceptionEdges:)`, CALLOTHER `__exception_thrown`).
  - Ghidra: an `exception_edge` p-code override (`Override::ExceptionEdge`, installed through
    `see_arch_set_exception_edge`) appends a CALLOTHER of the built-in `__exception_thrown` user op
    and a CBRANCH to the handler to the site's p-code, so Ghidra's flow follows it.
- **Pseudocode** (`ExceptionPseudocode`, applied by the `Decompiler` facade to every backend): the
  lines produced from a try region's instructions (not the edge test) are wrapped, and each catch
  names its own clause block:

  ```c
  try {
      thrower();
  }
  catch (F) {
      // clause 0x100000578 (landing pad 0x10000056c)
  }
  catch (...) {
      // clause 0x100000598 (landing pad 0x10000056c)
  }
  bVar1 = __exception_thrown();
  if (bVar1) {
      ... landing pad: selector dispatch and each clause's code ...
  }
  ```

  Objective-C regions use `@try` / `@catch`. SEH regions use `__try` / `__except (filter)` / `__finally`. A cleanup-only region gets a
  `// on unwind: cleanup at landing pad …` line after its body. Sometimes the region's lines do not
  nest: they cross a brace the backend printed, start at a shallower indent, or none carries a
  region address. Then a structured comment goes before them instead, such as
  `// try 0x…–0x… → cleanup (landing pad 0x…)`. Funclets start with `// exception funclet of …`.

## Tools and CLI

- `exception_info`: with `address` (a function or any address in it), it returns the function's
  scheme, personality, LSDA, regions (start, end, landing pad, states) and handlers (kind, text such
  as `catch (std::exception)`, address, demangled `type`, `type_symbol`, `type_info`, filter,
  `selector`, `clause`, `destructor`) and the `language`. With no address, it returns the paged list
  of functions that have exception data.
- `see eh <file>` lists those functions. `see eh <file> --function work` prints one function's
  regions and handlers.

## Limitations

What remains is either by design or outside what the data can say:

- 32-bit x86 C++ exception handling (`__CxxFrameHandler3` reached through the
  `mov eax, offset FuncInfo; jmp ___CxxFrameHandler3` stubs that `_EH_prolog` frames register) is
  not decoded. Out of scope here: this pass reads x86 SEH scope tables only.
- x86 SEH frames are found by their prologue shapes and their try ranges by immediate try-level
  stores at `[ebp-4]`. 32-bit Windows keeps no table of frames, so a hand-written frame, or one that
  stores the try level from a register, is not found. This is inherent to run-time registration.
- When a landing pad picks the clause with predicated instructions (ARM `ldreq` and similar)
  rather than branches, there is no block per clause, and `clause` stays empty for those clauses.
- Neither decompiler has a try/catch construct, so the handler code prints inside the
  `if (__exception_thrown())` branch. The `try`/`catch` wrapper around it is applied to the text: it
  names each clause's block, but does not move that code into the `catch` body, and it needs one
  contiguous, brace-balanced run of lines (otherwise the structured comment is used).
- A named personality routine See does not recognise is not decoded, by design: its LSDA may not
  follow the GCC layout. Swift errors are return values, not unwinding, so Swift-only frames have no
  LSDA to read.
