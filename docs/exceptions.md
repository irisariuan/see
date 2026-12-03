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
- **Windows x64 and ARM64 (PE)**
  - `.pdata` `RUNTIME_FUNCTION`s. x64 `UNWIND_INFO` with `UNW_FLAG_EHANDLER`/`UHANDLER` (chained
    and indirect entries are skipped). ARM64 `.xdata` records with the X bit (normal and extended
    headers, epilog scopes, code words). Packed ARM64 entries carry no handler.
  - The language handler is named from its symbol, its import stub, or a `jmp [IAT]` thunk.
    - `__C_specific_handler` and `__GSHandlerCheck_SEH`: the scope table. `JumpTarget == 0` is a
      `__finally` funclet. Otherwise the entry is an `__except` body with a filter function or a
      constant filter.
    - `__CxxFrameHandler3` and `__GSHandlerCheck_EH`: the FuncInfo (magic `0x1993052x`). Try ranges
      come from the IP-to-state map runs whose state is in `tryLow...tryHigh`. Catch handlers come
      from HandlerType arrays (adjectives, TypeDescriptor, catch object offset, funclet address).
    - In stripped images, a FuncInfo is found by its magic and a scope table by its shape.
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
- the MSVC `catchObjectOffset` and `adjectives`.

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
  address. `Program.exceptionEdges(of:)` returns the (block → handler block) pairs.

## Where it shows

- **Listing**: pre-comment lines (`ExceptionAnnotations`) appear in the app above each try start
  (`try {   // until 0x… → 0x…: catch (E), cleanup`), each try end, each landing pad or handler, each
  filter and each funclet entry. The `disassemble` tool returns them per instruction as
  `exceptions`, and `see disasm` prints them.
- **CFG**: exception edges (block in a try region → handler block of the same function). The app's
  graph draws them dashed in purple, labelled `exception`, and uses them to place handlers below
  their try blocks. They stay out of the path, loop and dominator analysis. `graph`/`cfg` exports
  (DOT, GML, JSON) give them `kind: "exception"`.
- **Pseudocode** (`ExceptionPseudocode`, applied by the `Decompiler` facade to every backend): the
  lines produced from a try region's instructions are wrapped as follows:

  ```c
  try {
      thrower();
  }
  catch (F) {
      // landing pad 0x10000056c
  }
  catch (...) {
      // landing pad 0x10000056c
  }
  ```

  SEH regions use `__try` / `__except (filter)` / `__finally`. A cleanup-only region gets a
  `// on unwind: cleanup at landing pad …` line after its body. Sometimes the region's lines do not
  nest: they cross a brace the backend printed, start at a shallower indent, or none carries a
  region address. Then a structured comment goes before them instead, such as
  `// try 0x…–0x… → cleanup (landing pad 0x…)`. Funclets start with `// exception funclet of …`.

## Tools and CLI

- `exception_info`: with `address` (a function or any address in it), it returns the function's
  scheme, personality, LSDA, regions (start, end, landing pad, states) and handlers (kind, text such
  as `catch (std::exception)`, address, demangled `type`, `type_symbol`, `type_info`, filter). With
  no address, it returns the paged list of functions that have exception data.
- `see eh <file>` lists those functions. `see eh <file> --function work` prints one function's
  regions and handlers.

## Limitations

- `__CxxFrameHandler4` (the default for MSVC x64 since VS 2019) is recognised and reported, but
  its compressed FuncInfo4 is not decoded: no try regions or catch types.
- 32-bit Windows (x86 SEH frames registered at run time, `__except_handler3/4` scope tables
  reached from the prologue) and 32-bit ARM EHABI (`.ARM.exidx`/`.ARM.extab` personality data)
  are not read.
- Only the `.pdata` section is read on PE. A relocated exception directory in another section is
  missed.
- The Itanium landing pad is one block for all of a region's catch clauses. Pseudocode names the
  pad in every `catch`, but it does not move the code that the selector comparison dispatches to
  each clause into the clause. The native backend prints the landing-pad code after the function's
  `return`. Ghidra drops it as unreachable.
- Exception edges are not part of the CFG the decompilers see, nor of path highlighting. The
  pseudocode wrapper is text-level and needs one contiguous, brace-balanced run of lines.
- Personality routines other than `__gxx_personality_v0` (for example Objective-C, Rust, Swift
  async) are parsed with the C++ LSDA layout. That layout is shared by GCC's and Clang's
  personalities, but not by every language runtime.
- The listing annotation cache is built once per program and shows addresses, not names.
