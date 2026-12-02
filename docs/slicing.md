# Data-flow slicing and taint

See computes slices on the decompiler's high SSA, the same graph Ghidra's "Highlight Forward/Backward
Slice" uses, and IDA-style value tracking across calls.

## How it works

- `see_decompile(…, SEE_DECOMP_DATAFLOW)` exports the def-use graph of the final function: every live
  p-code op (address, opcode, output, inputs, callee for calls) and every varnode it touches (defining
  op, high variable, parameter index, constant/input flags). Each token also gets the varnode and op
  the pretty printer attached to it.
- `DecompileOptions.includeDataFlow` asks for it (part of the cache key, so ordinary decompiles stay
  lean). `GhidraBackend` stores it in `DecompiledFunction.dataFlow` and on tokens as
  `CodeToken.dataFlowVarnode` / `dataFlowOp`. Only the Ghidra backend exports a graph;
  `Decompiler.decompileWithDataFlow` always uses it.
- `DataFlowSlicer` (SeeDecompiler/DataFlow.swift) computes per function:
  - backward: the seed's defining ops and their inputs, transitively;
  - forward: the ops reading the seed and their outputs, transitively;
  - def-use: every varnode of the seed's high variable, with its defining and reading ops.
  A variable token is in the slice when its varnode is; an operator token when its op is. The
  instruction addresses are those of the slice's ops.
- `Decompiler.slice(function:seed:direction:depth:)` (Slicing.swift) follows calls when `depth` > 0.
  Forward: a call argument enters the callee's parameter, and a returned value enters the result of
  every call to the function (calls and tail calls). Backward: a call result comes from the callee's
  `return` values, and a parameter from every caller's argument.
- `Decompiler.taint(_:depth:sinks:)` is a forward slice from a source across the call graph. It
  reports every call reached with tainted arguments. Sources:
  - a parameter of a function;
  - the return value of every call to a named function (`recv`, `read`);
  - the buffer passed as an argument of such calls. `&buf` is recomputed from the stack pointer at
    every use, so the same address expression counts as the same buffer.
  The result of a call that takes tainted arguments is tainted too. Memory (stores and loads through
  pointers) is not tracked.

## Tools and CLI

- `slice`: `address` (a function, or an instruction inside one), `variable` | `line` (+ `token`),
  `direction` (`backward`, `forward`, `def-use`), `depth`. It returns 1-based lines with their text
  (`definition` for def-use) and the instruction addresses, per function.
- `taint`: `source_function` + `argument`, or `source_call` (+ `argument`), `sinks`, `depth`.
- `see slice BIN --function f --variable iVar1 [--direction forward] [--depth 2]`, and
  `see slice BIN --taint-call recv --sink memcpy --sink system`.

## UI

Right-click a variable, parameter, constant or field in the pseudocode to get **Highlight Backward
Slice**, **Highlight Forward Slice** or **Highlight Def-Use**. The slice's lines are tinted
(definitions in green for def-use) and its tokens are boxed. The listing tints the slice's
instruction rows. Escape clears the highlight in either view; in the listing, Escape goes back only
when no highlight is shown. When another backend's output is on screen, the slice is computed on
Ghidra's graph and mapped to the lines through instruction addresses.
