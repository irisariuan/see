# Decompiler controls

These controls change how the decompiler reads one function: which variables are kept apart or
merged, which union member an access uses, what a single call looks like, and the function's
own calling convention and flags. Each control is:

- **Undoable.** It is one edit on the program's undo stack (⌘Z, or the `undo` tool), shared with
  attached agents.
- **Persisted.** It is saved in the project database (meta key `decompiler_overrides`) and in
  `.seeproj` files.
- **Targeted.** Only the functions that depend on it are re-decompiled: the function itself and,
  for call and flag changes, its callers.
- **Available as a tool.** The app, `see call`, scripts and MCP agents all use the same tools.

The controls run in the Ghidra backend. When a function has an override (or calls a function
with flags), the `native` and `auto` backends hand it to Ghidra and add this warning:
"Decompiler overrides on this function need the Ghidra backend; decompiled with Ghidra instead
of native."

## Tools

| Tool | What it does |
| --- | --- |
| `split_variable` | Splits a variable that the decompiler merged from separate definitions. `at` splits off only the definition at that instruction (optional `new_name`). Without `at`, every definition web except the first becomes `<name>_1`, `<name>_2`, …. `clear` removes a split. |
| `merge_variables` | Merges two or more variables of the same size into one (`name`, by default the first). |
| `set_union_field` | At `address`, chooses the union member that an access uses (`field`: a name or an index). Without `field`, it lists the union accesses at that instruction, their members and any choice already made. If an instruction has several accesses, `access` picks one. `clear` restores the decompiler's choice. |
| `override_call` | Overrides one call site: `prototype` (C), `calling_convention` and `no_return`. `clear` removes the override. |
| `set_function_flags` | Sets a function's `calling_convention`, `no_return` and `inline`. Callers are re-decompiled. The convention must be one that `list_calling_conventions` returns. |
| `list_decompiler_overrides` | Lists every override, optionally for one `function`. |
| `export_c` | Writes one C file and a header next to it (see Export). |

The function signature (return type, parameters, varargs) stays with `set_function_signature`.
`set_function_flags` adds what a prototype cannot express.

```bash
see call split_variable '{"binary_id":"…","function":"main","variable":"iVar4","at":"0x100000b04","new_name":"cols"}'
```

```bash
see call set_union_field '{"binary_id":"…","address":"0x100001000","function":"main","field":"d","access":1}'
```

```bash
see call override_call '{"binary_id":"…","address":"0x100000b04","prototype":"int f(int argc, char **argv)"}'
```

## In the app

Right-click in the pseudocode:

- **Split “x”** and **Split “x” at This Definition** split a variable.
- **Merge “x” With…** asks for the other variables.
- **Remove Split/Merge of “x”** appears on a variable that the controls created.
- **Select Union Field…** lists the union accesses on that line with their members.
- **Override Call Prototype…** and **Call Does Not Return** appear on lines that hold a call.
- **Edit Signature of “f”…** opens the signature editor for the function shown, or for the
  function under the pointer.

The **signature editor** edits the return type, the parameters (name and type), the calling
convention, varargs, no-return and inline. Parameter storage comes from the calling convention,
so the editor shows it but does not edit it. **Apply** stores the prototype (the same edit as
`set_function_signature`) and the flags (`set_function_flags`).

The command palette also has **Edit Function Signature…**, **Split Variable**, **Select Union
Field…** and **Export C Source…**.

The same menu in the pseudocode pane that picks the backend also has the native decompiler's
**Deobfuscation** toggles (MBA, opaque predicates, flattening); see
[deobfuscation.md](deobfuscation.md).

## P-code pane

A sixth pane view, **P-code** (⌘6), shows the current function in one of three modes:

- **Raw p-code:** the SLEIGH p-code for each instruction, with the instruction as a header line.
- **Mid-level IL:** the native decompiler's own IR, in three-address form (see IL levels below).
- **High p-code (SSA):** the Ghidra decompiler's final p-code, block by block.

Rows follow the shared cursor, and clicking a row moves the cursor. The high p-code view uses
the same dump as `decompile` with `include_ir` and `see decompile --ir`:

```
block N @ 0xSTART -> SUCCESSOR…
0xADDR  <p-code op as Ghidra prints it>
```

## IL levels

The **Mid-level IL** mode shows the native decompiler's SSA IR as it stands after simplification
and before structuring. This is the stage between raw p-code (one instruction at a time) and the
pseudocode. A picker next to the mode chooses the stage:

| Stage | What it shows |
| --- | --- |
| **Lifted** (`lifted`) | P-code gathered into basic blocks, before any pass. Registers and stack slots are named by location. |
| **SSA** (`ssa`) | After the stack-frame, ABI and SSA passes. Values are versioned, φ nodes merge them at joins, and calls carry their arguments and result. |
| **Simplified** (`mlil`, the default) | After every IR pass: constant folding and copy propagation, coalescing into variables, and switch recovery. This is the input to structuring. |

Each line is one operation:

```
block_2 @ 0x100000b10  ← block_0, block_1
  x = φ(x_1, x_2)
  t3 = mem32[sp + 0x10]
  if (t3 s< 0xa) goto block_4
  x0 = call _printf("%d", x)
  switch (w8) { 0, 1 → block_5; 2 → block_6; default → block_7 }
  → block_3
```

`mem32[…]` is a 4-byte load or store, `zext64`/`sext64`/`low32` are width changes, `s<` and `s/`
are signed operators, `clobber(x)` marks a value that a call may change, and a trailing
`→ block_N` is the fall-through. φ nodes whose inputs are all the same variable are hidden at the
`mlil` stage. Clicking a line moves the cursor to its instruction.

The same listing is available as the `get_il` tool (`address`, `stage`, `limit`; it returns
`lines` with `block`, `address`, `kind` and `text`, plus the whole `text`) and on the command
line:

```bash
see il /bin/ls --function main --stage ssa
```

IL levels come from the native backend. They are available for the architectures it lifts
(arm64, x86-64), whichever backend decompiles the pseudocode pane.

## Export

```bash
see decompile /bin/ls --all --export-c out/ls.c
```

The tool form is `export_c` with `path`, and optionally `functions` and `backend`. In the app,
use **File → Export → C Source…**.

The command writes two files:

- **`ls.h`** contains the standard headers and typedefs for Ghidra's base type names
  (`undefined8`, `uint`, `code`, …). It also has every type the archive defines or uses, in
  dependency order with forward declarations, plus `extern` globals, `extern` declarations for
  referenced memory that has no type, and a prototype for every function. Prototypes from
  `set_function_signature` take precedence.
- **`ls.c`** contains the global definitions and every decompiled function. Functions that
  failed are listed in a comment at the end.

When SDK type libraries are loaded (libc/POSIX, pthread and others), the header includes the
system headers those libraries were generated from, each guarded by `__has_include`. It then
leaves out its own copies of their types and import prototypes, so they cannot clash. Library
structs that C names by tag are written as `struct stat`.

Names are made into C identifiers (`-[Foo bar:]` becomes `_Foo_bar_`). Names that start with `_` get a `see` prefix (`_exit` becomes `see_exit`), since such names are reserved in C and Mach-O GOT symbols would clash with libc. The header compiles on
its own. The bodies are decompiler output, so expect some hand fixes: `CONCAT44`, partial-register
accesses, pointer and integer mixing, and `main`'s signature.

## Engine notes

- Split and merged variables are local symbols. Their entries are storage or dynamic (hash)
  entries, and they are typelocked to an undefined type of their size, so that type recovery
  still runs.
- Union choices are `UnionFacetSymbol`s keyed by the access's dynamic hash.
- Call overrides go through `Override::insertProtoOverride`.
- Flags set the function prototype's model, no-return and inline bits.
- Each engine resets its overrides and pushes them again when the override set changes.
- Two vendored Ghidra bugs are handled in See:
  - `DynamicHash::uniqueHash(op, slot, fd)` clears its candidate list before scanning it, so
    it always returns 0. The bridge has its own copy (`seeUniqueOpHash`).
  - `Funcdata::applyUnionFacet` checked for an existing resolution under the bare union but
    stored it under the pointer type. A choice on a pointer-to-union access therefore looked
    new on every pass, and analysis restarted without end. The check now uses the same key as
    the store.
- Choosing a member on a zero-offset access that the load's own type already settles (for
  example `p->d` loaded into a float register) can have no visible effect. Accesses through
  pointer arithmetic and array indexing take the choice.
