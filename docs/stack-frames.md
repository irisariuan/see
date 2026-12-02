# Stack frames

See derives a stack frame for every function and lets you edit it, like IDA's frame window (Ctrl-K) and Ghidra's stack frame editor. A frame lists:

- **locals**, below the entry stack pointer;
- **saved registers** and the **return address** (x86: the slot at 0 on entry; AArch64 and ARM: where the link register is spilled);
- **incoming stack arguments**, in the caller's frame;
- the **gaps** between members;
- for each member, the instructions that **read** it, **write** it or take its **address**.

Every edit is one undoable step (⌘Z, the `undo` tool), is saved with the project, and reaches the listing and both decompilers.

Code:

- `Sources/SeeAnalysis/StackFrameAnalysis.swift`: the analysis, the per-program cache and the `stack-frames` analyzer.
- `Sources/SeeTypes/StackFrames.swift`: user edits, the merged frame, decompiler sync and listing operands.
- `Sources/SeeTools/Tools+StackFrames.swift`: the tools. `Sources/see/Command+Frame.swift`: `see frame`.
- `Sources/SeeUI/StackFrameEditor.swift`: the editor sheet, the inspector section and listing support.
- Bridge: `see_arch_add_stack_symbol` and `see_arch_stack_variables` at the end of `Sources/CSeeGhidra/see_ghidra.cc`.

## Offsets and names

Offsets are relative to the stack pointer at function entry. This is the convention of Ghidra's stack space and of the native decompiler:

| Offset | Holds |
|---|---|
| negative | locals, saved registers, spilled link register, outgoing argument area |
| 0 (x86, x86-64) | the return address |
| `argument_base` and up | incoming stack arguments (`argument_base` is the pointer size on x86, 0 elsewhere) |

Default names:

| Member | Name | Decompiler name |
|---|---|---|
| local at -0x18 | `var_18` | `local_18` |
| argument at `argument_base` + 8 | `arg_8` | `stack0x…` (native) |
| saved register | `saved_x19`, `saved_rbp` | |
| return address | `return_address` | |

`var_18` and `local_18` are the same slot: the hex part is the distance below the entry stack pointer.

## Analysis

`StackFrameAnalysis` decodes the function's p-code and runs a forward dataflow over its blocks. It tracks registers that hold "entry SP + k" or a constant. This covers:

- prologue adjustments: `sub sp, sp, #n`, `stp …, [sp, #-n]!`, `push`, `enter`-style sequences, and constants built in a register first;
- frame pointers: `mov rbp, rsp`, `add x29, sp, #n`, ARM `r7`/`r11`;
- calls: on x86 the callee pops the return address the call pushed, and caller-saved registers are forgotten across a call.

Each LOAD and STORE through a stack value is an access. A stack value written to an ordinary register is an address-of access (`lea rdi, [rbp-0x20]`, `add x0, sp, #0x10`). A callee-saved register stored in the entry block before it is written is a saved register. The link register becomes the return address.

Slots come from the widest access at each offset. A slot that is only address-taken gets the size up to the next slot, which is how buffers (`char buf[32]`) appear. A slot inside an earlier one folds into it. `incomplete` is set when the stack pointer cannot be followed, for example after `and rsp, -16` without a frame pointer, or after `alloca`.

The same code works for AArch64, x86-64, x86 and ARM. It uses the compiler spec's stack pointer and return-address storage, and per-architecture lists of callee-saved and frame registers.

Frames are computed on demand and cached per function. The cache is dropped when the function's blocks or the image's bytes change. The `stack-frames` analyzer (stage `late`, off by default, scoped runs supported) precomputes every frame in parallel:

```bash
see call reanalyze '{"binary_id":"…","analyzers":["stack-frames"]}'
```

**Decompiler storage.** `get_stack_frame` with `use_decompiler`, and **Merge Decompiler Variables** in the editor, decompile the function with Ghidra and read the stack symbols it placed. These add:

- Ghidra's names and types for slots the analysis found;
- slots the analysis missed, marked `source: decompiler`.

## Edits

A user change is a `StackMemberOverride`, keyed by function and offset. It holds a name, a type, a size, an argument flag, a comment, or `deleted`. These rules apply:

- **Type:** a C type parsed against the type archive. `count` makes an array. A struct type defines a struct in the frame (create the struct first with `define_types` or the type editor). The type sets the size.
- **Size:** an untyped member of that many bytes. Setting a size drops a type of a different size.
- **Covering:** a user member covers the automatic slots inside it, and their accesses join it.
- **Overlap:** two user members may not overlap. Delete or shrink one first.
- **Delete:** deleting an automatic member hides it, and its bytes become a gap. Deleting a user-only member removes it. `reset` drops every user change at the offset and shows the analysed member again.
- **Argument:** `argument: true` marks a slot as an incoming argument. `false` makes it a local.

Edits are `Edit.external(domain: "stack-frame")` on the program's undo stack. Each one is batched with the clean-up that keeps names in one place. Pseudocode renames of the slot are folded into the member, and pseudocode types of the slot are cleared. The project stores the edits under the meta key `stack_frames`.

### Decompiler sync

- **Ghidra:** every named, typed or sized member is pushed as a name- and type-locked symbol in the function's local scope at the stack offset (`see_arch_add_stack_symbol`). The push happens with the other decompiler overrides, after split and merge symbols and before the type push. Ghidra then prints the member's name and type. A member that is only typed keeps Ghidra's `local_18` name.
- **Native:** the native backend names slots `local_<hex>` and `stack0x<hex>`. Its output is rewritten to the member names. It has no local types, so functions with typed or sized members are decompiled with Ghidra instead, with the usual note.
- **From the pseudocode:** renaming `local_18` (or `uStack_18`, `auStack_28`, or the member's own name as Ghidra prints it) in the pseudocode shows up as the member's name. A retype with `set_variable_type` shows up as its type. A later frame edit takes over and clears those.

### Listing

Instruction operands show member names in place of stack displacements:

| Before | After |
|---|---|
| `[sp, #0x28]` | `[sp, #var_28]` |
| `[RBP + -0x18]` | `[RBP + count]` |
| `add x0, sp, #0x10` | `add x0, sp, #buf` |

An access inside a member shows `name+off`. The displacement is the constant the instruction adds to its base register, so `[x29, #-0x8]` with x29 = entry−0x10 shows `var_18`. The `disassemble` tool returns the same operand text. The inspector lists the members the selected instruction reads, writes or takes the address of, with a button that opens the editor.

## In the app

**Annotate → Edit Stack Frame…** (⌃K) opens the editor for the function at the cursor. It is also in the listing's context menu, the command palette and the inspector's Stack Frame section.

- **The table:** offset, size, name, type, role and access counts, with gaps as rows. Grey names are defaults.
- **Editing:** select a member or a gap, then edit the name, the C type (with an array count), the size, the argument flag and the comment. **Apply** changes a member; on a gap, **Create** adds one. **Delete** and **Reset to Analysis** remove a member or a change.
- **References:** the member's references are listed below the table. Click one to go there.
- **Merge Decompiler Variables** adds Ghidra's stack variables.

## Tools and CLI

| Tool | Arguments | What it does |
|---|---|---|
| `get_stack_frame` | `function`, `use_decompiler`, `include_accesses` | The frame: `members` (offset, size, name, default and decompiler name, type, role, register, source, read/write counts, address_taken, accesses), `gaps`, `frame_size`, `argument_base`, `return_address`, `frame_register`, `incomplete`. |
| `set_stack_variable` | `function`, `offset` or `variable`, `name`, `type`, `count`, `size`, `clear_type`, `argument`, `comment` | Creates or changes a member. `variable` accepts the frame name, `var_18`, `local_18` or a pseudocode rename. |
| `delete_stack_variable` | `function`, `offset` or `variable`, `reset` | Hides or removes a member, or (`reset`) restores the analysed one. |

```bash
see frame ./a.out --function main --accesses
```

```bash
see call set_stack_variable '{"binary_id":"…","function":"main","offset":"-0x38","name":"buf","type":"char","count":32}'
```

```bash
see call delete_stack_variable '{"binary_id":"…","function":"main","variable":"buf","reset":true}'
```

## Limits

- **Stack pointer tracking:** dynamic stack adjustments (`alloca`, variable-length arrays, `and rsp, -16` with no frame pointer) stop the tracking from that point. The frame is then marked `incomplete`.
- **Callee-popped arguments:** x86 `stdcall` callees that pop their arguments are not modelled. After such a call the analysis assumes the caller's stack pointer is unchanged.
- **Accesses without a base and constant:** an access through a register that holds a stack address from an earlier instruction is recorded. Its operand has no displacement to rename, so the listing shows it unchanged.
- **Native types:** the native backend does not use member types (see Decompiler sync).
- **Ghidra's own names:** Ghidra sometimes names slots differently, such as `auStack_28` for arrays. A member that is only typed keeps Ghidra's name, and only names that encode the offset are matched back to the frame.
