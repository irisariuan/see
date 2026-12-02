# Defining code and data

See lets you tell analysis what bytes are, IDA- and Ghidra-style. You can:

- disassemble from an address that analysis missed;
- type bytes as integers, floats, pointers, strings, arrays or struct/union instances;
- turn any of these back into raw bytes.

Every change is one undoable edit on the program's undo stack (⌘Z, the `undo` tool). Changes are saved with the project.

Code:

- `Sources/SeeAnalysis/DefinedData.swift`: defined ranges, user code flows, and how analysis respects them.
- `Sources/SeeTypes/DataItems.swift` and `DataItems+Render.swift`: the item model, edits and listing lines.
- `Sources/SeeTools/Tools+DataItems.swift`: the tools.
- `Sources/SeeUI/DataDefinition.swift`: listing keys, menus and palette commands.

## In the app

Select a row in the disassembly listing and press a key:

| Key | Action |
|---|---|
| **C** | Define code: disassemble from the address by recursive descent. A data item there is undefined first. The result is a code flow outside any function. Use **Define Function** to create a function instead. |
| **D** | Cycle data size: byte → word → dword → qword → byte. Any other item becomes a byte. |
| **A** | Make string. The encoding comes from an analysed string at the address, or from the bytes: UTF-16 when every other byte is zero, else C. The length runs to the terminator. |
| **U** | Undefine: the item, code flow or function at the row becomes raw bytes again. |
| **\*** | Make array: asks for an element count. The element is the selected item's type, or a byte when nothing is defined. The prompt shows how many elements fit before the next item or the end of the section. |

The same actions are in these places:

- the row's context menu, under **Code and Data**, together with **Make UTF-16 String** and **Set Type at Address…**;
- the command palette (⌘K), under the "Code and Data" category;
- **Annotate → Code and Data**.

**Set Type at Address…** opens the inspector's Set Type sheet. Any C type the archive knows (`struct stat`, `uint32_t *`, `char[16]`) becomes a data item at the address. The inspector's **Set Type…** button does the same. A type that cannot be data (an incomplete struct, a function type) only types the global, as before.

### How items look in the listing

- **Scalars:** one row each. Bytes, words, dwords and qwords use `db`, `dw`, `dd` and `dq`. Other types use their C name. Floats show their value. Signed integers also show the decimal value when it is negative. Enums show the enumerator name.
- **Strings:** quoted and escaped. UTF-16 strings print as `u"…"`.
- **Pointers:** the value, then `;` and the target's name or string. Double-click or press Return to follow it. Bound imports show `→ name`.
- **Structs and unions:** a `▾ struct name` header row, then one indented row per member, labelled with the member name. Bitfields show `name:bits`.
- **Arrays:** a header row, then elements labelled `[i]`. Byte arrays print 16 elements per row. An item shows at most 4,096 rows. A final row reports how many elements are left.

Double-click a struct or array header (or use **Collapse** / **Expand** in its context menu) to hide or show its members. This is per pane and not saved.

The name of the address is shown before the directive on the item's first row.

The listing now covers every mapped section, not only code. Data sections show raw bytes 16 per row until you define items there.

## Tools (CLI, MCP, scripts)

| Tool | Arguments | What it does |
|---|---|---|
| `define_code` | `address`, `create_function` (default true) | Disassembles from the address. A data item there is undefined first. With `create_function` false, the code is kept as a code flow outside any function. Returns the instruction count. |
| `define_data` | `address`, `type`, `count`, `name` | Defines an item. `type` is a keyword or a C type, and `count` makes an array of it. `name` also renames the address (a separate undo step). Returns the item with its rendered lines and pointer references. |
| `undefine` | `address`, `length` | Clears a range. Without `length`, clears the item containing the address. |
| `list_data_items` | `address`, `kind`, `limit`, `cursor` | Lists items in address order, plus the user code flows. With `address`, returns the one item containing it, with its lines. |

These are the `type` keywords:

- `byte`, `word`, `dword`, `qword` (or `db`, `dw`, `dd`, `dq`)
- `float`, `double`
- `pointer`
- `string` (C), `utf16`, `pascal`

Anything else is parsed as C against the archive. Define new structs with `define_types` first.

```bash
see call define_data '{"binary_id":"b1","address":"0x100008000","type":"struct pair","count":4}'
```

```bash
see call define_code '{"binary_id":"b1","address":"0x100003f80","create_function":false}'
```

## Model

A `DataItem` has an address, a type and a byte size. Its type is one of:

- `.value(TypeRef)`: integers, floats, pointers, arrays, enums, typedefs and struct/union instances, all as C types;
- `.string(encoding, length:)`: `c`, `utf16` or `pascal`, where the length includes the terminator or length prefix.

`DataItems.forProgram(program)` is the per-program store. These are its entry points:

- **Edits:** `define`, `undefine`, `defineCode`, `cycleSize`, `makeString` and `makeArray`.
- **Lookup:** `item(at:)`, `item(containing:)` and `items(in:)`.
- **Rendering:** `lines(for:)` renders an item as `DataLine`s. `component(at:)` returns the deepest member or element containing an address. Struct-offset operands and the inspector can use it.
- **Types:** `parse` reads a keyword or C type. `references(of:)` returns the pointer references an item makes. `resolved(_:)` strips typedefs.

Edits are lists of `DataItemOp`, applied as one `Edit.external(domain: "data", …)`:

| Op | Meaning |
|---|---|
| `.item(addr, DataItem?)` | Defines or removes the item that starts at the address. |
| `.codeFlow(addr, Bool)` | Adds or drops a code flow. |
| `.function(addr, Bool)` | Creates or removes a function. |
| `.types([TypeArchiveOp])` | Type-archive changes in the same undo step. |

Applying an edit returns the inverse list, so undo and redo are exact.

- **Defining over code:** defining an item removes the items it overlaps. It also removes the functions and code flows that start inside it.
- **Global types:** an item with a C type also sets the archive's global type at its address. Strings become `char[n]` or `uint16_t[n]`. The decompiler therefore sees the same type, and undefining clears it.

### Analysis

SeeAnalysis keeps a sorted, non-overlapping index of defined ranges (`Program.definedData`). These rules follow from it:

- **Descent:** recursive descent never decodes an instruction that starts inside a defined range. It never follows a call or branch into one. Seeds inside data are dropped.
- **Function re-runs:** functions whose blocks overlap or touch a changed range are run again. Defining a dword in the middle of a function cuts it there, and undefining it lets the function grow back.
- **Pointer references:** a pointer inside an item (struct members and array elements included) that points into mapped memory becomes a `.pointer` cross reference from the pointer's own address. Chained-fixup rebases are applied, and arm64e PAC bits are stripped. These references survive later analysis passes.
- **Code flows:** a code flow (`Program.userCodeFlows()`) is a recursive-descent result without a function. Its instructions appear in the listing without a header, and its references are indexed. Code that a function already covers gets no separate flow.

### Persistence

`ProjectStore` stores items in the `data_items` table (address, JSON) and code-flow entries in `user_code`. Items are restored after the type archive, because struct sizes come from it. Code flows are decoded again on load. Undo history is stored with the other edits.

## Limits

- Functions created by `define_code` are not restored on load, apart from through the undo history. The same is true of `define_function`.
- Changing a struct's layout does not resize items already defined with it. Define the item again to pick up the new size.
- Collapsed headers are per pane and not saved.
