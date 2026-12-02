# Operand and listing annotations

See can annotate operands and listing lines the way IDA and Ghidra do:

- **Equates:** name a constant (`O_CREAT` instead of `0x200`). The name shows in the listing and in the pseudocode.
- **Struct offsets:** show a displacement as a member path (`[x0, #stat.st_size]`).
- **Operand formats:** show a constant as a character, a symbol offset, negated or inverted, or in another base.
- **Colours:** highlight lines and functions. Graph blocks use the graph's colour tags.
- **Comment kinds:** repeatable, pre, post and plate comments, next to the existing end-of-line and pseudocode comments.

Every change is one undoable edit on the program's undo stack (⌘Z, the `undo` tool). Changes are saved with the project and in `.seeproj` files.

Code:

- `Sources/SeeAnalysis/ListingAnnotations.swift`: the model and the per-program store (`Edit.external(domain: "listing-annotations")`).
- `Sources/SeeAnalysis/OperandText.swift`: finds operands and constants in the disassembler's text and renders annotations into it.
- `Sources/SeeTypes/OperandAnnotations+Types.swift`: equate candidates and struct member paths from the type archive.
- `Sources/SeeTools/ListingAnnotationEditor.swift`: the edits that the tools and the app share. `Tools+Annotations.swift` has the tools.
- `Sources/SeeDecompiler/ListingAnnotationOverlay.swift` and `see_arch_add_equate` in `Sources/CSeeGhidra/see_ghidra.cc`: the decompiler side.
- `Sources/SeeUI/ListingAnnotationsUI.swift`: keys, dialogs, menus, palette commands and listing rows.

## In the app

Select an instruction in the disassembly and press a key:

| Key | Action |
|---|---|
| **M** | Set Equate… |
| **T** | Struct Offset… |
| **H** | Toggle decimal and hexadecimal |
| **R** | Show as a character (`'A'`) |
| **O** | Show as an offset (the name of the address) |
| **-** | Negate (`0xfffffff0` → `-0x10`) |
| **~** | Bitwise invert (`0xfffffff0` → `~0xf`) |

The same actions are in these places:

- the row's context menu: **Operand**, **Comments** and **Colour**;
- **Annotate → Operand and Line** in the menu bar;
- the command palette (⌘K), under "Annotate".

In the pseudocode, right-click an integer literal and choose **Set Equate…** or **Struct Offset…**. A literal that already shows an equate offers **Set Equate…** too.

### Set Equate

The dialog lists the instruction's constants when there is more than one. For the selected constant it suggests names with the same value:

1. enum members from the type archive;
2. equates already used in this binary;
3. `#define` and enum constants of the loaded type libraries (see [type-libraries.md](type-libraries.md)).

A value matches when it is equal as a 64-bit pattern or as a 32-bit pattern, so `-0x10` matches `0xfffffff0`. You can also type any identifier (`Foo::Bar` and `Enum.Member` are accepted). Leave the field empty to remove the equate. **Apply to all uses of this value in the function** gives every instruction in the function that uses the value the same name, in one undo step.

### Struct Offset

Choose a struct or union and, if needed, a **delta**. The delta is how far into the record the base register points. The constant becomes a member path:

| Constant | Type | Shown as |
|---|---|---|
| `0x4` | `struct pt { int x; int y; … }` | `pt.y` |
| `0xc` | nested `struct { int a; int b; } in` at 8 | `pt.in.b` |
| `0x14` | `int arr[4]` at 0x10 | `pt.arr[1]` |
| `0x16` | | `pt.arr[1]+0x2` |
| `-0x4` | (pointer to `y`, reaching the record start) | `-pt.y` |
| `0x4`, delta 8 | | `pt.in.b - pt.in.a` |

A negative constant must be minus a member's offset. This is the containing-record pattern, where the register points at a member inside a larger record.

### How the listing shows them

- **Operands:** equates replace the constant (`cmp w0, #LETTER_A`; `#-FRAME` for a negated use). Struct offsets replace it with the path. Formats rewrite it. The `#` prefix stays.
- **Line colour:** tints the row. **Function colour** tints the header strongly and the function's rows faintly. The function's icon in the navigator becomes a dot of that colour.
- **Repeatable comment:** shown at its address and at the end of every instruction or data line that references the address. A repeatable comment on a function therefore appears at each call.
- **Pre comment:** lines above the instruction or data item. **Post comment:** lines below it.
- **Plate comment:** a framed block above the line. At a function entry it is drawn above the function header.
- **Regular comment** (`;`): unchanged, at the end of the line. Pseudocode `;` and `/` comments are unchanged too.

The palette is red, orange, yellow, green, blue, purple and gray, the same names as the graph's block colour tags. To colour a graph block, right-click it in the graph, or call `set_color` with `scope: "block"`.

## In the pseudocode

- **Equates, Ghidra engine:** each equate is pushed into the engine (`see_arch_add_equate`). After decompiling, the bridge links every matching constant read at the equate's instruction to an `EquateSymbol` in the function's scope. Ghidra's printer then shows the name, or `-NAME`, `~NAME`, `NAME+1` for the transformed forms it recognises.
- **Equates, other backends:** an overlay renames integer literals that come from the equate's instruction. The native backend attributes whole statements to one address, so a literal with no equate at its own address takes the function's equate for that value. This happens only when the function uses one name for that value.
- **Struct offsets:** the overlay prints a literal from the instruction as `offsetof(pt, in.b)`, or `-offsetof(pt, y)`. Paths with a remainder or a delta stay numeric.
- **Comments:** plate and pre comments are added to the `//` comment lines, together with regular comments. Post and repeatable comments are listing only.
- **Operand formats:** listing only. Pseudocode literals keep **Show Constant As**.

## Tools (CLI, MCP, scripts)

| Tool | Arguments | What it does |
|---|---|---|
| `set_equate` | `address`, `operand`, `value`, `name`, `all_in_function` | Names a constant. Without `name`, removes the equate. Returns the operand, the value, the name's source and every operand changed. |
| `list_equates` | `function`, `limit`, `cursor` | Lists equates (paged) and struct-offset operands, optionally for one function. |
| `suggest_equates` | `value` or `address` (+ `operand`), `filter`, `limit` | Lists candidate names for a value: enum members, equates in use and library constants. |
| `set_struct_offset` | `address`, `operand`, `value`, `type`, `delta` | Shows a constant as a member path. Without `type`, removes it. |
| `set_operand_format` | `address`, `operand`, `format` | Sets `hex`, `decimal`, `signed`, `octal`, `binary`, `char`, `offset`, `negate`, `invert` or `default`. Returns the operands as now shown. |
| `set_color` | `address`, `color`, `scope` | Colours a line (`address`), a function or a graph block (`block`). Without `color`, clears it. |
| `set_comment` | `address`, `text`, `kind` | Sets a comment. `kind` is `regular` (default), `inline`, `repeatable`, `pre`, `post` or `plate`. Empty text removes it. |
| `list_annotations` | `function` | Lists colours, repeatable/pre/post/plate comments and operand formats. |

- **Choosing the operand:** `operand` is 0-based in printed order. With only `value`, the first operand containing it is used. With neither, the first operand that has a constant is used.
- **Values:** `value` accepts `"0x10"`, `"16"`, `"-8"` or a JSON integer.
- **`disassemble`:** returns operands with annotations applied.

```bash
see call suggest_equates '{"binary_id":"b1","address":"0x100003f20"}'
```

```bash
see call set_equate '{"binary_id":"b1","address":"0x100003f20","value":"0x41","name":"LETTER_A","all_in_function":true}'
```

```bash
see call set_struct_offset '{"binary_id":"b1","address":"0x100003f60","value":"0xc","type":"struct pt"}'
```

```bash
see call set_comment '{"binary_id":"b1","address":"main","text":"Entry","kind":"plate"}'
```

## Model

`ListingAnnotations.forProgram(program)` is the per-program store. It holds:

| Field | Key | Value |
|---|---|---|
| `equates` | `OperandRef` (address, operand) | `Equate` (name, 64-bit value, source) |
| `structOffsets` | `OperandRef` | `StructOffset` (type, value, delta, rendered path) |
| `formats` | `OperandRef` | `OperandFormat` |
| `colors` / `functionColors` | address / function entry | colour name |
| `comments` | address | repeatable, pre, post, plate text |

Edits are lists of `ListingAnnotationOp` (`equate`, `structOffset`, `format`, `color`, `functionColor`, `comment`), applied as one `Edit.external`. Applying returns the inverse list, so undo and redo are exact. `revision` counts every change. `layoutRevision` counts pre, post and plate comment changes, which add or remove listing rows and make the listing rebuild its index.

Regular and inline comments stay on `Program` (`Edit.comment`, `Edit.inlineComment`). `ListingAnnotationEditor.setComment` routes each kind to the right place.

`ProjectStore` saves the store as one JSON value under the `listing_annotations` meta key and restores it when a project loads.

## Limits

- **Stale paths:** a struct-offset path is rendered when it is set. Renaming or changing the struct does not update it. Set it again to refresh.
- **Operands without constants:** equates, struct offsets and formats need a constant in the operand's printed text. A displacement folded into a register name, or a constant the disassembler does not print, cannot be annotated.
- **Ghidra:** an equate is linked only to constants still read at the equate's instruction after Ghidra's simplifications. Constants that Ghidra folds into other expressions fall back to the overlay. The overlay renames only literals whose value is the equate's value, its negation or its complement.
- **Data rows:** colours and comments apply to defined data items and raw data rows too. Pre, post and plate comments on raw (undefined) bytes are not drawn.
