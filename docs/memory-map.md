# Memory map

The memory map is the list of blocks that make up a program's address space, like Ghidra's
Memory Map or IDA's Segments. A loader creates one block per mapped segment. For bare-metal
and firmware work you can then change the map:

- add blocks (RAM, BSS, MMIO, a fill pattern, more bytes of the file)
- load another file at an address (bootloader + application, ROM + RAM dump)
- split, merge, move (rebase), rename and delete blocks
- set R/W/X, mark a block volatile (memory-mapped I/O), make it an overlay
- set SLEIGH context per block (an ARM vs Thumb region, MIPS16/microMIPS)
- import a CMSIS-SVD peripheral map

Each change is one undo step (⌘Z, or the `undo` tool), shared by the app, the CLI and agents.
Each change is saved in the binary's project (automatic project or `.seeproj`).

## Blocks

| Field | Meaning |
|---|---|
| name | Unique. It becomes the segment name in the listing, navigation band and `list_segments`. |
| start, size | The address range. Blocks may not overlap, except overlays (below). |
| permissions | `r`, `w`, `x`. A block without `w` is read-only memory, so the decompiler may fold constants loaded from it. A block with `x` is disassembled as code. |
| volatile | Memory-mapped I/O. The decompiler keeps every read and write (see "Volatile memory"). |
| kind | `initialized`, `uninitialized` (no bytes: RAM, BSS, MMIO) or `partial` (initialised bytes, then zero-fill). |
| source | Where the initialised bytes come from: the loaded file at an offset, another file, or a fill byte. |
| overlay | The address the block has in its own address space (see "Overlays"). |
| context | SLEIGH context variables over the block, for example `TMode=1`. |
| comment | Free text. |

Bytes come from *backings*, and backings never change:

- **The loaded file.** Its blocks point into the file mapping, with no copy.
- **Another file.** Its bytes are copied into the project once. The original file is not needed again, and a `.seeproj` carries the bytes with it.
- **A fill byte.** The bytes are generated when the block is mapped.

When you split, move or rename a block, it keeps its backing. Byte patches therefore follow
the bytes they patched. Patch a byte, move the block, and the patch is at the new address.
When you merge blocks whose bytes do not continue one backing, See copies those bytes into a
new backing.

## The Memory Map panel

Open **Tools → Memory Map** (⌥⌘L). It is also in the tool panel picker. The table lists every
block. Double-click a row to go to the block's start. Right-click a row to edit, re-analyse or
delete the block.

- **Add…:** name, start, size, contents (uninitialized, fill byte, or a range of the loaded file), permissions, volatile, overlay, context and comment.
- **Edit…:** the same fields. Change **Start** to move (rebase) the block. Switch **Overlay** on or off to move the block into or out of its own address space. **Mode** sets a context preset: ARM/Thumb on ARM, ISA mode on MIPS.
- **Split…:** split the selected block at an address (default: the cursor).
- **Merge:** merge the selected blocks. They must be adjacent.
- **Delete:** delete the selected blocks.
- **Load File…:** load a file's bytes as a new block at an address.
- **Import SVD…:** import a CMSIS-SVD peripheral map (see "SVD import").

The listing, navigation band and decompiler update at once. After a change that maps new
bytes, the panel offers **Re-analyze** for the changed range. It runs the scoped re-run of the
analyzer registry, which is also one undo step.

When a block is deleted or moved, See drops the functions, strings and references in the
memory that is no longer mapped. Undo brings them back. A moved block is not analysed again
automatically. Accept the re-analysis offer, or use **Analysis → Re-analyze Selection**.

## Firmware files

Opening an Intel HEX or Motorola S-record file shows the processor language picker. It lists
all 114 bundled languages and has a compiler spec and a base address field. The base is added
to every record address, so 0 keeps the addresses as the records give them. On the CLI and
MCP, `--base` / `base` does the same:

```bash
see info app.hex --language "ARM:LE:32:Cortex" --base 0x0
```

## Overlays

An overlay is a block that has addresses in its own address space, such as a bank that shares
addresses with other memory. Examples are 8051 code banks, banked ROM and copied-to-RAM
overlays. See has one flat address space. It therefore places an overlay's bytes in a
*window*: the highest free stretch of the processor's address space (below 2^48 on 64-bit
processors). The block records the overlay address (`overlay_of` in the tools, **Overlay** in
the panel), and its `start` is the window.

Decoding, analysis and the decompiler work in the window. Branches relative to the PC stay
inside the bank. An absolute address in the code still means the main address space, as on
the hardware when the bank is switched out. On processors whose address space is 16 bits or
smaller there may be no free window. The overlay is then placed above the highest block, and
SLEIGH cannot decode it there. On those processors, use overlays only to look at the bytes.

## Per-block context (processor mode)

SLEIGH languages model processor modes as context variables. `context` sets them for a block:

| Processor | Variable | Values |
|---|---|---|
| 32-bit ARM | `TMode` | 0 = ARM (A32), 1 = Thumb (T32) |
| MIPS (micro/16e variants) | `ISA_MODE` | 0 = MIPS32/64, 1 = MIPS16e / microMIPS |
| Others | any context field of the `.slaspec` | see the language's spec |

Block context wins over the context the analysis infers (for example ARM mode switches from
`BLX` targets). See checks the name against the language before it accepts the edit.

A *different* processor per region is not supported: a coprocessor with its own instruction
set needs its own program. Open the coprocessor's bytes as a second document with its own
language.

## Volatile memory

Blocks marked volatile are sent to the Ghidra decompiler as volatile ranges. Reads and writes
there are never merged or removed. A function that reads a status register twice shows two
reads (`iVar1 = Ram40020000; iVar2 = Ram40020000;`), not `Ram40020000 * 2`. Volatile blocks
are also never treated as read-only.

## SVD import

The CMSIS-SVD XML file describes a microcontroller's peripherals. `import_svd`,
**Import SVD…** and `see memmap --svd` create these items:

- **Blocks.** A volatile, uninitialised `rw-` block for each peripheral address range. Adjacent or overlapping peripherals share one block. Ranges that already lie inside a block are left alone, and the import reports a warning for each.
- **Types.** A struct for each register layout, named `<PERIPHERAL>_Type`. Each register is a `volatile uintN_t` field, with `_reserved` padding between registers. Derived peripherals (`derivedFrom`) reuse the struct of the peripheral they derive from. The struct is applied as a data item at the peripheral's base, so the listing and decompiler show `GPIOA.ODR`.
- **Labels.** A label for each peripheral base. `register_labels` also adds a `PERIPH_REG` label for each register address.
- **Comments.** A comment at each register address with the register's description, its fields as bit ranges, and its reset value.

The import supports these SVD features: `derivedFrom`, `addressBlock`, `cluster` (flattened as
`CLUSTER_REG`), `dim` arrays (`%s` and `[%s]`, with `dimIndex` lists and ranges), field bit
ranges written as `bitOffset`/`bitWidth`, `lsb`/`msb` or `[msb:lsb]`, and the device's
default register size and access. Enumerated values are not imported.

The whole import is one undo step. `Examples/svd/SEEDEMO.svd` is a small sample.

## Tools (MCP and `see call`)

| Tool | Does |
|---|---|
| `list_memory_blocks` | Lists the blocks, and whether the map was edited. |
| `add_memory_block` | Adds a block. `source` is `uninitialized`, `fill` (`fill_value`), `file_range` (`file_offset`) or `file` (`path`, `file_offset`). Also takes `permissions`, `volatile`, `overlay`, `context` and `comment`. |
| `edit_memory_block` | Changes `name`, `address` (moves the block), `permissions`, `volatile`, `overlay`, `context` or `comment`. |
| `split_memory_block` | Splits a block at `address`. The second part gets `name`. |
| `merge_memory_blocks` | Merges adjacent `blocks`. |
| `delete_memory_block` | Deletes a block. |
| `load_file_at` | Loads `path` (`offset`, `length`) at `address`, optionally as an `overlay`. |
| `import_svd` | Imports an SVD file. Takes `peripherals`, `create_blocks`, `create_types`, `register_labels` and `comments`. |

A block is named by its id, its name, or an address inside it. The edit tools re-analyse the
changed range unless `reanalyze` is false.

```jsonc
{"name": "add_memory_block", "arguments": {"binary_id": "b1", "name": "SRAM", "address": "0x20000000", "size": 131072}}
{"name": "load_file_at", "arguments": {"binary_id": "b1", "path": "~/fw/boot.bin", "address": "0x8000000"}}
{"name": "edit_memory_block", "arguments": {"binary_id": "b1", "block": "0x8004000", "context": {"TMode": 1}}}
{"name": "import_svd", "arguments": {"binary_id": "b1", "path": "~/fw/STM32F407.svd"}}
```

## CLI

```bash
see memmap fw.bin --language arm --base 0x8000000                       # list blocks
see memmap fw.bin --language arm --base 0x8000000 --add SRAM@0x20000000:0x20000:rw-
see memmap app.bin --language arm --base 0x8004000 --load boot.bin@0x8000000
see memmap fw.bin --language arm --base 0x8000000 --svd STM32F4.svd
see call fw.bin --language arm --base 0x8000000 split_memory_block --args '{"address":"0x8001000"}'
```

Edits are saved in the binary's project. `--ephemeral` tries them without saving.

## Implementation notes

The code is in these files:

- `Sources/SeeLoaders/MemoryMap.swift`: the model, backings and layout. The layout is swapped atomically, and old layouts stay alive so engine pointers stay valid.
- `Sources/SeeAnalysis/MemoryMapEdits.swift`: the undoable edits (`Edit.external(domain: "memory-map")`), the clean-up of analysis in unmapped memory, and `MemoryMapOps`.
- `Sources/SeeTools/SVD.swift`: the SVD parser and import.
- `Sources/SeeTools/Tools+MemoryMap.swift`: the tools.
- `Sources/SeeTools/ProjectStore+MemoryMap.swift`: persistence. The map is saved as `memory_map`. The bytes of other files are saved as `memory_backing:<id>`, and they are kept after a block is deleted so that undo works.
- `Sources/SeeUI/MemoryMapView.swift`: the panel.

`LoadedImage.segments` and `sections` follow the map. `loaderSegments` and `loaderSections`
keep what the loader produced. Engine pools take the new memory and volatile ranges through
`EnginePool.setMemory(owner:regions:volatile:)`.
