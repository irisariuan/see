# Assembler and binary patching

See can assemble instructions, patch the loaded image (revertibly), and write a patched,
re-signed copy of the binary. Code: `Sources/SeePatch` (assembler, patch helpers, exporter),
the overlay in `Sources/SeeLoaders/Image.swift`, edits and re-analysis in
`Sources/SeeAnalysis/Program.swift`, persistence in `Sources/SeeTools/ProjectStore.swift`.

## Assembler

Ghidra's SLEIGH assembler is Java, so it is not ported. See uses the system LLVM integrated
assembler out of process:

```
xcrun clang -c -x assembler -target <arm64|arm64e|x86_64|i386>-apple-macos… patch.s -o patch.o
```

The `__text` bytes are read from the object with See's own Mach-O loader. If the section has
relocations, assembly fails (the code would not be self-contained at the patch address).
`llvm-mc` is not shipped with Xcode, so clang is used.

**Why not native?** A SLEIGH-driven assembler (Ghidra's approach) is a large constraint solver
over the `.sla` tables and would take a long time to port. LLVM's assembler is complete,
accurate and installed with the Command Line Tools. Every result is decoded back with SLEIGH,
so the two engines check each other.

### Writing assembly

- Statements are separated by newlines or `;`. Labels (`loop:`) and directives (`.word`) work.
  Comments: `//` (and `#` on x86).
- **Numbers used as targets are absolute addresses**, as See's listing prints them:
  - arm64: `b`, `bl`, `b.cond`, `cbz/cbnz`, `tbz/tbnz`, `adr`, `adrp`, and literal `ldr`
    (`b 0x100003f20`, `adrp x0, 0x100008000`). A `#` prefix is allowed.
  - x86/x86-64: `jmp`, `call`, `jcc`, `loop*` (`jmp 0x100003f40`).
  - x86-64 Intel syntax: `[0x100008000]` means RIP-relative to that address (that is how
    SLEIGH prints RIP-relative operands), e.g. `lea rax, [0x100008000]`.
- Relative forms pass through unchanged: `b .+8`, `[rip + 0x10]`, local labels.
- With a binary, symbol names resolve as branch targets (`bl _puts`, `call check`).
- x86 syntax defaults to Intel (`noprefix`); pass `att` for AT&T.

### How PC-relative code is made correct

Each absolute target becomes an assembler symbol defined relative to the start of the snippet:

```
Lsee_start:
.set Lsee_t0, Lsee_start - 0x20      // target - patch address
  b Lsee_t0
```

Because both symbols live in the same section, the assembler resolves the branch as a
PC-relative fixup with no relocation, and the displacement equals `target - pc` at the real
address. `adrp` is page-relative (it depends on the low 12 bits of the real PC), so its operand
is replaced by the exact page delta computed from the instruction's real address.

### Verification

The bytes are decoded at the patch address with a private SLEIGH engine. Each absolute target
must appear in the decoded output (flow target or operand text); otherwise assembly fails.
The decoded instructions are returned with every result.

## Patch overlay

`LoadedImage.writeBytes(_:at:)` writes into the image's **private copy-on-write file mapping**
(`mprotect` makes the page writable for the write, then read-only again). The file on disk is
never touched. The original byte of every written address is remembered, so:

- every reader sees patched bytes with no copies: `bytes(at:)`, `pointer(at:)`,
  `regions` (the pointers handed to SLEIGH and the decompiler);
- `patches` returns contiguous runs of written bytes with their originals;
- writing the original bytes back removes the run.

Only file-backed bytes of one segment can be patched (not zero-fill memory).

### Program integration

`Program.patch(_:at:)` applies `Edit.patch(address, bytes)`. Its inverse writes back the
previous bytes, so patches are undoable/redoable like renames. After a write:

1. `EnginePool.resetPools(owner: image)` makes every engine pool over this image (analysis
   and decompiler) create fresh engines. SLEIGH caches decoded instructions per address, so
   existing engines would show stale code. Old engines are retired (kept alive, not reused).
2. Functions whose blocks overlap the patch are re-analysed (recursive descent) and their
   outgoing references replaced.
3. Observers get `.functions` (the decompiler drops its cache) and `.annotations` (views reload).

### Persistence

The project database has a `patches(address, original, patched)` table, rewritten when the
image's patch generation changes. On open, patches are re-applied only where the file still
holds the recorded original bytes.

## Helpers

- **NOP fill:** arm64 `nop` (`d503201f`), x86 `0x90` per byte. `nop_instruction` replaces
  whole instructions.
- **Boundary padding:** `patch_instruction` (default) pads with NOPs to the end of the last
  instruction the new code overlaps.
- **Branches** (`patch_branch`): `invert` flips the condition (arm64 `b.cond`, `cbz/cbnz`,
  `tbz/tbnz`; x86 short `7x` and near `0F 8x` Jcc). `unconditional` turns it into `b`/`jmp`
  to the same target, keeping the length (near Jcc → `jmp rel32` + `nop`).

## Export

`PatchExporter.export` reads the original file, writes each patch run at its absolute file
offset (slice offset + segment file offset), and writes the copy with the original
permissions. Universal binaries keep every slice; only the loaded slice changes. If any slice
had `LC_CODE_SIGNATURE`, the copy is re-signed ad hoc:

```
codesign -f -s - --preserve-metadata=entitlements,flags,runtime <copy>
```

then checked with `codesign -v --strict`. The result reports `was_signed`, `resigned` and
`signature` (`valid`, `unsigned` or `invalid: …`). Exporting over the original is refused.

## MCP tools

| Tool | Effect |
|---|---|
| `assemble` | Preview: bytes + SLEIGH disassembly (and what would be overwritten). Read-only. |
| `patch_bytes` | Write hex bytes (optionally NOP-padded). |
| `patch_instruction` | Assemble and write, NOP-padded to an instruction boundary. |
| `nop_instruction` | Replace N instructions with NOPs. |
| `patch_branch` | `invert` / `unconditional` a conditional branch. |
| `list_patches` | Runs with original and patched bytes. |
| `revert_patch` | Restore one run (`address`) or all (`all: true`). |
| `export_patched_binary` | Write the patched copy, re-sign, report signature status. |

`undo` / `redo` work on patches too.

## CLI

```
see patch assemble "mov w0, #1; ret" --at 0x100000460 --arch arm64
see patch apply ./a.out --at check --asm "mov w0, #1; ret" [--out ./a.patched]
see patch apply ./a.out --at 0x100000478 --invert
see patch apply ./a.out --at main --nop 2
see patch list ./a.out
see patch revert ./a.out [--at 0x100000460]
see patch export ./a.out --out ./a.patched [--no-resign]
```

Patches are saved in the project database (unless `--ephemeral`), so `apply` and `export` can
run as separate commands.

## Limitations

- The assembler needs the Xcode Command Line Tools (`xcrun clang`).
- 32-bit ARM assembly is not supported. x86 (i386) is supported but i386 Mach-O cannot run on
  current macOS.
- Absolute-address rewriting applies to plain numeric operands (no expressions such as
  `0x1000+4`). AT&T absolute memory operands are not rewritten to RIP-relative form.
- Patching while auto-analysis is still running is allowed, but analysis that is already in
  flight may have decoded the old bytes. Wait for analysis to finish first.
- Strings are not re-scanned after a data patch.
- Each patch retires the current engines (kept alive to keep per-engine bookkeeping in the
  decompiler backend safe), so very many patches in one session cost memory.
- `MappedFile.sha256()` reflects patched bytes once patches are applied (the project key is
  computed at open, before patches load).
