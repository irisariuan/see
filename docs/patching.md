# Assembler and binary patching

See can assemble instructions for every architecture it decodes, patch the loaded image (revertibly), and write a patched,
re-signed copy of the binary. Code: `Sources/SeePatch` (assembler, patch helpers, exporter),
the overlay in `Sources/SeeLoaders/Image.swift`, edits and re-analysis in
`Sources/SeeAnalysis/Program.swift`, persistence in `Sources/SeeTools/ProjectStore.swift`.

## Assembler

See has two assembler backends. Every result, from either backend, is decoded back with
SLEIGH at the patch address, so the result is checked by a second engine.

| Backend | Used for | How |
|---|---|---|
| `llvm` | AArch64, x86, 32-bit ARM/Thumb (clang); MIPS, PowerPC, RISC-V, SPARC, AVR, MSP430 (`llvm-mc`) | LLVM integrated assembler, out of process |
| `sleigh` | Every SLEIGH language (the fallback) | Searches encodings with the SLEIGH decoder's own constructors |

`backend: auto` (default) uses LLVM when a tool for the target exists, and falls back to the
SLEIGH backend when that tool is missing or rejects the input (except for x86 and AArch64,
where the LLVM error is reported). `llvm` and `sleigh` force one backend.

### Targets

The target comes from the SLEIGH language at the patch address (`AssemblyTarget`): processor,
endianness, size, variant and the context registers at that address. So the mode of the
function decides the encoding: an address in Thumb code (`TMode=1`) assembles Thumb, an
address in microMIPS code (`ISA_MODE=1`) assembles microMIPS. Without a binary, the
architecture is a short name (`arm64`, `x86_64`, `arm`, `thumb`, `mips`, `mipsel`, `mips64`,
`ppc`, `ppc64le`, `riscv64`, `sparc`, `avr`, `msp430`, …) or a full language id
(`ARM:LE:32:v8T`); `thumb: true` forces Thumb.

| Processor | Tool | `-triple` / `-target` | Extra |
|---|---|---|---|
| AArch64 | clang | `arm64[e]-apple-macos11` (`aarch64_be-none-elf` for BE) | |
| x86 | clang | `x86_64-apple-macos10.15`, `i386-apple-macos10.13` | 16-bit: llvm-mc `i386-unknown-linux-code16` |
| ARM | clang | `{arm,armeb,thumb,thumbeb}{v4,v4t,v5te,v6k,v7a,v7m,v8a}-none-eabi` from the variant | `.arm`/`.thumb`, `.syntax unified` |
| MIPS | llvm-mc | `mips[64][el]-unknown-linux-gnu` | `-mcpu=mips32r2/r3/r6, mips64r2/r6`, `+micromips`; `.set noreorder`, `.set nomacro` |
| PowerPC | llvm-mc | `powerpc[64][le]-unknown-linux-gnu` | |
| RISC-V | llvm-mc | `riscv32/64-unknown-elf` | `-mattr=+m,+a,+f,+d,+c,-relax` |
| SPARC | llvm-mc | `sparc-` / `sparcv9-unknown-linux-gnu` | |
| AVR | llvm-mc | `avr-none-none` | `-mcpu=atmega328p/atmega2560/atxmega128a1` |
| MSP430 | llvm-mc | `msp430-none-elf` | |

clang ships with the Command Line Tools; `llvm-mc` does not. It is found at `$SEE_LLVM_MC`,
`xcrun -f llvm-mc`, Homebrew's LLVM (`/opt/homebrew/opt/llvm/bin`, `/usr/local/opt/llvm/bin`,
`llvm@N`), or on `PATH`. A target counts as available only if `llvm-mc --version` lists it.
Machine code is read from the Mach-O `__text` section (clang, Apple triples) or the ELF
`.text` section (everything else).

### Writing assembly

- Statements are separated by newlines or `;`. Labels (`loop:`) and directives (`.word`,
  `.byte`, `.half`, …) work. Comments: `//`; also `#` on x86, MIPS, PowerPC and RISC-V,
  and `!` on SPARC.
- **Numbers used as targets are absolute addresses**, as See's listing prints them:
  - arm64: `b`, `bl`, `b.cond`, `cbz/cbnz`, `tbz/tbnz`, `adr`, `adrp`, and literal `ldr`
    (`b 0x100003f20`, `adrp x0, 0x100008000`). A `#` prefix is allowed.
  - x86/x86-64: `jmp`, `call`, `jcc`, `loop*` (`jmp 0x100003f40`).
  - x86-64 Intel syntax: `[0x100008000]` means RIP-relative to that address (that is how
    SLEIGH prints RIP-relative operands), e.g. `lea rax, [0x100008000]`.
  - x86-64 AT&T syntax: an absolute memory operand `0x100008000` (no base register) becomes
    `Lsee_tN(%rip)`, e.g. `movq 0x100008000, %rax`, `callq *0x100008010`. Segment-prefixed
    operands (`%fs:0x28`) stay absolute.
  - ARM/Thumb: `b`, `bl`, `blx`, `b<cond>`, `cbz/cbnz`, `adr`, literal `ldr rN, 0x…`.
  - MIPS: `b*` branches (PC-relative) and `j`/`jal` (region-absolute, written as the
    number); PowerPC: `b`, `bl`, `bc*`/`b<cond>` (the `…a` forms stay absolute); RISC-V:
    `jal`, `j`, `b*`; SPARC: `call`, `b*`, `fb*`; AVR: `rjmp`, `rcall`, `br*` (and absolute
    `jmp`, `call`); MSP430: `jmp`, `j<cond>` (and `call #addr`, `br #addr`).
- **Expressions** work wherever a number does: `0x1000+4`, `main+0x10`, `(1<<4)|3`,
  `. + 8` (`.` is the current instruction). Operators follow C precedence:
  `* / % + - << >> & ^ |`, unary `- ~ +`, parentheses. Symbol names from the binary resolve
  inside expressions.
- Relative forms pass through unchanged: `b .+8`, `[rip + 0x10]`, local labels.
- x86 syntax defaults to Intel (`noprefix`); pass `att` for AT&T.
- Delay slots (MIPS, SPARC) are not filled for you: write the delay-slot instruction (often
  `nop`) yourself. MIPS is assembled with `.set noreorder` and `.set nomacro`.

### How PC-relative code is made correct (LLVM backend)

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

ARM keeps a relocation for `bl`/`blx` even to a symbol in the same section (the linker may
switch between ARM and Thumb). See applies those itself (`R_ARM_CALL`, `R_ARM_JUMP24`,
`R_ARM_THM_CALL`, `R_ARM_THM_JUMP24`) from the symbol's fixed offset, so `blx` between ARM
and Thumb keeps its instruction and the right H bit. Any other relocation fails the assembly
(the code would not be self-contained); with `auto`, that falls back to the SLEIGH backend.

### SLEIGH backend

Ghidra's SLEIGH assembler (Java) parses the `.sla` grammar backwards. See instead treats the
SLEIGH decoder as an oracle and searches for bytes that decode to the requested text:

1. **Candidates.** The root decision tree of the language gives every
   (pattern, constructor) pair with its fixed mask/value bits, the context bits it needs, and
   its mnemonic template (`see_asm_patterns` in `Sources/CSeeGhidra`). Candidates whose
   mnemonic matches come first, ordered by whether their context matches the context at the
   address, then by the number of fixed bits and length.
2. **Shape.** Requested and decoded text are both reduced to a *shape*: mnemonic, punctuation
   skeleton, and a list of atoms (registers in canonical form, numbers masked to the address
   size). Register aliases (MIPS `$4`/`a0`, RISC-V `x10`/`a0`, SPARC `%o6`/`%sp`, PowerPC
   `r1`/`sp`, …) are canonicalised by asking the language for the register.
3. **Seed.** Starting from the pattern's fixed bits, free bits that change the skeleton are
   tried (all combinations up to 14 bits, else up to 3 at a time) until the decoded shape has
   the requested skeleton.
4. **Fields.** Each free bit is flipped once to see which atom it changes; bits are grouped
   into fields per atom. Fields of up to 12 bits are enumerated; wider numeric fields
   (immediates, branch displacements) are solved linearly by measuring each bit's weight.
5. **Check and choose.** A solution must decode to exactly the requested shape. Among
   solutions of the same rank, the most general constructor (fewest fixed bits) wins, so a
   plain `b` is not encoded as a conditional branch that is always taken.

The search is bounded (400k decodes per instruction). It knows the common pseudo-ops and
spellings that SLEIGH prints differently: RISC-V `li`, `mv`, `j`, `jal`, `beqz`/`bnez`/…;
MIPS `li`, `move`, `b`, `beqz`/`bnez`; PowerPC `li`, `lis`; SPARC `ld`/`st`, `[reg]`;
MSP430 bare mnemonics as `.w`. Labels, `.`-relative targets and data directives (`.byte`,
`.half`/`.short`/`.hword`, `.word`/`.long`/`.int`, `.quad`/`.dword`) work.

### Verification

The bytes are decoded at the patch address with a private SLEIGH engine (with the target's
context, and 16 zero bytes after the code so a trailing branch's delay slot decodes). Each
absolute target must appear in the decoded output (flow target or operand text); otherwise
assembly fails. The decoded instructions, the language id and the backend are returned with
every result.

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

1. `EnginePool.invalidatePools(owner: image, ranges:)` keeps every engine of every pool over
   this image (analysis and decompiler) and drops their cached SLEIGH parses of the patched
   addresses (and the 15 bytes before each range, where an instruction covering it can
   start): idle engines at once, borrowed ones when they come back. Engines borrowed before
   more than 64 patch generations, or before a full `reset()` (memory map or ARM/Thumb
   context change), are retired instead.
2. Functions whose blocks overlap the patch are re-analysed (recursive descent) and their
   outgoing references replaced.
3. Strings around patched bytes in C-string sections (`__cstring`, ObjC names, and
   `__const`/`.rodata` when the strings analyzer scans them) are re-read: the window grows
   to the surrounding NULs, the old strings and their automatic labels in it are replaced.
4. If an analysis run is in progress, the ranges are remembered and steps 1–3 run again when
   the last run ends (it may have decoded the old bytes).
5. Observers get `.functions` (the decompiler drops its cache) and `.annotations` (views reload).

The first patch freezes the file's SHA-256 (`MappedFile.freezeSHA256`), so the project key
and corpus identity stay those of the unpatched file.

### Persistence

The project database has a `patches(address, original, patched)` table, rewritten when the
image's patch generation changes. On open, patches are re-applied only where the file still
holds the recorded original bytes.

## Helpers

- **NOP fill:** per target, largest NOP first: arm64 `d503201f`, x86 `90`, ARM `e320f000`,
  Thumb `bf00`, MIPS `00000000` (microMIPS `0c00`), PowerPC `60000000`, RISC-V `00000013`
  then `c.nop`, SPARC `01000000`, AVR `0000`, MSP430 `4303`. `nop_instruction` replaces whole
  instructions.
- **Boundary padding:** `patch_instruction` (default) pads with NOPs to the end of the last
  instruction the new code overlaps.
- **Branches** (`patch_branch`): `invert` flips the condition (arm64 `b.cond`, `cbz/cbnz`,
  `tbz/tbnz`; x86 short `7x` and near `0F 8x` Jcc). `unconditional` turns it into `b`/`jmp`
  to the same target, keeping the length (near Jcc → `jmp rel32` + `nop`).
  Other architectures use `BranchRewriter`, which edits the encoding bits directly:
  ARM A32 (condition field; `b` with `AL`), Thumb (T1 `b<c>` → T2 `b`, `cbz/cbnz`, T3 → T4),
  MIPS (`beq/bne`, `blez/bgtz`, `bltz/bgez`, the `-l` forms, `bc1f/bc1t`; `b` = `beq zero, zero`),
  PowerPC `bc` (BO condition bit, or `bdnz` ↔ `bdz`; `BO=20` for always), RISC-V (B-type funct3 low bit; `jal x0`
  for unconditional, `c.beqz/c.bnez` ↔ and → `c.j`), SPARC `Bicc/BPcc/FBfcc` (cond bit 3;
  `ba` clears the annul bit), AVR (`brbs/brbc`; `rjmp`), MSP430 (`jne/jeq/jnc/jc/jge/jl`;
  `jmp`). Anything else (a branch form the rewriter does not know) goes to the assembler with
  the mnemonic swapped. Every result is decoded again at the patch address (followed by
  NOPs, for delay slots) and must keep the original target.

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
| `assemble` | Preview: bytes + SLEIGH disassembly (and what would be overwritten). Read-only. `architecture` (short name or language id), `thumb`, `syntax`, `backend`. |
| `patch_bytes` | Write hex bytes (optionally NOP-padded). |
| `patch_instruction` | Assemble and write, NOP-padded to an instruction boundary. `backend` selects the assembler. |
| `nop_instruction` | Replace N instructions with NOPs. |
| `patch_branch` | `invert` / `unconditional` a conditional branch. |
| `list_patches` | Runs with original and patched bytes. |
| `revert_patch` | Restore one run (`address`) or all (`all: true`). |
| `export_patched_binary` | Write the patched copy, re-sign, report signature status. |

`undo` / `redo` work on patches too.

## CLI

```
see patch assemble "mov w0, #1; ret" --at 0x100000460 --arch arm64
see patch assemble "addiu a0, a0, 1; jr ra; nop" --at 0x400000 --arch mips --backend sleigh
see patch assemble "bl 0x8100" --at 0x8000 --arch arm --thumb
see patch apply ./a.out --at check --asm "mov w0, #1; ret" [--out ./a.patched] [--backend sleigh]
see patch apply ./a.out --at 0x100000478 --invert
see patch apply ./a.out --at main --nop 2
see patch list ./a.out
see patch revert ./a.out [--at 0x100000460]
see patch export ./a.out --out ./a.patched [--no-resign]
```

Patches are saved in the project database (unless `--ephemeral`), so `apply` and `export` can
run as separate commands.

## Limitations

- The LLVM backend needs the Xcode Command Line Tools (`xcrun clang`); MIPS, PowerPC,
  RISC-V, SPARC, AVR and MSP430 need an `llvm-mc` (Homebrew `llvm`). Without one, those
  targets use the SLEIGH backend.
- The SLEIGH backend expects the instruction as See's listing prints it (with the aliases and
  pseudo-ops listed above). Other assembler macros (`la`, multi-instruction `li`, `call`
  pseudo on RISC-V, …) are not expanded. Each instruction is searched separately, so very
  wide or unusual encodings can exceed the search budget and fail with an error.
- i386 Mach-O cannot run on current macOS (assembly for it works).
- The string re-scan after a patch covers NUL-terminated strings only. UTF-16 (`__ustring`),
  CFString constants and language-recovered strings (Go/Rust slices) in a patched range are
  re-read by running the `strings` analyzer again (`reanalyze`).
- A memory map edit or an ARM/Thumb context change still replaces the engines (`reset()`):
  the SLEIGH context is set once per engine, so those engines cannot be updated in place.
