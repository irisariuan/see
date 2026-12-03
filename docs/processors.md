# Processors and languages

See decodes and lifts machine code with Ghidra's SLEIGH processor specifications, compiled to
`.sla` by the bundled native `sleighc` (no Java). The decompiler is Ghidra's C++ decompiler, so
every bundled language disassembles, lifts to p-code and decompiles with the `ghidra` backend.
The native decompiler backend stays AArch64/x86; `auto` falls back to Ghidra for everything else.

## Bundled families

Specs come from Ghidra 12.2 (`Ghidra_12.2_build`, commit `8ca9077`), directory
`Ghidra/Processors/<family>/data/languages`, under the Apache License 2.0
(`Vendor/ghidra/LICENSE`, `Vendor/ghidra/NOTICE`). They are copied into
`Processors/<family>/languages`; the one local change (a register-name case fix in
`V850.cspec`) is listed in `Vendor/ghidra/PATCHES.md`. A test creates an engine for every
language and compiler spec, so such mismatches with the C++ runtime show up at once.

| Family | Languages (examples) | Short names |
|---|---|---|
| x86 | `x86:LE:64:default`, `x86:LE:32:default`, `x86:LE:16:Real Mode`, `x86:LE:16:Protected Mode` | `x86_64`, `x86`, `x86_16`, `x86_16p` |
| ARM | `ARM:LE:32:v8`, `ARM:BE:32:v8`, `ARM:LE:32:v8T`, v4/v4t/v5/v5t/v6/v7/v8-m/Cortex in both endians | `arm`, `armbe`, `thumb` |
| AArch64 | `AARCH64:LE:64:AppleSilicon`, `AARCH64:LE:64:v8A`, `AARCH64:BE:64:v8A`, ILP32 | `arm64`, `arm64e`, `arm64be` |
| MIPS | MIPS32/64, LE/BE, R6, microMIPS (`micro`), MIPS16e, 64-32addr | `mips`, `mipsel`, `mips64`, `mips64el`, `micromips`, `micromipsel` |
| PowerPC | 32/64, LE/BE, 4xx, e500, e500mc, QUICC, A2, VLE, AltiVec | `ppc`, `ppcle`, `ppc64`, `ppc64le` |
| RISC-V | `RISCV:LE:32:default`, `RISCV:LE:64:default` (RV32/RV64 GC + common extensions), AndeStar v5 | `riscv32`, `riscv64` |
| SPARC | `sparc:BE:32:default`, `sparc:BE:64:default` | `sparc`, `sparc64` |
| 68000 | 68000/68020/68030/68040, CPU32, ColdFire | `m68k` |
| Atmel | AVR8 (default, extended, atmega256, xmega), AVR32 | `avr8` |
| TI MSP430 | MSP430, MSP430X | `msp430`, `msp430x` |
| SuperH | SH-1, SH-2, SH-2A (BE) | `sh` |
| SuperH4 | SH-4 LE/BE | `sh4`, `sh4eb` |
| V850 | V850, V850E3 | `v850` |
| 8051 | 8051, 80251, 80390, CIP-51, MX51 | `8051` |
| Xtensa | LE/BE | `xtensa`, `xtensaeb` |
| TriCore | TriCore, TC172x/TC176x/TC29x | `tricore` |
| eBPF | LE/BE | `ebpf`, `ebpfeb` |

`see languages [words…]` and the `list_languages` tool list every bundled language (114 today).

### Status

Every family above passes `Tests/SeeTests/ProcessorTests.swift`: a hand-assembled
"return a + b" function is decoded instruction by instruction and decompiled with the Ghidra
backend. What differs is the loader support around the code:

- **End to end from a file header** (the loader picks the language; the choice is covered by
  `LoadByMachineTests`, decoding and decompiling by `ProcessorTests`): ELF for x86/x86-64, ARM LE/BE, AArch64 LE/BE,
  MIPS (incl. ABI / microMIPS `e_flags`), PowerPC, RISC-V, SPARC, 68000, AVR8, MSP430, SuperH,
  V850, Xtensa, TriCore and eBPF; PE for x86, x86-64, ARM64, ARMNT (Thumb-2, `ARM_win.cspec`), MIPS,
  PowerPC and SuperH; DOS MZ (`x86_16`, real mode), NE (`x86_16p`, 16-bit protected mode) and OMF-51
  (`8051`), see [formats.md](formats.md#dos-mz-ne-and-omf-51).
- **Raw code with an explicit language only**: everything else, e.g. 8051 binaries that are not
  OMF-51 and 16-bit x86 boot sectors or `.com` files. They analyse, disassemble and decompile once a
  language and base are chosen. For a raw blob whose base is unknown, `detect_base` /
  `see detect-base` / the picker's **Detect** button rank candidate bases from pointers to strings and
  function prologues and from Cortex-M vector tables
  ([formats.md](formats.md#raw-firmware-base-address-detection)).
- **Not modelled for new families:** relocations and PLT/import stubs (ELF dynamic linking is
  parsed for symbols, but relocation types are only applied for x86/ARM/AArch64), the native
  decompiler, the emulator's argument registers, patch assembly (`llvm-mc` targets
  arm64/x86 only), Thumb mode detection beyond 32-bit LE ARM.

## How a language is chosen

1. An explicit choice wins: `--language <id>` / `--compiler <id>` on the CLI, `language` /
   `compiler` in `open_binary`, or the picker in the app. `--arch` also accepts short names.
2. Mach-O, ELF and PE loaders keep their hand-tuned choices for x86, x86-64, 32-bit LE ARM and
   AArch64 LE (Apple cspec on Mach-O, Windows cspec on PE, Thumb detection on ARM ELF).
3. Everything else goes through the `.opinion` files, parsed by `LanguageRegistry`
   (`Sources/SeeSleigh/LanguageRegistry.swift`):
   - ELF: primary key `e_machine`, secondary key `e_flags` (bit patterns such as MIPS ABI and
     microMIPS flags are honoured), filtered by `EI_DATA` endianness and `EI_CLASS` size.
   - PE: primary key `Machine` (compiler spec `windows`).
   - Mach-O: `cputype.cpusubtype`, then `cputype`.
   Candidates with a matching secondary key or a named variant rank first, then the `default`
   variant, then file order. Only languages whose `.sla` is bundled are considered.
4. Raw files have no header: the app asks for a language (below); the CLI and MCP need one.

`CPUArchitecture` (in `SeeLoaders`) is no longer a closed enum: it is a short name (`mips`) or
any SLEIGH id (`PowerPC:BE:64:A2ALT:default`). Its `languageID` is what engines and the
decompiler are created with.

## Raw binaries

```bash
see disasm firmware.bin --language msp430 --base 0xc000
see decompile boot.bin --language "MIPS:LE:32:default" --compiler eabi --base 0xbfc00000
see languages risc
```

MCP:

```json
{"name": "open_binary", "arguments": {"path": "/tmp/fw.bin", "language": "avr8", "base": "0x0"}}
{"name": "list_languages", "arguments": {"query": "powerpc 64 little"}}
```

In the app, opening a file that is not Mach-O, ELF or PE offers **Choose Language…**, and
**File → Open As…** (⇧⌘O) opens any file with a chosen language, compiler spec and base address
(the language list is searchable). An explicit language also overrides the header of an
ELF or PE file. The picker's **Detect** button suggests a base for the chosen language.

```bash
see detect-base firmware.bin --language thumb
```

## Rebuilding and adding specs

```bash
Scripts/build-sla.sh            # all families under Processors/
Scripts/build-sla.sh MIPS ARM   # just these
```

The script compiles every `.sla` an `.ldefs` names and stages `.ldefs`, `.opinion`, `.pspec`
and `.cspec` files in `Sources/SeeSleigh/Processors`, which SwiftPM bundles as resources.
To add a family, copy `Ghidra/Processors/<family>/data/languages` from the same Ghidra tag
into `Processors/<family>/languages` and run the script.

## Size impact

| | Before | After |
|---|---|---|
| Bundled specs (`Sources/SeeSleigh/Processors`) | 2.4 MB (5 `.sla`) | 11.6 MB (78 `.sla`) |
| Spec sources (`Processors/`) | 6.4 MB | 11 MB |

The `.sla` files are zlib-compressed by `sleighc`. The largest additions are PowerPC
(2.9 MB, 18 variants), ARM (2.5 MB, 16 variants) and MIPS (1.1 MB). Dropping rarely used
variants from an `.ldefs` (and its `.sla`) is the lever if the app bundle needs to shrink.
