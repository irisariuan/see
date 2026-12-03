# P-code emulator

`SeeEmulator` runs machine code by interpreting the SLEIGH p-code of each instruction. It
does the same job as Ghidra's `Emulate`/`MemoryState`, written in Swift. It is exposed as the
`emulate` MCP tool, the `see emulate` CLI command and `EmulatorView` (not yet wired into the UI).
Two workflows build on it: `emulate_decrypt_strings` and `emulate_dump` (see below).

## Model

| Part | Implementation |
|---|---|
| Decoding | From emulated memory: up to 32 bytes at the PC are handed to SLEIGH (`see_decode_bytes`, which overrides the load image for those bytes and drops SLEIGH's parse cache for them before and after). P-code is converted once per address to a compact form (space kinds resolved, LOAD/STORE space ids mapped) and cached. Pages holding cached instructions are tracked; a write to one drops its cached decodes after the writing instruction, so self-modifying and unpacked code runs as written (`invalidated_instructions` counts them). `decode_from_memory: false` decodes from the image instead. |
| Registers | Flat byte buffer addressed by register-space varnode offset, in the language's byte order (big-endian languages such as PowerPC, MIPS BE and SPARC store registers and memory most-significant byte first). Names resolve through `see_arch_register_lookup` / `see_arch_register_list`, case-insensitively. |
| Unique space | Flat buffer reused for every instruction. |
| RAM | Sparse 4 KiB pages. A page is created on first access by copying the image bytes, with dynamic-loader fixups applied (rebases → target, binds → synthetic import address). The mapped file is never modified. Each page has a dirty bitmap, so the report lists exactly the bytes that were written. |
| Stack | 1 MiB at `0x7ff000000000` (64-bit) / `0xbff00000` (32-bit). SP starts at the top unless you set it. |
| Heap | With `model_library` or a syscall layer: 4 GiB reserved at `0x500000000000` (64-bit) / 256 MiB at `0x60000000` (32-bit), moved if it overlaps the image. Split into a bump heap with per-size free lists, an mmap area (page-aligned, address hints honoured) and a brk area. `heapLimit` (256 MiB) caps what is handed out. |
| Return | A sentinel return address (`0x5ee0dead0000`) goes into the cspec's return-address location (x30 on AArch64, pushed at `[sp]` on x86). Reaching it stops with `returned`. |

Values up to 16 bytes go through `UInt128`. That covers 128-bit multiply/divide (`umulh`, x86
`mul`/`div`) and q/xmm registers. Wider operands (ymm/zmm/SVE) use a byte-wise path for copy,
load/store, piece/subpiece, extension, and/or/xor/negate and equality. Floats are 4- and 8-byte
(IEEE via `Float`/`Double`), 2-byte half floats and 10-byte x87 extended floats (converted
through `Double`, see Limitations). `INT2FLOAT` to x87 is exact for 64-bit integers.

Every opcode in `PcodeOpcode` is implemented except the decompiler-only ops (MULTIEQUAL,
INDIRECT, SEGMENTOP, CPOOLREF, NEW). Relative p-code branches (constant-space targets) jump
within the instruction.

## Calls

- `skip_imports` (default): a call to an import is not executed. Imports are import stubs,
  `__stubs` sections, functions the analyser marked as import stubs, and synthetic addresses
  loaded from bound GOT slots. The return register (x0/RAX/EAX/r0) gets `return_value` (default
  0). On x86 the pushed return address is popped. A tail branch (`b _free`) to an import is
  skipped and then returns to the caller.
- `skip_all`: every call is skipped. `step_into`: every call that has code in the image is
  executed (imports are still skipped).
- `call_hooks`: `skip` (with an optional return value) or `step_into` for a single target.
  `stop_at` on a call target stops when the call arrives there.
- Skipped calls clobber caller-saved registers (`clobber_caller_saved`, default on): the
  convention's parameter registers plus its `<killedbycall>` / `<likelytrash>` registers, minus
  `<unaffected>` ones, the return registers and SP, get `clobber_value` (default 0). Code that
  keeps a value in a caller-saved register across a call is wrong, and now shows it.

## OS model

`model_library: true` carries out skipped calls to known library functions instead of
returning `return_value`. Names match imports and symbols with leading underscores,
`__imp_`, `@N` (stdcall), `_chk` and `$UNIX2003` suffixes removed. On x86-32 the Win32 APIs pop
their stack arguments (stdcall).

| Group | Functions |
|---|---|
| Heap | malloc, calloc, realloc, reallocf, free, valloc, aligned_alloc, memalign, posix_memalign, strdup, strndup, C++ `operator new`/`new[]`/`delete`/`delete[]` (Itanium and MSVC manglings), HeapAlloc/HeapReAlloc/HeapFree/HeapCreate/GetProcessHeap, LocalAlloc/LocalFree, GlobalAlloc/GlobalFree |
| Pages | mmap/mmap64 (anonymous only), munmap, mprotect, VirtualAlloc, VirtualFree, VirtualProtect (old protection reads as RWX) |
| Memory | memcpy, memmove, memset, memcmp, bcmp, bzero, memchr, RtlMoveMemory, RtlCopyMemory, RtlZeroMemory, RtlFillMemory |
| Strings | strlen, strnlen, strcpy, stpcpy, strncpy, strcat, strncat, strcmp, strncmp, strcasecmp, strchr, strrchr, strstr, wcslen, wcscpy, lstrlenA/W, lstrcpyA/W, lstrcatA, lstrcmpA, lstrcmpiA |
| Output | puts, putchar, write (fd 1/2): captured in `output` |

`syscalls: linux | macos` handles syscall-like CALLOTHER ops (`syscall`, x86 `int 0x80`,
AArch64 `svc`, ARM `svc`) with the platform's numbers and registers: read (EOF), write
(stdout/stderr captured), exit/exit_group (stop reason `exited` with the code), mmap / mmap2 /
i386 old_mmap (anonymous only), munmap, mprotect, brk. Unknown numbers return `-ENOSYS` and are
counted in `syscalls`. The default `none` leaves them to the `callother` policy.

Results add `output`, `allocations` (address, size, kind heap/mmap/brk, freed, source),
`syscalls` and per-call `modeled`.

## Workflows

`emulate_decrypt_strings` runs a decryptor once per call site (default: every call xref to
it). For each site the caller is emulated from its function start (falling back to the call's
basic block) to the call with every call skipped, so `lea`/`adrp`/stack-built arguments are in
place. The call is then executed into the decryptor until it returns. The plaintext comes from
the return value (a pointer) or the first argument buffer whose bytes changed (`output`: auto,
return, argN), as UTF-8 or UTF-16LE. `annotate`: `comment` (a `decrypted: "…"` comment at the
call site), `define` (if the string was decrypted in place in the image: patch it in and define
a string there), `both`, or `none`. The library model and lenient memory are on by default.

`emulate_dump` runs from an address (default: the entry point) until `stop_at` (a known OEP),
`stop_on_written_code` (default on: the first instruction whose bytes were written during the
run, stop reason `executed_written_memory`) or `max_steps`, and collects the written memory as
page-aligned regions (`page_aligned: false` for exact ranges; the stack only with
`include_stack`). `add_blocks` adds regions outside the memory map as new initialised blocks
(r-x for the one holding the final PC) and patches changed bytes inside file-backed image
memory; `output_dir` writes `region_<addr>.bin` files and `manifest.json` for `load_file_at`.
The reported `oep` is where to define a function.

```json
{"binary_id": "b1", "decryptor": "_decrypt", "annotate": "comment"}
{"binary_id": "b1", "syscalls": "linux", "add_blocks": true}
```

The same flows are available in Swift as `EmulatorWorkflows.decryptStrings` and
`EmulatorWorkflows.dump`. `Emulator.resume(from:)` continues a run without redoing stack and
argument setup, and `Emulator.argument(_:atCallSite:)` reads an argument the way the callee will.

## Stop reasons

`returned`, `max_steps`, `stop_address`, `invalid_memory` (address, pc, read/write),
`invalid_instruction` (unmapped or undecodable), `unimplemented` (instruction without
semantics, or an unsupported op/size), `callother` (only with `callother: stop`),
`division_by_zero`, `noreturn_call` (a skipped call to `exit`, `abort`, `err`,
`__stack_chk_fail` or a function the analyser marked non-returning: execution would not continue
after it), `exited` (exit system call, with `exit_code`), `executed_written_memory` (with
`stop_on_written_code`).

CALLOTHER (user ops such as PAC `pacibsp`/`autibsp`, `cpuid`, barriers) is skipped by default.
When the op has an output, the output gets its first operand. This makes the PAC sign/auth ops
act as identity. Skipped ops are counted in `skipped_ops`.

## Examples

```sh
see emulate code.bin --arch arm64 --base 0x1000 --arg 10 --arg 0x200000 \
    --mem 0x200000=0000000000000000 --read-mem 0x200000:8
see emulate /bin/ls --start 0x100004b6c --arg 1 --lenient-memory --trace --limit 20
see emulate app --start _decrypt --skip _malloc=0x300000 --mem 0x300000=00 --format json
```

MCP:

```json
{"binary_id": "b1", "address": "_checksum", "arguments": ["0x200000", 16],
 "memory": [{"address": "0x200000", "text": "hello world"}],
 "call_policy": "skip_imports", "include_trace": true, "limit": 50}
```

Trace pages: call again with the same arguments plus `cursor` = `next_cursor`. The run is
deterministic, so it is repeated and the next window is recorded.

## Limitations

- Self-modifying code is re-decoded after the writing instruction finishes. An instruction that
  overwrites its own remaining bytes, or the rest of a `rep` sequence, runs with its old decode.
- The OS model is small. There are no files, threads, signals, TLS, PEB/TEB, exceptions or
  dynamic loading (`dlopen`/`GetProcAddress` are plain skips). printf-style formatting is not
  modelled. Windows syscalls (`syscall` with NT numbers) are not modelled. munmap,
  VirtualFree and mprotect do not unmap or protect anything: memory has no permissions.
- `emulate_decrypt_strings` recovers arguments by emulating the caller with calls skipped. A
  value that comes from an earlier call's result, or from a branch path the emulation does not
  take, is wrong for that site (the result then shows the wrong text or an error).
- `emulate_dump` patches image regions only where they are file-backed; written BSS inside the
  image is reported in `not_patched` (use `output_dir`). It does not rebuild import tables.
- Address-space word size is assumed to be 1.
- x87 values go through `Double`, so arithmetic on 80-bit floats keeps 53 significand bits, not
  64 (exact for integers up to 2^53 and `INT2FLOAT`). IEEE quad (16-byte) floats stop with
  `unimplemented`.
- The register diff lists top-level registers only (e.g. `x0`, not `w0`). Flag registers are
  included.
