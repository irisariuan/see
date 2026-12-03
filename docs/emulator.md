# P-code emulator

`SeeEmulator` runs machine code by interpreting the SLEIGH p-code of each instruction. It
does the same job as Ghidra's `Emulate`/`MemoryState`, written in Swift. It is exposed as the
`emulate` MCP tool, the `see emulate` CLI command and `EmulatorView` (not yet wired into the UI).
Two workflows build on it: `emulate_decrypt_strings` and `emulate_dump` (see below).

## Model

| Part | Implementation |
|---|---|
| Decoding | From emulated memory: up to 32 bytes at the PC are handed to SLEIGH (`see_decode_bytes`, which overrides the load image for those bytes and drops SLEIGH's parse cache for them before and after). P-code is converted once per address to a compact form (space kinds resolved, LOAD/STORE space ids mapped) and cached. Pages holding cached instructions are tracked; a write to one drops its cached decodes after the writing instruction, so self-modifying and unpacked code runs as written (`invalidated_instructions` counts them). After each instruction its own bytes are compared with what was decoded: an instruction that overwrote itself is counted in `self_overwrites`, and if it loops back to itself (an x86 `rep` sequence) it keeps running with its original decode until it moves on, as the CPU's prefetch would. `decode_from_memory: false` decodes from the image instead. |
| Registers | Flat byte buffer addressed by register-space varnode offset, in the language's byte order (big-endian languages such as PowerPC, MIPS BE and SPARC store registers and memory most-significant byte first). Names resolve through `see_arch_register_lookup` / `see_arch_register_list`, case-insensitively. |
| Unique space | Flat buffer reused for every instruction. |
| RAM | Sparse 4 KiB pages. A page is created on first access by copying the image bytes, with dynamic-loader fixups applied (rebases → target, binds → synthetic import address). The mapped file is never modified. Each page has a dirty bitmap, so the report lists exactly the bytes that were written. |
| Stack | 1 MiB at `0x7ff000000000` (64-bit) / `0xbff00000` (32-bit). SP starts at the top unless you set it. |
| Heap | With `model_library` or a syscall layer: 4 GiB reserved at `0x500000000000` (64-bit) / 256 MiB at `0x60000000` (32-bit), moved if it overlaps the image. Split into a bump heap with per-size free lists, an mmap area (page-aligned, address hints honoured) and a brk area. `heapLimit` (256 MiB) caps what is handed out. |
| Address spaces | Varnode offsets are bytes; LOAD/STORE pointers and computed branch/call/return targets are in the space's word units and are scaled by its word size (AVR program memory is word-addressed: `rcall` pushes word addresses, `ijmp` jumps to word Z). On Harvard machines the space the cspec puts the stack in (AVR `mem`, which also holds R0–R31 and the I/O registers) is a separate memory based at `0x800000` (the avr-gcc convention) so it never aliases the code; `spaceBases` overrides the base per space. |
| Return | A sentinel return address (`0x5ee0dead0000`) goes into the cspec's return-address location (x30 on AArch64, pushed at `[sp]` on x86). Reaching it stops with `returned`. |

Values up to 16 bytes go through `UInt128`. That covers 128-bit multiply/divide (`umulh`, x86
`mul`/`div`) and q/xmm registers. Wider operands (ymm/zmm/SVE) use a byte-wise path for copy,
load/store, piece/subpiece, extension, and/or/xor/negate and equality. 4- and 8-byte floats
use the host's IEEE `Float`/`Double`. Every other format goes through `SoftFloat`, a software
float with a 128-bit significand that rounds to nearest-even once per operation: 2-byte half,
10-byte (and 12-byte padded) x87 extended with its explicit integer bit, and 16-byte IEEE quad.
x87 arithmetic therefore keeps all 64 significand bits, and quad keeps 113. Add, subtract,
multiply, divide, square root, comparisons, conversions, `TRUNC`, `CEIL`, `FLOOR` and `ROUND` are
exact.

Every opcode in `PcodeOpcode` is implemented except the decompiler-only ops (MULTIEQUAL,
INDIRECT, SEGMENTOP, CPOOLREF, NEW). Relative p-code branches (constant-space targets) jump
within the instruction.

The register diff lists the top-level registers that changed, flags included. With
`include_subregisters`, the sub-registers that changed (`w0`, `eax`, `ax`, `al`; unchanged ones
such as `ah` are left out) are listed after them.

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
| Files | open/openat/creat, close, read, write, lseek, unlink/remove, access; fopen, fclose, fread, fwrite, fgets, fgetc/getc, fputs, fputc/putc, fseek, ftell, rewind, feof, fflush, fileno; CreateFileA/W, ReadFile, WriteFile, GetFileSize, SetFilePointer, DeleteFileA/W, GetStdHandle, CloseHandle |
| Threads | pthread_create/join/self/exit, thrd_create/join/current/exit, sched_yield and the sleeps (yield points); CreateThread/_beginthreadex, WaitForSingleObject, ExitThread, Sleep/SwitchToThread, GetCurrentThreadId |
| TLS | pthread_key_create/delete, pthread_getspecific/setspecific; TlsAlloc/Get/Set/Free and the Fls variants; a per-thread control block in the thread-pointer register (FS on x86-64, GS on i386, `tpidr_el0` on AArch64) whose first word points at itself and whose `fs:[0x28]` holds a stack canary; on Windows the TEB |
| Loading | dlopen, dlsym (a stub that carries out the named function when the model knows it), dlclose, dlerror; LoadLibrary*, GetModuleHandle*, GetProcAddress, FreeLibrary, GetModuleFileNameA |
| Non-local jumps | setjmp/_setjmp/sigsetjmp, longjmp/siglongjmp |
| Signals | signal, sigaction, raise, kill (own pid), getpid, alarm and the sigset functions (accepted) |
| Exceptions | AddVectoredExceptionHandler, RemoveVectoredExceptionHandler, SetUnhandledExceptionFilter, RaiseException |
| Misc Win32 | GetLastError/SetLastError, IsDebuggerPresent/CheckRemoteDebuggerPresent (false), GetTickCount, QueryPerformanceCounter, OutputDebugString (captured), GetCurrentProcess/ProcessId |

**Files.** A virtual file system backs the file functions and the `open`/`read`/`write`/
`lseek`/`close` system calls. `files` gives guest paths and their contents. `stdin` is what fd 0
reads. Files the program creates or writes come back in `files`. The host is never read unless
you opt in: `host_files` maps single guest paths to host files, and `host_root` serves every
absolute guest path from one host directory, refusing `..`.

**Threads** are cooperative. A created thread gets its own stack and registers and runs when the
current one blocks (join, wait), yields or exits. A thread that returns finishes with its
return value. When every thread is blocked, the run stops with `deadlock`. `threads` lists the
created threads with their state and result.

**Windows environment** (PE images with `model_library`, `windows_environment` default on): a
TEB (`gs:[0x30]` / `fs:[0x18]` self pointer, stack bounds, `gs:[0x60]` / `fs:[0x30]` PEB), a PEB
with `ImageBaseAddress` and `Ldr`, and `PEB_LDR_DATA` with the three module lists (load, memory,
initialisation order: the image, ntdll, kernel32, then each imported DLL). Every DLL is a
synthetic image with a real PE header and export directory whose functions point at stubs that
the model carries out. Code that walks the PEB, parses export tables by hand or hashes export
names, as shellcode and packers do, therefore finds working function pointers. `LoadLibrary`
adds a module, which is reported in `loaded_modules`.

**Exceptions and signals** (`dispatch_exceptions`, default on, needs the OS model). A fault
(invalid memory, division by zero, `int3`, `ud2` and other trap instructions) or a raised exception is
delivered the way the OS would deliver it, from the register state before the faulting
instruction:
- POSIX: the `signal`/`sigaction` handler runs with `siginfo_t` and a Linux `ucontext_t`
  (x86-64 gregs, AArch64 regs). Changes the handler makes to the context, such as a new RIP or
  registers, are applied when it returns. Without a handler the run stops with `signal`.
- Windows: vectored handlers first, then the x86 `fs:[0]` SEH chain (handlers get
  EXCEPTION_RECORD, the frame and a CONTEXT) or, on x64, the faulting function's
  `__C_specific_handler` scope table from `.pdata`/`.xdata` (filter functions, constant
  filters, `__except` targets), then the `SetUnhandledExceptionFilter` filter. A handler that
  returns CONTINUE_EXECUTION resumes from its edited CONTEXT. An `__except` block is entered
  with the faulting function's registers and the exception code in RAX. When nothing handles the
  exception, the run stops with `exception` and the NTSTATUS code.
`exceptions` lists every delivery: step, PC, code, signal or not, and which handler took it.

`syscalls: linux | macos` handles syscall-like CALLOTHER ops (`syscall`, x86 `int 0x80`,
AArch64 `svc`, ARM `svc`) with the platform's numbers and registers: open/openat, close,
read, write and lseek through the virtual file system (stdout/stderr captured), getpid, kill,
sigaction, exit/exit_group (stop reason `exited` with the code), mmap / mmap2 /
i386 old_mmap (anonymous only), munmap, mprotect, brk. Unknown numbers return `-ENOSYS` and are
counted in `syscalls`. The default `none` leaves them to the `callother` policy.

Results add `output`, `allocations` (address, size, kind heap/mmap/brk, freed, source),
`syscalls`, `files`, `threads`, `exceptions`, `loaded_modules` and per-call `modeled`. The
model's own setup (thread control blocks, PEB, loader entries, DLL images, stubs) is not listed
as allocations or written memory.

## Workflows

`emulate_decrypt_strings` runs a decryptor once per call site (default: every call xref to
it). For each site the arguments are recovered by emulating up to the call. The routes, tried
in order:
1. The containing function from its start, stepping into its calls. Helpers that return keys
   or buffers run, and imports are modelled.
2. The same with every call skipped.
3. The call's basic block alone.
4. Each caller of the containing function, stepping into it, so arguments the function
   forwards from its own parameters are real.

Other calls to the decryptor on the way are skipped, and the first route that yields
printable text wins. The call is then executed into the decryptor until it returns. The plaintext comes from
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
memory. Written bytes inside the image that have no file bytes (BSS, zero-filled tails) move
into a block of their own, split out of the containing block and backed by the dumped bytes
(`replaced_blocks`). `output_dir` writes `region_<addr>.bin` files and `manifest.json` for `load_file_at`.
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
`stop_on_written_code`), `exception` (an unhandled Windows exception, with `exception_code`),
`signal` (a fault or raised signal with no handler, with `signal`), `deadlock` (every thread is
blocked).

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

Each item is out of scope for the emulator or cannot be done with the information an image
carries. The reason follows each item.

- **Memory has no permissions.** munmap, VirtualFree and mprotect/VirtualProtect do not unmap
  or protect anything, and writes to code pages succeed. Reason: unpackers rely on writing
  code, and tracking protections would turn those writes into faults that the tools then have
  to work around.
- **Faults are precise for registers only.** A fault restores the registers from before the
  instruction, but a store the same instruction made earlier in its p-code is kept. Reason:
  undoing it would need a write log for every instruction. On real hardware such instructions
  are rare (`push` to a bad stack, `movs`).
- **x64 SEH dispatch is single-frame.** It looks only at the faulting function's
  `__C_specific_handler` scope table and does not unwind into callers. C++ exceptions
  (`_CxxThrowException`, `__CxxFrameHandler*`) are not dispatched. Reason: a full unwinder
  (every UNWIND_CODE, chained infos, the frame handlers' FuncInfo state machine) is a separate
  project. Exception metadata is decoded statically (`ExceptionTables`), and VEH, the x86
  chain and the unhandled filter cover the usual anti-debug and packer tricks.
- **Threads are cooperative.** A thread switch happens only at a blocking or yielding call, so
  races and timing-dependent behaviour are not reproduced. Reason: deterministic replay is what
  makes runs repeatable, including trace paging.
- **Signal contexts use the Linux layout** (x86-64 and AArch64) on every platform. Other
  architectures' handlers still run but get a zeroed context. Reason: each OS and architecture
  has its own `ucontext_t` layout, and these two cover nearly all real samples.
- **No printf-style formatting.** printf, sprintf and their relatives are skipped like any
  unknown function. Reason: a correct implementation of every conversion and locale detail is
  not emulation work. `puts`, `write` and the file functions capture output exactly.
- **No NT system calls.** A `syscall` in a PE is left to the `callother` policy. Reason: NT
  system call numbers change with every Windows build and are not published, so a fixed table
  would be wrong on most targets. The ntdll/kernel32 exports are modelled instead.
- **`emulate_decrypt_strings` routes are bounded.** Arguments that depend on a branch path none
  of the routes takes, or on callers more than one level up, stay wrong for that site; the
  result shows an error or text that is not printable. Reason: finding a path to an arbitrary
  site is a search problem with no general answer. `emulate` with `memory`/`registers` set by
  hand covers those cases.
- **`emulate_dump` does not rebuild import tables.** Reason: rebuilding an IAT means guessing
  which written pointers are imports. The dump keeps the bytes, and `loaded_modules` and the
  call log show what was resolved.
