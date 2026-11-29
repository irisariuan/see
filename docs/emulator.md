# P-code emulator

`SeeEmulator` runs machine code by interpreting the SLEIGH p-code of each instruction. It
does the same job as Ghidra's `Emulate`/`MemoryState`, written in Swift. It is exposed as the
`emulate` MCP tool, the `see emulate` CLI command and `EmulatorView` (not yet wired into the UI).

## Model

| Part | Implementation |
|---|---|
| Decoding | `SleighEngine.decode` on a pooled engine. P-code is converted once per address to a compact form (space kinds resolved, LOAD/STORE space ids mapped) and cached. |
| Registers | Flat byte buffer addressed by register-space varnode offset (little-endian). Names resolve through `see_arch_register_lookup` / `see_arch_register_list`, case-insensitively. |
| Unique space | Flat buffer reused for every instruction. |
| RAM | Sparse 4 KiB pages. A page is created on first access by copying the image bytes, with dynamic-loader fixups applied (rebases → target, binds → synthetic import address). The mapped file is never modified. Each page has a dirty bitmap, so the report lists exactly the bytes that were written. |
| Stack | 1 MiB at `0x7ff000000000` (64-bit) / `0xbff00000` (32-bit). SP starts at the top unless you set it. |
| Return | A sentinel return address (`0x5ee0dead0000`) goes into the cspec's return-address location (x30 on AArch64, pushed at `[sp]` on x86). Reaching it stops with `returned`. |

Values up to 16 bytes go through `UInt128`. That covers 128-bit multiply/divide (`umulh`, x86
`mul`/`div`) and q/xmm registers. Wider operands (ymm/zmm/SVE) use a byte-wise path for copy,
load/store, piece/subpiece, extension, and/or/xor/negate and equality. Floats are 4- and 8-byte
(IEEE via `Float`/`Double`).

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

## Stop reasons

`returned`, `max_steps`, `stop_address`, `invalid_memory` (address, pc, read/write),
`invalid_instruction` (unmapped or undecodable), `unimplemented` (instruction without
semantics, or an unsupported op/size), `callother` (only with `callother: stop`),
`division_by_zero`, `noreturn_call` (a skipped call to `exit`, `abort`, `err`,
`__stack_chk_fail` or a function the analyser marked non-returning: execution would not continue
after it).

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

- Instructions are decoded from the image. Code written by the emulated program
  (self-modifying or unpacked code) is not seen.
- There is no OS model: syscalls are CALLOTHER and skipped; there is no heap. Give buffers
  with `memory`, or return a pointer to written memory from a skipped `malloc` hook.
- Only little-endian languages. Address-space word size is assumed to be 1.
- x87 80-bit floats and 2-byte half floats stop with `unimplemented`.
- Skipped calls do not clobber caller-saved registers.
- The register diff lists top-level registers only (e.g. `x0`, not `w0`). Flag registers are
  included.
