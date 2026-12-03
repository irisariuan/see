# LLDB debugger

See debugs live processes, remote targets and core files with **LLDB through its SB API**. The code lives in `Sources/SeeDebugger/`. It is exposed as the `debug_*` MCP tools (`Sources/SeeTools/Tools+Debugger.swift`) and as `see debug` (`Sources/see/Command+Debug.swift`).

## Binding: why a subprocess with embedded Python

Xcode's `LLDB.framework` ships no `SB*.h` headers. Linking it from SwiftPM would also mean pinning a private, versioned framework path and rpath into the app. So See does not link LLDB. Each debug session instead starts

```
/usr/bin/xcrun lldb --no-lldbinit --batch -o 'command script import <tmp>/see_lldb_driver.py'
```

The driver (`DriverSource.swift`, written to a 0700 temp directory at runtime) runs inside LLDB's own embedded Python. It uses `lldb.SBDebugger` in async mode, `SBTarget`, `SBProcess`, `SBThread`, `SBFrame` and a private `SBListener`. It speaks JSON lines on lldb's stdin/stdout, and every protocol line has the prefix `\x1eSEE `, so LLDB console chatter is ignored. Interactive console output is never scraped. The Python always matches the LLDB version because it is LLDB's own interpreter.

## Architecture

| Piece | Role |
|---|---|
| `LLDBBridge` (final class, `Mutex` state) | Owns the lldb process, a reader thread per pipe, and request/reply matching by id. Every request has a timeout. If lldb dies, every pending request fails at once. |
| `DebugSession` (actor) | Holds one target process: address translation, stop handling, the busy guard, and shutdown. |
| `DebuggerManager.shared` | Keeps sessions keyed by `debug_id` (`d1`, `d2`, …), at most 8 live. |

- **Run requests** (launch, attach, continue, step) return when the process stops, exits or detaches, or when the request's `timeout` passes. On a timeout the result has `timed_out: true` and the process keeps running.
- **While a run request is in flight**, only `debug_interrupt` and `debug_state` are accepted; other calls get `analysis_pending` ("busy"). The driver applies an interrupt at once (`SBProcess.SendAsyncInterrupt`) even while it waits, so the pending continue returns with the stop.
- **Bridge timeout.** The bridge allows each request its own wait plus 15 s. If lldb still has not answered, it is treated as wedged: lldb is killed and the session ends.
- **Shutdown.** When the process exits, is killed or is detached, lldb is told to quit. The driver kills a launched process or detaches from an attached one, and the temp directory is removed. The final state (exit status, captured output) stays readable through `debug_state` until `debug_kill` releases the id.
- **If See itself dies**, lldb's stdin reaches EOF and the driver performs the same cleanup.
- **Target I/O.** stdin is `/dev/null`. stdout and stderr go to files and come back as `stdout_tail`/`stderr_tail` (the last 4 KB).

## Static and runtime addresses

- Launches keep ASLR on, so the debugged process runs as it normally would. Pass `disable_aslr` to turn it off.
- The slide is `runtime load address of the main image's Mach-O header − LoadedImage.imageBase` (the static `__TEXT` vmaddr).
  - When `binary_id` is linked, the session checks that the LLDB main-module UUID (or path) matches the opened binary. If it does not, static mapping is turned off and a note is returned.
- **Breakpoints:**
  - A static address goes to LLDB as a main-module file address (`SBModule.ResolveFileAddress` → `BreakpointCreateBySBAddress`). It therefore works before launch, and LLDB re-slides it.
  - Names that See knows, including user renames and `sub_…`, resolve to See's static address, except import stubs.
  - Any other name goes to LLDB's `BreakpointCreateByName` across all modules.
  - `address_space: "runtime"` takes a live address.
- **Frames, stop locations, breakpoint locations and register values** that fall in the main image get `static_address` plus `label` from `Program.label(for:)`, for example `main+0x24`.
- **Memory tools** read a hex `address` as a runtime address by default. `address_space: "static"` applies the slide; See names always resolve statically.

## MCP tools

| Tool | Annotations | Notes |
|---|---|---|
| `debug_launch` | not read-only, open world | **Runs target code.** `binary_id` or `path`, plus `args`, `env`, `cwd`, `arch`, `stop_at_entry`, `disable_aslr`, `break[]`, `logpoints[]` (`address`, `log`, `condition`), `timeout`. |
| `debug_attach` | not read-only, open world | `pid` or `name` (`wait_for`); links by `binary_id`, UUID or path. |
| `debug_breakpoint` | mutating | `action`: set / modify / remove / list / log / clear_log; `condition`, `one_shot`, `ignore_count`, `enabled`, `log` (logpoint), `commands`, `auto_continue`. Every breakpoint reports `hit_count` and `ignore_count`. |
| `debug_watchpoint` | mutating | `action`: set / modify / remove / list; `address` or `variable`, `size`, `kind` read / write / read_write / modify, `condition`, `ignore_count`, `method` hardware / step / page (software, see [Watchpoints](#watchpoints)). |
| `debug_evaluate` | not read-only | **Can run target code** (`run_code`, default true). `expression`, `thread_id`, `frame`, `language`, `timeout`, `depth`, `max_children`. |
| `debug_trace` | mutating | **Runs target code.** `action`: run (`mode` blocks / instructions / functions) / events / coverage / call_graph / export / save / load / archives / clear / configure; `symbols`, `returns`, `once`, `name`, `path`, `binary_id`, `delete`. See [Tracing and coverage](#tracing-and-coverage) and [Keeping recorded data](#keeping-recorded-data). |
| `debug_record` | mutating | `action`: start / stop / status / list / get / clear. Step back with `debug_step kind=back`. |
| `debug_continue`, `debug_step`, `debug_interrupt` | mutating | Step `kind`: into, over, out, instruction, instruction_over, back (recorded sessions); also `count`. |
| `debug_state` | read-only | Without `debug_id` it lists all sessions. |
| `debug_registers` | read-only | General-purpose set, `all`, or `names` (aliases such as pc, sp, fp, lr). |
| `debug_read_memory` | read-only | At most 64 KiB, returned as hex. |
| `debug_write_memory` | **destructive** | Changes the live process only, never the file. |
| `debug_backtrace`, `debug_threads` | read-only | |
| `debug_detach` | mutating | The process keeps running; the session ends. Recorded data is archived first (`archive` in the result). |
| `debug_connect` | not read-only, open world | **Runs code on the remote target** when continued. `url` (`host:port` or `connect://…`), `mode` gdb-remote / platform, `platform`, `binary_id`/`path`, `arch` (arch or triple hint), `language`, `slide`, `pid`/`name`/`remote_path` (platform), `packet_timeout`, `kill_on_close`. |
| `debug_load_core` | read-only | `path` to a Mach-O core, ELF core or minidump; `binary_id`/`executable`, `arch`. Also returns a header summary (`core`: format, arch, threads, regions). |
| `debug_save_core` | mutating | Writes a core of a stopped session (`style` dirty / full / stack). |
| `debug_kill` | destructive | Kills the process and releases the id. Recorded data is archived first (`archive` in the result). |

Every result that carries target-derived data (memory, symbol names, captured output) is marked `untrusted_content`.

## Breakpoint options, logpoints and commands

Code: `Debugger+Pro.swift` (session API), `ProDriverSource.swift` (driver), `Tools+Debugger.swift` (`debug_breakpoint`).

- **Hit and ignore counts.** `hit_count` comes from LLDB and counts every hit, ignored or not. `ignore_count` is LLDB's: each skipped hit decrements it, so `list` shows how many skips are left.
- **Logpoints.** A breakpoint with `log` records a message on every hit and does not stop. `{expr}` parts are evaluated in the hit frame: `{$x0}` reads a register, a plain name or path (`{p->next}`) is a frame variable, anything else goes through the expression evaluator (500 ms limit, breakpoints ignored). `{{` and `}}` are literal braces. A logpoint on a function's first instruction runs before the prologue, so its arguments are not in their stack slots yet; log registers there, or put the logpoint after the prologue.
- **Commands.** `commands` are LLDB command lines run on each hit (for example `target variable counter`, `register read x0`); their output goes to the log as kind `command`. The process stops after them unless `auto_continue` or `log` is set.
- **Where log lines go.** Each continue/step/state reply carries the lines produced since the previous reply in `log`, with See's `static_address`/`label`. `debug_breakpoint action=log` returns the whole log (the last 10 000 lines, `since` to page).
- **How it works.** Logpoints and auto-continue breakpoints are handled in the driver's wait loop, not in LLDB script callbacks (which would re-enter LLDB's Python interpreter from its private state thread). When every reason for a stop is such a breakpoint, the driver logs, runs the commands and continues, and the pending continue keeps waiting. LLDB still applies conditions and ignore counts first. When a logpoint shares an address with an ordinary breakpoint, LLDB lists both owners on every hit; the driver compares ignore counts from before the resume and re-evaluates the ordinary breakpoint's condition to decide whether it really asked to stop.
- **Instruction steps** never trip breakpoints, so while single-stepping (tracing, recording, step watchpoints) the driver fires breakpoints and logpoints itself when the pc reaches one. Emulated hits apply the breakpoint's enabled state, ignore count (decremented as LLDB would) and condition (evaluated in the frame, breakpoints ignored), and count in `hit_count`. LLDB's own sites are disabled during the stepping loop, because evaluating an expression at a site makes the next step report that site again.

## Watchpoints

`debug_watchpoint action=set` sets a hardware watchpoint (`SBTarget.WatchpointCreateByAddress`, or `SBValue.Watch` for `variable`).

- `kind`: `read`, `write` (every store, even one that writes the same value), `read_write`, or `modify` (stores that change the value, LLDB's own default).
- `address` is a runtime address by default; `address_space=static` or a See name (a global in the opened binary) is translated with the slide. `variable` takes an LLDB variable path in the selected frame (`thread_id`, `frame`).
- The stop reason is `watchpoint`, with `stop.watchpoint_ids` and a note. `list` reports `hit_count` and `ignore_count`; `modify` changes `enabled`, `condition`, `ignore_count`.
- Watchpoints need a live, stopped process (not before launch, not on cores).

**Software watchpoints** (`method=step` or `page`) have no count limit and take sizes up to 1 MiB, at a speed cost that the result states in `warning` (also in the tool summary). Their ids start at 100001, `list`/`modify`/`remove` treat them like hardware ones, and the stop reason is still `watchpoint`.

- `step`: while one is enabled, every continue and step single-steps (about 400–500 instructions per second). Before each instruction the driver decodes its stores (the same decoder as recording); after it, it compares the watched bytes. A store that overlaps the range stops for `write`; a changed value stops for `modify`. Reads are not seen (`read`/`read_write` are refused for this method).
- `page`: `mprotect` on the pages holding the range (read-only for write/modify watches, no access for read watches), called in the target with an expression on the current thread only. An access faults (`EXC_BAD_ACCESS`); the driver unprotects, single-steps the faulting thread, protects again, and reports a watchpoint stop only when the access touched the watched bytes and matches `kind` (for `modify`, the value changed); otherwise the process continues.
- Both methods apply `condition` and `ignore_count` and count `hit_count`. The process runs natively between faults, but every access to the same page costs a fault and two `mprotect` calls, and a system call that touches the page fails with `EFAULT` instead of stopping. Stack pages are a poor fit.

## Expression evaluation

`debug_evaluate` runs `SBFrame.EvaluateExpression` in the chosen thread/frame with breakpoints ignored, unwinding on error and a timeout (default 5 s). The result carries `type`, `value`, `summary`, `u64` (with See's `static_address`/`label` when it points into the opened binary) and `children` (`depth` levels, `max_children` each). Errors (undeclared names, syntax) come back as `invalid_argument` with LLDB's message.

With `run_code=true` (default) the expression can call functions in the target and so change it. `run_code=false` first tries a plain variable path, then evaluates with JIT disabled and on the current thread only, so only expressions LLDB's IR interpreter can handle work.

## Tracing and coverage

`debug_trace action=run` records into a per-session **trace buffer** (a ring of the most recent events, 200 000 by default, `action=configure buffer_size`) and a **coverage map** (every executed address with its hit count, not bounded by the buffer).

- **`mode=blocks`** (the fastest way to get coverage) puts an auto-continuing breakpoint on every basic-block start from See's CFG, in the range (`start`/`end`; a function name as `start` alone means its body, and the trace ends when that first call returns) or in the whole opened binary, and runs natively. Each hit records a `block` event and counts every instruction of the block as executed once, so coverage assumes a block that starts runs to its end: calls do not split blocks, and a call that never returns (`exit`, `longjmp`, an exception) leaves the rest of its block counted. Indirect jumps whose targets the CFG does not know (`br`, `jmp reg`) get a breakpoint of kind `indirect`; on a hit the driver single-steps once, records the target as an `indirect` event and, if it is a new address in the traced range, counts it, breaks there from then on and adds it to `dynamic_blocks`. `once=true` disables each breakpoint after its first hit: coverage without hit counts, close to native speed. `until` and `timeout` end the trace as for instructions.
- **Speed.** Every breakpoint hit costs a stop and LLDB stepping over the breakpoint, about 3–4 ms on Apple silicon, so counted block tracing runs at about 250–300 block hits per second; `once` touches each block once (the test program's 20 000-iteration loop finishes in about 3 s). Setting up breakpoints is batched (2000 per drain) with no cap; `setup_seconds` reports the time.
- **`mode=instructions`** single-steps up to `max_steps` instructions (synchronous `SBThread.StepInstruction`) and records each executed address and each call (site → target, detected from the instruction mnemonic: `bl`/`blr*`, `call`).
  - `start`/`end` restrict recording to a range; a function name as `start` alone means its whole body. If the pc is outside the range, the process first runs natively to `start`. A call that leaves the range runs natively to its return (`out_of_range=step_out`, the default); `stop` ends the trace instead, `follow` keeps stepping without recording. Returning out of the range ends the trace (`left_range`).
  - `until` addresses, enabled breakpoints (`stop_at_breakpoints`), signals, exceptions, watchpoints, exit, `timeout` and `debug_interrupt` also end it; the result's `reason` says which.
  - Speed is bounded by debugserver round trips: about 400–500 instructions per second on Apple silicon. Use a range, or function mode, for anything long.
- **`mode=functions`** places auto-continuing breakpoints on function entries (every non-stub function of the opened binary, or `functions`, plus `symbols` in any module: `"malloc"` or `"libsystem_c.dylib`puts"`, resolved by LLDB by name, also in libraries loaded later) and continues until the process stops for another reason, exits, or `timeout` passes (then it is interrupted so the trace ends stopped). Each hit records the entry address and thread. With `returns=true` (default) each entry also reads the return address (`lr` on arm64, `[sp]` on x86-64), counts a call-site → callee edge, puts a breakpoint on the return address and pushes the call on a per-thread shadow stack; the return hit (matched by address and stack pointer, so recursion pairs correctly) records a `return` event. `action=call_graph` lists the edges (`limit`). `once=true` records entries only. Breakpoint count has no cap (up to 1 000 000; created in batches). All trace breakpoints are removed afterwards.
- **Threads.** Breakpoint traces follow every thread. When two threads reach trace breakpoints at once, LLDB reports one and silently steps the other over its site on resume; the driver records such parked hits before continuing. LLDB also steps over the breakpoint it stopped at with one instruction step and does not always report a site that step lands on, so for one-instruction blocks (a branch, or an instruction followed directly by another block start) the driver does that step itself and handles the site it reaches.
- **Reading it.** `events` pages the buffer (`kind` instruction / call / function / return / block / indirect, with static addresses and labels). `coverage` lists covered functions with `instructions_hit` / `instructions` (from See's CFG) and total hits, plus every covered address with `entries=true`. `clear` empties both.
- **Export** (`action=export`, `format`, optional `output_path`): `addresses` (one static address per line; `runtime:0x…` outside the binary), `modoff` (`module+offset` from the image base, the format Lighthouse and Cartographer import), `csv` (`runtime,static,label,hits`), `json` (the coverage summary with every entry).
- **In the app** the Trace tab runs instruction traces, the function under the cursor, every function, or every block (**Trace All Blocks**), lists per-function coverage, and exports (the file extension picks the format). Covered instructions get a green bar in the listing and green ticks along the bottom of the navigation band.

## Record and step back

`debug_record action=start` turns on recording for the session. From then on `debug_step` and `debug_continue` run through the tracer with `record=true`:

- **Per instruction** the driver saves the general-purpose registers before and after (8-byte registers plus `cpsr`/`rflags`; sub-registers such as `w0`/`eax` are skipped because they alias) and, before the instruction runs, the bytes it is about to store. Store addresses are decoded from LLDB's disassembly with the live registers:
  - arm64: `str*`/`stur*`/`stp`/`stnp`/`stlr*`/`stxr*`/`st1`–`st4`, LSE atomics (`cas*`, `swp*`, `ldadd*` …), base + immediate / register (with `lsl`/`sxtw`), pre- and post-index.
  - x86-64 (Intel syntax): any instruction whose destination is a `… ptr [base + index*scale + disp]` operand (`rip`-relative included), `push`/`call` (8 bytes below `rsp`), `stos*`/`movs*` with `rep` up to 4 KiB.
  - Anything else that may store (unknown forms, `fs:`/`gs:` segments, other architectures) marks the record `complete: false`; step back then restores its registers but maybe not its memory, and says so in the note.
- **Stepping while recording.** `instruction` records one instruction; `instruction_over` steps a call by recording the whole callee until it returns to the next instruction; `out` records until the caller's return address with the stack back at or above the current frame; `over`/`into` record until the source line changes (at the same or an outer frame for `over`; without line info they behave like `instruction_over` / `instruction`). `continue` records until a breakpoint, watchpoint, signal or exit, at most `max_steps` instructions per request (default 100 000; the process is then left stopped with a note).
- **Vector/FP registers.** For each instruction that names a vector register (`v`/`q`/`d`/`s`/`h`/`b` n on arm64, `xmm`/`ymm`/`zmm` n on x86-64) the whole 128-bit register (`v`n / `xmm`n) is saved before and after, and records list changes in `vector_registers`.
- **Other threads.** Only the stepping thread runs while recording; the others stay suspended. At the start of each recording request (one `debug_step`/`debug_continue`) the driver snapshots every other thread's general-purpose registers, and records of that request share a `group`.
- **`debug_step kind=back count=N`** undoes the newest N records in one driver call: memory is written back newest-first and each register gets the value from before the oldest undone instruction (`register write`, which also flushes LLDB's cached frames, so the stop report shows the restored pc). Vector registers are written back whole (`register write vN "{bytes}"`), and other threads get the registers from the snapshot of the oldest undone record's group. Failures are listed in `restore_errors`. The undone records are removed; stepping forward again re-executes and re-records.
- **list / get** show records (`pc`, static address and label, instruction text, changed registers before/after, memory old/new bytes) without touching the process. `capacity` (default 10 000) bounds the records; older ones are dropped and cannot be stepped back over.
- **Limits.** This is state rollback, not deterministic replay: system calls, file and network I/O, signals, shared memory written by other processes or devices, and the kernel's state are not undone, and re-executing after a step back can take a different path if the outside world changed. FP control/status (`fpcr`/`fpsr`, `mxcsr`) and the upper halves of `ymm`/`zmm` registers are not saved. Recording is as slow as instruction tracing.

## Keeping recorded data

Code: `Debugger+Archive.swift` (`DebugArchive`), `Tools+DebuggerArchive.swift`.

- `debug_trace action=save` writes everything the session recorded into one JSON archive: trace events, coverage (with static addresses), function and call-graph data, step records and the log, plus the module, UUID and slide. It goes into the linked binary's project (`name`, default `<module>-<debug id>-<time>.seetrace.json`, kept in the project's metadata) or to `output_path`.
- `debug_kill` and `debug_detach` archive automatically when the session recorded anything, into the project or else `~/Library/Application Support/See/DebugArchives`, and return the location in `archive`.
- `action=archives` lists the project's archives (`binary_id` without a session; `delete=true` removes `name`). `action=load` reads one (`name` or `path`) and returns a summary with per-function coverage computed from See's CFG. With `debug_id` it also merges coverage, events and call edges into that session, re-slid from the archived slide to the session's, so coverage from several runs accumulates. Step records and log lines are kept in the archive but not imported (they describe a process that no longer exists).

## Remote targets

Code: `Debugger+Remote.swift` (session/manager), `RemoteDriverSource.swift` (driver commands appended to the driver module), `Tools+DebuggerRemote.swift`.

- **gdb-remote** (`debug_connect`, UI target **GDB Remote**) is LLDB's `process connect --plugin gdb-remote`. It works with gdbserver, qemu-user and qemu-system (`-g`/`-s`), OpenOCD (`:3333`), SEGGER J-Link GDB Server (`:2331`), `debugserver` and `lldb-server gdbserver`. Most stubs stop the target on connect.
- **Platform** (UI target **Platform**) is `platform select` + `platform connect` (remote-linux, remote-ios, remote-macosx, remote-android, …), then attach to `pid`/`name` or launch `remote_path`. It needs `lldb-server platform` (Linux/Android) or a device debugserver reachable by LLDB.
- **Ending the session** detaches from the remote process (it keeps running) unless `kill_on_close`.
- **Symbols.** The local copy of the program (`binary_id` or `path`) becomes the LLDB target. If LLDB cannot read it (raw firmware, a blob See loaded with a base address), See connects with an empty target using the `arch` hint and notes it.
- **Slide.**
  - Hosted targets (Linux gdbserver, debugserver): the main module's header load address − See's image base, as for local sessions. When LLDB has no header load address (some ELF stubs) the slide comes from the first loaded section (`section_load_address − section_file_address`).
  - Bare-metal stubs (no dynamic loader): if LLDB did not place the main module, the driver loads it at file addresses + `slide` (default 0, no ASLR).
  - Raw images with no LLDB module: static addresses are runtime addresses − `slide`. Every frame and register value that falls in the opened image gets See's static address and label, and static breakpoints become runtime breakpoints.
- **No RSP client in Swift.** LLDB's gdb-remote plugin already covers every stub listed above, including target-description XML and the vendor quirks, so See does not implement its own protocol client. Use `arch` and `packet_timeout` for stubs that need hints.
- **Recent targets.** The Debugger window remembers the last 8 remote targets (`debugger.recentTargets` in user defaults).

## Core files

- `debug_load_core` and **File → Open Core File…** run `target create --core` (`SBTarget.LoadCore`). LLDB supports Mach-O cores, ELF cores (Linux, FreeBSD, NetBSD, OpenBSD) and Windows minidumps (`.dmp`, also Breakpad/Crashpad minidumps).
- `CoreFileInfo` checks the header first, so a file that is not a core is rejected with a clear message, and reports format, CPU, thread count, memory-region count and (ELF) pid and signal.
- A core is a stopped, read-only process: threads, registers, backtraces and memory work; continue, step, interrupt and memory writes are refused.
- With `binary_id` (or an opened binary whose UUID/path matches the main module) frames, registers and memory map onto See's static addresses through the slide, as for live sessions.
- `debug_save_core` writes a core of a stopped session (`SBProcess.SaveCore`, dirty pages by default), which is also how the round-trip test produces a Mach-O core without `kern.coredump`.

## Tests

`DebuggerProTests` (C program with a global counter, compiled with `xcrun clang -g`) covers: a logpoint and an ignore-count breakpoint on the same function (log lines, `hit_count`, the stop on the third call), turning the breakpoint into an auto-continuing one with an LLDB command and checking its output; evaluating variables, a global string, a function call and `run_code=false`, plus an error; `write` and `modify` watchpoints on the global by See name (stop reason, ids, hit counts, disable); an instruction trace of one function (range entry, `left_range`, coverage = its instructions), an unbounded trace that records the call into it, events, `modoff` and address export, and a function trace to exit; recording a few instructions plus a step out, the recorded store to the global, stepping back over all of it (pc, sp and the global restored, stop report updated) and finishing the program normally, natively on arm64 and on x86-64 under Rosetta (skipped without Rosetta).

`DebuggerTraceTests` (a C program with a switch, a recursive function, a float function and a second thread) covers: block tracing of one function (partial switch coverage, ends on return) and of the whole binary to exit (every block of the recursion, hit counts, the other thread); function tracing with returns, call edges (`call_graph`) and a symbol in libsystem; a logpoint with a condition and an ignore count reached by single steps (log lines, `hit_count`, ignore count used up); software watchpoints: `step`/modify on a global, `page`/write on a 512-byte array and `page`/read (stops, ids, warnings); the automatic archive on kill, then listing, loading, merging into a new session (re-slid coverage) and deleting it; step back restoring another thread's registers and a vector register.

`DebuggerRemoteTests` covers: header parsing of a synthetic x86_64 Linux ELF core and a synthetic minidump; loading the synthetic ELF core in LLDB (thread, registers, memory from both PT_LOAD regions, continue/write refused); a Mach-O core round trip (launch, stop in `add`, save core, reload with the binary, check the static frame); and a gdb-remote session against `debugserver` on 127.0.0.1 (break at a See name, continue, static mapping). Live tests are skipped when debugging rights, debugserver or local sockets are unavailable.

Not covered by automated tests: LLDB platform mode (needs `lldb-server platform` or a device), qemu/OpenOCD/J-Link stubs and real firmware, and real ELF cores / minidumps from other machines.

## Limitations

- **No hardware branch tracing.** macOS does not expose Intel PT, ARM CoreSight/ETE or LLDB's `process trace` to user processes, so every counted event costs a debugger stop: about 3–4 ms per breakpoint hit (block and function tracing, about 250–300 hits per second) and 2 ms per single step (instruction tracing, recording, `step` watchpoints, about 400–500 instructions per second). `once=true` block or function tracing is the near-native option when hit counts are not needed.
- **Hardware watchpoints** are limited by the CPU debug registers: 4 on Apple silicon and x86-64, each up to 8 bytes and naturally aligned (LLDB refuses more). Use `method=step` or `method=page` beyond that, at the cost described in [Watchpoints](#watchpoints). All watchpoints need a live stopped process.
- **Step back** is state rollback, not replay: it cannot undo system calls, file or network I/O, signals, memory changed by other processes or devices, or kernel state, because none of that is in the process's registers and memory. Record-and-replay of those would need kernel support (as `rr` uses on Linux) that macOS does not offer. `fpcr`/`fpsr`/`mxcsr` and `ymm`/`zmm` upper halves are not saved, and store forms the decoder does not know mark a record `complete: false`.
- **Block coverage** assumes a block that starts runs to its end (calls do not split blocks); use instruction tracing over a range when exact per-instruction coverage matters.
- **Expression evaluation** with `run_code=true` may run target code; with `run_code=false` only interpretable expressions work.

## CLI

```
see debug run ./a.out --break main --until-exit --format json
see debug run ./a.out --break 0x100000460 --arg foo --env DEBUG=1 --stop-timeout 10
see debug repl ./a.out --break main     # `help` lists the commands
see debug run ./a.out --break main --logpoint 'bump=counter={counter}' --watch counter:4:modify
see debug run ./a.out --break main --trace-functions --coverage-out cov.txt --coverage-format modoff
see debug run ./a.out --break main --trace-instructions 5000 --format json
see debug run ./a.out --break main --trace-blocks --trace-once --coverage-out cov.txt
```

REPL commands beyond stepping and inspection: `back [N]` (step back), `bi ID N` / `bc ID COND` / `ben ID` / `bdis ID` (ignore count, condition, enable, disable), `lp ADDR MESSAGE` (logpoint), `bcmd ID [--continue] CMD` (breakpoint command), `log`, `w ADDR [SIZE] [KIND]` / `wl` / `wd ID` (watchpoints), `p EXPR` (evaluate), `trace [N]` / `trace fn NAME` / `tracef` (instruction, one-function and function traces), `cov [export PATH [FORMAT]]`, `rec on|off`, `rl` (recorded steps).

`--logpoint ADDR=MESSAGE` sets logpoints before launch; `--watch ADDR[:SIZE[:KIND]]` sets watchpoints at the first stop. `--trace-functions`, `--trace-blocks` or `--trace-instructions N` traces after the first stop (`--trace-once` drops each block/function breakpoint after its first hit) and prints the per-function coverage; `--coverage-out` writes it (`--coverage-format` addresses / modoff / csv / json). Log lines and watchpoint ids are printed with each stop.

`run` prints the state, key registers and the backtrace at every stop. With `--until-exit` it continues until the process exits (up to `--max-stops`); otherwise it kills the process after the first stop. The process exit code is reported on stderr in text mode and in `final.exit_status` in JSON mode.

## Permissions and entitlements

See ships as an **unsandboxed Developer ID app with hardened runtime**. Because it debugs through Apple's `lldb`/`debugserver` (signed by Apple, carrying their own debugging entitlements), **See needs no extra entitlements of its own**:

- It does **not** need `com.apple.security.cs.debugger`. That entitlement is only for processes that call `task_for_pid` themselves.
- No App Sandbox. A sandboxed app could not spawn `xcrun lldb` or obtain task ports.
- If the app is ever sandboxed, this design stops working.

The machine must allow debugging:

- **Xcode or the Command Line Tools** must be installed (for `xcrun lldb`).
- **Developer Mode / DevToolsSecurity** must be on, or the user is prompted for authorisation on first debug. Check with `DevToolsSecurity -status`; enable with `sudo DevToolsSecurity -enable`. Users in the `_developer` group are not prompted.
- **Targets:**
  - Your own builds, and anything signed with `get-task-allow`, can be launched and attached to.
  - Hardened-runtime release apps and SIP-protected system binaries (`/bin/ls` and the like) cannot be debugged unless SIP is relaxed.
- **Agent sandboxes.** A process-level sandbox around See, such as an agent's command sandbox, can block task-port access. The launch then "exits" immediately with status -1, and See reports it as `capability_unavailable`.
