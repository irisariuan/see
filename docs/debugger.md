# LLDB debugger

See debugs live processes with **LLDB through its SB API**. The code lives in `Sources/SeeDebugger/`. It is exposed as the `debug_*` MCP tools (`Sources/SeeTools/Tools+Debugger.swift`) and as `see debug` (`Sources/see/Command+Debug.swift`).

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
| `debug_launch` | not read-only, open world | **Runs target code.** `binary_id` or `path`, plus `args`, `env`, `cwd`, `arch`, `stop_at_entry`, `disable_aslr`, `break[]`, `timeout`. |
| `debug_attach` | not read-only, open world | `pid` or `name` (`wait_for`); links by `binary_id`, UUID or path. |
| `debug_breakpoint` | mutating | `action`: set / remove / list; optional `condition` and `one_shot`. |
| `debug_continue`, `debug_step`, `debug_interrupt` | mutating | Step `kind`: into, over, out, instruction, instruction_over; also `count`. |
| `debug_state` | read-only | Without `debug_id` it lists all sessions. |
| `debug_registers` | read-only | General-purpose set, `all`, or `names` (aliases such as pc, sp, fp, lr). |
| `debug_read_memory` | read-only | At most 64 KiB, returned as hex. |
| `debug_write_memory` | **destructive** | Changes the live process only, never the file. |
| `debug_backtrace`, `debug_threads` | read-only | |
| `debug_detach` | mutating | The process keeps running; the session ends. |
| `debug_kill` | destructive | Kills the process and releases the id. |

Every result that carries target-derived data (memory, symbol names, captured output) is marked `untrusted_content`.

## CLI

```
see debug run ./a.out --break main --until-exit --format json
see debug run ./a.out --break 0x100000460 --arg foo --env DEBUG=1 --stop-timeout 10
see debug repl ./a.out --break main     # c, s, n, si, ni, finish, b, bl, bd, regs, x, bt, threads, state, kill, q
```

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
