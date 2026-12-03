# lim-debugger progress (branch claude/lim-debugger-f20200)


## Done (code + tests)
- **Block tracing** `debug_trace mode=blocks` (TraceDriverSource.swift `cmd_trace_blocks`, Swift
  `blockPlan`): breakpoints on CFG block starts, indirect jumps (`br`/`jmp` reg) single-stepped once,
  unknown targets become dynamic blocks; function range ends on return (`left_range`); `once`
  disables each bp after its first hit. Trace bp loop now uses synchronous Continue + timer interrupt
  (fixes racy timeout). CLI `--trace-blocks`, `--trace-once`; UI button "Trace All Blocks".
  Measured on a 20k-iteration loop: counted hits ~270/s (LLDB's bp step-over per hit, ~3.7 ms);
  `once` covers the whole program in ~3 s total; instruction stepping ~450 insns/s.
- **Function tracing**: return-address bps + per-thread shadow stack → `return` events, call edges
  (`debug_trace action=call_graph`), `symbols` ("name" / "module`name") in any module, no 10k cap
  (batched creation, `setup_seconds`), `once`.
- **Logpoints / stop bps during single steps** honour condition, ignore count, hit count
  (`_emu_fire`; emulated sites are disabled while stepping to avoid LLDB re-reporting them).
- **Software watchpoints** `method=step` (single-step compare + store decoding) and `method=page`
  (mprotect + EXC_BAD_ACCESS handling, read/write/modify), up to 1 MiB, with `warning` text.
- **Persistence**: `DebugArchive` (Debugger+Archive.swift); `debug_trace action=save/load/archives`;
  debug_kill/detach auto-archive into the binary's project (ProjectStore meta keys
  `debug_archive/<name>`) or ~/Library/Application Support/See/DebugArchives.
- **Step back** restores other threads' registers (per-request snapshots, `threads` on records).
- Hardening: internal (negative) breakpoint ids in stop data ignored.

- **Step back** also restores vector registers (v0–v31 / xmm0–15 named by an instruction,
  restored with `register write vN "{bytes}"`; SBValue.SetData reported success without writing).
- Block/function traces record hits of threads parked on a trace site when another thread's hit
  stopped the process, and step one-instruction blocks themselves (LLDB's step-over can land on
  the next site without reporting it). Both made blockTracing flaky; 6 full runs now pass.
- `docs/debugger.md` updated: tool table, Tracing, Watchpoints, Record, new "Keeping recorded data",
  Tests, Limitations (rewritten), CLI.

## Status
Complete. 23 debugger tests pass. Remaining Limitations are hardware/OS-bound (see docs).
