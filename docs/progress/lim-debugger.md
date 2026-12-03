# lim-debugger progress (branch claude/lim-debugger-f20200)

Build: `swift build` passes. Debugger tests (DebuggerTests, DebuggerProTests, DebuggerRemoteTests,
new DebuggerTraceTests): 22 tests pass (run twice) before the last two edits (sync bp-trace loop,
--trace-once CLI flag); those built and were checked by hand with `see debug run`, but the test
suite was not re-run after them.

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

## Not done / next steps
1. Re-run: `swift test --filter "DebuggerTraceTests|DebuggerProTests|DebuggerTests|DebuggerRemoteTests"`
   (outside the sandbox).
2. Update `docs/debugger.md`: tool table (debug_trace actions/modes, debug_watchpoint `method`,
   kill/detach `archive`), Tracing section (blocks, returns/call graph, symbols, once, speed numbers
   above, block coverage assumes a block that starts runs to its end — calls do not split blocks),
   Watchpoints (software methods + caveats: page method faults on every access to the page,
   syscalls touching it get EFAULT), Record (other threads frozen while recording, snapshot/restore),
   persistence section, Tests section (DebuggerTraceTests), CLI flags.
3. Rewrite Limitations to keep only: CPU watchpoint count/size (hardware, LLDB refuses more → use
   software methods); no hardware branch tracing on macOS (no Intel PT/CoreSight for user processes),
   so counted tracing costs one stop per block/instruction; step back cannot undo I/O, syscalls or
   other processes (inherent: state rollback, not replay); vector/FP registers still not recorded
   (not done — could be added by recording FP regs when operands mention them).
4. Commit, report to coordinator. Do not merge.
