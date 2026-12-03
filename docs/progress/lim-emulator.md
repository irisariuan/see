# lim-emulator: progress (paused)

Branch: `claude/lim-emulator-ed0193`. Task: close the Limitations items in `docs/emulator.md`.
Do not merge into main yourself: the coordinating session does the merge.

## Done (committed and tested)
- 5c1e36e: Self-overwriting instructions. The decode is pinned while an instruction loops on itself (x86 `rep`), and `self_overwrites` is reported. Also added the sub-register diff (`include_subregisters`), word-addressed spaces (AVR code wordsize 2; LOAD/STORE and computed targets scaled), and separate memory spaces (the Harvard stack space gets base 0x800000; override with `Options.spaceBases`).
- 45eae1e: SoftFloat (`Sources/SeeEmulator/SoftFloat.swift`) gives exact x87 80-bit, IEEE quad and half arithmetic.
- Tests: `Tests/SeeTests/EmulatorLimitsTests.swift`. All 6 pass.
- Shared file touched: `Sources/SeeSleigh/CallingConvention.swift`. The change is additive: a new `stackSpace` field.

## Half-done (WIP commit: builds, NOT tested)
The OS model is in `EmulatorProcess.swift`, `EmulatorProcessCalls.swift` and `EmulatorWindows.swift`, with hooks in `Emulator.swift`, `EmulatorOS.swift` and `EmulatorTypes.swift`:
- VFS. `Options.files` holds in-memory files. Host files are read only when the caller opts in with `hostFiles` or `hostRoot`. `Options.stdin` supplies standard input. Models: POSIX `open`/`read`/`write`/`lseek`, stdio, and the matching syscalls.
- Cooperative threads: `pthread_*`, `thrd_*`. TLS keys. A thread pointer (fs/gs/tpidr_el0) with a Linux TCB.
- `dlopen`/`dlsym`. `setjmp`/`longjmp`. Signals (`signal`, `sigaction`, `raise`, `kill`) with ucontext, plus fault→signal delivery.
- Windows TEB/PEB with LDR lists. Synthetic DLLs that have real export directories. `GetModuleHandle`, `LoadLibrary`, `GetProcAddress`. File, thread, Tls/Fls and VEH APIs. `RaiseException`. Dispatch order: VEH, then the x86 fs:[0] SEH chain or the x64 scope table, then `SetUnhandledExceptionFilter`.
- New StopReasons: `exception`, `signal`, `deadlock`. New result fields: `files`, `threads`, `exceptions`, `loadedModules`.

## Next steps (in order)
1. Write OS model tests in `EmulatorLimitsTests`. Use `p.apply(.rename(addr,"fopen"))` with modelLibrary, as `EmulatorUnpackTests` does. Cover:
   - VFS fopen/fgets with `files`; the host opt-in is honored, and nothing is read from the host without it.
   - `pthread_create`/`join`.
   - fs:[0] is non-zero.
   - `raise` with a handler; a SIGSEGV handler that edits ucontext RIP (+0xA8).
   - A PE64 built with `PETests.makePE` (sections RWX 0xE0000020): the PEB walk (gs:[0x60] → +0x18 → +0x20 → flink ×2 → +0x20 = the kernel32 base, which starts with "MZ"); `LoadLibraryA` + `GetProcAddress("VirtualAlloc")`; VEH that fixes Rip.
   - A PE32 fs:[0] SEH chain.
   - Optional: an x64 scope table, using the fixture in `ExceptionTests.pe64()`.

   Then run the EmulatorTests, EmulatorABITests, EmulatorUnpackTests and EmulatorLimitsTests suites. Check that `linuxSyscalls` still passes after the VFS read change.
2. `createThread` must call `fillTEB` on PE runs. At present a new thread does not get a TEB.
3. In `Tools+Emulator.swift`, add the parameters `files`, `host_files`, `host_root`, `stdin`, `windows_environment` and `dispatch_exceptions`. `osJSON` must output `files`, `threads`, `exceptions` and `loaded_modules`.
4. `emulate_dump`: for written BSS and other ranges that are not backed by the file, add memory-map blocks instead of `not_patched`.
5. `emulate_decrypt_strings`: add full caller emulation, with calls stepped or modelled instead of skipAll. Add a forced-branch path to the site. Add a fallback that emulates the callers of the containing function. Choose the attempt that gives printable text.
6. Update `docs/emulator.md` (the Model, OS model and Limitations sections). Only justified items stay: no memory rollback on a fault, x64 SEH only in the faulting function, no printf formatting, no NT syscalls.
7. Run `cd App && xcodegen`, commit, and write the hand-over note in the shared notes folder.
