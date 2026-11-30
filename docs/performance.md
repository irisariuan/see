# Performance

## UI concurrency

The app's main thread runs only UI code. It never runs engine work, file I/O or SQLite, and
it never waits on an engine lock or an engine-pool semaphore. Code: `Sources/SeeUI/Concurrency`.

### Rules

- **Engine calls go through `EngineAsync`** (`Concurrency/EngineAsync.swift`). Each wrapper runs
  the synchronous engine call on the global concurrent executor with `Background.run`, which is
  `@concurrent` and records an `os_signpost` interval (subsystem `dev.see.app`, category
  `UIBackground`). It is a structured call, so cancelling the caller reaches the work. Do not
  use `Task.detached`, which loses cancellation. When the engine gets native async entry points,
  only `EngineAsync` changes. The places to swap are marked `TODO(engine-async)`.
- **A view model owns its jobs.** `LatestTask` holds one job. Starting a new job cancels the
  one in flight, and a job checks `isCurrent()` before it publishes, so a stale result is never
  shown. Examples: navigating cancels the decompilation, and each keystroke cancels the previous
  filter. A SwiftUI view without a model uses `.task(id:)` or a `@State` `LatestTask`.
- **Search fields are debounced.** Typing in the navigator debounces for 120 ms, Go To for
  40 ms, Swift types for 150 ms and the patch preview for 120 ms. Changing tab or opening a list
  is not debounced.
- **Large lists are filtered off the main actor.** `NavigatorModel` builds the symbol and string
  lists once per revision in the background, including the per-string xref counts.
  `IncrementalFilter` filters in chunks, checks for cancellation between chunks and publishes
  partial rows about every 60 ms. The view shows the rows it has while the filter runs.
- **Edits go through the document's `EditQueue`**, a FIFO background queue. Rename, comment,
  bookmark, local rename, constant format, patch, type edits, undo and redo all use it. The
  order is the user's order, so the program's undo stack, which agents share, sees the same
  sequence as before. Observers run on the queue: persistence, decompiler invalidation and the
  re-analysis of patched functions, which borrows an analysis engine. A toggle decides its new
  state on the queue, so two quick toggles cancel out.
- **The M6 paths follow the same rules.** `startM6` builds the metadata index and looks up
  debug info in one latest-wins job. Load Symbols validates the dSYM in a job, and a new choice
  supersedes the old one. The inspector and navigator sections compute in `.task(id:)` with
  `Background.run`. PDB naming, Apply Debug Info, Retype and Import C Header are edits, so they
  run on the `EditQueue`. Import C Header reads the file off the main actor first.
- **Saves are coalesced on a background writer.** An edit only marks addresses dirty in
  `ProjectStore`. One writer queue writes everything that is dirty in a single transaction.
  Type-archive snapshots are written latest-wins. `flush()` waits for the writer. Closing a
  document drains its edit queue and flushes off the main actor. At quit,
  `AppModel.prepareForTermination()` drains and flushes synchronously.
- **Menus and validation use data that is already in memory.** Examples: the decoded
  instruction cache, the last decompilation, the in-memory annotation maps and `TypeArchive`
  lookups. A context menu never decompiles or resolves a name. Name resolution
  (`Program.resolve`) can rebuild the name index under the program lock after a rename, so Go
  To, ⌘-click, the emulator start field and the agent cursor resolve with
  `EngineAsync.resolve`.

### Hang detector (Debug builds)

`HangDetector` (`Concurrency/MainThreadWatchdog.swift`) starts with the app in Debug builds. A
watchdog thread pings the main queue every 5 ms. If the main thread does not answer within
50 ms, the detector samples the main thread's stack with SIGUSR2 and `backtrace`. When the main
thread answers, it logs the stall with its duration and stack to the `dev.see.app` / `Hang`
log. Use `log stream --predicate 'category == "Hang"'` to watch it. Set `SEE_HANG_DETECTOR=0`
to turn it off and `SEE_HANG_MS` to change the threshold. In Release builds it is compiled out.
The stack sample interrupts the main thread. `SA_RESTART` restarts most system calls, but not
`sleep`.

### Measured costs that used to run on the main thread

Times are from an M-series Mac, as one main-thread call each:

| Operation | Calculator | Mail |
|---|---|---|
| Symbols tab: `allSymbols()` + filter, on every render | 9 + 8 ms | 64 + 44 ms |
| `resolve` after a rename (rebuilds the name index under the program lock) | 8 ms | 61 ms |
| Hex byte classes | 39 ms | 223 ms |
| Typing one hex byte (`patch` → re-analysis, waits on the engine semaphore) | 111 ms | 267 ms |
| Editor self-test decompiles | 123 ms | 428 ms |

Persistence also ran on the main thread: each edit made 5 or more autocommit SQLite statements
and copied every user name once per edited address.

`Tests/SeeTests/UIResponsivenessTests.swift` drives the view models against Calculator and
TextEdit. It checks that every main-actor call returns within 50 ms, that superseded jobs are
cancelled (latest wins), that edits keep their order and undo, and that the hang detector
reports a blocked main thread.
