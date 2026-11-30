# Diagnostics (local telemetry)

The See app records its own performance, warnings and crash reports so slow paths and crashes can be found
and fixed. Everything is stored on the Mac in `~/Library/Application Support/See/Diagnostics` and never
leaves it. Nothing is uploaded.

**Settings → Diagnostics** turns recording on or off (on by default; takes effect at next launch), shows
counts and recent records, and has **Show in Finder**, **Export…** (copies the folder) and **Delete All…**.

Only the app records. The `see` CLI, the MCP server and the tests never write diagnostics unless code calls
`Telemetry.configure(directory:)`.

## What is never recorded

Nothing from the binaries being analysed: no file names or paths, symbols, strings, addresses, types,
comments, pseudocode or bytes. No user or device identifiers. Free text that See did not write itself
(framework warnings, crash-report strings) goes through `TelemetrySanitizer`:

- paths outside the system (`/System/`, `/usr/lib/`, …) and See's own bundle become `<path>`;
- hexadecimal numbers of 4+ digits become `<addr>` (kept in crash reports, where they are exception codes and
  See's own memory addresses);
- quoted text becomes `<text>`, UUIDs become `<uuid>`, and lines are cut at 300 characters.

## What is recorded

`events.jsonl` holds one JSON record per line (rotated at 2 MB, one older file kept):

| kind | When | Contents |
|---|---|---|
| `launch` | app start | launch time (process start → `applicationDidFinishLaunching`), app version and build, macOS version, hardware model, core count, memory size, Debug/Release |
| `analysis` | auto-analysis finishes | wall and CPU time, parallelism, per-stage wall time; binary format, architecture and a size class (`<1k`, `1k-10k`, `10k-100k`, `>=100k` functions) |
| `hang` | main thread blocked ≥ 250 ms | duration; the first stack frame in See's code (Debug: every hang; Release: hangs over 1 s) |
| `warning` | first occurrence per run of each distinct warning | a fixed kind and a redacted detail: `framework` (stderr lines from AppKit, SwiftUI and other frameworks that read as warnings or errors), `alert` (the title of an error alert, e.g. "Could Not Load PDB"), `decompile_failed` (the error code, e.g. `engine_error`) |
| `crash` | a crash report is imported | exception type, signal, termination, `fatalError` file:line, first crashed frame in See's code |
| `diagnostic`, `metrics` | MetricKit delivers a payload | hang, CPU-exception and disk-write diagnostics; daily metrics |
| `session` | app quits | decompile latency (count, p50, p90, p99, max), main-thread busy periods, counts of warnings and activity-log errors, CPU seconds, peak and current memory |

Crash reports and MetricKit payloads are stored whole, sanitized, in `crashes/` and `diagnostics/`.

## Sources

- **Main-thread hangs**: `HangDetector` pings the main queue from a watchdog thread. Debug builds poll every
  5 ms, report from 50 ms and sample the main thread's stack (SIGUSR2 + `backtrace`). Release builds poll every
  50 ms, report from 250 ms, sample the stack only for hangs over 1 s, and run only while recording is on. `SEE_HANG_DETECTOR=0`
  disables it; `SEE_HANG_MS` changes the threshold.
- **Framework warnings**: stderr is passed through a pipe. Every byte still reaches the original stderr; lines
  containing warning, error, fail, unable, deprecated, assert, invalid or violation are recorded once per run
  (repeats are counted in the session record).
- **Crashes**:
  - At launch, new `See-*.ips` reports in `~/Library/Logs/DiagnosticReports` (and `Retired/`) from the last
    30 days are imported, if their bundle ID is `dev.see.app`. Removed before storing: app-specific crash
    info (only `File.swift:line: Fatal error` locations are kept, because the message can quote target
    content), memory-region descriptions (they can name mapped files), the crash-reporter key, device and
    session identifiers, and the incident ID. A list of imported file names keeps reports from being
    imported twice, also after **Delete All**.
  - MetricKit (`MXMetricManager`) diagnostic payloads: crash, hang, CPU-exception and disk-write diagnostics.
    Objective-C exception messages and their arguments, and virtual-memory region info, are removed.
- **Performance**: launch time, the engine's `AnalysisProfile` per document, decompile latency per function
  shown in a pane, `getrusage`/`proc_pid_rusage` at quit, and MetricKit's daily metrics.

## Code

`Sources/SeeTelemetry` (no dependencies on the rest of See):

- `Telemetry.swift`: the API (`record`, `measure`, `count`, `warning`, `hang`, `startForApp`, `endSession`,
  `summary`, `recentRecords`, `export`, `deleteAll`) and the file store.
- `Sanitizer.swift`: `TelemetrySanitizer`.
- `CrashReports.swift`: `.ips` import and the MetricKit subscriber.
- `StderrWarnings.swift`: the stderr tee.

The app calls `AppDiagnostics.start()` at launch and `AppDiagnostics.end()` at quit
(`Sources/SeeUI/DiagnosticsSettings.swift`). Tests: `Tests/SeeTests/TelemetryTests.swift`.
