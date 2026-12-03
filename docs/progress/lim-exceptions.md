# lim-exceptions: progress

Complete. Every item in the `docs/exceptions.md` Limitations section has been handled. The
rewritten Limitations section lists only what remains, each with its reason. Tests:
`ExceptionTests` (13), all passing.

Known flake, not caused by this branch: `NativeAnalysisTests.nativeMatchesSleigh(/usr/lib/dyld)`
(`engineCount <= 2`). It also fails on the base commit 3c9d803 when the machine is under load.
