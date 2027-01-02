# QSMS Linux results with the QSC(8) archive

This entry describes the December 2026 [source snapshot](source-manifest.json). QSMP Simplex uses a client that authenticates its server. Each compiler configuration ran the legacy and synchronized suites. The latter exercised traffic across key changes.

| Linux build | Completed functional groups |
|---|---:|
| GCC | 12 |
| GCC with address, undefined behavior and leak checks | 12 |
| Clang | 12 |

The register includes exit verification for each execution. The sanitizer build instrumented the protocol and test fixtures for address errors, undefined behavior and leaks. The separately linked QSC library was outside that instrumentation.

The [execution register](Results/results.json) links the [individual logs](Results/Logs/). The rows count executions of overlapping behaviors. They cannot be added to estimate the number of protocol properties covered. Use the [assessment](../../../README.md) for the later pinned QSC revision and qualification decision.
