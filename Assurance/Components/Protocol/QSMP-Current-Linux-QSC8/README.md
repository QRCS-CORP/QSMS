# QSMP current-source Linux qualification — QSMS

This file records **new local executions** against the staged source tree and the
uploaded `QSC(8).zip` dependency. These results are separate from historical
04B/04C/04D campaigns and are not assertions about an uncommitted GitHub branch.

**Actual completed functional groups:** GCC **12**;
GCC ASan/UBSan/LSan on protocol/fixtures **12**;
representative Clang linked runs **12**. These are separate
compiler/configuration executions, not additional protocol properties.
The QSC static library is uninstrumented in all sanitizer cases.

The [source manifest](source-manifest.json) hashes each protocol C/header file.
The [execution register](Results/results.json) links the individual C harness
run logs under [`Results/Logs/`](Results/Logs/).

**Provenance warning:** Some slow private executions were interrupted, then
successfully rerun as standalone bounded cases. Their incomplete first attempts
are retained in local engineering records but are *not* counted as passing runs.
When an original harness reports PASS without a retained whole-run exit receipt,
`runner_exit_verified` is false in the execution register; do not promote
that record to publication acceptance without reproducing it in GitHub Actions.

GitHub action results, Windows/MSVC, ARM/macOS, complete QSC sanitizer,
coverage/fuzzing and the formal wire protocol analysis remain open.
