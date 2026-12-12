# QSMS: QSMP-06 native CI qualification

This is **implementation test evidence**, not a formal proof, third-party certification or production/commercial release approval.

| Tested scope | Outcome | Raw CI source |
|---|---|---|
| Windows Server 2022, MSVC x64 scalar, native in-memory tests | **PASS**: 16/16 CTest executions (12 distinct Frodo/HQC profiles and repeated legacy baseline) | [GitHub Windows run](https://github.com/QRCS-CORP/QSMS/actions/runs/49020602529) |
| Ubuntu 24.04 GCC x86-64 scalar, representative native test groups | **PASS**: 17/17 groups, zero failure/incomplete | [GitHub Linux run](https://github.com/QRCS-CORP/QSMS/actions/runs/49020602519) |
| QSMS/QSMSE shared Source/QSMS and Tests bytes | **PASS**: 30 common paths, zero differences | [Machine-readable receipt](Results/ci-receipts.json) |

[Windows job summaries](Results/windows-msvc-x64.log) | [Linux fixture result lines](Results/linux-gcc-x64.log) | [Machine-readable immutable CI references](Results/ci-receipts.json)

**Pinned QSC dependency:** `1a84e4d21b39bca680b08a7ce67c4ed185c7426b`. The Windows test suite covers KEX, credential serialization and rejected invalid synchronized-owner calls. It does **not** run live Windows sockets, concurrent sessions, rekey under traffic, failure recovery or responder-origin ratcheting. QSC was not comprehensively sanitizer instrumented by this campaign. GitHub Actions retains full logs/artifacts according to its configured retention policy.
