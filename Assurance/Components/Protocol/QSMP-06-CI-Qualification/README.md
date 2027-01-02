# QSMS historical native CI qualification

QSMP Simplex uses a client that authenticates its server. This earlier comparison asked whether the same protocol code worked in two environments. Windows checked key exchange, credential encoding and invalid input in memory. The four batches each included the legacy build, so 16 successful executions represent 13 configurations.

Linux passed one legacy group, eleven synchronized groups and five profile 1 groups. The Linux network cases apply to the recorded host. The file comparison describes the revisions in the [receipt](Results/ci-receipts.json). See the [assessment](../../../README.md) for the integrated implementation.

The [recorded revision](https://github.com/QRCS-CORP/QSMS/commit/60a21a3243e085498dbb945dd65ce83adbb5dab4) used [QSC 1a84e4d21b39](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b). Windows exercised the in-memory interface. Linux exercised representative scalar groups.

| Tested scope | Outcome | Raw CI source |
|---|---|---|
| Windows Server 2022, MSVC x64 scalar, native in-memory tests | **Pass** · 16/16 CTest executions (12 distinct Frodo/HQC profiles and repeated legacy baseline) | [GitHub Windows run](https://github.com/QRCS-CORP/QSMS/actions/runs/49020602529) |
| Ubuntu 24.04 GCC x86-64 scalar, representative native test groups | **Pass** · 17/17 groups, zero failure/incomplete | [GitHub Linux run](https://github.com/QRCS-CORP/QSMS/actions/runs/49020602519) |
| QSMS/QSMSE shared Source/QSMS and Tests bytes | **Pass** · 30 common paths, zero differences | [Machine-readable receipt](Results/ci-receipts.json) |

[Windows job summaries](Results/windows-msvc-x64.log) | [Linux fixture result lines](Results/linux-gcc-x64.log) | [Machine-readable immutable CI references](Results/ci-receipts.json)
