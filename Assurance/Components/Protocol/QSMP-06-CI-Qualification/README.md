# QSMS historical native CI qualification

The [recorded revision](https://github.com/QRCS-CORP/QSMS/commit/60a21a3243e085498dbb945dd65ce83adbb5dab4) used [QSC 1a84e4d21b39](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b). Windows exercised the in-memory interface. Linux exercised representative scalar groups.

| Tested scope | Outcome | Raw CI source |
|---|---|---|
| Windows Server 2022, MSVC x64 scalar, native in-memory tests | **Pass** · 16/16 CTest executions (12 distinct Frodo/HQC profiles and repeated legacy baseline) | [GitHub Windows run](https://github.com/QRCS-CORP/QSMS/actions/runs/49020602529) |
| Ubuntu 24.04 GCC x86-64 scalar, representative native test groups | **Pass** · 17/17 groups, zero failure/incomplete | [GitHub Linux run](https://github.com/QRCS-CORP/QSMS/actions/runs/49020602519) |
| QSMS/QSMSE shared Source/QSMS and Tests bytes | **Pass** · 30 common paths, zero differences | [Machine-readable receipt](Results/ci-receipts.json) |

[Windows job summaries](Results/windows-msvc-x64.log) | [Linux fixture result lines](Results/linux-gcc-x64.log) | [Machine-readable immutable CI references](Results/ci-receipts.json)
