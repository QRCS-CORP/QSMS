# QSMS native protocol qualification

The original source-matched C harnesses and historical logs are indexed under
[`Assurance/Components/Protocol/`](../Assurance/Components/Protocol/README.md).
This directory contains the active **Linux/GCC** runner for those harnesses.
The C harnesses retain their named direct test calls and individual PASS/FAIL outputs.

## Run locally

From this repository root, with the verified `QSC(8)` flat source directory
available at `<QSC_SOURCE_DIR>`:

```bash
bash Tests/build-qsc-linux.sh <QSC_SOURCE_DIR> build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include <QSC_SOURCE_DIR> \
  --qsc-library build/qsc/libqsc8.a --out build/native-assurance \
  --profiles representative
```

The QSC source inventory used for the static library is pinned in
[`qsc-source-list.txt`](qsc-source-list.txt). The GitHub workflow separately
pins the Git dependency revision. If the checked-out QSC revision differs from
`QSC(8).zip`, its results are a **new, separately identified dependency profile**,
not a retroactive rerun of the archived QSC(8) execution.

`results.json`, `*-build.log`, and `*-runtime.log` identify the executed
compilation commands, configurations, exit codes and actual test group totals.
**A successful compile or a zero-test CTest run is not qualification.**

## Scope

Linux x86-64 scalar tests; local/loopback traffic only. The QSC static library
is not sanitizer-instrumented by default. Windows/MSVC, macOS/ARM, ABI wrapper
and formal-protocol security evidence require independent runs.
The `--sanitizers` switch instruments the protocol and test executable only.
The public protocol is distributed for proof-of-concept evaluation under its own repository license.
