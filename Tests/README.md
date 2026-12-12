# QSMS | Native qualification runner

[Repository overview](../README.md) · [Assurance index](../Assurance/README.md) · [Recorded campaigns](../Assurance/Components/Protocol/README.md)

This directory contains the test runner for the **source-matched Linux native protocol implementation**. The original C harnesses and raw logs are catalogued in `Assurance/Components/Protocol/`. Tests use separately named test functions, sequential direct calls and distinct PASS/FAIL diagnostics; test counts reflect executed groups, not source-file counts.

## Reproduction with the matched QSC source

From the repository root, with a flat QSC source directory matching the archived `QSC(8).zip` dependency:

```bash
bash Tests/build-qsc-linux.sh <QSC_SOURCE_DIR> build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include <QSC_SOURCE_DIR> \
  --qsc-library build/qsc/libqsc8.a --out build/native-assurance \
  --profiles representative
```

The exact QSC translation-unit inventory is [qsc-source-list.txt](qsc-source-list.txt). The GitHub native-assurance workflow may pin a **different** dependency commit; such CI results must be identified separately and must not be relabeled as QSC(8) historical qualification.

## What the runner records

| File or output | Meaning |
|---|---|
| `results.json` | Test-group result, target/source correspondence and exit status |
| `*-build.log` | Compiler invocation, flags, link diagnostics and build result |
| `*-runtime.log` | Actual test output and independent PASS/FAIL diagnostics |
| [Assurance catalogue](../Assurance/README.md) | Published engineering evidence, SHA-256 checksums and open release gates |

On Linux, optional `--sanitizers` instruments the protocol/test executable, **not** all of the QSC static library. All-profile private runs exercise the FrodoKEM/HQC matrix and can be expensive. A successful compilation, a stale log, or `ctest` with zero registered tests does not establish a pass. Retain failures/timeouts and reproduce them on the same source before drawing conclusions.

## Qualification boundaries

Recorded local scope: Linux x86-64 scalar, local/loopback peers, matched test credentials and bounded resources. Windows/MSVC, other CPU backends, cross-host deployments, full QSC instrumentation, ThreadSanitizer, formally verified synchronized wire semantics, and final commercial SDK consumers remain independent acceptance tasks. The authoritative executed counts and profiles are in the [Assurance index](../Assurance/README.md).
