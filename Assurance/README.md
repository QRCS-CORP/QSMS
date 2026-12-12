# QSMS Assurance

This is the temporary, auditable engineering-assurance catalogue for **QSMS** (public protocol proof of concept). It is not a FIPS validation, formal protocol security proof, release authorization or certification.

## Navigation

- [Machine-readable evidence index](index.json)
- [Claims and provenance](claims.json)
- [Applicability and open gates](applicability.json)
- [Dependency boundaries](dependency-map.json)
- [File integrity register](SHA256SUMS)
- [Protocol implementation and test campaigns](Components/Protocol/README.md)

## Evidence boundaries

The retained files are **original source and log excerpts from actual prior QSMP development campaigns**, not new executions on GitHub. Entries identify their original source archives and the exact scope of each historical run. Rebuild and rerun against an immutable GitHub commit before publishing current-commit acceptance claims.

**No QSTP qualification tests are counted as QSMP evidence.** QSTP may be linked separately as dependency or process precedent only.

## New current-source local qualification

[**QSMP current-source Linux execution evidence**](Components/Protocol/QSMP-Current-Linux-QSC8/README.md) records newly executed tests, original output, exact staged source and QSC identities and unclosed release gates. GCC: **12** named groups; protocol-instrumented sanitizer: **12**; representative Clang: **12**. The counts refer to distinct execution configurations, not new security claims.

## Current status

- [QSMP-04B-Restoration](Components/Protocol/QSMP-04B-Restoration/README.md): 11/11 synchronized tests, 11/11 ASan+UBSan+LSan; legacy 1/1 — executed_linux_scope.
- [QSMP-04D-Public-Baseline](Components/Protocol/QSMP-04D-Public-Baseline/README.md): 2/2 targeted Simplex baseline groups — executed_linux_scope.

## Interpretation and qualification gaps

Results are counted in their original units (test groups, configurations or compiler syntax checks). They must not be summed as independent cryptographic claims. Historical source and dependency hashes are in the archived manifests. In particular, ASan/UBSan/LSan instrumentation on the protocol and fixtures does not imply instrumentation of the linked QSC library. Windows/MSVC, ARM/macOS, alternate hardware ISA, full concurrency, runtime API/ABI, formal protocol model and publication acceptance remain open unless individually identified as executed.

## Reproduction

Use the `Runners/` and `Harness/` files inside each campaign; reconstruct their indicated workspaces with the **exact archived sources and `QSC(8).zip`**. The provided runner scripts originally operated on an isolated flat `QSMS/` or `QSMD/` tree beside `QSC/`. A GitHub CI runner must explicitly create that workspace before using these scripts. Do not treat `ctest` with no discovered tests as qualification.

## Governance

Preserve original logs and manifests, record SHA-256 and verified GitHub commit identities, and upgrade the catalogue incrementally. Only reviewed and source-matched results may be promoted from provisional staging to release assurance. The project repository's license governs public research use; private commercial license terms must be separately authorized and must not be replaced with QRCS-PREL by assumption.
