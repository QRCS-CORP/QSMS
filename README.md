# QSMP Simplex — QSMS

**QSMS** is the public, QRCS-PREL licensed, proof-of-concept implementation of the
Quantum Secure Messaging Protocol **Simplex** profile. This repository supports cryptographic
research, interoperability exploration and independent review. It is **not** the commercial SDK
and it does not grant production-use rights. See [License.txt](License.txt) for governing terms.

[![Native assurance](https://github.com/QRCS-CORP/QSMS/actions/workflows/native-assurance.yml/badge.svg)](https://github.com/QRCS-CORP/QSMS/actions/workflows/native-assurance.yml)

## Protocol overview

- Authentication: **server authentication**, with verification keys distributed and pinned out of band.
- Handshake: compiled-in post-quantum KEM/signature combinations, authenticated transcripts,
  credential binding and key confirmation. No runtime cipher-suite negotiation is provided.
- Traffic: authenticated RCS transport with sequence and freshness checks.
- Key updates: retained symmetric ratcheting.
  The synchronized native-owner mode is opt-in using `QSMS_RATCHET_SYNC_INTEGRATION`. It uses authenticated control
  records, peer confirmation, one I/O owner per connection and fail-closed transaction handling.
- Simplex uses its existing cSHAKE-256 derivation; Duplex uses its existing cSHAKE-512 derivation.
  Private Frodo/HQC profile selectors are **not present** in this public distribution.

The synchronized wire configuration is **provisional**. It is not wire-compatible with legacy
sessions; revised and legacy peers must reject mismatched configuration identifiers.
Review the exact source configuration in [`Source/QSMS/`](Source/QSMS/).
Some historical APIs and examples use a different, legacy connection ownership contract.

## Contents

| Path | Description |
|---|---|
| [`Source/QSMS/`](Source/QSMS/) | C protocol library and public headers |
| [`Source/`](Source/) | Original Visual Studio solution and Client and Server demonstration projects |
| [`Tests/`](Tests/) | Native Linux runner, QSC source inventory and reproduction instructions |
| [`Assurance/`](Assurance/) | Protocol qualification, original logs, test IDs, limitations and SHA-256 provenance |
| [`docs/`](docs/) | Generated historical API documentation and protocol literature |

## Build

The source requires the QRCS [QSC](https://github.com/QRCS-CORP/QSC) cryptographic library.
Visual Studio/CMake configuration is retained from the existing project. The CMake project uses
C11 and currently resolves its QSC dependency from the moving `master` branch; this must be
pinned at the final publication gate. Align the compiler's platform/ISA selection across QSC,
QSMS, and the example applications. Build without synchronized-owner mode unless explicitly
selecting the revised wire profile and its compatible client/server entry points.

For the source-matched Linux tests, see [Tests/README.md](Tests/README.md). The
`native-assurance.yml` GitHub workflow pins a specific QSC commit and retains test logs; it
is separate from the historical `build.yml` compilation job.

## Evidence and test scope

[**Assurance catalogue**](Assurance/README.md) includes newly rerun GCC and representative
Clang configurations and the earlier campaigns. Using uploaded `QSC(8).zip`, the latest
staged source produced **12 functional groups (1 legacy and 11 synchronized); also 12 with protocol ASan/UBSan/LSan**. The QSC library itself was **not** instrumented in
these sanitizer runs. A local test result is not a GitHub Actions acceptance result.

Windows/MSVC, ARM/macOS, TSan of all shared dependencies, full fuzz/coverage and formal
protocol analysis of the revised synchronization remain separately gated. No security proof
or FIPS validation is inferred from protocol regression tests.

## Historical publications and licensing

The original QSMP summary, specification and formal-analysis PDFs are in
[`docs/pdf/`](docs/pdf/). They describe historical revisions and require reconciliation
against the current synchronized ratchet wire format before making revision-wide security
claims. The private enterprise SDK development effort is maintained separately as
[QSDSE](https://github.com/QRCS-CORP/QSDSE).

All code and document rights remain with QRCS. Commercial deployment requires a separate
written license, not QRCS-PREL.
