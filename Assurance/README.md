# QSMS Assurance | Implementation and design evidence

**[Repository overview](../README.md)** · **[Test runner](../Tests/README.md)** · **[Evidence index](index.json)** · **[Qualification gates](applicability.json)**

This root-level catalogue documents the reproducible **engineering evidence** for the QSMS public proof of concept. It separates *implementation correctness evidence* (executed test records, failure handling, runtime tooling) from *design assurance* (protocol specification, transcript/ratchet correctness arguments and formal models). A source-matched test result is evidence for its measured implementation, **not a substitute for a security proof, FIPS validation or release authorization**.

## Current source-matched Linux campaign

| Measurement | Executed scope | Status |
|---|---|---|
| QSMS native tests | 12 completed GCC groups | Executed |
| ASan/UBSan/LSan | 12 completed protocol-instrumented groups | Executed |
| Clang native checks | 12 representative linked groups | Executed |

The results above were recorded for the **staged source and uploaded `QSC(8).zip`**, on Linux x86-64 scalar builds. The tests linked QSC without complete dependency sanitizer instrumentation. Historical or interrupted runs remain in their respective campaign folders; they do not contribute to the current completed totals. The individual logs, commands, selected parameters and SHA-256 identities are recorded in the linked evidence.

## Explore the evidence

| Index | Questions answered |
|---|---|
| [Protocol evidence catalogue](Components/Protocol/README.md) | Which test campaigns were run, with which harnesses, and what was actually observed? |
| [Current Linux source-matched runs](Components/Protocol/QSMP-Current-Linux-QSC8/README.md) | Which tests were re-executed against QSC(8) and the staged source? |
| [Original campaign: QSMP-04B-Restoration](Components/Protocol/QSMP-04B-Restoration/README.md) | What implementation behavior was tested in the referenced development stage? |
| [Original campaign: QSMP-04D-Public-Baseline](Components/Protocol/QSMP-04D-Public-Baseline/README.md) | Which earlier behavior or baseline is covered, and where are its original logs? |
| [Machine-readable test index](index.json) | Campaign files, execution categories and test provenance |
| [Claims register](claims.json) | Evidence-supported implementation claims and qualification boundaries |
| [Applicability and open gates](applicability.json) | Platforms, ISA paths, dependency instrumentation and release work not established |
| [Dependency map](dependency-map.json) | What was linked to what and what was outside instrumentation scope? |
| [SHA-256 file register](SHA256SUMS) | Integrity of the recorded evidence files |

## Implemented vs. formal assurance

**Implementation evidence** includes key exchange, credential verification/serialization, authenticated IPv4/IPv6 loops, binary messages, ratchet epochs, corrupted-control rejection, and the applicable signature/KEM profile cases. Check the named campaign record: not every case or instrumentation mode was executed for every variant.

**Design assurance** remains a distinct workstream: reconcile authenticated wire-profile identifiers, symmetric/asymmetric epoch barriers, transcript/key derivation and fragmentation with the authoritative protocol specification and formal model. Do not interpret the published historical formal PDFs as verification of subsequent wire revisions without new correspondence evidence.

## Reproduce and extend

1. Use [Tests/README.md](../Tests/README.md) to reconstruct the recorded source + QSC dependency and obtain the supported runner invocation.
2. Inspect the linked campaign's `Harness/`, `Runners/`, `Results/` and `Provenance/` files before comparing a new run with a historical result.
3. Record the Git commit or complete source digest, dependency revision, toolchain, CPU/ISA, flags, build and run exit codes, and exact PASS/FAIL output.
4. Retain incomplete, timed-out or failed attempts with a distinct disposition. Never promote compile-only, no-test CTest, or a log without a verified exit code to a passing runtime test.

## Known acceptance gaps

The current catalogue does **not** establish full Windows/MSVC qualification, ARM/macOS or other ISA configurations, all combinations under sanitizer/TSan/fuzzing, cross-host operation, complete instrumented QSC behavior, machine-code constant-time assurance, a new formal proof for the synchronized wire profile, or final SDK ABI and language-wrapper acceptance. These gates must be closed by separate evidence.

**Scope separation:** The public {n if n in ('QSMS','QSMD') else 'QSMP'} evidence is for the QSMP protocol. QSTP is a different protocol and its tests must not be counted here. Private FrodoKEM/HQC profiles are *not* qualified merely by the public baseline tests. Public and commercial licensing remain separate.
