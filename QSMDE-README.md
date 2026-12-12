# QSMDE — QSMP Duplex Commercial SDK

**Private native SDK development candidate | QRCS Corporation**

QSMDE is the private productization project for QSMP Duplex, a mutually authenticated sender/listener post-quantum secure messaging protocol. The current staging package includes the native C protocol core, twelve additional explicitly selected FrodoKEM-SHAKE/HQC signature-paired profiles, native tests, reproducible Linux qualification evidence, and the original command-line demonstrations.

**Development status:** the source is a **commercial SDK candidate**, **not yet a complete licensable SDK release**. A frozen SDK API/ABI, language bindings, SDK-consumer examples and approved commercial distribution license are not present in this candidate. The repository must remain private until release materials and authorization are reconciled.

**[Assurance catalogue](Assurance/README.md)** · [Native test runner](Tests/README.md) · [Protocol source](Source/QSMD/) · [SDK documentation status](Documentation/README.md) · [Examples status](Examples/README.md)

## Product intent and architecture

| Area | Current implementation and boundary |
|---|---|
| Trust model | Mutual authentication: each endpoint pins and verifies the other endpoint’s long-term signing identity |
| Cryptographic selection | Per-build fixed profile; no runtime negotiation, fallback or auto-downgrade |
| Post-quantum KEM | SHAKE-based FrodoKEM or HQC using direct parameter-specific QSC APIs |
| Signatures | Matching-strength ML-DSA (QSC Dilithium) or SLH-DSA-SHAKE (QSC SPHINCS+) |
| Authenticated data | RCS authenticated records with sequence and freshness checks |
| Session derivation | Existing QSMP cSHAKE-512 derivation; native-length KEM shared secret, without a pre-expansion/padding layer |
| Ratchet | Symmetric and asymmetric ratchets, with authenticated control-plane coordination and peer key confirmation |
| Credential/wire identity | Compile-time profile identifier included in authenticated credential/handshake processing; revised wire configuration provisional |

The implementation uses existing QSC primitives rather than creating alternative cryptographic algorithms. Both endpoints can request synchronized asymmetric ratcheting, with deterministic coordination and new-key confirmation. All callers must follow the native synchronized-owner connection contract; the original console demos use legacy entry points.

## The twelve private asymmetric profiles

Select **one** compile-time profile uniformly across protocol translation units and both peers. These combinations match the minimum security-category strength of the KEM and signature scheme. ML-DSA-44 belongs to NIST category **2** and therefore exceeds the minimum strength needed for a category-1 KEM. FrodoKEM's inclusion does not imply NIST FIPS standardization of FrodoKEM; the ML-DSA and SLH-DSA algorithms are separate standardized signature schemes.

| Profile | KEM | Signature | Target KEM category |
|---:|---|---|---:|
| 1 | FrodoKEM-640-SHAKE | ML-DSA-44 | 1 |
| 2 | FrodoKEM-640-SHAKE | SLH-DSA-SHAKE-128s | 1 |
| 3 | FrodoKEM-976-SHAKE | ML-DSA-65 | 3 |
| 4 | FrodoKEM-976-SHAKE | SLH-DSA-SHAKE-192s | 3 |
| 5 | FrodoKEM-1344-SHAKE | ML-DSA-87 | 5 |
| 6 | FrodoKEM-1344-SHAKE | SLH-DSA-SHAKE-256s | 5 |
| 7 | HQC-128 | ML-DSA-44 | 1 |
| 8 | HQC-128 | SLH-DSA-SHAKE-128s | 1 |
| 9 | HQC-192 | ML-DSA-65 | 3 |
| 10 | HQC-192 | SLH-DSA-SHAKE-192s | 3 |
| 11 | HQC-256 | ML-DSA-87 | 5 |
| 12 | HQC-256 | SLH-DSA-SHAKE-256s | 5 |

Compile-time selector: `QSMD_PRIVATE_PROFILE` (integer values 1–12), with `QSMD_RATCHET_SYNC_INTEGRATION` enabled for these synchronized private profiles. A configuration that does not match the selected profile must fail at compilation or authentication; it must not silently reuse QSC's global security class. The legacy asymmetric configurations still require a separate approved parameter-independence migration.

The actual QSC symbol names in this candidate are `qsc_frodo*`, `qsc_hqc*`, `qsc_dilithium44/65/87_*` and `qsc_sphincsplus_shake128s/192s/256s_*`, as exposed by the matching QSC build. Do not substitute an earlier QSC release’s `mldsa_*` or `slhdsa_*` naming without checking its headers.

## Source tree and consumer examples

| Path | Purpose | Status |
|---|---|---|
| [`Source/QSMD/`](Source/QSMD/) | Native C protocol, private selection, transport and ratchet owner | Candidate implementation |
| [`Source/Sender/`](Source/Sender/) | Original Sender command-line demonstration | Compiled/linked; not a released SDK consumer |
| [`Source/Listener/`](Source/Listener/) | Original Listener command-line demonstration | Compiled/linked; not a released SDK consumer |
| [`Examples/`](Examples/) | Root/identity provisioning and native SDK example requirements | Design notes; complete consumer programs pending |
| [`Documentation/`](Documentation/) | Planned SDK user guide, integration guide, API/ABI reference and platforms | Incomplete |
| [`Tests/`](Tests/) | Reproducible native protocol test runner | Implemented for Linux source qualification |
| [`Assurance/`](Assurance/) | Current/historical tests, raw logs, source identities and open claims | Engineering evidence; not release acceptance |

The **Root** example folder contains a specification for identity provisioning, not an executable Root application. The approved native SDK identity, session, listener and operation handles and their lifetime rules must be finalized before Root/Client/Server ABI examples or bindings are declared complete.

## Build and qualification workflow

This candidate depends on a compatible version of the [QRCS QSC native library](https://github.com/QRCS-CORP/QSC); the recorded local verification used the supplied `QSC(8).zip`. The existing Visual Studio demonstration projects must be built with compatible QSC compiler/ISA configuration. Do not treat a successful legacy demo build as an ABI consumer test.

From the private candidate repository root, run the provided Linux test scripts with the matching QSC source directory:

```bash
bash Tests/build-qsc-linux.sh <QSC_SOURCE_DIR> build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include <QSC_SOURCE_DIR> \
  --qsc-library build/qsc/libqsc8.a --out build/native-assurance \
  --profiles all
```

The test runner records the invoked compiler, flags, profile, return code and native test output. See [`Tests/README.md`](Tests/README.md) for detailed setup and the distinction between the frozen uploaded QSC archive and a GitHub checkout. An all-profile run can be computationally expensive, especially for selected signatures; tests have explicit bounded timeouts and interrupted attempts are not silently counted as passes.

### Current recorded qualification

| Test category | Executed result for staged native source + `QSC(8).zip` |
|---|---|
| GCC Linux x86-64 functional | **48/48 ordinary groups across 12 profiles, plus 15/15 responder-origin asymmetric ratchet groups** |
| Representative Clang linked functional | **4/4 groups passed (profile 1)** |
| Complete 12-profile private sanitizer matrix | Not executed in this pass |
| Windows/MSVC, ARM/macOS and additional ISA modes | Not executed in this pass |
| GitHub Actions on the intended private repository commit | Not executed in this pass |
| Formal revised-wire protocol proof, fuzz, full QSC sanitizer and TSan | Open |

The results above are **native C harness test groups**, not independent proof claims or formal protocol validation. Historical/inherited evidence is separately marked in [`Assurance/`](Assurance/); the fixed-source GCC QSC library was not itself sanitizer-instrumented. Original incomplete profile attempts and their later completed reruns are retained.

## Commercial SDK completion and release gates

The remaining deliverables are a stable native C SDK and opaque ABI with explicit ownership, validated credential import/export and cancellation/deadline semantics; platform-consistent builds; language wrappers selected for target adopters; actual Root/Sender/Listener consumer examples; integration and operations documentation; and independent cross-platform, adverse-input, concurrency and wire-security qualification. Existing native APIs and protocol state structures are not automatically stable SDK ABI commitments.

The final release must reconcile the authorized **commercial license and source notices**, and regenerate Doxygen and protocol specifications from the accepted implementation. The public research license (`QRCS-PREL`) must **not** be substituted for the private product license. No commercial redistribution or production-use right is claimed by this staging README.

**Related source:** [QSMD public proof of concept](https://github.com/QRCS-CORP/QSMD) (distinct distribution and license boundary).
