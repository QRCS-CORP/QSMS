# QSMP: Quantum Secure Messaging Protocol SIMPLEX (QSMS)

## Introduction

[![Build](https://github.com/QRCS-CORP/QSMS/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSMS/actions/workflows/build.yml)
[![Windows native](https://github.com/QRCS-CORP/QSMS/actions/workflows/windows-native.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSMS/actions/workflows/windows-native.yml)
[![Native Assurance](https://github.com/QRCS-CORP/QSMS/actions/workflows/native-assurance.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSMS/actions/workflows/native-assurance.yml)
[![CodeQL](https://github.com/QRCS-CORP/QSMS/actions/workflows/codeql-analysis.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSMS/actions/workflows/codeql-analysis.yml)
[![CodeFactor](https://www.codefactor.io/repository/github/qrcs-corp/qsms/badge)](https://www.codefactor.io/repository/github/qrcs-corp/qsms)
[![C11](https://img.shields.io/badge/language-C11-315a8d)](CMakeLists.txt)
[![Platform targets](https://img.shields.io/badge/targets-Windows%20%7C%20Linux%20%7C%20macOS-315a8d)](Assurance/README.md)
[![License: QRCS-PREL](https://img.shields.io/badge/license-QRCS--PREL-315a8d)](License.txt)
[![Assurance: Evidence](https://img.shields.io/badge/assurance-evidence%20index-2c6e85)](Assurance/README.md)
[![Doxygen](https://img.shields.io/badge/API-Doxygen-315a8d)](docs/index.html)


**QSMP SIMPLEX** is a post-quantum secure messaging protocol that integrates key exchange, server authentication, and encrypted tunnel establishment into a single, self-contained specification. Engineered from the ground up to address the cryptographic challenges posed by quantum computing, QSMP avoids the design compromises and legacy constraints of protocols such as TLS, SSH, and PGP. There is no runtime cipher-suite negotiation or classical-only fallback. Revised synchronized sessions use distinct, authenticated wire-profile identifiers and reject incompatible peers.

> This repository contains the **SIMPLEX** variant of QSMP: a one-way trust model optimised for high-performance client-server deployments.  
> The **DUPLEX** (mutual authentication, peer-to-peer) variant is maintained in a [separate repository](https://github.com/QRCS-CORP/QSMD).

---

> **Public proof of concept · Native C library and tests**  
> [Implementation Assurance](Assurance/README.md) · [Protocol test runner](Tests/README.md) · [Specification](docs/pdf/qsmp_specification.pdf) · [Doxygen](docs/index.html)  
> The Assurance catalogue contains source-matched Linux execution logs, manifests and open design/platform qualification gates. The corresponding private QSMSE SDK development project shares the native protocol core; its stable SDK interface, language wrappers and distribution package are separate development deliverables.


> **Shared protocol source and native tests.** The native protocol source and common test harnesses are shared with the QSMSE development project; FrodoKEM-SHAKE and HQC are included in both editions. [Assurance](Assurance/README.md) records fresh test receipts and independent release gates. The commercial SDK is intended to add integration facilities, not a separate algorithm list.

## Current qualified scope

**Windows MSVC x64 native in-memory: PASS** (16/16 CTests; all twelve FrodoKEM/HQC profiles and legacy) and **Linux GCC scalar representative: PASS** (17/17 groups). [Executed Assurance](Assurance/Components/Protocol/QSMP-06-CI-Qualification/README.md) | [Native quick start](Documentation/QUICKSTART.md) | [Supported/release boundaries](Documentation/RELEASE-STATUS.md). Neither result qualifies live Windows sockets, multi-host transport or commercial distribution.

## Documentation

| Resource | Description |
|---|---|
| [Help Documentation](docs/index.html) | Full API and usage reference |
| [Summary Document](docs/pdf/qsmp_summary.pdf) | Protocol overview and design rationale |
| [Protocol Specification](docs/pdf/qsmp_specification.pdf) | Published protocol specification; revised synchronized-wire details require separate reconciliation |
| [Formal Analysis](docs/pdf/qsmp_formal.pdf) | Existing formal analysis; not a completed proof of the revised synchronization protocol |

---

## Overview

QSMP SIMPLEX establishes a 256-bit secure, bidirectional, authenticated encryption tunnel between a client and server using a **one-way trust model**: the client authenticates the server using a pre-distributed public verification key, and both parties derive shared session keys from a post-quantum KEM exchange. The complete handshake completes in **two round trips** with no session tickets, no certificate chains, and no runtime cipher negotiation.

The native proof-of-concept protocol core is self-contained; the separate commercial SDK has additional interface and release-qualification requirements. All cryptographic parameters are fixed at compile time for a given configuration, eliminating downgrade attacks and cipher-suite confusion by construction.

### Key Properties

- **Post-quantum algorithms** - ML-KEM, ML-DSA and SLH-DSA use relevant standardized parameters; Classic McEliece is a separate, non-FIPS KEM family
- **Two-round-trip handshake** - session establishment with minimal latency overhead
- **Transcript binding** - session keys are derived from a rolling SHA3-256 hash of every exchanged message, cryptographically committing them to the complete handshake
- **Explicit key confirmation** - the server's final transcript hash is encrypted and sent to the client; the session is not established unless both parties hold an identical transcript
- **Forward secrecy** - symmetric ratchet via cSHAKE-256 refreshes session keys on demand without a new asymmetric exchange
- **Anti-replay protection** - per-packet sequence counters and UTC timestamp validation on every received message
- **Fixed profile identity** - no runtime cipher-suite negotiation or downgrade fallback; revised profiles authenticate wire identity and reject mismatches
- **QRCS engineering standard** - MISRA-adjacent practices, without a claim of certified MISRA compliance

---

## Cryptographic Primitives

QSMS uses standardized post-quantum algorithms together with additional QRCS-supported cryptographic constructions and optional KEM families; specific standardization status depends on the algorithm and parameter set.

### Key Encapsulation (KEM)

| Algorithm | NIST Security Level | Standard |
|---|---|---|
| ML-KEM (Kyber) | 1 / 3 / 5 | NIST FIPS 203 |
| FrodoKEM-SHAKE | 1 / 3 / 5 | Additional SHAKE KEM family, not a FIPS KEM standard |
| HQC | 1 / 3 / 5 | Additional KEM family with separate standardization status |
| Classic McEliece | 1 / 3 / 5 | Non-FIPS KEM |

The selected ML-KEM, Classic McEliece, FrodoKEM-SHAKE or HQC variant is used to encapsulate the shared secret. A fresh ephemeral encapsulation key pair is generated by the server for each connection, and the private key is destroyed immediately after decapsulation.

### Digital Signatures

| Algorithm | NIST Security Level | Standard |
|---|---|---|
| ML-DSA (Dilithium) | 2 / 3 / 5 | NIST FIPS 204 |
| SLH-DSA (SPHINCS+) | 1 / 3 / 5 (SHAKE s profiles) | NIST FIPS 205 |

ML-DSA or SLH-DSA authenticates the server's ephemeral public encapsulation key during the handshake. The client verifies this signature against the server's pre-distributed public verification key before any secret is encapsulated.

### Supported Algorithm Combinations — QSMS Simplex

Server-authenticated Simplex: one KEM contribution, a pinned verification key, SHA3-256/cSHAKE-256 derivation and coordinated symmetric ratcheting. The category of the authenticated exchange is limited by its
selected KEM and signature configuration; the 256/512-bit internal hash and
session-key sizes are not themselves NIST security-category ratings.

**Legacy profiles** (compile-time-selected compatibility configurations):

| Key encapsulation | Supported family/levels | Authentication signature |
|---|---|---|
| ML-KEM | ML-KEM-512, -768, -1024; legacy extended parameter choices where supported | ML-DSA |
| Classic McEliece | 3488, 4608, 6688; additional legacy extended parameter choices | ML-DSA or SLH-DSA |

**Extended synchronized profiles** (identical in public and SDK protocol libraries):

| Target KEM category | FrodoKEM-SHAKE | HQC | Signature options for either KEM |
|---|---|---|---|
| **1** | FrodoKEM-640 | HQC-128 | ML-DSA-44 or SLH-DSA-SHAKE-128s |
| **3** | FrodoKEM-976 | HQC-192 | ML-DSA-65 or SLH-DSA-SHAKE-192s |
| **5** | FrodoKEM-1344 | HQC-256 | ML-DSA-87 or SLH-DSA-SHAKE-256s |

The extended table describes **12 explicit KEM/signature combinations**: three
security categories × two KEM families × two signature families. For source compatibility, the selectors remain `-DQSMS_PRIVATE_PROFILE=1..12`
(legacy spelling) together with `-DQSMS_RATCHET_SYNC_INTEGRATION`.
Both endpoints must compile the same selection and synchronized wire revision.
These profiles are no longer exclusive to the SDK. **ML-DSA-44 is category 2**;
using it with a category-1 KEM does not imply the full session has category 2.
FrodoKEM and HQC should not be described as FIPS-validated merely because
ML-DSA/SLH-DSA and some other PQC primitives have FIPS specifications.

### Symmetric AEAD Cipher

| Cipher | Construction | Authentication |
|---|---|---|
| **RCS** (Rijndael Cryptographic Stream) | Wide-block Rijndael, 256-bit state, increased rounds, strengthened key schedule | KMAC or QMAC (post-quantum secure) |

RCS operates on a 256-bit wide Rijndael state with a cryptographically strengthened key schedule. Authentication is integrated natively via post-quantum secure KMAC or QMAC, with the serialised packet header included as associated data on every packet.

### Hash and Key Derivation

| Primitive | Algorithm | Purpose |
|---|---|---|
| Hash | SHA3-256 | Transcript hashing, public key binding |
| KDF | cSHAKE-256 | Session key derivation, symmetric ratchet |
| Entropy | ACP | RDRAND + system state, hashed with SHAKE-512 |

---

## Key Exchange Protocol

The QSMP SIMPLEX handshake is a two-round authenticated key exchange. The server holds a long-term signing key pair; the client holds the server's public verification key, distributed out-of-band prior to connection.

### Trust Model
```
Key Distribution (out-of-band)
        │
        │  Server generates signing keypair.
        │  Public verification key (.qpkey) is
        │  distributed to clients manually.
        ▼
    QSMP Server ──── signs ephemeral pubkey ────► Client
                                                     │
                                          Verifies signature using
                                          pre-distributed verkey
```

### Exchange Sequence
```
Legend:
  C       = Client
  S       = Server
  H       = SHA3-256
  KEM     = Key Encapsulation Mechanism
  SIG     = ML-DSA or SLH-DSA Signature
  cSHAKE  = Customizable SHAKE-256 KDF
  sch     = Rolling transcript hash
  pk_kem  = Ephemeral public encapsulation key
  kid     = Key identifier
  cfg     = Configuration string

Round 1  C → S :  kid || cfg
                  sch₁ = H(cfg || kid || verkey)

Round 2  S → C :  SIG(H(cfg || kid || pk_kem)) || pk_kem
                  sch₂ = H(sch₁ || H(cfg || kid || pk_kem))

Round 3  C → S :  KEM_Encaps(pk_kem) → ciphertext || secret
                  sch₃ = H(sch₂ || ciphertext)
                  session_keys = cSHAKE(secret, sch₃)

Confirm  S → C :  Ek(sch₃)
                  C decrypts and verifies sch₃ matches local transcript
                  Session established only on exact match
```

Session keys are derived from `cSHAKE(shared_secret, transcript_hash)`, binding them cryptographically to both parties' identities and every value exchanged during the handshake. The server encrypts its final transcript hash with the newly established session cipher and sends it as explicit key confirmation — a mismatch terminates the connection immediately before any application data is processed.

### Security Properties

| Property | Mechanism |
|---|---|
| Server authentication | ML-DSA / SLH-DSA signature over transcript hash, verified against pre-distributed verkey |
| Key exchange secrecy | Selected ML-KEM, McEliece, FrodoKEM-SHAKE or HQC encapsulation |
| Transcript binding | Four-step rolling SHA3-256 hash over all exchanged values |
| Explicit key confirmation | Server transmits `Ek(sch₃)`; client verifies before accepting session |
| Message confidentiality | RCS-256 AEAD per packet |
| Message integrity | KMAC/QMAC authentication tag, 256-bit, per packet |
| Anti-replay | Per-packet sequence counter + UTC timestamp window |
| Forward secrecy | cSHAKE-256 symmetric ratchet refreshes session keys without re-handshaking |
| Key erasure | Compiler-resistant secure erase on all key material immediately after use |

---

## Performance and Scalability

The native QSMS server implementation supports independent per-client sessions and is designed for maintaining a uniquely keyed encrypted tunnel for each connected client simultaneously. Ephemeral encapsulation keys are generated and destroyed within the scope of each exchange, ensuring complete session isolation with no shared key material between connections. Capacity and memory behavior depend on the selected asymmetric profile and transport; the published Assurance data records the actual tested concurrency scope rather than a universal maximum.

---

## Compilation

QSMS uses the [QSC Cryptographic Library](https://github.com/QRCS-CORP/QSC). The repository CMake configuration selects C11. QSC and QSMS must use compatible compiler and instruction-set settings. QSC supports platform-optimised builds across Windows, macOS, and Linux, with hardware acceleration for AES-NI, AVX2/AVX-512, and RDRAND where available.

### Prerequisites

| Tool | Requirement |
|---|---|
| CMake | 3.15 or newer |
| Windows | Visual Studio 2022 or newer |
| macOS | Clang via Xcode or Homebrew |
| Linux | GCC or Clang (C11-capable) |
| Dependency | [QSC Library](https://github.com/QRCS-CORP/QSC) |

---

### Windows (MSVC)

The **public distribution contains the QSMS native library and tests**. The former interactive Server/Client projects have been removed from the public project and must not be treated as prerequisites. Build QSC first and then the protocol library, using consistent preprocessor definitions, structure layouts and instruction-set settings across the dependency and consumers.

1. Use Visual Studio 2022 or a compatible MSVC C toolchain.
2. Configure QSC and QSMS for the same architecture and compatible ISA flags in Debug and Release.
3. Build the native library; run the source-matched tests through the supplied qualification runner where supported.
4. Record compiler identity, flags, QSC commit/archive identity, and test results in [Assurance](Assurance/README.md).

**Windows/MSVC in-memory native qualification is recorded separately under QSMP-06.** Do not represent the historical interactive-console walkthroughs as current public examples.

#### Native protocol test (source-matched)

The current test entry point is [Tests/README.md](Tests/README.md). Run tests against the source and QSC dependency version identified by the Assurance manifest; a successful build or an empty CTest run is not a test pass. The CTest/Windows MSVC evidence is recorded in [QSMP-06](Assurance/Components/Protocol/QSMP-06-CI-Qualification/README.md); the Linux/POSIX live tests retain their separate scope.

---

### macOS / Linux (native source and historical IDE projects)

The source is portable C, and the current reproducer uses GCC/Clang on Linux with an explicitly constructed QSC static dependency. Use the repository-root CMake build and native test guide for current evaluation. Historical IDE project metadata is not a current qualification entry point.

The current Linux qualification commands and supported flags are documented in [Tests/README.md](Tests/README.md). macOS and ARM qualification require distinct execution evidence. The compiler flags below are a reference for deliberate ISA-specific builds, not a recommendation to enable every instruction set on every host.

#### Compiler Flag Reference

**AVX (256-bit FP/SIMD)**
```
-msse2 -mavx -maes -mpclmul -mrdrnd -mbmi2
```
| Flag | Purpose |
|---|---|
| `-msse2` | Baseline x86_64 SSE2 |
| `-mavx` | 256-bit FP/SIMD |
| `-maes` | AES-NI hardware acceleration |
| `-mpclmul` | Carry-less multiply (GHASH) |
| `-mrdrnd` | RDRAND hardware RNG |
| `-mbmi2` | Bit manipulation (PEXT/PDEP) |

**AVX2 (256-bit integer SIMD)**
```
-msse2 -mavx -mavx2 -maes -mpclmul -mrdrnd -mbmi2
```
| Flag | Purpose |
|---|---|
| `-mavx2` | 256-bit integer and FP SIMD |
| *(others as above)* | |

**AVX-512 (512-bit SIMD)**
```
-msse2 -mavx -mavx2 -mavx512f -mavx512bw -mvaes -maes -mpclmul -mrdrnd -mbmi2
```
| Flag | Purpose |
|---|---|
| `-mavx512f` | 512-bit Foundation instructions |
| `-mavx512bw` | 512-bit byte/word integer operations |
| `-mvaes` | Vector-AES in 512-bit registers |
| *(others as above)* | |

---

## Native regression tests and engineering Assurance

The 17 native C/header files and ten common native test/build files match the corresponding development edition; this public repository also contains supplemental protocol assurance harnesses. Tests in the public edition cover the same legacy, synchronized and extended Frodo/HQC paths. Historical SDK-candidate test records retain their original provenance; fresh public-source executions appear separately in [Assurance/SHARED-CORE.md](Assurance/SHARED-CORE.md).

**QSMS is the public research and proof-of-concept protocol implementation**, separate from the [QSMSE commercial SDK](https://github.com/QRCS-CORP/QSMSE). The **same 12 FrodoKEM-SHAKE/HQC profiles** are available in this public implementation and the QSMSE protocol library. The planned commercial SDK integration surface and distribution are distinct from the public protocol core.

The opt-in `QSMS_RATCHET_SYNC_INTEGRATION` configuration provides a native synchronized connection owner for authenticated ratchet transitions. It preserves the established authentication and KDF constructions while coordinating the old-key drain boundary and confirming possession of the new traffic keys. Simplex supports symmetric synchronized rekeys, including requests initiated by either endpoint, and multi-client server operation. It does not implement an asymmetric Simplex ratchet. Revised wire identifiers and compatibility must be configured consistently on both peers; the former interactive console projects are not part of this public repository.

| Component | Location | Purpose |
|---|---|---|
| Protocol source | [Source/QSMS/](Source/QSMS/) | Native implementation and compile-time selection |
| Native regression tests | [Tests/README.md](Tests/README.md) | Named tests, execution runner and reproductions |
| Assurance catalogue | [Assurance/README.md](Assurance/README.md) | Source/dependency revisions, raw logs, checksums, results and open claims |
| Public implementation | [Native library](Source/QSMS/) | The public distribution has no Client/Server console projects |

**Current public-source qualification (Linux x86-64, QSC(8)):** GCC **72/72 groups** across the legacy/synchronized cases and full 12-profile matrix; GCC protocol/test sanitizers **17/17**; representative Clang **17/17**. These are executed results, with exact commands, dependency fingerprints and raw logs retained in [Public profile parity evidence](Assurance/Components/Protocol/QSMP-Public-Profile-Parity/README.md). They do not establish formal proof or complete platform acceptance.

The Linux source-matched qualification runner is available after applying the matching Tests and Assurance repository overlays and supplying a compatible QSC source checkout:

```bash
bash Tests/build-qsc-linux.sh <QSC_SOURCE_DIR> build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include <QSC_SOURCE_DIR> \
  --qsc-library build/qsc/libqsc8.a --out build/native-assurance \
  --profiles all
```

For the staged source and uploaded QSC(8) dependency, Linux x86-64 scalar evidence records **12/12 functional groups** and **12/12 protocol/test sanitizer groups**. The linked QSC dependency was not fully sanitizer-instrumented. These are executed native engineering tests, not Windows/MSVC or production-release acceptance, and not a proof of security for the revised wire protocol. The [Assurance catalogue](Assurance/README.md) records the actual tool, source identity, test method and remaining scope. Published protocol PDFs and generated Doxygen require revision correspondence review for later synchronized-wire changes.

---

## Cryptographic Dependencies

QSMP SIMPLEX depends on the [QSC Cryptographic Library](https://github.com/QRCS-CORP/QSC) for all underlying cryptographic operations, including post-quantum primitives, symmetric ciphers, hash functions, and random number generation.

---

## Related Repositories

| Repository | Description |
|---|---|
| [QSMP DUPLEX](https://github.com/QRCS-CORP/QSMD) | Mutual authentication variant with SHA3-512 and 512-bit session-key material for peer-to-peer and high-security deployments |
| [QSC Library](https://github.com/QRCS-CORP/QSC) | Underlying cryptographic primitive library |
| [QSTP](https://github.com/QRCS-CORP/QSTP) | Root-anchored tunneling protocol with certificate-based server identity |

---

## Engineering review

See the [integrated engineering review](Assurance/EngineeringReview.md) for verified native qualification and the current distribution scope.

## License

> **Investment Inquiries:**  
> QRCS is currently seeking a corporate investor for this technology. Parties interested in licensing or investment are invited to contact us at [contact@qrcscorp.ca](mailto:contact@qrcscorp.ca) or visit [https://www.qrcscorp.ca](https://www.qrcscorp.ca) for a full inventory of our products and services.

> **Patent Notice:**  
> One or more patent applications (provisional and/or non-provisional) covering aspects of this software have been filed with the United States Patent and Trademark Office (USPTO). Unauthorized use may result in patent infringement liability.

**License and Use Notice (2025–2026)**

This repository contains cryptographic reference implementations, test code, and supporting materials published by Quantum Resistant Cryptographic Solutions Corporation (QRCS) for the purposes of public review, cryptographic analysis, interoperability testing, and evaluation.

All source code and materials in this repository are provided under the **Quantum Resistant Cryptographic Solutions Public Research and Evaluation License (QRCS-PREL), 2025–2026**, unless explicitly stated otherwise.

This license permits non-commercial research, evaluation, and testing use only. It does not permit production deployment, operational use, or incorporation into any commercial product or service without a separate written agreement executed with QRCS.

The public availability of this repository is intentional and is provided to support cryptographic transparency, independent security assessment, and compliance with applicable cryptographic publication and export regulations.

Commercial use, production deployment, supported builds, certified implementations, and integration into products or services require a separate commercial license and support agreement.

For licensing inquiries, supported implementations, or commercial use, contact: [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca)

*Quantum Resistant Cryptographic Solutions Corporation, 2026. All rights reserved.*
