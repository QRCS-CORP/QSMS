# QSMP: Quantum Secure Messaging Protocol SIMPLEX (QSMS)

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

**QSMP Simplex** establishes a bidirectional encrypted channel. The client authenticates the server with a provisioned verification key. The application handles client identity and authorization. This repository contains the public C implementation and native tests. Each build selects its cryptographic profile at compile time. Both endpoints must use compatible profiles.

## Native assurance

A server with several connected clients must keep their session state separate. The tests checked how the server assigns and releases pool entries and how a connection behaves when the next packet cannot be accepted.

| Question | How QRCS checked it and what happened |
|---|---|
| [Can rejected input change state?](Assurance/Components/Protocol/QSMP-PA-03/Results/README.md) | The Linux fixture supplied invalid headers, exhausted the receive counter and tried empty and oversized log writes. The exhausted counter stayed unchanged and rejected writes preserved the log length. **8/8 groups passed**, including checks on buffer sizes, data clearing and diagnostic lookups as well as the connection pool. |
| [Does a valid header advance the counter?](Assurance/Components/Protocol/QSMP-PA-03/Results/repairs.json) | The CBMC model checker verified **3/3 assertions** for a fixed handshake with a loop bound of five. It checked the timestamp, header acceptance and receive counter update. |
| [Can the peers exchange data after rekeying?](Assurance/Components/Protocol/QSMP-Public/Results/endpoints.json) | Two processes using the same implementation exchanged authenticated data before and after a symmetric update over IPv4 and IPv6 loopback. They also exercised allocation failures and partial header reads. **Six distinct groups passed.** |
| [Which exchange properties did Tamarin verify?](Assurance/README.md#initial-key-exchange) | Tamarin verified **4/4** declarations. The model admits a completed exchange, ties client acceptance to a prior server commitment, protects the modeled client key under the stated disclosure assumptions and rules out duplicate client acceptance. |
| [How far did the baseline tests go?](Assurance/Components/Protocol/QSMP-PA-02/Results/README.md) | The parser processed 62,047,985 inputs in 1,801 seconds. The separate authenticated state check ran for ten seconds. The timing check collected no samples. |

**QRCS accepted the measured native results on 27 December 2026.** The project owner closed the engineering audit on 31 December after approving the [buffer contract and the launch exception for one endpoint job](Assurance/README.md#owner-decisions).

The results support these behaviors on the recorded builds. The [coverage measurements](Assurance/README.md#execution-and-coverage) fell short of the 95% line and 90% branch targets. Independent implementations, full protocol verification and SDK release approval remain outside this decision.

[Assurance assessment](Assurance/README.md) · [Native quick start](Documentation/QUICKSTART.md) · [Test guide](Tests/README.md) · [Distribution scope](Documentation/RELEASE-STATUS.md) · [QSMP Duplex](https://github.com/QRCS-CORP/QSMD)

## Documentation

| Resource | Description |
|---|---|
| [Help Documentation](docs/index.html) | Full API and usage reference |
| [Summary Document](docs/pdf/qsmp_summary.pdf) | Protocol overview and design rationale |
| [Protocol specification](docs/pdf/qsmp_specification.pdf) | See [wire correspondence](Assurance/README.md#wire-correspondence) for native flags and synchronized controls |
| [Formal analysis](docs/pdf/qsmp_formal.pdf) | Design arguments and assumptions. The [model receipt](Assurance/Components/Protocol/QSMP-Public/Results/initial-kex.json) records the executed declarations. |

---

## Overview

The Simplex handshake uses four messages over two round trips. The server signs its ephemeral public encapsulation key. The client verifies it, encapsulates a shared secret and sends the ciphertext. Both peers use the transcript and the shared secret to derive directional keys. The client checks the protected server confirmation before accepting the session.

### Key Properties

- **Server authentication** uses the trusted server verification key.
- **Record protection** uses RCS-256 with the serialized header as associated data.
- **Receive checks** use sequence numbers and UTC timestamps.
- **Key refresh** uses a coordinated symmetric ratchet.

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
| **RCS** (Rijndael Cryptographic Stream) | Wide-block Rijndael, 256-bit state, increased rounds, strengthened key schedule | KMAC or QMAC |

RCS operates on a 256-bit wide Rijndael state with a cryptographically strengthened key schedule. Authentication uses KMAC or QMAC, with the serialised packet header included as associated data on every packet.

### Hash and Key Derivation

| Primitive | Algorithm | Purpose |
|---|---|---|
| Hash | SHA3-256 | Transcript hashing, public key binding |
| KDF | cSHAKE-256 | Session key derivation, symmetric ratchet |
| Entropy | ACP | RDRAND + system state, hashed with SHAKE-512 |

---

## Key Exchange Protocol

### Trust Model

The client authenticates the server with a provisioned verification key. The application handles client identity and authorization. Provision trusted verification keys through an authenticated channel before connecting.

### Exchange Sequence

The table summarizes messages for readers of the [native exchange](Source/QSMS/kex.c). The [packet definitions](Source/QSMS/qsms.h) govern encoding.

| Message | Direction | Contents |
|---|---|---|
| 1 | Client → server | Key identifier and selected configuration |
| 2 | Server → client | Signed digest over the header and ephemeral public encapsulation key, followed by the public key |
| 3 | Client → server | Encapsulation ciphertext. The shared secret stays local. |
| 4 | Server → client | Protected transcript confirmation, verified by the client |

The initial transcript includes the configuration, key identifier and server verification key. The signed digest and ciphertext update the transcript before cSHAKE-256 derives the session material.

### Security Properties

The client authenticates the server. Possession of the sending key establishes channel participation. Applications that need a named client must establish its identity separately.

## Performance and Scalability

The server maintains separate connection state for each client. [Pool and endpoint evidence](Assurance/README.md#integrated-behavior) describes the measured behavior. Capacity depends on the selected profile, transport and host.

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

## Native regression tests

QSMS is the public research and proof-of-concept implementation. The [shared-core record](Assurance/SHARED-CORE.md) defines how the native evidence applies to other distributions. SDK interfaces and packaging require separate qualification.

The opt-in `QSMS_RATCHET_SYNC_INTEGRATION` configuration provides a native synchronized connection owner for authenticated ratchet transitions. It preserves the established authentication and KDF constructions while coordinating the old-key drain boundary and confirming possession of the new traffic keys. Simplex supports symmetric synchronized rekeys, including requests initiated by either endpoint, and multi-client server operation. It does not implement an asymmetric Simplex ratchet. Revised wire identifiers and compatibility must be configured consistently on both peers; the former interactive console projects are not part of this public repository.

| Component | Location | Purpose |
|---|---|---|
| Protocol source | [Source/QSMS/](Source/QSMS/) | Native implementation and compile-time selection |
| Native regression tests | [Tests/README.md](Tests/README.md) | Named tests, execution runner and reproductions |
| Assurance catalogue | [Assurance/README.md](Assurance/README.md) | Source/dependency revisions, raw logs, checksums, results and open claims |
| Public implementation | [Native library](Source/QSMS/) | The public distribution has no Client/Server console projects |

The earlier [Linux profile comparison](Assurance/Components/Protocol/QSMP-Public-Profile-Parity/README.md) used the native test runner. With a matching QSC checkout, its command sequence is given below. The [repair workflow](Assurance/Components/Protocol/QSMP-PA-03/README.md) records the separate inputs used for the integrated changes.

```bash
bash Tests/build-qsc-linux.sh <QSC_SOURCE_DIR> build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include <QSC_SOURCE_DIR> \
  --qsc-library build/qsc/libqsc8.a --out build/native-assurance \
  --profiles all
```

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

The [engineering review](Assurance/EngineeringReview.md) identifies the integration and earlier platform runs. The [assurance assessment](Assurance/README.md) records the accepted claims and their limits.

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
