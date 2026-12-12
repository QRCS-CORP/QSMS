# QSMP: Quantum Secure Messaging Protocol SIMPLEX (QSMS)

## Introduction

[![Build](https://github.com/QRCS-CORP/QSMS/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSMS/actions/workflows/build.yml)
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
> The Assurance catalogue contains source-matched Linux execution logs, manifests and open design/platform qualification gates. The commercial QSMSE SDK is maintained separately.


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
| Classic McEliece | 1 / 3 / 5 | Non-FIPS KEM |

ML-KEM or McEliece is used to encapsulate the session secret. A fresh ephemeral encapsulation key pair is generated by the server for each connection, and the private key is destroyed immediately after decapsulation.

### Digital Signatures

| Algorithm | NIST Security Level | Standard |
|---|---|---|
| ML-DSA (Dilithium) | 2 / 3 / 5 | NIST FIPS 204 |
| SLH-DSA (SPHINCS+) | 1 / 3 / 5 (SHAKE s profiles) | NIST FIPS 205 |

ML-DSA or SLH-DSA authenticates the server's ephemeral public encapsulation key during the handshake. The client verifies this signature against the server's pre-distributed public verification key before any secret is encapsulated.

### Supported Algorithm Combinations — QSMS (public Simplex)

**Protocol:** server authentication with a pinned verification key. Simplex exchanges one KEM contribution, uses cSHAKE-256 for session key derivation, and supports **symmetric** (not asymmetric) rekeying.

| Target category | Public: ML-KEM + ML-DSA | Public: McEliece + matching signature | Private SDK only: FrodoKEM / HQC |
|---|---|---|---|
| **1** | ML-KEM-512 + ML-DSA-44 | McEliece-3488 + ML-DSA-44 **or** SLH-DSA-SHAKE-128s | FrodoKEM-640-SHAKE / HQC-128 |
| **3** | ML-KEM-768 + ML-DSA-65 | McEliece-4608 + ML-DSA-65 **or** SLH-DSA-SHAKE-192s | FrodoKEM-976-SHAKE / HQC-192 |
| **5** | ML-KEM-1024 + ML-DSA-87 | McEliece-6688 + ML-DSA-87 **or** SLH-DSA-SHAKE-256s | FrodoKEM-1344-SHAKE / HQC-256 |

The target category is set by the encapsulation scheme and the chosen signature **must meet or exceed** that category. ML-DSA-44 has NIST signature category **2**, and therefore satisfies the category-1 KEM pairing. The public protocol also has legacy extended McEliece and ML-KEM selections in some configurations; these are not interchangeable with the standardized category-1/3/5 profiles and require their own compile-time and qualification checks. The McEliece column shows the matched SLH-DSA *s* profile; additional legacy variants must be checked against the exact build. **The fourth column is informational only:** FrodoKEM and HQC belong exclusively to the private commercial SDK; the public core does not compile these profile choices.

**Availability boundary:** The Frodo/HQC column belongs only to [QSMSE](https://github.com/QRCS-CORP/QSMSE), where each KEM is paired with either matching ML-DSA or SLH-DSA. Those additional profiles **do not ship in public QSMS**.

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
| Key exchange secrecy | ML-KEM / McEliece — quantum-safe encapsulation of ephemeral secret |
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

**Windows/MSVC qualification has not been demonstrated by the accompanying QSC(8) Linux logs.** Do not represent the historical interactive-console walkthroughs as current public examples.

#### Native protocol test (source-matched)

The current test entry point is [Tests/README.md](Tests/README.md). Run tests against the source and QSC dependency version identified by the Assurance manifest; a successful build or an empty CTest run is not a test pass. The test scripts presently document the Linux scalar campaign and do not replace a Windows/MSVC native test receipt.

---

### macOS / Linux (native source and historical IDE projects)

The source is portable C, and the current reproducer uses GCC/Clang on Linux with an explicitly constructed QSC static dependency. Some historical IDE metadata and CMake targets can still reference removed public demonstration projects; reconcile those build inventories before relying on a clean checkout for automated platform builds.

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

**QSMS is the public research and proof-of-concept protocol implementation**, separate from the [QSMSE commercial SDK](https://github.com/QRCS-CORP/QSMSE). Private FrodoKEM-SHAKE and HQC profile extensions are **not included** in the public distribution.

The opt-in `QSMS_RATCHET_SYNC_INTEGRATION` configuration provides a native synchronized connection owner for authenticated ratchet transitions. It preserves the established authentication and KDF constructions while coordinating the old-key drain boundary and confirming possession of the new traffic keys. Simplex supports symmetric synchronized rekeys, including requests initiated by either endpoint, and multi-client server operation. It does not implement an asymmetric Simplex ratchet. Revised wire identifiers and compatibility must be configured consistently on both peers; original console demonstrations continue to use their documented legacy entry points.

| Component | Location | Purpose |
|---|---|---|
| Protocol source | [Source/QSMS/](Source/QSMS/) | Native implementation and compile-time selection |
| Native regression tests | [Tests/README.md](Tests/README.md) | Named tests, execution runner and reproductions |
| Assurance catalogue | [Assurance/README.md](Assurance/README.md) | Source/dependency revisions, raw logs, checksums, results and open claims |
| Public implementation | [Native library](Source/QSMS/) | The public distribution has no Client/Server console projects |

The Linux source-matched qualification runner is available after applying the matching Tests and Assurance repository overlays and supplying a compatible QSC source checkout:

```bash
bash Tests/build-qsc-linux.sh <QSC_SOURCE_DIR> build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include <QSC_SOURCE_DIR> \
  --qsc-library build/qsc/libqsc8.a --out build/native-assurance \
  --profiles representative
```

For the staged source and uploaded QSC(8) dependency, Linux x86-64 scalar evidence records **12/12 functional groups** and **12/12 protocol/test sanitizer groups**. The linked QSC dependency was not fully sanitizer-instrumented. These are executed native engineering tests, not Windows/MSVC or production-release acceptance, and not a proof of security for the revised wire protocol. The [Assurance catalogue](Assurance/README.md) records the actual tool, source identity, test method and remaining scope. Published protocol PDFs and generated Doxygen require revision correspondence review for later synchronized-wire changes.

---

## Cryptographic Dependencies

QSMP SIMPLEX depends on the [QSC Cryptographic Library](https://github.com/QRCS-CORP/QSC) for all underlying cryptographic operations, including post-quantum primitives, symmetric ciphers, hash functions, and random number generation.

---

## Related Repositories

| Repository | Description |
|---|---|
| [QSMP DUPLEX](https://github.com/QRCS-CORP/QSMD) | Mutual authentication variant for 512-bit secure peer-to-peer and high-security deployments |
| [QSC Library](https://github.com/QRCS-CORP/QSC) | Underlying cryptographic primitive library |
| [QSTP](https://github.com/QRCS-CORP/QSTP) | Root-anchored tunneling protocol with certificate-based server identity |

---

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
