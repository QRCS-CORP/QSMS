# QSMD — QSMP Duplex

**Quantum Secure Messaging Protocol (Duplex) | Public proof-of-concept C implementation**

QSMD is the public, research-and-evaluation implementation of the QSMP Duplex protocol from Quantum Resistant Cryptographic Solutions Corporation (QRCS). It is intended for studying the protocol design, examining its source code, reproducing native tests and developing evaluation experiments. **It is not the separately licensed commercial SDK or a production-deployment distribution.**

**[Assurance and test evidence](Assurance/README.md)** · [Native test runner](Tests/README.md) · [C source](Source/QSMD/) · [Research license](License.txt) · [QRCS website](https://www.qrcscorp.ca/)

## Protocol model

QSMP Duplex uses **mutual authentication of both endpoints**. A verified public key is distributed to the appropriate peer out of band; a compile-time-selected post-quantum KEM and digital signature scheme establish an authenticated session. Protocol key derivation binds the established shared secret(s) to the authenticated handshake transcript.

| Property | QSMP Duplex |
|---|---|
| Trust model | Both peers verify pinned long-term signing/verification identities; the handshake performs two KEM contributions. |
| Cryptographic selection | Compiled into the protocol; no runtime cipher-suite negotiation or automatic downgrade |
| Traffic protection | QRCS RCS authenticated encryption, per-record sequence and freshness validation |
| Key derivation | cSHAKE-512 with protocol-specific transcript and key inputs |
| Ratcheting | Symmetric and asymmetric; synchronized rekeys can be requested by either peer. |
| Wire compatibility | Legacy and revised synchronized profiles have different configuration identifiers; no automatic compatibility fallback |

**Symmetric and asymmetric ratchets:** the synchronized native path preserves both forms of key update and supports either endpoint requesting a rekey. The synchronized I/O-owner implementation is opt-in with `QSMD_RATCHET_SYNC_INTEGRATION` and is supported only for configurations whose compile-time guards permit it. It uses authenticated coordination records, an old-key drain boundary, new-key confirmation, serialized connection ownership, bounded timeouts and terminal failure rather than silent rollback. **Do not mix legacy direct-ratchet calls with synchronized-owner I/O on the same connection.**

The supported synchronized Duplex McEliece path includes authenticated fragmentation of oversized asymmetric ratchet key material; application-message payload limits are unchanged.

The synchronized wire configuration and matching formal security specification are under revision. This README does not declare the updated protocol to be formally verified or independently certified.

## Repository layout

| Path | Contents |
|---|---|
| [`Source/QSMD/`](Source/QSMD/) | Native protocol implementation, public headers, ratchet synchronization and transport support |
| [`Source/Sender/`](Source/Sender/) | Original Sender command-line demonstration |
| [`Source/Listener/`](Source/Listener/) | Original Listener command-line demonstration |
| [`Source/`](Source/) | Visual Studio solution and project files |
| [`Tests/`](Tests/) | Reproducible Linux qualification runner and QSC source inventory |
| [`Assurance/`](Assurance/) | Run records, named C test harnesses, raw logs, hashes and open gates |
| [`docs/`](docs/) | Historical generated API documentation and QSMP protocol publications |

## Building the native proof of concept

**Dependencies:** a compatible [QSC](https://github.com/QRCS-CORP/QSC) source and library, CMake 3.15+, a supported C toolchain and (for the example commands) Ninja. Windows Visual Studio projects are also retained. The repository's existing CMake configuration specifies **C11**, not C23.

```bash
git clone https://github.com/QRCS-CORP/QSMD.git
cd QSMD
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

The legacy CMake configuration obtains QSC from the moving `master` branch. **Pin the same audited QSC revision for reproducible qualification** and ensure QSC, the protocol and example projects use mutually compatible architecture/intrinsics configurations. A successful build does not itself establish test acceptance.

The original Sender and Listener examples use the historical native callback interfaces and should not be treated as examples of the new synchronized session-owner contract. Use the source and qualification harnesses to study the revised mode.

## Running native protocol tests

From the repository root, with the exact applicable QSC source tree available locally:

```bash
bash Tests/build-qsc-linux.sh <QSC_SOURCE_DIR> build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include <QSC_SOURCE_DIR> \
  --qsc-library build/qsc/libqsc8.a --out build/native-assurance \
  --profiles representative
```

For protocol/test sanitizers add `--sanitizers`; the prebuilt QSC static library is not instrumented by that switch. The Python runner records the compiler command, process status and test logs. Consult [`Tests/README.md`](Tests/README.md) before interpreting results against a different QSC revision. The staged GitHub workflow is [`native-assurance.yml`](.github/workflows/native-assurance.yml); its existence is not proof that a hosted run has completed.

### Available assurance evidence

| Execution category | Result recorded for staged source + uploaded `QSC(8).zip` |
|---|---|
| Linux x86-64 GCC functional, named test groups | **6/6 passed** |
| GCC ASan/UBSan/LSan, protocol and test executable only | **6/6 passed** |
| Clang linked functional, same native test groups | **6/6 passed** |
| Windows/MSVC, macOS, ARM, alternative ISA builds | **Not qualified by this run** |
| Full QSC-dependency sanitizers, TSan, fuzz, coverage | **Not qualified by this run** |
| Formal design proof for revised synchronized wire | **Open** |

The test-group totals are scoped to individual execution configurations; they are not a count of independent cryptographic proofs. Source and dependency identities, incomplete earlier attempts and original logs are recorded in [`Assurance/`](Assurance/). Locally executed tests must not be represented as GitHub Actions executions.

## Documentation and research

The [`docs/`](docs/) site contains API pages and historical QSMP summary, protocol specification and formal-analysis PDFs. **Those publications predate the current synchronized wire implementation and require source-to-specification reconciliation.** Their presence does not extend an older proof to the new profile. For the currently tested implementation and limitations, start with the [`Assurance` catalogue](Assurance/README.md).

The related QSMP variant is [QSMS](https://github.com/QRCS-CORP/QSMS) (Simplex (server authentication)). Private evaluation-to-SDK productization is maintained separately under [QSMDE](https://github.com/QRCS-CORP/QSMDE); private Frodo/HQC profile selectors, future ABI and wrappers are not part of this public source tree.

## Licensing and status

The source is subject to the **QRCS Public Research and Evaluation License (QRCS-PREL)**; the authoritative terms are in [`License.txt`](License.txt). Public availability is not a grant of commercial use or production deployment rights. The existing repository license and source notices must be preserved verbatim.

**Status:** public proof of concept with source-matched Linux test evidence; not an approved commercial SDK, certification claim or final release acceptance.
