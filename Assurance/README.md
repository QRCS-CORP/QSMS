# QSMS assurance

The QSMP Simplex implementation passed **8 of 8 repair regression groups** and **three bounded packet assertions**. The [hosted job](https://github.com/QRCS-CORP/QSMS/actions/runs/52055026768/job/160954718894) used a source tree that matches all 19 files in [Source/QSMS](https://github.com/QRCS-CORP/QSMS/tree/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS). QRCS accepted the named checks for the recorded configuration on 26 December 2026 under QRCS-PSAAS-1.1.

[Source identity](source-identity.json) · [Results](Components/Protocol/QSMP-PA-03/Results/README.md) · [Campaign register](campaign.json) · [Evidence catalogue](Components/Protocol/README.md)

## Protocol and trust boundary

The client verifies the server against a provisioned public key. Client authorization belongs to the application. The exchange establishes session keys. The transport processes framed messages and tracks receive state for each session. An active network peer can present malformed headers, repeat packets or interrupt delivery. The implementation must reject invalid input before committing a receive-state change. Trusted key provisioning, endpoint integrity and the memory supplied by native callers remain external assumptions.

In synchronized mode, either endpoint can request a symmetric key update. The server maintains separate state for each client. The auxiliary fixture checked pool reservation and release.

## Integrated behavior

| Finding | Result | Evidence |
|---|---|---|
| F06 · Logger input | Empty and oversized messages return false and leave the log length unchanged. Valid writes and disabled logging retain their tested behavior. | [Logger source](https://github.com/QRCS-CORP/QSMS/blob/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS/logger.c) |
| F08 · Receive sequence | With the counter exhausted, a valid header returns `qsms_error_channel_down` and preserves receive state. | [Packet source](https://github.com/QRCS-CORP/QSMS/blob/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS/qsms.c) |
| F01 · Caller buffer sizes | The exact-extent round trip passed. Callers must supply a readable header and the full declared payload, with sufficient destination capacity. The broader API decision remains open. | [Interface](https://github.com/QRCS-CORP/QSMS/blob/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS/qsms.h) |

F07 was withdrawn. The pool checks confirmed that disposal respects the initialization guard.

The [engineering review](EngineeringReview.md) records the integration boundary. Both outcomes of every changed condition were observed in the repair fixture. The [register](campaign.json) records the counts under `pa04.changed_conditions`.

## Execution and coverage

The [repair job](Components/Protocol/QSMP-PA-03/README.md) used Ubuntu 24.04 x86-64, Clang 18.1.3 and the synchronized default debug configuration. AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer reported no diagnostics in the auxiliary log. The earlier [native baseline](Components/Protocol/QSMP-PA-02/README.md) passed six hosted jobs. Five separate preflight controls established tool integration.

| LLVM measurement | Lines covered | Branches covered |
|---|---:|---:|
| [Baseline](Components/Protocol/QSMP-PA-02/Results/coverage.json) | 1,789/3,788 (47.23%) | 517/1,286 (40.20%) |
| [Repair fixture](Components/Protocol/QSMP-PA-03/Results/repairs.json) | 582/3,785 (15.38%) | 152/1,204 (12.62%) |

The measurements use different source revisions and workloads. Each row has its own denominator. Whole-suite coverage against the 95% line and 90% branch targets remains open, including the feasibility review for unexercised paths.

## Formal and dependency evidence

CBMC 6.6.0 verified timestamp validity, handshake header acceptance and the receive counter update in one bounded harness. Its 902 generated properties include the three named assertions. The [protocol specification](../docs/pdf/qsmp_specification.pdf), [formal description](../docs/pdf/qsmp_formal.pdf) and [symbolic model](../Tests/Assurance/qsmp-current.spthy) provide the design references. Tamarin parsed 8 lemma declarations. Proof and non-vacuity remain open. The model still requires specification and implementation correspondence, reachable traces and reviewed proofs across applicable synchronization, fragmentation and extended profiles.

The [QSC dependency](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b) supplies the cryptographic primitives. The [dependency map](dependency-map.json) compares that revision with the [component assurance catalogue](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/README.md). Differences in the Kyber and Dilithium implementation files limit automatic inheritance. Classic McEliece has a separate configuration boundary.

## Acceptance and verification

The [claims](claims.json) and [applicability record](applicability.json) define scoped acceptance. The source and design review, adverse lifecycle cases, independent endpoint evidence and platform coverage remain incomplete. The timing preflight collected no samples. Binary observations apply only to the recorded builds. Historical platform results remain tied to the recorded builds. [Shared-core reuse](SHARED-CORE.md) requires matching source and configuration.

At the published revision, verify the [checksums](SHA256SUMS) and compare the Git tree below with `b8513e550aa1ba018072b27217ff896bf25f43b7`. The [source record](source-identity.json) gives each file's length, Git blob and SHA-256 digest. These commands inspect existing data only.

```sh
(cd Assurance && sha256sum -c SHA256SUMS)
git rev-parse HEAD:Source/QSMS
```

The [catalogue](index.json) links the archived records. The [campaign register](campaign.json) links the frozen inputs and compiler settings to job receipts, artifact identifiers and retention records. QRCS retains the underlying archives independently of GitHub download availability.
