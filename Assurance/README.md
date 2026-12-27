# QSMS assurance

The QSMP Simplex implementation passed **8 of 8 repair regression groups** and **three bounded packet assertions**. The [hosted job](https://github.com/QRCS-CORP/QSMS/actions/runs/52055026768/job/160954718894) used a source tree that matches all 19 files in [Source/QSMS](https://github.com/QRCS-CORP/QSMS/tree/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS). The [endpoint job](https://github.com/QRCS-CORP/QSMS/actions/runs/52145254320/job/161243284755) passed **six distinct groups** on the same production tree.

QRCS accepted these results for their recorded configurations under QRCS-PSAAS-1.1. Public execution closed on 27 December 2026. **Full qualification remains blocked.**

[Source identity](source-identity.json) · [Repair results](Components/Protocol/QSMP-PA-03/Results/README.md) · [Endpoints](Components/Protocol/QSMP-Public/Results/endpoints.json) · [Reachability](Components/Protocol/QSMP-Public/Results/reachability.json) · [Campaign register](campaign.json) · [Evidence catalogue](Components/Protocol/README.md)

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

The contract review covered 112 definition sites in 17 production files. The same reviewer challenged the conclusions. The design review still needs to reconcile Table 5.8 and section 10.4 of the specification with the native control values for synchronized updates (`0x15`) and optional fragments (`0x16`), including simultaneous requests, draining, confirmation and abort.

## Execution and coverage

The [repair job](Components/Protocol/QSMP-PA-03/README.md) used Ubuntu 24.04 x86-64, Clang 18.1.3 and the synchronized default debug configuration. AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer reported no diagnostics in the auxiliary log. The earlier [native baseline](Components/Protocol/QSMP-PA-02/README.md) passed six hosted jobs. Five separate preflight controls established tool integration.

Two processes running the same implementation exercised IPv4 and IPv6 loopback. Both roles handled two allocation failures and used fresh connections to exchange authenticated data across a symmetric key update. The initiator also handled end of stream and timeout during a partial header. The [endpoint receipt](Components/Protocol/QSMP-Public/Results/endpoints.json) counts the four shared groups once. The sanitizer logs recorded no address, undefined behavior or leak diagnostics.

| LLVM measurement | Lines covered | Branches covered |
|---|---:|---:|
| [Baseline](Components/Protocol/QSMP-PA-02/Results/coverage.json) | 1,789/3,788 (47.23%) | 517/1,286 (40.20%) |
| [Repair fixture](Components/Protocol/QSMP-PA-03/Results/repairs.json) | 582/3,785 (15.38%) | 152/1,204 (12.62%) |
| [Endpoints](Components/Protocol/QSMP-Public/Results/endpoints.json) | 1,174/3,790 (30.98%) | 342/1,210 (28.26%) |

The workloads have different source or instrumentation mappings. Each row retains its own denominator. Across 109 functions with matching C mappings in the repair and endpoint profiles, 727 of 1,192 primary branch outcomes remained unobserved. The feasibility review approved no exclusions. The 95% line and 90% branch targets remain unmet.

## Formal and dependency evidence

CBMC 6.6.0 verified timestamp validity, handshake header acceptance and the receive counter update in one bounded harness. Its 902 generated properties include the three named assertions. The [protocol specification](../docs/pdf/qsmp_specification.pdf), [formal description](../docs/pdf/qsmp_formal.pdf) and [symbolic model](../Tests/Assurance/qsmp-current.spthy) provide the design references. Tamarin parsed 8 lemma declarations.

The [final public job](https://github.com/QRCS-CORP/QSMS/actions/runs/52167161859/job/161313515253) used Tamarin 1.10.0 and Maude 3.5 on the unchanged model. It selected only the positive reachability declarations below. Each search had a 900-second limit and a 10 GiB heap cap. Elapsed time includes the runner’s wait for process exit.

| Declaration | Result | Elapsed seconds |
|---|---|---:|
| `handshake_reachable` | Time limit reached | 901 |
| `synchronized_reachable` | Time limit reached | 900 |

The [reachability record](Components/Protocol/QSMP-Public/Results/reachability.json) contains the input hashes, command arguments, exit codes and checkpoint digests. Tamarin verified 0 of 2 selected reachability declarations. Formal acceptance remains open. A resource limit leaves a declaration unresolved. The model still requires correspondence with the specification and implementation, non-vacuity review and proofs across applicable profiles.

The [QSC dependency](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b) supplies the cryptographic primitives. The [dependency map](dependency-map.json) compares that revision with the [component assurance catalogue](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/README.md). Differences in the Kyber and Dilithium implementation files limit automatic inheritance. Classic McEliece has a separate configuration boundary.

## Acceptance and verification

The [claims](claims.json) and [applicability record](applicability.json) define scoped acceptance. Two decisions remain with the owner. F01 concerns callers that must supply a 21-byte header, the declared payload and enough writable space. The endpoint job ran from a branch push in place of the planned tag. Its protected inputs and job definitions matched. The launch exception remains open.

The parser campaign ran for 1,801 seconds. The authenticated state target used a 10-second preflight budget against 1,800 seconds. Repeated ownership, interrupted operations, interactions between live endpoints and wider state and lifetime checks remain open. The timing preflight collected no samples. Binary and platform results apply only to the recorded builds. Independent peer, cross-host and broader instruction set coverage remain open. [Shared-core reuse](SHARED-CORE.md) requires matching source and configuration.

At the published revision, verify the [checksums](SHA256SUMS) and compare the Git tree below with `b8513e550aa1ba018072b27217ff896bf25f43b7`. The [source record](source-identity.json) gives each file's length, Git blob and SHA-256 digest. These commands inspect existing data only.

```sh
(cd Assurance && sha256sum -c SHA256SUMS)
git rev-parse HEAD:Source/QSMS
```

The [catalogue](index.json) links the archived records. The [campaign register](campaign.json) links the frozen inputs and compiler settings to job receipts, artifact identifiers and retention records. QRCS retains the underlying archives independently of GitHub download availability.
