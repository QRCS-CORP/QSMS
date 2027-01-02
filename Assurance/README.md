# QSMS assurance

The QSMP Simplex implementation passed **8 of 8 repair regression groups** and **three bounded packet assertions**. The [hosted job](https://github.com/QRCS-CORP/QSMS/actions/runs/52055026768/job/160954718894) used a source tree that matches all 19 files in [Source/QSMS](https://github.com/QRCS-CORP/QSMS/tree/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS). The [endpoint job](https://github.com/QRCS-CORP/QSMS/actions/runs/52145254320/job/161243284755) passed **six distinct groups** on the same production tree.

**Engineering audit closed under scoped acceptance on 31 December 2026.** The QRCS project owner approved the [buffer contract and launch exception](#owner-decisions). The measured native results retain their 27 December acceptance under QRCS-PSAAS 1.1. The [initial key exchange](#initial-key-exchange) has a separate symbolic result of **4 of 4 declarations verified**. OpenAI Codex reconciled the retained records on 30 December 2026 against the QRCS Assurance Project Template. The [campaign register](campaign.json) preserves the original execution scope and qualification criteria.

[Source identity](source-identity.json) · [Repair results](Components/Protocol/QSMP-PA-03/Results/README.md) · [Endpoints](Components/Protocol/QSMP-Public/Results/endpoints.json) · [Earlier reachability](Components/Protocol/QSMP-Public/Results/reachability.json) · [Initial exchange](Components/Protocol/QSMP-Public/Results/initial-kex.json) · [Campaign register](campaign.json) · [Evidence catalogue](Components/Protocol/README.md)

## Protocol and trust boundary

QSMP Simplex carries encrypted messages in both directions. The client checks the server against a trusted verification key. The application identifies and authorizes the client. The server signs a digest covering the header and a temporary encapsulation key. The client checks the signature and sends a ciphertext that lets the server recover the shared secret. The exchange ends with protected confirmation. See the [message sequence](../README.md#exchange-sequence) for the order and direction of each message.

A synchronized key update lets them change traffic keys while the connection stays open. Either peer can request a symmetric update. The server keeps a separate session for each client.

### What the tests establish

A malformed header or an interrupted read can leave the receiver without a complete record. The tests distinguish a valid header that advances the sequence counter from rejection at its maximum value. The [repair fixture](Components/Protocol/QSMP-PA-03/Results/README.md) checked individual transitions. The [endpoint fixture](Components/Protocol/QSMP-Public/Results/endpoints.json) checked how two processes handled failures and exchanged data after changing keys.

The implementation relies on trusted key provisioning, intact endpoints and native callers that supply the required buffers. A peer can send malformed or repeated packets or interrupt delivery. The measurements cover specific examples. The [full criteria](applicability.json) also address concurrency, lifetime and replay.

## Integrated behavior

| Finding | Result | Evidence |
|---|---|---|
| F06 · Logger input | Empty and oversized messages return false and leave the log length unchanged. Valid writes and disabled logging retain their tested behavior. | [Logger source](https://github.com/QRCS-CORP/QSMS/blob/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS/logger.c) |
| F08 · Receive sequence | With the counter exhausted, a valid header returns `qsms_error_channel_down` and preserves receive state. | [Packet source](https://github.com/QRCS-CORP/QSMS/blob/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS/qsms.c) |
| F01 · Caller buffer sizes | The exact-extent round trip passed. The owner [approved the caller contract](#owner-decisions). | [Interface](https://github.com/QRCS-CORP/QSMS/blob/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS/qsms.h) |

F07 was withdrawn. The pool checks confirmed that disposal respects the initialization guard.

The [engineering review](EngineeringReview.md) records the integration boundary. Both outcomes of every changed condition were observed in the repair fixture. The [register](campaign.json) records the counts under `pa04.changed_conditions`.

The contract review covered 112 definition sites in 17 production files. The same reviewer challenged the conclusions. The [diagnostic record](campaign.json) reports 18 Clang occurrences across 6 initializations overwritten before use. R36 tracks maintainability. The recorded CodeQL SARIF result count was zero.

## Wire correspondence

The [specification](../docs/pdf/qsmp_specification.pdf) gives conflicting assignments. In the packet flag table in section 5.11 (Table 5.8), `0x14` means symmetric request and `0xFF` means error. Section 10.4 assigns error to `0x14`. The [native header](https://github.com/QRCS-CORP/QSMS/blob/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS/qsms.h) agrees with section 10.4 on the error value. The measured builds use the following mapping.

| Native flag | Meaning in this edition |
|---|---|
| `0x10` / `0x11` | Asymmetric request and response values reserved in the shared enumeration. Simplex uses symmetric updates |
| `0x12` / `0x13` / `0x14` | Symmetric request, reserved transfer request and error, respectively |
| `0x15` | Authenticated synchronization control, revision 2 |
| `0x16` | Outside the Simplex protocol |

The [synchronization contract](https://github.com/QRCS-CORP/QSMS/blob/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS/ratchet_sync.h) distinguishes a pending request from a confirmed epoch. The coordinator orders the update, old traffic drains and the peers confirm the new keys before resuming. An abort terminates the session. Simplex supports symmetric updates. It has no fragment control or asymmetric update in the synchronized protocol. The endpoint receipt covers a symmetric update. General claims for simultaneous requests, interruption and recovery remain in the [applicability record](applicability.json). This mapping documents the recorded implementation without amending the specification.

## Execution and coverage

The [repair job](Components/Protocol/QSMP-PA-03/README.md) used Ubuntu 24.04 x86-64, Clang 18.1.3 and the synchronized default debug configuration. AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer reported no diagnostics in the auxiliary log. The parser processed 62,047,985 inputs in 1,801 seconds. The earlier [native baseline](Components/Protocol/QSMP-PA-02/README.md) passed six hosted jobs. Five separate preflight controls established tool integration.

Two Linux processes ran the same implementation on one host. The table accounts for all six passing groups.

| Situation | Expected behavior observed | Groups |
|---|---|---:|
| Allocation failed during connection or handshake admission | Both roles handled the failure and could use a fresh connection. | 2 |
| Fresh IPv4 and IPv6 sessions | Both peers exchanged authenticated data before and after a symmetric key change. | 2 |
| Only part of a header arrived | The initiator handled both end of stream and expiry of the read deadline. | 2 |

The [endpoint receipt](Components/Protocol/QSMP-Public/Results/endpoints.json) counts the four shared groups once. The sanitizer logs recorded no address, undefined behavior or leak diagnostics.

| LLVM measurement | Lines covered | Branches covered |
|---|---:|---:|
| [Baseline](Components/Protocol/QSMP-PA-02/Results/coverage.json) | 1,789/3,788 (47.23%) | 517/1,286 (40.20%) |
| [Repair fixture](Components/Protocol/QSMP-PA-03/Results/repairs.json) | 582/3,785 (15.38%) | 152/1,204 (12.62%) |
| [Endpoints](Components/Protocol/QSMP-Public/Results/endpoints.json) | 1,174/3,790 (30.98%) | 342/1,210 (28.26%) |

The workloads have different source or instrumentation mappings. Each row retains its own denominator. Across 109 functions with matching C mappings in the repair and endpoint profiles, 727 of 1,192 primary branch outcomes remained unobserved. The feasibility review approved no exclusions. The 95% line and 90% branch targets remain unmet.

## Formal and dependency evidence

CBMC 6.6.0 verified timestamp validity, handshake header acceptance and the receive counter update in one fixed-input harness at unwind five with unwinding assertions. Its 902 generated properties include the three named assertions. The [protocol specification](../docs/pdf/qsmp_specification.pdf), [formal description](../docs/pdf/qsmp_formal.pdf) and [symbolic model](../Tests/Assurance/qsmp-current.spthy) provide the design references. Tamarin parsed 8 lemma declarations.

### Earlier full model

The [full-model job](https://github.com/QRCS-CORP/QSMS/actions/runs/52167161859/job/161313515253) used Tamarin 1.10.0 and Maude 3.5 on the original model. It selected only the positive reachability declarations below. Each search had a 900-second limit and a 10 GiB heap cap. Elapsed time includes the runner’s wait for process exit.

| Declaration | Result | Elapsed seconds |
|---|---|---:|
| `handshake_reachable` | Time limit reached | 901 |
| `synchronized_reachable` | Time limit reached | 900 |

The [original receipt](Components/Protocol/QSMP-Public/Results/reachability.json) retains each attempt and its checkpoints. All 2 searches were inconclusive. The narrower model below addresses a separate question.

## Initial key exchange

On 27 December 2026 (Eastern time), [job 161476338632](https://github.com/QRCS-CORP/QSMS/actions/runs/52217781129/job/161476338632) checked the exchange through confirmation. The [pinned workflow](https://github.com/QRCS-CORP/QSMS/blob/cee1e7143d55cc5b659bff70223eab459c933ae1/.github/workflows/qsmp-initial-kex.yml) derived `initial-kex.spthy` from the [input model](https://github.com/QRCS-CORP/QSMS/blob/cee1e7143d55cc5b659bff70223eab459c933ae1/Tests/Assurance/qsmp-current.spthy). Tamarin 1.10.0 and Maude 3.5 verified **4 of 4 declarations**. The Simplex client authenticates the server. The protocol has no client signing role.

| Declaration | Scope | Result and artifact ID |
|---|---|---|
| `handshake_reachable` | Matching server and client commitments in that order | Verified · 9 steps · 18018712459 |
| `server_authentication` | Client acceptance and the earlier server commitment | Verified · 46 steps · 18019031743 |
| `client_key_secrecy` | Secrecy of the modeled client key subject to the disclosure exceptions | Verified · 46 steps · 18018438900 |
| `client_accept_once` | Uniqueness of the modeled client acceptance event | Verified · 12 steps · 18018867629 |

Authentication statements allow the specified earlier signing, ephemeral or session disclosures. The key secrecy statement permits the listed ephemeral and session disclosures at any time. The receipt preserves the exact predicates.

The witness uses `profile_a`. Server commitment precedes client commitment with 5 matching fields and a matching client key. The trace has no explicit disclosure event. The two abstract profile labels are symmetric in the model. Concrete builds retain their own parameters. The [receipt](Components/Protocol/QSMP-Public/Results/initial-kex.json) identifies the setup artifact, derived model digest, commands, bounds, solver logs, witness and individual checkpoint hashes. The [native exchange](https://github.com/QRCS-CORP/QSMS/blob/498f38131da9aad6298a7340c9b1b3f1648ea51f/Source/QSMS/kex.c) is the implementation reference.

**FP-01** has scoped credit for initial exchange executability and non-vacuity. The combined QSMP assessment moves from 47 to 48 scoped entries and from 23 to 22 pending, with one inapplicable entry. These figures count the pair once. They are separate from the edition control counts in [the register](campaign.json). FP-02 through FP-06 retain their original wider dispositions. Credential selection, directional traffic keys, record replay and later epochs extend beyond the verified statements.

## Dependencies

The [QSC dependency](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b) supplies the cryptographic primitives. The [dependency map](dependency-map.json) compares that revision with the [component assurance catalogue](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/README.md). Differences in the Kyber and Dilithium implementation files limit automatic inheritance. Classic McEliece has a separate configuration boundary.

## Owner decisions

On 31 December 2026 the QRCS project owner closed the QSMP Simplex engineering audit and assurance reconciliation under scoped engineering acceptance.

- **F01 · Caller buffer contract approved.** The caller must supply a readable 21-byte header, the complete declared payload and sufficient writable destination space. The retained round trip passed with exactly those extents. The API and caller responsibilities are unchanged.
- **Endpoint launch exception approved.** [Job 161243284755](https://github.com/QRCS-CORP/QSMS/actions/runs/52145254320/job/161243284755) ran on a push to `assurance/qsmp-residual-execution-01` in place of the planned tag. The protected inputs and job definitions matched the frozen plan. The approval covers this endpoint launch in run [52145254320](https://github.com/QRCS-CORP/QSMS/actions/runs/52145254320) only. The [execution record](Components/Protocol/QSMP-Public/Results/endpoints.json) preserves the revision, artifact digest and six passing groups.

The decision leaves the separate reachability verdicts and full qualification gates unchanged. No risk waiver or commercial release approval was granted. No additional execution was needed.

## Qualification boundaries

The parser ran for 1,801 seconds. The authenticated state target ran a 10-second preflight against a 1,800-second budget. The timing preflight collected zero samples. Binary preflight results apply to the recorded fixtures only. The [claims](claims.json) and [applicability record](applicability.json) retain the full qualification criteria, including coverage, lifetime, concurrency and independent peer evidence. [Shared-core reuse](SHARED-CORE.md) depends on matching source, configuration and assumptions.

## Conclusion

The integrated Simplex code passed the measured rejection, state management and loopback checks. Tamarin verified **4/4** declarations. The model admits a completed exchange, ties client acceptance to a prior server commitment, protects the modeled client key under the stated disclosure assumptions and rules out duplicate client acceptance. The separate full-model searches exhausted their budgets. The initial exchange result applies only through confirmation under the model assumptions.

The owner accepted the measured behavior with the caller obligations above. Broader coverage, timing evidence, communication with an independent peer and commercial qualification retain their separate requirements.

## Verify the retained evidence

At the published revision, verify the [checksums](SHA256SUMS) and compare the Git tree below with `b8513e550aa1ba018072b27217ff896bf25f43b7`. The [source record](source-identity.json) gives each file's length, Git blob and SHA-256 digest. These commands inspect existing data only.

```sh
(cd Assurance && sha256sum -c SHA256SUMS)
git rev-parse HEAD:Source/QSMS
```

The [catalogue](index.json) links the archived records. The [campaign register](campaign.json) links the frozen inputs and compiler settings to job receipts, artifact identifiers and retention records. QRCS retains the underlying archives independently of GitHub download availability.
