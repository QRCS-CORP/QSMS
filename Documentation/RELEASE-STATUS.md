# QSMS | Public protocol qualification and release boundaries

**Distribution:** public Simplex proof of concept under the existing QRCS-PREL license. Not a commercial production authorization.

| Gate | Result | Evidence |
|---|---|---|
| Shared core and Tests parity vs QSMSE | 17 native C/header and 10 common test/build paths reconciled; see [engineering review](../Assurance/EngineeringReview.md) | [CI receipt](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/ci-receipts.json) |
| Windows MSVC x64 native in-memory | PASS; 13 distinct configs, 16/16 CTest executions | [Windows log](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/windows-msvc-x64.log) |
| Linux GCC scalar representative | PASS; 17/17 functional groups | [Linux log](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/linux-gcc-x64.log) |
| Earlier Linux complete profile matrix | Recorded 72/72 groups (separate source campaign) | [Historical results](../Assurance/Components/Protocol/QSMP-Public-Profile-Parity/README.md) |
| Live Windows IPv4/IPv6, concurrency/ratchets, negative teardown | OPEN; not in portable CTest | [Applicability](../Assurance/applicability.json) |
| ARM64, cross-host, full sanitizer QSC, fuzzing, protocol formal revised-wire proof | OPEN | [Applicability](../Assurance/applicability.json) |

Generated Doxygen and published specification/formal-analysis PDFs predate some synchronized wire-profile changes; do not interpret their presence as renewed formal proof or latest API correspondence without review.

## Engineering review

[Integrated engineering review](../Assurance/EngineeringReview.md) records the current native qualification and source comparison. The earlier CI receipt remains a record of its original baseline.
