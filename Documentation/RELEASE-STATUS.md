# QSMS distribution and evidence

**Engineering review closed on 31 December 2026.** QSMP Simplex uses a client that authenticates its server. QRCS recorded 8/8 passing regression groups, three verified packet assertions for a fixed handshake and six passing loopback groups. The checks covered rejection at sequence exhaustion, log preservation and authenticated traffic after a synchronized key change.

Tamarin verified **4/4** declarations. The model admits a completed exchange, ties client acceptance to a prior server commitment, protects the modeled client key under the stated disclosure assumptions and rules out duplicate client acceptance. The [owner decisions](../Assurance/README.md#owner-decisions) apply to the caller's buffer obligations and one job launch. The supporting records retain the measured coverage shortfalls and the absence of timing samples.

QSMP Simplex is a public proof of concept under the [QRCS-PREL license](../License.txt). QRCS accepted the measured native scope on 27 December 2026. The [current assessment](../Assurance/README.md) records the repair, packet and endpoint results. The [initial exchange](../Assurance/README.md#initial-key-exchange) has a separate symbolic assessment.

## Earlier platform records

| Gate | Result | Evidence |
|---|---|---|
| Windows MSVC x64 native in-memory | PASS. 13 distinct configs, 16/16 CTest executions | [Windows log](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/windows-msvc-x64.log) |
| Linux GCC scalar representative | PASS. 17/17 functional groups | [Linux log](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/linux-gcc-x64.log) |
| Earlier Linux complete profile matrix | Recorded 72/72 groups (separate source campaign) | [Historical results](../Assurance/Components/Protocol/QSMP-Public-Profile-Parity/README.md) |

The platform records apply to their own revisions. See the [integration review](../Assurance/EngineeringReview.md) and the [qualification criteria](../Assurance/applicability.json) for the boundaries of full protocol qualification. SDK distribution has its own acceptance process.
