# QSMS distribution and evidence

QSMP Simplex is a public proof of concept under the [QRCS-PREL license](../License.txt). QRCS accepted the measured native scope on 27 December 2026. The [current assessment](../Assurance/README.md) records the repair, packet and endpoint results. The [initial exchange](../Assurance/README.md#initial-key-exchange) has a separate symbolic assessment.

## Earlier platform records

| Gate | Result | Evidence |
|---|---|---|
| Windows MSVC x64 native in-memory | PASS. 13 distinct configs, 16/16 CTest executions | [Windows log](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/windows-msvc-x64.log) |
| Linux GCC scalar representative | PASS. 17/17 functional groups | [Linux log](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/linux-gcc-x64.log) |
| Earlier Linux complete profile matrix | Recorded 72/72 groups (separate source campaign) | [Historical results](../Assurance/Components/Protocol/QSMP-Public-Profile-Parity/README.md) |

The platform records apply to their own revisions. See the [integration review](../Assurance/EngineeringReview.md) and the [qualification criteria](../Assurance/applicability.json) for the boundaries of full protocol qualification. SDK distribution has its own acceptance process.
