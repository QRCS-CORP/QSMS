# QSMS baseline receipts

The ledger counts each control once. Each row links its retained receipt and original hosted job.

| Control | Hosted job | Evidence | Scope |
|---|---|---|---|
| codeql | [160301405118](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405118) | [pass](codeql.json) | Native baseline |
| sanitizers | [160301405343](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405343) | [pass](sanitizers.json) | Native baseline |
| race | [160301405475](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405475) | [pass](race.json) | Native baseline |
| coverage | [160301405502](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405502) | [pass](coverage.json) | Native baseline |
| fuzz | [160301405535](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405535) | [pass](fuzz.json) | Native baseline |
| static | [160301405669](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405669) | [pass](static.json) | Native baseline |
| binary | [160804883099](https://github.com/QRCS-CORP/QSMS/actions/runs/52008438601/job/160804883099) | [pass](binary.json) | Preflight |
| cbmc | [160804883385](https://github.com/QRCS-CORP/QSMS/actions/runs/52008438601/job/160804883385) | [pass](cbmc.json) | Preflight |
| fault-state | [160804883458](https://github.com/QRCS-CORP/QSMS/actions/runs/52008438601/job/160804883458) | [pass](fault-state.json) | Preflight |
| formal | [160804883494](https://github.com/QRCS-CORP/QSMS/actions/runs/52008438601/job/160804883494) | [pass](formal.json) | Preflight |
| timing | [160804883513](https://github.com/QRCS-CORP/QSMS/actions/runs/52008438601/job/160804883513) | [pass](timing.json) | Preflight |

The [campaign register](../../../../campaign.json) maps jobs to properties and records archive digests. The [method](../README.md) describes the diagnostic review.
