# QSMS baseline receipts

The first six jobs exercised and analyzed QSMP Simplex. The five later controls checked whether each tool could run on its assigned input. A successful setup does not settle a proof, demonstrate timing behavior or satisfy a coverage target.

| Control | Hosted job | Receipt | Observation |
|---|---|---|---|
| codeql | [160301405118](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405118) | [pass](codeql.json) | CodeQL recorded zero results in its analysis report. |
| sanitizers | [160301405343](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405343) | [pass](sanitizers.json) | Packet, legacy, synchronized and selected profile groups passed with instrumentation. |
| race | [160301405475](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405475) | [pass](race.json) | ThreadSanitizer covered 11 synchronized groups. |
| coverage | [160301405502](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405502) | [job passed](coverage.json) | The baseline reached 47.23% of lines and 40.20% of branch outcomes. Both targets remained unmet. |
| fuzz | [160301405535](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405535) | [pass](fuzz.json) | The parser processed 62,047,985 inputs in 1,801 seconds. |
| static | [160301405669](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166/job/160301405669) | [job passed](static.json) | Clang reported 18 occurrences across six initializations. The values were overwritten before use. R36 tracks maintainability. |
| binary | [160804883099](https://github.com/QRCS-CORP/QSMS/actions/runs/52008438601/job/160804883099) | [setup passed](binary.json) | The binary check completed for its selected fixtures only. |
| cbmc | [160804883385](https://github.com/QRCS-CORP/QSMS/actions/runs/52008438601/job/160804883385) | [setup passed](cbmc.json) | The bounded checker ran on its fixture. The separate repair job records the three named assertions. |
| fault-state | [160804883458](https://github.com/QRCS-CORP/QSMS/actions/runs/52008438601/job/160804883458) | [setup passed](fault-state.json) | Five fault groups ran. The authenticated state target used 10 of the planned 1,800 seconds. |
| formal | [160804883494](https://github.com/QRCS-CORP/QSMS/actions/runs/52008438601/job/160804883494) | [setup passed](formal.json) | The tool read the model. The later exchange job supplies the individual proof results. |
| timing | [160804883513](https://github.com/QRCS-CORP/QSMS/actions/runs/52008438601/job/160804883513) | [setup passed](timing.json) | The timing setup completed with zero empirical samples. |

The [campaign register](../../../../campaign.json) maps jobs to properties and records archive digests. The [method](../README.md) describes the diagnostic review.


The [repair results](../../QSMP-PA-03/Results/README.md) cover the integrated changes. The [initial exchange assessment](../../../../README.md#initial-key-exchange) gives the model assumptions and individual verdicts.
