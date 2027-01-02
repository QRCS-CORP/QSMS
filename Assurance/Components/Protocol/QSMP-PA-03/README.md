# QSMS repair qualification

The job checked the Simplex receiver, packet conversion, diagnostics, logging and connection pool handling. It compared accepted and rejected inputs, checked that a full counter stayed unchanged and verified that invalid writes left the log length intact.

**8/8 regression groups passed.** The instrumented run recorded no address, undefined behavior or leak diagnostics. A separate bounded check verified three assertions for a fixed handshake. The [results](Results/README.md) show what each check established. The [loopback groups](../QSMP-Public/Results/endpoints.json) belong to a different job.

## Recorded inputs

[Job 160954718894](https://github.com/QRCS-CORP/QSMS/actions/runs/52055026768/job/160954718894) checked out [`9a70bc28a05c798c9ac76c97725a69b6c711e986`](https://github.com/QRCS-CORP/QSMS/commit/9a70bc28a05c798c9ac76c97725a69b6c711e986) using the [execution workflow](https://github.com/QRCS-CORP/QSMS/blob/52feeae03bb65e61217aecc894e4909f475088c9/.github/workflows/qsmp-pa02-repairs.yml). The [frozen manifest](../../../campaign.json) records the job definition under `execution_manifest`. The checkout and workflow revisions identify distinct inputs.

| Input | Recorded value |
|---|---|
| Runner | ubuntu-24.04 20261129.29.1 |
| Target | `x86_64-pc-linux-gnu` |
| Compiler | Ubuntu clang version 18.1.3 (1ubuntu1) |
| Dependency | [QSC 1a84e4d21b39](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b) |
| Fixture | [Auxiliary checks](https://github.com/QRCS-CORP/QSMS/blob/9a70bc28a05c798c9ac76c97725a69b6c711e986/Tests/Assurance/auxiliary-security.c) with ASan, UBSan, LSan and LLVM coverage |
| Packet model | [CBMC harness](https://github.com/QRCS-CORP/QSMS/blob/9a70bc28a05c798c9ac76c97725a69b6c711e986/Tests/Assurance/packet-bmc.c) with unwind bound 5 and unwinding assertions |

The [result ledger](Results/README.md) identifies each checked behavior. The [production source record](../../../source-identity.json) ties this execution to the integrated files. The fixture links preserve the versions used in the hosted job.
