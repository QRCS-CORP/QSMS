# QSMS baseline and tool integration

[Six native jobs](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166) passed at [`960782576ba4`](https://github.com/QRCS-CORP/QSMS/commit/960782576ba40f60526fe978a12539f4c0c4cc11). The runner recorded sanitizer, race, parser fuzzing, coverage, CodeQL and Clang analysis results. The parser completed 62,047,985 executions in 1,801 seconds.

CodeQL recorded zero SARIF results. Clang reported 18 occurrences across 6 initializations. The assigned values were overwritten before use. QRCS retained R36 for maintainability review.

ThreadSanitizer covered 11 synchronized groups. The five analytical controls established tool integration. Five fault groups and a ten-second stateful fuzz budget provided an initial execution check. The [result ledger](Results/README.md) separates each control from the [repair evidence](../QSMP-PA-03/README.md). Build, parsing and fixture outcomes carry no additional protocol proof or timing claim.
