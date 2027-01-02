# QSMS baseline and tool integration

The Simplex baseline examined packet handling, the synchronized exchange and selected profiles before the integrated repairs. The native tests exercised the code under memory and race instrumentation. The parser received generated inputs. The analysis jobs inspected source and measured which paths the tests reached.

**The six jobs completed successfully.** The baseline reached 47.23% of lines and 40.20% of branch outcomes. Those measurements fell below the project targets. The timing control collected zero samples, so it supports no timing conclusion. See the [accepted scope](../../../README.md#qualification-boundaries) for the limits on these results.

## Execution records

[Six native jobs](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166) passed at [`960782576ba4`](https://github.com/QRCS-CORP/QSMS/commit/960782576ba40f60526fe978a12539f4c0c4cc11). The runner recorded sanitizer, race, parser fuzzing, coverage, CodeQL and Clang analysis results. The parser completed 62,047,985 executions in 1,801 seconds.

CodeQL recorded zero SARIF results. Clang reported 18 occurrences across 6 initializations. The assigned values were overwritten before use. QRCS retained R36 for maintainability review.

ThreadSanitizer covered 11 synchronized groups. The five analytical controls established tool integration. Five fault groups and a ten-second stateful fuzz budget provided an initial execution check. The [result ledger](Results/README.md) separates each control from the [repair evidence](../QSMP-PA-03/README.md). Build, parsing and fixture outcomes carry no additional protocol proof or timing claim.
