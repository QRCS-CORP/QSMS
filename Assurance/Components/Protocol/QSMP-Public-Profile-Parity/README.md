# QSMS historical profile comparison

The [source and test manifest](source-and-test-manifest.json) identifies the public FrodoKEM-SHAKE and HQC profile inputs. Counts require a zero exit status and a parsed passing summary.

| Run | Test groups passing | Failed/incomplete executions |
|---|---:|---:|
| [qualification-representative](Results/qualification-representative/results.json) | 17 | 0 |
| [qualification-all](Results/qualification-all/results.json) | 72 | 0 |
| [qualification-sanitizers](Results/qualification-sanitizers/results.json) | 17 | 0 |
| [qualification-clang](Results/qualification-clang/results.json) | 17 | 0 |

Each linked register preserves compiler commands, source fingerprints and runtime output. These counts apply to the archived builds.
