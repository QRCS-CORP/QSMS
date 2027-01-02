# QSMS historical profile comparison

The comparison checked whether QSMP Simplex could establish sessions and handle credentials and key changes across twelve compiled profiles. The representative configuration covered one legacy group, eleven synchronized groups and five profile 1 groups. The complete run included the legacy and synchronized suites, all twelve profiles.

**All 72 groups passed in the complete run.** The separate sanitizer and Clang configurations repeated the representative selection. Their results demonstrate that selection under different build conditions. The four totals overlap.

The [source and test manifest](source-and-test-manifest.json) identifies the public FrodoKEM-SHAKE and HQC profile inputs. Counts require a zero exit status and a parsed passing summary.

| Run | Test groups passing | Failed/incomplete executions |
|---|---:|---:|
| [qualification-representative](Results/qualification-representative/results.json) | 17 | 0 |
| [qualification-all](Results/qualification-all/results.json) | 72 | 0 |
| [qualification-sanitizers](Results/qualification-sanitizers/results.json) | 17 | 0 |
| [qualification-clang](Results/qualification-clang/results.json) | 17 | 0 |

Each linked register preserves compiler commands, source fingerprints and runtime output. These counts apply to the archived builds.
