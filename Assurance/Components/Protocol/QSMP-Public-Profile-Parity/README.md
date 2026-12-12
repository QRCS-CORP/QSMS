# QSMP public profile parity qualification — QSMS

The public protocol source contains the same FrodoKEM-SHAKE/HQC selectors and
native tests as its QSMSE SDK counterpart. Active tests are in `Tests/Harness`.

## Executed receipts

| Run | Test groups passing | Failed/incomplete executions |
|---|---:|---:|
| [qualification-representative](Results/qualification-representative/results.json) | 17 | 0 |
| [qualification-all](Results/qualification-all/results.json) | 72 | 0 |
| [qualification-sanitizers](Results/qualification-sanitizers/results.json) | 17 | 0 |
| [qualification-clang](Results/qualification-clang/results.json) | 17 | 0 |

Only *completed runs* with exit code zero and a parsed PASS summary contribute to
successful test counts. All compiler commands, flags, exact source identities,
QSC archive/library hashes and original runtime output are retained.

These are implementation qualification checks, not a formal protocol design proof.
They do not certify constant-time machine code or verify Windows, macOS, ARM,
network hardware, commercial ABI or the entire QSC dependency with sanitizers.
The original SDK-candidate evidence is retained under its historical campaign
name, with no retrospective claim that it was initially run on this public tree.
