# QSMS protocol test campaigns

[Assurance index](../../README.md) · [Root README](../../../README.md) · [Native test runner](../../../Tests/README.md)

Evidence is grouped by an immutable campaign directory, not by a single aggregate pass counter. Open a campaign before quoting a result: its test source, build flags, QSC revision, original result logs and applicability may differ from other campaigns.

| Campaign | Coverage | Evidence |
|---|---|---|
| Current Linux QSC(8) | Re-executed staged-source functional and applicable sanitizer checks | [Evidence and recorded commands](QSMP-Current-Linux-QSC8/README.md) |
| QSMP-04B-Restoration | Stage-specific implementation tests, fixtures and logs | [Historical campaign](QSMP-04B-Restoration/README.md) |
| QSMP-04D-Public-Baseline | Earlier revision or baseline, separately attributed | [Historical campaign](QSMP-04D-Public-Baseline/README.md) |

Each campaign may include `Harness/` (test code), `Runners/` (invocation), `Results/` (original output), and `Provenance/` (source identity); some campaigns use a different subset. Consult the actual directory contents rather than assuming every component exists.

**Interpretation:** `PASS` means only the test groups that actually executed on that captured source/profile/platform. Previous incomplete runs, pre-candidate baselines, syntax checks and revised-code runtime executions are different evidence classes; they must not be mixed. Formal protocol security and machine-code constant-time claims require separate design and binary analysis evidence.
