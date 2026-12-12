# QSMP-04B-Restoration

**Status:** executed_linux_scope (historical evidence; not rerun in this repository packaging stage).

**Source/dependencies:** QSMS(1).zip + restored 04B changes.

**Recorded results:** 11/11 synchronized tests, 11/11 ASan+UBSan+LSan; legacy 1/1.

**Scope:** public synchronized default profile; experimental opt-in, protocol/test objects instrumented; QSC not instrumented.

Original selected tests, raw outputs, and source manifests are retained under `Harness/`, `Results/` and `Provenance/`. The original programs assume the reproduction workspace described in their archived scripts; these are not automatically wired to the repository's CTest build.

**Limitations:** Source history must be matched to current GitHub commits before accepting inherited evidence. No Windows/MSVC or ARM/macOS qualification is asserted by this archive. No machine-code constant-time proof or protocol design proof is added here.
