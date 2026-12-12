# QSMS repository modernization and source reconciliation

- GitHub public proof-of-concept source was inspected at its pinned `main` revision.
- This staging overlay changes protocol library code, C unit/loopback tests, a
  separate native Linux Assurance workflow and the main README. It does not
  publish a commercial SDK.
- Existing build.yml remains a cross-platform **build** job. Its previous `ctest`
  invocation discovered zero tests; it is removed rather than appearing to pass.
- New native-assurance.yml executes named protocol tests with actual result
  registration and uploads original execution records. QSC is pinned in that
  workflow; the older CMakeLists.txt still uses `master` and is an open
  reproducibility/build-system gate.
- Public `docs/` Doxygen and original protocol PDFs have not been regenerated;
  their revision correspondence and web links require an approved specification.
- No modifications were made to QSC dependency source, project license,
  published ABI declarations or the existing visual layouts of examples.
- Stage and review on a branch based on the exact audited public `main` SHA;
  include the exact shared QSMSE protocol source, including FrodoKEM and HQC parameter selection; do not include SDK wrappers, commercial-only examples or unpublished licensing terms.

The latest [Assurance catalogue](../Assurance/README.md) distinguishes local
newly executed results from historical evidence and full publication acceptance.

## Public/core parity update

The native `Source/QSMS/` library and `Tests/` now contain the same functional
source and test fixtures as the QSMSE protocol development line (after applying
the small SDK master-parity companion patch). Twelve Frodo/HQC profile selectors
are intentionally public under the repository's existing QRCS-PREL license;
the commercial SDK distinction is licensed integration, interfaces, wrappers,
consumer examples and service. The original synchronized-wire qualification
limitations remain open in the [Assurance catalogue](../Assurance/README.md).
