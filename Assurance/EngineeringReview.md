# QSMS engineering review

Review date: 2026-12-25. Inspected source revision: `960782576ba40f60526fe978a12539f4c0c4cc11`.

## Integrated native qualification

| Scope | Hosted result | Run |
|---|---|---|
| Linux GCC native scalar | 1/1 job passed | [49022508793](https://github.com/QRCS-CORP/QSMS/actions/runs/49022508793) |
| Windows MSVC x64, 12 profiles in four batches | 4/4 jobs passed | [49022508691](https://github.com/QRCS-CORP/QSMS/actions/runs/49022508691) |
| Native build on Linux, Windows and macOS | 3/3 jobs passed | [49022508705](https://github.com/QRCS-CORP/QSMS/actions/runs/49022508705) |
| Public residual assurance | 6/6 jobs passed | [51850333166](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166) |

The native Linux and Windows qualification workflows pin QSC to `1a84e4d21b39bca680b08a7ce67c4ed185c7426b`. Windows CTest covers in-memory native KEX, credentials and invalid input; it is not a live Windows network campaign.

The earlier Build and native qualification revision is `6ad2c044f0641e0c2727e7c2cb2ef946d770262f`. Subsequent differences are limited to supplemental assurance workflow/harness files; the native core, common test harness and build configuration remain unchanged. The latest residual run is at the inspected revision and records successful CodeQL, sanitizers, race, coverage, fuzz and static jobs. The separate protocol assurance campaign evaluates detailed findings and acceptance.

## Source and distribution review

The shared native implementation has 17 C/header files and ten common test/build files. All corresponding native C/header files and ten common test/build files were byte-identical at inspection. Supplemental public-only harnesses are maintained separately.

Public distribution remains research/evaluation source. No new private product code or license is published. The PACKAGE-MANIFEST.json describes the earlier staged changed-file package; it is not a current release inventory. A future release inventory must exclude removed demonstration projects.
Historical Eclipse metadata for removed demonstration applications and a .DS_Store file remain; they are not native build entry points and are retained pending cleanup authorization.

## Disposition

Integrated native qualification evidence accepted within its recorded scope. This review reconciles current source and documentation, not a completed commercial SDK release. Detailed residual findings are tracked in the protocol assurance campaign.

## QPA-QSMP-FINAL — coordinated native engineering reconciliation

Review date: 2026-12-25. Inspected main revision: `3ed474402a5bb6e4bab6adf1f8a11f6896400f99`. The native hosted qualification revision is `6ad2c044f0641e0c2727e7c2cb2ef946d770262f`. The recorded Linux job log reports 17/17 named groups passed; the four Windows job logs report 16/16 CTest executions passed (12 distinct synchronized profiles and four legacy executions). Each execution is retained in its original scope. The three regular cross-platform Build jobs are compilation checks, not additional test executions. The recorded six residual assurance jobs completed at `960782576ba40f60526fe978a12539f4c0c4cc11`. Later changes to supplemental analytical and residual harness files are tracked under the separate assurance campaign; no execution is attributed to those changed harnesses.

Current edition-pair comparison: 17/17 native C/header files and 11/11 corresponding common test-directory files match by Git blob identity (including the two test documentation files). The common native source, native regression inputs and normal build workflows match the recorded native qualification revision.

The public distribution still has historical IDE metadata and a generated finder metadata file; removal is pending owner authorization. The earlier package manifest is retained as staging provenance, not a current release inventory. Native engineering reconciliation is complete within the existing verified execution scope. No production source, native test, build configuration or license is changed by this record. Supplemental protocol-assurance acceptance remains a separate campaign. No new regression job is required for this documentation update.
