# QSMP-04D | QSC(8) joint private profile qualification

The original report covers two editions. For QSMP Simplex, 60/60 profile groups and 33/33 additional groups passed on Linux. The first set compared session establishment, credential handling and traffic after key changes across twelve profiles. The second sampled profiles 1, 6 and 12. For profiles 1, 6 and 12, the extended suite also exercised crossed requests, automatic updates, multiple clients, invalid control messages and deadlines.

The [execution files](../Results/) document what ran. The scripts in the notes reconstruct the procedure. Their original archive paths, diagnostic qualifications and release conditions refer to stage 04D.

[Original record](https://github.com/QRCS-CORP/QSMS/blob/13c7525c11e466330fff1cbe28ecc3a8a770ce86/Assurance/Components/Protocol/QSMP-04D-QSC8-Private-Simplex/Provenance/README.md) · [Campaign results](../README.md)

<details>
<summary>Original engineering notes and reproduction instructions</summary>

## Inputs and application order

Source snapshots were supplied in this conversation. SHA-256 digests appear in `manifest.json`.

1. Public **QSMS** master remains unchanged. Start a **separate private QSMSE development copy** from either the complete `QSMS-04B-restored-source-checkpoint.zip`, **or** `QSMS(1).zip` plus `QSMS-04B-integration-changed-files.zip` (not both).
2. Apply only `QSMSE-04D-private-profile-changed-files.zip` to that private Simplex copy, preserving the `QSMS/` directory names. It modifies exactly six project-relative files, including only Visual Studio header inventories.
3. Public **QSMD** master remains unchanged. Start a **separate private QSMDE development copy** from `QSMD(1).zip`, and apply the **existing** `QSMDE-04D-private-profile-candidate-changed-files.zip` to it. This stage does not change its source.
4. Build both private copies against the owner-uploaded `QSC(8).zip`. All QSC sources were read, compiled and linked unchanged. No automatic GitHub or master-repository modification was performed.

## Technical boundary

- Each private product has 12 compile-time parameter pairings: Frodo-640/976/1344-SHAKE or HQC-1/3/5, paired with matching available Dilithium-44/65/87 or SPHINCS+-SHAKE-128s/192s/256s. ML-DSA/Dilithium-44 has NIST category 2, thus meets or exceeds a category-1 KEM rather than exactly category 1.
- QSMS uses its existing cSHAKE-256 KEX with the selected native 16/24/32 byte KEM secret. Duplex uses existing cSHAKE-512 on two independently derived KEM contributions. No SHAKE pre-expansion, KDF rewrite, changed cipher state, or QSC source changes.
- Simplex retains the mandatory synchronized symmetric ratchet only, either peer may request it; Duplex retains synchronized symmetric and asymmetric ratchets. The private configurations have distinct **provisional** authenticated 34-byte credential identifiers. Legacy wire identifiers are unchanged.
- The QSMS handshake maximum body is 51,344 bytes. Duplex's largest exchange request body is 73,072 bytes, handled by the existing KEX framing, **not** by the 65,536-byte application data limit. See `profile-sizes.csv` (handshake extents exclude the 21-byte outer packet header). No QSMS asymmetric ratchet or 04C fragment change is introduced.
- A QSC library compiled once with its default class-5 selection was used for all 12 direct private profile implementations. This exercises independence from a per-build change to QSC's global parameter setting.

## Executed qualification

On Linux x86-64 with GCC 14.2 and Clang 17, one QSC(8) static library was built from 181 C translation units; the library is **not** sanitizer-instrumented. Protocol and test executables use GCC `-fsanitize=address,undefined`, leak detection, no forced accelerated ISA, and a 64MiB process stack. Each test process has an external 180-second bound; the native 30-second transaction deadline is unchanged.

- **QSMSE:** 12/12 profile builds, 60/60 groups. Each: native in-memory KEX; encoded public credentials; canary-bounded exact private serialization; authenticated TCP IPv4/IPv6 binary exchange across a confirmed symmetric ratchet.
- **QSMDE:** 12/12 profile builds, 48/48 groups. Each: native KEX; public credential encoding; private serialization; authenticated TCP with **three** synchronized ratchets and application exchanges across four epochs. The baseline live test requests asymmetric ratchets from the initiator in epochs zero and two and a symmetric ratchet from the responder in epoch one.
- **Additional Simplex:** 3 selected private profiles (1,6,12), 33/33 groups in the existing 04B synchronization suite: crossed requests, automatic rekey, actual TCP and multi-client, authenticated-control negatives and deadline behavior.
- **Additional Duplex:** 3 selected private profiles (1,6,12), 15/15 groups including an additional responder-origin asymmetric ratchet in the second epoch. Both-role asymmetric requests qualify in this selected sample, not across all profiles.
- Public baseline KEX and credential tests: QSMS 2/2, QSMD 2/2.
- 48/48 GCC and Clang strict syntax configurations for both products; four invalid private Simplex configurations rejected as expected. All six Simplex + four Duplex C implementation units preprocess identically under default `-DNDEBUG` before/after private overlay.
- Profile sizes are computed from the compiled 24 private profile headers, not estimated. No default public API signature, license, test vector, project compiler configuration or QSC file was changed.

**Important limitations:** Existing full 19/19 native regression suites were not supplied or rerun. `QSMS-04B`'s 11-test suite was rerun for representative private profiles, but this does not constitute full product release qualification. In existing QSMDE live tests, cooperative EOF/receive failure after both atomic completion flags is accepted for qualification; clean shutdown has **not** been proven. QSC static library was not built with sanitizers. Cross-host, Windows/MSVC, ARM, accelerated ISA variants, full TSan, fault injection, formal protocol-spec reconciliation and the commercial-license text remain release gates.

## Reproducing selected checks

Extract `QSC(8).zip` to `ROOT/QSC`, the private QSMSE to `ROOT/QSMS` and private QSMDE to `ROOT/QSMD`. Extract this evidence bundle to `ROOT/evidence`. On Linux with GCC, `ar`, pthread, and `timeout`, run:

```sh
bash ROOT/evidence/scripts/build-qsc.sh ROOT/QSC ROOT/buildQSC
bash ROOT/evidence/scripts/run-profile.sh ROOT qsms 1 ROOT/buildQSC/libqsc.a
bash ROOT/evidence/scripts/run-profile.sh ROOT qsmd 1 ROOT/buildQSC/libqsc.a
```

The build and test scripts below are portable reconstructions of the executed command structure. See the actual logs for run evidence; the bundled generic scripts were not themselves run end-to-end after packaging. The original build log mistakenly prints zero for its final object-count enumeration due to shell quoting; `logs/qsc-object-count-verification.log` independently verifies **181** objects and a valid populated static archive.

</details>
