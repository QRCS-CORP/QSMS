# QSMP-04B Simplex synchronization restoration evidence

The 04B team reconstructed the Simplex logic that coordinates key changes. Two checks illustrate the goal. Peers that requested new keys simultaneously had to resume exchanging data, and a rejected legacy request had to leave the sequence number unchanged.

Both checks passed within the eleven synchronized groups in each build. The [outputs](../Results/) belong to this reconstruction. They establish behavior in the recorded configuration and cannot establish byte identity with a missing archive.

[Original record](https://github.com/QRCS-CORP/QSMS/blob/13c7525c11e466330fff1cbe28ecc3a8a770ce86/Assurance/Components/Protocol/QSMP-04B-Restoration/Provenance/README.md) · [Campaign results](../README.md)

<details>
<summary>Original engineering notes and reproduction instructions</summary>

This bundle demonstrates a **reconstruction** of the missing QSMS-04B synchronized
native ratchet owner. It is **not** a byte-for-byte recovery of the earlier historical
QSMS-04B archive. Work was performed against the user-uploaded `QSMS(1).zip` and
unchanged `QSC(8).zip`, referencing the existing private QSMD synchronized architecture.

## Delivery and patch order

1. Start from the exact contents of `QSMS(1).zip`. Do not first apply an old
   QSMS-04B candidate archive or any 04B integration overlay.
2. Extract `QSMS-04B-integration-changed-files.zip` at the same project root;
   replace the three existing C files and add `QSMS/ratchet_sync.h`.
3. No project, test, license, public header, or QSC file changes are in the patch.
4. `QSMS-04B-restored-source-checkpoint.zip` is a full independent reconstruction
   of the supplied QSMS source archive with this patch already applied; **choose
   either this full source snapshot or the changed-files overlay, not both**.

## Technical scope

- Feature opt-in: compile with `QSMS_RATCHET_SYNC_INTEGRATION` only on both peers.
- Pinned native Simplex server identity (initiator), server signing identity (responder).
- Only default ML-DSA-87 / ML-KEM-1024 synchronized profile is enabled;
  every unsupported profile intentionally fails preprocessing.
- Provisional distinct authentication string:
  `qsms2_mldsa87_mlkem1024_rcs256` (not a frozen product specification).
- Single synchronous owner controls the transport and cipher. Symmetric ratchets
  are mandatory and may be manually or automatically requested by either endpoint;
  crossed requests deterministically converge, old-key drain is protected,
  new-key possession is confirmed by both sides, and terminal failures do not
  roll back or retry a partially transmitted authenticated frame.
- A single ratchet has a 30-second monotonic deadline; frames use bounded
  partial-I/O reads/writes. Only cooperative cancellation is provided.
- Legacy callback connection APIs and legacy direct ratchet sender reject when
  the revised feature is enabled; lower-level raw socket/packet functions are
  not an independent concurrency-safe SDK API.
- The synchronized multi-client server uses the original connection pool and
  original reserved connection slot IDs, with joined worker sessions.
- The legacy build remains source-preprocessed identical for edited original C
  files under -DNDEBUG; the public headers and ABI remain unchanged.

## Actual qualification performed

- Linux x86-64 GCC/Clang -std=c11 -Wall -Wextra -Wpedantic -Werror syntax:
  all six QSMS implementation modules with feature on/off: PASS.
- Default legacy native KEX using original QSMS test hook: 1/1 PASS.
- Opt-in native test groups: 11/11 PASS, repeated in a fresh build by the
  accompanying `run-linux-qualification.sh`.
- ASan+UBSan+LSan: QSMS protocol/test objects instrumented, **QSC dependency
  static library not instrumented**; 11/11 PASS; no sanitizer errors observed.
- Live TCP: native authenticated IPv4 and IPv6 pairs, binary exchange, manual
  and automatic rekeys; plus two authenticated concurrent Simplex clients.
- Negative checks: malformed and wrong-epoch authenticated control, post-drain
  application gate, invalid/expired credentials, injected ratchet deadline,
  forbidden direct legacy ratchet.
- In multi-client test, the test accepts a cooperative-EOF receive error on a
  client **after** both clients completed confirmed rekeys and exchanged data;
  it does not treat that EOF return as an authenticated protocol success.
- Unsupported synchronized crypto profile compile-time rejection: PASS.

## Still open / NOT claimed

Full inherited 19/19 regression, production deployment, cross-host, Windows/MSVC,
ARM, TSan, all QSC sources under sanitizers, hardware-specific acceleration,
alternate KEM/signature profiles, and authoritative approval of this provisional
ratchet wire revision are not qualified by this bundle. Commercial private SDK
license text was not introduced or changed.

## Reproduction

Unpack QSMS patched source and `QSC(8).zip` into one folder with `QSMS/` and
`QSC/` subdirectories. Run:

```sh
sh run-linux-qualification.sh /path/to/folder
```

The script selects the 28 QSC compilation units required by these tests and
builds QSMS with and without synchronized integration (scalar GCC). No full-QSC
build, sanitizer reproduction, or OS cross-matrix is implied by that script.
See `manifest.json` and `logs/` for provenance and actual results.

</details>
