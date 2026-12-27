# QSMS repair results

All 8 groups passed in [one hosted job](https://github.com/QRCS-CORP/QSMS/actions/runs/52055026768/job/160954718894). The [receipt](repairs.json) includes the log digest, exact tool versions, coverage units and artifact metadata.

- Header acceptance and negative field paths
- Exhausted header receive counter
- Raw stream exact-extent and zeroization
- Diagnostic lookup bounds
- Logger lifecycle, retained output and disable
- Invalid logger write status and file preservation
- Uninitialized pool disposal contract
- Connection pool reservation and release

## Fixed handshake model

| Contract | CBMC assertion | Result |
|---|---|---|
| `BMC-TIME-VALID` | `main.assertion.1` | Pass |
| `BMC-KEX-HEADER-ACCEPT` | `main.assertion.2` | Pass |
| `BMC-KEX-RXSEQ-UPDATE` | `main.assertion.3` | Pass |

CBMC recorded 902 generated properties and zero failures, including the three assertions above in the total. The model fixes the handshake inputs and checks the specified state transition.

## Evidence integrity

QRCS verified 13 member checksums for [artifact 17953339686](https://github.com/QRCS-CORP/QSMS/actions/runs/52055026768/artifacts/17953339686). The archive digest is `sha256:cff52f31efd36b4d397518256904fd9584a381b108d8b16d3aae7a8448daa471`. The [execution inputs](../README.md) and [campaign register](../../../../campaign.json) preserve the mapping to the source and retained evidence.
