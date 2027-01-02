# QSMS repair results

All 8 groups passed in [one hosted job](https://github.com/QRCS-CORP/QSMS/actions/runs/52055026768/job/160954718894). The [receipt](repairs.json) includes the log digest, exact tool versions, coverage units and artifact metadata.

The fixture checked the following operations in the synchronized Simplex build. Each row represents one passing group.

| Operation | Observed behavior |
|---|---|
| Header fields | The fixture accepted the valid header and rejected the invalid field combinations it supplied. |
| Receive counter | At the maximum counter value, an otherwise valid header returned `qsms_error_channel_down`. Receive state stayed unchanged. |
| Packet conversion | A packet made the round trip with exactly the required buffer sizes. The clearing check passed. The [caller](../../../../README.md#owner-decisions) still supplies the complete header, payload and writable space. |
| Diagnostic lookup | The fixture checked the lookup limits and obtained the expected responses at the tested boundaries. |
| Logging lifecycle | The fixture checked valid output, retention and disabled logging. |
| Invalid writes | The logger refused empty and oversized messages and left the length unchanged. |
| Pool initialization | Disposal respected the guard on an uninitialized pool. |
| Pool ownership | The fixture reserved and released a connection slot. |

## Fixed handshake model

CBMC checked a valid timestamp, acceptance of the corresponding handshake header and the resulting receive sequence update. It used an unwind bound of five with unwinding assertions. These checks describe one state transition. The [symbolic exchange](../../../../README.md#initial-key-exchange) has a separate model and verdict.

| Contract | CBMC assertion | Result |
|---|---|---|
| `BMC-TIME-VALID` | `main.assertion.1` | Pass |
| `BMC-KEX-HEADER-ACCEPT` | `main.assertion.2` | Pass |
| `BMC-KEX-RXSEQ-UPDATE` | `main.assertion.3` | Pass |

CBMC recorded 902 generated properties and zero failures, including the three assertions above in the total. The model fixes the handshake inputs and checks the specified state transition.

## Evidence integrity

QRCS verified 13 member checksums for [artifact 17953339686](https://github.com/QRCS-CORP/QSMS/actions/runs/52055026768/artifacts/17953339686). The archive digest is `sha256:cff52f31efd36b4d397518256904fd9584a381b108d8b16d3aae7a8448daa471`. The [execution inputs](../README.md) and [campaign register](../../../../campaign.json) preserve the mapping to the source and retained evidence.
