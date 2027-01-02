# QSMS protocol evidence

QSMP Simplex carries encrypted traffic between a client and an authenticated server. The records answer three different questions.

| Question | Result |
|---|---|
| Did the repaired implementation handle boundary cases? | 8/8 groups passed, including rejection of an exhausted counter and invalid logger input. CBMC verified three assertions on one fixed handshake. |
| Could two processes resume traffic after a key change? | Six distinct groups passed across the two roles. The peers used the same code on one host and changed keys symmetrically. |
| Could the initial exchange complete in the symbolic model? | Tamarin verified **4/4** declarations. The model admits a completed exchange, ties client acceptance to a prior server commitment, protects the modeled client key under the stated disclosure assumptions and rules out duplicate client acceptance. |

## Integrated records

The [repair results](QSMP-PA-03/Results/README.md) trace the integrated behavior to its hosted job. The [baseline ledger](QSMP-PA-02/Results/README.md) provides the earlier environment and control results. The [acceptance record](../../README.md) defines how these measurements apply.

The [endpoint receipt](QSMP-Public/Results/endpoints.json) lists the six distinct groups, role checks, sanitizer findings and coverage denominators. The [reachability record](QSMP-Public/Results/reachability.json) separates the original interruption, first recovery and final results for each selected declaration.

The [initial exchange receipt](QSMP-Public/Results/initial-kex.json) records 4 of 4 verified declarations on a separate model. See the [scope decision](../../README.md#initial-key-exchange) for the event definitions and limits.

## Historical records

- [QSMP-04B-Restoration](QSMP-04B-Restoration/README.md)
- [QSMP-04D-Public-Baseline](QSMP-04D-Public-Baseline/README.md)
- [QSMP-04D-QSC8-Private-Simplex](QSMP-04D-QSC8-Private-Simplex/README.md)
- [QSMP-06-CI-Qualification](QSMP-06-CI-Qualification/README.md)
- [QSMP-Current-Linux-QSC8](QSMP-Current-Linux-QSC8/README.md)
- [QSMP-Public-Profile-Parity](QSMP-Public-Profile-Parity/README.md)

The archived records retain their original source and dependency identities. Their counts remain separate from the current repair results.
