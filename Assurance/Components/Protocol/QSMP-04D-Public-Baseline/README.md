# QSMS legacy exchange and credential baseline

The public Simplex baseline used `QSMS(1).zip` and `QSC(8).zip` on Linux. The client checks the server against a trusted verification key. The application identifies and authorizes the client.

The fixture established an in-memory session and checked whether a certificate survived encoding and decoding. **Both groups passed.** The [execution log](Results/qsms-public-baseline-run.log) identifies the legacy profile. The [record](Results/test-records.json) preserves the run details.

This baseline covers those two operations. The [profile comparison](../QSMP-Public-Profile-Parity/README.md) and [integrated assessment](../../../README.md) describe the later configurations and live tests.
