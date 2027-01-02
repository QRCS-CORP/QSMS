# QSMS native protocol qualification

QSMP Simplex exchanges encrypted records between a client and a server. The client checks the server against a trusted verification key. The application identifies and authorizes the client. The [native harnesses](Harness/) exercise the exchange and key updates. The public implementation and its SDK share the native core. Each distribution also has its own checks.

## Recorded results

| Environment | Method and result |
|---|---|
| [Linux](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/linux-gcc-x64.log) | GCC passed 17/17 groups across the legacy, synchronized and first profile builds. The synchronized tests include live communication. |
| [Windows](WINDOWS-QUALIFICATION.md) | MSVC passed 16/16 in-memory executions. Four runs repeated the legacy configuration alongside twelve different profiles. |

These earlier results belong to the [QSMP-06 revisions](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/README.md). See the [assurance assessment](../Assurance/README.md) for later results and the limits on reuse. The commands below describe the local procedure.

## Run on Linux

```bash
bash Tests/build-qsc-linux.sh /path/to/QSC/source build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include /path/to/QSC/source \
  --qsc-library build/qsc/libqsc8.a --out build/native-assurance \
  --profiles representative
```

`--profiles baseline` executes the legacy and synchronized suites; `representative`
adds the first FrodoKEM/ML-DSA profile; `all` executes all 12 FrodoKEM/HQC profiles.
Duplex `all` additionally executes responder-origin ratchet cases for profiles
1, 7 and 12. Large profiles may need increased `--timeout`; individual ranges
can be selected using `--first-profile` and `--last-profile`.

Every case is separately compiled and executed with an explicit exit status,
per-test PASS/FAIL diagnostics and a machine-readable `results.json` receipt.
`--sanitizers` instruments the native protocol and C fixture, **not** the
separately built QSC dependency. Test results are qualified only for the stated
OS, compiler, source, dependency and hardware profile. The legacy
`*_PRIVATE_PROFILE` macro spelling is intentionally retained for API stability;
these selectors can be compiled in both public and commercial distributions.
