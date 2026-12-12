# QSMP native protocol qualification

The native protocol implementation and this entire `Tests/` directory are shared
between the public proof-of-concept protocol and the corresponding SDK version.
`Tests/Harness/` contains the active named C tests; immutable originals and prior
execution logs remain under `Assurance/Components/Protocol/`.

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
