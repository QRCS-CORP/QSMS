# Shared native protocol and test assurance (QSMS)

The source files in `Source/QSMS/` and `Tests/` are synchronized with the
corresponding **QSMSE** SDK development candidate. The FrodoKEM-SHAKE and HQC
profile selections (`QSMS_PRIVATE_PROFILE=1..12`) are included in both
public and commercial protocol cores. The historical `PRIVATE` identifier is
retained solely for API compatibility and does not restrict public compilation.

[Original QSMP-04D 12-profile campaign](Components/Protocol/QSMP-04D-QSC8-Private-Simplex/README.md)
retains its historic name and source provenance; it was executed against the
SDK development candidate *before* this public source copy. Results from the
new public-source executions are stored in
[`QSMP-Public-Profile-Parity/`](Components/Protocol/QSMP-Public-Profile-Parity/README.md).
The two forms of evidence are not conflated.

The included tests are local Linux-only code/behaviour checks. They do not
establish Windows/MSVC, cross-host, ARM, full QSC-instrumented sanitizer,
formal revised-wire security or FIPS certification.
