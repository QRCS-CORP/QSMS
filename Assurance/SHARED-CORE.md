# Shared native protocol and test assurance (QSMS)

The native C/header files and ten common native test/build paths are synchronized with the corresponding **QSMSE** SDK development candidate. The public edition additionally contains supplemental assurance harnesses. The FrodoKEM-SHAKE and HQC
profile selections (`QSMS_PRIVATE_PROFILE=1..12`) are included in both
public and commercial protocol cores. The historical `PRIVATE` identifier is
retained solely for API compatibility and does not restrict public compilation.

[Original QSMP-04D 12-profile campaign](Components/Protocol/QSMP-04D-QSC8-Private-Simplex/README.md)
retains its historic name and source provenance; it was executed against the
SDK development candidate *before* this public source copy. Results from the
new public-source executions are stored in
[`QSMP-Public-Profile-Parity/`](Components/Protocol/QSMP-Public-Profile-Parity/README.md).
The two forms of evidence are not conflated.

The archived profile-parity campaign is a Linux source/behaviour record. See the [integrated engineering review](EngineeringReview.md) for subsequent hosted Windows and public residual qualification.
