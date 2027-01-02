# QSMS source and evidence reuse

A product that embeds QSMP Simplex can cite the native tests when its copies of the measured files and their operating conditions match. The client checks the server against a trusted verification key. The application identifies and authorizes the client.

For example, the [repair job](Components/Protocol/QSMP-PA-03/Results/README.md) exercised receipt of a valid header with an exhausted counter. The receiver preserved its state. All 8 groups passed. A wrapper that supplies a buffer must still meet the [calling contract](README.md#owner-decisions). Matching C files cannot show how a wrapper sizes that buffer.

## Comparison procedure

Compare every path and blob with the source record below. Check the QSC revision, selected profile, synchronization mode, compiler settings and execution environment before citing the original job. Count each result once.

The qualified public core is `Source/QSMS` at [`498f38131da9`](https://github.com/QRCS-CORP/QSMS/commit/498f38131da9aad6298a7340c9b1b3f1648ea51f). Its Git tree is `b8513e550aa1ba018072b27217ff896bf25f43b7`. The [source identity](source-identity.json) lists all 19 files, including build project metadata.

Reuse the [repair evidence](Components/Protocol/QSMP-PA-03/README.md) when the consuming edition has the same source tree, dependencies, compilation settings and relevant runtime assumptions. Preserve the original job identifiers. A matching tree does not establish the behavior of wrappers, ABI consumers, integration examples or packaging.

The [earlier comparison](Components/Protocol/QSMP-06-CI-Qualification/README.md) describes the revisions named in that receipt. The current identity record compares the public integration with the tested candidate.
