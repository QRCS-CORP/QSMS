# QSMP Simplex profile qualification with QSC(8)

At stage 04D, the QSMSE candidate used twelve combinations of key encapsulation and signature algorithms. The client checks the server against a trusted verification key. The application identifies and authorizes the client.

The Linux x86-64 GCC suite checked the in-memory exchange, public credential encoding, private credential storage with boundary markers and authenticated IPv4 and IPv6 traffic before and after a confirmed symmetric key change. For profiles 1, 6 and 12, the extended suite also exercised crossed requests, automatic updates, multiple clients, invalid control messages and deadlines.

**60/60 profile groups and 33/33 additional groups passed.** The [run records](Results/) and [joint engineering notes](Provenance/README.md) identify the selected configurations. The protocol and fixtures ran with sanitizer checks. The QSC(8) static library was outside that instrumentation.

The results apply to the archived candidate. The [assessment](../../../README.md) identifies which later results apply to the integrated source. This archive establishes neither cross-platform equivalence nor SDK release readiness.
