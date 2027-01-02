# Simplex synchronization restoration

Stage 04B reconstructed the synchronized key update on the `QSMS(1).zip` baseline. With the option enabled, the client and server could request updates at the same time. The fixture crossed requests, checked automatic updates, sent binary traffic over IPv4 and IPv6, and exercised concurrent clients. It also checked that invalid control messages and late sends did not advance the session improperly.

**All 11 synchronized groups passed in the ordinary build and all 11 passed with sanitizer checks.** The [legacy exchange](Results/legacy-kex-result.log) also passed its single check. Address, undefined behavior and leak checks covered the protocol and fixtures. QSC was outside the instrumentation.

The [outputs](Results/) and [restoration notes](Provenance/README.md) document a reconstruction of an earlier public revision. Only the [assessment](../../../README.md) describes the later integrated product.
