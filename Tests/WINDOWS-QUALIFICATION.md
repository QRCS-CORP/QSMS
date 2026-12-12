# QSMP-05 Windows native qualification — QSMS

This CMake/CTest suite builds the native Simplex protocol with MSVC x64, alongside a pinned QSC checkout. It invokes separately named, sequential C test functions covering the authenticated in-memory key exchange, verification-credential serialization, and synchronized-owner invalid-input rejection.

Each of 12 Frodo/HQC compile-time profiles is compiled as an independent executable with its own configuration and status. Legacy baseline is tested separately. The GitHub Actions job matrices divide profiles into 1–3, 4–6, 7–9 and 10–12, and retain CTest logs on failure or completion.

The existing POSIX IPv4/IPv6, threading, live ratchet, and concurrency harnesses are **not** run by this Windows gate. They remain covered by Linux qualification, but need a separate Windows port and execution before full cross-platform equivalence can be claimed. A passing Windows CTest run is not evidence for that unexecuted scope.

Local invocation:

```powershell
cmake -S . -B build/windows -G "Visual Studio 17 2022" -A x64 -DQSMP_BUILD_NATIVE_TESTS=ON '-DQSMP_NATIVE_PROFILE_LIST=1;2;3'
cmake --build build/windows --config Release --parallel 2
ctest --test-dir build/windows -C Release --output-on-failure --timeout 300
```
