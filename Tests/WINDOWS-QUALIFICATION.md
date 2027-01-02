# QSMS Windows native qualification

The Windows suite checks the QSMP Simplex handshake in memory. The client checks the server against a trusted verification key. The application identifies and authorizes the client. The C tests establish a session, check the encoding of public verification credentials and exercise rejection of invalid input to the synchronization code.

## Recorded outcome

On Windows Server 2022, MSVC x64 built one executable per FrodoKEM or HQC profile. Four batches covered profiles 1–3, 4–6, 7–9 and 10–12. Each batch included the legacy configuration.

**All 16 CTest executions passed across 13 distinct configurations.** The [Windows summaries](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/windows-msvc-x64.log) record the four batches. The [campaign record](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/README.md) identifies the tested revision and QSC dependency.

These checks establish in-memory behavior only. The [Linux procedures](README.md) cover separate socket, threading and live key update scenarios. Windows network behavior, concurrent sessions and SDK consumers require their own evidence.

## Local procedure for profiles 1–3

```powershell
cmake -S . -B build/windows -G "Visual Studio 17 2022" -A x64 -DQSMP_BUILD_NATIVE_TESTS=ON '-DQSMP_NATIVE_PROFILE_LIST=1;2;3'
cmake --build build/windows --config Release --parallel 2
ctest --test-dir build/windows -C Release --output-on-failure --timeout 300
```
