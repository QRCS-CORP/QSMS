# QSMS native build and test quick start

[README](../README.md) | [Assurance](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/README.md) | [Tests](../Tests/README.md)

Use a trusted checkout of `QRCS-CORP/QSC` at exact commit `1a84e4d21b39bca680b08a7ce67c4ed185c7426b` in `dependency/QSC`. This is a **native protocol evaluation** recipe, not a commercial SDK installation.

## Windows / Visual Studio 2022 x64

```powershell
cmake -S . -B build/windows -G 'Visual Studio 17 2022' -A x64 -DQSMP_BUILD_NATIVE_TESTS=ON -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded '-DQSMP_NATIVE_PROFILE_LIST=1;2;3' -DFETCHCONTENT_SOURCE_DIR_QSC="$(Resolve-Path dependency/QSC)"
cmake --build build/windows --config Release --parallel 2
ctest --test-dir build/windows -C Release --output-on-failure --timeout 300 --parallel 1
```

Repeat with `4;5;6`, `7;8;9` and `10;11;12` for every compile-time profile. The CMake-generated Visual Studio solution contains the CTest executables. The legacy baseline is repeated in each batch.

## Linux GCC scalar

```bash
bash Tests/build-qsc-linux.sh dependency/QSC/Source/QSC build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include dependency/QSC/Source/QSC --qsc-library build/qsc/libqsc8.a --out build/native-assurance --profiles representative
```

Use `--profiles all` for the extended Linux suite and preserve per-case exit statuses. See [current CI qualification](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/README.md) for measured coverage and exclusions. Public source is research/evaluation only under the repository's QRCS-PREL license.
