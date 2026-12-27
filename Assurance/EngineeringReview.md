# QSMS engineering review

[Integration commit](https://github.com/QRCS-CORP/QSMS/commit/498f38131da9aad6298a7340c9b1b3f1648ea51f) applies the three reviewed production changes to [the previous baseline](https://github.com/QRCS-CORP/QSMS/commit/b225af738c1680882e01087cfdd58718e681c08a). The logger rejects invalid writes. The receive path preserves the exhausted sequence counter. The header documents the return status. Public declarations, the wire format and profile selection are unchanged.

The native and analytical workflows compare their protected inputs with `498f38131da9aad6298a7340c9b1b3f1648ea51f`. The [source ledger](source-identity.json) shows that every production blob matches the [qualified candidate](https://github.com/QRCS-CORP/QSMS/commit/9a70bc28a05c798c9ac76c97725a69b6c711e986). The [repair receipt](Components/Protocol/QSMP-PA-03/Results/repairs.json) identifies the fixtures used on that candidate. The integration retains the existing main-branch test harnesses and build configuration.

## Earlier native qualification

| Scope | Hosted result | Run |
|---|---|---|
| Linux GCC native scalar | 1/1 job passed | [49022508793](https://github.com/QRCS-CORP/QSMS/actions/runs/49022508793) |
| Windows MSVC x64, 12 profiles in four batches | 4/4 jobs passed | [49022508691](https://github.com/QRCS-CORP/QSMS/actions/runs/49022508691) |
| Native build on Linux, Windows and macOS | 3/3 jobs passed | [49022508705](https://github.com/QRCS-CORP/QSMS/actions/runs/49022508705) |
| Public residual assurance | 6/6 jobs passed | [51850333166](https://github.com/QRCS-CORP/QSMS/actions/runs/51850333166) |

At [the native revision](https://github.com/QRCS-CORP/QSMS/commit/6ad2c044f0641e0c2727e7c2cb2ef946d770262f), Linux recorded 17 named groups and Windows recorded 16 in-memory CTest executions across twelve synchronized profiles and four legacy runs. The build matrix records compilation separately. The six residual jobs used the [PA-02 baseline](Components/Protocol/QSMP-PA-02/README.md). Windows network transport and cross-host behavior remain outside those in-memory results.

The [assurance decision](README.md) records applicable findings, coverage and remaining requirements.
