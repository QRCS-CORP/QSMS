#!/usr/bin/env python3
"""Execute one independent QSMP residual diagnostic group and preserve its records."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qsc", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=("sanitizers", "race", "coverage", "fuzz", "static"))
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--cc", default="clang-18")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    family = root.name.upper()
    if family not in ("QSMS", "QSMD"):
        parser.error("Checkout must be named QSMS or QSMD")
    mode = args.mode
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    qsc = args.qsc.resolve()
    src = root / "Source" / family
    fixtures = root / "Tests" / "Harness"
    own = root / "Tests" / "Assurance"
    p = family.lower()
    sources = [src / x for x in (["client.c", "qsms.c", "kex.c", "server.c", "logger.c", "connections.c"]
                                 if family == "QSMS" else ["client.c", "qsmd.c", "kex.c", "logger.c"])]
    base = ["-std=gnu11", "-O1", "-g", "-pthread", "-D_POSIX_C_SOURCE=200809L", "-fno-omit-frame-pointer"]
    cc = args.cc
    options = {"sanitizers": ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"],
               "race": ["-fsanitize=thread"],
               "coverage": ["-fprofile-instr-generate", "-fcoverage-mapping"],
               "fuzz": ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"],
               "static": []}[mode]
    env = dict(os.environ)
    env.update(ASAN_OPTIONS="detect_leaks=1:halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1",
               TSAN_OPTIONS="halt_on_error=1:exitcode=66", LLVM_PROFILE_FILE=str(out / "%m-%p.profraw"))
    records = []

    def run(name, argv, timeout=300, stdout_path=None):
        log = out / (name + ".log")
        rec = {"id": name, "argv": list(map(str, argv)), "exit": None, "timeout_seconds": timeout}
        records.append(rec)
        print(name + ": " + shlex.join(rec["argv"]), flush=True)
        with log.open("wb") as f:
            f.write((shlex.join(rec["argv"]) + "\n").encode())
            f.flush()
            try:
                if stdout_path is None:
                    result = subprocess.run(rec["argv"], stdout=f, stderr=subprocess.STDOUT, env=env, timeout=timeout)
                else:
                    with stdout_path.open("wb") as dest:
                        result = subprocess.run(rec["argv"], stdout=dest, stderr=f, env=env, timeout=timeout)
                rec["exit"] = result.returncode
            except subprocess.TimeoutExpired:
                rec["exit"] = 124
                f.write(b"\nExecution timed out.\n")
        if rec["exit"] != 0:
            print(f"[FAIL] {name} exit={rec['exit']}; diagnostic tail:", flush=True)
            print("\n".join(log.read_text(errors="replace").splitlines()[-100:]), flush=True)
        return rec["exit"] == 0

    def require(name, argv, timeout=300, stdout_path=None):
        if not run(name, argv, timeout, stdout_path):
            raise RuntimeError(name + " failed; inspect " + str(out / (name + ".log")))

    def defs(profile=None, sync=False):
        result = []
        if sync:
            result.append("-D" + family + "_RATCHET_SYNC_INTEGRATION")
        result.append("-D" + family + "_KEX_TEST_ENABLED")
        if profile is not None:
            result.append("-D" + family + "_PRIVATE_PROFILE=" + str(profile))
        return result

    def build_qsc():
        obj = out / "qsc-objects"
        obj.mkdir(exist_ok=True)
        units = [s.strip() for s in (root / "Tests" / "qsc-source-list.txt").read_text().splitlines() if s.strip()]
        if len(set(units)) != len(units):
            raise RuntimeError("Duplicate QSC inventory entries")
        instrument = options if mode in ("fuzz", "sanitizers", "race") else []
        if mode == "fuzz":
            instrument = instrument + ["-fsanitize=fuzzer-no-link"]
        def compile_unit(unit):
            return run("qsc-" + Path(unit).stem, [cc, *base, *instrument, "-I", qsc,
                       "-c", qsc / unit, "-o", obj / (Path(unit).stem + ".o")])
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(compile_unit, units))
        if not all(results):
            raise RuntimeError("QSC compilation failed")
        lib = out / "libqsc.a"
        require("archive-qsc", ["ar", "rcs", lib, *sorted(obj.glob("*.o"))])
        return lib

    def build(name, test, configuration, extra=()):
        binary = out / name
        require(name + "-build", [cc, *base, *options, *extra, *configuration, "-I", src, "-I", qsc,
                                 test, *sources, library, "-lm", "-o", binary])
        return binary

    def execute(name, test, configuration, extra=()):
        binary = build(name, test, [*configuration, "-DDEBUG"], extra)
        require(name + "-runtime", [binary], 600)
        log = (out / (name + "-runtime.log")).read_text(errors="replace")
        m = re.search(r"Summary: (\d+) PASS / (\d+) FAIL", log)
        n = re.search(r"Summary: (\d+)/(\d+) passed", log)
        if not ((m and int(m[1]) > 0 and int(m[2]) == 0) or (n and int(n[1]) > 0 and n[1] == n[2])):
            raise RuntimeError(name + " did not report a passing test summary")
        return binary

    status = "incomplete"
    try:
        require("compiler-version", [cc, "--version"])
        require("dependency-revision", ["git", "-C", qsc, "rev-parse", "HEAD"])
        require("product-revision", ["git", "-C", root, "rev-parse", "HEAD"])
        if mode == "static":
            for config, configuration in [("legacy", defs()), ("synchronized", defs(sync=True)),
                                          ("extended-frodo", defs(1, True)), ("extended-hqc", defs(12, True))]:
                configurations = [*configuration, "-I", src, "-I", qsc]
                for source in sources:
                    require(config + "-" + source.stem, [cc, "--analyze", *base, *configurations,
                             "-Xanalyzer", "-analyzer-output=text", source])
            status = "diagnostics-collected"
        else:
            library = build_qsc()
            binaries = []
            if mode == "fuzz":
                corpus = out / "corpus"
                corpus.mkdir(exist_ok=True)
                seed = build("parser-seed", own / "parser-seed.c", defs(), ["-fsanitize=fuzzer-no-link"])
                require("seed-generation", [seed], stdout_path=corpus / "credential")
                if (corpus / "credential").stat().st_size == 0:
                    raise RuntimeError("Empty fuzz seed")
                binary = build("parser-fuzz", own / "parser-fuzz.c", defs(), ["-fsanitize=fuzzer"])
                require("parser-fuzz-runtime", [binary, corpus, "-seed=24301", "-max_total_time=1800", "-timeout=10",
                         "-max_len=65536", "-artifact_prefix=" + str(out) + "/"], 1920)
            elif mode == "race":
                binaries.append(execute("synchronized", fixtures / (p + "-synchronized.c"), defs(sync=True)))
            else:
                binaries.append(execute("packet-security", own / "packet-security.c", defs()))
                auxiliary_link = ["-Wl,--wrap=qsc_memutils_secure_erase"] if family == "QSMS" else []
                binaries.append(execute("auxiliary-security", own / "auxiliary-security.c", defs(sync=True), auxiliary_link))
                binaries.append(execute("legacy", fixtures / (p + "-legacy.c"), defs()))
                binaries.append(execute("synchronized", fixtures / (p + "-synchronized.c"), defs(sync=True)))
                for profile in (1, 6, 7, 12):
                    binaries.append(execute("profile-" + str(profile), fixtures / (p + "-profile.c"), defs(profile, True)))
                if family == "QSMD":
                    binaries.append(execute("responder-12", fixtures / "qsmd-responder.c", defs(12, True)))
                if mode == "coverage":
                    profiles = sorted(out.glob("*.profraw"))
                    if not profiles:
                        raise RuntimeError("No raw LLVM coverage")
                    data = out / "merged.profdata"
                    require("merge-coverage", ["llvm-profdata-18", "merge", "-sparse", *profiles, "-o", data])
                    objects = [a for b in binaries[1:] for a in ("-object", str(b))]
                    covargs = [str(binaries[0]), *objects, "-instr-profile=" + str(data), "-ignore-filename-regex=(/Tests/|/QSC/Source/QSC/)"]
                    require("coverage-summary", ["llvm-cov-18", "report", *covargs])
                    require("coverage-json", ["llvm-cov-18", "export", *covargs], stdout_path=out / "coverage.json")
                    status = "coverage-collected"
            if status == "incomplete":
                status = "execution-complete"
    finally:
        data = {"mode": mode, "family": family, "status": status, "commands": records,
                "qsc_archive_sha256": hashlib.sha256(library.read_bytes()).hexdigest() if "library" in locals() else None}
        (out / "results.json").write_text(json.dumps(data, indent=2) + "\n")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
