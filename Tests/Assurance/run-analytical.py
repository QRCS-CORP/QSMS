#!/usr/bin/env python3
"""Run distinct protocol analytical controls, preserving commands and raw diagnostics."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess


def binsec_result(log):
    """Accept only a secure, completed relational exploration with explicit path counters."""
    verdict = re.search(r"(?m)^\[checkct:result\]\s+Program status is\s*:\s*(\w+)\b", log)
    counters = {}
    for name in ("total paths", "completed/cut paths", "pending paths", "discontinued paths",
                 "failed assertions", "max path depth"):
        match = re.search(r"(?m)^[ \t]*" + re.escape(name) + r"[ \t]+(\d+)[ \t]*$", log)
        counters[name] = int(match[1]) if match else None
    status = verdict[1] if verdict else None
    accepted = (status == "secure" and counters["completed/cut paths"] is not None
                and counters["completed/cut paths"] > 0 and counters["pending paths"] == 0
                and counters["discontinued paths"] == 0 and counters["failed assertions"] == 0
                and counters["total paths"] == counters["completed/cut paths"]
                and counters["max path depth"] is not None
                and "threat to completeness" not in log.lower()
                and "exploration is incomplete" not in log.lower())
    return {"status": status, "accepted": accepted, "counters": counters}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", required=True, choices=("fault-state", "cbmc", "timing", "binary", "formal"))
    parser.add_argument("--qsc", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--dudect", type=Path)
    parser.add_argument("--smoke", action="store_true", help="Build-only or deliberately limited diagnostic; never qualification")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    family = root.name.upper()
    if family not in ("QSMS", "QSMD"):
        parser.error("Checkout directory must match the product")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    qsc = args.qsc.resolve()
    src = root / "Source" / family
    own = root / "Tests" / "Assurance"
    sources = [src / x for x in (["client.c", "qsms.c", "kex.c", "server.c", "logger.c", "connections.c"]
                               if family == "QSMS" else ["client.c", "qsmd.c", "kex.c", "logger.c"])]
    defs = ["-D" + family + "_RATCHET_SYNC_INTEGRATION", "-DDEBUG"]
    base = ["-std=gnu11", "-pthread", "-D_POSIX_C_SOURCE=200809L", "-I", str(src), "-I", str(qsc)]
    records = []
    env = dict(os.environ)
    env.update(ASAN_OPTIONS="detect_leaks=1:halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")

    def run(name, command, seconds=300):
        argv = list(map(str, command))
        log = out / (name + ".log")
        rec = {"id": name, "argv": argv, "timeout_seconds": seconds, "exit": None}
        records.append(rec)
        with log.open("wb") as f:
            f.write((shlex.join(argv) + "\n").encode())
            f.flush()
            try:
                rec["exit"] = subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT,
                                             timeout=seconds, env=env).returncode
            except subprocess.TimeoutExpired:
                rec["exit"] = 124
                f.write(b"\nExecution timed out.\n")
        if rec["exit"] != 0:
            print(f"[FAIL] {name}: exit {rec['exit']}", flush=True)
            print("\n".join(log.read_text(errors="replace").splitlines()[-100:]), flush=True)
        else:
            print("[OK] " + name, flush=True)
        return rec["exit"], log

    def require(name, argv, seconds=300):
        rc, path = run(name, argv, seconds)
        if rc != 0:
            raise RuntimeError(name + " failed; inspect " + str(path))
        return path.read_text(errors="replace")

    def build_qsc(cc, flags):
        obj = out / "qsc-objects"
        obj.mkdir(exist_ok=True)
        units = [x.strip() for x in (root / "Tests" / "qsc-source-list.txt").read_text().splitlines() if x.strip()]
        if len(set(units)) != len(units):
            raise RuntimeError("Duplicate QSC inventory")
        def compile_unit(unit):
            return run("qsc-" + Path(unit).stem, [cc, *base, *flags, "-c", qsc / unit,
                "-o", obj / (Path(unit).stem + ".o")])[0]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(compile_unit, units))
        if any(results):
            raise RuntimeError("QSC compilation failed")
        library = out / "libqsc.a"
        require("archive", ["ar", "rcs", library, *sorted(obj.glob("*.o"))])
        return library

    def build(name, cc, flags, inputs, extra=()):
        binary = out / name
        require(name + "-build", [cc, *base, *defs, *flags, *extra, *inputs, "-lm", "-o", binary], 600)
        return binary

    status = "incomplete"
    metrics = {}
    try:
        require("qsc-revision", ["git", "-C", qsc, "rev-parse", "HEAD"])
        require("protocol-revision", ["git", "-C", root, "rev-parse", "HEAD"])
        if args.mode == "fault-state":
            cc = "clang-18"
            flags = ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined",
                     "-fno-sanitize-recover=all", "-fsanitize=fuzzer-no-link"]
            require("clang-version", [cc, "--version"])
            library = build_qsc(cc, flags)
            fault = build("fault-security", cc, flags, [own / "fault-security.c", *sources, library],
                    ["-Wl,--wrap=qsc_memutils_malloc", "-Wl,--wrap=qsc_acp_generate", "-Wl,--wrap=qsc_socket_send"])
            log = require("fault-runtime", [fault], 600)
            if "Summary: 5/5 passed" not in log:
                raise RuntimeError("Fault fixture did not report five passing groups")
            fuzz = build("state-fuzz", cc, flags, [own / "state-fuzz.c", *sources, library], ["-fsanitize=fuzzer"])
            corpus = out / "state-corpus"
            corpus.mkdir(exist_ok=True)
            # Each seed contains a role byte and up to four bounded control records.
            (corpus / "zero").write_bytes(bytes(49))
            (corpus / "ones").write_bytes(bytes([1]) * 49)
            (corpus / "ascending").write_bytes(bytes(range(49)))
            def control(operation, kind=1):
                return bytes([2, operation, kind, 0]) + (1).to_bytes(8, "big")
            (corpus / "valid-prepare").write_bytes(bytes([1]) + control(2))
            (corpus / "intent-drained").write_bytes(bytes([0]) + control(1) + control(3))
            (corpus / "replay-prepare").write_bytes(bytes([1]) + control(2) + control(2))
            if family == "QSMD":
                (corpus / "asymmetric-prepare").write_bytes(bytes([1]) + control(2, 2))
            budget = 10 if args.smoke else 1800
            log = require("state-fuzz-runtime", [fuzz, corpus, "-seed=24302", f"-max_total_time={budget}",
                          "-timeout=10", "-max_len=49", "-artifact_prefix=" + str(out) + "/"], budget + 180)
            if "DONE" not in log:
                raise RuntimeError("Fuzzer did not report completed run")
            metrics["fault_groups"] = 5
            metrics["state_fuzz_seconds"] = budget
        elif args.mode == "cbmc":
            require("cbmc-version", ["cbmc", "--version"])
            command = ["cbmc", "-I", src, "-I", qsc, *defs, own / "packet-bmc.c", src / (family.lower() + ".c"),
                       "--function", "main", "--bounds-check", "--pointer-check", "--signed-overflow-check",
                       "--unsigned-overflow-check", "--unwind", "5", "--unwinding-assertions"]
            log = require("packet-proof", command, 900)
            if "VERIFICATION SUCCESSFUL" not in log or "VERIFICATION FAILED" in log:
                raise RuntimeError("CBMC did not conclusively verify the selected assertions")
        elif args.mode == "timing":
            if args.dudect is None:
                parser.error("--dudect is required for timing")
            cc = "gcc"
            flags = ["-O2", "-ffunction-sections", "-fdata-sections"]
            require("gcc-version", [cc, "--version"])
            library = build_qsc(cc, flags)
            cpu = min(os.sched_getaffinity(0))
            measurements = []
            for role in ("coordinator", "responder"):
                extra = ["-I", str(args.dudect.resolve()), "-Wl,--gc-sections"]
                if role == "responder":
                    extra.append("-DQSMP_TIMING_RESPONDER")
                binary = build("timing-" + role, cc, flags, [own / "ratchet-timing.c", *sources[1:], library], extra)
                require("timing-" + role + "-disassembly", ["objdump", "-d", binary])
                if args.smoke:
                    continue
                for trial in range(1, 4):
                    log = require(f"timing-{role}-{trial}", ["taskset", "-c", str(cpu), "stdbuf", "-oL", binary], 1200)
                    counts = re.findall(r"QSMP raw retained samples: ([0-9]+)", log)
                    t_values = [abs(float(t)) for t in re.findall(r"max t:\s*([+-]?\d+(?:\.\d+)?)", log)]
                    if not counts or int(counts[-1]) < 1000000 or not t_values or max(t_values) >= 10.0:
                        raise RuntimeError("Timing sample floor or maximum t criterion not met")
                    measurements.append({"role": role, "trial": trial, "raw_retained": int(counts[-1]), "peak_abs_t": max(t_values)})
            metrics["measurements"] = measurements
        elif args.mode == "binary":
            require("binsec-version", ["opam", "exec", "--", "binsec", "-version"])
            flags = ["-m32", "-O2", "-fno-pie", "-no-pie", "-fno-stack-protector", "-fno-builtin",
                     "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections"]
            # Fixed public-length loops and state initialization exceed BINSEC's default depth.
            depth_limit = 100000
            binary_results = []
            metrics["binary"] = {"depth_limit": depth_limit, "roles": binary_results}
            for role in ("coordinator", "responder"):
                extra = ["-DQSMP_BINARY_RESPONDER"] if role == "responder" else []
                # Link the real profile identifier from the production core; unused sections are discarded.
                binary = build("binary-" + role, "gcc", flags, [own / "ratchet-binary.c",
                               own / "ratchet-boundaries.c", src / (family.lower() + ".c")], extra)
                hdr = require("binary-" + role + "-elf", ["readelf", "-h", binary])
                if "ELF32" not in hdr or "Intel 80386" not in hdr:
                    raise RuntimeError("Unexpected relational binary architecture")
                require("binary-" + role + "-symbols", ["nm", "-S", binary])
                require("binary-" + role + "-disassembly", ["objdump", "-d", binary])
                require("binary-" + role + "-runtime", [binary])
                rc, log_path = run("binary-" + role + "-relational", ["opam", "exec", "--", "binsec", "-sse",
                                   "-checkct", "-sse-depth", str(depth_limit), "-sse-script",
                                   own / "ratchet-checkct.cfg", binary], 1200)
                log = log_path.read_text(errors="replace")
                result = binsec_result(log)
                result["role"] = role
                result["exit"] = rc
                result["accepted"] = result["accepted"] and rc == 0
                binary_results.append(result)
                print(json.dumps(result, sort_keys=True), flush=True)
                if not result["accepted"]:
                    print("\n".join(log.splitlines()[-100:]), flush=True)
            if not all(result["accepted"] for result in binary_results):
                raise RuntimeError("BINSEC/Rel did not complete secure scoped analysis for both roles")
        else:
            require("tamarin-version", ["tamarin-prover", "--version"])
            model = own / "qsmp-current.spthy"
            expected = re.findall(r"^lemma ([A-Za-z0-9_]+):", model.read_text(), re.MULTILINE)
            if not expected:
                raise RuntimeError("No model lemmas")
            if args.smoke:
                log = require("tamarin-parse", ["tamarin-prover", model], 180)
                if "wellformedness checks failed" in log.lower():
                    raise RuntimeError("Tamarin model has unresolved wellformedness warnings")
            else:
                # One bounded run; timeout/attack/unresolved/warning remains open.
                log = require("tamarin-proof", ["tamarin-prover", "--prove", model], 2700)
                for lemma in expected:
                    if not re.search(r"^\s*" + re.escape(lemma) + r"\s*\([^\n]*\):\s*verified\b", log, re.MULTILINE):
                        raise RuntimeError("Unverified lemma " + lemma)
                if "WARNING: the following wellformedness checks failed" in log:
                    raise RuntimeError("Tamarin wellformedness warning")
            metrics["lemmas"] = expected
        status = "limited-smoke" if args.smoke else "execution-complete"
    finally:
        archive = out / "libqsc.a"
        (out / "results.json").write_text(json.dumps({"family": family, "mode": args.mode, "status": status,
            "metrics": metrics, "commands": records,
            "qsc_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest() if archive.exists() else None}, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
