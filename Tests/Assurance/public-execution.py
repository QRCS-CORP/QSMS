"""
/* 2021-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */
"""

"""Collect scoped public evidence. Run only one job declared in the frozen register."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from contextlib import ExitStack

root = Path(__file__).resolve().parents[2]
os.chdir(root)
here = Path("Tests/Assurance")
plan = json.loads((here / "public-execution.json").read_text())
product = plan["product"]
src = Path("Source") / product
out = Path("evidence")
build = Path("work-public")


def digest(path):
    """Return the SHA-256 of an evidence file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(ok, reason):
    """Stop rather than award a partial or missing result."""
    if not ok:
        raise RuntimeError(reason)


def git(*args):
    """Inspect committed inputs without fetching a mutable ref."""
    return subprocess.check_output(["git", *args], text=True).strip()


def run(name, command, seconds=180, env=None):
    """Preserve command, status and output. A timeout or nonzero exit fails the job."""
    with (out / "commands.jsonl").open("a") as log:
        log.write(json.dumps([str(x) for x in command]) + "\n")
    path = out / name
    with path.open("wb") as stream:
        process = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, timeout=seconds, env=env)
    if process.returncode:
        print(path.read_text(errors="replace")[-1800:])
        raise RuntimeError(name + " exit " + str(process.returncode))
    return path


def connected(stack, family, address):
    """Allocate one connected TCP pair on a temporary local port only."""
    listener = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
    listener.settimeout(10)
    listener.bind((address, 0))
    listener.listen(1)
    client = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
    client.settimeout(10)
    client.connect(listener.getsockname())
    server = stack.enter_context(listener.accept()[0])
    listener.close()
    client.setblocking(True)
    server.setblocking(True)
    return client, server


def peers(exe):
    """Supply disjoint process descriptors. Never store credentials in artifacts."""
    with ExitStack() as stack:
        left, right = socket.socketpair()
        pair = (stack.enter_context(left), stack.enter_context(right))
        channels = [pair, connected(stack, socket.AF_INET, "127.0.0.1"),
                    connected(stack, socket.AF_INET, "127.0.0.1"),
                    connected(stack, socket.AF_INET, "127.0.0.1"),
                    connected(stack, socket.AF_INET6, "::1")]
        children = []
        try:
            for role in (0, 1):
                fds = [p[role].fileno() for p in channels]
                dest = stack.enter_context((out / f"role-{role}.log").open("wb"))
                env = dict(os.environ, LLVM_PROFILE_FILE=str(build / f"role-{role}-%p.profraw"),
                           ASAN_OPTIONS="detect_leaks=1:halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1")
                children.append(subprocess.Popen([exe, str(role), *map(str, fds)], pass_fds=fds,
                                                  stdout=dest, stderr=subprocess.STDOUT, env=env))
            for sockets in channels:
                for sock in sockets:
                    sock.close()
            deadline = time.monotonic() + 600
            codes = [p.wait(timeout=max(1, deadline - time.monotonic())) for p in children]
            require(codes == [0, 0], f"Endpoint exit codes {codes}")
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait()
    expected = plan["jobs"]["endpoints"]["groups"]
    for role in (0, 1):
        lines = (out / f"role-{role}.log").read_text().splitlines()
        names = expected if role == 0 else expected[:4]
        require(lines == [f"{product} independent endpoint qualification, role {role}",
                          *["PASS " + name for name in names], f"Summary {len(names)}/{len(names)}"],
                f"Unexpected role {role} diagnostics or group results")
    return {"groups": expected, "processes": 2, "address_families": ["IPv4", "IPv6"]}


def endpoints():
    """Instrument only the new endpoint and lifecycle workload."""
    qsc = Path(".qsc/Source/QSC")
    require(git("-C", ".qsc", "rev-parse", "HEAD") == plan["qsc"], "QSC revision")
    require(not git("-C", ".qsc", "status", "--porcelain"), "Modified dependency")
    cc = "clang-18"
    run("compiler.log", [cc, "--version"])
    run("coverage-tool.log", ["llvm-cov-18", "--version"])
    run("system.log", ["uname", "-a"])
    units = (Path("Tests") / "qsc-source-list.txt").read_text().splitlines()
    require(len(set(units)) == len(units) == 181, "Unexpected dependency inventory")
    flags = ["-std=gnu11", "-pthread", "-D_POSIX_C_SOURCE=200809L", "-O1", "-g",
             "-fno-omit-frame-pointer", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    objects = []
    for unit in units:
        obj = build / (unit + ".o")
        run(unit + ".log", [cc, *flags, "-I", qsc, "-c", qsc / unit, "-o", obj])
        objects.append(obj)
    lib = build / "libqsc.a"
    run("archive.log", ["ar", "rcs", lib, *objects])
    sources = sorted(src.glob("*.c"))
    require([x.name for x in sources] == plan["units"], "Protocol unit mismatch")
    exe = build / "public-endpoints"
    run("link.log", [cc, *flags, "-DDEBUG", "-D" + product + "_RATCHET_SYNC_INTEGRATION",
                     "-I", src, "-I", qsc, "-fprofile-instr-generate", "-fcoverage-mapping",
                     here / "public-endpoints.c", *sources, lib, "-Wl,--wrap=qsc_memutils_calloc",
                     "-lm", "-o", exe], 600)
    result = peers(exe)
    raw = sorted(build.glob("role-*.profraw"))
    require(len(raw) == 2, "One raw profile required per endpoint")
    data = out / "endpoints.profdata"
    run("merge.log", ["llvm-profdata-18", "merge", "-sparse", *raw, "-o", data])
    report = run("coverage.json", ["llvm-cov-18", "export", exe, "-instr-profile=" + str(data),
                                   "-ignore-filename-regex=Tests/|/\\.qsc/"])
    summary = json.loads(report.read_text())["data"][0]
    measured = {Path(x["filename"]).name for x in summary["files"]}
    require(set(plan["units"]) <= measured and summary["totals"]["lines"]["covered"] > 0,
            "Incomplete coverage inventory")
    require("public-endpoints.c" not in measured, "Fixture contaminates denominator")
    result.update(llvm=summary["totals"], binary_sha256=digest(exe), qsc_archive_sha256=digest(lib))
    return result


def reachability():
    """Check only the declared positive existence lemmas of the archived abstract model."""
    model = here / "qsmp-current.spthy"
    targets = plan["jobs"]["reachability"]["lemmas"]
    found = re.findall(r"^lemma (\w+):\s*exists-trace\b", model.read_text(), re.M)
    require(found == targets and found, "Unexpected trace declarations")
    run("version.log", ["tamarin-prover", "--version"])
    run("maude.log", ["maude", "--version"])
    for name in targets:
        path = run(name + ".log", ["tamarin-prover", "--prove=" + name, model], 900)
        output = path.read_text(errors="replace")
        require("wellformedness checks failed" not in output.lower(), "Model warning")
        require(re.search(r"^\s*" + re.escape(name) + r"\s*\(exists-trace\):\s*verified\b", output, re.M),
                "Missing verified positive trace for " + name)
    return {"verified_positive_traces": targets, "scope": "abstract model reachability only"}


def main():
    """Enforce the immutable checkout and save receipts even on a failed step."""
    out.mkdir(exist_ok=True)
    build.mkdir()
    job = sys.argv[1]
    receipt = {"job": job, "product": product, "status": "incomplete", "source": plan["source"],
               "trigger": os.environ["GITHUB_SHA"], "run": os.environ["GITHUB_RUN_ID"],
               "attempt": os.environ["GITHUB_RUN_ATTEMPT"], "image": os.environ.get("ImageVersion"),
               "manifest_sha256": digest(here / "public-execution.json")}
    try:
        require(job in plan["jobs"] and git("rev-parse", "HEAD") == receipt["trigger"], "Job or checkout")
        require(git("rev-parse", "HEAD^") == plan["source"], "Unexpected parent")
        require(git("rev-parse", "HEAD:" + str(src)) == plan["core_tree"], "Core mismatch")
        for path, expected in plan["inputs"].items():
            require(digest(Path(path)) == expected, "Input drift " + path)
        receipt["outcome"] = endpoints() if job == "endpoints" else reachability()
        receipt["status"] = "pass"
    finally:
        (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        hashes = [digest(p) + "  " + p.name for p in sorted(out.iterdir()) if p.is_file() and p.name != "SHA256SUMS"]
        (out / "SHA256SUMS").write_text("\n".join(hashes) + "\n")


if __name__ == "__main__":
    main()
