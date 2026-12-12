#!/usr/bin/env python3
"""Run source-matched QSMP protocol qualification on Linux (QSC dependency external).

This driver builds one separately-named C test executable per protocol configuration.
The C test drivers invoke named tests explicitly; this tool iterates compilation
profiles, and never substitutes a successful compilation for a runtime pass.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', default='.', help='Repository root')
    ap.add_argument('--qsc-include', required=True, help='QSC header directory')
    ap.add_argument('--qsc-library', required=True, help='Compiled static QSC library')
    ap.add_argument('--compiler', default=os.environ.get('CC', 'gcc'))
    ap.add_argument('--out', default='build/native-qualification')
    ap.add_argument('--profiles', choices=['representative', 'all'], default='representative')
    ap.add_argument('--timeout', type=int, default=180)
    ap.add_argument('--first-profile', type=int, default=1)
    ap.add_argument('--last-profile', type=int, default=12)
    ap.add_argument('--sanitizers', action='store_true', help='Instrument protocol/test, not prebuilt QSC library')
    args = ap.parse_args()
    root = Path(args.repo).resolve()
    product = root.name.upper()
    if product == 'QSMSE':
        product = 'QSDSE'
    if product not in ('QSMS', 'QSMD', 'QSDSE', 'QSMDE'):
        ap.error('The repository root must be named QSMS, QSMD, QSDSE or QSMDE')
    family = 'QSMS' if product in ('QSMS', 'QSDSE') else 'QSMD'
    qsc_include = Path(args.qsc_include).resolve()
    qsc_library = Path(args.qsc_library).resolve()
    if not qsc_include.joinpath('qsccommon.h').is_file() or not qsc_library.is_file():
        ap.error('QSC headers or built library missing')
    src = root / 'Source' / family
    if not src.joinpath('client.c').is_file() or not src.joinpath('kex.c').is_file():
        ap.error('Missing protocol source; provide a complete source checkout plus staged files')
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    sources = [src / x for x in (
        ('client.c', 'qsms.c', 'kex.c', 'server.c', 'logger.c', 'connections.c') if family == 'QSMS'
        else ('client.c', 'qsmd.c', 'kex.c', 'logger.c')
    )]
    for x in sources:
        if not x.is_file():
            ap.error('Missing protocol source: ' + str(x))
    base_flags = ['-std=gnu11', '-O1', '-g', '-pthread', '-Wall', '-Wextra', '-Wpedantic',
                  '-DDEBUG', '-fno-pie', '-no-pie', '-D_POSIX_C_SOURCE=200809L']
    if args.sanitizers:
        base_flags += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
    cases = []
    harness = root / 'Assurance' / 'Components' / 'Protocol'
    if product == 'QSMS':
        cases += [
            ('legacy', harness / 'QSMP-04B-Restoration' / 'Harness' / 'test-legacy-QSMS.c', ['QSMS_KEX_TEST_ENABLED']),
            ('synchronized', harness / 'QSMP-04B-Restoration' / 'Harness' / 'test-sync-QSMS.c', ['QSMS_RATCHET_SYNC_INTEGRATION']),
        ]
    elif product == 'QSMD':
        cases += [
            ('legacy', harness / 'QSMP-04D-Public-Baseline' / 'Harness' / 'qsmd-baseline.c', ['QSMD_KEX_TEST_ENABLED']),
            ('synchronized', harness / 'QSMP-04D-Public-Baseline' / 'Harness' / 'qsmd-synchronized.c', ['QSMD_RATCHET_SYNC_INTEGRATION', 'QSMD_KEX_TEST_ENABLED'])
        ]
    elif product == 'QSDSE':
        test = harness / 'QSMP-04D-QSC8-Private-Simplex' / 'Harness' / 'qsms-private.c'
        for profile in range(args.first_profile, min(12, args.last_profile) + 1) if args.profiles == 'all' else (1,):
            cases.append((f'profile-{profile:02}', test,
                          ['QSMS_RATCHET_SYNC_INTEGRATION', 'QSMS_KEX_TEST_ENABLED', f'QSMS_PRIVATE_PROFILE={profile}']))
    elif product == 'QSMDE':
        test = harness / 'QSMP-04D-QSC8-Private-Duplex' / 'Harness' / 'qsmd-private.c'
        for profile in range(args.first_profile, min(12, args.last_profile) + 1) if args.profiles == 'all' else (1,):
            cases.append((f'profile-{profile:02}', test,
                          ['QSMD_RATCHET_SYNC_INTEGRATION', 'QSMD_KEX_TEST_ENABLED', f'QSMD_PRIVATE_PROFILE={profile}']))
        # Extended responder-origin ratchet tests use a dedicated main and direct C test calls.
        if args.profiles == 'all':
            test = harness / 'QSMP-04D-QSC8-Private-Duplex' / 'Harness' / 'qsmd-private-responder.c'
            for profile in (1, 7, 12):
                if not args.first_profile <= profile <= args.last_profile:
                    continue
                cases.append((f'responder-{profile:02}', test,
                              ['QSMD_RATCHET_SYNC_INTEGRATION', 'QSMD_KEX_TEST_ENABLED', f'QSMD_PRIVATE_PROFILE={profile}']))
    results = []
    total_pass = 0
    total_fail = 0
    for ident, test, defs in cases:
        if not test.is_file():
            print(f'[FAIL] Missing test fixture {test}', flush=True)
            total_fail += 1
            continue
        exe = out / (product.lower() + '-' + ident)
        command = [args.compiler, *base_flags, *('-D' + d for d in defs), '-I', str(src),
                   '-I', str(qsc_include), str(test), *(str(x) for x in sources),
                   str(qsc_library), '-lm', '-o', str(exe)]
        start = time.monotonic()
        build = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, timeout=args.timeout)
        (out / (ident + '-build.log')).write_text(build.stdout, encoding='utf-8')
        result = {'product': product, 'case': ident, 'compiler': args.compiler,
                  'configuration': defs, 'build_exit': build.returncode, 'runtime_exit': None,
                  'command': command, 'elapsed_seconds': None, 'runtime_test_groups': 0,
                  'status': 'fail'}
        if build.returncode == 0:
            proc = None
            try:
                env = dict(os.environ)
                if args.sanitizers:
                    env['ASAN_OPTIONS'] = 'detect_leaks=1:halt_on_error=1'
                with (out / (ident + '-runtime.log')).open('w', encoding='utf-8') as logfile:
                    proc = subprocess.Popen([str(exe)], stdout=logfile, stderr=subprocess.STDOUT,
                                            env=env, start_new_session=True)
                    result['runtime_exit'] = proc.wait(timeout=args.timeout)
                output = (out / (ident + '-runtime.log')).read_text(encoding='utf-8')
                m = re.search(r'Summary: (\d+) PASS / (\d+) FAIL', output)
                m2 = re.search(r'Summary: (\d+)/(\d+) passed', output)
                if m is not None:
                    n, failures = map(int, m.groups())
                    result['runtime_test_groups'] = n
                    valid_summary = failures == 0
                elif m2 is not None:
                    n, denominator = map(int, m2.groups())
                    result['runtime_test_groups'] = n
                    valid_summary = n == denominator
                else:
                    valid_summary = False
                if result['runtime_exit'] == 0 and valid_summary:
                    result['status'] = 'pass'
                    total_pass += n
                else:
                    total_fail += 1
            except subprocess.TimeoutExpired:
                result['runtime_exit'] = 124
                if proc is not None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                with (out / (ident + '-runtime.log')).open('a', encoding='utf-8') as logfile:
                    logfile.write(f'\n[INCOMPLETE] Execution exceeded {args.timeout} seconds; process group terminated.\n')
                total_fail += 1
        else:
            total_fail += 1
        result['elapsed_seconds'] = round(time.monotonic() - start, 3)
        results.append(result)
        print(f"[{result['status'].upper()}] {product}/{ident}: {result['runtime_test_groups']} groups, {result['elapsed_seconds']} sec", flush=True)
    summary = {'product': product, 'source': str(src), 'qsc_library': str(qsc_library),
               'qsc_library_sha256': hashlib.sha256(qsc_library.read_bytes()).hexdigest(),
               'test_cases': results, 'passed_test_groups': total_pass,
               'failed_or_incomplete_executions': total_fail,
               'sanitizers_protocol_only': args.sanitizers}
    (out / 'results.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(f'Summary: {total_pass} test groups passed; {total_fail} failed/incomplete executions', flush=True)
    return 1 if total_fail else 0


if __name__ == '__main__':
    sys.exit(main())
