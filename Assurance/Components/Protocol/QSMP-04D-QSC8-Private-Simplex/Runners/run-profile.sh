#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$1" && pwd)"; PRODUCT="$2"; INDEX="$3"; LIB="$(realpath "$4")"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$ROOT/build04d"
case "$PRODUCT" in
  qsms)
    defs=(-DQSMS_RATCHET_SYNC_INTEGRATION -DQSMS_KEX_TEST_ENABLED "-DQSMS_PRIVATE_PROFILE=$INDEX")
    paths=("$ROOT/QSMS/qsms.c" "$ROOT/QSMS/kex.c" "$ROOT/QSMS/client.c" "$ROOT/QSMS/server.c" "$ROOT/QSMS/connections.c" "$ROOT/QSMS/logger.c")
    fixture="$HERE/tests/qsms-private.c"
    ;;
  qsmd)
    defs=(-DQSMD_RATCHET_SYNC_INTEGRATION -DQSMD_KEX_TEST_ENABLED "-DQSMD_PRIVATE_PROFILE=$INDEX")
    paths=("$ROOT/QSMD/qsmd.c" "$ROOT/QSMD/kex.c" "$ROOT/QSMD/client.c" "$ROOT/QSMD/logger.c")
    fixture="$HERE/tests/qsmd-private.c"
    ;;
  *) echo 'product must be qsms or qsmd' >&2;exit 2;;
esac
OUT="$ROOT/build04d/$PRODUCT-$INDEX"
gcc -std=gnu11 -O1 -g -Wall -Wextra -Wpedantic -pthread -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie -no-pie -DDEBUG "${defs[@]}" -I "$ROOT/QSC" -I "$ROOT/${PRODUCT^^}" "$fixture" "${paths[@]}" "$LIB" -lm -o "$OUT"
ulimit -s 65536
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 timeout 180s "$OUT"
