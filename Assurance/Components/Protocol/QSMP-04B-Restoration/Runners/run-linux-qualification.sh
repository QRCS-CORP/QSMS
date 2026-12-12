#!/bin/sh
# QSMS-04B restored native-owner qualification. Linux scalar GCC reference build.
# Usage: sh run-linux-qualification.sh <directory-containing-QSMS-and-QSC>
set -eu
if [ "$#" -ne 1 ]; then
    echo 'Usage: sh run-linux-qualification.sh <root with QSMS/ and QSC/>' >&2
    exit 2
fi
ROOT=$(cd "$1" && pwd)
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
CC=${CC:-gcc}
CFLAGS='-std=c11 -O1 -D_POSIX_C_SOURCE=200809L -pthread'
QSC_MODULES='acp aes async csp dilithium dilithiumbase encoding intutils ipinfo kyber kyberbase memutils rcs sha2 sha3 socket socketbase socketserver stringutils sysutils timerex timestamp fileutils folderutils consoleutils rdp cpuidex arrayutils'
for name in $QSC_MODULES; do
    "$CC" $CFLAGS -I"$ROOT/QSC" -c "$ROOT/QSC/$name.c" -o "$WORK/qsc_$name.o"
done
ar rcs "$WORK/libqsc.a" "$WORK"/qsc_*.o
for name in client qsms server kex logger connections; do
    "$CC" $CFLAGS -DQSMS_RATCHET_SYNC_INTEGRATION -I"$ROOT/QSMS" -I"$ROOT/QSC" -c "$ROOT/QSMS/$name.c" -o "$WORK/sync_$name.o"
done
ar rcs "$WORK/libqsms_sync.a" "$WORK"/sync_*.o
"$CC" $CFLAGS -DQSMS_RATCHET_SYNC_INTEGRATION -I"$ROOT/QSMS" -I"$ROOT/QSC" "$HERE/test-sync-QSMS.c" "$WORK/libqsms_sync.a" "$WORK/libqsc.a" -lm -o "$WORK/test-sync"
"$WORK/test-sync"
for name in client qsms server kex logger connections; do
    "$CC" $CFLAGS -DQSMS_KEX_TEST_ENABLED -I"$ROOT/QSMS" -I"$ROOT/QSC" -c "$ROOT/QSMS/$name.c" -o "$WORK/legacy_$name.o"
done
ar rcs "$WORK/libqsms_legacy.a" "$WORK"/legacy_*.o
"$CC" $CFLAGS -DQSMS_KEX_TEST_ENABLED -I"$ROOT/QSMS" -I"$ROOT/QSC" "$HERE/test-legacy-QSMS.c" "$WORK/libqsms_legacy.a" "$WORK/libqsc.a" -lm -o "$WORK/test-legacy"
"$WORK/test-legacy"
