#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -lt 2 ]; then
    printf 'Usage: %s /path/to/QSC/source /path/to/output [CC]\n' "$0" >&2
    exit 2
fi
qscdir=$(cd "$1" && pwd)
outdir=$2
compiler=${3:-gcc}
mkdir -p "$outdir/obj"
outdir=$(cd "$outdir" && pwd)
srclist="$(dirname "$0")/qsc-source-list.txt"
if [ ! -f "$srclist" ]; then
    srclist="$(dirname "$0")/Tests/qsc-source-list.txt"
fi
if [ ! -f "$srclist" ]; then
    echo 'Missing checked source inventory' >&2
    exit 2
fi
while IFS= read -r unit; do
    [ -n "$unit" ] || continue
    test -f "$qscdir/$unit" || { echo "Missing $unit" >&2; exit 2; }
    "$compiler" -std=gnu11 -O1 -g -pthread -D_POSIX_C_SOURCE=200809L -I "$qscdir" \
      -c "$qscdir/$unit" -o "$outdir/obj/${unit%.c}.o"
done < "$srclist"
ar rcs "$outdir/libqsc8.a" "$outdir"/obj/*.o
printf 'QSC library built from %s\n' "$qscdir"
sha256sum "$outdir/libqsc8.a"
