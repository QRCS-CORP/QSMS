#!/usr/bin/env bash
set -euo pipefail
QSC_DIR="$(cd "$1" && pwd)"; OUT_DIR="$2"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$OUT_DIR/obj"
while IFS= read -r source;do
  [ -n "$source" ] || continue
  gcc -std=gnu11 -O1 -g -pthread -I "$QSC_DIR" -c "$QSC_DIR/$source" -o "$OUT_DIR/obj/${source%.c}.o"
done < "$HERE/qsc_sources.txt"
ar rcs "$OUT_DIR/libqsc.a" "$OUT_DIR"/obj/*.o
printf 'QSC compilation units: %s\n' "$(find "$OUT_DIR/obj" -name '*.o' | wc -l)"
