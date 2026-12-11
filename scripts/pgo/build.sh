#!/bin/bash
# Release with profile feedback: build.sh [make arguments...] -> bin/Release-pgo/socketley (or bin/Release-arm64-pgo/ by
# premake's naming), instrumented, trained by train.sh, then built from its profile with partial training.
#   SOCKETLEY_PGO_TARGETS  what the second build makes (socketley by default; build-deb.sh's set for a package)
#   SOCKETLEY_PGO_SECONDS  seconds of training per runtime part (6 by default)
#   SOCKETLEY_BOLT=1       then BOLT's layout over the result, from BOLT's own instrumentation of the same training,
#                          into socketley.bolt beside it; llvm-bolt and merge-fdata from PATH or SOCKETLEY_BOLT_BIN
# The profile is this compiler's (.gcda files carry its version), so it is made here every time and never kept.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
PM=./scripts/premake5
"$PM" --version >/dev/null 2>&1 || PM=./thirdparty/premake/premake5
"$PM" gmake2 >/dev/null
CONFIG=$(sed -n 's/^  config=debug_/release_/p' make/Makefile)
[ -n "$CONFIG" ] || { echo "error: make/Makefile names no configuration"; exit 2; }
PROF=$ROOT/make-pgo/profile
rm -rf "$PROF"; mkdir -p "$PROF"

"$PM" gmake2 --pgo=generate --pgo-dir="$PROF" >/dev/null
make -C make-pgo config="$CONFIG" clean >/dev/null
make -C make-pgo config="$CONFIG" "$@" socketley
BIN=$(find bin -path '*-pgo/socketley' -newer "$PROF" -type f | head -1)
[ -x "$BIN" ] || { echo "error: no instrumented binary"; exit 2; }
# Each part trains into a profile of its own, and weigh.py merges them scaled to one sum: a runtime runs in a process of
# its own, so its hot paths are judged against its own counts, not a busier runtime's.
PARTS=$ROOT/make-pgo/parts
rm -rf "$PARTS"
for part in $(python3 scripts/pgo/train.py --parts); do
    GCOV_PREFIX=$PARTS/$part GCOV_PREFIX_STRIP=0 PGO_ONLY=$part bash scripts/pgo/train.sh "$BIN" "${SOCKETLEY_PGO_SECONDS:-6}"
done
python3 scripts/pgo/weigh.py "$PARTS" "$PROF"
# SOCKETLEY_PGO_KEEP_PARTS leaves each part's own profile for a look at how they were weighed.
[ -n "${SOCKETLEY_PGO_KEEP_PARTS:-}" ] || rm -rf "$PARTS"
n=$(find "$PROF" -name '*.gcda' | wc -l)
echo "pgo: $n profiles"
[ "$n" -gt 50 ] || { echo "error: the training wrote no profile"; exit 2; }

"$PM" gmake2 --pgo=use --pgo-dir="$PROF" >/dev/null
make -C make-pgo config="$CONFIG" clean >/dev/null
# shellcheck disable=SC2086
make -C make-pgo config="$CONFIG" "$@" ${SOCKETLEY_PGO_TARGETS:-socketley}
[ -n "${SOCKETLEY_BOLT:-}" ] || exit 0

# BOLT lays out a binary of its own build: the same profile without GCC's hot and cold parts, which BOLT splits itself
# (GCC's LTO names a part's file symbol nothing, and BOLT then finds no parent for a .cold clone of a local function).
# It keeps its relocations (--emit-relocs in --pgo=use); its instrumented copy runs the same training, every process
# writing its own counts, and the merged counts lay it out. OpenSSL's RC4_options, assembler with a second entry, stays
# as it is: llvm-bolt 20 and 21 abort on its "inconsistent branch".
B=${SOCKETLEY_BOLT_BIN:+$SOCKETLEY_BOLT_BIN/}
BD=$PROF/bolt
rm -rf "$BD"; mkdir -p "$BD"
cp "$BIN" "$BD/pgo"
make -C make-pgo config="$CONFIG" clean >/dev/null
make -C make-pgo config="$CONFIG" "$@" CXXFLAGS=-fno-reorder-blocks-and-partition LDFLAGS=-fno-reorder-blocks-and-partition socketley
cp "$BIN" "$BD/input"
cp "$BD/pgo" "$BIN"
"${B}llvm-bolt" "$BD/input" -o "$BD/input.instr" -instrument -instrumentation-file="$BD/prof" -instrumentation-file-append-pid \
    -instrumentation-sleep-time=0 -skip-funcs=RC4_options >"$BD/instrument.log" 2>&1 || { tail -5 "$BD/instrument.log"; exit 2; }
bash scripts/pgo/train.sh "$BD/input.instr" "${SOCKETLEY_PGO_SECONDS:-6}"
rm -f "$BD/input.instr"
ls "$BD"/prof.*.fdata >/dev/null 2>&1 || { echo "error: the instrumented binary wrote no profile"; exit 2; }
"${B}merge-fdata" "$BD"/prof.*.fdata >"$BD/all.fdata" 2>/dev/null
"${B}llvm-bolt" "$BD/input" -o "$BIN.bolt" -data="$BD/all.fdata" -reorder-blocks=ext-tsp -reorder-functions=cdsort \
    -split-functions -split-all-cold -split-eh -icf=1 -use-gnu-stack -dyno-stats -skip-funcs=RC4_options >"$BD/bolt.log" 2>&1 \
    || { tail -5 "$BD/bolt.log"; exit 2; }
echo "bolt: $(ls "$BD"/prof.*.fdata | wc -l) processes, $(grep -m1 -oE '[0-9]+ out of [0-9]+ functions in the binary \([0-9.]+%\) have non-empty execution profile' "$BD/bolt.log")"
rm -f "$BD"/prof.*.fdata
