#!/usr/bin/env bash
# Integration test: the libFuzzer build of every fuzz target is the premake build's, target for target and source for
# source (test/fuzz/check_libfuzzer_sources.py), on every machine, clang or none.
#
# They had drifted: four targets no longer linked under libFuzzer (fuzz_db named a file since gone, fuzz_dns_resolver,
# fuzz_decoders and fuzz_metrics_remote lacked sources they had come to need) and three had no libFuzzer build at all,
# which nothing noticed, since only a machine with clang tries, and a target that does not build is one nobody fuzzes.
# On 2026-12-14 three more did not link (fuzz_idp_upstream without scrypt.cpp, fuzz_sqldb_copy_ops without db_range.cpp,
# db_geo.cpp and pg_format.cpp, fuzz_mail with a stray word among its sources) while this said "agree": it checked
# that the listed sources exist, not that they are enough. It now also reads the GCC objects a build leaves: a symbol
# the target's sources leave undefined and one core source defines is a source missing from the libFuzzer build.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
PASS=0; FAIL=0; TOTAL=0

echo "=== Integration: the libFuzzer build builds what premake builds ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
out=$(python3 "$ROOT/test/fuzz/check_libfuzzer_sources.py" "$ROOT" 2>&1); rc=$?
TOTAL=1
if [ "$rc" -eq 0 ]; then PASS=1; echo "  PASS: ${out##*$'\n'}"
else FAIL=1; echo "  FAIL [every fuzz target built from premake's sources]: $(head -c 2000 <<<"$out")"; fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
