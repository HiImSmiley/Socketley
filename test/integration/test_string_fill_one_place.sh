#!/usr/bin/env bash
# Integration test: std::string::resize_and_overwrite is called in shared/util/string_fill.h and nowhere else.
#
# ─── WHY THIS EXISTS ────────────────────────────────────────────────────────
#
# libstdc++ 12, which the release packages are built with, hands resize_and_overwrite's operation the capacity the
# string grew to instead of the size asked for.  Thirty-two calls returned or wrote by that size: a sharded cache's
# crossing frame doubled on every append until its shard hung in swap, a WebDAV listing wrote each entry at the end
# of the grown capacity and kept the unwritten bytes before it, and a buffer meant for one read came out longer than
# the read.  None of it shows with GCC 13 or later, where every test of the pair runs.  string_fill and string_room
# hand the operation the size asked for on every library, so a call anywhere else is the defect waiting for the
# package build.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT="$HERE/../.."

echo "=== Integration: resize_and_overwrite is called in one place ==="
if [ ! -d "$ROOT/socketley/shared/util" ]; then
    echo "  SKIP: no source tree beside this test"
    echo "  Results: 0/0 passed (0 failed)"
    exit 0
fi

hits=$(grep -rnE 'resize_and_overwrite[[:space:]]*\(' "$ROOT/socketley" "$ROOT/sdk" 2>/dev/null \
    | grep -v '/shared/util/string_fill\.h:' | sed "s|^$ROOT/||")
if [ -z "$hits" ]; then
    echo "  PASS: every resize_and_overwrite goes through socketley::string_fill or string_room"
    echo ""
    echo "  Results: 1/1 passed (0 failed)"
    exit 0
fi
echo "  FAIL [called outside string_fill.h]: use socketley::string_fill or string_room"
echo "$hits" | sed 's/^/        /'
echo ""
echo "  Results: 0/1 passed (1 failed)"
exit 1
