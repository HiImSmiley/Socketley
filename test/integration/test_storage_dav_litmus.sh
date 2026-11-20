#!/usr/bin/env bash
# Integration test: litmus, the WebDAV server test suite, against the drive at /~dav/, every failure but those this
# file names with their reason a failure of the test.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a class 1 or class 2 behaviour (MKCOL, COPY, MOVE, PROPFIND, LOCK, the If
#     header) that litmus tests and the drive gets wrong, in each of its five suites, locks included
#   * one of the expected failures fixed without its line here going, which
#     the test reports so the list stays true
#
# litmus is LITMUS, or the one on PATH, or ~/socketley-perf/share/tools/'s; without one the test is skipped.
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
LITMUS="${LITMUS:-$(command -v litmus || echo "$HOME/socketley-perf/share/tools/litmus/bin/litmus")}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

echo "=== Integration: storage WebDAV under litmus ==="
[ -x "$LITMUS" ] || { echo "  SKIP: litmus is not at $LITMUS"; exit 0; }
# What litmus asks that the drive does not do, and why.
EXPECTED="
basic:put_no_parent
basic:mkcol_no_parent
copymove:copy_nodestcoll
props:propfind_invalid2
props:propget
"
# put_no_parent, mkcol_no_parent, copy_nodestcoll: a bucket's folders are implicit, as S3's keys are, so a PUT, MKCOL
# or COPY under a folder that was never made makes it; test_storage_dav and clients that upload a tree in one go
# (curl -T) rely on it.
# propfind_invalid2: an empty namespace declaration (xmlns:foo="") is taken by the shared XML reader.
# propget: dead properties are not kept yet (they are answered as set), which every props test reads back.

daemon_isolate stgdavlit
trap 'daemon_stop' EXIT
daemon_start "$BIN"
P1=$((SL_PORT_BASE + 1917))
T="$SOCKETLEY_TMPD"
K=AKIALITMUS0000000000; S=litmussecretlitmussecretlitmussecret00
printf '[lit]\n%s:%s\n' "$K" "$S" > "$T/creds"
"$BIN" create storage lit -p "$P1" --dir "$T/d" --credentials "$T/creds" -s >/dev/null 2>&1 \
    || { echo "  FAIL [create]: the runtime was not created"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P1/")" != 000 ] && break; sleep 0.1; done
curl -s -o /dev/null -u "$K:$S" -X MKCOL "http://127.0.0.1:$P1/~dav/lit/"
# Each suite on its own, since litmus runs none after a basic suite with a failure.
out=""
for suite in basic copymove props locks http; do
    out="$out
$(cd "$T" && TESTS=$suite timeout 300 "$LITMUS" "http://127.0.0.1:$P1/~dav/lit/" "$K" "$S" 2>&1)"
done
# litmus writes "-> running `props':" and then " 4. propget.............. FAIL (...)", the verdict after its progress.
fails=$(printf '%s\n' "$out" | awk '/^-> running `/ { suite = $3; gsub(/[`:\x27]/, "", suite) }
    / FAIL( |$)/ { if (match($0, /[A-Za-z0-9_]+\.* FAIL/)) { name = substr($0, RSTART, RLENGTH);
                   sub(/\.* FAIL$/, "", name); print suite ":" name } }' | sort -u)
bad=0
for f in $fails; do
    printf '%s\n' "$EXPECTED" | grep -qx "$f" || { echo "  FAIL [litmus $f]: not among the expected failures"; bad=$((bad + 1)); }
done
for e in $EXPECTED; do
    printf '%s\n' "$fails" | grep -qx "$e" || echo "  note: $e passes now, and its line in EXPECTED can go"
done
printf '%s\n' "$out" | grep -E '^<- summary' | sed 's/^/  /'
[ "$bad" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$bad"
