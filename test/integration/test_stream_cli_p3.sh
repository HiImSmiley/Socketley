#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The stream's P3 verbs on one node: `nodes` and its changes refused where there is no cluster, a usage for what the
# verb does not take, `share-groups` with nothing to show and naming a group it has not, `mirror list` and
# `tier status` without sources or a bucket, and stats naming the P3 figures.
#
# What each part would catch:
#   * `nodes reload|drain|undrain|remove|balance` doing anything, or saying nothing, on a stream of one node
#   * a bad flag (a zero throttle, --dry-run where it means nothing, a node missing) taken instead of the usage
#   * `share-groups` failing where there is no share group, or saying nothing when one is named that is not there
#   * stats without txn_implicit_adds, bucket_source_topics or the scrub's figures
#   * a `stats` right after a command that changed a figure reading the worker's frame from before it: four topics
#     made one after another, each counted by the stats asked at once after it (the worker publishes at most every
#     250 ms, and an answer to the daemon's own request is preceded by its figures)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: the stream's P3 verbs on one node ==="
daemon_isolate streamclip3
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1808))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream ev -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 || bad "a stream is made" ""
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

refused() {   # <what> <expected text> <args...>
    local what=$1 want=$2; shift 2
    local out rc
    out=$("$BIN" ev "$@" 2>&1); rc=$?
    if [ $rc -ne 0 ] && grep -q -- "$want" <<<"$out"; then ok; else bad "$what" "rc $rc: $out"; fi
}
refused "nodes on one node says it is no cluster" "no cluster" nodes
refused "nodes reload on one node" "no cluster" nodes reload
refused "nodes drain on one node" "no cluster" nodes drain b
refused "nodes undrain on one node" "no cluster" nodes undrain b
refused "nodes remove on one node" "no cluster" nodes remove b
refused "nodes balance on one node" "no cluster" nodes balance --dry-run
refused "a zero throttle is a usage" "usage:" nodes drain b --throttle 0
refused "--dry-run for a drain is a usage" "usage:" nodes drain b --dry-run
refused "drain without a node is a usage" "usage:" nodes drain
refused "an unknown flag is a usage" "usage:" nodes balance --sideways

out=$("$BIN" ev share-groups 2>&1); rc=$?
[ $rc -eq 0 ] && grep -q 'no share group' <<<"$out" && ok || bad "share-groups with none says so" "rc $rc: $out"
refused "share-groups naming none there" "no share group called nosuch" share-groups nosuch

out=$("$BIN" ev mirror list 2>&1); rc=$?
[ $rc -eq 0 ] && grep -q $'^TOPIC	PARTITION	SOURCE' <<<"$out" && ok || bad "mirror list without sources is its header" "rc $rc: $out"

st=$("$BIN" stats ev 2>&1)
for k in txn_implicit_adds bucket_source_topics scrub_segments scrub_bytes scrub_errors; do
    grep -q "^$k:" <<<"$st" && ok || bad "stats has $k" "$(grep -c '' <<<"$st") lines"
done

# Each topic made is counted by the stats asked right after it, with nothing waited for between them. The audit topic,
# made a second after the first administration it records, is made first, so it is not counted among them where the
# four creates take longer than that second.
"$BIN" ev topic create warm >/dev/null 2>&1
for _ in $(seq 1 100); do "$BIN" ev topics 2>/dev/null | grep -q '^socketley.audit ' && break; sleep 0.1; done
base=$("$BIN" stats ev 2>&1 | sed -n 's/^topics:\([0-9]*\)$/\1/p')
seen=""
for i in 1 2 3 4; do
    "$BIN" ev topic create "counted$i" >/dev/null 2>&1
    seen="$seen $("$BIN" stats ev 2>&1 | sed -n 's/^topics:\([0-9]*\)$/\1/p')"
done
want=""
for i in 1 2 3 4; do want="$want $((${base:-0} + i))"; done
[ "$seen" = "$want" ] && ok || bad "a stats right after each topic create counts it" "got$seen, want$want"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
