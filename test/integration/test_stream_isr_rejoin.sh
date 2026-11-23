#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A follower that restarts rejoins the in-sync set of partitions nothing is written to as soon as it has fetched
# their end, not a lag window later: three nodes (stream runtimes of this daemon on loopback, one shard each), an
# idle topic of six partitions on three replicas, node c stopped until its replicas leave the in-sync sets, then
# started again.
#
# What each part would catch:
#   * an idle partition's follower kept out of the in-sync set for 30-60 s after it came back (seen by stream-h2:
#     a fetch parked or diverging until the fetcher gives up and dials again)
#   * the in-sync set never shrinking while c is gone
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a restarted follower rejoins idle partitions' in-sync sets at once ==="
daemon_isolate streamisrrejoin
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1653))
CA=$B; CB=$((B + 1)); CC=$((B + 2)); NA=$((B + 3)); NB=$((B + 4)); NC=$((B + 5))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
for n in a b c; do
    { echo "self $n"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\nnode c 127.0.0.1:%s 127.0.0.1:%s\n' \
          "$CA" "$NA" "$CB" "$NB" "$CC" "$NC"
      echo "voters a b c"; echo "key cluster isrrejointestsecretisrrejointest01"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
    eval port=\$C$(echo $n | tr a-z A-Z)
    "$BIN" create stream "r$n" -p "$port" --nodes "$T/$n.nodes" --shards 1 --replicas 3 --anonymous --dir "$T/$n" -s \
        >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for _ in $(seq 1 120); do "$BIN" ra nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
"$BIN" ra topic create idle --partitions 6 >/dev/null 2>&1 || bad "an idle topic of six partitions" ""
# Under-replicated partitions as their leaders see them, on the nodes that are up.
under() { local n out=""; for n in "$@"; do out+=$("$BIN" "$n" partitions --under-replicated 2>/dev/null | grep -v '^TOPIC' | grep '^idle'); done; printf '%s' "$out"; }
for _ in $(seq 1 120); do [ -z "$(under ra rb rc)" ] && break; sleep 0.5; done
[ -z "$(under ra rb rc)" ] && ok || bad "the topic comes fully in sync" "$(under ra rb rc)"

"$BIN" stop rc >/dev/null 2>&1
for _ in $(seq 1 120); do [ -n "$(under ra rb)" ] && break; sleep 0.5; done
[ -n "$(under ra rb)" ] && ok || bad "with c gone its replicas leave the in-sync sets" "nothing under-replicated after 60 s"

"$BIN" start rc >/dev/null 2>&1
t0=$(date +%s%N)
back=""
for _ in $(seq 1 240); do [ -z "$(under ra rb rc)" ] && { back=$(( ($(date +%s%N) - t0) / 1000000 )); break; }; sleep 0.25; done
[ -n "$back" ] && [ "$back" -le 15000 ] && ok || bad "c back in every in-sync set within 15 s" "${back:-not within 60} ms; $(under ra rb rc | head -3)"
echo "  (rejoined in ${back:-?} ms)"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
