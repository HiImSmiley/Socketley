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
#   * the in-sync set never shrinking while c is gone, or only by the lag time after a stop (a controlled shutdown),
#     or c taken back in while it hands over (its last heartbeats read as "back")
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
# The controller's node, stopped, proposes its fence and stop 300 ms later, as a slow core or disk delays them: its
# worker has to stay until they are committed, or the next controller learns of neither and fences it by its 9 s
# session (red 4 of 4 on a slow arm64 box without this).
export SOCKETLEY_STREAM_LEAVE_SLOW_MS=300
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
# How many, summed over those nodes.
n_under() { local n c=0; for n in "$@"; do c=$((c + $("$BIN" "$n" partitions --under-replicated 2>/dev/null | grep -c '^idle'))); done; echo $c; }
for _ in $(seq 1 120); do [ -z "$(under ra rb rc)" ] && break; sleep 0.5; done
[ -z "$(under ra rb rc)" ] && ok || bad "the topic comes fully in sync" "$(under ra rb rc)"

# A stop is a controlled shutdown: the controller fences c at once, so its replicas leave every in-sync set
# within seconds, not after the replica lag time (30 s) -- and stay out while c hands over and still fetches.
seen_c=$("$BIN" rc nodes 2>&1)
"$BIN" stop rc >/dev/null 2>&1
t0=$(date +%s%N); gone=""
for _ in $(seq 1 120); do [ "$(n_under ra rb)" -ge 6 ] && { gone=$(( ($(date +%s%N) - t0) / 1000000 )); break; }; sleep 0.25; done
[ -n "$gone" ] && ok || bad "with c gone its replicas leave the in-sync sets" "$(n_under ra rb) of 6 under-replicated after 30 s"
[ -n "$gone" ] && [ "$gone" -le 5000 ] && ok || bad "a stopped node leaves all six in-sync sets at once, not by the lag time" \
    "${gone:-not within 30000} ms; c's nodes before it stopped: $(tr '\n' ';' <<<"$seen_c")"
echo "  (c left in ${gone:-?} ms)"
sleep 6
[ "$(n_under ra rb)" -ge 6 ] && ok || bad "and is not taken back while it hands over" "$(n_under ra rb) of 6 under-replicated 6 s later"

"$BIN" start rc >/dev/null 2>&1
t0=$(date +%s%N)
back=""
for _ in $(seq 1 240); do [ -z "$(under ra rb rc)" ] && { back=$(( ($(date +%s%N) - t0) / 1000000 )); break; }; sleep 0.25; done
[ -n "$back" ] && [ "$back" -le 15000 ] && ok || bad "c back in every in-sync set within 15 s" "${back:-not within 60} ms; $(under ra rb rc | head -3)"
echo "  (rejoined in ${back:-?} ms)"

# c, back, leads nothing now (its partitions were led elsewhere when it stopped): stopped again it leaves the in-sync
# sets at once all the same, as Kafka's controlled shutdown takes out a broker that only follows.
nl_c=$("$BIN" rc partitions 2>/dev/null | awk -F'\t' '$1=="idle" && $8=="leader"' | wc -l)
"$BIN" stop rc >/dev/null 2>&1
t0=$(date +%s%N); gone=""
for _ in $(seq 1 120); do [ "$(n_under ra rb)" -ge 6 ] && { gone=$(( ($(date +%s%N) - t0) / 1000000 )); break; }; sleep 0.25; done
[ "$nl_c" = 0 ] && [ -n "$gone" ] && [ "$gone" -le 5000 ] && ok \
    || bad "a node that only follows, stopped, leaves the six in-sync sets at once too" "it led $nl_c; ${gone:-not within 30000} ms"
echo "  (c, following, left in ${gone:-?} ms)"
"$BIN" start rc >/dev/null 2>&1
for _ in $(seq 1 120); do [ -z "$(under ra rb rc)" ] && break; sleep 0.5; done


# ── stream-h2's shape: a node that also leads, __consumer_offsets' 50 partitions in the set ──────────────────────────
# A group's coordinator asked for makes __consumer_offsets; every partition of every topic counted from here on.
timeout 60 python3 - "$CA" "$HERE" <<'PY' >/dev/null 2>&1
import sys, time; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
for _ in range(60):
    if k.find_coordinator(c, "g-isr")[0] == 0:
        break
    time.sleep(0.5)
PY
all_under() { local n out=""; for n in "$@"; do out+=$("$BIN" "$n" partitions --under-replicated 2>/dev/null | grep -v '^TOPIC'); done; printf '%s' "$out"; }
leads() { "$BIN" rb partitions 2>/dev/null | awk -F'\t' '$8=="leader"' | wc -l; }
for _ in $(seq 1 120); do [ -z "$(all_under ra rb rc)" ] && [ "$("$BIN" ra partitions 2>/dev/null | grep -c '^__consumer_offsets')" -ge 50 ] && break; sleep 0.5; done
nlead=$(leads)
[ "$nlead" -ge 10 ] && ok || bad "b leads partitions of __consumer_offsets and the topic" "$nlead"
"$BIN" stop rb >/dev/null 2>&1
for _ in $(seq 1 120); do [ -n "$(all_under ra rc)" ] && break; sleep 0.5; done
"$BIN" start rb >/dev/null 2>&1
t0=$(date +%s%N)
back=""
for _ in $(seq 1 240); do [ -z "$(all_under ra rb rc)" ] && { back=$(( ($(date +%s%N) - t0) / 1000000 )); break; }; sleep 0.25; done
[ -n "$back" ] && [ "$back" -le 15000 ] && ok || bad "b, which led $nlead partitions, back in all 56 in-sync sets within 15 s" "${back:-not within 60} ms; $(all_under ra rb rc | wc -l) still under-replicated"
echo "  (b rejoined in ${back:-?} ms)"

# The node that leads the controller, stopped: its stop is in the metadata, so the next controller keeps its replicas
# out of the in-sync sets too, and does not take them back from a leader that still counts its last fetch as recent
# (seen by stream-h2: the stopped controller's fence lived in its memory alone).
cn=$("$BIN" ra nodes 2>/dev/null | awk '$8=="controller" {print $1}' | head -1)
others=$(for n in a b c; do [ "$n" != "$cn" ] && printf 'r%s ' "$n"; done)
if [ -n "$cn" ]; then
    for _ in $(seq 1 120); do [ -z "$(under ra rb rc)" ] && break; sleep 0.5; done
    "$BIN" stop "r$cn" >/dev/null 2>&1
    t0=$(date +%s%N); gone=""
    for _ in $(seq 1 120); do [ "$(n_under $others)" -ge 6 ] && { gone=$(( ($(date +%s%N) - t0) / 1000000 )); break; }; sleep 0.25; done
    sleep 6
    left=$(n_under $others)
    [ -n "$gone" ] && [ "$gone" -le 5000 ] && [ "$left" -ge 6 ] && ok \
        || bad "the controller's node, stopped, leaves all six in-sync sets at once and stays out" "${gone:-not within 30000} ms; $left of 6 6 s later"
    echo "  (the controller's node left in ${gone:-?} ms)"
    "$BIN" start "r$cn" >/dev/null 2>&1
    for _ in $(seq 1 120); do [ -z "$(under ra rb rc)" ] && break; sleep 0.5; done
else
    bad "a node leads the controller" "$("$BIN" ra nodes 2>&1 | head -5)"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
