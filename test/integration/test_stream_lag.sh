#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A consumer group's lag on a stream of three shards: stats' consumer_lag_sum/max/partitions and group_lag(_seconds),
# `ps --json`'s stream block (only for a stream), lag.alert.ms crossed calling the script's on_lag once a partition,
# not again while it stays behind, again once it caught up and fell behind; and the alert rules the stream ships
# (examples/stream/stream.rules) loading into a metrics runtime.
#
# What each part would catch:
#   * lag counted on the shard coordinating the group only, or a partition led elsewhere missing from it
#   * ps --json without the stream block, or another runtime given one
#   * on_lag never called, called on every gather, or never again after the lag cleared
#   * a rules file the stream's alerts are written in that the metrics runtime cannot read
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
RULES=$(readlink -f "$HERE/../../examples/stream/stream.rules")
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a group's lag in stats, ps --json and on_lag ==="
python3 -c 'import confluent_kafka' 2>/dev/null || { echo "  SKIP: python module confluent_kafka is required"; exit 0; }
daemon_isolate streamlag
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1740))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
cat > "$T/s.lua" <<'LUA'
function on_lag(group, topic, partition, lag, lag_ms)
    socketley.log("lagging " .. group .. " " .. topic .. "/" .. partition .. " " .. lag .. " " .. lag_ms)
end
LUA
"$BIN" create stream s -p "$P" --shards 3 --anonymous --lua "$T/s.lua" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream of three shards with a script is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create server x -p $((P + 9)) -s >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t --partitions 6 --config lag.alert.ms=3000 >/dev/null 2>&1
produce() {  # <records a partition>: each partition's records 10 s old, written at its leader
    timeout 60 python3 - "$P" "$HERE" "$1" <<'PY' >/dev/null 2>&1
import sys, time; sys.path.insert(0, sys.argv[2]); import lib_kafka as k
port, n = int(sys.argv[1]), int(sys.argv[3])
brokers, topics = k.metadata(k.Conn(port), ["t"], 1)
port_of = {b[0]: b[2] for b in brokers}
lead = {p: l for p, _, l in topics["t"][1]}
old = int(time.time() * 1000) - 10000
for p in range(6):
    k.produce(k.Conn(port_of[lead[p]]), "t", p, k.batch([(None, b"v%d" % i, []) for i in range(n)], base_ts=old))
PY
}
commit() {  # <offset>: group g's committed offset on each partition
    timeout 30 python3 - "$P" "$1" <<'PY' >/dev/null 2>&1
import sys, confluent_kafka as ck
c = ck.Consumer({"bootstrap.servers": "127.0.0.1:" + sys.argv[1], "group.id": "g", "enable.auto.commit": False})
c.commit(offsets=[ck.TopicPartition("t", p, int(sys.argv[2])) for p in range(6)], asynchronous=False); c.close()
PY
}
lagged() { grep -c '\[lua s\] lagging g t/' "$SOCKETLEY_DLOG"; }
wait_for() { local until=$(( SECONDS + $1 )); shift; while [ "$SECONDS" -lt "$until" ]; do "$@" && return 0; sleep 0.5; done; return 1; }

produce 100
commit 40
has_lag() { "$BIN" stats s 2>/dev/null | grep -q '^consumer_lag_sum:360$'; }
wait_for 20 has_lag && ok || bad "stats: the group's lag summed over the six partitions of three shards (consumer_lag_sum 360)" "$("$BIN" stats s | grep lag)"
st=$("$BIN" stats s)
grep -q '^consumer_lag_max:60$' <<<"$st" && grep -q '^consumer_lag_partitions:6$' <<<"$st" && grep -q '^group_lag.g/t:360$' <<<"$st" && ok \
    || bad "and its max, its partitions and group_lag.g/t" "$(grep lag <<<"$st")"
secs=$(awk -F: '/^group_lag_seconds.g\/t:/ {print $2}' <<<"$st")
[ "${secs:-0}" -ge 10 ] && ok || bad "group_lag_seconds.g/t counts from the committed record's time (10 s and more)" "$secs"
# Asked at once after the topics are made: a shard's partitions are counted as it opens or lets go of them, not at
# its next walk (which left ps --json one partition short, three runs in three).
"$BIN" ps --json 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin); rows = d if isinstance(d, list) else d.get("runtimes", [])
s = [r for r in rows if r.get("name") == "s"][0]; x = [r for r in rows if r.get("name") == "x"][0]
b = s.get("stream") or {}
assert b.get("consumer_lag") == 360 and b.get("consumer_lag_max") == 60 and b.get("partitions") == 7 and b.get("groups") == 1, b
assert "stream" not in x, x
' && ok || bad "ps --json: the stream's block with its lag, and none for a server" "$("$BIN" ps --json | head -c 400)"

# lag.alert.ms 3000, records 10 s old: on_lag once a partition, and not again while it stays behind.
six() { [ "$(lagged)" -ge 6 ]; }
wait_for 20 six && [ "$(grep '\[lua s\] lagging g t/' "$SOCKETLEY_DLOG" | grep -o 't/[0-5]' | sort -u | wc -l)" = 6 ] && ok \
    || bad "on_lag is called for each of the six partitions past lag.alert.ms" "$(lagged) calls"
sleep 11
[ "$(lagged)" = 6 ] && ok || bad "and not again while they stay behind (two gathers later)" "$(lagged) calls"
commit 100
sleep 11
produce 50
twelve() { [ "$(lagged)" -ge 12 ]; }
wait_for 20 twelve && ok || bad "caught up and behind again, on_lag is called again" "$(lagged) calls"

# A topic made through the CLI is in ps --json's partitions as soon as its create is answered: a stream of one shard,
# its partitions counted where they open (before, the next walk counted them, up to a second after the answer).
"$BIN" create stream one -p $((P + 20)) --anonymous --dir "$T/one" -s >/dev/null 2>&1 && ok \
    || bad "a stream of one shard is made" "$(tail -2 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do ss -ltn 2>/dev/null | grep -q ":$((P + 20)) " && break; sleep 0.1; done
# Its topics and partitions, read in one look.
counts_of_one() { "$BIN" ps --json 2>/dev/null | python3 -c 'import json, sys
d = json.load(sys.stdin); rows = d if isinstance(d, list) else d.get("runtimes", [])
s = [r for r in rows if r.get("name") == "one"][0].get("stream") or {}
print(s.get("topics", 0), s.get("partitions", 0))'; }
# Once what the stream opens of its own has come to rest: the same counts three times half a second apart.
before=""; same=0
for _ in $(seq 1 40); do
    n=$(counts_of_one); [ "$n" = "$before" ] && same=$((same + 1)) || same=0; before=$n
    [ "$same" -ge 2 ] && break; sleep 0.5
done
# Exactly its five, unless an internal topic of the stream's own opened beside it on a slow machine.
seen="" low=0
for n in 1 2 3; do
    "$BIN" one topic create "fresh$n" --partitions 5 >/dev/null 2>&1 || bad "topic fresh$n is made" ""
    now=$(counts_of_one); dt=$(( ${now% *} - ${before% *} )); dp=$(( ${now#* } - ${before#* } )); before=$now
    seen+="$dt:$dp "
    { [ "$dt" -eq 1 ] && [ "$dp" -eq 5 ]; } || { [ "$dt" -gt 1 ] && [ "$dp" -ge 5 ]; } || low=1
done
[ "$low" = 0 ] && ok || bad "a topic of five partitions is in ps --json's partitions at its create's answer, three times" \
    "$seen; $("$BIN" stats one 2>&1 | grep -iE "topic|partition" | tr "\n" " " | head -c 300)"

# The alert rules the stream ships load into a metrics runtime.
if [ -f "$RULES" ]; then
    "$BIN" create metrics m -p $((P + 8)) --rules "$RULES" -s >/dev/null 2>&1 && ok || bad "examples/stream/stream.rules loads into a metrics runtime" "$(tail -3 "$SOCKETLEY_DLOG")"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
