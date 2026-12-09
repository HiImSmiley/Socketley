#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A sharded broker serves a shared subscription's group by one shard a message, in turn, and keeps whose turn it is by
# the group's filter. Kept for good, each group ever published to while two shards held it stayed in memory after its
# last member had gone, under a name of up to 64 KiB the clients chose.
#
# What each part would catch:
#   * clients making and leaving shared groups of long names growing a shard without bound (60 KB a group here)
#   * a group still held losing its messages, or a group made again not being served
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a sharded broker forgets a shared group nobody is in ==="
daemon_isolate mqttgroupturns
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1900))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create mqtt mq -p "$P" --anonymous --shards 2 -s >/dev/null 2>&1 \
    || bad "a broker of two shards is made" "$(tail -3 "$SOCKETLEY_DLOG")"
ready_tcp 127.0.0.1 "$P" || bad "the broker listens" "$(tail -5 "$SOCKETLEY_DLOG")"
sleep 1

pids() { ss -Hltnp "sport = :$P" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u; }
rss_all() { local t=0 p; for p in $(pids); do t=$((t + $(awk '/^VmRSS/{print $2}' "/proc/$p/status" 2>/dev/null || echo 0))); done; echo $t; }
[ "$(pids | wc -l)" -eq 2 ] && ok || bad "two shards serve the port" "$(pids | tr '\n' ' ')"

round() { # rounds
    PYTHONPATH="$HERE" python3 - "$P" "$1" 2>&1 <<'PY'
import sys, time
from lib_mqtt import *
port, rounds = int(sys.argv[1]), int(sys.argv[2])
# Enough connections that each shard has some of them, whichever the kernel hands each to.
members = [connected(port, "m%d" % i) for i in range(8)]
pub = connected(port, "pub")
got = 0
for r in range(rounds):
    f = "$share/g%06d%s/turns/t" % (r, "x" * 60000)
    for m in members:
        m.subscribe((f, 0))
    time.sleep(0.03)
    for _ in range(4):
        pub.publish("turns/t", b"m", qos=0)
    # Its last round's messages are read, so a group still held is seen to be served.
    if r == rounds - 1:
        deadline = time.time() + 5
        while got < 4 and time.time() < deadline:
            for m in members:
                if m.message(timeout=0.05) is not None:
                    got += 1
    for m in members:
        m.unsubscribe(f)
        m.inbox.clear()
print("served %d" % got)
PY
}
out=$(round 2 | tail -1)
[ "$out" = "served 4" ] && ok || bad "a shared group's messages each reach one member" "$out"
before=$(rss_all)
out=$(round 300 | tail -1)
after=$(rss_all)
[ "$out" = "served 4" ] && ok || bad "the three hundredth group is served as the first was" "$out"
# A sanitized build's quarantine and shadow grow with what was freed, so its resident set says nothing of the groups.
if build_sanitized; then
    echo "  NOT ASSERTED [three hundred groups made and left are forgotten]: grew $((after - before)) kB, sanitized build"
else
    [ $((after - before)) -lt 8000 ] && ok \
        || bad "three hundred groups made and left are forgotten" "the two shards grew $((after - before)) kB"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
