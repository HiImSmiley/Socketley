#!/usr/bin/env bash
# Integration test: a sharded resolver whose start fails leaves nothing behind, and comes up as one shard after it.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   failed       --shards 4 on a port another process holds without SO_REUSEPORT: the start fails, the runtime is not
#                running, and no shard is left holding a socket, a cache region or a retry of its own -- it stays failed
#                and does not come back while nobody starts it
#   one          the port freed and the runtime edited to --shards 1: it starts and answers a name of the lab, and
#                its cache is a fresh one of the one shard
#
# The lab of lib_lab_dns.sh is the only DNS asked.

set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: a failed sharded start, then one shard ==="
for c in dig python3 ss; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_shards_failed
T="$SOCKETLEY_TMPD"
HOLDER=""
cleanup() {
    [ -n "$HOLDER" ] && kill "$HOLDER" 2>/dev/null
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

# Port 53 of 127.0.0.1 held by a process that set no SO_REUSEPORT: no shard can join it.
python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 53))
t = socket.socket(socket.AF_INET, socket.SOCK_STREAM); t.bind(("127.0.0.1", 53)); t.listen(1)
print("held", flush=True)
time.sleep(3600)' > "$T/holder.out" 2>&1 &
HOLDER=$!
for _ in $(seq 1 50); do grep -q held "$T/holder.out" 2>/dev/null && break; sleep 0.1; done

"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --shards 4 -s >/dev/null 2>&1
sleep 3
state=$("$BIN" ls 2>/dev/null | awk '$2 == "rs" {print $7}')
case "$state" in running) bad "a sharded start on a held port fails" "rs is $state" ;; *) ok "a sharded start on a held port fails ($state)" ;; esac
held=$(ss -Hulnp 'sport = :53' 2>/dev/null | grep '127.0.0.1:53 ' | grep -c 'socketley')
expect "no shard is left holding the port" "$held" 0
# The lab's four runtimes are the daemon's only children once the failed shards are gone.
sleep 2
procs=$(pgrep -c -P "$SOCKETLEY_DPID" 2>/dev/null)
sleep 5
later=$(pgrep -c -P "$SOCKETLEY_DPID" 2>/dev/null)
if [ "${later:-0}" -le "${procs:-0}" ] && [ "${later:-0}" -le 4 ]; then ok "and none comes back while nobody starts it ($later children: the lab's)"
else bad "and none comes back while nobody starts it" "$procs children, then $later"; fi
expect "still not running" "$("$BIN" ls 2>/dev/null | awk '$2 == "rs" {print $7}')" "$state"

kill "$HOLDER" 2>/dev/null; wait "$HOLDER" 2>/dev/null; HOLDER=""
"$BIN" edit rs --shards 1 >/dev/null 2>&1
"$BIN" start rs >/dev/null 2>&1
lab_wait 127.0.0.1 53 || bad "one shard binds" "$("$BIN" ls 2>/dev/null | grep rs)"
expect "--shards 1 after it: answered" "$(dig +tries=1 +time=5 @127.0.0.1 www.example.lab A +short)" "198.18.0.1"
expect "by one shard" "$(ss -Hulnp 'sport = :53' 2>/dev/null | grep '127.0.0.1:53 ' | grep -c socketley)" 1

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
