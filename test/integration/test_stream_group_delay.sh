#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# --group-delay: how long a consumer group with no members yet waits for more before its first assignment, Kafka's
# group.initial.rebalance.delay.ms; 3s unless given, 0s at once.
#
# What each part would catch:
#   * the delay fixed at 3 seconds whatever is asked, so every new group's first member waits them out
#   * the default lost, a fleet of consumers started together rebalanced once for each
#   * the setting not kept over a restart of the daemon
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream's --group-delay ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamgdelay
T=$SOCKETLEY_TMPD
P0=$((SL_PORT_BASE + 1920))
P3=$((SL_PORT_BASE + 1921))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream quick -p "$P0" --anonymous --group-delay 0s --dir "$T/q" -s >/dev/null 2>&1 \
    || bad "a stream with --group-delay 0s is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream slow -p "$P3" --anonymous --dir "$T/s" -s >/dev/null 2>&1 \
    || bad "a stream without --group-delay is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream bad -p $((SL_PORT_BASE + 1922)) --anonymous --group-delay 10m --dir "$T/b" >/dev/null 2>&1 \
    && bad "--group-delay past 5m is refused" "" || ok
for q in "$P0" "$P3"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done

first_join() {  # <port>: seconds from a lone member's JoinGroup to its answer with a generation
    timeout 30 python3 - "$1" "$HERE" "${GROUP:-g}" <<'PY'
import sys, time
P, G = int(sys.argv[1]), sys.argv[3]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(P, timeout=20)
t0 = time.time()
e, gen, proto, leader, mid, _ = k.join_group(c, G, "")
if e == 79:
    e, gen, proto, leader, mid, _ = k.join_group(c, G, mid)
print("%.2f %d" % (time.time() - t0, e))
PY
}
read -r secs err <<<"$(first_join "$P0")"
[ "${err:-1}" = 0 ] && awk -v s="${secs:-9}" 'BEGIN { exit !(s < 1.0) }' && ok \
    || bad "with --group-delay 0s a lone member's first join is answered at once" "${secs:-?} s, error ${err:-?}"
read -r secs err <<<"$(first_join "$P3")"
[ "${err:-1}" = 0 ] && awk -v s="${secs:-0}" 'BEGIN { exit !(s >= 2.5 && s < 6) }' && ok \
    || bad "without it the first join waits Kafka's 3 seconds" "${secs:-?} s, error ${err:-?}"
# Over a restart of the daemon the stream keeps its setting (a new group, since the first one has a member). Stopped
# and started in its own directory: daemon_stop would sweep the directory away.
for c in $(pgrep -P "$SOCKETLEY_DPID" 2>/dev/null); do kill "$c" 2>/dev/null; done
kill "$SOCKETLEY_DPID" 2>/dev/null
for _ in $(seq 1 50); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done
wait "$SOCKETLEY_DPID" 2>/dev/null
rm -f "$SOCKETLEY_SOCKET"
daemon_start "$BIN"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P0 " && break; sleep 0.1; done
read -r secs err <<<"$(GROUP=g2 first_join "$P0")"
[ "${err:-1}" = 0 ] && awk -v s="${secs:-9}" 'BEGIN { exit !(s < 1.0) }' && ok \
    || bad "after a restart of the daemon --group-delay 0s still holds" "${secs:-?} s, error ${err:-?}"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
