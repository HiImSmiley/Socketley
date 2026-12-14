#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: a runtime started on a port another socket still holds for a moment binds once it is let go.
#
# What each part would catch:
#   * a start refused at once ("could not be bound") though the port is let go a second later: what a worker killed
#     with -9 and started again at once meets, its port held by the old process's ring until the kernel tears it down
#     (a search cluster node killed in test_search_nodes.sh stayed down, its acknowledged writes missing)
#   * a port held past the wait left starting for ever instead of refused
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_ready.sh"
exec 2>&1

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if [ "$2" = "$3" ]; then ok; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: a port held a moment when a runtime starts ==="
python3 -c 'import socket' >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
daemon_isolate bindwait
unset SOCKETLEY_CONFIG
trap daemon_stop EXIT
T="$SOCKETLEY_TMPD"
mkdir -p "$T/site"
printf 'here\n' > "$T/site/index.html"
P1=$((SL_PORT_BASE + 1991))
P2=$((SL_PORT_BASE + 1992))

# Listens on the port, says so in a file, and lets it go after the given seconds.
cat >"$T/hold.py" <<'PY'
import socket, sys, time
s = socket.socket()
s.bind(("0.0.0.0", int(sys.argv[1])))
s.listen()
open(sys.argv[2], "w").close()
time.sleep(float(sys.argv[3]))
s.close()
PY
HOLDERS=()
hold() { python3 "$T/hold.py" "$1" "$2" "$3" & HOLDERS+=($!); for _ in $(seq 1 100); do [ -f "$2" ] && break; sleep 0.05; done; }

daemon_start "$BIN"
hold "$P1" "$T/held1" 1
"$BIN" create web site -p "$P1" --root "$T/site" -s >/dev/null 2>&1
check "a start whose port is let go a second later succeeds" "$?" "0"
ready_http 127.0.0.1 "$P1" /index.html 5 >/dev/null 2>&1
check "and answers on that port" "$(curl -s --max-time 5 "http://127.0.0.1:$P1/index.html")" "here"

hold "$P2" "$T/held2" 10
t0=$(date +%s)
"$BIN" create web held -p "$P2" --root "$T/site" -s >/dev/null 2>&1
rc=$?
check "a port held past the wait is refused" "$([ "$rc" -ne 0 ] && echo refused)" "refused"
check "after the wait, not for ever" "$([ $(( $(date +%s) - t0 )) -lt 9 ] && echo bounded)" "bounded"
wait "${HOLDERS[@]}"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] || exit 1
