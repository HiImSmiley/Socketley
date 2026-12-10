# The daemon raises its open-file soft limit to the hard one, up to the descriptor table's 1,048,576, and its workers
# start with it: a drive session alone may hold 16,384 opens. A program the daemon starts gets back the limit the
# daemon was started with, so one that closes every number up to the limit is not slowed.
#
#   daemon     started under a soft limit of 1,024, the daemon runs with min(hard, 1,048,576)
#   worker     a server runtime's worker runs with the same
#   program    the process of an `add` runtime runs with 1,024 again
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
soft_of() { awk '/^Max open files/ { print $4 }' "/proc/$1/limits" 2>/dev/null; }

echo "=== Integration: the daemon raises its open-file limit and gives the old one to the programs it starts ==="
HARD=$(ulimit -Hn)
[ "$HARD" = unlimited ] && HARD=1048576
if [ "$HARD" -le 1024 ]; then echo "  SKIP: a hard limit of $HARD leaves nothing to raise"; echo "  Results: 0/0 passed (0 failed)"; exit 0; fi
WANT=$(( HARD < 1048576 ? HARD : 1048576 ))
ulimit -Sn 1024

daemon_isolate nofile
trap daemon_stop EXIT
daemon_start "$BIN"
expect "the daemon runs with the hard limit, up to its table" "$(soft_of "$SOCKETLEY_DPID")" "$WANT"

P=$((SL_PORT_BASE + 2491))
"$BIN" create server nfs -p "$P" -s >/dev/null 2>&1
W=""
for _ in $(seq 1 50); do W=$(ps -o pid= --ppid "$SOCKETLEY_DPID" | head -1 | tr -d ' '); [ -n "$W" ] && break; sleep 0.1; done
expect "a worker runs with the same" "$(soft_of "${W:-0}")" "$WANT"

printf '#!/bin/bash\nulimit -Sn > "%s/got"\nexec sleep 300\n' "$SOCKETLEY_TMPD" > "$SOCKETLEY_TMPD/svc.sh"
chmod +x "$SOCKETLEY_TMPD/svc.sh"
"$BIN" add "$SOCKETLEY_TMPD/svc.sh" --name svc -s >/dev/null 2>&1
for _ in $(seq 1 50); do [ -s "$SOCKETLEY_TMPD/got" ] && break; sleep 0.1; done
expect "a program the daemon starts runs with the limit the daemon was started with" "$(cat "$SOCKETLEY_TMPD/got" 2>/dev/null)" "1024"
"$BIN" stop svc >/dev/null 2>&1; "$BIN" remove svc >/dev/null 2>&1
"$BIN" stop nfs >/dev/null 2>&1; "$BIN" remove nfs >/dev/null 2>&1

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
