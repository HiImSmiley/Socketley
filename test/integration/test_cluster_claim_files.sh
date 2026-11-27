#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and cluster directory
# Integration test: a daemon in cluster mode reads no file of the cluster directory past a node's size, and takes
# away what dead nodes left there.
#
# Every node writes <name>.json into the shared directory every two seconds and reads the others'. A file there was
# read whole whatever its size, at every change, and nothing was ever removed: the file of a node gone for good, and
# the half-written "<name>.json.<pid>.<n>.tmp" of every crash, stayed and were looked at by every scan of every node.
#
#   bounded    a file larger than a node's state may be (4 MiB) is not read, and said
#   gone       a node's file nobody wrote for an hour is removed, and so is what a crash left an hour ago
#   kept       a file written a moment ago stays, a temporary too
#   fifo       a FIFO at a node's name holds neither the daemon's scan nor `socketley cluster ls` (audit full-4d 6)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
there() { [ -e "$1" ] && echo there || echo gone; }

echo "=== Integration: the cluster directory's files, bounded and cleaned ==="
daemon_isolate cluster_claims
unset SOCKETLEY_CONFIG
C="$SOCKETLEY_TMPD/cluster"; mkdir -p "$C"
trap 'daemon_stop' EXIT
now=$(date +%s)
printf '{"daemon":"dead","host":"elsewhere","heartbeat":%s,"runtimes":[]}\n' $((now - 7200)) > "$C/dead.json"
printf '{"daemon":"dead","hea' > "$C/dead.json.4242.7.tmp"
touch -d '2 hours ago' "$C/dead.json" "$C/dead.json.4242.7.tmp"
printf '{"daemon":"other","host":"elsewhere","heartbeat":%s,"runtimes":[]}\n' "$now" > "$C/other.json"
printf '{"daemon":"other","hea' > "$C/other.json.4243.1.tmp"
python3 -c "
import sys
open(sys.argv[1], 'w').write('{\"daemon\":\"big\",\"host\":\"elsewhere\",\"heartbeat\":' + sys.argv[2] + ',\"pad\":\"' + 'x' * (5 << 20) + '\"}')" "$C/big.json" "$now"

mkfifo "$C/ghost.json"

daemon_start "$BIN"
"$BIN" daemon --name here --cluster "$C" >/dev/null 2>&1 || { echo "  FATAL: no cluster mode: $(tail -2 "$SOCKETLEY_DLOG")"; exit 2; }
for _ in $(seq 1 60); do [ ! -e "$C/dead.json" ] && grep -q "larger than a node's state" "$SOCKETLEY_DLOG" && break; sleep 0.1; done
expect "this node writes its own file" "$(there "$C/here.json")" "there"
expect "a node's file nobody wrote for two hours is removed" "$(there "$C/dead.json")" "gone"
expect "and what its crash left" "$(there "$C/dead.json.4242.7.tmp")" "gone"
expect "a node's file written now stays" "$(there "$C/other.json")" "there"
expect "and a temporary of now" "$(there "$C/other.json.4243.1.tmp")" "there"
expect "a file of 5 MiB is not read, and said" "$(grep -c "$C/big.json is larger than a node's state may be" "$SOCKETLEY_DLOG")" "1"
expect "and stays where it is" "$(there "$C/big.json")" "there"

# A FIFO opened for reading waits for a writer: the daemon's scan stood in open(), and with it every command.
sleep 3
expect "with a FIFO in the directory the daemon still answers" "$(timeout 8 "$BIN" ls >/dev/null 2>&1; echo $?)" "0"
listed=$(timeout 8 "$BIN" cluster ls 2>&1; echo "rc=$?")
case "$listed" in *other*rc=0) ok "and the cluster is listed, the FIFO passed over" ;; *) bad "and the cluster is listed" "${listed:0:200}" ;; esac
expect "a file past a node's size is passed over by the CLI too" "$(printf '%s' "$listed" | grep -c '^big\|[[:space:]]big[[:space:]]')" "0"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
