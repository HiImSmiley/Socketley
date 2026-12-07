#!/usr/bin/env bash
# suite: isolated -- its own daemons, sockets, state directories and port window, so it runs beside the others
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
# The fleet never moves a running replica for tidiness on its own, so a node
# that joins late stays empty until `socketley cluster rebalance` moves
# replicas onto it -- each placed again before it goes, as a drain's.  And a
# runtime can ask where its replicas go: --spread zone over the nodes'
# --raft-zone, --near beside another runtime.  Daemons on the loopback.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#  rebalance   a late node left empty, a replica stopped before it serves
#              elsewhere, a rebalance that moves when nothing is gained
#  --spread    two replicas in one zone while another zone has room
#  --near      a replica placed away from the runtime it was asked to be near
set -euo pipefail
# grep -q stops reading at its first match, and under pipefail the writer it cut off fails the pipe: this one reads on.
has() { grep "$@" > /dev/null; }

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_raft.sh"

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-rebalance-XXXXXX)
daemon_watch "$T"
PB=$((SL_PORT_BASE + 1940))
NODES=()

echo "=== Integration: rebalance, --spread zone and --near ==="

ok()   { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad()  { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }

cleanup() {
    set +e
    local n
    for n in "${NODES[@]}"; do
        kill -9 "$(cat "$T/$n.pid" 2>/dev/null)" 2>/dev/null
        daemon_sweep "$(sock "$n")"
    done
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T"; fi
}
trap cleanup EXIT
holders() { as a cluster placement 2>/dev/null | awk -v n="$1" '$1 == n { for (i = 6; i <= NF && $i !~ /^\(/; i++) printf "%s ", $i }' | xargs -n1 2>/dev/null | grep -vx -- - | sort | xargs; }
mkdir -p "$T/www"; echo served > "$T/www/a.txt"
srv() { as a cluster create server "$1" -p "$2" --bind "{node.addr}" --http "$T/www" "${@:3}"; }

# ─── a node that joins late is filled by a rebalance ────────────────────────
node_start a --raft-listen 127.0.0.1:$PB --raft-init --raft-insecure --raft-name a --raft-capacity 1G,2 --raft-zone z1
if wait_for 15 'as a cluster nodes | has "^a .*/1G"'; then ok; else bad "a never said what it gives"; fi
srv w1 $((PB+10)) --memory 256M --cpu 0.5
srv w2 $((PB+11)) --memory 256M --cpu 0.5
if wait_for 15 '[ "$(holders w1)" = a ] && [ "$(holders w2)" = a ]'; then ok; else bad "w1 and w2 are not both on a: $(holders w1) / $(holders w2)"; fi
node_start b --raft-listen 127.0.0.2:$((PB+1)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name b --raft-capacity 1G,2 --raft-zone z1
if wait_for 30 '[ "$(voters a)" = 2 ] && as a cluster nodes | has "^b .*/1G"'; then ok; else bad "b never joined and said what it gives"; fi
sleep 1
if [ "$(holders w1) $(holders w2)" = "a a" ]; then ok; else bad "a replica moved to b without a rebalance: $(holders w1) / $(holders w2)"; fi
out=$(as a cluster rebalance 2>&1) && rc=0 || rc=$?
if [ "$rc" = 0 ] && grep -q "^moving w[12] off a$" <<<"$out" && [ "$(wc -l <<<"$out")" = 1 ]; then ok
else bad "cluster rebalance: exit $rc, said: $out"; fi
moved=$(awk '{ print $2 }' <<<"$out")
# What the leader and the two nodes said, for a move that did not come.
why_not() { echo "placement: $(as a cluster placement 2>&1 | tr '\n' '|')"; for n in a b; do echo "$n: $(grep -E 'raft|cluster' "$T/$n.log" | tail -6 | tr '\n' '|')"; done; }
if wait_for 15 '[ "$(holders "$moved")" = b ]'; then ok; else bad "$moved did not move to b: $(holders "$moved"); $(why_not)"; fi
if wait_for 5 'curl -s -m 2 "http://127.0.0.2:$( [ "$moved" = w1 ] && echo $((PB+10)) || echo $((PB+11)))/a.txt" | has served'; then ok
else bad "$moved does not answer on b after the move"; fi
out=$(as a cluster rebalance 2>&1) && rc=0 || rc=$?
if [ "$rc" = 0 ] && grep -q "nothing to move" <<<"$out"; then ok; else bad "a second rebalance moved again: $out"; fi

# ─── --spread zone and --near ───────────────────────────────────────────────
node_start c --raft-listen 127.0.0.3:$((PB+2)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name c --raft-capacity 512M,1 --raft-zone z2
if wait_for 30 '[ "$(voters a)" = 3 ] && as a cluster nodes | has "^c .*/512M"'; then ok; else bad "c never joined"; fi
# c, fuller than a and b once anchor is on it, would get neither replica by fill; spread over zones, one goes to z2.
srv anchor $((PB+13)) --memory 256M --cpu 0.5 --on c
if wait_for 15 '[ "$(holders anchor)" = c ]'; then ok; else bad "anchor (--on c) is not on c: $(holders anchor)"; fi
srv wide $((PB+12)) --memory 64M --cpu 0.1 --replicas 2 --spread zone
if wait_for 15 'holders wide | has -w c && [ "$(holders wide | wc -w)" = 2 ]'; then ok; else bad "--spread zone did not put a replica in z2: $(holders wide)"; fi
srv side $((PB+14)) --memory 64M --cpu 0.1 --near anchor
if wait_for 15 '[ "$(holders side)" = c ]'; then ok; else bad "--near anchor is not beside anchor on c: $(holders side)"; fi

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
