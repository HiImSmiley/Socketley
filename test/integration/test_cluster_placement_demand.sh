#!/usr/bin/env bash
# suite: isolated -- its own daemons, sockets, state directories and port window, so it runs beside the others
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
# The fleet places a replica by what it needs (--memory, --cpu, or its type's
# default) on the node it fits on and is then the least full in its scarcer
# resource; what fits nowhere is named and put nowhere.  Three daemons, each a
# node with its own address on the loopback (127.0.0.1-3) and its own
# --raft-capacity, are driven with the CLI an operator types on any of them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#  node_info       a node that never says its version and capacity, or
#                  `cluster nodes` that does not show them
#  by demand       a replica placed by count (the node with fewest replicas)
#                  instead of where it fits best by its dominant resource
#  shortfall       a replica that fits nowhere put somewhere anyway, or not
#                  named in `cluster placement` with how far it is from fitting
#  {node.addr}     a replica bound to another node's address
#  @group          a proxy's @<runtime> that misses a ready replica
#  types           a bound type (a LAN resolver) placed without --replicas all
#                  or --on; --replicas all missing a node
#  failover        a replica on a node that died not moved where it fits
set -euo pipefail
# grep -q stops reading at its first match, and under pipefail the writer it cut off fails the pipe: this one reads on.
has() { grep "$@" > /dev/null; }

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_raft.sh"

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-demand-XXXXXX)
daemon_watch "$T"
PB=$((SL_PORT_BASE + 1800))
NODES=()

echo "=== Integration: the fleet places by demand ==="

ok()   { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad()  { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }
check() { if eval "$1"; then ok; else bad "$2"; fi; }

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

# Which nodes hold a runtime, from `cluster placement` as any node prints it.
holders() { as a cluster placement 2>/dev/null | awk -v n="$1" '$1 == n { for (i = 6; i <= NF && $i !~ /^\(/; i++) printf "%s ", $i }' | xargs -n1 2>/dev/null | grep -vx -- - | sort | xargs; }
nodes_line() { as a cluster nodes 2>/dev/null | awk -v n="$1" '$1 == n'; }

# ─── three nodes, each giving the fleet what --raft-capacity says ───────────
node_start a --raft-listen 127.0.0.1:$PB --raft-init --raft-insecure --raft-name a --raft-capacity 1G,4
node_start b --raft-listen 127.0.0.2:$((PB+1)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name b --raft-capacity 4G,1
node_start c --raft-listen 127.0.0.3:$((PB+2)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name c --raft-capacity 3G,3
check 'wait_for 30 "[ \"\$(voters a)\" = 3 ] && [ \"\$(voters b)\" = 3 ] && [ \"\$(voters c)\" = 3 ]"' "the three nodes never became voters"
check 'wait_for 15 "nodes_line b | has \"/4G\" && nodes_line c | has \"/3G\" && nodes_line a | has \"/1G\""' \
    "cluster nodes does not show what each node gives: $(as a cluster nodes)"
v=$("$BIN" --version | head -1)
check 'nodes_line c | has "$v"' "cluster nodes does not show c's version $v: $(nodes_line c)"

# ─── by demand: the node it fits on and is then the least full ──────────────
mkdir -p "$T/www"; echo hi > "$T/www/a.txt"
srv() { as a cluster create server "$1" -p "$2" --bind "{node.addr}" --http "$T/www" --memory "$3" --cpu "$4" --replicas "${5:-1}"; }
srv w1 $((PB+10)) 512M 0.25
check 'wait_for 15 "[ \"\$(holders w1)\" = c ]"' "w1 (512M, a quarter core) is not on c, which it fills least: $(holders w1)"
srv w2 $((PB+11)) 512M 0.25
check 'wait_for 15 "[ \"\$(holders w2)\" = b ]"' "w2 is not on b, the least full once c holds w1: $(holders w2)"
srv w3 $((PB+12)) 64M 1.5
check 'wait_for 15 "[ \"\$(holders w3)\" = a ]"' "w3 (1.5 cores) is not on a, where the CPU is: $(holders w3)"
check 'nodes_line c | has "512M/3G" && nodes_line c | has "0.25/3"' "cluster nodes does not show what is planned on c: $(nodes_line c)"
check 'as a cluster placement | grep -E "^w3 " | has "64M/1.5"' "placement does not show w3's demand: $(as a cluster placement | grep -E '^w3 ')"

# ─── {node.addr}: each replica on the address of its own node ───────────────
check 'wait_for 15 "curl -s -m 2 http://127.0.0.3:$((PB+10))/a.txt | has hi"' "w1 does not answer on c's address 127.0.0.3"
check '! curl -s -m 1 -o /dev/null http://127.0.0.1:$((PB+10))/a.txt' "w1 answers on 127.0.0.1, which is a's address, not c's"

# ─── what fits nowhere is named and put nowhere ─────────────────────────────
srv big $((PB+13)) 8G 0.5
check 'wait_for 10 "as a cluster placement | grep -E \"^big \" | has \"needs 8G and 0.5 cores; the freest node, b, has 3584M and 0.75 cores left\""' \
    "placement does not say why big fits nowhere: $(as a cluster placement | grep -E '^big ')"
check '[ "$(holders big)" = "" ]' "big was put on $(holders big), where it does not fit"

# ─── types: a LAN resolver is bound to its node; --replicas all is every node ─
out=$(as a cluster create dns lan -p $((PB+14)) --bind "{node.addr}" --recursion lan --rrl 0 2>&1) && rc=0 || rc=$?
check '[ "$rc" = 1 ] && grep -q "replicas all or --on" <<<"$out"' "a LAN resolver without --replicas all was taken: $rc $out"
srv every $((PB+15)) 32M 0.05 all
check 'wait_for 15 "[ \"\$(holders every)\" = \"a b c\" ]"' "--replicas all is not on every node: $(holders every)"
out=$(as a cluster create server pinned -p $((PB+16)) --bind "{node.addr}" --http "$T/www" --on a,c --replicas 2 2>&1) && rc=0 || rc=$?
check '[ "$rc" = 0 ] && wait_for 15 "[ \"\$(holders pinned)\" = \"a c\" ]"' "--on a,c is not on a and c: $rc $out $(holders pinned)"

# ─── a resolver replica is its node's daemon.resolver ───────────────────────
as a cluster create dns rs -p $((PB+17)) --bind "{node.addr}" --recursion local --rrl 0 --proxy none
check 'wait_for 15 "grep -h \"the dns replica rs is this node.s resolver\" \"$T\"/[abc].log | has ."'     "the node that runs the resolver replica did not take it as its resolver"

# ─── @group: a proxy reaches the runtime's ready replicas by its name ───────
as b create proxy front -p $((PB+20)) --backend "@every" --protocol http -s
check 'wait_for 15 "curl -s -m 2 http://127.0.0.1:$((PB+20))/front/a.txt | has hi"' "a proxy with --backend @every reaches none of its replicas"

# ─── a node dies: its replica moves where it fits ───────────────────────────
node_kill c
check 'wait_for 20 "[ \"\$(holders w1)\" = b ]"' "w1 did not move from the dead c to b, the least full that fits: $(holders w1)"
check 'wait_for 15 "curl -s -m 2 http://127.0.0.2:$((PB+10))/a.txt | has hi"' "w1 does not answer on b after the move"

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
