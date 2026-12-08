#!/usr/bin/env bash
# suite: isolated -- its own daemons, sockets, state directories and port window, so it runs beside the others
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
# `socketley cluster update` rolls a new version over the fleet node by node:
# drain, install, start again, rejoin, gate (its replicas ready for the gate's
# time), undrain, next -- followers first and the leader last.  Two versions:
# the binary built here, and a copy of it that says a higher version.  A client
# of a service with two replicas keeps asking it all the while, at both of its
# addresses as a client with two servers does, and loses nothing.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#  order        the leader updated before a follower, two nodes at once
#  gate         a node gone on from before its replicas are ready again
#  version      a node that came back on the old binary, or never came back
#  requests     a moment in which neither replica answered
#  checksum     a node that runs a binary other than the one the update was
#               started with, instead of halting and saying why
#  status       --status that does not say where the update stands
#  rollback     --rollback that does not put the old version back everywhere
set -euo pipefail
# grep -q stops reading at its first match, and under pipefail the writer it cut off fails the pipe: this one reads on.
has() { grep "$@" > /dev/null; }

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_raft.sh"
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-rolling-XXXXXX)
daemon_watch "$T"
PB=$((SL_PORT_BASE + 1890))
NODES=()
LOAD=""

echo "=== Integration: a rolling update of the fleet ==="

ok()   { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad()  { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }

cleanup() {
    set +e
    [ -n "$LOAD" ] && kill "$LOAD" 2>/dev/null
    local n
    for n in "${NODES[@]}"; do
        kill -9 "$(cat "$T/$n.pid" 2>/dev/null)" 2>/dev/null
        daemon_sweep "$(sock "$n")"
    done
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T"; fi
}
trap cleanup EXIT

# ─── the two versions ───────────────────────────────────────────────────────
OLD=$("$BIN" --version | head -1)
NEW=$(python3 -c 'import sys; a=sys.argv[1].split("."); a[-1]=str(int(a[-1])+1); print(".".join(a))' "$OLD")
if [ ${#NEW} != ${#OLD} ]; then echo "  SKIP: $OLD -> $NEW changes the length of the version string"; exit 0; fi
cp "$BIN" "$T/old"; cp "$BIN" "$T/new"
python3 - "$T/new" "$OLD" "$NEW" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2].encode() + b"\0", sys.argv[3].encode() + b"\0"
data = open(path, "rb").read()
open(path, "wb").write(data.replace(old, new))
PY
if [ "$("$T/new" --version | head -1)" != "$NEW" ]; then echo "  SKIP: the copy does not say $NEW"; exit 0; fi
BIN=$T/old

start() {  # name ip port [join]
    local how=(--raft-init)
    [ -n "${4:-}" ] && how=(--raft-join "$4")
    # A lease is three quarters of --raft-down-after: four seconds gave three, which an election beside a parallel suite
    # outlasted, and every node then stopped its replicas at once.  Nothing here waits for a node to be found down.
    node_start "$1" --raft-listen "$2:$3" "${how[@]}" --raft-insecure --raft-name "$1" --raft-gate 2s --raft-down-after 10s
}
start a 127.0.0.1 $PB
start b 127.0.0.2 $((PB+1)) 127.0.0.1:$PB
start c 127.0.0.3 $((PB+2)) 127.0.0.1:$PB
if wait_for 30 '[ "$(voters a)" = 3 ] && [ "$(voters c)" = 3 ]'; then ok; else bad "the three nodes never became voters"; fi
leader_node=$(leader_of a b c)
echo "  leader: $leader_node"

mkdir -p "$T/www"; echo served > "$T/www/a.txt"
as a cluster create server svc -p $((PB+10)) --bind "{node.addr}" --http "$T/www" --replicas 2
where() { as a cluster placement 2>/dev/null | awk '$1 == "svc" { for (i = 6; i <= NF && $i !~ /^\(/; i++) printf "%s ", $i }'; }
if wait_for 15 '[ "$(where | wc -w)" = 2 ]'; then ok; else bad "svc never got its two replicas"; fi
# Placed is not yet serving: the load starts once both replicas answer, or its first request counts a start as a loss.
serving() { local ip k=0; for ip in 127.0.0.1 127.0.0.2 127.0.0.3; do
    [ "$(curl -s -m 2 "http://$ip:$((PB+10))/a.txt" || true)" = served ] && k=$((k+1)); done; echo "$k"; }
if wait_for 30 '[ "$(serving)" = 2 ]'; then ok; else bad "svc's two replicas never both answered: $(serving)"; fi

# A client of both replicas, as one with two servers asks the second when the first does not answer.  Five seconds
# each: a replica that is gone refuses at once, and one second counted a slow answer beside a parallel suite as none.
( n=0; lost=0
  while [ ! -f "$T/stop" ]; do
      n=$((n+1)); got=""
      for ip in 127.0.0.1 127.0.0.2 127.0.0.3; do
          got=$(curl -s -m 5 "http://$ip:$((PB+10))/a.txt" || true)
          [ "$got" = served ] && break
      done
      [ "$got" = served ] || { lost=$((lost+1)); echo "request $n at $(date +%T.%N)" >> "$T/load.err"; }
      sleep 0.05
  done
  echo "$n $lost" > "$T/load.out" ) &
LOAD=$!

# ─── the update ─────────────────────────────────────────────────────────────
out=$(as a cluster update --binary "$T/new" 2>&1) && rc=0 || rc=$?
if [ "$rc" = 0 ] && [ -z "$out" ]; then ok; else bad "cluster update --binary: exit $rc, said: $out (success is silent)"; fi
# The CLI answers once the node it asked applied the update; the node asked here says it a moment later at most.
if wait_for 10 'as a cluster update --status 2>/dev/null | has "update to $NEW"'; then ok; else bad "--status does not say the update: $(as a cluster update --status)"; fi
if wait_for 150 'as a cluster update --status 2>/dev/null | has "done"'; then ok
else bad "the update did not finish: $(as a cluster update --status 2>&1)"; fi
for n in a b c; do
    if as a cluster nodes | grep -E "^$n " | has " $NEW "; then ok
    else bad "$n does not run $NEW: $(as a cluster nodes | grep -E "^$n ")"; fi
done
# The order the nodes went in, from the leader's log of its own steps: the leader of the start last.
order=$(grep -h "updating to $NEW" "$T"/[abc].log | wc -l)
if [ "$order" = 3 ]; then ok; else bad "$order nodes said they update, not 3"; fi
last=$(for n in a b c; do printf '%s %s\n' "$(grep -m1 "updating to $NEW" "$T/$n.log" | sed 's/^\[\([0-9:]*\)\].*/\1/')" "$n"; done | sort | tail -1 | awk '{ print $2 }')
# Last in the update's order is the leader when it began, which an election beside a parallel suite may have moved
# from the one found above: the order --status lists is the update's own.
planned=$(as a cluster update --status 2>/dev/null | awk '/^  [a-z]+  / { n = $1 } END { print n }')
if [ "$last" = "$planned" ]; then ok; else bad "the last node updated was $last, not $planned, the leader the update put last (leader before it: $leader_node)"; fi
if grep -h "is drained" "$T"/[abc].log | head -1 | has .; then ok; else bad "no node was drained for the update"; fi
sleep 1
touch "$T/stop"; wait "$LOAD" 2>/dev/null || true; LOAD=""
read -r total lost < "$T/load.out"
echo "  $total requests through the update, $lost lost"
if [ "$total" -gt 20 ] && [ "$lost" = 0 ]; then ok; else
    bad "$lost of $total requests found no replica during the update: $(head -3 "$T/load.err" 2>/dev/null); last: $(tail -1 "$T/load.err" 2>/dev/null)"
    # What each node did about its leases, its leader and its replicas around then.
    for n in a b c; do
        echo "  --- $n"
        grep -E 'lease|this node is|replica|drained|takes replicas' "$T/$n.log" 2>/dev/null | tail -25 | sed 's/^/    /'
    done
fi
if [ "$(where | wc -w)" = 2 ]; then ok; else bad "svc has $(where | wc -w) replicas after the update"; fi

# ─── a binary that is not the one the update started with halts it ─────────
cp "$T/new" "$T/third"
python3 - "$T/third" "$NEW" "$OLD" <<'PY'
import sys
path, a, b = sys.argv[1], sys.argv[2].encode() + b"\0", sys.argv[3].encode() + b"\0"
data = open(path, "rb").read()
open(path, "wb").write(data.replace(a, b))
PY
# Another file put in its place once the update has started: the nodes after the first find it changed.
cp "$T/third" "$T/third.bad"; printf 'tampered' >> "$T/third.bad"
as a cluster update --binary "$T/third"
mv -f "$T/third.bad" "$T/third"
if wait_for 30 'as a cluster update --status | has halted'; then ok; else bad "a changed binary did not halt the update: $(as a cluster update --status)"; fi
if as a cluster update --status | has "not the .* the update was started with"; then ok; else bad "--status does not say why it halted: $(as a cluster update --status)"; fi

# ─── back to the old version ────────────────────────────────────────────────
# The halted update named the fleet's binary of before as its way back, which every node already runs.
out=$(as a cluster update --rollback 2>&1) && rc=0 || rc=$?
if [ "$rc" = 0 ] && [ -z "$out" ]; then ok; else bad "--rollback of a halted update: exit $rc, $out"; fi
# As long as the update itself: the same drain, node after node.
if wait_for 150 'as a cluster update --status 2>/dev/null | has "update to $NEW.*done"'; then ok
else bad "the rollback to $NEW did not finish: $(as a cluster update --status 2>&1)"; fi
for n in a b c; do
    if as a cluster nodes | grep -E "^$n " | has " $NEW "; then ok; else bad "$n left $NEW in the rollback: $(as a cluster nodes | grep -E "^$n ")"; fi
done

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
