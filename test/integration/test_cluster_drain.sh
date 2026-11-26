#!/usr/bin/env bash
# suite: isolated -- its own daemons, sockets, state directories and port window, so it runs beside the others
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
# `socketley cluster drain <node>` empties a node for maintenance: its replicas
# start elsewhere first, are ready there, and only then stop where they were.
# A client of a service with two replicas, reaching it through a proxy's
# @<service> as an application would, must not see one failed request while it
# happens.  Three daemons on the loopback (127.0.0.1-3), driven by the CLI.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#  drain           a drained node that keeps or takes replicas, a replica
#                  stopped before its replacement serves, a request lost
#  --wait          a drain --wait that returns before the node is empty, or
#                  never returns
#  undrain         replicas moved back on undrain, or a node that takes no new
#                  replica after it
#  --force         a forced drain that leaves what cannot go elsewhere running
#  refusals        a drain of a node nobody knows, an undrain of one not drained
set -euo pipefail
# grep -q stops reading at its first match, and under pipefail the writer it cut off fails the pipe: this one reads on.
has() { grep "$@" > /dev/null; }

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_raft.sh"

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-drain-XXXXXX)
daemon_watch "$T"
PB=$((SL_PORT_BASE + 1830))
NODES=()
LOAD=""

echo "=== Integration: draining a node ==="

ok()   { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad()  { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }
check() { if eval "$1"; then ok; else bad "$2"; fi; }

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

holders() { as a cluster placement 2>/dev/null | awk -v n="$1" '$1 == n { for (i = 6; i <= NF && $i !~ /^\(/; i++) printf "%s ", $i }' | xargs -n1 2>/dev/null | grep -vx -- - | sort | xargs; }

node_start a --raft-listen 127.0.0.1:$PB --raft-init --raft-insecure --raft-name a
node_start b --raft-listen 127.0.0.2:$((PB+1)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name b
node_start c --raft-listen 127.0.0.3:$((PB+2)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name c
check 'wait_for 30 "[ \"\$(voters a)\" = 3 ] && [ \"\$(voters c)\" = 3 ]"' "the three nodes never became voters"
check 'wait_for 15 "as a cluster nodes | grep -c \"^[abc] \" | has 3 && ! as a cluster nodes | has \"/?\""' \
    "not every node said what it has: $(as a cluster nodes)"

mkdir -p "$T/www"; echo served > "$T/www/a.txt"
as a cluster create server svc -p $((PB+10)) --bind "{node.addr}" --http "$T/www" --replicas 2
check 'wait_for 15 "[ \"\$(holders svc | wc -w)\" = 2 ]"' "svc never got its two replicas: $(holders svc)"
first=$(holders svc)
# The node to drain: one that holds a replica and is not a, which runs the proxy the client goes through.
for n in $first; do [ "$n" != a ] && victim=$n; done
spare=$(printf 'a\nb\nc\n' | grep -vxF -f <(echo "$first" | tr ' ' '\n'))
echo "  svc on: $first; draining $victim, the spare is $spare"
as a create proxy front -p $((PB+20)) --backend "@svc" --protocol http -s
check 'wait_for 15 "curl -s -m 2 http://127.0.0.1:$((PB+20))/front/a.txt | has served"' "the proxy never reached svc through @svc"

# A client going all the time: one request every 20 ms, each answer read and compared.
( n=0; bad=0
  while [ ! -f "$T/stop" ]; do
      n=$((n+1))
      got=$(curl -s -m 3 http://127.0.0.1:$((PB+20))/front/a.txt || true)
      [ "$got" = served ] || { bad=$((bad+1)); echo "request $n: '$got'" >> "$T/load.err"; }
      sleep 0.02
  done
  echo "$n $bad" > "$T/load.out" ) &
LOAD=$!
sleep 1

out=$(timeout 60 bash -c "HOME=$T/a/home SOCKETLEY_SOCKET=$(sock a) $BIN cluster drain $victim --wait" 2>&1) && rc=0 || rc=$?
check '[ "$rc" = 0 ]' "cluster drain $victim --wait: exit $rc, said: $out"
check '[ "$(holders svc)" = "$(echo "$first $spare" | tr " " "\n" | grep -vx "$victim" | sort | xargs)" ]' \
    "after the drain svc is on $(holders svc), not on the two others"
check 'as a cluster nodes | grep -E "^$victim " | has "drained: empty"' "cluster nodes does not say $victim is drained and empty: $(as a cluster nodes | grep -E "^$victim ")"
# A replica moved away serves on a moment for its routers, then goes.
check 'wait_for 5 "! HOME=$T/$victim/home SOCKETLEY_SOCKET=$(sock $victim) $BIN ls 2>/dev/null | has -w svc"' "the drained node still runs svc"
sleep 1
touch "$T/stop"; wait "$LOAD" 2>/dev/null || true; LOAD=""
read -r total lost < "$T/load.out"
echo "  $total requests through the drain, $lost failed"
check '[ "$total" -gt 20 ] && [ "$lost" = 0 ]' "$lost of $total requests failed during the drain: $(head -3 "$T/load.err" 2>/dev/null)"

# A new runtime goes nowhere near the drained node.
as a cluster create server more -p $((PB+11)) --bind "{node.addr}" --http "$T/www" --replicas 3
check 'wait_for 10 "[ \"\$(holders more | wc -w)\" = 2 ]" && ! holders more | has -w "$victim"' "a new runtime was placed on the drained $victim: $(holders more)"
check 'as a cluster placement | grep -E "^more " | has "not drained"' "placement does not say why more's third replica has no place: $(as a cluster placement | grep -E '^more ')"

# Undrained: it takes the third replica of `more`, and svc does not move back.
out=$(as a cluster undrain "$victim" 2>&1) && rc=0 || rc=$?
check '[ "$rc" = 0 ] && [ -z "$out" ]' "cluster undrain: exit $rc, said: $out (success is silent)"
check 'wait_for 15 "holders more | has -w $victim"' "the undrained $victim never took more's third replica: $(holders more)"
check '! holders svc | has -w "$victim"' "undrain moved svc back to $victim"

# ─── what cannot go elsewhere waits, and --force stops it ───────────────────
as a cluster create server only -p $((PB+12)) --bind "{node.addr}" --http "$T/www" --on "$victim"
check 'wait_for 15 "[ \"\$(holders only)\" = $victim ]"' "only (--on $victim) is not on $victim: $(holders only)"
as a cluster drain "$victim"
sleep 3
check '[ "$(holders only)" = "$victim" ]' "a drain stopped only, which has nowhere else to go"
check 'as a cluster placement | grep -E "^only " | has "stays on the drained node $victim"' "placement does not say why only stays: $(as a cluster placement | grep -E '^only ')"
out=$(timeout 30 bash -c "HOME=$T/a/home SOCKETLEY_SOCKET=$(sock a) $BIN cluster drain $victim --force --wait" 2>&1) && rc=0 || rc=$?
check '[ "$rc" = 0 ] && [ "$(holders only)" = "" ]' "a forced drain left only on $(holders only): exit $rc, $out"

# ─── refusals ───────────────────────────────────────────────────────────────
out=$(as a cluster drain nobody 2>&1) && rc=0 || rc=$?
check '[ "$rc" = 1 ] && grep -q "no node of this cluster is named nobody" <<<"$out"' "a drain of an unknown node: exit $rc, said: $out"
out=$(as a cluster undrain "$spare" 2>&1) && rc=0 || rc=$?
check '[ "$rc" = 1 ] && grep -q "not drained" <<<"$out"' "an undrain of a node not drained: exit $rc, said: $out"

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
