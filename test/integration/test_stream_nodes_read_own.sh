#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory, devices and port window, so it runs beside the others
# A stream cluster's change asked through a node that does not lead the controller is seen by the next command at that
# node: four stream nodes (voters a b c, d a learner), each node's directory and the daemon's state directory (where
# the controller's Raft log is) on devices whose every flush is held 150 ms (lib_power_cut.sh's dm-delay), so the
# controller commits a change well after its leader has run it. Through
# a voter and the learner that do not lead: a topic made shows in `topics`, a topic deleted is gone, a node drained,
# served again, drained and removed shows so in `nodes`, each read straight after the command's answer.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an answer from the controller's leader handed on before the asking node has applied the change: its own next
#     read is of the metadata before it (test_stream_nodes "nodes says c is removed", 5 of 12 runs under load)
#   * a learner that applies the controller's log later than a voter, read on its own copy
#
# RED: `nodes drain`/`undrain`/`remove` answered before the controller commits (answer() in place of when_meta_done)
# and the asking node's 'v' given as it comes (fn(...) in place of when_applied). Either one alone keeps it green: the
# answer after the commit reaches a member that is up to date behind the commit index on the same link, and the wait
# for the leader's log end covers one that is not. With both back (the code before 60244076e): 3 of 11 red in each of
# two runs (drained, drained again, removed), desktop Release; each alone 11/11 twice. Without the state directory's
# slow device it stayed green with both: the controller's log commits in microseconds there.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_power_cut.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a stream cluster's change asked at a node is read there by the next command ==="
export PC_FLUSH_DELAY_MS=${PC_FLUSH_DELAY_MS:-150}
pc_need || { echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate streamreadown
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 2331))
declare -A CP=([a]=$B [b]=$((B + 1)) [c]=$((B + 2)) [d]=$((B + 3)))
declare -A NP=([a]=$((B + 4)) [b]=$((B + 5)) [c]=$((B + 6)) [d]=$((B + 7)))
cleanup() {
    # The devices let go before daemon_stop takes the directory they are mounted in.
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    pc_cleanup
    daemon_stop
}
trap cleanup EXIT
for n in a b c d; do pc_make $n "$T/m$n" || { bad "$n: device" "dm-delay"; exit 1; }; done
# The controller's Raft log lives in the daemon's state directory, not under --dir: that goes on a slow device too.
mkdir -p "$HOME/.local/share/socketley"
pc_make st "$HOME/.local/share/socketley" || { bad "the state directory's device" "dm-delay"; exit 1; }
daemon_start "$BIN"
for n in a b c d; do
    { echo "self $n"; for m in a b c d; do echo "node $m 127.0.0.1:${CP[$m]} 127.0.0.1:${NP[$m]}"; done
      echo "voters a b c"; echo "key cluster readowntestsecretreadowntestsecret01"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
    "$BIN" create stream "n$n" -p "${CP[$n]}" --nodes "$T/$n.nodes" --shards 1 --replicas 3 --anonymous \
        --dir "${PC_MNT[$n]}/s" -s >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
leader() { "$BIN" na nodes 2>/dev/null | awk -F'\t' '$8=="controller" {print $1}'; }
L=""
for _ in $(seq 1 120); do L=$(leader); [ -n "$L" ] && break; sleep 0.25; done
[ -n "$L" ] && ok "the voters elect a controller ($L)" || { bad "the voters elect a controller" "$("$BIN" na nodes 2>&1)"; exit 1; }
# Every node a member with its link up: d a learner of the controller before it is asked anything.
members() { [ "$("$BIN" na nodes 2>/dev/null | awk -F'\t' '($6=="voter" || $6=="learner") && ($7=="up" || $7=="self")' | wc -l)" = 4 ]; }
for _ in $(seq 1 120); do members && break; sleep 0.25; done
members && ok "four members, d a learner" || bad "four members, d a learner" "$("$BIN" na nodes 2>&1)"
F=""; for n in a b c; do [ "$n" != "$L" ] && { F=$n; break; }; done

state_of() { "$BIN" "n$1" nodes 2>/dev/null | awk -F'\t' -v n="$2" '$1==n {print $NF}'; }
for at in "$F" d; do
    out=$("$BIN" "n$at" topic create "t$at" --partitions 1 2>&1) || bad "topic t$at made through $at" "$out"
    "$BIN" "n$at" topics 2>/dev/null | grep -q "^t$at " && ok "$at lists t$at right after making it" \
        || bad "$at lists t$at right after making it" "$("$BIN" "n$at" topics 2>&1)"
    out=$("$BIN" "n$at" topic delete "t$at" 2>&1) || bad "topic t$at deleted through $at" "$out"
    ! "$BIN" "n$at" topics 2>/dev/null | grep -q "^t$at " && ok "$at no longer lists t$at right after deleting it" \
        || bad "$at no longer lists t$at right after deleting it" "$("$BIN" "n$at" topics 2>&1)"
done
want() {   # <what> <command answer pattern> <state> <node> <cli args...>
    local what=$1 pat=$2 st=$3 n=$4 out; shift 4
    out=$("$BIN" "n$n" "$@" 2>&1)
    grep -q "$pat" <<<"$out" || { bad "$what: the answer" "$out"; return; }
    [ "$(state_of "$n" d)" = "$st" ] && ok "$what: $n says d is $st at once" \
        || bad "$what: $n says d is $st at once" "$("$BIN" "n$n" nodes 2>&1)"
}
want "d drained through $F" 'drains' draining "$F" nodes drain d
want "d served again through $F" 'serves again' serving "$F" nodes undrain d
want "d drained again through $F" 'drains' draining "$F" nodes drain d
# Removed once its replicas (the offsets topic's among them) have moved off it.
no_d() { ! "$BIN" "n$F" partitions 2>/dev/null | awk -F'\t' '{print $10}' | tr ',' '\n' | grep -qx 3000; }
for _ in $(seq 1 360); do no_d && break; sleep 0.25; done
no_d && ok "d's replicas move off it" || bad "d's replicas move off it" "$("$BIN" "n$F" partitions 2>&1)"
want "d removed through $F" 'no longer one of the cluster' removed "$F" nodes remove d

echo
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
