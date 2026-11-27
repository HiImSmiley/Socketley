#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A command that changes the topics, asked of a node whose controller leader has stopped answering (its process
# paused), is answered -- not left waiting for a verdict that never comes: three nodes (stream runtimes of this daemon
# on loopback, one shard each), the controller's leader paused with SIGSTOP, `topic create` asked of a follower at once.
#
# What each part would catch:
#   * a record handed to the leader kept waiting for good when the leader is gone (stream_cluster's m_forwarded with
#     no bound): the CLI giving up on the command at its 5 s, and the node's next command refused
#     as "busy with another command" -- test_stream_nodes' flake, one run in four
#   * the node not asking again of the leader the others elected meanwhile
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a topic command while the controller's leader is paused is answered ==="
daemon_isolate streamleaderpaused
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1871))
CA=$B; CB=$((B + 1)); CC=$((B + 2)); NA=$((B + 3)); NB=$((B + 4)); NC=$((B + 5))
STOPPED=""
cont_all() { local p; for p in $STOPPED; do kill -CONT "$p" 2>/dev/null; done; STOPPED=""; }
trap 'cont_all; daemon_stop' EXIT
daemon_start "$BIN"
for n in a b c; do
    { echo "self $n"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\nnode c 127.0.0.1:%s 127.0.0.1:%s\n' \
          "$CA" "$NA" "$CB" "$NB" "$CC" "$NC"
      echo "voters a b c"; echo "key cluster leaderpausedtestsecretleaderpause0"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
    eval port=\$C$(echo $n | tr a-z A-Z)
    "$BIN" create stream "p$n" -p "$port" --nodes "$T/$n.nodes" --shards 1 --anonymous --dir "$T/$n" -s \
        >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for _ in $(seq 1 120); do "$BIN" pa nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
"$BIN" pa topic create first --partitions 1 >/dev/null 2>&1 && ok || bad "a topic is made with every node up" ""

pids_of() { "$BIN" stats "$1" 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' '; }
cn=$("$BIN" pa nodes 2>/dev/null | awk '$8=="controller" {print $1}' | head -1)
[ -n "$cn" ] && ok || bad "a node leads the controller" "$("$BIN" pa nodes 2>&1 | head -5)"
other=$(for n in a b c; do [ "$n" != "$cn" ] && { echo "$n"; break; }; done)

# The leader paused; a follower asked at once, before it can know: its record goes to a leader that will not answer.
for p in $(pids_of "p$cn"); do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -STOP "$p" && STOPPED+=" $p"; done
t0=$(date +%s%N)
out=$(timeout 40 "$BIN" "p$other" topic create second --partitions 1 2>&1); rc=$?
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
# Answered by the node itself inside 4.5 s (its 3 s for the verdict), made or not -- not given up on by the CLI at 5 s.
[ "$ms" -le 4500 ] && ! grep -qi "busy\|not answered\|did not answer\|timed out" <<<"$out" && ok \
    || bad "the command is answered within 4.5 s by the node" "${ms} ms, rc $rc: $out"
# And the node takes the next command: asked again, the topic is made through the leader the others elected.
made=""
for _ in $(seq 1 20); do
    out=$(timeout 40 "$BIN" "p$other" topic create third --partitions 1 2>&1) && { made=1; break; }
    grep -q "exists" <<<"$out" && { made=1; break; }
    sleep 0.5
done
[ -n "$made" ] && ok || bad "asked again, a topic is made while the old leader stays paused" "$out"
"$BIN" "p$other" topics 2>/dev/null | grep -q '^third' && ok || bad "and the node lists it" "$("$BIN" "p$other" topics 2>&1 | head -5)"
cont_all

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
