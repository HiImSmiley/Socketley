#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --nodes -- three search runtimes as one cluster whose write tasks go through a Raft log: a leader,
# writes on every node, a follower's 307, a node down and back, and a loop of kill -9s and stops of any node while a
# client writes, after which every write the cluster acknowledged is on every node.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no leader elected, or a write reaching some nodes only
#   * a follower taking a write itself, or refusing without the leader's Location
#   * a task uid that means another task on another node
#   * a node back from a stop not catching up
#   * a task run before a majority held it: acknowledged, then lost with its leader
#   * a write a cut-off leader could not commit left enqueued for good once another leader's log replaced it
#   * a write answered 202 before a majority held it, whose uid the next leader gave another write: read back
#     succeeded, the document on no node -- RED before the answer waited for the commit: "202 202", "uid 23: 901 missing"
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_nodes
T="$SOCKETLEY_TMPD"
declare -A PORT=([a]=$((SL_PORT_BASE+1981)) [b]=$((SL_PORT_BASE+1982)) [c]=$((SL_PORT_BASE+1983)))
trap daemon_stop EXIT

echo "=== Integration: a search cluster over three nodes ==="
daemon_start "$BIN"
search_keys "$T/keys"
for n in a b c; do
    { echo "self $n"; for m in a b c; do echo "node $m http://127.0.0.1:${PORT[$m]}"; done; echo "key clusterNodeKey0123456789"; } > "$T/nodes-$n"
    "$BIN" create search s$n -p "${PORT[$n]}" --keys "$T/keys" --dir "$T/$n" --nodes "$T/nodes-$n" -s >/dev/null 2>&1 || bad "create $n" "$(tail -3 "$SOCKETLEY_DLOG")"
done
leader() { for n in a b c; do [ "$(stat_of s$n cluster_role)" = leader ] && { echo $n; return; }; done; echo none; }
# Up to 30 s: on a slow disk the three starts and the votes behind them take seconds.
L=none; for _ in $(seq 1 300); do L=$(leader); [ "$L" != none ] && break; sleep 0.1; done
same "a leader is elected" "$([ "$L" != none ] && echo yes)" "yes"

t=$(api "${PORT[$L]}" POST /indexes/books/documents --data '[{"id":1,"title":"Dune"},{"id":2,"title":"Emma"}]' | task_of)
same "the leader's write succeeds" "$(wait_task "${PORT[$L]}" "$t")" "succeeded"
same "and is on every node" "$(for n in a b c; do wait_docs "${PORT[$n]}" books 2; done | tr '\n' ' ')" "2 2 2 "
F=$(for n in a b c; do [ $n != "$L" ] && { echo $n; break; }; done)
same "the same task uid is the same task on a follower" "$(api "${PORT[$F]}" GET "/tasks/$t" | jq_py 'print(d["type"], d["status"], d["details"]["receivedDocuments"])')" "documentAdditionOrUpdate succeeded 2"
# The leader as it is now, which an election beside a parallel suite may have moved since; asked again if one did.
followed() {
    local _ h
    for _ in $(seq 1 5); do
        L=none; for _ in $(seq 1 100); do L=$(leader); [ "$L" != none ] && break; sleep 0.1; done
        F=$(for n in a b c; do [ $n != "$L" ] && { echo $n; break; }; done)
        h=$(curl -s -D - -o /dev/null -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:${PORT[$F]}/indexes/books/documents" --data '[{"id":3}]' | tr -d '\r')
        got="$(echo "$h" | head -1 | cut -d' ' -f2) $(echo "$h" | awk -F': ' 'tolower($1)=="location" {print $2}')"
        [ "$got" = "307 http://127.0.0.1:${PORT[$L]}/indexes/books/documents" ] && [ "$(leader)" = "$L" ] && return
    done
}
followed
same "a follower answers a write 307 to the leader" "$got" "307 http://127.0.0.1:${PORT[$L]}/indexes/books/documents"
same "which a client follows" "$(curl -s -L --location-trusted -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:${PORT[$F]}/indexes/books/documents" --data '[{"id":3,"title":"Ubik"}]')" "202"
same "and a follower searches its own copy" "$(wait_docs "${PORT[$F]}" books 3) $(api "${PORT[$F]}" POST /indexes/books/search --data '{"q":"ubik"}' | hit_ids)" "3 3"

"$BIN" stop s$F >/dev/null 2>&1
# Written at whichever of the two leads, as a client that follows the 307 does.
t=""; for _ in $(seq 1 50); do
    L=$(leader); [ "$L" != none ] && [ "$L" != "$F" ] && t=$(api "${PORT[$L]}" POST /indexes/books/documents --data '[{"id":4,"title":"Solaris"}]' | task_of)
    [ -n "$t" ] && break; sleep 0.2
done
same "two nodes of three still commit" "$(wait_task "${PORT[$L]}" "$t")" "succeeded"
"$BIN" start s$F >/dev/null 2>&1
same "the stopped node catches up" "$(wait_docs "${PORT[$F]}" books 4)" "4"

# Any node killed or stopped, again and again, while a client writes; the acknowledged ids are written down.
acked=(1 2 3 4)
next=10
for round in $(seq 1 6); do
    victim=$(printf 'a\nb\nc\n' | shuf -n1)
    if [ $((round % 2)) = 0 ]; then
        pid=$(ss -ltnpH "sport = :${PORT[$victim]}" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | head -1)
        [ -n "$pid" ] && kill -9 "$pid"
    else
        "$BIN" stop s$victim >/dev/null 2>&1
    fi
    for _ in 1 2 3; do
        for _ in $(seq 1 40); do Lr=$(leader); [ "$Lr" != none ] && [ "$Lr" != "$victim" ] && break; sleep 0.1; done
        [ "$Lr" = none ] && continue
        t=$(api "${PORT[$Lr]}" POST /indexes/books/documents --data "[{\"id\":$next,\"title\":\"round $round\"}]" | task_of)
        [ -n "$t" ] && [ "$(wait_task "${PORT[$Lr]}" "$t")" = succeeded ] && acked+=("$next")
        next=$((next+1))
    done
    "$BIN" start s$victim >/dev/null 2>&1
    wait_health "${PORT[$victim]}"
done
want=$(printf '%s\n' "${acked[@]}" | sort -n | tr '\n' ',')
ids_of() { api "$1" GET '/indexes/books/documents?limit=1000&fields=id' | jq_py 'print(",".join(str(i) for i in sorted(r["id"] for r in d["results"])) + ",")'; }
missing_of() { python3 -c "w=set('$want'.split(','))-{''}; g=set('$1'.split(','))-{''}; print(','.join(sorted(w-g, key=int)))"; }
declare -A GOT
for n in a b c; do
    # Waited for until it misses nothing acknowledged and holds what the leader of now holds: the first leader may be
    # this node itself, just restarted and still catching up.
    for _ in $(seq 1 150); do
        GOT[$n]=$(ids_of "${PORT[$n]}")
        Lc=$(leader)
        [ -z "$(missing_of "${GOT[$n]}")" ] && [ "$Lc" != none ] && [ "${GOT[$n]}" = "$(ids_of "${PORT[$Lc]}")" ] && break
        sleep 0.2
    done
    same "node $n holds every acknowledged write" "$(missing_of "${GOT[$n]}")" ""
done
same "and the three nodes hold the same documents" "$([ "${GOT[a]}" = "${GOT[b]}" ] && [ "${GOT[b]}" = "${GOT[c]}" ] && echo same)" "same"
same "the writes acknowledged in the loop" "$([ ${#acked[@]} -gt 10 ] && echo more-than-six)" "more-than-six"

# What a fleet places and drains by: a node that knows a leader and has applied what is committed says it is ready,
# and one left without a leader says it is not.
ready_of() { for _ in $(seq 1 150); do [ "$(stat_of s$1 cluster_ready)" = "$2" ] && break; sleep 0.2; done; stat_of s$1 cluster_ready; }
same "every node says it is ready" "$(for n in a b c; do ready_of $n 1; done | tr '\n' ' ')" "1 1 1 "
L=$(leader)
F=$(for n in a b c; do [ $n != "$L" ] && { echo $n; break; }; done)
for n in a b c; do [ $n != "$F" ] && "$BIN" stop s$n >/dev/null 2>&1; done
same "a node alone, with no leader, is not ready" "$(ready_of $F 0)" "0"
for n in a b c; do [ $n != "$F" ] && "$BIN" start s$n >/dev/null 2>&1; done
same "and is ready again with its cluster" "$(ready_of $F 1)" "1"

# A leader left alone with two writes it cannot commit (the others frozen, then killed, so what it sent them is lost),
# itself frozen while the other two elect a leader whose log has neither and which takes two writes of its own -- under
# the same uids, the next after its log's last. The cut-off leader answers its two only once it knows them lost: 503,
# never a 202 whose uid the new leader's writes then read back as (succeeded, and the document nowhere).
L=none; for _ in $(seq 1 300); do L=$(leader); [ "$L" != none ] && break; sleep 0.1; done
O=$(for n in a b c; do [ $n != "$L" ] && echo $n; done | tr '\n' ' ')
pid_of() { ss -ltnpH "sport = :${PORT[$1]}" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | head -1; }
declare -A OP; for n in $O; do OP[$n]=$(pid_of $n); kill -STOP "${OP[$n]}"; done
# Answered once the leader knows: left running, read after it is thawed.
for i in 1 2; do
    api "${PORT[$L]}" POST /indexes/books/documents --max-time 90 -w ' %{http_code}' \
        --data "[{\"id\":90$i,\"title\":\"cut off $i\"}]" > "$T/w$i" &
done
sleep 1
lp=$(pid_of "$L"); kill -STOP "$lp"
for n in $O; do kill -9 "${OP[$n]}"; done
for n in $O; do for _ in $(seq 1 50); do [ -z "$(pid_of $n)" ] && break; sleep 0.1; done; "$BIN" start s$n >/dev/null 2>&1; done
NL=none; for _ in $(seq 1 300); do for n in $O; do [ "$(stat_of s$n cluster_role)" = leader ] && NL=$n; done; [ "$NL" != none ] && break; sleep 0.1; done
for i in 3 4; do t=$(api "${PORT[$NL]}" POST /indexes/books/documents --data "[{\"id\":90$i,\"title\":\"new leader $i\"}]" | task_of); done
wait_task "${PORT[$NL]}" "$t" >/dev/null
kill -CONT "$lp"
for i in 1 2; do for _ in $(seq 1 900); do [ -n "$(sed -n 's/.* \([0-9][0-9]*\)$/\1/p' "$T/w$i")" ] && break; sleep 0.1; done; done
codes=$(for i in 1 2; do echo "$(sed -n 's/.* \([0-9][0-9]*\)$/\1/p' "$T/w$i")"; done | tr '\n' ' ')
same "a cut-off leader's writes are answered once it knows them lost, none with a uid" \
    "$([ "$NL" != none ] && echo led) $(echo "$codes" | tr ' ' '\n' | grep -v -x -E '503|307|' | tr '\n' ' ')" "led "
# Each uid a client was told names its own write on the leader of now.
told=$(for i in 1 2; do t=$(sed 's/ [0-9]*$//' "$T/w$i" | task_of); [ -n "$t" ] && \
    [ "$(api "${PORT[$NL]}" GET /indexes/books/documents/90$i -o /dev/null -w '%{http_code}')" != 200 ] && echo "uid $t: 90$i missing"; done)
same "and no uid it told a client names another write" "$told" ""

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 19 ] || exit 1
