#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --nodes, a node killed while it installs a snapshot.  A follower stopped while the leader takes
# many writes and compacts its log past where the follower stood is started again; the moment its log says it is
# installing the snapshot, its worker is killed with -9.  Its Raft log may already hold the snapshot while its
# indexes do not yet hold what the snapshot stands for; started again it must take that up and end with every
# acknowledged document, as the other nodes hold them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a node whose Raft log took a snapshot it had not finished installing, coming back past it without its writes
#     (nothing at the start compared the stored snapshot with how far the node had run): short for good
#   * a restore taken up again that runs a write twice, or leaves the node with other documents than the leader
#   * a node that does not start again after the kill
#
# RED on team/search 28955ee60 (twice): the node back holds 1 document of 6001, and stays short -- it follows the log
# after the snapshot (the write after it reaches it), never what the snapshot stands for.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

# The log compacted every 20 entries (checked every five seconds).
export SOCKETLEY_SEARCH_RAFT_COMPACT=20
daemon_isolate search_nodes_restore_crash
T="$SOCKETLEY_TMPD"
declare -A PORT=([a]=$((SL_PORT_BASE+1975)) [b]=$((SL_PORT_BASE+1976)) [c]=$((SL_PORT_BASE+1977)))
trap 'kill -CONT "${lpid:-0}" 2>/dev/null; daemon_stop' EXIT

echo "=== Integration: a search cluster's node killed while it installs a snapshot ==="
daemon_start "$BIN"
search_keys "$T/keys"
for n in a b c; do
    { echo "self $n"; for m in a b c; do echo "node $m http://127.0.0.1:${PORT[$m]}"; done; echo "key clusterNodeKey0123456789"; } > "$T/nodes-$n"
    "$BIN" create search s$n -p "${PORT[$n]}" --keys "$T/keys" --dir "$T/$n" --nodes "$T/nodes-$n" -s >/dev/null 2>&1 || bad "create $n" "$(tail -3 "$SOCKETLEY_DLOG")"
done
leader() { for n in a b c; do [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 -X DELETE -H "Authorization: Bearer $SKEY" "http://127.0.0.1:${PORT[$n]}/indexes/zz-probe")" = 202 ] && { echo $n; return; }; done; echo none; }
L=none; for _ in $(seq 1 150); do L=$(leader); [ "$L" != none ] && break; sleep 0.1; done
same "a leader is elected" "$([ "$L" != none ] && echo yes)" "yes"
t=$(leader_write_sure /indexes/books/documents '[{"id":0,"t":"first"}]')
same "a first document on every node" "$(wait_task "${PORT[$L]}" "$t") $(for n in a b c; do wait_docs "${PORT[$n]}" books 1; done | tr '\n' ' ')" "succeeded 1 1 1 "

F=$(for n in a b c; do [ $n != "$L" ] && { echo $n; break; }; done)
"$BIN" stop s$F >/dev/null 2>&1
# Many writes, a batch of documents each, so the copy the node takes back is more than an instant's work.
for i in $(seq 1 120); do
    docs=$(python3 -c "import json,sys; i=int(sys.argv[1]); print(json.dumps([{'id': i*100+k, 't': 'w %d %d ' % (i, k) + 'x' * 2000} for k in range(50)]))" $i)
    tl=$(leader_write_sure /indexes/books/documents "$docs") || echo "    (batch $i was taken by no node)"
    echo "$i ${tl:--}" >> "$T/batches"
done
# The leader read once it is known again: under load one can be elected just now.
L=none; for _ in $(seq 1 150); do L=$(leader); [ "$L" != none ] && break; sleep 0.1; done
got=$(wait_docs "${PORT[$L]}" books 6001 300)
same "the writes while it is away succeed" "$(wait_task "${PORT[$L]}" "$tl") $got" "succeeded 6001"
# A short count names the batches missing on the leader, what their tasks say there, and what the runtimes warned of.
if [ "$got" != 6001 ]; then
    api "${PORT[$L]}" GET '/indexes/books/documents?limit=20000&fields=id' > "$T/ids.json"
    while read -r i t; do
        n=$(jq_py "print(sum(1 for r in d.get('results',[]) if $i*100 <= int(r['id']) < $i*100+50))" < "$T/ids.json")
        [ "$n" = 50 ] || [ "$t" = - ] || echo "    (batch $i, task $t at $L: $n of 50 held; $(api "${PORT[$L]}" GET "/tasks/$t" | head -c 400))"
    done < "$T/batches"
    for n in a b c; do [ $n = "$F" ] || echo "    ($n holds $(wait_docs "${PORT[$n]}" books 6001 1))"; done
    grep -E 'WARN|ERROR' "$SOCKETLEY_DLOG" | grep -v 'killed by signal' | tail -20 | sed 's/^/    /'
fi
# A snapshot past the first (snap-<index>-<term>, index 0 the one the log was made with).
compacted() { ls "$T/$L/raft" 2>/dev/null | grep '^snap-' | grep -v -c '^snap-0000000000000000-'; }
for _ in $(seq 1 150); do [ "$(compacted)" -ge 1 ] && break; sleep 0.1; done
same "the leader's log is compacted past it" "$([ "$(compacted)" -ge 1 ] && echo yes)" "yes"

# Started again, and killed the moment it says it installs the snapshot -- the leader's worker, which streams it the
# writes it takes, frozen first, so the node has the snapshot in its Raft log and not what it stands for.
lpid=$(ss -ltnpH "sport = :${PORT[$L]}" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | head -1)
from=$(wc -l < "$SOCKETLEY_DLOG")
"$BIN" start s$F >/dev/null 2>&1
killed=no
for _ in $(seq 1 600); do
    if tail -n +"$((from + 1))" "$SOCKETLEY_DLOG" | grep -q "search s$F: installing a snapshot"; then
        kill -STOP "$lpid"
        pid=$(ss -ltnpH "sport = :${PORT[$F]}" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | head -1)
        [ -n "$pid" ] && kill -9 "$pid" && killed=yes
        kill -CONT "$lpid"
        break
    fi
    sleep 0.01
done
in_before=$(tail -n +"$((from + 1))" "$SOCKETLEY_DLOG" | grep -c "search s$F: the snapshot is in")
same "killed while it installs the snapshot" "$killed $in_before" "yes 0"
for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:${PORT[$F]}/health" && break; "$BIN" start s$F >/dev/null 2>&1; sleep 0.2; done
same "it starts again" "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT[$F]}/health")" "200"
same "and holds every document the cluster acknowledged" "$(wait_docs "${PORT[$F]}" books 6001 600)" "6001"
echo "  (it had $(grep -c "search s$F: the snapshot is in" "$SOCKETLEY_DLOG") restores finish; taken before the kill: $(tail -n +"$((from + 1))" "$SOCKETLEY_DLOG" | grep -c "search s$F: installing") installing)"
# The leader's worker was frozen for the kill, which under load can last an election: the write goes to the node that
# leads now.
L=none; for _ in $(seq 1 150); do L=$(leader); [ "$L" != none ] && break; sleep 0.1; done
t=$(leader_write /indexes/books/documents '[{"id":999999,"t":"after"}]')
same "then follows the log" "$(wait_task "${PORT[$L]}" "$t") $(for n in a b c; do wait_docs "${PORT[$n]}" books 6002 300; done | tr '\n' ' ')" "succeeded 6002 6002 6002 "

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 8 ] || exit 1
