#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --nodes, a snapshot installed -- a node stopped while the leader's log is compacted past where it
# stood comes back by a snapshot and takes from the leader the writes after its last task alone (documents added and
# deleted, a settings change), under the same task uids; a node joining with nothing is sent a copy of every index.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a node a little behind sent a copy of every index (B67's restore: the whole copy for a few missing tasks)
#   * a write made while the node was away missing on it, or a deleted document still there, or the settings old
#   * a task uid that means another task on the node restored
#   * a node restored that runs the tasks it already held again, or not the log after the snapshot
#   * a node behind a task the leader deleted not sent the copy, or killed taking it while it holds an index
#     (the reset walked m_indexes while each deletion it enqueued took one out: bad_alloc, the worker aborted, and
#     started again past the snapshot without its writes)
#   * a joining node with nothing that is not sent the copy, or misses documents of it
#
# The way each snapshot went in is read from the daemon's log ("the snapshot is in, by the N writes after task M" or
# "by a copy of every index"): `stats` of a search runtime stopped and started again prints a run the daemon holds,
# not the worker's (candidate at the applied index it started from), so its cluster_* lines say nothing of a restore.
#
# RED on team/search 4d5142bf3 (before this test): the node back aborts with bad_alloc installing the snapshot (the
# reset above) and comes up past it with 10 documents -- every restore check fails.  RED with cluster_restore asking
# from task 0 alone (the full copy of B67, the reset fixed) the node back is sent a copy:
# "taking the writes after its last task, no copy of the index" fails (copies 1, tasks 0), and "a task uid of the
# writes it took is the same task there" with it (the copy's tasks are the node's own, under its own uids).
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

# The log compacted every 20 entries (checked every five seconds), so a node away for 60 writes is behind a snapshot.
export SOCKETLEY_SEARCH_RAFT_COMPACT=20
daemon_isolate search_nodes_restore
T="$SOCKETLEY_TMPD"
declare -A PORT=([a]=$((SL_PORT_BASE+1991)) [b]=$((SL_PORT_BASE+1992)) [c]=$((SL_PORT_BASE+1993)) [d]=$((SL_PORT_BASE+1994)))
trap daemon_stop EXIT

echo "=== Integration: a search cluster's node restored from a snapshot ==="
daemon_start "$BIN"
search_keys "$T/keys"
files() {
    local n m
    for n in "$@"; do
        { echo "self $n"; for m in $MEMBERS; do echo "node $m http://127.0.0.1:${PORT[$m]}"; done
          echo "key clusterNodeKey0123456789"; [ "$n" = "${JOINER:-}" ] && echo join; } > "$T/nodes-$n.new"
        mv "$T/nodes-$n.new" "$T/nodes-$n"
    done
}
MEMBERS="a b c"; files a b c
for n in a b c; do
    "$BIN" create search s$n -p "${PORT[$n]}" --keys "$T/keys" --dir "$T/$n" --nodes "$T/nodes-$n" -s >/dev/null 2>&1 || bad "create $n" "$(tail -3 "$SOCKETLEY_DLOG")"
done
# How a node's snapshots went in, from the daemon's log (its stats of a runtime started again are not the worker's):
# "by the N writes after task M" or "by a copy of every index". restored NODE WAY: how many went in that way.
restored() { grep -c -E "search s$1: the snapshot is in, $2" "$SOCKETLEY_DLOG"; }
taken() { grep -o -E "search s$1: the snapshot is in, by the [0-9]+ writes" "$SOCKETLEY_DLOG" | tail -1 | grep -o -E '[0-9]+ writes' | cut -d' ' -f1; }
wait_restored() { local _; for _ in $(seq 1 200); do [ "$(restored "$1" "$2")" -ge "$3" ] && return 0; sleep 0.1; done; return 1; }
leader() { for n in a b c d; do [ "$(stat_of s$n cluster_role 2>/dev/null)" = leader ] && { echo $n; return; }; done; echo none; }
L=none; for _ in $(seq 1 100); do L=$(leader); [ "$L" != none ] && break; sleep 0.1; done
same "a leader is elected" "$([ "$L" != none ] && echo yes)" "yes"
docs=$(python3 -c 'import json; print(json.dumps([{"id": i, "t": "book %d" % i} for i in range(1, 11)]))')
t=$(api "${PORT[$L]}" POST /indexes/books/documents --data "$docs" | task_of)
same "ten documents on every node" "$(wait_task "${PORT[$L]}" "$t") $(for n in a b c; do wait_docs "${PORT[$n]}" books 10; done | tr '\n' ' ')" "succeeded 10 10 10 "

# A follower away while 50 writes, a deletion and a settings change go through the log and past a snapshot (one is
# taken at the next five-second check, of all the leader has applied).
F=$(for n in a b c; do [ $n != "$L" ] && { echo $n; break; }; done)
"$BIN" stop s$F >/dev/null 2>&1
snaps0=$(stat_of s$L cluster_snapshots)
for i in $(seq 11 60); do t=$(api "${PORT[$L]}" POST /indexes/books/documents --data "[{\"id\":$i,\"t\":\"book $i\"}]" | task_of); done
tw=$t
td=$(api "${PORT[$L]}" DELETE /indexes/books/documents/5 | task_of)
ts=$(api "${PORT[$L]}" PUT /indexes/books/settings/filterable-attributes --data '["t"]' | task_of)
same "the writes while it is away succeed" "$(wait_task "${PORT[$L]}" "$tw") $(wait_task "${PORT[$L]}" "$td") $(wait_task "${PORT[$L]}" "$ts")" "succeeded succeeded succeeded"
for _ in $(seq 1 150); do [ "$(stat_of s$L cluster_snapshots)" -ge $((snaps0 + 1)) ] && break; sleep 0.1; done
same "the leader's log is compacted past it" "$([ "$(stat_of s$L cluster_snapshots)" -ge $((snaps0 + 1)) ] && echo yes)" "yes"

"$BIN" start s$F >/dev/null 2>&1
wait_health "${PORT[$F]}"
same "the node back holds every document but the deleted one" "$(wait_docs "${PORT[$F]}" books 59 300)" "59"
wait_restored "$F" "by the [0-9]+ writes after task" 1
same "by a snapshot" "$([ "$(restored "$F" "")" -ge 1 ] && echo yes)" "yes"
same "taking the writes after its last task, no copy of the index" \
    "$(restored "$F" "by a copy") $([ "$(taken "$F")" -ge 20 ] && echo tasks)" "0 tasks"
# The count passes 59 once books 1-59 are in, before book 60 and the deletion after it: the deletion waited for itself.
for _ in $(seq 1 300); do [ "$(api "${PORT[$F]}" GET /indexes/books/documents/5 -o /dev/null -w '%{http_code}')" = 404 ] && break; sleep 0.1; done
same "the deleted document is gone there" "$(api "${PORT[$F]}" GET /indexes/books/documents/5 -o /dev/null -w '%{http_code}')" "404"
# The settings change is the log's last write, taken after the deletion the count waited for: waited for itself.
for _ in $(seq 1 300); do [ "$(api "${PORT[$F]}" GET /indexes/books/settings/filterable-attributes)" = '["t"]' ] && break; sleep 0.1; done
same "and the settings changed" "$(api "${PORT[$F]}" GET /indexes/books/settings/filterable-attributes)" '["t"]'
same "a task uid of the writes it took is the same task there" \
    "$(api "${PORT[$F]}" GET "/tasks/$tw" | jq_py 'print(d["type"], d["status"], d["indexUid"])')" "documentAdditionOrUpdate succeeded books"
t=$(api "${PORT[$L]}" POST /indexes/books/documents --data '[{"id":61,"t":"after the restore"}]' | task_of)
same "and the log after the snapshot runs on it" "$(wait_task "${PORT[$L]}" "$t") $(wait_docs "${PORT[$F]}" books 60 100)" "succeeded 60"

# Away again, and behind a write whose task the leader then deletes: it cannot take the writes after its last task,
# so it is sent a copy -- and drops the index it holds first (each deletion enqueued from a list of the names, not
# from the map of indexes the first deletion run takes the index out of: the walk read a freed name, bad_alloc).
"$BIN" stop s$F >/dev/null 2>&1
snaps0=$(stat_of s$L cluster_snapshots)
t=$(api "${PORT[$L]}" POST /indexes/books/documents --data '[{"id":62,"t":"its task deleted"}]' | task_of)
wait_task "${PORT[$L]}" "$t" >/dev/null
for i in $(seq 63 86); do tl=$(api "${PORT[$L]}" POST /indexes/books/documents --data "[{\"id\":$i,\"t\":\"book $i\"}]" | task_of); done
wait_task "${PORT[$L]}" "$tl" >/dev/null
td=$(api "${PORT[$L]}" DELETE "/tasks?uids=$t" | task_of)
same "a task of the writes it missed deleted on the leader" "$(wait_task "${PORT[$L]}" "$td") $(api "${PORT[$L]}" GET "/tasks/$t" -o /dev/null -w '%{http_code}')" "succeeded 404"
for _ in $(seq 1 150); do [ "$(stat_of s$L cluster_snapshots)" -ge $((snaps0 + 1)) ] && break; sleep 0.1; done
"$BIN" start s$F >/dev/null 2>&1
wait_health "${PORT[$F]}"
same "the node back behind it holds every document" "$(wait_docs "${PORT[$F]}" books 85 300)" "85"
wait_restored "$F" "by a copy of every index" 1
same "by a copy of the index it held" "$(restored "$F" "by a copy of every index") $(api "${PORT[$F]}" GET /indexes/books/documents/62 -o /dev/null -w '%{http_code}')" "1 200"

# A fourth node joins with nothing: sent a copy of every index, then the log.
MEMBERS="a b c d"; JOINER=d; files a b c d
"$BIN" create search sd -p "${PORT[d]}" --keys "$T/keys" --dir "$T/d" --nodes "$T/nodes-d" -s >/dev/null 2>&1 || bad "create d" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 150); do L=$(leader); [ "$L" != none ] && [ "$(stat_of s$L cluster_members)" = 4 ] && break; sleep 0.2; done
same "a node joins" "$(stat_of s$L cluster_members)" "4"
same "and holds every document" "$(wait_docs "${PORT[d]}" books 85 300)" "85"
wait_restored d "by a copy of every index" 1
same "by a copy of the index" "$(restored d "by a copy of every index")" "1"
# The join can move the leadership after L was read: the write follows it, as a client does.
t=$(leader_write /indexes/books/documents '[{"id":100,"t":"after the join"}]'); L=$(leader)
same "then follows the log" "$(wait_task "${PORT[$L]}" "$t") $(for n in a b c d; do wait_docs "${PORT[$n]}" books 86 100; done | tr '\n' ' ')" "succeeded 86 86 86 86 "

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 18 ] || exit 1
