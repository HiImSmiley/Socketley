#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --nodes, a node that comes to lead while it installs a snapshot -- the leader that sent it frozen
# mid-copy, so the other two elect one of themselves -- takes no write until its indexes hold what its log stands for,
# hands the leadership on, and ends the install once the copy's source is back.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a write taken by a node installing a snapshot: under a uid of the snapshot's own tasks (its counter stood where
#     its log had run), held behind the install, and then the log's task of that uid in its place -- answered 202,
#     read back succeeded, on no node; or, when a copy brings the snapshot, a task the install waits for while it
#     waits for the install: enqueued for good (the gate of 2026-12-06: "got enqueued 85 85 85 85")
#   * the leadership kept by a node that cannot run what it commits
#   * the install never ending once its source is back
#   * a cut-off leader's proposals holding up the copy's tasks behind them, or left waiting once the copy is in
#   * their clients answered 202 before a majority held them, the uids then the new leader's writes: RED on team/sql
#     370aeba12 "202 202" and "uid 53: 901 missing"; answered 503 once the leader knows them lost
#
# RED without the fix (team/sql 9aee46a9b): "it takes no write while it installs" got "task 27: enqueued" (the
# snapshot's last task 51), and "and hands the leadership on" got the node installing.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

# The log compacted every 20 entries (checked every five seconds), so a node away for 25 writes is behind a snapshot.
export SOCKETLEY_SEARCH_RAFT_COMPACT=20
daemon_isolate search_nodes_restore_lead
T="$SOCKETLEY_TMPD"
declare -A PORT=([a]=$((SL_PORT_BASE+1981)) [b]=$((SL_PORT_BASE+1982)) [c]=$((SL_PORT_BASE+1983)))
trap 'kill -CONT "${lpid:-0}" 2>/dev/null; daemon_stop' EXIT

echo "=== Integration: a search cluster's node that leads while it installs a snapshot ==="
daemon_start "$BIN"
search_keys "$T/keys"
for n in a b c; do
    { echo "self $n"; for m in a b c; do echo "node $m http://127.0.0.1:${PORT[$m]}"; done; echo "key clusterNodeKey0123456789"; } > "$T/nodes-$n"
    "$BIN" create search s$n -p "${PORT[$n]}" --keys "$T/keys" --dir "$T/$n" --nodes "$T/nodes-$n" -s >/dev/null 2>&1 || bad "create $n" "$(tail -3 "$SOCKETLEY_DLOG")"
done
# The node of $@ that leads now; none while there is none (the frozen one is never asked: its worker would not answer).
leader_of() { for n in "$@"; do [ "$(stat_of s$n cluster_role 2>/dev/null)" = leader ] && { echo $n; return; }; done; echo none; }
leader() { leader_of a b c; }
pid_of() { ss -ltnpH "sport = :${PORT[$1]}" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | head -1; }
installs() { grep -c "search s$1: installing a snapshot" "$SOCKETLEY_DLOG"; }
ins() { grep -c "search s$1: the snapshot is in" "$SOCKETLEY_DLOG"; }
L=none; for _ in $(seq 1 150); do L=$(leader); [ "$L" != none ] && break; sleep 0.1; done
same "a leader is elected" "$([ "$L" != none ] && echo yes)" "yes"
docs=$(python3 -c 'import json; print(json.dumps([{"id": i, "t": "book %d" % i} for i in range(1, 11)]))')
t=$(leader_write_sure /indexes/books/documents "$docs")
same "ten documents on every node" "$(wait_task "${PORT[$(leader)]}" "$t") $(for n in a b c; do wait_docs "${PORT[$n]}" books 10; done | tr '\n' ' ')" "succeeded 10 10 10 "

# The node of $@ that leads now, by the leader's own port, with no wait.
lport() { local l; for _ in $(seq 1 150); do l=$(leader); [ "$l" != none ] && { echo "${PORT[$l]}"; return; }; sleep 0.1; done; echo "${PORT[a]}"; }
leads() { grep -c "search s$1: term [0-9]*, this node leads" "$SOCKETLEY_DLOG"; }

# A follower away while the log is compacted past it, started again, and its leader frozen the moment it installs the
# snapshot: the copy stalls, and the other two elect one of themselves -- tried again until the node installing wins.
id=10 won=no
for round in $(seq 1 16); do
    L=none; for _ in $(seq 1 150); do L=$(leader); [ "$L" != none ] && break; sleep 0.1; done
    F=$(for n in a b c; do [ $n != "$L" ] && { echo $n; break; }; done)
    X=$(for n in a b c; do [ $n != "$L" ] && [ $n != "$F" ] && echo $n; done)
    "$BIN" stop s$F >/dev/null 2>&1
    snaps0=$(stat_of s$L cluster_snapshots)
    for _ in $(seq 1 25); do id=$((id + 1)); tl=$(leader_write_sure /indexes/books/documents "[{\"id\":$id,\"t\":\"book $id\"}]"); done
    wait_task "$(lport)" "$tl" >/dev/null
    L=$(leader)
    for _ in $(seq 1 150); do [ "$(stat_of s$L cluster_snapshots)" -ge $((snaps0 + 1)) ] && break; sleep 0.1; done
    lpid=$(pid_of "$L") i0=$(installs "$F") in0=$(ins "$F") lead0=$(leads "$F")
    # Frozen the moment the log says the install began: a poll over the whole log came too late under load.
    ( grep -m1 -q "search s$F: installing a snapshot" < <(timeout 30 tail -n0 -F "$SOCKETLEY_DLOG" 2>/dev/null) &&
      kill -STOP "$lpid" ) & frz=$!
    sleep 0.2
    "$BIN" start s$F >/dev/null 2>&1
    wait "$frz"
    for _ in $(seq 1 100); do [ "$(leads "$F")" -gt "$lead0" ] || [ "$(leader_of "$X")" = "$X" ] && break; sleep 0.1; done
    [ "$(leads "$F")" -gt "$lead0" ] && [ "$(ins "$F")" = "$in0" ] && { won=yes; break; }
    kill -CONT "$lpid"; lpid=
    for _ in $(seq 1 300); do [ "$(ins "$F")" -gt "$in0" ] && break; sleep 0.1; done
done
same "a node installing a snapshot comes to lead" "$won" "yes"

# A write to it now is refused (503 while it leads, 307 once it has handed on), never taken to wait for good.
id=$((id + 1))
a=$(api "${PORT[$F]}" POST /indexes/books/documents --data "[{\"id\":$id,\"t\":\"to the node installing\"}]")
t=$(task_of <<<"$a")
same "it takes no write while it installs" "$([ -n "$t" ] && echo "task $t: $(wait_task "${PORT[$F]}" "$t")")" ""
for _ in $(seq 1 100); do [ "$(leader_of "$X")" = "$X" ] && break; sleep 0.1; done
same "and hands the leadership on while its source is frozen" "$(leader_of "$F" "$X")" "$X"
kill -CONT "$lpid"; lpid=
for _ in $(seq 1 300); do [ "$(ins "$F")" -gt "$in0" ] && break; sleep 0.1; done
same "the install ends once its source is back" "$([ "$(ins "$F")" -gt "$in0" ] && echo in)" "in"

# Every node then follows the log, the one that installed too.
id=$((id + 1))
t=$(leader_write_sure /indexes/books/documents "[{\"id\":$id,\"t\":\"after\"}]")
want=$((id - 1))
same "then every node follows the log, holding every write" \
    "$(wait_task "$(lport)" "$t") $(for n in a b c; do wait_docs "${PORT[$n]}" books "$want" 300; done | tr '\n' ' ')" \
    "succeeded $want $want $want "

# A leader left alone with two writes it cannot commit (the others frozen, then killed, so what it sent them is
# lost), itself frozen while the other two elect a leader that deletes a task and compacts its log: once thawed it is
# behind a snapshot only a copy of every index brings, and its two proposals wait for entries the install holds back.
L=none; for _ in $(seq 1 150); do L=$(leader); [ "$L" != none ] && break; sleep 0.1; done
O=$(for n in a b c; do [ $n != "$L" ] && echo $n; done | tr '\n' ' ')
declare -A OP; for n in $O; do OP[$n]=$(pid_of $n); kill -STOP "${OP[$n]}"; done
# Answered once the leader knows what became of them: left running, read after it is thawed.
for i in 1 2; do
    api "${PORT[$L]}" POST /indexes/books/documents --max-time 120 -w ' %{http_code}' \
        --data "[{\"id\":90$i,\"t\":\"cut off $i\"}]" > "$T/w$i" &
done
sleep 1
lpid=$(pid_of "$L"); kill -STOP "$lpid"
for n in $O; do kill -9 "${OP[$n]}"; done
for n in $O; do for _ in $(seq 1 50); do [ -z "$(pid_of $n)" ] && break; sleep 0.1; done; "$BIN" start s$n >/dev/null 2>&1; done
# The other two alone, the frozen one never asked; each write read back and sent again as a client does.
leader() { leader_of $O; }
# A node's newest snapshot file, from its raft directory: the stats of a node started again are not its worker's.
snap_of() { ls "$T/$1/raft" 2>/dev/null | grep '^snap-' | sort | tail -1; }
declare -A S0; for n in $O; do S0[$n]=$(snap_of $n); done
for _ in $(seq 1 25); do id=$((id + 1)); tl=$(leader_write_sure /indexes/books/documents "[{\"id\":$id,\"t\":\"book $id\"}]"); done
td=$(api "$(leader_port)" DELETE "/tasks?uids=$tl" | task_of)
wait_task "$(leader_port)" "$td" >/dev/null
compacted() { for n in $O; do [ "$(snap_of $n)" != "${S0[$n]}" ] || return 1; done; }
for _ in $(seq 1 200); do compacted && break; sleep 0.1; done
same "a cut-off leader holds its writes, while the other two lead and compact their logs past them" \
    "$(compacted && echo compacted)" "compacted"
in0=$(ins "$L") c0=$(grep -c "search s$L: the snapshot is in, by a copy" "$SOCKETLEY_DLOG")
kill -CONT "$lpid"; lpid=
leader() { leader_of a b c; }
for _ in $(seq 1 300); do [ "$(ins "$L")" -gt "$in0" ] && break; sleep 0.1; done
same "thawed, it installs the snapshot by a copy and ends it" \
    "$([ "$(grep -c "search s$L: the snapshot is in, by a copy" "$SOCKETLEY_DLOG")" -gt "$c0" ] && echo copy)" "copy"
code_of() { sed -n 's/.* \([0-9][0-9]*\)$/\1/p' "$T/w$1"; }
for i in 1 2; do for _ in $(seq 1 1200); do [ -n "$(code_of $i)" ] && break; sleep 0.1; done; done
same "and its writes are answered once it knows them lost, none with a uid" \
    "$(for i in 1 2; do echo "$(code_of $i)"; done | grep -v -x -E '503|307' | tr '\n' ' ')" ""
told=$(for i in 1 2; do t=$(sed 's/ [0-9]*$//' "$T/w$i" | task_of); [ -n "$t" ] && \
    [ "$(api "$(leader_port)" GET /indexes/books/documents/90$i -o /dev/null -w '%{http_code}')" != 200 ] && echo "uid $t: 90$i missing"; done)
same "and no uid it told a client names another write" "$told" ""
same "holding what the cluster holds" "$(wait_docs "${PORT[$L]}" books "$((id - 1))" 300)" "$((id - 1))"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 12 ] || exit 1
