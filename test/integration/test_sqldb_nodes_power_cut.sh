#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory, devices and port window, so it runs beside the others
# Integration test: three sql nodes (--nodes) losing power, every commit answered before the cut is on every node
# after it. Each node's directory (its databases and their Raft logs) lies on a dm-flakey device of its own under a
# dm-delay that holds each flush 100 ms (lib_power_cut.sh), so an answer given before the majority's sync is ahead of
# it by that much; a cut makes the devices drop every write from one moment, the processes are killed, the
# filesystems unmounted (what was only in their page cache gone), mounted again and the nodes started.
#   all three   cut together under 8 writers at the leader (target_session_attrs=read-write over the three);
#   leader      one node stopped, the leader and the other follower take the writes and are cut together; the stopped
#               node and the follower come back first and elect a leader of their own, the old leader after them.
# The writers connect with target_session_attrs=read-write, so after the cut they find the new leader as a client does.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a commit answered before most nodes have it on their disks (an id answered, then gone from every node)
#   * a node that does not start on its disk after the cut, or a cluster that elects no leader again
#   * an entry applied twice, or nodes that end with different rows (the checksums of the table differ)
#   * a write refused for good after the cut (the new leader takes none)
#
# RED: the leader answers at the proposal, not once most nodes hold it (db_storage.cpp's commit): "all three: every
# answered commit is on every node" fails.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"
. "$HERE/lib_power_cut.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: three sql nodes losing power, every answered commit kept ==="
PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }
[ -n "$(psql_bin)" ] || { echo "  SKIP: no psql"; exit 0; }
export PC_FLUSH_DELAY_MS=${PC_FLUSH_DELAY_MS:-100}
pc_need || { echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate sqldb_nodes_power_cut
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 2141))
declare -A PORT=([a]=$B [b]=$((B + 10)) [c]=$((B + 20)))
LOAD=""
cleanup() {
    [ -n "$LOAD" ] && kill "$LOAD" 2>/dev/null
    local n p
    for n in a b c; do for p in $(pids_of $n); do kill -CONT "$p" 2>/dev/null; done; done
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    pc_cleanup
    daemon_stop
}
# A node's worker processes: those listening on its client port.
pids_of() { ss -ltnpH "sport = :${PORT[$1]}" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "${SOCKETLEY_DPID:-0}" | sort -u; }
trap cleanup EXIT
for n in a b c; do pc_make $n "$T/m$n" || { bad "$n: device" "dm-flakey"; exit 1; }; done
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
daemon_start "$BIN"
for n in a b c; do
    { echo "self $n"; for m in a b c; do echo "node $m 127.0.0.1:${PORT[$m]} 127.0.0.1:$((PORT[$m] + 5))"; done
      echo "voters a b c"; echo "key cluster the-cluster-secret-0123456789"; } > "$T/$n.nodes"
    "$BIN" create sql $n -p "${PORT[$n]}" --users "$T/users" --dir "${PC_MNT[$n]}/db" --cache 16M --nodes "$T/$n.nodes" -s \
        >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
ALL="host=127.0.0.1,127.0.0.1,127.0.0.1 port=${PORT[a]},${PORT[b]},${PORT[c]} user=app password=app-pw sslmode=disable connect_timeout=3"
q() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 10 "$(psql_bin)" -XAtq "host=127.0.0.1 port=${PORT[$1]} user=app dbname=${3:-shop}" -c "$2" 2>&1; }
leader_of() {   # the node whose `nodes` says it leads shop
    local n; for n in "$@"; do "$BIN" "$n" nodes 2>/dev/null | awk -F'\t' '$1=="shop" && $3=="leader" {f=1} END {exit !f}' && { echo "$n"; return; }; done
    echo none
}
wait_leader() { local _ L; for _ in $(seq 1 150); do L=$(leader_of "$@"); [ "$L" != none ] && { echo $L; return; }; sleep 0.2; done; echo none; }

cat > "$T/load.py" <<'PY'
import sys, threading, time, psycopg
dsn, mode = sys.argv[1], sys.argv[2]
def connect(db="shop"):
    return psycopg.connect(dsn + f" dbname={db} target_session_attrs=read-write", autocommit=True)
def ready(db="shop"):
    # A leader is elected and the database opened on it a moment after the nodes start.
    last = None
    for _ in range(300):
        try:
            return connect(db)
        except psycopg.OperationalError as e:
            last = e
            time.sleep(0.1)
    raise last
def retried(fn):
    # A statement refused while the leadership moves or the database opens (57P03, 25006, 40001) is tried again.
    last = None
    for _ in range(150):
        try:
            return fn()
        except psycopg.errors.DuplicateDatabase:
            return None
        except psycopg.Error as e:
            last = e
            time.sleep(0.2)
    raise last
if mode == "setup":
    # Until every database's leadership has gone over to the catalog's leader, the node that writes postgres may
    # not be the one that writes the catalog: asked again until one takes it.
    for _ in range(100):
        try:
            ready("postgres").execute("CREATE DATABASE shop")
            break
        except psycopg.errors.DuplicateDatabase:
            break
        except psycopg.Error:
            time.sleep(0.2)
    retried(lambda: ready().execute("CREATE TABLE t (id bigint PRIMARY KEY, w int NOT NULL)"))
    sys.exit(0)
if mode == "one":
    print(retried(lambda: ready().execute("INSERT INTO t VALUES (%s, 0) RETURNING id", (int(sys.argv[3]),)).fetchone()[0]))
    sys.exit(0)
# load <log> <first id>: 8 writers until killed, each answered id one line with the time its answer came.
log, first = sys.argv[3], int(sys.argv[4])
lock = threading.Lock()
out = open(log, "a", buffering=1)
# A refused or broken write is not counted and the writer connects again, as a client does while leadership moves.
def writer(k):
    c = None
    i = first + k * 1000000
    while True:
        try:
            c = c or connect()
            got = c.execute("INSERT INTO t VALUES (%s, %s) RETURNING id", (i, k)).fetchone()[0]
            with lock:
                out.write(f"{time.time():.6f} {got}\n")
        except Exception:
            c = None
            time.sleep(0.05)
        i += 1
ts = [threading.Thread(target=writer, args=(k,)) for k in range(8)]
for t in ts: t.start()
for t in ts: t.join()
PY

crash_and_remount() {   # the daemon and every worker killed, the named nodes' filesystems down and up as their disks hold them
    local n p
    for n in a b c; do for p in $(pids_of $n); do kill -9 "$p" 2>/dev/null; done; done
    kill -9 "$SOCKETLEY_DPID" 2>/dev/null; wait "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "$SOCKETLEY_SOCKET"
    for n in "$@"; do pc_unmount $n || bad "$n: unmount" "the mount stayed busy"; done
    for n in "$@"; do pc_restore $n || bad "$n: mount again" "the device did not mount after the cut"; done
    rm -f "$SOCKETLEY_SOCKET"
    daemon_start "$BIN"
}
up() { sql_ready "${PORT[$1]}" >/dev/null 2>&1 || { "$BIN" start $1 >/dev/null 2>&1; sql_ready "${PORT[$1]}" >/dev/null 2>&1; }; }
# The ids of `file` a node does not hold.
missing_on() {
    local got
    got=$(q "$1" "SELECT id FROM t ORDER BY id" | sort)
    comm -23 <(sort -u "$2") <(echo "$got") | wc -l
}
digest() { q "$1" "SELECT count(*), md5(string_agg(id::text || ':' || w, ',' ORDER BY id)) FROM t"; }

for n in a b c; do sql_ready "${PORT[$n]}" >/dev/null 2>&1 || bad "node $n answers" "no answer"; done
timeout 120 "$PY" "$T/load.py" "$ALL" setup >/dev/null 2>&1 || { bad "setup" "the database and its table"; exit 1; }
sync

# ── all three cut together under load ───────────────────────────────────────
"$PY" "$T/load.py" "$ALL" load "$T/acked1.t" 1 2>/dev/null &
LOAD=$!
sleep 4
CUT=$(date +%s.%N)
pc_cut a b c || bad "drop writes" "dmsetup"
sleep 0.5
crash_and_remount a b c
kill "$LOAD" 2>/dev/null; wait "$LOAD" 2>/dev/null; LOAD=""
# An answer that came after the cut began may be of a write the device dropped, and the cut does not count it.
before_cut() { awk -v c="$CUT" '$1 < c { print $2 }' "$1"; }
before_cut "$T/acked1.t" > "$T/acked1"
n1=$(sort -u "$T/acked1" | wc -l)
[ "$n1" -ge 20 ] && ok "all three: $n1 commits answered before the cut" || bad "all three: commits answered before the cut" "$n1"
for n in a b c; do up $n; done
L=$(wait_leader a b c)
same "all three: a leader again after the cut" "$([ "$L" != none ] && echo yes)" "yes"
same "all three: a commit after the cut is answered" "$(timeout 120 "$PY" "$T/load.py" "$ALL" one 900000001 2>&1 | tail -1)" "900000001"
sleep 1
for n in a b c; do same "all three: every answered commit is on node $n" "$(missing_on $n "$T/acked1")" "0"; done
echo "  (step: all three checked)"
same "all three: the nodes hold the same rows" "$(digest a)|$(digest b)" "$(digest c)|$(digest c)"

# ── leader and one follower cut, the third stopped ──────────────────────────
L=$(wait_leader a b c)
X=$(for n in a b c; do [ $n != "$L" ] && { echo $n; break; }; done)
F=$(for n in a b c; do [ $n != "$L" ] && [ $n != "$X" ] && echo $n; done)
"$BIN" stop $X >/dev/null 2>&1
"$PY" "$T/load.py" "$ALL" load "$T/acked2.t" 50000000 2>/dev/null &
LOAD=$!
sleep 3
CUT=$(date +%s.%N)
pc_cut "$L" "$F" || bad "drop writes" "dmsetup"
sleep 0.5
# The old leader kept down when the daemon comes back, to start last.
"$BIN" stop $L >/dev/null 2>&1
crash_and_remount "$L" "$F"
kill "$LOAD" 2>/dev/null; wait "$LOAD" 2>/dev/null; LOAD=""
before_cut "$T/acked2.t" > "$T/acked2"
n2=$(sort -u "$T/acked2" | wc -l)
[ "$n2" -ge 10 ] && ok "leader: $n2 commits answered by two nodes of three" || bad "leader: commits answered by two nodes of three" "$n2"
up "$F"; "$BIN" start $X >/dev/null 2>&1; up "$X"
echo "  (step: $F and $X up)"
L2=$(wait_leader "$X" "$F")
same "leader: the stopped node and the follower elect a leader" "$([ "$L2" != none ] && echo yes)" "yes"
same "leader: and take a commit of their own" "$(timeout 120 "$PY" "$T/load.py" "$ALL" one 900000002 2>&1 | tail -1)" "900000002"
"$BIN" start $L >/dev/null 2>&1; up "$L"
echo "  (step: $L up again)"
cat "$T/acked1" "$T/acked2" > "$T/acked"; echo 900000001 >> "$T/acked"; echo 900000002 >> "$T/acked"
want=$(sort -u "$T/acked" | wc -l)
for n in a b c; do
    got=""; for _ in $(seq 1 30); do got=$(missing_on $n "$T/acked"); [ "$got" = 0 ] && break; sleep 0.2; done
    same "leader: every answered commit is on node $n" "$got" "0"
done
[ "$FAIL" -eq 0 ] || for n in a b c; do echo "    --- $n"; "$BIN" $n nodes 2>&1 | sed 's/^/    /'; done
same "leader: the nodes hold the same rows" "$(digest a)|$(digest b)" "$(digest c)|$(digest c)"

[ "$FAIL" -eq 0 ] || tail -8 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
