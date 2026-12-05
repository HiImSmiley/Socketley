#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory, devices and port window, so it runs beside the others
# Integration test: three sql nodes (--nodes) under pgbench at the leader, a follower showing each answered commit
# within a few milliseconds, not one of its own disk syncs later. Each node's directory lies on a device of its own
# whose every flush is held 30 ms (lib_power_cut.sh's dm-delay), so a commit a follower applies only after a sync of
# its own shows up 30 ms late; a probe writes a counter at the leader every 20 ms and reads it on both followers
# every millisecond (psycopg), lag = the follower first showing a value minus the leader's answer to it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a Raft group that handles one ready after the other (write, then send, then apply): the commit index that comes
#     while a follower syncs the next entries waits for that sync (W14: 43.9 ms p50 on the desktop, 2026-12-05)
#   * a follower that applies a committed entry only once its own disk holds it, though most nodes' disks do
#   * a probe write lost or never seen on a follower
#
# RED: raft_group::pump takes the node's take_now() only while no write is on its way (the old order): "lag on node
# <f> p95 under 10 ms" fails with p95 24-28 ms (1.2 ms with it), p50 13-19 ms. And: raft::node::applicable() bound by
# the node's own durable index (m_stable): p95 15-17 ms.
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

echo "=== Integration: a follower shows a commit a few ms after the leader answers, under load ==="
PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }
[ -n "$(psql_bin)" ] || { echo "  SKIP: no psql"; exit 0; }
[ -n "$(pg_tool pgbench)" ] || { echo "  SKIP: no pgbench"; exit 0; }
export PC_FLUSH_DELAY_MS=${PC_FLUSH_DELAY_MS:-30}
pc_need || { echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate sqldb_nodes_lag
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 2171))
declare -A PORT=([a]=$B [b]=$((B + 10)) [c]=$((B + 20)))
LOAD=""
cleanup() {
    [ -n "$LOAD" ] && kill "$LOAD" 2>/dev/null
    # The devices let go before daemon_stop takes the directory they are mounted in.
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    pc_cleanup
    daemon_stop
}
trap cleanup EXIT
for n in a b c; do pc_make $n "$T/m$n" || { bad "$n: device" "dm-delay"; exit 1; }; done
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
daemon_start "$BIN"
for n in a b c; do
    { echo "self $n"; for m in a b c; do echo "node $m 127.0.0.1:${PORT[$m]} 127.0.0.1:$((PORT[$m] + 5))"; done
      echo "voters a b c"; echo "key cluster the-cluster-secret-0123456789"; } > "$T/$n.nodes"
    "$BIN" create sql $n -p "${PORT[$n]}" --users "$T/users" --dir "${PC_MNT[$n]}/db" --cache 64M --nodes "$T/$n.nodes" -s \
        >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for n in a b c; do sql_ready "${PORT[$n]}" >/dev/null 2>&1 || bad "node $n answers" "no answer"; done
q() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 20 "$(psql_bin)" -XAtq "host=127.0.0.1 port=${PORT[$1]} user=app dbname=${3:-shop}" -c "$2" 2>&1; }
leader_of() {   # [database]
    local n; for n in a b c; do "$BIN" "$n" nodes 2>/dev/null | awk -F'\t' -v d="${1:-shop}" '$1==d && $3=="leader" {f=1} END {exit !f}' && { echo "$n"; return; }; done
    echo none
}
for _ in $(seq 1 150); do for n in a b c; do [ -z "$(q $n "CREATE DATABASE shop" postgres)" ] && break 2; done; sleep 0.2; done
# shop's leadership moves to the node that leads the catalog (test_sqldb_nodes): the load starts once it is there.
L=none; for _ in $(seq 1 150); do L=$(leader_of); [ "$L" != none ] && [ "$L" = "$(leader_of socketley_global)" ] && break; sleep 0.2; done
same "shop has a leader" "$([ "$L" != none ] && echo yes)" "yes"
F1=""; F2=""; for n in a b c; do [ $n = "$L" ] && continue; [ -z "$F1" ] && F1=$n || F2=$n; done
DSN="host=127.0.0.1 port=${PORT[$L]} user=app dbname=shop sslmode=disable"
PGPASSWORD=app-pw "$(pg_tool pgbench)" -i -q -s 1 "$DSN" >/dev/null 2>&1 || bad "pgbench -i at leader $L" "failed"

cat > "$T/probe.py" <<'PY'
import sys, time, threading, psycopg
lp, fps, secs = sys.argv[1], sys.argv[2].split(","), float(sys.argv[3])
dsn = "host=127.0.0.1 port={} user=app password=app-pw dbname=shop sslmode=disable"
w = psycopg.connect(dsn.format(lp), autocommit=True)
w.execute("CREATE TABLE IF NOT EXISTS probe (id int PRIMARY KEY, n bigint)")
w.execute("INSERT INTO probe VALUES (1, 0) ON CONFLICT (id) DO NOTHING")
time.sleep(1)
acked, seen, stop = {}, {fp: {} for fp in fps}, threading.Event()
def reader(fp):
    r = psycopg.connect(dsn.format(fp), autocommit=True)
    last = 0
    while not stop.is_set():
        v = r.execute("SELECT n FROM probe WHERE id = 1").fetchone()[0]
        now = time.time()
        for k in range(last + 1, v + 1):
            seen[fp].setdefault(k, now)
        last = max(last, v)
        time.sleep(0.001)
ts = [threading.Thread(target=reader, args=(fp,)) for fp in fps]
for t in ts: t.start()
end = time.time() + secs; n = 0
while time.time() < end:
    n += 1
    w.execute("UPDATE probe SET n = %s WHERE id = 1", (n,))
    acked[n] = time.time()
    time.sleep(0.02)
time.sleep(1); stop.set()
for t in ts: t.join()
for fp in fps:
    lags = sorted((seen[fp][k] - acked[k]) * 1000 for k in acked if k in seen[fp])
    print(fp, len(acked), len(lags), "%.2f" % lags[len(lags) // 2], "%.2f" % lags[int(len(lags) * .95)], "%.2f" % lags[-1])
PY

PGPASSWORD=app-pw "$(pg_tool pgbench)" -n -M prepared -c 8 -j 2 -T 14 "$DSN" > "$T/load.out" 2>&1 &
LOAD=$!
sleep 1
"$PY" "$T/probe.py" "${PORT[$L]}" "${PORT[$F1]},${PORT[$F2]}" 10 > "$T/probe.out" 2>&1
wait "$LOAD"; LOAD=""
tps=$(sed -n 's/^tps = \([0-9]*\).*/\1/p' "$T/load.out")
[ "${tps:-0}" -ge 20 ] && ok "pgbench at leader $L: $tps tps under 30 ms flushes" || bad "pgbench at leader $L" "$(tail -3 "$T/load.out")"
for f in $F1 $F2; do
    read -r _ probes seen p50 p95 max < <(grep "^${PORT[$f]} " "$T/probe.out")
    echo "  node $f: $seen/$probes probes seen, lag p50 $p50 ms, p95 $p95 ms, max $max ms"
    same "node $f saw every answered probe" "${seen:-0}" "${probes:-none}"
    awk -v p="${p95:-999}" 'BEGIN {exit !(p < 10)}' && ok "lag on node $f p95 under 10 ms ($p95)" \
        || bad "lag on node $f p95 under 10 ms" "${p95:-none} ($(cat "$T/probe.out" | tail -3))"
done
want=$(q $L 'SELECT sum(abalance) FROM pgbench_accounts')
got=""; for _ in $(seq 1 50); do got="$(q $F1 'SELECT sum(abalance) FROM pgbench_accounts')|$(q $F2 'SELECT sum(abalance) FROM pgbench_accounts')"; [ "$got" = "$want|$want" ] && break; sleep 0.1; done
same "the followers hold the leader's balance" "$got" "$want|$want"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
