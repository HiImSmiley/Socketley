#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# A runtime of four shards whose shards are killed one at a time (kill -9) under sessions that read and write: the
# shard that writes the database comes back on new shared pages, and the shards that read it must follow those.
# Each round commits rows, a prepared transaction and a sequence's values across the crash and reads them from
# fresh connections, which land on every shard.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a shard reading the pages of the writing shard's earlier process, which nobody publishes to after its crash:
#     every commit after the restart unseen there (an UPDATE, a CREATE TABLE, a COMMIT PREPARED) until a restart of
#     the whole runtime
#   * a session that stayed open on such a shard answering from the state before the crash instead of ending, as
#     Postgres ends every session when a backend crashes
#   * a prepared transaction lost by the crash of a shard, or its rows applied without COMMIT PREPARED
#   * a sequence handing out a value again after its shard crashed
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

daemon_isolate sqldb_shard_crash
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2114))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a shard killed under readers and writers ==="
sql_users "$T/users" postgres postgres || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/$/ admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --shards 4 --max-prepared-transactions 4 -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
shard_pids() { ss -Hltnp "sport = :$P" 2>/dev/null | grep 127.0.0.1 | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -un; }
ok "$(shard_pids | wc -l)" 4 "four shard processes listen"

cat > "$T/crash.py" <<'PY'
import psycopg, sys, time, subprocess
port, pids = int(sys.argv[1]), sys.argv[2:]
def conn():
    t0 = time.time()
    while True:
        try:
            c = psycopg.connect("host=127.0.0.1 port=%d user=postgres password=postgres dbname=postgres sslmode=disable" % port,
                                autocommit=True, prepare_threshold=None)
            c.execute("SELECT 1"); return c
        except Exception:
            if time.time() - t0 > 30: raise
            time.sleep(0.1)
def run(c, q):
    try:
        r = c.execute(q); return str(r.fetchall()) if r.description else r.statusmessage
    except Exception as e:
        return 'error ' + str(e.sqlstate)
def write(q):
    # A write right after a crash may meet the writing shard still starting (57P03): it is tried again.
    t0 = time.time()
    while True:
        c = conn(); a = run(c, q); c.close()
        if a != 'error 57P03' or time.time() - t0 > 30: return a
        time.sleep(0.2)
def every(q, n=32):
    # Each from a fresh connection, tried again while the writing shard still starts, as write() is.
    out = set()
    for _ in range(n):
        t0 = time.time()
        while True:
            c = conn(); a = run(c, q); c.close()
            if a != 'error 57P03' or time.time() - t0 > 30: break
            time.sleep(0.2)
        out.add(a)
    return ' | '.join(sorted(out))
c = conn()
for q in ["CREATE TABLE t (id int PRIMARY KEY, v int)", "INSERT INTO t SELECT g, 0 FROM generate_series(1, 40) g", "CREATE SEQUENCE s"]:
    c.execute(q)
c.close()
top = 0
for k, pid in enumerate(pids, 1):
    # A transaction prepared before the crash, sessions held open across it, and the sequence's highest value so far.
    p = conn(); p.execute("BEGIN"); p.execute("UPDATE t SET v = v + 100 WHERE id = %d" % k)
    p.execute("PREPARE TRANSACTION 'g%d'" % k); p.close()
    held = [conn() for _ in range(8)]
    for h in held: h.execute("SELECT count(*) FROM t").fetchall()
    for _ in range(20):
        c = conn(); top = max(top, c.execute("SELECT nextval('s')").fetchone()[0]); c.close()
    subprocess.run(["kill", "-9", pid])
    time.sleep(1.5)
    print('round %d write: %s' % (k, write("UPDATE t SET v = v + 1 WHERE id BETWEEN 11 AND 20")))
    print('round %d ddl: %s' % (k, write("CREATE TABLE r%d (x int)" % k)))
    print('round %d prepared: %s' % (k, every("SELECT gid FROM pg_prepared_xacts ORDER BY gid")))
    print('round %d commit prepared: %s' % (k, write("COMMIT PREPARED 'g%d'" % k)))
    print('round %d rows: %s' % (k, every("SELECT sum(v), (SELECT count(*) FROM pg_class WHERE relname ~ '^r[0-9]$') FROM t")))
    # A held session answers the newest state or has ended; never what was there before the crash.
    stale = set(run(h, "SELECT sum(v) FROM t") for h in held)
    print('round %d held: %s' % (k, ' | '.join(sorted(a if a.startswith('error') else 'now' if a == '[(%d,)]' % (k * 110) else 'stale ' + a for a in stale))))
    for h in held:
        try: h.close()
        except Exception: pass
    n = conn().execute("SELECT nextval('s')").fetchone()[0]
    print('round %d sequence: %s' % (k, 'past' if n > top else 'again %d <= %d' % (n, top)))
PY
mapfile -t PIDS < <(shard_pids)
timeout 300 "$PY" -u "$T/crash.py" "$P" "${PIDS[@]}" > "$T/crash.txt" 2>&1
for k in 1 2 3 4; do
    ok "$(grep "^round $k write:" "$T/crash.txt")" "round $k write: UPDATE 10" "round $k: a write after the crash of shard process $k of 4"
    ok "$(grep "^round $k ddl:" "$T/crash.txt")" "round $k ddl: CREATE TABLE" "round $k: a CREATE TABLE after it"
    ok "$(grep "^round $k prepared:" "$T/crash.txt")" "round $k prepared: [('g$k',)]" \
       "round $k: every shard lists the prepared transactions, the one prepared before the crash among them"
    ok "$(grep "^round $k commit prepared:" "$T/crash.txt")" "round $k commit prepared: COMMIT PREPARED" "round $k: COMMIT PREPARED after the crash"
    ok "$(grep "^round $k rows:" "$T/crash.txt")" "round $k rows: [($((k * 110)), $k)]" \
       "round $k: every shard reads the update, the table and the prepared transaction committed after the crash"
    ok "$(grep "^round $k held:" "$T/crash.txt" | grep -c stale)" 0 "round $k: no session held across the crash reads the state before it"
    ok "$(grep "^round $k sequence:" "$T/crash.txt")" "round $k sequence: past" "round $k: the sequence hands out no value again"
done
grep -q Traceback "$T/crash.txt" && { echo "  (the client failed:)"; grep -A3 Traceback "$T/crash.txt" | tail -4; }

echo ""
echo "Results: $PASS passed, $FAIL failed, $TOTAL total"
[ "$FAIL" -eq 0 ]
