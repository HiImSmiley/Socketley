#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# The version store's bound (sqldb_P61 8.4, 72000) as psycopg meets it: with a cache of 1 MiB every scan of a table of
# 20,000 rows waits for its pages while a writer moves the bound past it, so the oldest snapshot is ended in the middle
# of a statement again and again.  A statement whose snapshot ends says 72000; none answers a state that never was.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a scan whose snapshot ended going on over pages freed and used again meanwhile: a short or doubled count, a sum
#     that is no transfer's, a damaged page (XX001)
#   * a second scan of that statement (the subquery on ticket) taking a newer snapshot of its own: REPEATABLE READ's
#     second statement sees another ticket than its first
#   * the bound never reached (the case is not tested), or every statement refused (the reads are not served)
#   * a ROLLBACK through the extended protocol refused in the block the 72000 failed (25P02 among the other errors)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

daemon_isolate sql_snapshot_bound
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1993))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a snapshot ended at the version store's bound ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/^\(app:.*\)$/\1 admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql sb -p "$P" --bind 127.0.0.1 --users "$T/users" --dir "$T/db" --cache 1M --fsync never -s >/dev/null 2>&1
ok "$?" 0 "a runtime with a cache of 1 MiB starts"
sql_ready "$P" >/dev/null 2>&1

cat > "$T/drive.py" <<'PY'
import sys, time, threading, random, psycopg
port = int(sys.argv[1])
# A sanitized build scans tens of times slower: a longer window, and served at all is what it can show.
slow = int(sys.argv[2]) > 1
ROWS = 20000
def say(name, value):
    print(f"{name}|{value}", flush=True)
def connect(db="b"):
    return psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname={db} sslmode=disable "
                           "connect_timeout=5", autocommit=True)
connect("postgres").execute("CREATE DATABASE b")
c = connect()
c.execute("CREATE TABLE acct (k int PRIMARY KEY, v int NOT NULL, pad text)")
c.execute(f"INSERT INTO acct SELECT g, 100, repeat('x', 400) FROM generate_series(1, {ROWS}) g")
c.execute("CREATE TABLE ticket (id int PRIMARY KEY, n bigint NOT NULL)")
c.execute("INSERT INTO ticket VALUES (1, 0)")
Q = "SELECT sum(v), count(*), (SELECT n FROM ticket) FROM acct"
stop = time.time() + (30 if slow else 6)
bad, served, ended, other = [], [0], [0], set()
lock = threading.Lock()
def writer():
    w = connect()
    while time.time() < stop:
        a, b = random.randint(1, ROWS), random.randint(1, ROWS)
        with w.transaction():
            w.execute("UPDATE acct SET v = v - 7 WHERE k = %s", (a,))
            w.execute("UPDATE acct SET v = v + 7 WHERE k = %s", (b,))
            w.execute("UPDATE ticket SET n = n + 1 WHERE id = 1")
def refused(e):
    with lock:
        if e.diag.sqlstate == "72000":
            ended[0] += 1
        else:
            other.add(e.diag.sqlstate)
def reader():
    r = connect()
    while time.time() < stop:
        try:
            s, n, t = r.execute(Q).fetchone()
        except psycopg.Error as e:
            refused(e)
            continue
        served[0] += 1
        if s != ROWS * 100 or n != ROWS:
            bad.append(("read", s, n, t))
def holder():
    # Two statements of one REPEATABLE READ snapshot, the second also reading ticket through its subquery.
    h = connect()
    while time.time() < stop:
        try:
            h.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            first = h.execute(Q).fetchone()
            time.sleep(0.05)
            again = h.execute(Q).fetchone()
            h.execute("COMMIT")
        except psycopg.Error as e:
            refused(e)
            try:
                h.execute("ROLLBACK")
            except psycopg.Error as r:
                refused(r)
                return
            continue
        served[0] += 2
        if first != again or first[0] != ROWS * 100 or first[1] != ROWS:
            bad.append(("held", first, again))
ts = [threading.Thread(target=writer)] + [threading.Thread(target=reader) for _ in range(3)] + \
     [threading.Thread(target=holder) for _ in range(3)]
for t in ts: t.start()
for t in ts: t.join()
say("wrong answers", len(bad))
if bad: say("first wrong", bad[:3])
say("other errors", sorted(other))
say("ended", "yes" if ended[0] > 0 else "none")
say("served", "yes" if served[0] > (0 if slow else 20) else served[0])
PY

out=$("$PY" "$T/drive.py" "$P" "$(build_cost)" 2>&1)
check() {   # check <name> <want>
    local got
    got=$(printf '%s\n' "$out" | awk -F'|' -v k="$1" '$1 == k { print substr($0, length(k) + 2); exit }')
    ok "$got" "$2" "$1"
}
echo "$out" | grep -E '^first wrong|Traceback|Error' | head -5 | sed 's/^/    /'
check "wrong answers" 0
check "other errors" "[]"
check ended yes
check served yes

echo ""
echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
