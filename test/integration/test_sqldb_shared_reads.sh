#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Reading on every shard (sqldb_P61 8.3a, 13.x) as psycopg drives it: a runtime of four shards whose one database
# is written on its owner and read on the other shards through the owner's published pages; readers on three shards
# beside a writer never see a torn state; a connection reading on another shard that writes moves to the owner with
# its settings, prepared statements and transaction block, its client noticing nothing; a table made on the owner is
# read at once elsewhere; DROP DATABASE counts the readers on the other shards.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no reader on another shard (every connection handed to the owner as before)
#   * connections that arrive before their shard's mirror is open handed to the owner for good: pgbench's 16 at
#     once put 12 on the owner of 8 shards, W6 x8 62-88k tps by where they landed
#   * a reader pinning nothing: the owner frees and reuses pages it reads, so a sum or count comes out wrong, most
#     plainly in a snapshot held across a pause
#   * a frame reused under a reader (no epoch), the same
#   * a snapshot ended at the version store's bound while its scan waits for a page, the scan going on over pages
#     freed meanwhile (or a subquery taking a newer snapshot) instead of saying 72000
#   * ANALYZE's statistics rows counted as a change of the catalog: a mirror's REPEATABLE READ ends with 40001
#   * a REPEATABLE READ block moved to the owner with a new snapshot (its second read sees commits its first did not),
#     or ended where it need not be; one whose state the owner freed going on instead of 40001; one whose snapshot the
#     mirror could not pin (load, reads_lost) moved without it and reading newer commits
#   * a write refused on a reading shard instead of moved, or moved without its SET, its prepared statement or its BEGIN
#   * a mirror's catalog read once: a table made since is "does not exist" there
#   * DROP DATABASE blind to the other shards' readers
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

daemon_isolate sql_shared_reads
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1991))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: reading on every shard ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/^\(app:.*\)$/\1 admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
# A small cache; checkpoints come by the log, so the torn phase asks for them, and the owner frees and reuses page
# numbers while the readers read.
"$BIN" create sql sr -p "$P" --shards 4 --bind 127.0.0.1 --users "$T/users" --dir "$T/db" --cache 4M \
    --fsync never -s >/dev/null 2>&1
ok "$?" 0 "a runtime of four shards starts"
sql_ready "$P" >/dev/null 2>&1

stat_sum() { "$BIN" stats sr 2>/dev/null | awk -F: -v k="$1" '$1 == k { s += $2 } END { print s + 0 }'; }

cat > "$T/drive.py" <<'PY'
import sys, time, threading, random, psycopg
port, phase = int(sys.argv[1]), sys.argv[2]
ROWS = 20000
def say(name, value):
    print(f"{name}|{value}", flush=True)
def connect(db="r", **kw):
    return psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname={db} sslmode=disable "
                           "connect_timeout=5", autocommit=True, **kw)
def one(c, sql, *a):
    return c.execute(sql, a or None).fetchone()[0]

if phase == "setup":
    pg = connect("postgres")
    pg.execute("CREATE DATABASE r")
    c = connect()
    c.execute("CREATE TABLE acct (k int PRIMARY KEY, v int NOT NULL, pad text)")
    c.execute(f"INSERT INTO acct SELECT g, 100, repeat('x', 400) FROM generate_series(1, {ROWS}) g")
    c.execute("CREATE TABLE ticket (id int PRIMARY KEY, n bigint NOT NULL)")
    c.execute("INSERT INTO ticket VALUES (1, 0)")
    c.execute("CREATE SEQUENCE s")
    # A connection on each shard asks for its mirror: the first is handed to the owner while the mirror opens.
    for _ in range(24):
        connect().execute("SELECT 1").fetchone()
    time.sleep(0.5)
    say("setup", one(c, "SELECT count(*) FROM acct"))

elif phase == "torn":
    stop = time.time() + 6
    bad, reads, writes, errors = [], [0], [0], set()
    def writer():
        w = connect()
        while time.time() < stop:
            a, b = random.randint(1, ROWS), random.randint(1, ROWS)
            with w.transaction():
                w.execute("UPDATE acct SET v = v - 7 WHERE k = %s", (a,))
                w.execute("UPDATE acct SET v = v + 7 WHERE k = %s", (b,))
                w.execute("UPDATE ticket SET n = n + 1 WHERE id = 1")
            writes[0] += 1
    def reader():
        c = connect()
        last = -1
        while time.time() < stop:
            # One statement, one snapshot: the transfers are whole in it or absent.
            s, n, t = c.execute("SELECT sum(v), count(*), (SELECT n FROM ticket) FROM acct").fetchone()
            reads[0] += 1
            if s != ROWS * 100 or n != ROWS or t < last:
                bad.append((s, n, t, last))
            last = t
    def holder():
        # One snapshot held across a pause, while the owner frees and reuses what newer versions replaced.  ANALYZE
        # changes no snapshot; one ended at the version store's bound says 72000 and reads nothing more.
        c = connect()
        while time.time() < stop:
            try:
                c.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                first = c.execute("SELECT sum(v), count(*), (SELECT n FROM ticket) FROM acct").fetchone()
                time.sleep(0.3)
                again = c.execute("SELECT sum(v), count(*), (SELECT n FROM ticket) FROM acct").fetchone()
                c.execute("COMMIT")
            except psycopg.Error as e:
                c.execute("ROLLBACK")
                if e.diag.sqlstate != "72000":
                    errors.add(e.diag.sqlstate)
                continue
            reads[0] += 2
            if first != again or first[0] != ROWS * 100 or first[1] != ROWS:
                bad.append((first, again))
    ts = [threading.Thread(target=writer)] + [threading.Thread(target=reader) for _ in range(6)] + \
         [threading.Thread(target=holder) for _ in range(3)]
    for t in ts: t.start()
    for t in ts: t.join()
    say("torn states", len(bad))
    say("holder errors", sorted(errors))
    if bad: say("first torn", bad[:3])
    say("busy", "yes" if reads[0] > 50 and writes[0] > 50 else f"reads {reads[0]} writes {writes[0]}")

elif phase == "carry":
    # A REPEATABLE READ block that read on a mirror and moves (socketley.debug_move stands in for a page only the owner
    # holds) reads on at the same state on the owner, commits beside it unseen; one whose state the owner freed ends
    # with 40001 at the client's next statement.  A connection on the owner itself moves nowhere and reads the same.
    w = connect()
    def bump(k):
        for _ in range(k):
            w.execute("UPDATE ticket SET n = n + 1 WHERE id = 1")
    carried = set()
    for _ in range(12):
        c = connect()
        c.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        first = c.execute("SELECT sum(v), count(*), (SELECT n FROM ticket) FROM acct").fetchone()
        bump(20)
        w.execute("CHECKPOINT")
        c.execute("SET socketley.debug_move = reads")
        again = c.execute("SELECT sum(v), count(*), (SELECT n FROM ticket) FROM acct").fetchone()
        bump(5)
        third = one(c, "SELECT n FROM ticket")
        c.execute("COMMIT")
        carried.add((first == again and first[2] == third, one(c, "SELECT n FROM ticket") == third + 25))
        c.close()
    say("carried", sorted(carried))
    w.execute("CHECKPOINT")
    stale = []
    for _ in range(12):
        c = connect()
        c.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        c.execute("SELECT n FROM ticket")
        c.execute("SET socketley.debug_move = reads_stale")
        try:
            c.execute("SELECT n FROM ticket")
            stale.append("read")
        except psycopg.Error as e:
            stale.append(e.diag.sqlstate)
        c.execute("ROLLBACK")
        stale.append("usable" if one(c, "SELECT count(*) FROM ticket") == 1 else "broken")
        c.close()
    say("stale", "yes" if "40001" in stale and set(stale) <= {"40001", "read", "usable"} else sorted(set(stale)))
    # A block whose snapshot the mirror could no longer pin ends with 40001; it never reads on at a newer state.
    lost = []
    for _ in range(12):
        c = connect()
        c.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        first = one(c, "SELECT n FROM ticket")
        bump(3)
        c.execute("SET socketley.debug_move = reads_lost")
        try:
            lost.append("same" if one(c, "SELECT n FROM ticket") == first else "newer")
        except psycopg.Error as e:
            lost.append(e.diag.sqlstate)
        c.execute("ROLLBACK")
        c.close()
    say("lost", "yes" if "40001" in lost and set(lost) <= {"40001", "same"} else sorted(set(lost)))

elif phase == "move":
    res = set()
    for i in range(8):
        c = connect()
        pid = one(c, "SELECT pg_backend_pid()")
        c.execute("SET application_name = 'moved app'")
        c.execute("SET search_path = public, pg_catalog")
        q = "SELECT v FROM acct WHERE k = %s"
        for _ in range(6):   # psycopg prepares it from its fifth run on: a named statement
            c.execute(q, (5,), prepare=True)
        before = one(c, "SELECT v FROM acct WHERE k = 1")
        with c.transaction():
            v = one(c, "SELECT v FROM acct WHERE k = 1")
            c.execute("UPDATE acct SET v = v + 1 WHERE k = 1")
            v2 = one(c, "SELECT v FROM acct WHERE k = 1")
        c.execute("UPDATE acct SET v = v - 1 WHERE k = 1")
        res.add((pid == one(c, "SELECT pg_backend_pid()"), one(c, "SHOW application_name"),
                 one(c, "SHOW search_path"), c.execute(q, (5,), prepare=True).fetchone() is not None, v2 - v,
                 one(c, "SELECT nextval('s')") > 0))
        c.close()
    say("moved sessions", sorted(res))
    # A table made on the owner is read at once on every shard.
    w = connect()
    w.execute("CREATE TABLE fresh (x int)")
    w.execute("INSERT INTO fresh VALUES (1)")
    seen = {one(connect(), "SELECT count(*) FROM fresh") for _ in range(8)}
    say("fresh table", sorted(seen))

elif phase == "burst_db":
    # Its own run, since CREATE DATABASE on a reading shard is a write handed to the owner.
    connect("postgres").execute("CREATE DATABASE burst")

elif phase == "burst":
    # Sixteen connections at once to a database no shard reads yet, as a pool or pgbench opens them: each waits for
    # the mirror its shard asks for, rather than going to the owner for the rest of its life.
    conns, lock = [], threading.Lock()
    def opener():
        c = connect("burst")
        with lock:
            conns.append(c)
    ts = [threading.Thread(target=opener) for _ in range(16)]
    for t in ts: t.start()
    for t in ts: t.join()
    pids = [one(c, "SELECT pg_backend_pid()") for c in conns]
    shards = {p >> 24 for p in pids}
    say("burst shards", "spread" if len(shards) >= 3 else f"{len(conns)} connections on {len(shards)} shards")
    for c in conns: c.close()

elif phase == "drop":
    held = [connect() for _ in range(8)]
    for h in held:
        one(h, "SELECT 1 FROM acct LIMIT 1")
    pg = connect("postgres")
    try:
        pg.execute("DROP DATABASE r")
        say("drop with readers", "dropped")
    except psycopg.Error as e:
        say("drop with readers", e.diag.sqlstate)
        say("readers counted", "yes" if "8 other sessions" in (e.diag.message_detail or "") else e.diag.message_detail)
    for h in held: h.close()
    pg.execute("DROP DATABASE r")
    say("drop after", "dropped")
PY

run() { "$PY" "$T/drive.py" "$P" "$1" 2>&1; }
check() {   # check <output> <name> <want>
    local got
    got=$(printf '%s\n' "$1" | awk -F'|' -v k="$2" '$1 == k { print substr($0, length(k) + 2); exit }')
    ok "$got" "$3" "$2"
}

out=$(run setup); check "$out" setup 20000
ck=$(stat_sum db_checkpoints)
an=$(stat_sum db_auto_analyzes)
( for _ in 1 2 3 4 5; do sleep 1; "$BIN" sr checkpoint >/dev/null 2>&1; done ) &
ckp=$!
out=$(run torn); wait "$ckp"; echo "$out" | grep -E '^first torn' | sed 's/^/    /'
check "$out" "torn states" 0
check "$out" "holder errors" "[]"
check "$out" busy yes
an2=$(stat_sum db_auto_analyzes)
ok "$([ $((an2 - an)) -ge 1 ] && echo yes || echo "$((an2 - an))")" yes "tables analyzed while the snapshots were held"
ck2=$(stat_sum db_checkpoints)
ok "$([ $((ck2 - ck)) -ge 2 ] && echo yes || echo "$((ck2 - ck))")" yes "checkpoints while reading, so the owner frees and reuses pages"
ms=$(stat_sum mirror_sessions)
ok "$([ "$ms" -ge 3 ] && echo yes || echo "$ms")" yes "readers served on other shards than the owner"
mo=$(stat_sum moved_out); mi=$(stat_sum moved_in)
out=$(run move)
check "$out" "moved sessions" "[(True, 'moved app', 'public, pg_catalog', True, 1, True)]"
check "$out" "fresh table" "[1]"
# Each shard counts its own side, the owner after the mirror's handover: the counts are read once they agree.
for _ in $(seq 50); do
    mo2=$(stat_sum moved_out); mi2=$(stat_sum moved_in)
    [ $((mo2 - mo)) -ge 1 ] && [ $((mi2 - mi)) -eq $((mo2 - mo)) ] && break
    sleep 0.1
done
ok "$([ $((mo2 - mo)) -ge 1 ] && [ $((mi2 - mi)) -eq $((mo2 - mo)) ] && echo yes || echo "out $((mo2-mo)) in $((mi2-mi))")" yes \
   "writing sessions moved from reading shards to the owner, each taken there"
ok "$(stat_sum move_refused)" 0 "no move refused"
mo=$(stat_sum moved_out)
out=$(run carry)
check "$out" carried "[(True, True)]"
check "$out" stale yes
check "$out" lost yes
mo3=$(stat_sum moved_out)
ok "$([ $((mo3 - mo)) -ge 2 ] && echo yes || echo "$((mo3 - mo))")" yes \
   "REPEATABLE READ blocks moved from reading shards to the owner with their snapshot"
run burst_db >/dev/null
hb=$(stat_sum handed_out)
out=$(run burst)
check "$out" "burst shards" spread
hb2=$(stat_sum handed_out)
ok "$([ $((hb2 - hb)) -eq 0 ] && echo yes || echo "$((hb2 - hb)) handed")" yes \
   "a burst to a database no shard reads yet stays on the shards it reached, none handed to the owner for good"
out=$(run drop)
check "$out" "drop with readers" 55006
check "$out" "readers counted" yes
check "$out" "drop after" dropped

echo ""
echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
