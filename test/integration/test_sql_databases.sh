#!/bin/bash
# CREATE DATABASE (empty, or a copy of a database named as its TEMPLATE) and DROP DATABASE through the sql runtime as psql and psycopg drive them, answered as Postgres 18
# answers: a connection picks its database by name and finds only that database's tables, an unknown name is 3D000,
# pg_database lists template1, template0, postgres and what was made, DROP waits for other sessions and refuses with
# 55006 or ends them WITH (FORCE), the dropped database's files go, and a restart keeps what was made.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

daemon_isolate sql_databases
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1957))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: CREATE and DROP DATABASE through the sql runtime ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
sql_users "$T/users" bob bob-pw || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/^\(app:.*\)$/\1 admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1
ok "$?" 0 "a runtime starts"
sql_ready "$P" app app-pw postgres >/dev/null 2>&1

# Each check prints "name|value"; the shell compares the value.
cat > "$T/drive.py" <<'PY'
import sys, time, psycopg
port, phase = int(sys.argv[1]), sys.argv[2]
def dsn(db, user="app"):
    return f"host=127.0.0.1 port={port} user={user} password={user}-pw dbname={db} sslmode=disable connect_timeout=5"
def say(name, value):
    print(f"{name}|{value}", flush=True)
def connect(db, user="app"):
    return psycopg.connect(dsn(db, user), autocommit=True)
def refused(db, user="app"):
    try:
        connect(db, user).close()
        return "connected"
    except psycopg.OperationalError as e:
        return str(e).strip().splitlines()[-1].split("FATAL:")[-1].strip()
def state(c, sql):
    try:
        c.execute(sql)
        return "ok"
    except psycopg.Error as e:
        return e.diag.sqlstate
def one(c, sql):
    return c.execute(sql).fetchone()[0]

if phase == "first":
    pg = connect("postgres")
    say("current_database", one(pg, "SELECT current_database()"))
    say("unknown", refused("nosuch"))
    say("template0", refused("template0"))
    say("create", state(pg, "CREATE DATABASE d1"))
    say("create again", state(pg, "CREATE DATABASE d1"))
    say("in a transaction", state(pg, "BEGIN; CREATE DATABASE d9"))
    pg.execute("ROLLBACK")
    say("not superuser", state(connect("postgres", "bob"), "CREATE DATABASE d9"))
    pg.execute("CREATE ROLE carol LOGIN CREATEDB PASSWORD 'carol-pw'")
    carol = connect("postgres", "carol")
    say("createdb", state(carol, "CREATE DATABASE d7"))
    say("owner", one(pg, "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'd7'"))
    say("owner drops", state(carol, "DROP DATABASE d7"))
    carol.close()
    say("latin1", state(pg, "CREATE DATABASE d9 ENCODING 'LATIN1'"))
    say("bad template", state(pg, "CREATE DATABASE d9 TEMPLATE nosuch"))
    say("bad option", state(pg, "CREATE DATABASE d9 bogus 3"))
    d1 = connect("d1")
    d1.execute("CREATE TABLE t (a int)")
    d1.execute("INSERT INTO t VALUES (1), (2)")
    say("own table", one(d1, "SELECT sum(a) FROM t"))
    say("not in postgres", one(pg, "SELECT count(*) FROM pg_class WHERE relname = 't'"))
    say("pg_database", " ".join(r[0] for r in pg.execute("SELECT datname FROM pg_database ORDER BY oid")))
    say("templates", " ".join("%s:%s:%s" % r for r in pg.execute(
        "SELECT datname, datistemplate, datallowconn FROM pg_database WHERE datname LIKE 'template%' ORDER BY oid")))
    say("drop open", state(pg, "DROP DATABASE postgres"))
    say("drop template", state(pg, "DROP DATABASE template1"))
    say("drop missing", state(pg, "DROP DATABASE nosuch"))
    say("drop if exists", state(pg, "DROP DATABASE IF EXISTS nosuch"))
    t0 = time.monotonic()
    try:
        pg.execute("DROP DATABASE d1")
        say("drop in use", "dropped")
    except psycopg.Error as e:
        say("drop in use", "%s %s" % (e.diag.sqlstate, e.diag.message_detail))
    say("waited", "yes" if time.monotonic() - t0 >= 4 else "no")
    say("forced", state(pg, "DROP DATABASE d1 WITH (FORCE)"))
    try:
        d1.execute("SELECT 1")
        say("ended", "still there")
    except psycopg.Error as e:
        say("ended", e.diag.sqlstate or "closed")
    say("gone", refused("d1"))
    say("made again", state(pg, "CREATE DATABASE d1"))
    say("empty again", one(connect("d1"), "SELECT count(*) FROM pg_class WHERE relname = 't'"))
    lim = state(pg, "CREATE DATABASE d3 CONNECTION LIMIT 1")
    held = connect("d3", "bob")
    say("limit", "%s %s" % (lim, refused("d3", "bob")))
    say("limit superuser", refused("d3"))
    held.close()
    pg.execute("CREATE DATABASE d5")
    d5 = connect("d5")
    d5.execute("CREATE TABLE s (v int); INSERT INTO s VALUES (7), (8)")
    try:
        pg.execute("CREATE DATABASE d6 TEMPLATE d5")
        say("template in use", "made")
    except psycopg.Error as e:
        say("template in use", "%s %s" % (e.diag.sqlstate, e.diag.message_primary))
    d5.close()
    say("template", state(pg, "CREATE DATABASE d6 TEMPLATE d5"))
    d6 = connect("d6")
    d6.execute("INSERT INTO s VALUES (9)")
    say("copied", one(d6, "SELECT string_agg(v::text, ',' ORDER BY v) FROM s"))
    say("source kept", one(connect("d5"), "SELECT count(*) FROM s"))
    d6.close()
    pg.execute("CREATE DATABASE d2")
    connect("d2").execute("CREATE TABLE kept (v text); INSERT INTO kept VALUES ('after a restart')")
else:
    pg = connect("postgres")
    say("restart pg_database", " ".join(r[0] for r in pg.execute("SELECT datname FROM pg_database ORDER BY oid")))
    say("restart kept", one(connect("d2"), "SELECT v FROM kept"))
    pg.execute("DROP DATABASE d2")
    pg.execute("DROP DATABASE d3")
    say("restart copy", one(connect("d6"), "SELECT count(*) FROM s"))
    pg.execute("DROP DATABASE d5")
    pg.execute("DROP DATABASE d6")
PY

declare -A want=(
  [current_database]="postgres"
  [unknown]='database "nosuch" does not exist'
  [template0]='database "template0" is not currently accepting connections'
  [create]="ok"
  ["create again"]="42P04"
  ["in a transaction"]="25001"
  ["not superuser"]="42501"
  [createdb]="ok"
  [owner]="carol"
  ["owner drops"]="ok"
  [latin1]="0A000"
  ["bad template"]="3D000"
  ["bad option"]="42601"
  ["own table"]="3"
  ["not in postgres"]="0"
  [pg_database]="template1 template0 postgres d1"
  [templates]="template1:True:True template0:True:False"
  ["drop open"]="55006"
  ["drop template"]="42809"
  ["drop missing"]="3D000"
  ["drop if exists"]="ok"
  ["drop in use"]="55006 There is 1 other session using the database."
  [waited]="yes"
  [forced]="ok"
  [ended]="57P01"
  [gone]='database "d1" does not exist'
  ["made again"]="ok"
  ["empty again"]="0"
  [limit]='ok too many connections for database "d3"'
  ["limit superuser"]="connected"
  ["template in use"]='55006 source database "d5" is being accessed by other users'
  [template]="ok"
  [copied]="7,8,9"
  ["source kept"]="2"
  ["restart copy"]="3"
  ["restart pg_database"]="template1 template0 postgres d1 d3 d5 d6 d2"
  ["restart kept"]="after a restart"
)
seen=0
run() {
    while IFS='|' read -r name value; do
        seen=$((seen+1))
        ok "$value" "${want[$name]:-?}" "$name"
    done < <("$PY" "$T/drive.py" "$P" "$1" 2>&1)
}
run first
# The files of a dropped database go with it: postgres, the new d1, d3, d5, d6 and d2 are left.
ok "$(ls "$T/db/db" | wc -l)" 6 "a dropped database's directory is removed"
"$BIN" stop db >/dev/null 2>&1 && "$BIN" start db >/dev/null 2>&1
sql_ready "$P" app app-pw postgres >/dev/null 2>&1
run again
ok "$(ls "$T/db/db" | wc -l)" 2 "only postgres and d1 are on the disk after their DROPs"
ok "$seen" "$(( ${#want[@]} ))" "every check ran"

echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
