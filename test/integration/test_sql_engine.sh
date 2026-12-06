#!/bin/bash
# The sql runtime's own database driven by psycopg, the way an application drives it: DDL, rows in and out over
# the simple and the extended protocol, parameters, transactions and their isolation between two connections, the
# SQLSTATEs a driver raises on, the rows still there after the runtime is stopped and started again from --dir.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

daemon_isolate sql_engine
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1951))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: the sql runtime's database through psycopg ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"

daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1
ok "$?" 0 "a runtime with --dir starts"

# Each check prints "name|value"; the shell compares the value.
cat > "$T/drive.py" <<'PY'
import sys, time, psycopg
port, phase = int(sys.argv[1]), sys.argv[2]
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=postgres sslmode=disable"
def connect():
    for _ in range(100):
        try:
            return psycopg.connect(dsn, autocommit=True)
        except psycopg.OperationalError:
            time.sleep(0.1)
    return psycopg.connect(dsn, autocommit=True)
def out(name, value):
    print(f"{name}|{value}", flush=True)
def state(c, sql, params=None):
    try:
        c.execute(sql, params)
        return "ok"
    except psycopg.Error as e:
        return e.sqlstate
c = connect()
if phase == "first":
    c.execute("CREATE TABLE items (id serial PRIMARY KEY, name text NOT NULL, qty int DEFAULT 1 CHECK (qty > 0), "
              "added timestamptz DEFAULT now())")
    # psycopg sends parameters over the extended protocol.
    for n, q in (("apple", 3), ("pear", 5), ("plum", 2)):
        c.execute("INSERT INTO items (name, qty) VALUES (%s, %s)", (n, q))
    out("rows", c.execute("SELECT count(*) FROM items").fetchone()[0])
    out("ids", ",".join(str(r[0]) for r in c.execute("SELECT id FROM items ORDER BY id")))
    out("param", c.execute("SELECT name FROM items WHERE qty > %s ORDER BY name", (2,)).fetchall())
    out("returning", c.execute("UPDATE items SET qty = qty + 10 WHERE name = %s RETURNING qty", ("plum",)).fetchone()[0])
    out("default", c.execute("SELECT qty FROM items WHERE name = 'apple'").fetchone()[0])
    out("check", state(c, "INSERT INTO items (name, qty) VALUES ('bad', 0)"))
    out("notnull", state(c, "INSERT INTO items (name) VALUES (NULL)"))
    out("unique", state(c, "INSERT INTO items (id, name) VALUES (1, 'dup')"))
    out("syntax", state(c, "SELEC 1"))
    out("missing", state(c, "SELECT * FROM nothing_here"))
    out("serializable", state(c, "BEGIN ISOLATION LEVEL SERIALIZABLE") + ":" +
        c.execute("SHOW transaction_isolation").fetchone()[0])
    c.execute("ROLLBACK")
    # Two connections: what one has not committed the other does not see.
    a = psycopg.connect(dsn)
    b = connect()
    a.execute("INSERT INTO items (name) VALUES ('hidden')")
    out("isolated", b.execute("SELECT count(*) FROM items WHERE name = 'hidden'").fetchone()[0])
    a.commit()
    out("committed", b.execute("SELECT count(*) FROM items WHERE name = 'hidden'").fetchone()[0])
    a.execute("DELETE FROM items WHERE name = 'hidden'")
    a.rollback()
    out("rolled_back", b.execute("SELECT count(*) FROM items WHERE name = 'hidden'").fetchone()[0])
    # A failed block until ROLLBACK, as psycopg reports it.
    a.execute("SELECT 1")
    try:
        a.execute("INSERT INTO items (id, name) VALUES (1, 'x')")
    except psycopg.Error:
        pass
    out("in_failed", state(a, "SELECT 1"))
    a.rollback()
    out("after_rollback", a.execute("SELECT 1").fetchone()[0])
    # A server-side prepared statement, run many times.
    total = 0
    for i in range(20):
        total += c.execute("SELECT qty FROM items WHERE id = %s", (1 + i % 3,), prepare=True).fetchone()[0]
    out("prepared", total)
    c.execute("CREATE INDEX items_name ON items (name)")
    out("explain", "Index Scan using items_name" in "\n".join(r[0] for r in c.execute(
        "EXPLAIN SELECT qty FROM items WHERE name = 'pear'")))
    out("tz", c.execute("SHOW TimeZone").fetchone()[0])
    # A temporary table: this connection's alone, ahead of the permanent one, and gone when it closes.
    t1 = connect()
    t1.execute("CREATE TEMP TABLE items (note text) ON COMMIT PRESERVE ROWS")
    t1.execute("INSERT INTO items VALUES ('mine')")
    out("temp_own", t1.execute("SELECT note FROM items").fetchone()[0])
    out("temp_other", c.execute("SELECT count(*) FROM items WHERE name = 'apple'").fetchone()[0])
    out("temp_schema", c.execute("SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'pg_temp%'").fetchone()[0])
    t1.close()
    for _ in range(100):
        if c.execute("SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'pg_temp%'").fetchone()[0] == 0:
            break
        time.sleep(0.02)
    out("temp_gone", c.execute("SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'pg_temp%'").fetchone()[0])
    out("srf", ",".join(f"{r[0]}:{r[1]}" for r in c.execute(
        "SELECT name, generate_series(1, 2) FROM items WHERE name IN ('apple', 'pear') ORDER BY 1, 2")))
    t0 = time.time()
    c.execute("SELECT pg_sleep(0.3)")
    out("sleep", 0.29 <= time.time() - t0 < 2)
else:
    out("after_restart", ",".join(f"{r[0]}:{r[1]}" for r in c.execute("SELECT name, qty FROM items ORDER BY id")))
    c.execute("INSERT INTO items (name) VALUES ('fig')")
    out("serial_on", c.execute("SELECT id FROM items WHERE name = 'fig'").fetchone()[0] > 3)
    # COPY both ways, as psycopg's copy() speaks it.
    with c.cursor().copy("COPY items (name, qty) FROM STDIN") as cp:
        for i in range(2000):
            cp.write_row((f"bulk{i:04d}", i % 9 + 1))
    out("copy_in", c.execute("SELECT count(*), sum(qty) FROM items WHERE name LIKE 'bulk%'").fetchone())
    buf = bytearray()
    with c.cursor().copy("COPY (SELECT name, qty FROM items WHERE name LIKE 'bulk%' ORDER BY name LIMIT 2) TO STDOUT "
                         "WITH (FORMAT csv)") as cp:
        for d in cp:
            buf += d
    out("copy_out", bytes(buf).decode().replace("\n", "/"))
    # The database analyzes the table again by itself once its rows changed past autovacuum's rule.
    for _ in range(60):
        if c.execute("SELECT reltuples FROM pg_class WHERE relname = 'items'").fetchone()[0] >= 2000:
            break
        time.sleep(0.1)
    out("auto_analyze", c.execute("SELECT reltuples >= 2000 FROM pg_class WHERE relname = 'items'").fetchone()[0])
PY

declare -A got
while IFS='|' read -r k v; do got[$k]=$v; done < <("$PY" "$T/drive.py" "$P" first 2>&1)
ok "${got[rows]:-}" 3 "three rows inserted with parameters are counted"
ok "${got[ids]:-}" "1,2,3" "serial gives 1, 2, 3"
ok "${got[param]:-}" "[('apple',), ('pear',)]" "a parameter filters the rows"
ok "${got[returning]:-}" 12 "UPDATE ... RETURNING gives the new value"
ok "${got[default]:-}" 3 "the given value, not the default"
ok "${got[check]:-}" 23514 "a CHECK refuses with 23514"
ok "${got[notnull]:-}" 23502 "NOT NULL refuses with 23502"
ok "${got[unique]:-}" 23505 "a duplicate key refuses with 23505"
ok "${got[syntax]:-}" 42601 "a syntax error is 42601"
ok "${got[missing]:-}" 42P01 "a missing table is 42P01"
ok "${got[serializable]:-}" ok:serializable "SERIALIZABLE runs as SERIALIZABLE, never weaker"
ok "${got[isolated]:-}" 0 "an uncommitted row is not seen by the other connection"
ok "${got[committed]:-}" 1 "once committed it is"
ok "${got[rolled_back]:-}" 1 "a rolled back DELETE leaves the row"
ok "${got[in_failed]:-}" 25P02 "a failed block answers 25P02"
ok "${got[after_rollback]:-}" 1 "and works again after ROLLBACK"
ok "${got[prepared]:-}" "$(( (3 + 5 + 12) * 6 + 3 + 5 ))" "a prepared statement run 20 times"
ok "${got[explain]:-}" True "CREATE INDEX on rows already there is used by the plan"
ok "${got[tz]:-}" UTC "SHOW TimeZone"
ok "${got[sleep]:-}" True "pg_sleep(0.3) sleeps on the loop's timer, a third of a second"
ok "${got[srf]:-}" "apple:1,apple:2,pear:1,pear:2" "a set-returning function in the select list gives each row once per value"
ok "${got[temp_own]:-}" mine "CREATE TEMP TABLE: the connection reads its own table ahead of the permanent one"
ok "${got[temp_other]:-}" 1 "another connection reads the permanent one"
ok "${got[temp_schema]:-}" 1 "the temporary schema is in pg_namespace while its connection lives"
ok "${got[temp_gone]:-}" 0 "and gone once the connection closed"

"$BIN" stop db >/dev/null 2>&1
"$BIN" start db >/dev/null 2>&1
ok "$?" 0 "the runtime starts again"
unset got; declare -A got
while IFS='|' read -r k v; do got[$k]=$v; done < <("$PY" "$T/drive.py" "$P" second 2>&1 | tee "$T/second.out")
grep -q Traceback "$T/second.out" && tail -5 "$T/second.out"
ok "${got[after_restart]:-}" "apple:3,pear:5,plum:12,hidden:1" "the rows are read back from --dir"
ok "${got[serial_on]:-}" True "serial goes on past the values given before"
ok "${got[copy_in]:-}" "(2000, $(python3 -c 'print(sum(i % 9 + 1 for i in range(2000)))'))" "COPY FROM STDIN of 2000 rows"
ok "${got[copy_out]:-}" "bulk0000,1/bulk0001,2/" "COPY (query) TO STDOUT as CSV"
ok "${got[auto_analyze]:-}" True "the table is analyzed again by itself after 2000 rows came in"

echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
