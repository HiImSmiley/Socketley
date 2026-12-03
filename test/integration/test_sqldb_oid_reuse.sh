#!/bin/bash
# An object id is never handed out twice across a restart: a database created after a kill -9 gets a new id, so it
# opens a directory of its own and not the files of one made before the kill.
# Red before the fix:
#   * the global catalog's next id came back from the checkpoint and the trees the log created, not from the ids it gave
#     to databases, so a database made after the restart opened the earlier one's tables (sqllogictest's
#     random/select/slt_good_80-83: "relation tab0 already exists" and every row twice)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_oid_reuse
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1956))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: object ids across a restart ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync always -s >/dev/null 2>&1
ok "$?" 0 "the runtime starts"
sql_ready "$P"
q() { local d=$1; shift; sql_psql "$P" app app-pw "$d" "$@"; }

kill9() {
    local pid
    pid=$("$BIN" stats db 2>/dev/null | sed -n 's/^pid://p')
    [ -n "$pid" ] && kill -9 "$pid"
    sleep 0.3
    "$BIN" stop db >/dev/null 2>&1
    "$BIN" start db >/dev/null 2>&1
    sql_ready "$P"
}

ok "$(q postgres 'CREATE DATABASE a')" "" "database a is made"
ok "$(q a 'CREATE TABLE tab0 (v int)' 'INSERT INTO tab0 VALUES (1), (2), (3)' 'SELECT count(*) FROM tab0')" "3" \
   "a holds three rows"
ida=$(q postgres "SELECT oid FROM pg_database WHERE datname = 'a'")
kill9
ok "$(q postgres 'CREATE DATABASE b')" "" "database b is made after a kill -9"
idb=$(q postgres "SELECT oid FROM pg_database WHERE datname = 'b'")
ok "$([ -n "$idb" ] && [ "$idb" != "$ida" ] && echo distinct)" "distinct" "b's id ($idb) is not a's ($ida)"
ok "$(q b "SELECT count(*) FROM pg_class WHERE relname = 'tab0'")" "0" "b holds no table of a"
ok "$(q b 'CREATE TABLE tab0 (v int)' 'INSERT INTO tab0 VALUES (9)' 'SELECT count(*) FROM tab0')" "1" \
   "b makes a tab0 of its own"
ok "$(q a 'SELECT count(*) FROM tab0')" "3" "a still holds its three rows"
# Inside a database: a constraint's id, which names no tree, is not given again to a table after a kill -9.
ok "$(q a 'CREATE TABLE c (id int PRIMARY KEY CHECK (id > 0), r int UNIQUE)')" "" "a table with constraints is made in a"
kill9
ok "$(q a 'CREATE TABLE d (v int)')" "" "a table is made after a second kill -9"
ok "$(q a 'CREATE TABLE e (v int CHECK (v > 0))' \
        "SELECT count(*) - count(DISTINCT oid) FROM (SELECT oid FROM pg_class UNION ALL SELECT oid FROM pg_constraint) s")" "0" \
   "no id is held by two objects of a"

echo ""
echo "Results: $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
