#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
#
# What the drivers ask the engine before and around their first statement, as they ask a Postgres: asyncpg reads
# current_setting('jit') when the server version says it has JIT, and looks every array, enum and domain type of a
# result up through INTRO_LOOKUP_TYPES_13 (a WITH RECURSIVE over pg_type, pg_range and pg_attribute) before it can
# decode a row; then each type in binary, arrays of every core type and of an enum both ways, which psycopg reads too.
#
# What it catches:
#   * a recursive query of the drivers that never ends (a worktable read once and kept by a nested loop)
#   * a type a driver cannot decode in binary: an enum's array sent as its text, a parameter refused with 22P03
#   * a value that decodes to another one

set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${PYTHON:-python3}
"$PY" -c 'import asyncpg, psycopg' 2>/dev/null || { echo "  SKIP: asyncpg and psycopg are required"; exit 0; }

daemon_isolate sqldb_drivers
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1908))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: the drivers' first queries and binary types against the engine ==="

sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
# public gives app USAGE alone, as since Postgres 15: its tables are a GRANT's, given as the runtime itself.
"$BIN" db query "GRANT CREATE ON SCHEMA public TO app" >/dev/null 2>&1

timeout 120 "$PY" - "$P" > "$T/asyncpg.out" 2>&1 <<'PY'
import asyncio, sys, datetime, decimal, uuid, asyncpg
def say(k, v): print(k, v, flush=True)
async def main():
    c = await asyncpg.connect(host="127.0.0.1", port=int(sys.argv[1]), user="app", password="app-pw",
                              database="postgres", ssl=False)
    say("jit", await c.fetchval("select current_setting('jit')"))
    await c.execute("create type mood as enum ('sad', 'ok', 'happy')")
    await c.execute("""create table types (id int primary key, ia int[], ta text[], na numeric[], ba bool[],
        da date[], m mood, ma mood[], ja jsonb[], ua uuid[], ts timestamptz[], i2 int2[], iv interval[], by bytea[])""")
    await c.execute("""insert into types values (1, '{1,2,NULL}', '{"a b",c}', '{1.5,-2}', '{t,f}', '{2026-01-01}',
        'ok', '{sad,NULL,happy}', ARRAY['{"x": 1}'::jsonb], '{a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11}',
        '{"2026-01-01 00:00:00+00"}', '{{1,2},{3,4}}', '{"1 day"}', ARRAY['\\x00ff'::bytea])""")
    # The first row of these types makes asyncpg look them up, which a recursion that never ends would hang.
    r = dict(await asyncio.wait_for(c.fetchrow("select * from types"), 20))
    want = {"ia": [1, 2, None], "ta": ["a b", "c"], "na": [decimal.Decimal("1.5"), decimal.Decimal("-2")],
            "ba": [True, False], "da": [datetime.date(2026, 1, 1)], "m": "ok", "ma": ["sad", None, "happy"],
            "ja": ['{"x": 1}'], "ua": [uuid.UUID("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")],
            "ts": [datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)], "i2": [[1, 2], [3, 4]],
            "iv": [datetime.timedelta(days=1)], "by": [b"\x00\xff"]}
    bad = [f"{k}:{r.get(k)!r}" for k, v in want.items() if r.get(k) != v]
    say("row", "ok" if not bad else " ".join(bad))
    say("enum_param", await c.fetchval("select $1::mood", "happy"))
    say("enum_array_param", await c.fetchval("select $1::mood[]", ["ok", None, "sad"]))
    say("int_array_param", await c.fetchval("select $1::int[]", [3, None]))
    await c.execute("update types set ma = $1 where id = 1", ["happy"])
    say("enum_array_stored", await c.fetchval("select ma::text from types"))
    await c.close()
asyncio.run(main())
PY
v() { sed -n "s/^$1 //p" "$T/asyncpg.out" | head -1; }
ok "$(v jit)" "off" "asyncpg reads current_setting('jit')"
ok "$(v row)" "ok" "asyncpg looks the row's array and enum types up and decodes each in binary"
ok "$(v enum_param)" "happy" "asyncpg: an enum parameter"
ok "$(v enum_array_param)" "['ok', None, 'sad']" "asyncpg: an enum array parameter in binary, and back"
ok "$(v int_array_param)" "[3, None]" "asyncpg: an int4 array parameter in binary"
ok "$(v enum_array_stored)" "{happy}" "asyncpg: an enum array written by a binary parameter is stored as sent"
grep -q Traceback "$T/asyncpg.out" && tail -4 "$T/asyncpg.out" | sed 's/^/    /'

timeout 60 "$PY" - "$P" > "$T/psycopg.out" 2>&1 <<'PY'
import sys, psycopg
from psycopg.types.enum import EnumInfo, register_enum
c = psycopg.connect(host="127.0.0.1", port=int(sys.argv[1]), user="app", password="app-pw", dbname="postgres",
                    sslmode="disable", autocommit=True)
def say(k, v): print(k, v, flush=True)
info = EnumInfo.fetch(c, "mood")
say("enuminfo", ",".join(info.labels) if info else "none")
register_enum(info, c)
row = c.execute("select ia, ma, i2 from types", binary=True).fetchone()
say("binary", (row[0], [m.name for m in row[1]], row[2]))
row = c.execute("select ia, ma from types").fetchone()
say("text", (row[0], [m.name for m in row[1]]))
PY
v() { sed -n "s/^$1 //p" "$T/psycopg.out" | head -1; }
ok "$(v enuminfo)" "sad,ok,happy" "psycopg's EnumInfo reads the enum's labels from the catalog"
ok "$(v binary)" "([1, 2, None], ['happy'], [[1, 2], [3, 4]])" "psycopg: arrays of int, of a registered enum and of two dimensions in binary"
ok "$(v text)" "([1, 2, None], ['happy'])" "psycopg: and in text"
grep -q Traceback "$T/psycopg.out" && tail -4 "$T/psycopg.out" | sed 's/^/    /'

echo ""
echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
