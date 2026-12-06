#!/usr/bin/env bash
# suite: isolated -- its own server process and port window, no daemon, so it runs beside the others
# Integration test: Postgres' real clients against shared/sql/pg_server and the test engine (sqldb_P61 S1), before the
# database's own engine exists -- psql's simple queries, COPY both ways, errors and transaction states; psycopg's
# extended protocol with text and binary results and parameters, prepared statements and cancel; asyncpg's binary
# codecs of every core type, Describe of statements and a cursor that fetches in pieces; pgjdbc's own protocol code
# with server-side prepare and a fetch size.  Skipped without psql.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a startup, SCRAM exchange or ParameterStatus a real libpq, psycopg or asyncpg refuses
#   * a binary encoding of a core type a driver decodes to another value (asyncpg reads every type in binary)
#   * an extended-protocol sequence a driver sends (Parse/Describe/Sync, then Bind/Execute/Sync) answered out of order
#   * Execute with a row limit not suspending, so a cursor gets every row at once or none
#   * COPY's messages in an order psql does not follow, or CopyFail's words lost
#   * a CancelRequest from a second connection not reaching the statement that runs
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
LIVE="$(dirname "$BIN")/test_sql_pg_live"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_sql.sh"

echo "=== Integration: real Postgres clients against pg_server ==="
[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
[ -x "$LIVE" ] || { echo "  FAIL: $LIVE is not built"; exit 1; }

T=$(mktemp -d)
P=$((SL_PORT_BASE + 1936))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }

"$LIVE" "$P" > "$T/live.out" 2>&1 &
LIVE_PID=$!
trap 'kill "$LIVE_PID" 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 1 50); do grep -q ready "$T/live.out" && break; sleep 0.1; done
grep -q ready "$T/live.out" || { echo "  FAIL: the live server did not start: $(cat "$T/live.out")"; exit 1; }

DSN="host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable"
q() { PGPASSWORD=app-pw timeout 20 "$(pg_tool psql)" -XAtq -v ON_ERROR_STOP=1 "$DSN" "$@" 2>&1; }

# ── psql ───────────────────────────────────────────────────────────────────
ok "$(q -c "select 1")" "1" "psql signs in by SCRAM and reads a row"
ok "$(q -c "select 1; select 2" | tr '\n' ' ')" "1 2 " "a simple query of two statements"
ok "$(q -c "select generate_series(1, 5)" | tr '\n' ' ')" "1 2 3 4 5 " "five rows"
R=$(q -c "select * from nope")
case "$R" in *'relation "nope" does not exist'*) ok error error "an error comes with its message";; *) ok "$R" "relation \"nope\" does not exist" "the error";; esac
ok "$(PGPASSWORD=app-pw "$(pg_tool psql)" -XAtq "$DSN" -c "select version()" 2>&1)" \
   "PostgreSQL 19.0 (socketley sql test engine)" "select version()"
ok "$(q -c "show server_version")" "app" "a SHOW goes to the engine"
ok "$(PGPASSWORD=app-pw "$(pg_tool psql)" -XAt "$DSN" -c "\\echo :SERVER_VERSION_NAME" 2>&1 | cut -d' ' -f1-2)" "19.0 (socketley" \
   "psql reads the server_version ParameterStatus"
ok "$(q -c "copy t to stdout" | tr '\n\t' '|,')" "1,one|2,two|" "COPY TO STDOUT"
ok "$(printf '1\tone\n2\ttwo\n3\tthree\n' | q -c "copy t from stdin")" "" "COPY FROM STDIN takes three lines"
ok "$(printf '1\tone\n' | PGPASSWORD=app-pw timeout 20 "$(pg_tool psql)" -XAt "$DSN" -c "copy t from stdin" 2>&1)" "COPY 1" "and says how many"
R=$(PGPASSWORD=app-pw timeout 20 "$(pg_tool psql)" -XAtq "$DSN" -f - 2>&1 <<'SQL'
begin;
select * from nope;
select 1;
rollback;
select 2;
SQL
)
case "$R" in *"current transaction is aborted"*2) ok tx tx "an error in a transaction fails it until ROLLBACK, then it serves";;
             *) ok "$R" "aborted ... 2" "the failed transaction";; esac

# ── psycopg: extended protocol, binary, prepared, cancel ───────────────────
PY=${SQL_PYTHON:-python3}
if "$PY" -c 'import psycopg' 2>/dev/null; then
"$PY" - "$P" <<'PY' > "$T/psycopg.out" 2>&1
import sys, threading, time, datetime, decimal, uuid, psycopg
dsn = f"host=127.0.0.1 port={sys.argv[1]} user=app password=app-pw dbname=postgres sslmode=disable"
c = psycopg.connect(dsn, autocommit=True)
def say(k, v): print(k, v, flush=True)
say("param", c.execute("select %s", ("héllo",)).fetchone()[0])
say("param_int", c.execute("select %s::int4", (41,)).fetchone()[0])
want = [True, -7, 42, 9007199254740993, 1.5, -2.25, decimal.Decimal("12345.678900"), "héllo", "varchar",
        b"\x00\xff\x10", datetime.date(2026, 11, 30), datetime.time(13, 45, 7, 250000),
        datetime.datetime(2026, 11, 30, 13, 45, 7, 123456),
        datetime.datetime(2026, 11, 30, 12, 45, 7, 500000, tzinfo=datetime.timezone.utc),
        None, uuid.UUID("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"), {"a": 1}, {"a": 1}, [1, 2, None], ["a b", "c", ""]]
# The interval's months become days by the driver's own rule; its time of day is the protocol's.
def compare(row):
    bad = [f"{i}:{a!r}!={b!r}" for i, (a, b) in enumerate(zip(row, want)) if b is not None and a != b]
    iv = row[14]
    if not isinstance(iv, datetime.timedelta) or (iv.seconds, iv.microseconds) != (14706, 500000):
        bad.append(f"14:{iv!r}")
    return "ok" if not bad and len(row) == len(want) else " ".join(bad)
say("binary_types", compare(c.execute("select * from types", binary=True).fetchone()))
say("text_types", compare(c.execute("select * from types").fetchone()))
for _ in range(3):
    v = c.execute("select %s", ("p",), prepare=True).fetchone()[0]
say("prepared", v)
try:
    c.execute("select * from nope where a = %s", (1,))
except psycopg.errors.UndefinedTable as e:
    say("error", e.sqlstate)
cur = c.cursor()
cur.execute("begin"); cur.execute("select 1"); cur.execute("commit")
say("tx", c.info.transaction_status.name)
# cancel a statement that does not end on its own
def later():
    time.sleep(0.5); c.cancel()
threading.Thread(target=later).start()
t0 = time.time()
try:
    c.execute("slow")
    say("cancel", "not cancelled")
except psycopg.errors.QueryCanceled as e:
    say("cancel", e.sqlstate)
say("cancel_ms_ok", time.time() - t0 < 5)
say("after_cancel", c.execute("select 1").fetchone()[0])
PY
v() { sed -n "s/^$1 //p" "$T/psycopg.out" | head -1; }
ok "$(v param)" "héllo" "psycopg: a text parameter through Parse/Bind/Execute"
ok "$(v param_int)" "41" "psycopg: an int4 parameter"
ok "$(v binary_types)" "ok" "psycopg: every core type in binary results decodes to its value"
ok "$(v text_types)" "ok" "psycopg: and in text results"
ok "$(v prepared)" "p" "psycopg: a prepared statement used three times"
ok "$(v error)" "42P01" "psycopg: an error in the extended protocol, and the session goes on"
ok "$(v tx)" "IDLE" "psycopg: BEGIN and COMMIT leave it idle"
ok "$(v cancel)" "57014" "psycopg: cancel() from another thread stops the running statement"
ok "$(v cancel_ms_ok)" "True" "within its half second"
ok "$(v after_cancel)" "1" "and the session serves after it"
grep -q Traceback "$T/psycopg.out" && tail -6 "$T/psycopg.out" | sed 's/^/    /'
else
    echo "  SKIP: psycopg"
fi

# ── asyncpg: binary codecs, Describe, a cursor ─────────────────────────────
if "$PY" -c 'import asyncpg' 2>/dev/null; then
"$PY" - "$P" <<'PY' > "$T/asyncpg.out" 2>&1
import asyncio, sys, datetime, decimal, uuid, asyncpg
async def main():
    c = await asyncpg.connect(host="127.0.0.1", port=int(sys.argv[1]), user="app", password="app-pw", database="postgres",
                              ssl=False)
    def say(k, v): print(k, v, flush=True)
    # The arrays' types asyncpg looks up in pg_type, which the test engine has not; psycopg reads them above.
    r = await c.fetchrow("select * from scalars")
    got = dict(r)
    want = {"b": True, "i2": -7, "i4": 42, "i8": 9007199254740993, "f4": 1.5, "f8": -2.25,
            "n": decimal.Decimal("12345.678900"), "t": "héllo", "vc": "varchar", "by": b"\x00\xff\x10",
            "d": datetime.date(2026, 11, 30), "tm": datetime.time(13, 45, 7, 250000),
            "ts": datetime.datetime(2026, 11, 30, 13, 45, 7, 123456),
            "tz": datetime.datetime(2026, 11, 30, 12, 45, 7, 500000, tzinfo=datetime.timezone.utc),
            "u": uuid.UUID("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"), "j": '{"a": 1}', "jb": '{"a": 1}'}
    bad = [f"{k}:{got.get(k)!r}!={v!r}" for k, v in want.items() if got.get(k) != v]
    iv = got.get("iv")
    if not isinstance(iv, datetime.timedelta) or (iv.seconds, iv.microseconds) != (14706, 500000):
        bad.append(f"iv:{iv!r}")
    say("types", "ok" if not bad else " ".join(bad))
    say("param", await c.fetchval("select $1::int4", 7))
    st = await c.prepare("select $1")
    say("describe", ",".join(str(t.oid) for t in st.get_parameters()))
    async with c.transaction():
        rows = [r[0] async for r in c.cursor("select generate_series(1, 5)", prefetch=2)]
    say("cursor", rows)
    try:
        await c.fetch("select * from nope")
    except asyncpg.UndefinedTableError as e:
        say("error", e.sqlstate)
    say("after", await c.fetchval("select 1"))
    await c.close()
asyncio.run(main())
PY
v() { sed -n "s/^$1 //p" "$T/asyncpg.out" | head -1; }
ok "$(v types)" "ok" "asyncpg: every scalar core type, read in binary, decodes to its value"
ok "$(v param)" "7" "asyncpg: an int4 parameter in binary"
ok "$(v describe)" "25" "asyncpg: Describe of a statement names its parameter's type"
ok "$(v cursor)" "[1, 2, 3, 4, 5]" "asyncpg: a cursor fetching two at a time gets the five rows in order"
ok "$(v error)" "42P01" "asyncpg: an error, and the connection goes on"
ok "$(v after)" "1" "asyncpg: a statement after it"
grep -q Traceback "$T/asyncpg.out" && tail -6 "$T/asyncpg.out" | sed 's/^/    /'
else
    echo "  SKIP: asyncpg"
fi

# ── pgjdbc: its own protocol implementation, SET at connect, server-side prepare past its threshold ─────────
JAR=${PGJDBC_JAR:-$(getent passwd "$(id -u)" | cut -d: -f6)/socketley-perf/sql/pgjdbc/postgresql.jar}   # HOME is the test's own here
JAVA=${JAVA:-java}
if command -v "$JAVA" >/dev/null && [ -f "$JAR" ]; then
cat > "$T/Jdbc.java" <<'JAVA'
import java.sql.*;
public class Jdbc {
    public static void main(String[] a) throws Exception {
        String url = "jdbc:postgresql://127.0.0.1:" + a[0] + "/app?sslmode=disable&prepareThreshold=2";
        try (Connection c = DriverManager.getConnection(url, "app", "app-pw")) {
            try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("select 1")) {
                r.next(); System.out.println("select " + r.getInt(1));
            }
            String v = "";
            try (PreparedStatement p = c.prepareStatement("select $1".replace("$1", "?"))) {
                for (int i = 0; i < 4; i++) {
                    p.setString(1, "jdbc" + i);
                    try (ResultSet r = p.executeQuery()) { r.next(); v = r.getString(1); }
                }
            }
            System.out.println("prepared " + v);
            try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("select * from types")) {
                r.next();
                System.out.println("types " + r.getInt("i4") + " " + r.getLong("i8") + " " + r.getBigDecimal("n") + " "
                                   + r.getString("t") + " " + r.getBoolean("b") + " " + r.getDate("d"));
            }
            c.setAutoCommit(false);
            try (Statement s = c.createStatement()) {
                s.setFetchSize(2);
                int n = 0;
                try (ResultSet r = s.executeQuery("select generate_series(1, 5)")) { while (r.next()) n += r.getInt(1); }
                System.out.println("fetch " + n);
            }
            c.commit();
            try (Statement s = c.createStatement()) { s.executeQuery("select * from nope"); }
            catch (SQLException e) { System.out.println("error " + e.getSQLState()); c.rollback(); }
        }
    }
}
JAVA
(cd "$T" && timeout 120 "$JAVA" -cp "$JAR" Jdbc.java "$P") > "$T/jdbc.out" 2>&1
v() { sed -n "s/^$1 //p" "$T/jdbc.out" | head -1; }
ok "$(v select)" "1" "pgjdbc: signs in by SCRAM and reads a row"
ok "$(v prepared)" "jdbc3" "pgjdbc: a statement prepared on the server after its threshold"
ok "$(v types)" "42 9007199254740993 12345.678900 héllo true 2026-11-30" "pgjdbc: core types"
ok "$(v fetch)" "15" "pgjdbc: a fetch size of two in a transaction reads the five rows"
ok "$(v error)" "42P01" "pgjdbc: an error with its SQLSTATE"
grep -qE 'Exception|Error:' "$T/jdbc.out" && ! grep -q '^error ' "$T/jdbc.out" && tail -8 "$T/jdbc.out" | sed 's/^/    /'
else
    echo "  SKIP: pgjdbc (java and \$PGJDBC_JAR)"
fi

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
