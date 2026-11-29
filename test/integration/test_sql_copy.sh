#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: COPY through the sql runtime in front of a real Postgres, in session and transaction pooling --
# 64 MiB in with COPY FROM STDIN and out again with COPY TO STDOUT, compared by checksum with what Postgres holds; a
# COPY the client fails (CopyFail) and one whose client vanishes half way both leave nothing behind and the server
# serving the next client; a COPY inside a transaction rolled back.  Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * CopyData lost, cut or reordered on the way in (the rows or their checksum in Postgres differ from the file)
#   * CopyData lost on the way out (the file written by COPY TO differs from the rows), including over the splice path
#     a large result takes past its threshold
#   * CopyFail not passed on, so the server commits a half COPY, or the client never gets its error back
#   * a client gone mid-COPY leaving its rows committed, or its server stuck in COPY for the next client
#   * a COPY inside BEGIN ... ROLLBACK kept
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_copy
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1989))
PS=$((SL_PORT_BASE + 1990))
PT=$((SL_PORT_BASE + 1991))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql COPY in and out ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE TABLE big (id bigint, payload text); ALTER TABLE big OWNER TO app" app >/dev/null
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw

if ! sql_direct; then
    daemon_start "$BIN"
    "$BIN" create sql ps -p "$PS" --backend "127.0.0.1:$PGP" --pool session --pool-size 1 \
          --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
    ok "$?" 0 "a session-pooling runtime starts"
    "$BIN" create sql pt -p "$PT" --backend "127.0.0.1:$PGP" --pool transaction --pool-size 1 \
          --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
    ok "$?" 0 "a transaction-pooling runtime starts"
    sql_ready "$PS" && sql_ready "$PT" || { echo "  FAIL: the poolers never answered"; exit 1; }
else
    PS=$PGP; PT=$PGP
fi

# 64 MiB of rows, each with a payload of varying length so rows straddle every buffer boundary.
python3 - "$T/in.tsv" <<'PY'
import sys, random
r = random.Random(7)
with open(sys.argv[1], "w") as f:
    n, size = 0, 0
    while size < 64 << 20:
        line = f"{n}\t{'x' * r.randint(0, 3000)}{n}\n"
        f.write(line); size += len(line); n += 1
PY
WANT=$(md5sum < "$T/in.tsv" | cut -c1-32)
ROWS=$(wc -l < "$T/in.tsv" | tr -d ' ')
psqlp() { local port=$1; shift; PGPASSWORD=app-pw timeout 120 "$(pg_bin)/psql" -XAtq -v ON_ERROR_STOP=1 \
          "host=127.0.0.1 port=$port user=app dbname=app sslmode=disable" "$@"; }

for mode in session:$PS transaction:$PT; do
    name=${mode%%:*}; port=${mode##*:}
    pg_sql "TRUNCATE big" app >/dev/null
    psqlp "$port" -c "\\copy big FROM '$T/in.tsv'" >"$T/copyin.$name.log" 2>&1
    ok "$?" 0 "$name: COPY FROM STDIN of 64 MiB"
    ok "$(pg_sql "SELECT count(*) FROM big" app)" "$ROWS" "$name: every row in Postgres"
    psqlp "$port" -c "\\copy (SELECT * FROM big ORDER BY id) TO '$T/out.$name.tsv'" >/dev/null 2>&1
    ok "$(md5sum < "$T/out.$name.tsv" | cut -c1-32)" "$WANT" "$name: COPY TO STDOUT gives back the file byte for byte"
done

# CopyFail from the client: psycopg raises inside the copy block, which sends CopyFail.
python3 - "$PT" "$PGP" "$PG_SOCK" <<'PY' > "$T/fail.out" 2>&1
import sys, os, signal, socket, time, psycopg
port, pgp, sock = int(sys.argv[1]), sys.argv[2], sys.argv[3]
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=app sslmode=disable"
direct = psycopg.connect(f"host={sock} port={pgp} user=postgres password=postgres dbname=app", autocommit=True)
def say(k, v): print(k, v, flush=True)
direct.execute("TRUNCATE big")
c = psycopg.connect(dsn, autocommit=True)
try:
    with c.cursor().copy("COPY big FROM STDIN") as cp:
        for i in range(1000):
            cp.write_row((i, "y" * 100))
        raise RuntimeError("client gives up")
except Exception as e:
    say("copyfail_error", type(e).__name__)
say("copyfail_rows", direct.execute("SELECT count(*) FROM big").fetchone()[0])
say("copyfail_then", c.execute("SELECT 'served'").fetchone()[0])

# BEGIN; COPY; ROLLBACK
with c.transaction(force_rollback=True):
    with c.cursor().copy("COPY big FROM STDIN") as cp:
        for i in range(500):
            cp.write_row((i, "z"))
say("rollback_rows", direct.execute("SELECT count(*) FROM big").fetchone()[0])

# a client that vanishes half way through a COPY: its socket cut under psycopg once the rows are on the wire
v = psycopg.connect(dsn, autocommit=True)
cp = v.cursor().copy("COPY big FROM STDIN").__enter__()
for i in range(2000):
    cp.write_row((i, "w" * 50))
socket.socket(fileno=os.dup(v.pgconn.socket)).shutdown(socket.SHUT_RDWR)
time.sleep(1.0)
say("vanished_rows", direct.execute("SELECT count(*) FROM big").fetchone()[0])
try:
    with psycopg.connect(dsn, autocommit=True, connect_timeout=5) as n:
        say("vanished_then", n.execute("SELECT 'served'").fetchone()[0])
except Exception as e:
    say("vanished_then", repr(e)[:120])
PY
v() { sed -n "s/^$1 //p" "$T/fail.out" | head -1; }
ok "$(v copyfail_error)" "QueryCanceled" "a CopyFail comes back to the client as Postgres's error (57014)"
ok "$(v copyfail_rows)" "0" "and none of its rows are kept"
ok "$(v copyfail_then)" "served" "and the server serves the client's next statement"
ok "$(v rollback_rows)" "0" "a COPY inside a rolled-back transaction keeps nothing"
ok "$(v vanished_rows)" "0" "a client gone half way through a COPY keeps nothing"
ok "$(v vanished_then)" "served" "and the one server serves the next client"
grep -q Traceback "$T/fail.out" && { echo "  python said:"; tail -5 "$T/fail.out" | sed 's/^/    /'; }

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
