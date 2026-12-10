#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A stored row read back column by column: fixed and variable fields side by side, some read and some skipped, a
# length that takes two varint bytes, a row of NULLs, and rows written before a column was added.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a fixed field of one width read at another's offset, or a boolean read inverted
#   * a skipped text field whose length is not stepped over, so the fields after it are read from its bytes
#   * a NULL field taken for a value, or a value for NULL
#   * a row older than its table's last column read past its end instead of taking the column's default
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_row_decode
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2315))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: stored rows read back ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 |
      sed 's/^ERROR:  /ERROR: /' | grep -v '^HINT\|^LINE\|^ *^' | tr '\n' ' ' | sed 's/ $//'; }

q "CREATE TABLE m (id int, b bool, s int2, t text, u uuid, iv interval, x int8, t2 text, f float8)" >/dev/null
q "INSERT INTO m SELECT i, i % 3 = 0, (i % 100)::int2, 'a' || i, ('00000000-0000-0000-0000-' || lpad(i::text, 12, '0'))::uuid, i * interval '1 minute', i::int8 * 1000, repeat('z', i % 200), i / 4.0 FROM generate_series(1, 300) i" >/dev/null
q "INSERT INTO m VALUES (301, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)" >/dev/null

ok "$(q "SELECT count(*) FILTER (WHERE b), sum(s), sum(length(t)), count(DISTINCT u), sum(extract(epoch FROM iv))::bigint, sum(x), sum(length(t2)), sum(f) FROM m")" \
   "100|14850|1092|300|2709000|45150000|24950|11287.5" "every column of every row: fixed and text fields side by side"
ok "$(q "SELECT sum(s), sum(length(t2)) FROM m WHERE b")" "4950|8350" \
   "three columns read and the others stepped over, texts of one and two length bytes among them"
ok "$(q "SELECT sum(f), max(id) FROM m")" "11287.5|301" "the last column alone, after every text field"
ok "$(q "SELECT b IS NULL, s IS NULL, t IS NULL, u IS NULL, iv IS NULL, x IS NULL, t2 IS NULL, f IS NULL FROM m WHERE id = 301")" \
   "t|t|t|t|t|t|t|t" "a row of NULLs"
q "ALTER TABLE m ADD COLUMN y int DEFAULT 7" >/dev/null
q "INSERT INTO m VALUES (302, true, 1, 'b', NULL, NULL, 2, 'c', 0.5, 9)" >/dev/null
ok "$(q "SELECT sum(y), sum(length(t)), count(*) FILTER (WHERE b) FROM m")" "2116|1093|101" \
   "rows written before a column was added take its default, the row written after its own value"

echo ""
echo "row decode: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
