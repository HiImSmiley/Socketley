#!/bin/bash
# suite: isolated -- its own daemon, socket, Postgres and port window, so it runs beside the others
# A scan that reads a leaf's cells on the page and checks them there: its rows against Postgres' on the same data.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * count(*) over a range counting a page's cells past either end, or a run's first or last cell twice
#   * a LIKE '%lit%' checked on the stored bytes missing a row whose field is NULL, packed by LZ4, on overflow pages,
#     longer than a page's inline limit, or a row of a table of more than eight columns
#   * a NULL in a column before the one checked read as that column's bytes
#   * ORDER BY ... LIMIT's bound on an int or bigint key dropping a row that belongs in the top-n (a DESC compared as
#     ASC, a tie at the worst kept value, a NULL key, a row older than an added column)
#   * a reverse scan in place giving its rows in the wrong order or starting past its range
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres install is required"; exit 0; }
PGB="$(pg_bin)"

daemon_isolate sqldb_page_scan
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1993))
PGP=$((SL_PORT_BASE + 1994))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: a scan over a leaf's cells in place, its rows against Postgres ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; exit 1; }
sql_users "$T/users" postgres postgres || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/$/ admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable PGTZ=UTC
run() {   # run <port> <psql args...>
    local port=$1; shift
    timeout 300 "$PGB/psql" -X -q -v ON_ERROR_STOP=1 "host=127.0.0.1 port=$port user=postgres dbname=postgres" "$@" 2>&1
}

# p1: five columns, v unique where not NULL, a NULL before it every 13th row, s NULL every 101st, packed every 5000th
# and on overflow pages every 5000th from 2500.  p9: eleven columns, so its rows' bitmap takes two bytes.
SCHEMA=$(cat <<'SQL'
CREATE TABLE big (x text);
INSERT INTO big SELECT string_agg(md5(g::text), '') FROM generate_series(1, 200) g;
CREATE TABLE p1 (id int PRIMARY KEY, a int, v int, s text, b bigint);
INSERT INTO p1 SELECT g, CASE WHEN g % 13 = 0 THEN NULL ELSE g % 7 END,
  CASE WHEN g % 97 = 0 THEN NULL ELSE (g * 7919) % 100003 END,
  CASE WHEN g % 101 = 0 THEN NULL WHEN g % 5000 = 0 THEN repeat('x', 3000) || '99' || g
       WHEN g % 5000 = 2500 THEN big.x || g ELSE 'name number ' || g END,
  CASE WHEN g % 89 = 0 THEN NULL ELSE ((g * 7919) % 100003)::bigint * 3000000000 END
  FROM generate_series(1, 50000) g, big;
CREATE TABLE p9 (id int PRIMARY KEY, c1 int, c2 int, c3 int, c4 int, c5 int, c6 int, c7 int, c8 int, v int, s text);
INSERT INTO p9 SELECT g, CASE WHEN g % 11 = 0 THEN NULL ELSE g END, g, g, g, g, g, g, g,
  CASE WHEN g % 53 = 0 THEN NULL ELSE (g * 7919) % 100003 END, 'row ' || g FROM generate_series(1, 30000) g;
ANALYZE;
SQL
)
out=$(run "$P" -c "$SCHEMA"); [ -z "$out" ] || echo "    sql: $out" | head -3
out=$(run "$PGP" -c "$SCHEMA"); [ -z "$out" ] || echo "    postgres: $out" | head -3

QUERIES=(
    "SELECT count(*) FROM p1"
    "SELECT count(*) FROM p1 WHERE id BETWEEN 1234 AND 40000"
    "SELECT count(*) FROM p1 WHERE id > 49990"
    "SELECT count(*) FROM p1 WHERE id < 7"
    "SELECT count(*) FROM p1 WHERE s LIKE '%99%'"
    "SELECT count(*) FROM p1 WHERE s LIKE '%99%' AND id BETWEEN 100 AND 30000"
    "SELECT md5(string_agg(id || ':' || s, ',' ORDER BY id)) FROM p1 WHERE s LIKE '%999%'"
    "SELECT md5(string_agg(id::text, ',' ORDER BY id)) FROM p1 WHERE s LIKE '%2500%'"
    "SELECT id, v FROM p1 ORDER BY v DESC NULLS LAST LIMIT 10"
    "SELECT id, v FROM p1 ORDER BY v LIMIT 10"
    "SELECT v FROM p1 ORDER BY v DESC LIMIT 10"
    "SELECT id, a, v, b FROM p1 ORDER BY b DESC NULLS LAST LIMIT 5"
    "SELECT id, b FROM p1 ORDER BY b LIMIT 5"
    "SELECT id, v FROM p1 WHERE id BETWEEN 5000 AND 20000 ORDER BY v LIMIT 3"
    "SELECT id, v FROM p1 WHERE a IS NULL ORDER BY v DESC NULLS LAST LIMIT 4"
    "SELECT id FROM p1 ORDER BY id DESC LIMIT 5"
    "SELECT id FROM p1 WHERE id < 30000 ORDER BY id DESC LIMIT 5"
    "SELECT count(*) FROM p9 WHERE s LIKE '%99%'"
    "SELECT id, v FROM p9 ORDER BY v DESC NULLS LAST LIMIT 10"
    "SELECT id, c1, v FROM p9 WHERE c1 IS NULL ORDER BY v LIMIT 6"
)
answers() {   # answers <port>: each query's rows, in the order given
    local q
    for q in "${QUERIES[@]}"; do echo "== $q"; run "$1" -At -c "$q"; done
}
cmp_all() {   # cmp_all <step>: every query's rows on both sides, one assertion each
    local a b i=0 q
    a=$(answers "$P"); b=$(answers "$PGP")
    for q in "${QUERIES[@]}"; do
        i=$((i + 1))
        ok "$(echo "$a" | awk -v q="== $q" '$0 == q {on = 1; next} /^== / {on = 0} on' | md5sum | cut -c1-12)" \
           "$(echo "$b" | awk -v q="== $q" '$0 == q {on = 1; next} /^== / {on = 0} on' | md5sum | cut -c1-12)" "$1: $q"
    done
}
cmp_all "loaded"

# Rows changed in place, a column added (older rows lack it) and some of them given a value.
CHANGE=$(cat <<'SQL'
UPDATE p1 SET s = s || '99' WHERE id % 1000 = 0;
UPDATE p1 SET v = NULL WHERE id % 1777 = 0;
ALTER TABLE p1 ADD COLUMN z int;
UPDATE p1 SET z = id % 500 WHERE id % 3 = 0;
DELETE FROM p1 WHERE id % 4001 = 0;
SQL
)
out=$(run "$P" -c "$CHANGE"); [ -z "$out" ] || echo "    sql: $out" | head -3
out=$(run "$PGP" -c "$CHANGE"); [ -z "$out" ] || echo "    postgres: $out" | head -3
QUERIES+=(
    "SELECT z FROM p1 ORDER BY z DESC NULLS LAST LIMIT 7"
    "SELECT z FROM p1 ORDER BY z LIMIT 7"
    "SELECT count(*) FROM p1 WHERE z IS NULL"
)
cmp_all "changed"

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
