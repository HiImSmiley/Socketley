#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A GiST range index's entry carries its range's span of positions: a scan drops a cell's rows whose span misses the
# searched one without reading them, and its answers stay those of a scan without the index.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a span test that drops rows touching the searched range at a bound (inclusive, exclusive, adjacent -|-)
#   * a span test that drops unbounded ranges, multiranges or rows of an element search (@> 5)
#   * an entry whose range changed within the same cell keeping its old span (the key alone did not change)
#   * the searches answered without the index, so the comparisons would prove nothing
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_gist_span
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2311))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: GiST range entries with their span ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
s() { timeout 120 "$PSQL" -XAtq -v ON_ERROR_STOP=1 "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1; }

# Each table twice, `x` with the index and `y` without; ranges of every length from 1 to 5000, so every level holds some.
s >/dev/null <<'SQL'
CREATE TABLE ix (id int PRIMARY KEY, r int4range);
INSERT INTO ix SELECT g, int4range(g * 7919 % 100000, g * 7919 % 100000 + 1 + (g * 31) % (1 + g % 5000)) FROM generate_series(1, 6000) g;
INSERT INTO ix VALUES (6001, 'empty'), (6002, NULL), (6003, '(,500)'), (6004, '[99000,)'), (6005, '(,)'),
    (6006, '[50000,50010)'), (6007, '[50010,50020)'), (6008, '[49990,50000)'), (6009, '[50000,50001)');
CREATE TABLE iy AS SELECT * FROM ix;
CREATE INDEX ix_r ON ix USING gist (r);
CREATE TABLE nx (id int PRIMARY KEY, r numrange);
INSERT INTO nx VALUES (1, '[1.5,2.5]'), (2, '(2.5,3]'), (3, '[3,3]'), (4, '(,1.5)'), (5, '(1.5,)'), (6, '[2.5,2.5]'),
    (7, '(2.4999,2.5)'), (8, '[0,1000)'), (9, '(3,4)'), (10, '[4,4.0001]');
INSERT INTO nx SELECT 100 + g, numrange(g / 7.0, g / 7.0 + (g % 13) / 3.0, '(]') FROM generate_series(1, 2000) g;
CREATE TABLE ny AS SELECT * FROM nx;
CREATE INDEX nx_r ON nx USING gist (r);
CREATE TABLE tx (id int PRIMARY KEY, r tstzrange);
INSERT INTO tx SELECT i, tstzrange('2020-01-01'::timestamptz + ((i::bigint * 7919) % 100000) * interval '1 minute',
    '2020-01-01'::timestamptz + ((i::bigint * 7919) % 100000 + 1 + i % 120) * interval '1 minute') FROM generate_series(1, 5000) i;
CREATE TABLE ty AS SELECT * FROM tx;
CREATE INDEX tx_r ON tx USING gist (r);
CREATE TABLE mx (id int PRIMARY KEY, m int4multirange);
INSERT INTO mx SELECT g, int4multirange(int4range(g * 37 % 10000, g * 37 % 10000 + 5), int4range(g * 37 % 10000 + 50 + g % 900, g * 37 % 10000 + 60 + g % 900)) FROM generate_series(1, 3000) g;
INSERT INTO mx VALUES (3001, '{}'), (3002, '{[100,200),[9000,9100)}');
CREATE TABLE my AS SELECT * FROM mx;
CREATE INDEX mx_m ON mx USING gist (m);
SQL

# Each search on the indexed table and on its twin: the count and the sum of the ids found.
queries() {   # table-pair column value-list ('|' between values) op-list
    local x=$1 y=$2 col=$3 ops=$5 v o vals
    IFS='|' read -ra vals <<<"$4"
    for v in "${vals[@]}"; do for o in $ops; do
        echo "SET enable_seqscan = off; SELECT count(*) || ':' || coalesce(sum(id), 0) FROM $x WHERE $col $o $v;"
        echo "SELECT count(*) || ':' || coalesce(sum(id), 0) FROM $y WHERE $col $o $v;"
    done; done
}
compare() {   # label sql...
    local label=$1 out bad
    out=$(s <<<"$2")
    bad=$(printf '%s\n' "$out" | paste - - | awk -F'\t' '$1 != $2' | head -3 | tr '\n' ';')
    ok "${bad:-same} $(printf '%s\n' "$out" | wc -l)" "same $3" "$label"
}

IV="int4range(50000,50010)|int4range(50000,50010,'[]')|int4range(49999,50000)|int4range(50010,50011)|int4range(0,1)|int4range(499,501)|\
int4range(98999,99001)|int4range(12345,12400)|int4range(70000,75000)|int4range(1,100000)|int4range(NULL,10)|int4range(99990,NULL)|'empty'::int4range"
compare "int4range: && @> <@ = -|- with and without the index, at touching and open bounds" \
    "$(queries ix iy r "$IV" '&& @> <@ = -|-')" 130
compare "int4range: an element's search (@>) at a range's first and past its last value" \
    "$(queries ix iy r "50000|50009|50010|49999|0|99000|2147483000" '@>')" 14
NV="numrange(2.5,2.5,'[]')|numrange(1.5,2.5,'()')|numrange(2.5,3,'(]')|numrange(3,3,'[]')|numrange(NULL,1.5,'()')|numrange(1.5,NULL,'()')|\
numrange(4.0001,5)|numrange(3,4,'()')|numrange(100,101)|numrange(285.5,286.5)"
compare "numrange: inclusive and exclusive bounds that touch" "$(queries nx ny r "$NV" '&& @> <@ = -|-')" 100
TV="tstzrange('2020-01-03','2020-01-03 01:00')|tstzrange('2020-02-10','2020-02-10 00:01')|tstzrange('2020-01-01','2020-03-12')|\
tstzrange('2020-02-01 13:37','2020-02-01 13:37','[]')"
compare "tstzrange: the benchmark's ranges" "$(queries tx ty r "$TV" '&& @> <@')" 24
MV="int4range(100,101)|int4range(150,9050)|int4range(5000,5010)|'{[100,101),[9099,9100)}'::int4multirange|int4range(9100,9200)"
compare "int4multirange: a multirange's span from its first range to its last" "$(queries mx my m "$MV" '&& @> <@')" 30

# A range grown within its cell: the same key, a new span, which the entry must carry.
s >/dev/null <<'SQL'
UPDATE ix SET r = int4range(1000, 1010) WHERE id = 1;
UPDATE iy SET r = int4range(1000, 1010) WHERE id = 1;
INSERT INTO ix VALUES (7000, int4range(2000, 2003)); INSERT INTO iy VALUES (7000, int4range(2000, 2003));
UPDATE ix SET r = int4range(2000, 2012) WHERE id = 7000; UPDATE iy SET r = int4range(2000, 2012) WHERE id = 7000;
SQL
compare "a range changed within its cell: its entry's span changed with it" \
    "$(queries ix iy r "int4range(1005,1008)|int4range(2005,2008)|int4range(2011,2020)" '&& @>')" 12
ok "$(s <<<"SET enable_seqscan = off; SELECT 7000 = ANY(array_agg(id)) FROM ix WHERE r && int4range(2005,2008); SELECT 7000 = ANY(array_agg(id)) FROM ix WHERE r @> 2011;" | tr '\n' ' ')" \
   "t t " "the grown range is found by the index inside its new span"

ok "$(s <<<"SET enable_seqscan = off; EXPLAIN (COSTS OFF) SELECT count(*) FROM ix WHERE r && int4range(5,6); EXPLAIN (COSTS OFF) SELECT count(*) FROM mx WHERE m && int4range(5,6);" | grep -c 'Bitmap Index Scan on [im]x_')" \
   "2" "the searches read the index"

echo ""
echo "gist span: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
