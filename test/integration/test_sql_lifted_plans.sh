#!/bin/bash
# suite: isolated -- its own daemon, socket, Postgres and port window, so it runs beside the others
# A simple query's plan found by its text with the values lifted out ($1.. and their class), so statements that
# differ in their values alone are parsed and planned once: each shape below runs four times with other values on
# the runtime and on Postgres, and every answer, row order, type and error is Postgres'.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a literal lifted where it is no value: ORDER BY 1 / GROUP BY 1 / DISTINCT ON (1) ordering by a constant, a
#     typmod (varchar(3), numeric(10,2)) or LIMIT taken as a parameter, a typed literal's string (DATE '...')
#   * a value read as another type than its literal: -2147483648 as int8, 2147483648 as int4, 1.0 losing its scale,
#     a string not taking its column's type (a date, a numeric), '' not undone, a NULL where a value was
#   * a plan kept for a key whose values choose another plan (a partition pruned by the first value, a LIKE prefix)
#     answering other rows for the next values
#   * a string assigned to a column with a typmod (varchar(3), char(3), timestamp(2), numeric(6,1)) through a
#     parameter, lifted or bound by the client: stored without its length coercion (not rounded, not padded, a value
#     too long not refused)
#   * a plan chosen by a value kept for another: a partial index (WHERE n > 10) used for n > 5, a LIKE prefix's range
#     for '%7', an IN list of two kept for three, LIMIT/OFFSET or a GROUP BY position taken as a value, a divisor of 0
#     folded into the plan of a 2, a NULL lifted as a value
#   * a value that does not read as its type (a date 'garbage') answered by the cached plan without Postgres' error
#     and its position, or a division by zero, a duplicate key, a NOT NULL not raised
#   * the lifted plan never used: a statement's third run with new values parsed and planned again (no plan cache hit,
#     no point read), or a write through it not seen by the next read
#   * a function's argument in an ORDER BY item left in the key (a GiST nearest-neighbour query planned anew for every
#     point), or lifted where it must match as written: beside SELECT DISTINCT, after GROUP BY, the select list's own
#     expression, a bare position (1) or (1)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres install is required"; exit 0; }
PGB="$(pg_bin)"

daemon_isolate sql_lifted
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1993))
PGP=$((SL_PORT_BASE + 1994))

PASS=0; FAIL=0
ok()  { if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: simple queries planned once for every value ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; exit 1; }
sql_users "$T/users" postgres postgres || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/$/ admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable PGTZ=UTC
run() {   # run <port> <psql args...>: errors are answers here, so the script goes on past them
    local port=$1; shift
    timeout 300 "$PGB/psql" -X -q -At "host=127.0.0.1 port=$port user=postgres dbname=postgres" "$@" 2>&1
}

SCHEMA=$(cat <<'SQL'
CREATE TABLE t (id int PRIMARY KEY, k int NOT NULL, s text, d date, n numeric(10,2), b bigint);
CREATE INDEX t_k ON t (k);
INSERT INTO t SELECT g, g % 7, 'x' || g, date '2020-01-01' + g, g / 4.0, g * 1000000000::bigint
  FROM generate_series(1, 200) g;
UPDATE t SET k = 0 WHERE id = 50;
CREATE TABLE pt (p int, v text) PARTITION BY RANGE (p);
CREATE TABLE pt1 PARTITION OF pt FOR VALUES FROM (0) TO (100);
CREATE TABLE pt2 PARTITION OF pt FOR VALUES FROM (100) TO (200);
INSERT INTO pt SELECT g, 'p' || g FROM generate_series(0, 199) g;
CREATE TABLE tv (v varchar(3), c char(3), ts timestamp(2), n numeric(6,1));
CREATE INDEX t_n_big ON t (n) WHERE n > 10;
CREATE INDEX t_s ON t (s);
CREATE TABLE pts (id int PRIMARY KEY, p point);
INSERT INTO pts SELECT g, point((g * 7919 % 1009) / 10.0, (g * 104729 % 1013) / 10.0) FROM generate_series(1, 2000) g;
CREATE INDEX pts_p ON pts USING gist (p);
ANALYZE;
SQL
)
out=$(run "$P" -v ON_ERROR_STOP=1 -c "$SCHEMA"); [ -z "$out" ] || echo "    sql: $out" | head -3
out=$(run "$PGP" -v ON_ERROR_STOP=1 -c "$SCHEMA"); [ -z "$out" ] || echo "    postgres: $out" | head -3

# Each shape four times; the fourth round's values are the ones a cached plan answers by (rounds 3 and 4).
{
# Values that change a decision Postgres takes on the literal, from one round to the next: a partial index's predicate
# implied or not, a LIKE pattern with or without a prefix, an IN list's length, a divisor of zero.
pv=(- 20 5 30 2); lk=(- 'x1%' '%7' 'x2%' '%1_'); inl=(- '1, 2' '3, 4, 5' '6, 7' '8, 9, 10'); dz=(- 2 0 5 0)
for r in 1 2 3 4; do
    i=$((r * 11)); j=$((r * 13 + 2))
    cat <<SQL
SELECT s FROM t WHERE id = $i;
UPDATE t SET k = k + -$r WHERE id = $j;
SELECT k, s FROM t WHERE id = $j;
INSERT INTO t VALUES (100$r, $r, 'it''s $r', '2021-02-0$r', $r.5, 300000000$r) RETURNING id, s, d, n, b;
INSERT INTO t VALUES ($r, 1, 'dup', NULL, 0, 0);
INSERT INTO t (id, k) VALUES (200$r, NULL);
SELECT id, n * 2 FROM t WHERE n > $r.5 ORDER BY 1 LIMIT 3;
SELECT k, count(*) FROM t WHERE id > $r GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 2;
SELECT DISTINCT ON (1) k, id FROM t WHERE id < 2$r ORDER BY 1, 2 DESC LIMIT 3;
SELECT -2147483648 + $r, -2147483649 - $r, 2147483647 - $r, 9223372036854775807 - $r, 1.0$r / 3, -9223372036854775808;
SELECT pg_typeof(-2147483648), pg_typeof(2147483648), pg_typeof($r), pg_typeof(1.$r), pg_typeof(-9223372036854775808);
SELECT 'abcdef$r'::varchar(3), CAST($r.456 AS numeric(10,2)), DATE '2020-01-0$r', INTERVAL '$r day';
SELECT d + $r FROM t WHERE d = '2020-01-1$r';
SELECT id FROM t WHERE id IN (1, $r, 1$r, 2$r) ORDER BY id;
SELECT id, s FROM t WHERE s LIKE 'x1$r%' ORDER BY id LIMIT 4;
SELECT CASE WHEN k > $r THEN 'big' ELSE 'small' END, k FROM t WHERE id = $j;
SELECT count(*), min(v) FROM pt WHERE p >= $((r * 45)) AND p < $((r * 45 + 3));
SELECT 100 / k FROM t WHERE id = $((r == 4 ? 50 : r));
SELECT 'a' || s || '' FROM t WHERE id = $i;
SELECT * FROM (VALUES (1, 'a'), (2, 'b'), (3, 'c')) v(a, b) WHERE a = $(( (r % 3) + 1 ));
SELECT abs(-$r), round(1.25$r, 2), substr('hello', $r, 2), ARRAY[1, $r], '{1,$r}'::int[];
SELECT id FROM t WHERE b = $((r * 7))000000000 AND true;
SELECT s FROM t WHERE id = $i FOR UPDATE;
DELETE FROM t WHERE id = 100$r RETURNING k;
INSERT INTO tv VALUES ('a$r', 'b$r', '2020-01-01 00:00:0$r.456789', '$r.25') RETURNING v, octet_length(c), ts, n;
UPDATE tv SET n = '$r.77', v = 'up$r' WHERE v = 'a$r' RETURNING v, n;
INSERT INTO tv VALUES ('abc$r', 'x', NULL, NULL);
INSERT INTO tv VALUES ('x', 'abc$r', NULL, NULL);
INSERT INTO tv (n) VALUES ('12345$r.5');
SELECT count(*), sum(id) FROM t WHERE n > ${pv[r]};
SELECT id FROM t WHERE n > ${pv[r]} AND k = 3 ORDER BY id LIMIT 3;
SELECT id, s FROM t WHERE s LIKE '${lk[r]}' ORDER BY id LIMIT 4;
SELECT id FROM t WHERE id IN (${inl[r]}) ORDER BY id;
SELECT id FROM t ORDER BY id LIMIT $r OFFSET $((r * 3));
SELECT k FROM t GROUP BY 1 ORDER BY 1 DESC LIMIT $r;
SELECT id FROM pts ORDER BY p <-> point($((r * 23)), $((r * 7))) LIMIT 4;
SELECT id FROM t ORDER BY abs(id - $((r * 37))), id LIMIT 3;
SELECT abs(k - $r) AS a, id FROM t WHERE id < 30 ORDER BY abs(k - $r), id LIMIT 3;
SELECT DISTINCT abs(k - $r) FROM t ORDER BY abs(k - $r) LIMIT 3;
SELECT k, count(*) FROM t GROUP BY k ORDER BY abs(k - $r), k LIMIT 3;
SELECT id, s FROM t WHERE id < 40 ORDER BY substr(s, $r, 1), (1), id LIMIT 3;
SELECT octet_length('a$r'::char(4)), bit_length('a$r'::char(4)), length('a$r'::char(4)), 'a$r'::char(4) || '|';
SELECT '$r'::int + 1, '$r'::text || 'x', pg_typeof('$r'::int), pg_typeof('$r'::text), '$r'::int::text = '$r';
SELECT 10 / ${dz[r]}, 10 % ${dz[r]};
SELECT id / ${dz[r]} FROM t WHERE id = 3;
SELECT coalesce(NULL, $r), NULL::int + $r, $r IS NULL, $r = NULL, id FROM t WHERE d IS NULL OR id = $r ORDER BY id LIMIT 2;
INSERT INTO tv VALUES (\$1, \$2, \$3, \$4) RETURNING v, octet_length(c), ts, n \\bind 'q$r' 'z' '2021-06-0$r 10:00:00.005' '0.0$r' \\g
SQL
done
# Values a key's plan cannot read: the error is the literal's own, with its position, as Postgres gives it.
cat <<'SQL'
SELECT d + 1 FROM t WHERE d = 'garbage';
SELECT s FROM t WHERE id = 99999999999;
SELECT s FROM t WHERE id = '7x';
SQL
} > "$T/shapes.sql"

ours=$(run "$P" -f "$T/shapes.sql")
theirs=$(run "$PGP" -f "$T/shapes.sql")
[ -n "${LIFTED_KEEP:-}" ] && { echo "$ours" > "$LIFTED_KEEP.ours"; echo "$theirs" > "$LIFTED_KEEP.theirs"; cp "$T/shapes.sql" "$LIFTED_KEEP.sql"; cat "$T"/*.log "$T"/daemon* > "$LIFTED_KEEP.daemon" 2>/dev/null; }
if [ "$ours" = "$theirs" ]; then ok same same "every shape, four values each, answers as Postgres (rows, order, types, errors)"
else ok "$(diff <(echo "$theirs") <(echo "$ours") | head -20)" "" "every shape, four values each, answers as Postgres"; fi

# A shape's third and later runs read by its kept plan: hits, and the point read without the executor.  The writes
# above are analyzed first, so no autovacuum ANALYZE changes the catalog (which every plan is made under) mid-loop.
run "$P" -c "ANALYZE" >/dev/null
stat() { "$BIN" stats db | sed -n "s/^$1://p"; }
h0=$(stat db_plan_cache_hits); p0=$(stat db_point_statements)
for v in 3 5 7 9 11 13 15 17 19 21 23 25; do run "$P" -c "SELECT s FROM t WHERE id = $v" >/dev/null; done
h1=$(stat db_plan_cache_hits); p1=$(stat db_point_statements)
# One more catalog change (a late statistics read) may land in the loop and start the key over: eight, not ten.
ok "$(( h1 - h0 >= 8 && p1 - p0 >= 7 ))" 1 "twelve runs of one shape with twelve values: their key found, the point path read (hits $h0->$h1, points $p0->$p1)"
# A nearest-neighbour query's point is a value: one key for every point, its plan the GiST index's.
want=$(for v in 3 5 7 9 11 13 15 17 19 21 23 25; do run "$PGP" -c "SELECT string_agg(id::text, ',') FROM (SELECT id FROM pts ORDER BY p <-> point($v, $((v * 3))) LIMIT 4) x"; done)
h0=$(stat db_plan_cache_hits)
got=$(for v in 3 5 7 9 11 13 15 17 19 21 23 25; do run "$P" -c "SELECT id FROM pts ORDER BY p <-> point($v, $((v * 3))) LIMIT 4" | paste -sd,; done)
h1=$(stat db_plan_cache_hits)
ok "$got" "$want" "twelve nearest-neighbour queries, twelve points: Postgres' rows"
ok "$(( h1 - h0 >= 8 ))" 1 "twelve nearest-neighbour queries, twelve points: one key, its plan kept (hits $h0->$h1)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
