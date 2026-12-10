#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# GIN indexes through psql, each value as Postgres 18.7 answers it: jsonb_ops (@>, ?, ?|, ?&), jsonb_path_ops (@>)
# and array_ops (@>, <@, &&, =) over rows indexed when CREATE INDEX runs and rows written after, the commuted forms,
# empty and NULL operands, an update, a delete and a rollback, EXPLAIN's Bitmap Heap Scan, the catalog's rows and
# pg_get_indexdef, and CREATE INDEX's refusals.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an item missing from a row's keys (a member name, a nested value, a string element that ? finds), so the read
#     skips a row the condition holds for; 1.0 and 1 under two keys
#   * an empty query (@> '{}', ?& '{}', @> '{}' of arrays) read as no rows instead of every row
#   * <@ without the rows of empty arrays, = '{}' finding none, a NULL element taken as matching
#   * the keys of two conditions united where they must intersect, or a condition's items intersected for ?| or &&
#   * a row changed or deleted keeping its old keys, or a rollback leaving the new ones
#   * a row's keys under a key the table no longer has (the old table key after an UPDATE of the primary key)
#   * the planner reading a GIN index as a B+-tree, or not taking it for a selective condition
#   * CREATE INDEX USING gin over a type with no class, a class of another type, UNIQUE, DESC or INCLUDE accepted
#   * pg_am, pg_class.relam, pg_index.indclass or pg_get_indexdef without the GIN index's method and class
#   * an OR of conditions two indexes serve read as a Seq Scan, or its arms' keys intersected instead of united
#     (BitmapOr); two indexes' conditions ANDed where one leaves many rows, read through one index alone (BitmapAnd)
#   * a GIN index over an expression ((d -> 'k')) that the planner does not match to the same expression in WHERE
#   * one condition read through both of two indexes over its column (a BitmapAnd that narrows nothing)
#   * a jsonpath (@?, @@) read by a scan where Postgres' GIN draws items from it, or its items drawn too narrow (a
#     string read only as a key or only as a value in lax mode, an OR's branch dropped, 1.0 not finding 1), and a
#     path it draws nothing from (NOT, >, a bare path in jsonb_path_ops) read through the index
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_gin
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2297))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: GIN indexes ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { sql_psql "$P" postgres postgres postgres "$@" | tr '\n' ' ' | sed 's/ $//'; }
s() { timeout 120 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
err() { timeout 60 "$PSQL" -X "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 | grep -E '^(ERROR|HINT|DETAIL):' | sed -E 's/^(ERROR|HINT|DETAIL):  /\1: /' | tr '\n' ' ' | sed 's/ $//'; }
plan() { q "EXPLAIN (COSTS OFF) $1" | sed 's/  */ /g'; }

# Rows before the indexes (CREATE INDEX fills them) and after (each insert writes its keys).
s >/dev/null <<'SQL'
CREATE TABLE j (id int PRIMARY KEY, d jsonb, e jsonb, tags text[], nums int[]);
INSERT INTO j SELECT g, x, x, ARRAY['t' || (g % 4), 't' || (g % 6)],
  CASE WHEN g % 10 = 0 THEN '{}'::int[] WHEN g % 11 = 0 THEN NULL ELSE ARRAY[g % 5, g % 7] END
  FROM (SELECT g, jsonb_build_object('a', g % 5, 'b', 'x' || (g % 3), 'arr', jsonb_build_array(g % 4, 'k' || (g % 2)),
               'n', CASE WHEN g % 7 = 0 THEN NULL ELSE g END) x FROM generate_series(1, 2000) g) s;
INSERT INTO j VALUES (3001, '"scal"', '"scal"', NULL, '{NULL}'), (3002, '["scal", 1.0]', '["scal", 1.0]', '{}', '{1,NULL}'),
  (3003, '{"a": 1.0}', '{"a": 1.0}', '{t1}', '{1}'), (3004, NULL, NULL, '{t1,NULL}', '{}'), (3005, '[]', '[]', NULL, NULL),
  (3006, '{}', '{}', '{t9}', '{2,1}'), (3007, '{"a": {"a": 1}}', '{"a": {"a": 1}}', '{}', '{9}'),
  (3008, '[{"a": 1}, [1, 2]]', '[{"a": 1}, [1, 2]]', NULL, '{1,2,3}');
CREATE INDEX j_d ON j USING gin (d);
CREATE INDEX j_e ON j USING gin (e jsonb_path_ops);
CREATE INDEX j_tags ON j USING gin (tags);
CREATE INDEX j_nums ON j USING gin (nums);
INSERT INTO j SELECT g, jsonb_build_object('a', 7, 'late', true), jsonb_build_object('a', 7, 'late', true), ARRAY['t7'], ARRAY[70, g]
  FROM generate_series(4001, 4010) g;
SQL

# ── each class and operator, as Postgres 18.7 answers ────────────────────────
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"a\": 1}'")" \
   "401|402403" "jsonb_ops @> one key"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"a\": 1, \"b\": \"x1\"}'")" \
   "134|133799" "jsonb_ops @> two keys"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"arr\": [2]}'")" \
   "500|500000" "jsonb_ops @> an array element"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"arr\": [\"k1\", 3]}'")" \
   "500|500500" "jsonb_ops @> a string element"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"n\": null}'")" \
   "285|285285" "jsonb_ops @> a null value"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"a\": 1.0}' AND id > 1990")" \
   "3|6990" "jsonb_ops @> 1.0 finds 1"
ok "$(q "SELECT id FROM j WHERE d @> '{\"a\": {\"a\": 1}}' ORDER BY id")" \
   "3007" "jsonb_ops @> nested"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{}'")" \
   "2013|2050071" "jsonb_ops @> empty object"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE d @> '[]'")" \
   "3002,3005,3008" "jsonb_ops @> empty array"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE d @> '\"scal\"'")" \
   "3001,3002" "jsonb_ops @> raw scalar"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE d @> '[{\"a\": 1}]'")" \
   "3008" "jsonb_ops @> array of objects"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE d @> '[[2]]'")" \
   "3008" "jsonb_ops @> nested array"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d ? 'n'")" \
   "2000|2001000" "jsonb_ops key exists"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE d ? 'scal'")" \
   "3001,3002" "jsonb_ops ? scalar and element"
ok "$(q "SELECT count(*) FROM j WHERE d ? 'k1'")" \
   "0" "jsonb_ops ? nested key is no top key"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d ?| '{late,scal,zz}'")" \
   "12|46058" "jsonb_ops any key"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d ?& '{a,late}'")" \
   "10|40055" "jsonb_ops all keys"
ok "$(q "SELECT count(*) FROM j WHERE d ?& '{}'")" \
   "2017" "jsonb_ops ?& of nothing"
ok "$(q "SELECT count(*) FROM j WHERE d ?| '{}'")" \
   "0" "jsonb_ops any of nothing"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE '{\"a\": 2}' <@ d")" \
   "400|399800" "jsonb_ops commuted <@"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE e @> '{\"a\": 1}'")" \
   "401|402403" "jsonb_path_ops @>"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE e @> '{\"b\": \"x2\", \"arr\": [\"k0\"]}'")" \
   "334|334334" "jsonb_path_ops @> two"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE e @> '{\"a\": {\"a\": 1}}'")" \
   "3007" "jsonb_path_ops @> path matters"
ok "$(q "SELECT count(*) FROM j WHERE e @> '{}'")" \
   "2013" "jsonb_path_ops @> empty"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE e @> '\"scal\"'")" \
   "3001,3002" "jsonb_path_ops @> raw scalar"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE tags @> '{t1}'")" \
   "669|673008" "array @>"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE tags @> '{t1,t3}'")" \
   "333|333335" "array @> two"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE tags @> '{}'")" \
   "2015|2056077" "array @> empty"
ok "$(q "SELECT count(*) FROM j WHERE tags @> '{NULL}'")" \
   "0" "array @> NULL element"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE tags && '{t2,t5}'")" \
   "1000|1001001" "array &&"
ok "$(q "SELECT count(*) FROM j WHERE tags && '{}'")" \
   "0" "array && empty"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE tags <@ '{t1,t3,t9}'")" \
   "671|678685" "array <@"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE tags = '{t1}'")" \
   "3003" "array ="
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE tags = '{}'")" \
   "3002,3007" "array = empty"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE '{t0}' <@ tags")" \
   "667|668334" "array commuted"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE nums <@ '{1,2}'")" \
   "412|419081" "int array <@ with empties"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE nums = '{}'")" \
   "201|204004" "int array = empty"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE nums = '{1,NULL}'")" \
   "3002" "int array = with NULL"
ok "$(q "SELECT count(*) FROM j WHERE nums @> '{NULL}'")" \
   "0" "int array @> NULL"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE nums @> '{3,4}'")" \
   "104|104104" "int array @>"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE nums @> '{70}'")" \
   "10|40055" "int array late rows"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"a\": 1}' AND tags @> '{t1}' AND id > 100")" \
   "127|134479" "two indexes and a filter"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"a\": 1}' AND d @> '{\"b\": \"x2\"}'")" \
   "133|133133" "same index twice"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"a\": 1}' OR tags @> '{t3}'")" \
   "934|936264" "or of two"
ok "$(q "SELECT count(*) FROM generate_series(0, 4) a(v) JOIN j ON j.d @> jsonb_build_object('a', a.v) WHERE a.v < 2")" \
   "801" "in a join"
ok "$(q "SELECT count(*) FROM j WHERE d @> NULL")" \
   "0" "null value"

# ── a parameter, prepared once ───────────────────────────────────────────────
ok "$(s <<'SQL'
PREPARE p(jsonb) AS SELECT count(*) FROM j WHERE d @> $1;
EXECUTE p('{"a": 2}');
EXECUTE p('{"a": 3, "b": "x0"}');
SQL
)" "400 134" "a prepared statement's parameter read at each execution"

# ── EXPLAIN: the read Postgres shows ─────────────────────────────────────────
ok "$(plan "SELECT id FROM j WHERE d @> '{\"n\": 17}'")" \
   "Bitmap Heap Scan on j Recheck Cond: (d @> '{\"n\": 17}'::jsonb) -> Bitmap Index Scan on j_d Index Cond: (d @> '{\"n\": 17}'::jsonb)" \
   "EXPLAIN: a Bitmap Heap Scan over the GIN index, rechecked"
ok "$(plan "SELECT id FROM j WHERE d @> '{\"a\": 1}' AND d @> '{\"b\": \"x2\"}'")" \
   "Bitmap Heap Scan on j Recheck Cond: ((d @> '{\"a\": 1}'::jsonb) AND (d @> '{\"b\": \"x2\"}'::jsonb)) -> Bitmap Index Scan on j_d Index Cond: ((d @> '{\"a\": 1}'::jsonb) AND (d @> '{\"b\": \"x2\"}'::jsonb))" \
   "EXPLAIN: two conditions on one index in one Bitmap Index Scan"
ok "$(plan "SELECT id FROM j WHERE tags && '{t9}' AND id > 5")" \
   "Bitmap Heap Scan on j Recheck Cond: (tags && '{t9}'::text[]) Filter: (id > 5) -> Bitmap Index Scan on j_tags Index Cond: (tags && '{t9}'::text[])" \
   "EXPLAIN: a condition the index does not serve is a Filter"

# ── BitmapOr, BitmapAnd, an index over an expression ─────────────────────────
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"a\": 1}' OR d @> '{\"a\": 2}'")" "801|802203" "an OR of two conditions on one index"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE d @> '{\"a\": 1}' OR tags @> '{t3}'")" "934|936264" "an OR over two indexes"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE (d @> '{\"a\": 1}' AND d @> '{\"b\": \"x1\"}') OR nums @> '{4}'")" "662|664259" \
   "an OR whose arm is an AND on one index"
ok "$(plan "SELECT id FROM j WHERE d @> '{\"a\": 1}' OR tags @> '{t3}'")" \
   "Bitmap Heap Scan on j Recheck Cond: ((d @> '{\"a\": 1}'::jsonb) OR (tags @> '{t3}'::text[])) -> BitmapOr -> Bitmap Index Scan on j_d Index Cond: (d @> '{\"a\": 1}'::jsonb) -> Bitmap Index Scan on j_tags Index Cond: (tags @> '{t3}'::text[])" \
   "EXPLAIN: a BitmapOr over two indexes"
ok "$(plan "SELECT id FROM j WHERE (d @> '{\"a\": 1}' AND d @> '{\"b\": \"x1\"}') OR nums @> '{4}'")" \
   "Bitmap Heap Scan on j Recheck Cond: (((d @> '{\"a\": 1}'::jsonb) AND (d @> '{\"b\": \"x1\"}'::jsonb)) OR (nums @> '{4}'::integer[])) -> BitmapOr -> Bitmap Index Scan on j_d Index Cond: ((d @> '{\"a\": 1}'::jsonb) AND (d @> '{\"b\": \"x1\"}'::jsonb)) -> Bitmap Index Scan on j_nums Index Cond: (nums @> '{4}'::integer[])" \
   "EXPLAIN: a BitmapOr whose arm is two conditions of one index"
ok "$(plan "SELECT id FROM j WHERE d @> '{\"a\": 1}' AND tags @> '{t1}'")" \
   "Bitmap Heap Scan on j Recheck Cond: (tags @> '{t1}'::text[]) Filter: (d @> '{\"a\": 1}'::jsonb) -> Bitmap Index Scan on j_tags Index Cond: (tags @> '{t1}'::text[])" \
   "EXPLAIN: a second index that would spare few rows is a Filter"
s >/dev/null <<'SQL'
CREATE TABLE gb (id int PRIMARY KEY, d jsonb, tags text[]);
INSERT INTO gb SELECT i, jsonb_build_object('tag', 't' || (i % 100), 'cat', i % 10, 'k', jsonb_build_array('x' || (i % 3))), ARRAY['a' || (i % 50), 'b' || (i % 7)] FROM generate_series(1, 20000) i;
CREATE INDEX gb_d ON gb USING gin (d);
CREATE INDEX gb_t ON gb USING gin (tags);
CREATE INDEX gb_k ON gb USING gin ((d -> 'k'));
ANALYZE gb;
SQL
ok "$(q "SELECT count(*), sum(id) FROM gb WHERE tags @> '{a7}' AND d @> '{\"tag\": \"t7\"}'")" "200|1991400" "a BitmapAnd of two indexes"
ok "$(q "SELECT count(*), sum(id) FROM gb WHERE d @> '{\"cat\": 4}' AND tags @> '{a7}'")" "0|" "a BitmapAnd that finds no row"
ok "$(q "SELECT count(*), sum(id) FROM gb WHERE d @> '{\"tag\": \"t42\"}' AND tags @> '{b3}'")" "28|279776" "a BitmapAnd of a small and a large arm"
ok "$(plan "SELECT id FROM gb WHERE tags @> '{a7}' AND d @> '{\"tag\": \"t7\"}'")" \
   "Bitmap Heap Scan on gb Recheck Cond: ((tags @> '{a7}'::text[]) AND (d @> '{\"tag\": \"t7\"}'::jsonb)) -> BitmapAnd -> Bitmap Index Scan on gb_t Index Cond: (tags @> '{a7}'::text[]) -> Bitmap Index Scan on gb_d Index Cond: (d @> '{\"tag\": \"t7\"}'::jsonb)" \
   "EXPLAIN: a BitmapAnd, the narrower index first"
ok "$(q "SELECT count(*), sum(id) FROM gb WHERE d -> 'k' @> '[\"x2\"]'")" "6667|66676667" "an index over an expression"
ok "$(q "SELECT count(*), sum(id) FROM gb WHERE d -> 'k' @> '[\"x2\"]' AND d @> '{\"cat\": 4}'")" "667|6672668" \
   "an expression's index and a column's together"
ok "$(q "SELECT count(*), sum(id) FROM gb WHERE d -> 'k' ? 'x1' OR tags @> '{a7}'")" "6933|69325212" "an OR of an expression's index and a column's"
ok "$(plan "SELECT id FROM gb WHERE d -> 'k' @> '[\"x2\"]'")" \
   "Bitmap Heap Scan on gb Recheck Cond: ((d -> 'k'::text) @> '[\"x2\"]'::jsonb) -> Bitmap Index Scan on gb_k Index Cond: ((d -> 'k'::text) @> '[\"x2\"]'::jsonb)" \
   "EXPLAIN: the index over the expression"
ok "$(plan "SELECT id FROM gb WHERE d -> 'k' ? 'x1' OR tags @> '{a7}'")" \
   "Bitmap Heap Scan on gb Recheck Cond: (((d -> 'k'::text) ? 'x1'::text) OR (tags @> '{a7}'::text[])) -> BitmapOr -> Bitmap Index Scan on gb_k Index Cond: ((d -> 'k'::text) ? 'x1'::text) -> Bitmap Index Scan on gb_t Index Cond: (tags @> '{a7}'::text[])" \
   "EXPLAIN: a BitmapOr of the expression's index and a column's"
ok "$(q "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) SELECT id FROM gb WHERE d -> 'k' ? 'x1' OR tags @> '{a7}'" | grep -o 'Bitmap Index Scan on gb_[kt] (actual rows=[0-9.]*' | tr '\n' ' ')" \
   "Bitmap Index Scan on gb_k (actual rows=6667.00 Bitmap Index Scan on gb_t (actual rows=400.00 " "EXPLAIN ANALYZE: each arm's rows"
q "CREATE INDEX gb_p ON gb USING gin (d jsonb_path_ops)" >/dev/null
ok "$(plan "SELECT id FROM gb WHERE d @> '{\"tag\": \"t7\"}'")" \
   "Bitmap Heap Scan on gb Recheck Cond: (d @> '{\"tag\": \"t7\"}'::jsonb) -> Bitmap Index Scan on gb_p Index Cond: (d @> '{\"tag\": \"t7\"}'::jsonb)" \
   "EXPLAIN: of two indexes over one column, one condition is read once, through jsonb_path_ops"
ok "$(q "SELECT count(*), sum(id) FROM gb WHERE d @> '{\"tag\": \"t7\"}'")" "200|1991400" "the condition through jsonb_path_ops"
q "DROP INDEX gb_p" >/dev/null

# ── changes: an update, a key change, a delete, a rollback ───────────────────
s >/dev/null <<'SQL'
UPDATE j SET d = '{"zz": [1, "q"]}', tags = '{tq}' WHERE id = 5;
UPDATE j SET id = 9005 WHERE id = 6;
DELETE FROM j WHERE id = 7;
BEGIN;
UPDATE j SET d = '{"rolled": 1}', tags = '{tr}' WHERE id = 8;
ROLLBACK;
SQL
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE d ? 'zz'")" "5" "an updated row found by its new key"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE d @> '{\"zz\": [\"q\"]}' AND tags @> '{tq}'")" "5" "an updated row's new items, both indexes"
ok "$(q "SELECT count(*) FROM j WHERE d @> '{\"n\": 5}'")" "0" "an updated row not found by its old items"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE d @> '{\"n\": 6}'")" "9005" "a row whose primary key changed found under the new one"
ok "$(q "SELECT count(*) FROM j WHERE d @> '{\"n\": 7}' OR d @> '{\"rolled\": 1}' OR tags @> '{tr}'")" "0" "a deleted row and a rolled back change gone"
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE d @> '{\"n\": 8}' AND tags @> '{t0,t2}'")" "8" "a rolled back row keeps its old items"

# ── an expression part and a partial index are kept, not read ────────────────
s >/dev/null <<'SQL'
CREATE INDEX j_arr ON j USING gin ((d -> 'arr'));
CREATE INDEX j_part ON j USING gin (tags) WHERE id > 3000;
UPDATE j SET d = d || '{"arr": ["new"]}' WHERE id = 9;
SQL
ok "$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM j WHERE d -> 'arr' @> '[\"new\"]'")" "9" "an expression index's column read through the table"

# ── the catalog ──────────────────────────────────────────────────────────────
ok "$(q "SELECT pg_get_indexdef('j_e'::regclass)")" "CREATE INDEX j_e ON public.j USING gin (e jsonb_path_ops)" "pg_get_indexdef names a class that is not the default"
ok "$(q "SELECT pg_get_indexdef('j_d'::regclass)")" "CREATE INDEX j_d ON public.j USING gin (d)" "pg_get_indexdef leaves the default class out"
ok "$(q "SELECT a.amname FROM pg_class c JOIN pg_am a ON a.oid = c.relam WHERE c.relname = 'j_tags'")" "gin" "pg_class.relam is gin's"
ok "$(q "SELECT o.opcname FROM pg_index i JOIN pg_opclass o ON o.oid = i.indclass[0] WHERE i.indexrelid IN ('j_d'::regclass, 'j_e'::regclass, 'j_nums'::regclass) ORDER BY 1")" \
   "array_ops jsonb_ops jsonb_path_ops" "pg_index.indclass names the GIN classes"
ok "$(q "SELECT count(*) FROM pg_opclass c JOIN pg_am a ON a.oid = c.opcmethod WHERE a.amname = 'gin' AND c.opcname IN ('array_ops', 'jsonb_ops', 'jsonb_path_ops')")" "3" "pg_opclass lists the GIN classes"

# ── jsonpath through both classes, as Postgres 18.7 answers (each row checked again after the index) ────────
while IFS= read -r line; do
    cond="${line%% ## *}"; rest="${line#* ## }"; name="${rest%% ## *}"; want="${rest##* ## }"
    ok "$(q "SELECT count(*), coalesce(sum(id), 0) FROM j WHERE $cond" </dev/null)" "$want" "$name"
done <<'JP'
d @? '$.a ? (@ == 1)' ## jsonb_ops @? a filter on a key's value ## 402|414410
e @? '$.a ? (@ == 1)' ## jsonb_path_ops @? a filter on a key's value ## 402|414410
d @@ '$.a == 1' ## jsonb_ops @@ equality ## 402|414410
e @@ '$.a == 1' ## jsonb_path_ops @@ equality ## 402|414410
d @@ '$.a == 1.0' ## jsonb_ops @@ 1.0 finds 1 ## 402|414410
e @@ '$.b == "x1"' ## jsonb_path_ops @@ a string ## 666|666993
d @@ '$.b == "x1"' ## jsonb_ops @@ a string, lax: key or value ## 666|666993
d @@ 'strict $.b == "x1"' ## jsonb_ops @@ a string, strict: a value ## 666|666993
d @@ '$.arr[*] == "k1"' ## jsonb_ops @@ a string element of an array ## 997|999979
e @@ '$.arr[*] == "k1"' ## jsonb_path_ops @@ a string element of an array ## 999|999993
d @@ 'strict $.arr[*] == "k1"' ## jsonb_ops @@ strict string element: a key ## 0|0
d @? '$.arr[*] ? (@ == 2)' ## jsonb_ops @? a number element ## 500|508999
e @? '$.arr ? (@ == 2)' ## jsonb_path_ops @? lax unwraps the array ## 500|508999
d @@ '$.n == null' ## jsonb_ops @@ null ## 284|285278
e @@ '$.n == null' ## jsonb_path_ops @@ null ## 284|285278
e @@ '$.late == true' ## jsonb_path_ops @@ true ## 10|40055
d @@ '$.a == 1 && $.b == "x1"' ## jsonb_ops @@ AND ## 134|133799
e @@ '$.a == 1 && $.b == "x1"' ## jsonb_path_ops @@ AND ## 134|133799
e @@ '$.a == 1 || $.a == 2' ## jsonb_path_ops @@ OR ## 801|814203
d @@ '$.a == 1 || $.late == true' ## jsonb_ops @@ OR ## 412|454465
e @@ '($.a == 1 && $.b == "x1") || $.late == true' ## jsonb_path_ops @@ an OR over an AND ## 144|173854
d @@ '($.a == 1 && $.b == "x2") || ($.a == 7 && $.late == true)' ## jsonb_ops @@ an OR over ANDs ## 143|173188
e @@ '!($.a == 1)' ## jsonb_path_ops @@ NOT reads every row ## 1613|1653662
e @@ '$.a == 1 && !($.b == "x1")' ## jsonb_path_ops @@ AND with a NOT ## 268|280611
d @@ '$.a > 3' ## jsonb_ops @@ a comparison reads every row ## 410|440655
e @? '$.a ? (@ > 3 && @ < 5)' ## jsonb_path_ops @? a range reads every row ## 400|400600
d @? '$ ? (@.a == 1 && @.b == "x1")' ## jsonb_ops @? filter on @ with AND ## 134|133799
e @? '$ ? (@.a == 1 && @.b == "x1")' ## jsonb_path_ops @? filter on @ with AND ## 134|133799
d @? '$.a.a ? (@ == 1)' ## jsonb_ops @? nested keys ## 1|3007
e @@ '$.a.a == 1' ## jsonb_path_ops @@ nested keys ## 1|3007
d @@ '$[*].a == 1' ## jsonb_ops @@ an array's objects ## 402|414410
e @@ '$[*].a == 1' ## jsonb_path_ops @@ an array's objects ## 402|414410
d @@ '$ == "scal"' ## jsonb_ops @@ a root scalar ## 2|6003
e @@ '$ == "scal"' ## jsonb_path_ops @@ a root scalar ## 2|6003
d @? '$.** ? (@ == 1)' ## jsonb_ops @? .** any level ## 803|820810
e @? '$.** ? (@ == 1)' ## jsonb_path_ops @? .** reads every row ## 804|820819
d @? '$.* ? (@ == "x1")' ## jsonb_ops @? .* any key ## 666|666993
d @? '$.late' ## jsonb_ops @? a bare path reads every row ## 10|40055
e @? '$.late' ## jsonb_path_ops @? a bare path reads every row ## 10|40055
d @@ 'exists($.late)' ## jsonb_ops @@ exists ## 10|40055
d @? '$.a ? (@ == 1) ? (@ == 2)' ## jsonb_ops @? two filters that never meet ## 0|0
e @@ '1 == $.a' ## jsonb_path_ops @@ the scalar on the left ## 402|414410
d @@ '$.a == $.a' ## jsonb_ops @@ no scalar side ## 2010|2056053
JP
# The index serves what Postgres' extract_jsp_query draws; a path it draws nothing from is a scan, as Postgres plans it.
jp_plan() { plan "SELECT id FROM j WHERE $1" </dev/null | grep -oE 'Bitmap Index Scan on j_[a-z]+|Seq Scan on j' | paste -sd' ' -; }
ok "$(jp_plan "e @@ '\$.a == 1'")" "Bitmap Index Scan on j_e" "plan: jsonb_path_ops @@"
ok "$(jp_plan "d @? '\$ ? (@.a == 1 && @.b == \"x1\")'")" "Bitmap Index Scan on j_d" "plan: jsonb_ops @? with a filter"
ok "$(jp_plan "e @@ '(\$.a == 1 && \$.b == \"x1\") || \$.late == true'")" "Bitmap Index Scan on j_e" "plan: an OR over an AND"
ok "$(jp_plan "d @? '\$.** ? (@ == 1)'")" "Bitmap Index Scan on j_d" "plan: jsonb_ops .**"
ok "$(jp_plan "e @@ '!(\$.a == 1)'")" "Seq Scan on j" "plan: NOT draws nothing"
ok "$(jp_plan "e @? '\$.late'")" "Seq Scan on j" "plan: jsonb_path_ops draws nothing for a bare path"
ok "$(jp_plan "d @@ '\$.a > 3'")" "Seq Scan on j" "plan: a comparison draws nothing"
# A parameter's path is drawn when the scan opens: one that draws nothing reads every row, and answers as Postgres.
ok "$(s <<'SQL'
PREPARE jp(jsonpath) AS SELECT count(*), coalesce(sum(id), 0) FROM j WHERE e @@ $1;
EXECUTE jp('$.a == 1 && $.b == "x1"');
EXECUTE jp('!($.a == 1)');
EXECUTE jp('$.late == true || $.a == 9');
SQL
)" "134|133799 1613|1653662 10|40055" "jsonb_path_ops @@ a parameter's path"

# ── refusals ─────────────────────────────────────────────────────────────────
ok "$(err "CREATE INDEX ON j USING gin (id)")" \
   "ERROR: data type integer has no default operator class for access method \"gin\" HINT: You must specify an operator class for the index or define a default operator class for the data type." \
   "a type GIN has no class for"
ok "$(err "CREATE INDEX ON j USING gin (d array_ops)")" "ERROR: operator class \"array_ops\" does not accept data type jsonb" "a class of arrays on jsonb"
ok "$(err "CREATE INDEX ON j USING gin (tags jsonb_path_ops)")" "ERROR: operator class \"jsonb_path_ops\" does not accept data type text[]" "a class of jsonb on an array"
ok "$(err "CREATE INDEX ON j USING gin (d foo_ops)")" "ERROR: operator class \"foo_ops\" does not exist for access method \"gin\"" "a class that does not exist"
ok "$(err "CREATE UNIQUE INDEX ON j USING gin (d)")" "ERROR: access method \"gin\" does not support unique indexes" "UNIQUE"
ok "$(err "CREATE INDEX ON j USING gin (d DESC)")" "ERROR: access method \"gin\" does not support ASC/DESC options" "DESC"
ok "$(err "CREATE INDEX ON j USING gin (d NULLS FIRST)")" "ERROR: access method \"gin\" does not support NULLS FIRST/LAST options" "NULLS FIRST"
ok "$(err "CREATE INDEX ON j USING gin (d) INCLUDE (id)")" "ERROR: access method \"gin\" does not support included columns" "INCLUDE"
ok "$(err "CREATE INDEX ON j USING gin (d) WITH (fillfactor = 50)")" "ERROR: unrecognized parameter \"fillfactor\"" "a btree option"
ok "$(err "CREATE INDEX ON j USING gin (d) WITH (gin_pending_list_limit = 10)")" \
   "ERROR: value 10 out of bounds for option \"gin_pending_list_limit\" DETAIL: Valid values are between \"64\" and \"2147483647\"." \
   "gin_pending_list_limit below its bound"
ok "$(err "CREATE INDEX ON j USING gin (d) WITH (fastupdate = maybe)")" "ERROR: invalid value for boolean option \"fastupdate\": maybe" "fastupdate not a boolean"

# ── a partial index: read where the query's WHERE holds its WHERE, rechecked with it, never otherwise ──────────────
s >/dev/null <<'SQL'
CREATE TABLE jp (id int, tags text[], live bool);
INSERT INTO jp SELECT g, ARRAY['a' || (g % 5)], g % 3 = 0 FROM generate_series(1, 900) g;
CREATE INDEX jp_live ON jp USING gin (tags) WHERE live AND id > 10;
INSERT INTO jp SELECT g, ARRAY['a' || (g % 5)], g % 3 = 0 FROM generate_series(901, 1200) g;
UPDATE jp SET live = NOT live WHERE id % 50 = 0;
SQL
ok "$(plan "SELECT id FROM jp WHERE tags @> '{a1}' AND id > 10 AND live")" \
   "Bitmap Heap Scan on jp Recheck Cond: ((tags @> '{a1}'::text[]) AND live AND (id > 10)) -> Bitmap Index Scan on jp_live Index Cond: (tags @> '{a1}'::text[])" \
   "a partial index read where the query holds its predicate, which joins the Recheck Cond"
ok "$(plan "SELECT id FROM jp WHERE tags @> '{a1}' AND live")" "Seq Scan on jp Filter: ((tags @> '{a1}'::text[]) AND live)" \
   "and not where the query holds only part of it"
ok "$(q "SELECT count(*), sum(id) FROM jp WHERE tags @> '{a1}' AND id > 10 AND live")" \
   "$(q "SELECT count(*), sum(id) FROM jp WHERE array_position(tags, 'a1') IS NOT NULL AND id > 10 AND live")" \
   "the partial index finds what a scan finds after inserts and updates"

# ── the index after a restart of the runtime ─────────────────────────────────
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || echo "  FAIL: the runtime does not answer after its restart"
ok "$(q "SELECT count(*), sum(id) FROM j WHERE tags @> '{t1,t3}'")" "332|333328" "the index read after a restart"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
