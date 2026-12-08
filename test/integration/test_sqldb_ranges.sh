#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# Range and multirange types (plan sqlext_P58 6.1): text input and output with the discrete types' canonical [) form,
# the constructors, lower/upper and their kin, the operators over ranges, multiranges and elements, ordering, a btree
# index and a primary key over a range, range_agg, and the catalog rows. Every expected answer is what Postgres 19.0
# gave to the same psql -XAtq (~/socketley-perf/sqlext/pg19cases.sh).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a discrete range kept as written ([1,5] where Postgres says [1,6)), an infinite bound kept inclusive
#   * a malformed literal accepted, or refused with other words than range_in's
#   * an operator answering on the bounds' values alone, missing the inclusive/exclusive rules at an equal value
#   * ORDER BY, DISTINCT, GROUP BY or a btree key ordering the stored bytes rather than range_cmp
#   * a multirange kept unsorted or unmerged, or a multirange operator reading only its first range
#   * range_agg or range_intersect_agg losing ranges across rows, or answering for no rows
#   * pg_type, pg_range or format_type without the types, or arrays of ranges written without quotes
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate test_sqldb_ranges
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2400))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: test_sqldb_ranges ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
s() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ $//'; }

ok "$(s <<'SQL'
SELECT '[1,5]'::int4range, '(1,5)'::int4range, '[1,1)'::int4range, 'empty'::int4range, ' EMPTY '::int4range, '(,5]'::int4range, '[3,)'::int8range, '[1.5,2.50]'::numrange, '["2024-01-01 10:00","2024-01-01 12:00")'::tsrange, '[2024-01-01,2024-01-05]'::daterange, '(,)'::int4range, '[-infinity,infinity]'::daterange;
SQL
)" \
   '[1,6)|[2,5)|empty|empty|empty|(,6)|[3,)|[1.5,2.50]|["2024-01-01 10:00:00","2024-01-01 12:00:00")|[2024-01-01,2024-01-06)|(,)|[-infinity,infinity]' \
   'text input, canonical forms of the discrete types, quoting of bounds with blanks'

ok "$(s <<'SQL'
SELECT '[5,1]'::int4range;
SELECT '[1,2'::int4range;
SELECT '1,2]'::int4range;
SELECT '[1,2,3]'::int4range;
SELECT '[1,2] x'::int4range;
SELECT 'emptyx'::int4range;
SELECT '[1]'::int4range;
SELECT '[2147483647,2147483647]'::int4range;
SQL
)" \
   'ERROR:  range lower bound must be less than or equal to range upper bound LINE 1: SELECT '\''[5,1]'\''::int4range;                ^ ERROR:  malformed range literal: "[1,2" LINE 1: SELECT '\''[1,2'\''::int4range;                ^ DETAIL:  Unexpected end of input. ERROR:  malformed range literal: "1,2]" LINE 1: SELECT '\''1,2]'\''::int4range;                ^ DETAIL:  Missing left parenthesis or bracket. ERROR:  malformed range literal: "[1,2,3]" LINE 1: SELECT '\''[1,2,3]'\''::int4range;                ^ DETAIL:  Too many commas. ERROR:  malformed range literal: "[1,2] x" LINE 1: SELECT '\''[1,2] x'\''::int4range;                ^ DETAIL:  Junk after right parenthesis or bracket. ERROR:  malformed range literal: "emptyx" LINE 1: SELECT '\''emptyx'\''::int4range;                ^ DETAIL:  Junk after "empty" key word. ERROR:  malformed range literal: "[1]" LINE 1: SELECT '\''[1]'\''::int4range;                ^ DETAIL:  Missing comma after lower bound. ERROR:  integer out of range LINE 1: SELECT '\''[2147483647,2147483647]'\''::int4range;                ^' \
   'malformed range literals, each refused as Postgres words it'

ok "$(s <<'SQL'
SELECT int4range(1,5), int4range(1,5,'[]'), int4range(NULL,5), int4range(1,NULL,'[]'), numrange(1.0, 2.0, '()'), daterange('2024-01-01','2024-01-10','(]'), int8range(5,5);
SELECT int4range(5,1);
SELECT int4range(1,2,'x]');
SELECT int4range(1,2,NULL);
SQL
)" \
   '[1,5)|[1,6)|(,5)|[1,)|(1.0,2.0)|[2024-01-02,2024-01-11)|empty ERROR:  range lower bound must be less than or equal to range upper bound ERROR:  invalid range bound flags HINT:  Valid values are "[]", "[)", "(]", and "()". ERROR:  range constructor flags argument must not be null' \
   'constructors with two and three arguments, NULL bounds infinite, bad flags refused'

ok "$(s <<'SQL'
SELECT lower(int4range(1,5)), upper(int4range(1,5)), lower('empty'::int4range) IS NULL, upper('(1,)'::int4range) IS NULL, isempty('empty'::int4range), isempty(int4range(1,2)), lower_inc('[1,2)'::numrange), upper_inc('[1,2]'::numrange), lower_inf('(,2)'::numrange), upper_inf('(,2)'::numrange), lower_inc('empty'::int4range);
SQL
)" \
   '1|5|t|t|t|f|t|t|t|f|f' \
   'lower, upper and the bound predicates, NULL for an empty or infinite bound'

ok "$(s <<'SQL'
SELECT int4range(1,10) @> 5, int4range(1,10) @> 10, 5 <@ int4range(1,10), int4range(1,10) @> int4range(2,3), int4range(2,3) <@ int4range(1,10), int4range(1,10) @> 'empty'::int4range, 'empty'::int4range @> int4range(1,2);
SELECT int4range(1,5) && int4range(4,8), int4range(1,5) && int4range(5,8), int4range(1,5) << int4range(5,8), int4range(5,8) >> int4range(1,5), int4range(1,5) &< int4range(2,8), int4range(3,8) &> int4range(2,5), int4range(1,5) -|- int4range(5,8), numrange(1,5) -|- numrange(5,8,'()'), numrange(1,5,'[]') -|- numrange(5,8,'()');
SQL
)" \
   't|f|t|t|t|t|f t|f|t|t|t|t|t|f|t' \
   'containment, overlap, position and adjacency'

ok "$(s <<'SQL'
SELECT int4range(1,5) + int4range(3,8), int4range(1,5) + int4range(5,8), int4range(1,5) * int4range(3,8), int4range(1,5) * int4range(6,8), int4range(1,10) - int4range(5,12), int4range(1,10) - int4range(0,3), int4range(1,10) - int4range(1,10), range_merge(int4range(1,3), int4range(7,9));
SELECT int4range(1,3) + int4range(5,7);
SELECT int4range(1,10) - int4range(3,5);
SQL
)" \
   '[1,8)|[1,8)|[3,5)|empty|[1,5)|[3,10)|empty|[1,9) ERROR:  result of range union would not be contiguous ERROR:  result of range difference would not be contiguous' \
   'union, intersection and difference, and the two refusals'

ok "$(s <<'SQL'
SELECT int4range(1,5) = '[1,4]'::int4range, int4range(1,5) < int4range(1,6), 'empty'::int4range < int4range(1,2), numrange(1,2) < numrange(1,2,'[]'), numrange(1,2,'()') > numrange(1,2,'[)');
CREATE TABLE rr (id int, v int4range);
INSERT INTO rr VALUES (1,'[5,9)'), (2,'empty'), (3,'(,3)'), (4,'[1,4)'), (5,'[1,)'), (6,'[5,9)'), (7, NULL);
SELECT v FROM rr ORDER BY v, id;
SELECT DISTINCT v FROM rr ORDER BY v;
SELECT v, count(*) FROM rr GROUP BY v ORDER BY v;
SQL
)" \
   't|t|t|t|t empty (,3) [1,4) [1,) [5,9) [5,9)  empty (,3) [1,4) [1,) [5,9)  empty|1 (,3)|1 [1,4)|1 [1,)|1 [5,9)|2 |1' \
   'comparisons and ORDER BY as range_cmp orders: empty first, then lower, then upper'

ok "$(s <<'SQL'
CREATE TABLE rk (v int4range PRIMARY KEY, n text);
INSERT INTO rk VALUES ('[1,5)', 'a'), ('[2,5)', 'b'), ('(,3)', 'c');
INSERT INTO rk VALUES ('[1,4]', 'dup');
SELECT n FROM rk WHERE v = int4range(2,5);
SELECT n FROM rk WHERE v > int4range(1,5) ORDER BY v;
CREATE INDEX rr_v ON rr (v);
SELECT id FROM rr WHERE v = '[5,9)' ORDER BY id;
SQL
)" \
   'ERROR:  duplicate key value violates unique constraint "rk_pkey" DETAIL:  Key (v)=([1,5)) already exists. b b 1 6' \
   'a btree index and a primary key over a range'

ok "$(s <<'SQL'
SELECT '{[1,3),[2,5),[7,8)}'::int4multirange, '{}'::int4multirange, '{empty,[1,2]}'::int4multirange, '{ [1,2) , [2,3) }'::int4multirange, '{[1.5,2],(2,3)}'::nummultirange;
SELECT '[1,2)'::int4multirange;
SELECT '{[1,2) [3,4)}'::int4multirange;
SELECT '{[1,2)} x'::int4multirange;
SELECT '{x}'::int4multirange;
SQL
)" \
   '{[1,5),[7,8)}|{}|{[1,3)}|{[1,3)}|{[1.5,3)} ERROR:  malformed multirange literal: "[1,2)" LINE 1: SELECT '\''[1,2)'\''::int4multirange;                ^ DETAIL:  Missing left brace. ERROR:  malformed multirange literal: "{[1,2) [3,4)}" LINE 1: SELECT '\''{[1,2) [3,4)}'\''::int4multirange;                ^ DETAIL:  Expected comma or end of multirange. ERROR:  malformed multirange literal: "{[1,2)} x" LINE 1: SELECT '\''{[1,2)} x'\''::int4multirange;                ^ DETAIL:  Junk after closing right brace. ERROR:  malformed multirange literal: "{x}" LINE 1: SELECT '\''{x}'\''::int4multirange;                ^ DETAIL:  Expected range start.' \
   'multirange input, normalization and output'

ok "$(s <<'SQL'
SELECT int4multirange(), int4multirange(int4range(1,3)), int4multirange(int4range(5,7), int4range(1,3), int4range(2,4)), int4range(1,5)::int4multirange, multirange(numrange(1,2));
SQL
)" \
   '{}|{[1,3)}|{[1,4),[5,7)}|{[1,5)}|{[1,2)}' \
   'multirange constructors, the cast from a range, and multirange()'

ok "$(s <<'SQL'
SELECT '{[1,3),[5,7)}'::int4multirange @> 6, '{[1,3),[5,7)}'::int4multirange @> 4, '{[1,3),[5,7)}'::int4multirange @> int4range(5,6), '{[1,3),[5,7)}'::int4multirange @> '{[1,2),[5,6)}'::int4multirange, int4range(0,10) @> '{[1,3),[5,7)}'::int4multirange, '{[1,3),[5,7)}'::int4multirange && int4range(3,5), '{[1,3),[5,7)}'::int4multirange && '{[2,6)}'::int4multirange;
SELECT '{[1,3),[5,7)}'::int4multirange + '{[3,5)}'::int4multirange, '{[1,3),[5,7)}'::int4multirange * '{[2,6)}'::int4multirange, '{[1,10)}'::int4multirange - '{[3,5),[7,8)}'::int4multirange, range_merge('{[1,3),[5,7)}'::int4multirange), lower('{[1,3),[5,7)}'::int4multirange), upper('{[1,3),[5,7)}'::int4multirange), isempty('{}'::int4multirange);
SELECT '{[1,3)}'::int4multirange << int4range(4,5), int4range(4,5) >> '{[1,3)}'::int4multirange, '{[1,3)}'::int4multirange -|- int4range(3,5), '{[1,3)}'::int4multirange = '{[1,2),[2,3)}'::int4multirange, '{[1,3)}'::int4multirange < '{[1,3),[4,5)}'::int4multirange;
SELECT r FROM unnest('{[5,7),[1,3)}'::int4multirange) AS r;
SQL
)" \
   't|f|t|t|t|f|t {[1,7)}|{[2,3),[5,6)}|{[1,3),[5,7),[8,10)}|[1,7)|1|7|t t|t|t|t|t [1,3) [5,7)' \
   'multirange operators and functions'

ok "$(s <<'SQL'
SELECT range_agg(v) FROM rr;
SELECT range_agg(v) FROM rr WHERE id > 100;
SELECT range_intersect_agg(v) FROM rr WHERE id IN (1, 5, 6);
SELECT id % 2 AS g, range_agg(v) FROM rr WHERE v IS NOT NULL GROUP BY 1 ORDER BY 1;
SQL
)" \
   '{(,)}  [5,9) 0|{[1,4),[5,9)} 1|{(,)}' \
   'range_agg and range_intersect_agg'

ok "$(s <<'SQL'
SELECT pg_typeof(int4range(1,2)), pg_typeof('{}'::datemultirange), format_type(3910, -1), format_type(4534, -1);
SELECT typname, typtype, typcategory, typarray::regtype FROM pg_type WHERE oid IN (3904, 4451) ORDER BY oid;
SELECT rngtypid::regtype, rngsubtype::regtype, rngmultitypid::regtype FROM pg_range ORDER BY 1::oid;
SQL
)" \
   'int4range|datemultirange|tstzrange|tstzmultirange int4range|r|R|int4range[] int4multirange|m|R|int4multirange[] int4range|integer|int4multirange numrange|numeric|nummultirange tsrange|timestamp without time zone|tsmultirange tstzrange|timestamp with time zone|tstzmultirange daterange|date|datemultirange int8range|bigint|int8multirange' \
   'the types as pg_type, pg_typeof and format_type name them'

ok "$(s <<'SQL'
SELECT ARRAY[int4range(1,2), int4range(3,4)], '{"[1,2)","empty"}'::int4range[];
SQL
)" \
   '{"[1,2)","[3,4)"}|{"[1,2)",empty}' \
   'arrays of ranges'

ok "$(s <<'SQL'
CREATE TYPE floatrange AS RANGE (subtype = float8, subtype_diff = float8mi);
SELECT '[1.5,2.5]'::floatrange, floatrange(1.5, 2.5), floatrange(1, 2, '(]'), '{[1,2),[2,3)}'::floatmultirange, floatmultirange(floatrange(1,2), floatrange(2,3)), floatrange(1,5) @> 2.0::float8, floatrange(1,3) + floatrange(2,6);
CREATE TABLE fr (r floatrange);
INSERT INTO fr VALUES ('[1,2)'), ('(3,4]'), ('empty');
SELECT r FROM fr ORDER BY r DESC;
SELECT typname, typtype FROM pg_type WHERE typname IN ('floatrange', 'floatmultirange', '_floatrange', '_floatmultirange') ORDER BY 1;
SELECT rngtypid::regtype, rngsubtype::regtype, rngmultitypid::regtype FROM pg_range WHERE rngtypid = 'floatrange'::regtype;
SQL
)" \
   '[1.5,2.5]|[1.5,2.5)|(1,2]|{[1,3)}|{[1,3)}|t|[1,6) (3,4] [1,2) empty _floatmultirange|b _floatrange|b floatmultirange|m floatrange|r floatrange|double precision|floatmultirange' \
   'CREATE TYPE AS RANGE over float8 with its subtype_diff, its multirange, constructors and operators'

ok "$(s <<'SQL'
CREATE TYPE r2 AS RANGE (subtype = float8, bogus = x);
CREATE TYPE r2 AS RANGE (collation = "C");
CREATE TYPE r2 AS RANGE (subtype = int4, collation = "C");
CREATE TYPE floatrange AS RANGE (subtype = int4);
CREATE TYPE textrange2 AS RANGE (subtype = text, multirange_type_name = tmr);
SELECT '[a,c)'::textrange2 @> 'b'::text, '{[a,b)}'::tmr;
DROP TYPE floatmultirange;
DROP TYPE floatrange;
DROP TYPE floatrange CASCADE;
SELECT count(*) FROM pg_type WHERE typname LIKE '%floatrange%' OR typname LIKE '%floatmultirange%';
SQL
)" \
   'ERROR:  type attribute "bogus" not recognized ERROR:  type attribute "subtype" is required ERROR:  range collation specified but subtype does not support collation ERROR:  type "floatrange" already exists t|{[a,b)} ERROR:  cannot drop type floatmultirange because type floatrange requires it HINT:  You can drop type floatrange instead. ERROR:  cannot drop type floatrange because other objects depend on it DETAIL:  column r of table fr depends on type floatrange HINT:  Use DROP ... CASCADE to drop the dependent objects too. NOTICE:  drop cascades to column r of table fr 0' \
   'the refusals of CREATE TYPE AS RANGE, and DROP TYPE of a range in use'

ok "$(s <<'SQL'
SELECT int4range(1,10) @> '[2,3)';
SELECT int4range(1,10) && '[2,3)';
SELECT '{[1,3)}'::int4multirange @> '{[1,2)}';
SELECT '[1,3)' <@ int4range(0,5);
SELECT int4range(1,10) @> '5';
SELECT numrange(1,5) @> 3;
SQL
)" \
   't t t t ERROR:  malformed range literal: "5" LINE 1: SELECT int4range(1,10) @> '\''5'\'';                                   ^ DETAIL:  Missing left parenthesis or bracket. ERROR:  operator does not exist: numrange @> integer LINE 1: SELECT numrange(1,5) @> 3;                              ^ DETAIL:  No operator of that name accepts the given argument types. HINT:  You might need to add explicit type casts.' \
   'an operand of no type yet is read as the type of the other side'

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
