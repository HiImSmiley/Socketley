#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# GiST (plan sqlext_P58 6.4): point and box with their operators, gist indexes over ranges, multiranges, points,
# boxes and btree_gist's scalars, KNN ORDER BY <-> LIMIT, EXCLUDE USING gist with 23P01 and DEFERRABLE, operator
# classes in Lua over a type of CREATE TYPE, SERIALIZABLE write skew over GiST reads, writers of EXCLUDE waiting
# for each other, a restart and kill -9 in the middle of inserts that split. Every expected answer of the first
# part is what Postgres 19.0 gave to the same psql -XAtq (~/socketley-perf/sqlext/pg19cases.sh); the Lua class's
# answers are checked against the same query without the index in the same block.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a point or box operator off at an edge, a box kept with its corners unordered, an I/O form unlike box_out
#   * an index read that misses rows a scan of every row finds (a cell cover too small, an empty or infinite range)
#   * KNN out of distance order, NULLs not last, or a box's distance taken to its centre
#   * a KNN query planned anew for every point, its point left in the plan key as written
#   * a KNN cell split unread by a density estimate losing its rows, in a cluster, a sparse field or past an exponent
#   * an EXCLUDE conflict let through, refused with other words, checked per row where DEFERRABLE says the statement
#   * a Lua class's consistent called without its strategy or leaf, a split losing entries, a delete leaving one
#   * a GiST read under SERIALIZABLE that records no predicate, so write skew over it commits on both sides
#   * a writer of EXCLUDE that does not wait for an uncommitted overlapping row, or waits for a far one
#   * a gist tree or a Lua class lost by a restart, or torn by kill -9 inside a split
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_gist
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2404))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: sqldb_gist ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
s() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ $//'; }

ok "$(s <<'SQL'
SELECT '(1,2)'::point, '1,2'::point, ' ( 1.5 , -2.25 ) '::point, '(1e3,0.1)'::point, '(NaN,inf)'::point, '(-Infinity,1)'::point, '(0.1,0.30000000000000004)'::point;
SQL
)" \
   '(1,2)|(1,2)|(1.5,-2.25)|(1000,0.1)|(NaN,Infinity)|(-Infinity,1)|(0.1,0.30000000000000004)' \
   'point input in its forms, output with shortest digits, special values'

ok "$(s <<'SQL'
SELECT '(1,2'::point;
SELECT '1'::point;
SELECT '(1,2) x'::point;
SELECT '(a,2)'::point;
SELECT '(1;2)'::point;
SELECT '(1e400,2)'::point;
SELECT ''::point;
SQL
)" \
   'ERROR:  invalid input syntax for type point: "(1,2" LINE 1: SELECT '\''(1,2'\''::point;                ^ ERROR:  invalid input syntax for type point: "1" LINE 1: SELECT '\''1'\''::point;                ^ ERROR:  invalid input syntax for type point: "(1,2) x" LINE 1: SELECT '\''(1,2) x'\''::point;                ^ ERROR:  invalid input syntax for type point: "(a,2)" LINE 1: SELECT '\''(a,2)'\''::point;                ^ ERROR:  invalid input syntax for type point: "(1;2)" LINE 1: SELECT '\''(1;2)'\''::point;                ^ ERROR:  "1e400" is out of range for type double precision LINE 1: SELECT '\''(1e400,2)'\''::point;                ^ ERROR:  invalid input syntax for type point: "" LINE 1: SELECT '\'''\''::point;                ^' \
   'malformed points refused as point_in words it'

ok "$(s <<'SQL'
SELECT '(1,2),(3,4)'::box, '((3,4),(1,2))'::box, '1,2,3,4'::box, '(1,2,3,4)'::box, '(5,1),(2,8)'::box, ' ( ( 0 , 0 ) , ( 1 , 1 ) ) '::box;
SQL
)" \
   '(3,4),(1,2)|(3,4),(1,2)|(3,4),(1,2)|(3,4),(1,2)|(5,8),(2,1)|(1,1),(0,0)' \
   'box input in its forms, corners normalized to high then low'

ok "$(s <<'SQL'
SELECT '(1,2),(3,4'::box;
SELECT '(1,2)'::box;
SELECT '[(1,2),(3,4)]'::box;
SELECT '(1,2),(3,4),(5,6)'::box;
SELECT '((1,2),(3,4)'::box;
SQL
)" \
   'ERROR:  invalid input syntax for type box: "(1,2),(3,4" LINE 1: SELECT '\''(1,2),(3,4'\''::box;                ^ ERROR:  invalid input syntax for type box: "(1,2)" LINE 1: SELECT '\''(1,2)'\''::box;                ^ ERROR:  invalid input syntax for type box: "[(1,2),(3,4)]" LINE 1: SELECT '\''[(1,2),(3,4)]'\''::box;                ^ ERROR:  invalid input syntax for type box: "(1,2),(3,4),(5,6)" LINE 1: SELECT '\''(1,2),(3,4),(5,6)'\''::box;                ^ ERROR:  invalid input syntax for type box: "((1,2),(3,4)" LINE 1: SELECT '\''((1,2),(3,4)'\''::box;                ^' \
   'malformed boxes refused as box_in words it'

ok "$(s <<'SQL'
SELECT point(1,2), point(1.5::float4, 2), box(point(3,4), point(1,2)), box(point(1,1)), point(box '(0,0),(2,4)'), box '(0,0),(2,4)'::point, point '(1,2)'::box;
SELECT point(NULL, 1) IS NULL, box(point(1,2), NULL) IS NULL;
SQL
)" \
   '(1,2)|(1.5,2)|(3,4),(1,2)|(1,1),(1,1)|(1,2)|(1,2)|(1,2),(1,2) t|t' \
   'constructors and the casts between point and box'

ok "$(s <<'SQL'
SELECT point(1,2) + point(3,4), point(1,2) - point(3,4), point(1,2) * point(3,4), point(1,2) / point(3,4), point(10,0) / point(0,1);
SELECT point(1,2) / point(0,0);
SQL
)" \
   '(4,6)|(-2,-2)|(-5,10)|(0.44,0.08)|(0,-10) ERROR:  division by zero' \
   'point arithmetic, multiplication and division as complex numbers'

ok "$(s <<'SQL'
SELECT point(0,0) <-> point(3,4), point(1,1) <-> point(1,1), point(0,0) << point(1,0), point(1,0) >> point(0,0), point(0,0) <<| point(0,1), point(0,1) |>> point(0,0), point(0,0) <^ point(0,1), point(0,1) >^ point(0,0);
SELECT point(0,0) ~= point(0.0000001,0), point(0,0) ~= point(0.001,0), point(0,0) << point(0.0000001,0), point(1,5) ?| point(1,7), point(1,5) ?- point(3,5), point(1,5) ?| point(2,5);
SQL
)" \
   '5|0|t|t|t|t|t|t t|f|f|t|t|f' \
   'point distance and positions, fuzzy by 1e-6'

ok "$(s <<'SQL'
SELECT point(1,1) <@ box '(0,0),(2,2)', point(3,1) <@ box '(0,0),(2,2)', box '(0,0),(2,2)' @> point(2,2), point(5,5) <-> box '(0,0),(2,2)', box '(0,0),(2,2)' <-> point(5,5), point(1,1) <-> box '(0,0),(2,2)', point(1,5) <-> box '(0,0),(2,2)';
SQL
)" \
   't|f|t|4.242640687119285|4.242640687119285|0|3' \
   'point in box, box contains point, distances between points and boxes'

ok "$(s <<'SQL'
SELECT box '(0,0),(2,2)' && box '(1,1),(3,3)', box '(0,0),(2,2)' && box '(2,2),(3,3)', box '(0,0),(2,2)' && box '(2.1,0),(3,3)', box '(0,0),(4,4)' @> box '(1,1),(2,2)', box '(1,1),(2,2)' <@ box '(0,0),(4,4)', box '(0,0),(4,4)' @> box '(1,1),(5,2)';
SELECT box '(0,0),(1,1)' << box '(2,0),(3,1)', box '(0,0),(2,1)' << box '(2,0),(3,1)', box '(2,0),(3,1)' >> box '(0,0),(1,1)', box '(0,0),(2,1)' &< box '(1,0),(3,1)', box '(1,0),(3,1)' &> box '(0,0),(2,1)', box '(0,0),(1,1)' <<| box '(0,2),(1,3)', box '(0,2),(1,3)' |>> box '(0,0),(1,1)', box '(0,0),(1,2)' &<| box '(0,0),(1,3)', box '(0,1),(1,3)' |&> box '(0,0),(1,3)', box '(0,0),(1,1)' <^ box '(0,1),(1,2)', box '(0,1),(1,2)' >^ box '(0,0),(1,1)';
SQL
)" \
   't|t|f|t|t|f t|f|t|t|t|t|t|t|t|t|t' \
   'box relations: overlap, containment, left, right, below, above and their over- forms'

ok "$(s <<'SQL'
SELECT box '(0,0),(1,1)' ~= box '(1,1),(0,0)', box '(0,0),(1,1)' ~= box '(0,0),(1,2)', box '(0,0),(2,2)' = box '(5,5),(9,6)', box '(0,0),(1,1)' < box '(0,0),(2,2)', box '(0,0),(3,3)' > box '(0,0),(2,2)', box '(0,0),(2,2)' <= box '(0,0),(4,1)', box '(0,0),(2,2)' >= box '(0,0),(4,1)';
SQL
)" \
   't|f|t|t|t|t|t' \
   'box sameness and the comparisons by area'

ok "$(s <<'SQL'
SELECT area(box '(0,0),(2,3)'), center(box '(0,0),(2,3)'), @@ box '(0,0),(2,3)', width(box '(0,0),(2,3)'), height(box '(0,0),(2,3)'), box '(0,0),(2,2)' # box '(1,1),(3,3)', box '(0,0),(1,1)' # box '(2,2),(3,3)' IS NULL, bound_box(box '(0,0),(1,1)', box '(2,2),(3,3)'), box '(0,0),(2,2)' <-> box '(4,4),(6,6)';
SQL
)" \
   '6|(1,1.5)|(1,1.5)|2|3|(2,2),(1,1)|t|(3,3),(0,0)|5.656854249492381' \
   'box functions: area, center, width, height, intersection, bounding box, distance between centers'

ok "$(s <<'SQL'
SELECT box '(0,0),(1,1)' + point(2,3), box '(0,0),(1,1)' - point(2,3), box '(1,1),(2,2)' * point(2,0), box '(1,1),(2,2)' / point(2,0), box '(1,1),(2,2)' * point(0,1);
SQL
)" \
   '(3,4),(2,3)|(-1,-2),(-2,-3)|(4,4),(2,2)|(1,1),(0.5,0.5)|(-1,2),(-2,1)' \
   'box translated, scaled and rotated by a point'

ok "$(s <<'SQL'
CREATE TABLE gq (id int, p point, b box);
INSERT INTO gq VALUES (1, '(1,2)', '(0,0),(1,1)'), (2, '(3,4)', '(2,2),(5,5)'), (3, NULL, NULL);
SELECT id, p, b FROM gq ORDER BY id;
SELECT p FROM gq ORDER BY p;
SELECT DISTINCT p FROM gq;
SELECT b FROM gq ORDER BY b;
SELECT p = p FROM gq;
SELECT count(*) FROM gq GROUP BY b;
SQL
)" \
   '1|(1,2)|(1,1),(0,0) 2|(3,4)|(5,5),(2,2) 3|| ERROR:  could not identify an ordering operator for type point LINE 1: SELECT p FROM gq ORDER BY p;                                   ^ HINT:  Use an explicit ordering operator or modify the query. ERROR:  could not identify an equality operator for type point LINE 1: SELECT DISTINCT p FROM gq;                         ^ ERROR:  could not identify an ordering operator for type box LINE 1: SELECT b FROM gq ORDER BY b;                                   ^ HINT:  Use an explicit ordering operator or modify the query. ERROR:  operator does not exist: point = point LINE 1: SELECT p = p FROM gq;                  ^ DETAIL:  No operator of that name accepts the given argument types. HINT:  You might need to add explicit type casts. ERROR:  could not identify an equality operator for type box LINE 1: SELECT count(*) FROM gq GROUP BY b;                                          ^' \
   'no ordering and no equality for point, no ordering for box'

ok "$(s <<'SQL'
SELECT ARRAY[point(1,2), point(3,4)], ARRAY[box '(0,0),(1,1)', box '(2,2),(3,3)'], '{"(1,2)","(3,4)"}'::point[], '{(1,1),(0,0);(3,3),(2,2)}'::box[], ('{"(1,2)"}'::point[])[1];
SQL
)" \
   '{"(1,2)","(3,4)"}|{(1,1),(0,0);(3,3),(2,2)}|{"(1,2)","(3,4)"}|{(1,1),(0,0);(3,3),(2,2)}|(1,2)' \
   'arrays of points and boxes, a box array apart by semicolons'

ok "$(s <<'SQL'
SELECT (point(1,2))[0], (point(1,2))[1], (box '(0,0),(2,3)')[0], (box '(0,0),(2,3)')[1];
UPDATE gq SET p[0] = 10 WHERE id = 1;
SELECT p FROM gq WHERE id = 1;
SQL
)" \
   '1|2|(2,3)|(0,0) (10,2)' \
   'the subscripts of a point and a box'

ok "$(s <<'SQL'
SELECT typname, typlen, typbyval, typcategory, typdelim, typalign, typstorage, typelem::regtype, typarray::regtype, typinput, typoutput, typreceive, typsend FROM pg_type WHERE oid IN (600, 603, 1017, 1020) ORDER BY oid;
SELECT pg_typeof(point(1,2)), pg_typeof(box(point(0,0), point(1,1))), format_type(1020, NULL);
SQL
)" \
   'point|16|f|G|,|d|p|double precision|point[]|point_in|point_out|point_recv|point_send box|32|f|G|;|d|p|point|box[]|box_in|box_out|box_recv|box_send _point|-1|f|A|,|d|x|point|-|array_in|array_out|array_recv|array_send _box|-1|f|A|;|d|x|box|-|array_in|array_out|array_recv|array_send point|box|box[]' \
   'catalog rows of the types'

ok "$(s <<'SQL'
SELECT point(1,2)::text, box(point(1,2),point(3,4))::text, '(1,2)'::text::point;
SET extra_float_digits = 0;
SELECT point(0.1, 1.0/3);
RESET extra_float_digits;
SELECT point(0.1, 1.0/3);
SQL
)" \
   '(1,2)|(3,4),(1,2)|(1,2) (0.1,0.333333333333333) (0.1,0.3333333333333333)' \
   'points and boxes through text and back, extra_float_digits'

ok "$(s <<'SQL'
CREATE TABLE gr (id int PRIMARY KEY, r int4range);
INSERT INTO gr SELECT g, int4range(g * 7 % 1000, g * 7 % 1000 + (g % 50) + 1) FROM generate_series(1, 3000) g;
INSERT INTO gr VALUES (3001, 'empty'), (3002, NULL), (3003, '(,10)'), (3004, '[990,)'), (3005, '(,)');
CREATE INDEX gr_r ON gr USING gist (r);
SELECT amname, opcname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_am a ON a.oid = c.relam JOIN pg_opclass o ON o.oid = i.indclass[0] WHERE c.relname = 'gr_r';
SET enable_seqscan = off;
SELECT count(*) FROM gr WHERE r && int4range(100, 120);
SELECT count(*) FROM gr WHERE r @> int4range(100, 105);
SELECT count(*) FROM gr WHERE r <@ int4range(100, 200);
SELECT count(*) FROM gr WHERE r @> 500;
SELECT count(*) FROM gr WHERE r << int4range(20, 30);
SELECT count(*) FROM gr WHERE r >> int4range(980, 990);
SELECT count(*) FROM gr WHERE r &< int4range(5, 15);
SELECT count(*) FROM gr WHERE r &> int4range(985, 995);
SELECT count(*) FROM gr WHERE r -|- int4range(500, 510);
SELECT count(*) FROM gr WHERE r = int4range(7, 15);
SELECT count(*) FROM gr WHERE r <@ 'empty'::int4range;
SELECT count(*) FROM gr WHERE r @> 'empty'::int4range;
SELECT count(*) FROM gr WHERE int4range(100, 120) && r;
SELECT count(*) FROM gr WHERE 500 <@ r;
SELECT id FROM gr WHERE r && int4range(1, 3) ORDER BY id;
RESET enable_seqscan;
SELECT count(*) FROM gr WHERE r && int4range(100, 120);
SQL
)" \
   'gist|range_ops 136 67 226 79 13 31 10 46 3 0 1 3004 136 79 143 286 1143 1286 2143 2286 3003 3005 136' \
   'a gist index over int4range, its catalog rows and what it finds beside a scan of every row'

ok "$(s <<'SQL'
SET enable_seqscan = off;
UPDATE gr SET r = int4range(5000, 5010) WHERE id = 1;
DELETE FROM gr WHERE id = 2;
INSERT INTO gr VALUES (4000, int4range(5005, 5006));
SELECT id FROM gr WHERE r && int4range(5000, 5100) ORDER BY id;
SELECT count(*) FROM gr WHERE r && int4range(14, 15);
SQL
)" \
   '1 3004 3005 4000 39' \
   'rows written after the index, updated and deleted, found by it'

ok "$(s <<'SQL'
CREATE TABLE gt (id int, t tstzrange, d daterange, n numrange, m int4multirange);
INSERT INTO gt SELECT g, tstzrange('2024-01-01'::timestamptz + g * interval '1 hour', '2024-01-01'::timestamptz + (g + 3) * interval '1 hour'), daterange('2024-01-01'::date + g % 300, '2024-01-01'::date + g % 300 + 5), numrange(g / 10.0, g / 10.0 + 1.5), int4multirange(int4range(g, g + 2), int4range(g + 10, g + 12)) FROM generate_series(1, 2000) g;
CREATE INDEX gt_t ON gt USING gist (t);
CREATE INDEX gt_d ON gt USING gist (d);
CREATE INDEX gt_n ON gt USING gist (n);
CREATE INDEX gt_m ON gt USING gist (m);
SET enable_seqscan = off;
SELECT count(*) FROM gt WHERE t && tstzrange('2024-01-03 00:00+00', '2024-01-03 05:00+00');
SELECT count(*) FROM gt WHERE t @> '2024-01-05 12:30+00'::timestamptz;
SELECT count(*) FROM gt WHERE d && daterange('2024-03-01', '2024-03-04');
SELECT count(*) FROM gt WHERE n @> 50.05;
SELECT count(*) FROM gt WHERE n && numrange(-5, 0.35);
SELECT count(*) FROM gt WHERE m && int4multirange(int4range(500, 505));
SELECT count(*) FROM gt WHERE m @> 1500;
SELECT count(*) FROM gt WHERE m && int4range(700, 701);
SQL
)" \
   '7 3 49 15 3 12 4 4' \
   'tstzrange and daterange and numrange and a multirange under gist'

ok "$(s <<'SQL'
CREATE TABLE gp (id int, p point);
INSERT INTO gp SELECT g, point(g % 97, g % 89 * 1.5) FROM generate_series(1, 5000) g;
INSERT INTO gp VALUES (5001, point(-1e10, 3)), (5002, NULL), (5003, point(0.5, 0.25));
CREATE INDEX gp_p ON gp USING gist (p);
SET enable_seqscan = off;
SELECT count(*) FROM gp WHERE p <@ box '(10,10),(20,30)';
SELECT count(*) FROM gp WHERE p << point(3, 0);
SELECT count(*) FROM gp WHERE p >> point(95, 0);
SELECT count(*) FROM gp WHERE p <<| point(0, 3);
SELECT count(*) FROM gp WHERE p |>> point(0, 130);
SELECT count(*) FROM gp WHERE p ~= point(5, 7.5);
SELECT id FROM gp WHERE p <@ box '(0,0),(1,1)' ORDER BY id;
SELECT count(*) FROM gp WHERE box '(10,10),(20,30)' @> p;
SQL
)" \
   '93 157 51 114 112 1 1068 5003 93' \
   'points under gist: in a box, left of, above, the same'

ok "$(s <<'SQL'
CREATE TABLE gb (id int, b box);
INSERT INTO gb SELECT g, box(point(g % 100, g % 70), point(g % 100 + g % 7 + 0.5, g % 70 + g % 5 + 0.5)) FROM generate_series(1, 5000) g;
INSERT INTO gb VALUES (5001, box '(-1e6,-1e6),(1e6,1e6)'), (5002, NULL);
CREATE INDEX gb_b ON gb USING gist (b);
SET enable_seqscan = off;
SELECT count(*) FROM gb WHERE b && box '(10,10),(12,12)';
SELECT count(*) FROM gb WHERE b @> box '(10,10),(10.5,10.5)';
SELECT count(*) FROM gb WHERE b <@ box '(0,0),(30,30)';
SELECT count(*) FROM gb WHERE b ~= box '(1,1),(2.5,2.5)';
SELECT count(*) FROM gb WHERE b << box '(5,0),(6,1)';
SELECT count(*) FROM gb WHERE b &< box '(5,0),(6,1)';
SELECT count(*) FROM gb WHERE b >> box '(90,0),(95,1)';
SELECT count(*) FROM gb WHERE b &> box '(95,0),(96,1)';
SELECT count(*) FROM gb WHERE b <<| box '(0,3),(1,4)';
SELECT count(*) FROM gb WHERE b &<| box '(0,3),(1,4)';
SELECT count(*) FROM gb WHERE b |>> box '(0,70),(1,71)';
SELECT count(*) FROM gb WHERE b |&> box '(0,72),(1,73)';
SQL
)" \
   '33 17 557 8 108 150 200 250 143 143 0 0' \
   'boxes under gist: overlap, containment, position'

ok "$(s <<'SQL'
CREATE TABLE gx (i int, r int4range, t text);
CREATE INDEX ON gx USING gist (i);
CREATE INDEX ON gx USING gist (r point_ops);
CREATE INDEX ON gx USING gist (r nosuch_ops);
CREATE UNIQUE INDEX ON gx USING gist (r);
CREATE INDEX ON gx USING gist (r DESC);
CREATE INDEX ON gx USING gist (r) WITH (buffering = maybe);
CREATE INDEX ON gx USING gist (r) WITH (fastupdate = on);
CREATE INDEX gx_ok ON gx USING gist (r) WITH (fillfactor = 70, buffering = auto);
SQL
)" \
   'ERROR:  data type integer has no default operator class for access method "gist" HINT:  You must specify an operator class for the index or define a default operator class for the data type. ERROR:  operator class "point_ops" does not accept data type int4range ERROR:  operator class "nosuch_ops" does not exist for access method "gist" ERROR:  access method "gist" does not support unique indexes ERROR:  access method "gist" does not support ASC/DESC options LINE 1: CREATE INDEX ON gx USING gist (r DESC);                                        ^ ERROR:  invalid value for enum option "buffering": maybe DETAIL:  Valid values are "on", "off", and "auto". ERROR:  unrecognized parameter "fastupdate"' \
   'what gist refuses: a class of another type, a type without one, unique, ASC'

ok "$(s <<'SQL'
CREATE EXTENSION btree_gist;
CREATE TABLE gs (room int, during int4range);
INSERT INTO gs SELECT g % 10, int4range(g, g + 3) FROM generate_series(1, 1000) g;
CREATE INDEX gs_i ON gs USING gist (room, during);
SELECT o.opcname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_opclass o ON o.oid = ANY (i.indclass) WHERE c.relname = 'gs_i' ORDER BY 1;
SET enable_seqscan = off;
SELECT count(*) FROM gs WHERE room = 3 AND during && int4range(100, 200);
SELECT count(*) FROM gs WHERE room = 3;
SQL
)" \
   'gist_int4_ops range_ops 10 100' \
   'btree_gist: a gist index over a scalar beside a range'

ok "$(s <<'SQL'
CREATE TABLE kp (id int PRIMARY KEY, p point);
INSERT INTO kp SELECT g, point((g * 7919 % 10007) / 100.0, (g * 104729 % 10009) / 100.0) FROM generate_series(1, 20000) g;
INSERT INTO kp VALUES (20001, NULL), (20002, point(1e9, 1e9)), (20003, point(-1e9, 5));
CREATE INDEX kp_p ON kp USING gist (p);
SELECT id, p <-> point(12.3, 45.6) FROM kp ORDER BY p <-> point(12.3, 45.6) LIMIT 7;
SELECT string_agg(id::text, ',') FROM (SELECT id FROM kp ORDER BY p <-> point(50, 50) LIMIT 25) s;
SELECT string_agg(id::text, ',') FROM (SELECT id FROM kp ORDER BY point(99, 1) <-> p LIMIT 25) s;
SELECT string_agg(id::text, ',') FROM (SELECT id FROM kp WHERE id % 3 = 0 ORDER BY p <-> point(70, 20) LIMIT 10) s;
SELECT id FROM kp ORDER BY p <-> point(1e9, 1e9) LIMIT 2;
SELECT id FROM kp ORDER BY p <-> point(50, 50) OFFSET 20001 LIMIT 5;
EXPLAIN (COSTS OFF) SELECT id FROM kp ORDER BY p <-> '(50,50)'::point LIMIT 3;
SQL
)" \
   '6642|0.3394112549695444 5971|0.4440720662234892 13529|0.4606517122512382 12858|0.8514693182963201 14200|0.896771988857815 18705|0.9998499887483115 7313|1.0667708282475665 3779,15842,3108,16513,10666,4450,11337,8955,15171,9995,8284,17184,2437,9626,18224,17553,12008,5121,2068,1397,14500,9324,18895,7613,16882 15116,14445,2382,7558,8229,1711,3053,15787,9269,9940,1040,8598,3724,10611,16458,16827,16156,17498,15485,11282,4395,18169,4093,4764,3422 11058,19287,5211,17274,13440,7224,4842,19656,2829,13071 20002 671 20002 20001 Limit   ->  Index Scan using kp_p on kp         Order By: (p <-> '\''(50,50)'\''::point)' \
   'KNN over points: the nearest by a gist index, beside the sort of every row'

# A nearest-neighbour query's point is a value of its plan key: twelve points, one key, its plan kept and run by each.
knn_hits() { "$BIN" stats db | sed -n 's/^db_plan_cache_hits://p'; }
h0=$(knn_hits); got=; want=
for v in 3 7 11 19 23 31 37 43 53 61 71 89; do
    got+="$(s <<<"SELECT id FROM kp ORDER BY p <-> point($v, $((v * 3 % 97))) LIMIT 4") "
done
h1=$(knn_hits)
for v in 3 7 11 19 23 31 37 43 53 61 71 89; do
    want+="$(s <<<"SELECT id FROM (SELECT id, p <-> point($v, $((v * 3 % 97))) AS d FROM kp) x ORDER BY d, id LIMIT 4") "
done
ok "$got" "$want" 'KNN with twelve points through one plan key: the nearest rows of each, as the sort of every row'
ok "$(( h1 - h0 >= 9 ))" 1 "KNN with twelve points: one plan key, its plan found from the third on (hits $h0->$h1)"

# Densities a walk's estimate misjudges: a tight cluster in a sparse field, points far out past another exponent, a
# point between them; cells the estimate splits unread must still give up every row a sort of all rows finds.
s <<'SQL' >/dev/null
CREATE TABLE kq (id int PRIMARY KEY, p point);
INSERT INTO kq SELECT g, point(500 + (g * 7919 % 1009) / 100000.0, 500 + (g * 104729 % 1013) / 100000.0) FROM generate_series(1, 6000) g;
INSERT INTO kq SELECT 10000 + g, point((g * 7919 % 1009) * 0.99, (g * 104729 % 1013) * 0.98) FROM generate_series(1, 300) g;
INSERT INTO kq SELECT 20000 + g, point(1000000 + g * 3.5, 2 + g * 0.25) FROM generate_series(1, 200) g;
CREATE INDEX kq_p ON kq USING gist (p);
SQL
got=; want=
for at in '500.004, 500.006' '500.02, 500' '499, 501' '510, 480' '0, 0' '1000, 1000' '20000, 30' '1000300, 20' '-5, 1e6'; do
    got+="$(s <<<"SELECT string_agg(id::text, ',') FROM (SELECT id FROM kq ORDER BY p <-> point($at) LIMIT 25) x")|"
    want+="$(s <<<"SELECT string_agg(id::text, ',') FROM (SELECT id FROM (SELECT id, p <-> point($at) AS d FROM kq) y ORDER BY d, id LIMIT 25) x")|"
done
ok "$got" "$want" 'KNN in a cluster, beside it, in a sparse field and past another exponent: the nearest 25 as the sort of every row'

# Rows an index search finds, fetched in key order by one cursor: matches close together and far apart, rows this
# transaction deleted or wrote, and an UPDATE through the index, each as a scan of every row counts them.
gf_q="SELECT count(*), sum(id) FROM gf WHERE r && int4range(1000, 1100); SELECT count(*), sum(id) FROM gf WHERE r && int4range(0, 100000) AND id % 97 = 0; SELECT count(*), sum(id) FROM gf WHERE r @> 4321 OR r @> 77777;"
gf_run() { s <<SQL
$1
BEGIN;
DELETE FROM gf WHERE id % 5 = 0 AND id BETWEEN 900 AND 1200;
INSERT INTO gf SELECT 100000 + g, int4range(1000 + g, 1001 + g) FROM generate_series(1, 50) g;
$gf_q
UPDATE gf SET r = int4range(lower(r) + 1, upper(r) + 1) WHERE r && int4range(1050, 1060);
$gf_q
ROLLBACK;
SQL
}
s <<'SQL' >/dev/null
CREATE TABLE gf (id int PRIMARY KEY, r int4range);
INSERT INTO gf SELECT g, CASE WHEN g % 37 = 0 THEN int4range(g * 20, g * 20 + 5) ELSE int4range(g, g + 3) END FROM generate_series(1, 5000) g;
CREATE INDEX gf_r ON gf USING gist (r);
SQL
gf_idx=$(gf_run "SET enable_seqscan = off;")
gf_all=$(gf_run "SET enable_indexscan = off; SET enable_bitmapscan = off;")
ok "$([ -n "$gf_idx" ] && [ "$gf_idx" = "$gf_all" ] && echo same || echo "differs: $gf_idx | $gf_all")" 'same' \
   'rows a gist search finds, near and far apart, deleted and written in the transaction, as a scan of every row finds them'

# The walk that starts near the point gives the distances a sort of every row gives, wherever the point lies.
knn_pts="0,0 100,100 -5,50 50,1e6 12.3,45.6 99.99,0.01 50,50 0.5,99.5 33.3,66.6 1e-9,1e-9"
for i in $(seq 1 20); do knn_pts="$knn_pts $(( (i * 3779) % 10500 / 100 )).$(( i * 37 % 100 )),$(( (i * 7121) % 10300 / 100 )).$(( i * 53 % 100 ))"; done
knn_q=""
for xy in $knn_pts; do
  for lim in 1 10 60; do
    knn_q="$knn_q SELECT string_agg(round((p <-> point($xy))::numeric, 9)::text, ',') FROM (SELECT p FROM kp ORDER BY p <-> point($xy) LIMIT $lim) s;"
  done
done
knn_idx=$(echo "$knn_q" | s)
knn_all=$( (echo "SET enable_indexscan = off; SET enable_bitmapscan = off;"; echo "$knn_q") | s)
ok "$([ -n "$knn_idx" ] && [ "$knn_idx" = "$knn_all" ] && echo same || echo "differs: ${knn_idx:0:300} | ${knn_all:0:300}")" 'same' \
   'KNN by the index gives the distances of a sort of every row, for 30 points inside, at the edge and far off'

ok "$(s <<'SQL'
BEGIN;
INSERT INTO kp VALUES (30000, point(12.31, 45.61));
DELETE FROM kp WHERE id = (SELECT id FROM kp ORDER BY p <-> point(12.3, 45.6) OFFSET 1 LIMIT 1);
SELECT id FROM kp ORDER BY p <-> point(12.3, 45.6) LIMIT 3;
ROLLBACK;
CREATE TABLE kb (id int, b box);
INSERT INTO kb SELECT g, box(point((g * 7919 % 10007) / 100.0, (g * 104729 % 10009) / 100.0), point((g * 7919 % 10007) / 100.0 + g % 5 / 3.0, (g * 104729 % 10009) / 100.0 + g % 7 / 3.0)) FROM generate_series(1, 10000) g;
CREATE INDEX kb_b ON kb USING gist (b);
SELECT string_agg(id::text, ',') FROM (SELECT id FROM kb ORDER BY b <-> point(33.3, 66.6) LIMIT 15) s;
EXPLAIN (COSTS OFF) SELECT id FROM kb ORDER BY b <-> '(33.3,66.6)'::point LIMIT 3;
SQL
)" \
   '30000 5971 13529 4815,5486,9991,3104,6157,4144,3775,6828,2433,9320,5788,8280,8951,7499,3473 Limit   ->  Index Scan using kb_b on kb         Order By: (b <-> '\''(33.3,66.6)'\''::point)' \
   'KNN over rows written in the transaction, and over boxes'

ok "$(s <<'SQL'
CREATE TABLE ex1 (id int, during tsrange, EXCLUDE USING gist (during WITH &&));
INSERT INTO ex1 VALUES (1, '[2024-01-01 10:00, 2024-01-01 12:00)');
INSERT INTO ex1 VALUES (2, '[2024-01-01 12:00, 2024-01-01 13:00)');
INSERT INTO ex1 VALUES (3, '[2024-01-01 11:00, 2024-01-01 11:30)');
INSERT INTO ex1 VALUES (4, NULL), (5, NULL), (6, 'empty'), (7, 'empty');
UPDATE ex1 SET during = '[2024-01-01 09:00, 2024-01-01 10:30)' WHERE id = 2;
UPDATE ex1 SET during = '[2024-01-01 10:00, 2024-01-01 11:00)' WHERE id = 1;
SELECT id, during FROM ex1 ORDER BY id;
SELECT conname, contype, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'ex1'::regclass;
SELECT indexrelid::regclass, indisunique, indisexclusion FROM pg_index WHERE indrelid = 'ex1'::regclass;
SQL
)" \
   'ERROR:  conflicting key value violates exclusion constraint "ex1_during_excl" DETAIL:  Key (during)=(["2024-01-01 11:00:00","2024-01-01 11:30:00")) conflicts with existing key (during)=(["2024-01-01 10:00:00","2024-01-01 12:00:00")). ERROR:  conflicting key value violates exclusion constraint "ex1_during_excl" DETAIL:  Key (during)=(["2024-01-01 09:00:00","2024-01-01 10:30:00")) conflicts with existing key (during)=(["2024-01-01 10:00:00","2024-01-01 12:00:00")). 1|["2024-01-01 10:00:00","2024-01-01 11:00:00") 2|["2024-01-01 12:00:00","2024-01-01 13:00:00") 4| 5| 6|empty 7|empty ex1_during_excl|x|EXCLUDE USING gist (during WITH &&) ex1_during_excl|f|t' \
   'EXCLUDE USING gist over a range: overlapping rows refused with 23P01 and the two keys'

ok "$(s <<'SQL'
CREATE TABLE booking (room int, during int4range, CONSTRAINT no_double EXCLUDE USING gist (room WITH =, during WITH &&));
INSERT INTO booking VALUES (1, '[1,5)'), (2, '[1,5)'), (1, '[5,9)');
INSERT INTO booking VALUES (1, '[4,6)');
INSERT INTO booking VALUES (3, '[1,10)'), (3, '[9,12)');
SELECT * FROM booking ORDER BY room, during;
UPDATE booking SET during = during + int4range(0, 1) WHERE room = 2;
SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'no_double';
SQL
)" \
   'ERROR:  conflicting key value violates exclusion constraint "no_double" DETAIL:  Key (room, during)=(1, [4,6)) conflicts with existing key (room, during)=(1, [1,5)). ERROR:  conflicting key value violates exclusion constraint "no_double" DETAIL:  Key (room, during)=(3, [9,12)) conflicts with existing key (room, during)=(3, [1,10)). 1|[1,5) 1|[5,9) 2|[1,5) EXCLUDE USING gist (room WITH =, during WITH &&)' \
   'room and period with btree_gist, named, a multi-row insert, a statement that swaps two rows'

ok "$(s <<'SQL'
CREATE TABLE ex2 (r int4range);
INSERT INTO ex2 VALUES ('[1,5)'), ('[3,8)');
ALTER TABLE ex2 ADD CONSTRAINT ex2_x EXCLUDE USING gist (r WITH &&);
DELETE FROM ex2 WHERE r = '[3,8)';
ALTER TABLE ex2 ADD CONSTRAINT ex2_x EXCLUDE USING gist (r WITH &&);
INSERT INTO ex2 VALUES ('[4,6)');
ALTER TABLE ex2 DROP CONSTRAINT ex2_x;
INSERT INTO ex2 VALUES ('[4,6)');
SELECT count(*) FROM ex2;
SQL
)" \
   'ERROR:  could not create exclusion constraint "ex2_x" DETAIL:  Key (r)=([1,5)) conflicts with key (r)=([3,8)). ERROR:  conflicting key value violates exclusion constraint "ex2_x" DETAIL:  Key (r)=([4,6)) conflicts with existing key (r)=([1,5)). 2' \
   'an EXCLUDE added to a table whose rows conflict, and one whose rows do not'

ok "$(s <<'SQL'
CREATE TABLE ex3 (r int4range, EXCLUDE USING gist (r WITH &&) DEFERRABLE INITIALLY DEFERRED);
INSERT INTO ex3 VALUES ('[1,5)');
BEGIN;
INSERT INTO ex3 VALUES ('[3,8)');
UPDATE ex3 SET r = '[5,8)' WHERE r = '[3,8)';
COMMIT;
BEGIN;
INSERT INTO ex3 VALUES ('[2,3)');
COMMIT;
SELECT r FROM ex3 ORDER BY r;
SQL
)" \
   'ERROR:  conflicting key value violates exclusion constraint "ex3_r_excl" DETAIL:  Key (r)=([2,3)) conflicts with existing key (r)=([1,5)). [1,5) [5,8)' \
   'DEFERRABLE INITIALLY DEFERRED: a conflict in the transaction, checked at its commit'

ok "$(s <<'SQL'
CREATE TABLE ex4a (a int, r int4range, EXCLUDE USING gist (r WITH <<));
CREATE TABLE ex4b (j jsonb, EXCLUDE USING gist (j WITH =));
CREATE TABLE ex4c (r int4range, EXCLUDE USING gist (r WITH =, r WITH -|-));
CREATE TABLE ex4d (a int, r int4range, EXCLUDE USING gist (r WITH @>));
CREATE TABLE ex4e (a int, b box, EXCLUDE USING gist (b WITH ~=));
INSERT INTO ex4e VALUES (1, '(0,0),(1,1)');
INSERT INTO ex4e VALUES (2, '(1,1),(0,0)');
INSERT INTO ex4e VALUES (3, '(0,0),(1,1.0000001)');
INSERT INTO ex4e VALUES (4, '(0,0),(1,1.1)');
SELECT a FROM ex4e ORDER BY a;
SQL
)" \
   'ERROR:  operator <<(anyrange,anyrange) is not commutative LINE 1: ...BLE ex4a (a int, r int4range, EXCLUDE USING gist (r WITH <<)...                                                              ^ DETAIL:  Only commutative operators can be used in exclusion constraints. ERROR:  data type jsonb has no default operator class for access method "gist" HINT:  You must specify an operator class for the index or define a default operator class for the data type. ERROR:  operator @>(anyrange,anyrange) is not commutative LINE 1: ...BLE ex4d (a int, r int4range, EXCLUDE USING gist (r WITH @>)...                                                              ^ DETAIL:  Only commutative operators can be used in exclusion constraints. ERROR:  conflicting key value violates exclusion constraint "ex4e_b_excl" DETAIL:  Key (b)=((1,1),(0,0)) conflicts with existing key (b)=((1,1),(0,0)). ERROR:  conflicting key value violates exclusion constraint "ex4e_b_excl" DETAIL:  Key (b)=((1,1.0000001),(0,0)) conflicts with existing key (b)=((1,1),(0,0)). 1 4' \
   'what EXCLUDE refuses: an operator that does not commute, a type without a class, an operator the class lacks'

ok "$(s <<'SQL'
CREATE TABLE ex5 (active bool, r int4range, EXCLUDE USING gist (r WITH &&) WHERE (active));
INSERT INTO ex5 VALUES (true, '[1,5)'), (false, '[1,5)'), (false, '[2,3)');
INSERT INTO ex5 VALUES (true, '[4,7)');
CREATE TABLE ex6 (p point, EXCLUDE USING gist (p WITH ~=));
INSERT INTO ex6 VALUES ('(1,1)'), ('(2,2)');
INSERT INTO ex6 VALUES ('(1.0000001,1)');
SELECT count(*) FROM ex5;
SQL
)" \
   'ERROR:  conflicting key value violates exclusion constraint "ex5_r_excl" DETAIL:  Key (r)=([4,7)) conflicts with existing key (r)=([1,5)). ERROR:  conflicting key value violates exclusion constraint "ex6_p_excl" DETAIL:  Key (p)=((1.0000001,1)) conflicts with existing key (p)=((1,1)). 3' \
   'a partial EXCLUDE (WHERE) and EXCLUDE over points'

# EXCLUDE USING btree and hash: `=` alone, as a unique index would hold it but with 23P01 and NULLs never equal.
ok "$(s <<'SQL' | sed 's/LINE [^^]*^ *//g'
CREATE TABLE exb (id int, k text, v int, EXCLUDE USING btree (k WITH =) INCLUDE (v) WITH (fillfactor = 70));
INSERT INTO exb VALUES (1, 'a', 1), (2, 'b', 2), (3, NULL, 3), (4, NULL, 4);
INSERT INTO exb VALUES (5, 'a', 5);
UPDATE exb SET k = 'b' WHERE id = 1;
CREATE TABLE exh (k int, EXCLUDE USING hash (k WITH =));
INSERT INTO exh VALUES (1), (2);
UPDATE exh SET k = 1 WHERE k = 2;
CREATE TABLE exb2 (a int, b int, EXCLUDE USING btree (a DESC WITH =, b WITH =) DEFERRABLE INITIALLY DEFERRED);
BEGIN;
INSERT INTO exb2 VALUES (1, 1), (1, 1);
UPDATE exb2 SET b = 2 WHERE ctid = (SELECT min(ctid) FROM exb2);
COMMIT;
SELECT string_agg(a || '/' || b, ',' ORDER BY b) FROM exb2;
SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid IN ('exb'::regclass, 'exh'::regclass, 'exb2'::regclass) AND contype = 'x' ORDER BY 1;
SELECT c.relname, a.amname FROM pg_class c JOIN pg_am a ON a.oid = c.relam WHERE c.relname IN ('exb_k_v_excl', 'exh_k_excl') ORDER BY 1;
SELECT indexdef FROM pg_indexes WHERE indexname = 'exb_k_v_excl';
SELECT id FROM exb WHERE k = 'a';
SQL
)" \
   'ERROR:  conflicting key value violates exclusion constraint "exb_k_v_excl" DETAIL:  Key (k)=(a) conflicts with existing key (k)=(a). ERROR:  conflicting key value violates exclusion constraint "exb_k_v_excl" DETAIL:  Key (k)=(b) conflicts with existing key (k)=(b). ERROR:  conflicting key value violates exclusion constraint "exh_k_excl" DETAIL:  Key (k)=(1) conflicts with existing key (k)=(1). 1/1,1/2 exb2_a_b_excl|EXCLUDE USING btree (a DESC WITH =, b WITH =) DEFERRABLE INITIALLY DEFERRED exb_k_v_excl|EXCLUDE USING btree (k WITH =) INCLUDE (v) WITH (fillfactor='\''70'\'') exh_k_excl|EXCLUDE USING hash (k WITH =) exb_k_v_excl|btree exh_k_excl|hash CREATE INDEX exb_k_v_excl ON public.exb USING btree (k) INCLUDE (v) WITH (fillfactor='\''70'\'') 1' \
   'EXCLUDE USING btree and hash: 23P01 on equal keys, NULLs apart, DEFERRABLE, shown with their method'

# pg_get_constraintdef prints a part's collation, order and NULLS placement, and GiST's INCLUDE, as Postgres does.
ok "$(s <<'SQL'
CREATE TABLE exc (k text, j text, r int4range, id int,
  EXCLUDE USING btree (k COLLATE "C" DESC NULLS LAST WITH =, j NULLS FIRST WITH =),
  EXCLUDE USING gist (r WITH &&) INCLUDE (id));
SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'exc'::regclass AND contype = 'x' ORDER BY conname;
INSERT INTO exc VALUES ('a', 'b', '[1,3)', 1);
INSERT INTO exc VALUES ('a', 'b', '[5,6)', 2);
SELECT count(*) FROM exc;
SQL
)" 'EXCLUDE USING btree (k COLLATE "C" DESC NULLS LAST WITH =, j NULLS FIRST WITH =) EXCLUDE USING gist (r WITH &&) INCLUDE (id) ERROR:  conflicting key value violates exclusion constraint "exc_k_j_excl" DETAIL:  Key (k, j)=(a, b) conflicts with existing key (k, j)=(a, b). 1' \
   'pg_get_constraintdef with COLLATE, DESC, NULLS FIRST/LAST and a GiST INCLUDE'

ok "$(s <<'SQL' | sed 's/LINE [^^]*^ *//g'
CREATE TABLE exr1 (a int, b int, EXCLUDE USING hash (a WITH =, b WITH =));
CREATE TABLE exr2 (a int, EXCLUDE USING hash (a DESC WITH =));
CREATE TABLE exr3 (a int, b int, EXCLUDE USING hash (a WITH =) INCLUDE (b));
CREATE TABLE exr4 (a int, EXCLUDE USING hash (a WITH =) WITH (deduplicate_items = off));
CREATE TABLE exr5 (a int, EXCLUDE USING btree (a WITH <>));
CREATE TABLE exr6 (a int, EXCLUDE USING btree (a WITH <));
CREATE TABLE exr7 (p point, EXCLUDE USING btree (p WITH ~=));
CREATE TABLE exr8 (a int, EXCLUDE USING btree (a nope_ops WITH =));
CREATE TABLE exr9 (a int, EXCLUDE USING btree (a text_ops WITH =));
CREATE TABLE exr10 (a int, EXCLUDE USING gin (a WITH =));
CREATE TABLE exr11 (a int, EXCLUDE USING brin (a WITH =));
CREATE TABLE exr12 (a int);
CREATE INDEX ON exr12 (a nope_ops);
CREATE INDEX ON exr12 (a text_ops);
SQL
)" \
   'ERROR:  access method "hash" does not support multicolumn indexes ERROR:  access method "hash" does not support ASC/DESC options ERROR:  access method "hash" does not support included columns ERROR:  unrecognized parameter "deduplicate_items" ERROR:  operator <>(integer,integer) is not a member of operator family "integer_ops" DETAIL:  The exclusion operator must be related to the index operator class for the constraint. ERROR:  operator <(integer,integer) is not commutative DETAIL:  Only commutative operators can be used in exclusion constraints. ERROR:  data type point has no default operator class for access method "btree" HINT:  You must specify an operator class for the index or define a default operator class for the data type. ERROR:  operator class "nope_ops" does not exist for access method "btree" ERROR:  operator class "text_ops" does not accept data type integer ERROR:  access method "gin" does not support exclusion constraints ERROR:  access method "brin" does not support exclusion constraints ERROR:  operator class "nope_ops" does not exist for access method "btree" ERROR:  operator class "text_ops" does not accept data type integer' \
   'what EXCLUDE over btree and hash refuses, in Postgres 19 words, and a btree class that does not exist or fit'

# ON CONFLICT with an exclusion constraint: DO NOTHING skips the row in the way, named or not; DO UPDATE is refused.
ok "$(s <<'SQL' | sed 's/LINE [^^]*^ *//g'
CREATE TABLE exo (id serial PRIMARY KEY, r int4range, CONSTRAINT exo_x EXCLUDE USING gist (r WITH &&));
INSERT INTO exo (r) VALUES ('[1,5)');
INSERT INTO exo (r) VALUES ('[3,8)') ON CONFLICT ON CONSTRAINT exo_x DO NOTHING RETURNING id;
INSERT INTO exo (r) VALUES ('[5,8)') ON CONFLICT ON CONSTRAINT exo_x DO NOTHING RETURNING r;
INSERT INTO exo (r) VALUES ('[6,7)'), ('[20,30)'), ('[25,26)') ON CONFLICT DO NOTHING;
INSERT INTO exo (id, r) VALUES (1, '[50,60)') ON CONFLICT DO NOTHING;
INSERT INTO exo (r) VALUES ('[1,2)') ON CONFLICT ON CONSTRAINT exo_x DO UPDATE SET r = '[100,101)';
INSERT INTO exo (r) VALUES ('[1,2)') ON CONFLICT ON CONSTRAINT exo_x DO SELECT RETURNING r;
INSERT INTO exo (r) VALUES ('[1,2)') ON CONFLICT (r) DO NOTHING;
SELECT string_agg(id || ':' || r, ' ' ORDER BY id) FROM exo;
CREATE TABLE exo2 (r int4range, CONSTRAINT exo2_x EXCLUDE USING gist (r WITH &&) DEFERRABLE);
INSERT INTO exo2 VALUES ('[1,2)') ON CONFLICT ON CONSTRAINT exo2_x DO NOTHING;
CREATE TABLE exo3 (k text, CONSTRAINT exo3_x EXCLUDE USING btree (k WITH =));
INSERT INTO exo3 VALUES ('a'), ('a'), ('b') ON CONFLICT ON CONSTRAINT exo3_x DO NOTHING;
SELECT string_agg(k, ',' ORDER BY k) FROM exo3;
SQL
)" \
   '[5,8) ERROR:  ON CONFLICT DO UPDATE not supported with exclusion constraints ERROR:  ON CONFLICT DO SELECT not supported with exclusion constraints ERROR:  there is no unique or exclusion constraint matching the ON CONFLICT specification 1:[1,5) 3:[5,8) 5:[20,30) ERROR:  ON CONFLICT does not support deferrable unique constraints/exclusion constraints as arbiters a,b' \
   'ON CONFLICT ON CONSTRAINT over EXCLUDE: DO NOTHING skips a conflicting row, DO UPDATE and DO SELECT refused'

ok "$(s <<'SQL'
CREATE TABLE ex7 (id int, r int4range, EXCLUDE USING gist (r WITH &&) DEFERRABLE);
CREATE TABLE ex8 (id int, r int4range, EXCLUDE USING gist (r WITH &&));
INSERT INTO ex7 VALUES (1, '[0,10)'), (2, '[10,20)'), (3, '[20,30)');
INSERT INTO ex8 SELECT * FROM ex7;
UPDATE ex7 SET r = int4range(lower(r) + 10, upper(r) + 10);
UPDATE ex8 SET r = int4range(lower(r) + 10, upper(r) + 10);
SELECT id, r FROM ex7 ORDER BY id;
BEGIN;
SET CONSTRAINTS ex7_r_excl DEFERRED;
INSERT INTO ex7 VALUES (4, '[15,16)');
DELETE FROM ex7 WHERE id = 1;
COMMIT;
BEGIN;
SET CONSTRAINTS ALL DEFERRED;
INSERT INTO ex7 VALUES (5, '[25,26)');
SET CONSTRAINTS ALL IMMEDIATE;
ROLLBACK;
SELECT id, r FROM ex7 ORDER BY id;
SQL
)" \
   'ERROR:  conflicting key value violates exclusion constraint "ex8_r_excl" DETAIL:  Key (r)=([10,20)) conflicts with existing key (r)=([10,20)). 1|[10,20) 2|[20,30) 3|[30,40) ERROR:  conflicting key value violates exclusion constraint "ex7_r_excl" DETAIL:  Key (r)=([25,26)) conflicts with existing key (r)=([20,30)). 2|[20,30) 3|[30,40) 4|[15,16)' \
   'DEFERRABLE checked at the statement'\''s end: a shift of every row passes where a check per row would refuse'

ok "$(s <<'SQL'
CREATE TABLE ex9 (a int, b int, EXCLUDE USING gist (int4range(a, b) WITH &&));
INSERT INTO ex9 VALUES (1, 5), (5, 9);
INSERT INTO ex9 VALUES (8, 12);
SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'ex9'::regclass;
SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid = 'ex9'::regclass;
SELECT conexclop, (SELECT oprname FROM pg_operator WHERE oid = conexclop[1]) FROM pg_constraint WHERE conrelid = 'ex9'::regclass;
SQL
)" \
   'ERROR:  conflicting key value violates exclusion constraint "ex9_int4range_excl" DETAIL:  Key (int4range(a, b))=([8,12)) conflicts with existing key (int4range(a, b))=([5,9)). EXCLUDE USING gist (int4range(a, b) WITH &&) CREATE INDEX ex9_int4range_excl ON public.ex9 USING gist (int4range(a, b)) {3888}|&&' \
   'EXCLUDE over an expression, and \d'\''s view of the index'

ok "$(s <<'SQL'
CREATE TYPE span;
CREATE FUNCTION span_in(cstring) RETURNS span LANGUAGE lua IMMUTABLE STRICT AS $$
  local s = ...
  local a, b = string.match(s, '^%s*(-?%d+)%s*,%s*(-?%d+)%s*$')
  if not a or tonumber(a) > tonumber(b) then error('invalid input syntax for type span: "' .. s .. '"', 0) end
  return tonumber(a) .. ',' .. tonumber(b)
$$;
CREATE FUNCTION span_out(span) RETURNS cstring LANGUAGE lua IMMUTABLE STRICT AS 'return ...';
CREATE TYPE span (INPUT = span_in, OUTPUT = span_out);
CREATE FUNCTION span_overlaps(span, span) RETURNS bool LANGUAGE lua IMMUTABLE STRICT AS $$
  local a, b = ...
  local al, ah = string.match(a, '(-?%d+),(-?%d+)'); local bl, bh = string.match(b, '(-?%d+),(-?%d+)')
  return tonumber(al) <= tonumber(bh) and tonumber(bl) <= tonumber(ah)
$$;
CREATE FUNCTION span_contains(span, span) RETURNS bool LANGUAGE lua IMMUTABLE STRICT AS $$
  local a, b = ...
  local al, ah = string.match(a, '(-?%d+),(-?%d+)'); local bl, bh = string.match(b, '(-?%d+),(-?%d+)')
  return tonumber(al) <= tonumber(bl) and tonumber(bh) <= tonumber(ah)
$$;
CREATE FUNCTION span_dist(span, span) RETURNS float8 LANGUAGE lua IMMUTABLE STRICT AS $$
  local a, b = ...
  local al, ah = string.match(a, '(-?%d+),(-?%d+)'); local bl, bh = string.match(b, '(-?%d+),(-?%d+)')
  al, ah, bl, bh = tonumber(al), tonumber(ah), tonumber(bl), tonumber(bh)
  if ah < bl then return bl - ah end
  if bh < al then return al - bh end
  return 0
$$;
CREATE OPERATOR && (FUNCTION = span_overlaps, LEFTARG = span, RIGHTARG = span, COMMUTATOR = &&);
CREATE OPERATOR @> (FUNCTION = span_contains, LEFTARG = span, RIGHTARG = span);
CREATE OPERATOR <-> (FUNCTION = span_dist, LEFTARG = span, RIGHTARG = span, COMMUTATOR = <->);
CREATE FUNCTION span_consistent(span, span, int2, bool) RETURNS bool LANGUAGE lua IMMUTABLE STRICT AS $$
  local key, q, strategy, leaf = ...
  local kl, kh = string.match(key, '(-?%d+),(-?%d+)'); local ql, qh = string.match(q, '(-?%d+),(-?%d+)')
  kl, kh, ql, qh = tonumber(kl), tonumber(kh), tonumber(ql), tonumber(qh)
  if strategy == 1 then return kl <= qh and ql <= kh end
  return kl <= ql and qh <= kh
$$;
CREATE FUNCTION span_union(span, span) RETURNS span LANGUAGE lua IMMUTABLE STRICT AS $$
  local a, b = ...
  local al, ah = string.match(a, '(-?%d+),(-?%d+)'); local bl, bh = string.match(b, '(-?%d+),(-?%d+)')
  return math.min(tonumber(al), tonumber(bl)) .. ',' .. math.max(tonumber(ah), tonumber(bh))
$$;
CREATE FUNCTION span_penalty(span, span) RETURNS float8 LANGUAGE lua IMMUTABLE STRICT AS $$
  local a, b = ...
  local al, ah = string.match(a, '(-?%d+),(-?%d+)'); local bl, bh = string.match(b, '(-?%d+),(-?%d+)')
  al, ah, bl, bh = tonumber(al), tonumber(ah), tonumber(bl), tonumber(bh)
  return (math.max(ah, bh) - math.min(al, bl)) - (ah - al)
$$;
CREATE FUNCTION span_picksplit(span[]) RETURNS int[] LANGUAGE lua IMMUTABLE STRICT AS $$
  local keys = ...
  local order = {}
  for i = 1, #keys do order[i] = i end
  local function lo(i) return tonumber(string.match(keys[i], '(-?%d+),')) end
  table.sort(order, function(x, y) return lo(x) < lo(y) end)
  local side = {}
  for r, i in ipairs(order) do side[i] = (r > #keys / 2) and 1 or 0 end
  return side
$$;
CREATE FUNCTION span_same(span, span) RETURNS bool LANGUAGE lua IMMUTABLE STRICT AS 'local a, b = ... return a == b';
CREATE OPERATOR CLASS span_ops DEFAULT FOR TYPE span USING gist AS
  OPERATOR 1 &&, OPERATOR 2 @>, OPERATOR 15 <-> (span, span) FOR ORDER BY float_ops,
  FUNCTION 1 span_consistent, FUNCTION 2 span_union, FUNCTION 5 span_penalty, FUNCTION 6 span_picksplit,
  FUNCTION 7 span_same, FUNCTION 8 span_dist;
CREATE FUNCTION mkspan(int, int) RETURNS span LANGUAGE lua IMMUTABLE STRICT AS 'local a, b = ... return a .. "," .. b';
SELECT opcname, opcmethod = (SELECT oid FROM pg_am WHERE amname = 'gist') FROM pg_opclass WHERE opcname = 'span_ops';
SQL
)" \
   'NOTICE:  return type span is only a shell NOTICE:  argument type span is only a shell span_ops|f' \
   'a base type in Lua and its GiST class'

ok "$(s <<'SQL'
CREATE TABLE sp (id int PRIMARY KEY, s span);
INSERT INTO sp SELECT i, (((i * 7) % 1000)::text || ',' || ((i * 7) % 1000 + i % 20)::text)::span FROM generate_series(1, 2000) i;
INSERT INTO sp VALUES (0, NULL);
CREATE INDEX sp_s ON sp USING gist (s);
SELECT count(*) FROM sp WHERE s && '500,510';
SELECT count(*) FROM sp WHERE s @> '500,502';
SET enable_indexscan = off; SET enable_bitmapscan = off;
SELECT count(*) FROM sp WHERE s && '500,510';
SELECT count(*) FROM sp WHERE s @> '500,502';
RESET enable_indexscan; RESET enable_bitmapscan;
EXPLAIN (COSTS OFF) SELECT count(*) FROM sp WHERE s && '500,510';
SELECT string_agg((s <-> '500,500')::text, ',' ORDER BY s <-> '500,500', id) FROM (SELECT id, s FROM sp ORDER BY s <-> '500,500' LIMIT 8) x;
EXPLAIN (COSTS OFF) SELECT id FROM sp ORDER BY s <-> '500,500' LIMIT 8;
SQL
)" \
   '44 16 44 16 Aggregate   ->  Bitmap Heap Scan on sp         Recheck Cond: (s && '\''500,510'\''::span)         ->  Bitmap Index Scan on sp_s               Index Cond: (s && '\''500,510'\''::span) 0,0,0,0,0,0,0,0 Limit   ->  Index Scan using sp_s on sp         Order By: (s <-> '\''500,500'\''::span)' \
   'an index over existing rows, searched, and the same answers without it'

ok "$(s <<'SQL'
INSERT INTO sp SELECT i, (((i * 13) % 1000)::text || ',' || ((i * 13) % 1000 + 3)::text)::span FROM generate_series(2001, 3000) i;
DELETE FROM sp WHERE id % 3 = 0;
UPDATE sp SET s = '505,506' WHERE id % 7 = 1;
BEGIN; DELETE FROM sp WHERE id < 1500; INSERT INTO sp VALUES (5000, '500,600'); ROLLBACK;
SELECT count(*) FROM sp WHERE s && '500,510';
SELECT count(*) FROM sp WHERE s @> '505,506';
SELECT string_agg((s <-> '1100,1100')::text, ',') FROM (SELECT s FROM sp ORDER BY s <-> '1100,1100' LIMIT 6) x;
SET enable_indexscan = off; SET enable_bitmapscan = off;
SELECT count(*) FROM sp WHERE s && '500,510';
SELECT count(*) FROM sp WHERE s @> '505,506';
SELECT string_agg((s <-> '1100,1100')::text, ',') FROM (SELECT s FROM sp ORDER BY s <-> '1100,1100' LIMIT 6) x;
RESET enable_indexscan; RESET enable_bitmapscan;
SQL
)" \
   '313 293 84,88,88,92,92,92 313 293 84,88,88,92,92,92' \
   'changes after the index: inserts that split, deletes, updates, a rollback'

ok "$(s <<'SQL' | sed 's/LINE [^^]*^ *//g'
CREATE OPERATOR CLASS bad1 FOR TYPE span USING gist AS OPERATOR 1 &&, FUNCTION 1 span_consistent;
CREATE OPERATOR CLASS bad2 FOR TYPE span USING gist AS OPERATOR 1 &&, FUNCTION 1 span_union;
CREATE OPERATOR CLASS bad3 FOR TYPE int4 USING gist AS OPERATOR 1 =;
CREATE INDEX ON sp USING gist (s, s);
CREATE TABLE sp2 (a span, b span, EXCLUDE USING gist (a WITH &&, b WITH &&));
CREATE OPERATOR <<<< (FUNCTION = span_overlaps, LEFTARG = span, RIGHTARG = span, COMMUTATOR = <<<<);
CREATE TABLE sp3 (a span, EXCLUDE USING gist (a WITH <<<<));
SQL
)" \
   'ERROR:  operator class "bad1" of access method gist is missing support function 2 ERROR:  gist support function 1 of a class in Lua is consistent(key, query, strategy, leaf) returns boolean over span ERROR:  operator classes for access method "gist" are supported for base types CREATE TYPE made ERROR:  an index of operator class "span_ops" in Lua is over one column or expression ERROR:  an index of operator class "span_ops" in Lua is over one column or expression ERROR:  operator <<<<(span,span) is not a member of operator family "span_ops" DETAIL:  The exclusion operator must be related to the index operator class for the constraint.' \
   'what a GiST class in Lua refuses'

# EXCLUDE, a partial index and an expression index over a class in Lua, as Postgres runs them over a class in C.
ok "$(s <<'SQL' | sed 's/LINE [^^]*^ *//g'
CREATE TABLE lx (id int, s span, EXCLUDE USING gist (s WITH &&));
INSERT INTO lx VALUES (1, '1,5'), (2, '10,20');
INSERT INTO lx VALUES (3, '4,8');
INSERT INTO lx VALUES (3, '6,8');
UPDATE lx SET s = '15,30' WHERE id = 3;
UPDATE lx SET s = '0,5' WHERE id = 1;
INSERT INTO lx VALUES (4, '100,200') ON CONFLICT DO NOTHING;
INSERT INTO lx VALUES (5, '150,160') ON CONFLICT DO NOTHING;
INSERT INTO lx SELECT 1000 + g, ((g * 300)::text || ',' || (g * 300 + 100)::text)::span FROM generate_series(1, 300) g;
INSERT INTO lx VALUES (6, '45050,45060');
SELECT string_agg(id || ':' || s::text, ' ' ORDER BY id) FROM lx WHERE id < 1000;
SELECT count(*) FROM lx;
SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'lx'::regclass;
CREATE TABLE lxd (id int, s span, EXCLUDE USING gist (s WITH &&) DEFERRABLE INITIALLY DEFERRED);
BEGIN; INSERT INTO lxd VALUES (1, '1,5'), (2, '3,4'); UPDATE lxd SET s = '7,9' WHERE id = 2; COMMIT;
BEGIN; INSERT INTO lxd VALUES (3, '8,8'); COMMIT;
SELECT string_agg(s::text, ' ' ORDER BY id) FROM lxd;
ALTER TABLE lxd ADD CONSTRAINT lxd_twice EXCLUDE USING gist (s WITH &&);
INSERT INTO lxd VALUES (4, '1,1');
CREATE TABLE lxe (lo int, hi int);
INSERT INTO lxe VALUES (1, 5), (3, 9);
ALTER TABLE lxe ADD EXCLUDE USING gist (mkspan(lo, hi) WITH &&);
DELETE FROM lxe WHERE lo = 3;
ALTER TABLE lxe ADD EXCLUDE USING gist (mkspan(lo, hi) WITH &&);
INSERT INTO lxe VALUES (4, 7);
INSERT INTO lxe VALUES (6, 7);
SQL
)" \
   'ERROR:  conflicting key value violates exclusion constraint "lx_s_excl" DETAIL:  Key (s)=(4,8) conflicts with existing key (s)=(1,5). ERROR:  conflicting key value violates exclusion constraint "lx_s_excl" DETAIL:  Key (s)=(15,30) conflicts with existing key (s)=(10,20). ERROR:  conflicting key value violates exclusion constraint "lx_s_excl" DETAIL:  Key (s)=(45050,45060) conflicts with existing key (s)=(45000,45100). 1:0,5 2:10,20 3:6,8 4:100,200 304 EXCLUDE USING gist (s WITH &&) ERROR:  conflicting key value violates exclusion constraint "lxd_s_excl" DETAIL:  Key (s)=(8,8) conflicts with existing key (s)=(7,9). 1,5 7,9 ERROR:  conflicting key value violates exclusion constraint "lxd_twice" DETAIL:  Key (s)=(1,1) conflicts with existing key (s)=(1,5). ERROR:  could not create exclusion constraint "lxe_mkspan_excl" DETAIL:  Key (mkspan(lo, hi))=(1,5) conflicts with key (mkspan(lo, hi))=(3,9). ERROR:  conflicting key value violates exclusion constraint "lxe_mkspan_excl" DETAIL:  Key (mkspan(lo, hi))=(4,7) conflicts with existing key (mkspan(lo, hi))=(1,5).' \
   'EXCLUDE over a class in Lua: 23P01 on overlap, an UPDATE against itself, ON CONFLICT DO NOTHING, deferred, added later, over an expression'

ok "$(s <<'SQL'
CREATE TABLE lp (id int, lo int, hi int, s span);
INSERT INTO lp SELECT i, i * 7 % 1000, i * 7 % 1000 + i % 15, ((i * 7 % 1000)::text || ',' || (i * 7 % 1000 + i % 15)::text)::span FROM generate_series(1, 1500) i;
CREATE INDEX lp_s ON lp USING gist (s) WHERE id % 2 = 0;
CREATE INDEX lp_e ON lp USING gist (mkspan(lo, hi));
INSERT INTO lp VALUES (2000, 120, 121, '120,121'), (2001, 120, 121, '120,121');
UPDATE lp SET id = id + 1, lo = lo + 1 WHERE id IN (2, 3, 40, 41);
DELETE FROM lp WHERE id % 13 = 0;
SET enable_seqscan = off;
SELECT count(*) FROM lp WHERE s && '100,140' AND id % 2 = 0;
SELECT count(*) FROM lp WHERE mkspan(lo, hi) && '100,140';
EXPLAIN (COSTS OFF) SELECT count(*) FROM lp WHERE s && '100,140' AND id % 2 = 0;
EXPLAIN (COSTS OFF) SELECT count(*) FROM lp WHERE mkspan(lo, hi) && '100,140';
RESET enable_seqscan; SET enable_indexscan = off; SET enable_bitmapscan = off;
SELECT count(*) FROM lp WHERE s && '100,140' AND id % 2 = 0;
SELECT count(*) FROM lp WHERE mkspan(lo, hi) && '100,140';
SQL
)" "$(s <<'SQL'
SET enable_indexscan = off; SET enable_bitmapscan = off;
SELECT count(*) FROM lp WHERE s && '100,140' AND id % 2 = 0;
SELECT count(*) FROM lp WHERE mkspan(lo, hi) && '100,140';
SELECT 'Aggregate   ->  Bitmap Heap Scan on lp         Recheck Cond: ((s && ''100,140''::span) AND ((id % 2) = 0))         ->  Bitmap Index Scan on lp_s               Index Cond: (s && ''100,140''::span)';
SELECT 'Aggregate   ->  Bitmap Heap Scan on lp         Recheck Cond: (mkspan(lo, hi) && ''100,140''::span)         ->  Bitmap Index Scan on lp_e               Index Cond: (mkspan(lo, hi) && ''100,140''::span)';
SELECT count(*) FROM lp WHERE s && '100,140' AND id % 2 = 0;
SELECT count(*) FROM lp WHERE mkspan(lo, hi) && '100,140';
SQL
)" 'a partial and an expression index over a class in Lua: used, and finding what a scan finds after changes'



# ── a restart: the gist indexes, the exclusion and the class in Lua come back ──────────────────────────────────────
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" >/dev/null || { echo "  FAIL: the runtime does not answer after a restart"; exit 1; }
ok "$(s <<'SQL'
SET enable_seqscan = off;
SELECT count(*) FROM sp WHERE s && '500,510';
SELECT count(*) FROM gr WHERE r && int4range(100, 120);
EXPLAIN (COSTS OFF) SELECT count(*) FROM sp WHERE s && '500,510';
INSERT INTO booking VALUES (1, '[2,3)');
INSERT INTO sp VALUES (7000, '505,506');
SELECT count(*) FROM sp WHERE s && '500,510';
RESET enable_seqscan; SET enable_indexscan = off; SET enable_bitmapscan = off;
SELECT count(*) FROM sp WHERE s && '500,510';
SELECT count(*) FROM gr WHERE r && int4range(100, 120);
SQL
)" '313 136 Aggregate   ->  Bitmap Heap Scan on sp         Recheck Cond: (s && '\''500,510'\''::span)         ->  Bitmap Index Scan on sp_s               Index Cond: (s && '\''500,510'\''::span) ERROR:  conflicting key value violates exclusion constraint "no_double" DETAIL:  Key (room, during)=(1, [2,3)) conflicts with existing key (room, during)=(1, [1,5)). 314 314 136' 'a restart: the indexes read as before, the exclusion refuses, the Lua class still serves its index'

CONN="host=127.0.0.1 port=$P user=postgres dbname=postgres"

# ── SERIALIZABLE write skew over GiST reads: of two writers that each read where the other writes, one ends ─────────
s <<'SQL' >/dev/null
CREATE TABLE sg (r int4range); CREATE INDEX ON sg USING gist (r);
INSERT INTO sg SELECT int4range(i * 10, i * 10 + 5) FROM generate_series(1, 3000) i;
CREATE TABLE spt (p point); CREATE INDEX ON spt USING gist (p);
INSERT INTO spt SELECT point(i % 100, i / 100) FROM generate_series(1, 5000) i;
SQL
# skew <read A> <write A> <read B> <write B>: the two interleaved; prints how many of them could not serialize.
skew() {
    rm -f "$T/fa" "$T/fb"; mkfifo "$T/fa" "$T/fb"
    timeout 60 "$PSQL" -XAtq "$CONN" < "$T/fa" > "$T/oa" 2>&1 & local pa=$!
    timeout 60 "$PSQL" -XAtq "$CONN" < "$T/fb" > "$T/ob" 2>&1 & local pb=$!
    exec 3>"$T/fa" 4>"$T/fb"
    echo "BEGIN ISOLATION LEVEL SERIALIZABLE; $1;" >&3; sleep 0.3
    echo "BEGIN ISOLATION LEVEL SERIALIZABLE; $3;" >&4; sleep 0.3
    echo "$2;" >&3; sleep 0.3
    echo "$4;" >&4; sleep 0.3
    echo "COMMIT;" >&3; sleep 0.3
    echo "COMMIT;" >&4; sleep 0.3
    exec 3>&- 4>&-; wait "$pa" "$pb"
    cat "$T/oa" "$T/ob" | grep -c "could not serialize access due to read/write dependencies"
}
ok "$(skew "SELECT count(*) FROM sg WHERE r && '[100,200)'" "INSERT INTO sg VALUES ('[150,151)')" \
           "SELECT count(*) FROM sg WHERE r && '[140,160)'" "INSERT INTO sg VALUES ('[152,153)')")" 1 \
   'write skew over overlapping range reads through gist: one side 40001'
ok "$(skew "SELECT count(*) FROM sg WHERE r && '[100,120)'" "INSERT INTO sg VALUES ('[20000,20001)')" \
           "SELECT count(*) FROM sg WHERE r && '[25000,25020)'" "INSERT INTO sg VALUES ('[29000,29001)')")" 0 \
   'range reads far apart: both commit, the predicate is the cells read and not the index'
ok "$(skew "SELECT count(*) FROM spt WHERE p <@ box '(10,10),(20,20)'" "INSERT INTO spt VALUES (point(15.5,15.5))" \
           "SELECT count(*) FROM spt WHERE p <@ box '(12,12),(18,18)'" "INSERT INTO spt VALUES (point(16.5,16.5))")" 1 \
   'write skew over overlapping box reads of points: one side 40001'
ok "$(skew "SELECT count(*) FROM spt WHERE p <@ box '(1,1),(3,3)'" "INSERT INTO spt VALUES (point(90.5,40.5))" \
           "SELECT count(*) FROM spt WHERE p <@ box '(80,10),(82,12)'" "INSERT INTO spt VALUES (point(2.5,45.5))")" 0 \
   'box reads far apart: both commit'
ok "$(skew "SELECT count(*) FROM (SELECT p FROM spt ORDER BY p <-> point(50.2,20.2) LIMIT 3) x" "INSERT INTO spt VALUES (point(50.3,20.3))" \
           "SELECT count(*) FROM (SELECT p FROM spt ORDER BY p <-> point(50.25,20.25) LIMIT 3) x" "INSERT INTO spt VALUES (point(50.21,20.21))")" 1 \
   'write skew over KNN reads: one side 40001'
ok "$(skew "SELECT count(*) FROM sp WHERE s && '500,510'" "INSERT INTO sp VALUES (9001, '505,506')" \
           "SELECT count(*) FROM sp WHERE s && '503,508'" "INSERT INTO sp VALUES (9002, '504,505')")" 1 \
   'write skew over reads of a Lua class: one side 40001'
ok "$(skew "SELECT count(*) FROM sp WHERE s && '100,105'" "INSERT INTO sp VALUES (9003, '300,301')" \
           "SELECT count(*) FROM sp WHERE s && '700,705'" "INSERT INTO sp VALUES (9004, '900,901')")" 0 \
   'reads of a Lua class far apart: both commit'

# ── EXCLUDE writers: one waits for an uncommitted row its value may conflict with, never for a far one ──────────────
s <<'SQL' >/dev/null
CREATE TABLE xw (r int4range, EXCLUDE USING gist (r WITH &&));
CREATE TABLE xb (room int, r int4range, EXCLUDE USING gist (room WITH =, r WITH &&));
SQL
# waits <table> <held> <then> <value>: "<ms> <answer>" of an insert of <value> while another transaction holds <held>
# for 1.5 s and then ends with <then>.
waits() {
    printf 'BEGIN;\nINSERT INTO %s VALUES %s;\nSELECT pg_sleep(1.5);\n%s;\n' "$1" "$2" "$3" | s >/dev/null &
    local h=$!
    sleep 0.3
    local t0; t0=$(date +%s%N)
    local out; out=$(echo "INSERT INTO $1 VALUES $4" | s)
    local ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    wait "$h"
    echo "$([ "$ms" -ge 900 ] && echo waited || echo direct) ${out%%DETAIL*}"
}
ok "$(waits xw "('[1,5)')" COMMIT "('[3,8)')")" \
   'waited ERROR:  conflicting key value violates exclusion constraint "xw_r_excl" ' \
   'an overlapping writer waits for the holder, then 23P01 at its commit'
ok "$(waits xw "('[10,15)')" ROLLBACK "('[12,18)')")" 'waited ' 'an overlapping writer waits, then inserts after the rollback'
ok "$(waits xw "('[100,105)')" COMMIT "('[5000,5005)')")" 'direct ' 'a far writer does not wait'
ok "$(waits xb "(1, '[1,5)')" COMMIT "(2, '[1,5)')")" 'direct ' 'another room in the same period does not wait'
ok "$(waits xb "(3, '[1,5)')" COMMIT "(3, '[4,9)')")" \
   'waited ERROR:  conflicting key value violates exclusion constraint "xb_room_r_excl" ' \
   'the same room, overlapping: waits, then 23P01'
ok "$(waits lx "(20, '500,505')" COMMIT "(21, '503,509')")" \
   'waited ERROR:  conflicting key value violates exclusion constraint "lx_s_excl" ' \
   'EXCLUDE over a class in Lua: an overlapping writer waits for the holder, then 23P01'
ok "$(waits lx "(22, '820,825')" ROLLBACK "(23, '823,829')")" 'waited ' 'and inserts after a rollback'


# ── writers of one Lua index at once: none waits for another's open transaction, the tree finds what a scan finds ──
s <<'SQL' >/dev/null
CREATE TABLE lc (id int, s span);
CREATE INDEX lc_s ON lc USING gist (s);
INSERT INTO lc SELECT i, ((i * 7 % 3000)::text || ',' || (i * 7 % 3000 + i % 9)::text)::span FROM generate_series(1, 200) i;
SQL
ok "$(waits lc "(90001, '500,505')" COMMIT "(90002, '501,503')")" 'direct ' \
   'an insert into a Lua class'\''s index does not wait for another open insert there'
ok "$(waits lc "(90003, '1500,1505')" ROLLBACK "(90004, '2900,2903')")" 'direct ' \
   'nor for one far from it'
# Eight writers, each inserting one row at a time, five in a transaction now and then, and deleting and updating some.
pids=()
for w in 1 2 3 4 5 6 7 8; do
    for i in $(seq 1 150); do
        id=$((w * 10000 + i)); lo=$(( (w * 137 + i * 31) % 3000 )); hi=$((lo + i % 25))
        if [ $((i % 10)) = 0 ]; then
            echo "BEGIN; INSERT INTO lc SELECT $id * 10 + g, '$lo,$hi' FROM generate_series(1, 5) g; COMMIT;"
        else
            echo "INSERT INTO lc VALUES ($id, '$lo,$hi');"
        fi
        [ $((i % 7)) = 0 ] && echo "DELETE FROM lc WHERE id = $((id - 3));"
        [ $((i % 11)) = 0 ] && echo "UPDATE lc SET s = '$hi,$((hi + 40))' WHERE id = $((id - 5));"
    done | timeout 120 "$PSQL" -XAtq "$CONN" > "$T/lc.$w" 2>&1 &
    pids+=($!)
done
wait "${pids[@]}"
ok "$(cat "$T"/lc.? | grep -c ERROR)" 0 'eight writers at once: no error'
ok "$(s <<'SQL'
SET enable_seqscan = off;
SELECT count(*) FROM lc WHERE s && '100,140'; SELECT count(*) FROM lc WHERE s && '1700,1790'; SELECT count(*) FROM lc WHERE s @> '2500,2501'; SELECT count(*) FROM lc WHERE s && '-5,99999';
SELECT string_agg(id::text, ',' ORDER BY id) FROM (SELECT id FROM lc ORDER BY s <-> '1234,1234', id LIMIT 5) x;
RESET enable_seqscan; SET enable_indexscan = off; SET enable_bitmapscan = off;
SELECT count(*) FROM lc WHERE s && '100,140'; SELECT count(*) FROM lc WHERE s && '1700,1790'; SELECT count(*) FROM lc WHERE s @> '2500,2501'; SELECT count(*) FROM lc WHERE s && '-5,99999';
SELECT string_agg(id::text, ',' ORDER BY id) FROM (SELECT id FROM lc ORDER BY s <-> '1234,1234', id LIMIT 5) x;
SELECT count(*) FROM lc;
SQL
)" "$(s <<'SQL'
SET enable_indexscan = off; SET enable_bitmapscan = off;
SELECT count(*) FROM lc WHERE s && '100,140'; SELECT count(*) FROM lc WHERE s && '1700,1790'; SELECT count(*) FROM lc WHERE s @> '2500,2501'; SELECT count(*) FROM lc;
SELECT string_agg(id::text, ',' ORDER BY id) FROM (SELECT id FROM lc ORDER BY s <-> '1234,1234', id LIMIT 5) x;
SELECT count(*) FROM lc WHERE s && '100,140'; SELECT count(*) FROM lc WHERE s && '1700,1790'; SELECT count(*) FROM lc WHERE s @> '2500,2501'; SELECT count(*) FROM lc;
SELECT string_agg(id::text, ',' ORDER BY id) FROM (SELECT id FROM lc ORDER BY s <-> '1234,1234', id LIMIT 5) x;
SELECT count(*) FROM lc;
SQL
)" 'eight writers at once: the Lua tree finds what a scan finds, nearest included'

# ── kill -9 in the middle of inserts that split the gist trees: every acknowledged batch whole, the indexes whole ────
s <<'SQL' >/dev/null
CREATE TABLE kc (b int, r int4range, s span);
INSERT INTO kc SELECT 0, int4range(g * 37 % 5000, g * 37 % 5000 + g % 30 + 1), ((g * 37 % 5000)::text || ',' || (g * 37 % 5000 + g % 30)::text)::span FROM generate_series(1, 2000) g;
CREATE INDEX kc_r ON kc USING gist (r);
CREATE INDEX kc_s ON kc USING gist (s);
SQL
whole=1
for round in 1 2 3; do
    base=$((round * 1000))
    # Four writers at once, so the kill also finds splits of one transaction beside inserts of others.
    pids=()
    for w in 0 1 2 3; do
        for k in $(seq $((base + w * 100)) $((base + w * 100 + 74))); do
            echo "INSERT INTO kc SELECT $k, int4range(g * 41 % 5000 + $k % 7, g * 41 % 5000 + $k % 7 + g % 30 + 1), ((g * 41 % 5000 + $k % 7)::text || ',' || (g * 41 % 5000 + $k % 7 + g % 30)::text)::span FROM generate_series(1, 100) g; SELECT 'acked $k';"
        done | timeout 120 "$PSQL" -XAtq "$CONN" > "$T/acked.$round.$w" 2>&1 &
        pids+=($!)
    done
    sleep "1.$((RANDOM % 9))"
    WPID=$("$BIN" stats db 2>/dev/null | sed -n 's/^pid://p')
    [ -n "$WPID" ] && kill -9 "$WPID"
    wait "${pids[@]}"
    cat "$T/acked.$round".? > "$T/acked.$round"
    "$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
    sql_ready "$P" >/dev/null || { echo "  FAIL: no runtime after kill -9 round $round"; exit 1; }
    acked=$(sed -n 's/^acked //p' "$T/acked.$round" | paste -sd, -)
    nacked=$(sed -n 's/^acked //p' "$T/acked.$round" | wc -l)
    got=$(s <<SQL
SELECT count(*) FROM (SELECT b FROM kc GROUP BY b HAVING count(*) <> CASE WHEN b = 0 THEN 2000 ELSE 100 END) x;
SELECT count(DISTINCT b) FROM kc WHERE b IN (${acked:-(-1)});
SET enable_seqscan = off;
SELECT count(*) FROM kc WHERE r && '[1000,1100)'; SELECT count(*) FROM kc WHERE s && '1000,1100';
SELECT count(*) FROM kc WHERE r @> 4321; SELECT count(*) FROM kc WHERE s && '4321,4321';
RESET enable_seqscan; SET enable_indexscan = off; SET enable_bitmapscan = off;
SELECT count(*) FROM kc WHERE r && '[1000,1100)'; SELECT count(*) FROM kc WHERE s && '1000,1100';
SELECT count(*) FROM kc WHERE r @> 4321; SELECT count(*) FROM kc WHERE s && '4321,4321';
SQL
)
    read -r torn nfound i1 i2 i3 i4 q1 q2 q3 q4 <<<"$got"
    echo "  round $round: $nacked batches acknowledged, $nfound of them there, $torn torn; index $i1 $i2 $i3 $i4, scan $q1 $q2 $q3 $q4"
    if [ "$torn" != 0 ] || [ "$nfound" != "$nacked" ] || [ "$nacked" -lt 1 ] || [ "$i1 $i2 $i3 $i4" != "$q1 $q2 $q3 $q4" ]; then
        whole=0
    fi
done
ok "$whole" 1 'kill -9 inside inserts of four writers that split: every acknowledged batch whole, the gist and Lua trees find what a scan finds'
echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
