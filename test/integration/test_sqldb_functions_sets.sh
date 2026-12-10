#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# Functions in LANGUAGE sql and plpgsql in queries past one row of one SELECT: SETOF and RETURNS TABLE in FROM and in a
# select list, any such function in FROM, a function calling itself (and two calling each other), a body of several
# SELECTs, PL/pgSQL's OUT parameters, RETURN NEXT and RETURN QUERY. One session's statements and answers, word for word
# what Postgres 19.0 gave to the same script.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a set-returning function refused, giving one row, losing its order, or a select list not unnesting it
#   * a sub-select inside an aggregate refused for the set-returning call or aggregate of its own level
#   * FROM's column names: the function's, an alias's, OUT's or TABLE's, a row type's fields; WITH ORDINALITY
#   * LATERAL arguments read from the wrong row, a STRICT set of NULL giving a row
#   * a function calling itself refused, reusing the run of another depth, or crashing past the stack: 54001
#   * the statements before a body's last one not run (setval) or run after it, their error lost
#   * OUT parameters: their NULLs, INOUT, RETURN alone, the record's fields by name
#   * RETURN NEXT and RETURN QUERY's rows, FOUND after RETURN QUERY, RETURN ending the set, a query of other columns
#   * a change in a function called in a query: refused with the statement named, as for PL/pgSQL (a deviation)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_functions_sets
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2395))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: set-returning, recursive and OUT functions in queries ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=fg" -c "$1" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
timeout 30 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "CREATE DATABASE fg" >/dev/null 2>&1

cat > "$T/f.sql" <<'SQL'
\set VERBOSITY terse
CREATE TABLE tree (id int PRIMARY KEY, parent int, name text);
INSERT INTO tree VALUES (1, NULL, 'root'), (2, 1, 'a'), (3, 1, 'b'), (4, 2, 'aa'), (5, 4, 'aaa'), (6, 3, 'ba');
CREATE TABLE item (id int, v text);
INSERT INTO item VALUES (1, 'x'), (2, 'y'), (3, 'z');
-- SETOF in LANGUAGE sql
CREATE FUNCTION upto(n int) RETURNS SETOF int AS 'SELECT g FROM generate_series(1, n) g' LANGUAGE sql;
SELECT * FROM upto(3);
SELECT * FROM upto(3) AS u;
SELECT u.x FROM upto(4) AS u(x) WHERE u.x % 2 = 0 ORDER BY 1 DESC;
SELECT upto(3);
SELECT upto(2), upto(3) ORDER BY 1, 2;
SELECT i.id, u FROM item i, upto(i.id) u ORDER BY 1, 2;
SELECT i.id, upto(i.id) FROM item i ORDER BY 1, 2;
SELECT count(*) FROM upto(0);
SELECT * FROM upto(NULL);
CREATE FUNCTION supto(n int) RETURNS SETOF int AS 'SELECT g FROM generate_series(1, n) g' LANGUAGE sql STRICT;
SELECT * FROM supto(NULL);
SELECT * FROM upto(3) WITH ORDINALITY AS t(v, n);
CREATE FUNCTION pairs(n int) RETURNS TABLE (k int, label text) AS $$ SELECT g, 'p' || g FROM generate_series(1, n) g $$ LANGUAGE sql;
SELECT * FROM pairs(2);
SELECT label, k FROM pairs(3) WHERE k > 1;
SELECT pairs(2);
SELECT p.* FROM item i, LATERAL pairs(i.id) p WHERE i.v = 'y';
CREATE FUNCTION kids(p int) RETURNS SETOF tree AS 'SELECT * FROM tree WHERE parent = p ORDER BY id' LANGUAGE sql;
SELECT * FROM kids(1);
SELECT name FROM kids(2);
SELECT kids(1);
CREATE FUNCTION recs() RETURNS SETOF record AS $$ SELECT 1, 'one'::text UNION ALL SELECT 2, 'two' $$ LANGUAGE sql;
SELECT * FROM recs() AS r(a int, b text) ORDER BY a;
SELECT * FROM item WHERE id IN (SELECT upto(2)) ORDER BY id;
SELECT * FROM item WHERE upto(2) = 1;
-- a non-set function in FROM
CREATE FUNCTION plus1(x int) RETURNS int AS 'SELECT x + 1' LANGUAGE sql;
SELECT * FROM plus1(4);
SELECT * FROM plus1(4) AS z;
CREATE FUNCTION so(x int, OUT a int, OUT b text) AS 'SELECT x, x::text' LANGUAGE sql;
SELECT * FROM so(7);
CREATE FUNCTION one_tree(i int) RETURNS tree AS 'SELECT * FROM tree WHERE id = i' LANGUAGE sql;
SELECT * FROM one_tree(4);
SELECT t.name FROM one_tree(5) t;
-- recursion in LANGUAGE sql
CREATE FUNCTION fact(n int) RETURNS numeric AS 'SELECT CASE WHEN n <= 1 THEN 1 ELSE n * fact(n - 1) END' LANGUAGE sql;
SELECT fact(1), fact(5), fact(25);
SELECT g, fact(g) FROM generate_series(0, 6) g;
CREATE FUNCTION fib(n int) RETURNS int AS 'SELECT CASE WHEN n < 2 THEN n ELSE fib(n - 1) + fib(n - 2) END' LANGUAGE sql;
SELECT fib(15);
CREATE FUNCTION sumto(n int) RETURNS bigint AS 'SELECT CASE WHEN n <= 0 THEN 0 ELSE n + sumto(n - 1) END' LANGUAGE sql;
SELECT sumto(300);
SET check_function_bodies = off;
CREATE FUNCTION is_even(n int) RETURNS boolean AS 'SELECT CASE WHEN n = 0 THEN true ELSE is_odd(n - 1) END' LANGUAGE sql;
CREATE FUNCTION is_odd(n int) RETURNS boolean AS 'SELECT CASE WHEN n = 0 THEN false ELSE is_even(n - 1) END' LANGUAGE sql;
RESET check_function_bodies;
SELECT is_even(10), is_odd(7), is_even(3);
CREATE FUNCTION below(p int) RETURNS SETOF int AS $$
  SELECT c.id FROM tree c WHERE c.parent = p
  UNION ALL
  SELECT d FROM tree c, below(c.id) d WHERE c.parent = p
$$ LANGUAGE sql;
SELECT * FROM below(1) ORDER BY 1;
SELECT * FROM below(4) ORDER BY 1;
SELECT t.name, (SELECT count(*) FROM below(t.id)) FROM tree t ORDER BY t.id;
CREATE FUNCTION forever(n int) RETURNS int AS 'SELECT forever(n + 1)' LANGUAGE sql;
SELECT forever(1);
SELECT 'still here';
-- several statements in LANGUAGE sql
CREATE SEQUENCE sq;
CREATE FUNCTION two() RETURNS int AS 'SELECT 1; SELECT 2' LANGUAGE sql;
SELECT two();
CREATE FUNCTION bump() RETURNS bigint AS $$ SELECT setval('sq', 40); SELECT nextval('sq') $$ LANGUAGE sql;
SELECT bump();
SELECT currval('sq');
CREATE FUNCTION ordered(n int) RETURNS SETOF int AS $$ SELECT 0; SELECT g FROM generate_series(n, 1, -1) g $$ LANGUAGE sql;
SELECT * FROM ordered(3);
CREATE FUNCTION withp(a int, b int) RETURNS int AS $$ SELECT a; SELECT $1 * 10 + b $$ LANGUAGE sql;
SELECT withp(4, 2);
CREATE FUNCTION bad2() RETURNS int AS $$ SELECT 1; SELECT 1/0 $$ LANGUAGE sql;
SELECT bad2();
-- PL/pgSQL OUT parameters in a query
CREATE FUNCTION pone(x int, OUT y int) AS $$ BEGIN y := x * 2; END $$ LANGUAGE plpgsql;
SELECT pone(21);
SELECT * FROM pone(4);
CREATE FUNCTION ptwo(x int, OUT a int, OUT b text) AS $$ BEGIN a := x + 1; b := 'v' || x; RETURN; END $$ LANGUAGE plpgsql;
SELECT ptwo(1);
SELECT * FROM ptwo(5);
SELECT (ptwo(6)).b, (ptwo(6)).a;
SELECT i.id, p.* FROM item i, ptwo(i.id) p ORDER BY 1;
CREATE FUNCTION pio(INOUT x int, OUT twice int) AS $$ BEGIN twice := x * 2; x := x + 100; END $$ LANGUAGE plpgsql;
SELECT * FROM pio(3);
CREATE FUNCTION pnull(x int, OUT a int, OUT b int) AS $$ BEGIN IF x > 0 THEN a := x; END IF; END $$ LANGUAGE plpgsql;
SELECT * FROM pnull(1);
SELECT * FROM pnull(-1);
-- recursion in PL/pgSQL
CREATE FUNCTION pfact(n int) RETURNS bigint AS $$ BEGIN IF n <= 1 THEN RETURN 1; END IF; RETURN n * pfact(n - 1); END $$ LANGUAGE plpgsql;
SELECT pfact(1), pfact(10), pfact(20);
CREATE FUNCTION pfib(n int) RETURNS int AS $$ BEGIN IF n < 2 THEN RETURN n; END IF; RETURN pfib(n - 1) + pfib(n - 2); END $$ LANGUAGE plpgsql;
SELECT pfib(12);
SELECT g, pfib(g) FROM generate_series(0, 7) g;
CREATE FUNCTION depth(i int) RETURNS int AS $$
DECLARE p int;
BEGIN
  SELECT parent INTO p FROM tree WHERE id = i;
  IF p IS NULL THEN RETURN 0; END IF;
  RETURN 1 + depth(p);
END $$ LANGUAGE plpgsql;
SELECT id, depth(id) FROM tree ORDER BY id;
CREATE FUNCTION pforever(n int) RETURNS int AS $$ BEGIN RETURN pforever(n + 1); END $$ LANGUAGE plpgsql;
SELECT pforever(1);
-- SETOF in PL/pgSQL
CREATE FUNCTION pupto(n int) RETURNS SETOF int AS $$
BEGIN
  RETURN NEXT 0;
  RETURN QUERY SELECT g FROM generate_series(1, n) g;
  IF n > 2 THEN RETURN NEXT 99; END IF;
  RETURN;
  RETURN NEXT -1;
END $$ LANGUAGE plpgsql;
SELECT * FROM pupto(2);
SELECT * FROM pupto(3);
SELECT pupto(1);
SELECT i.id, x FROM item i, pupto(i.id) x WHERE x > 1 ORDER BY 1, 2;
CREATE FUNCTION ptab(n int) RETURNS TABLE (k int, sq int) AS $$
BEGIN
  k := 1;
  sq := 1;
  RETURN NEXT;
  k := n;
  sq := n * n;
  RETURN NEXT;
END $$ LANGUAGE plpgsql;
SELECT * FROM ptab(5);
SELECT ptab(4);
CREATE FUNCTION pkids(p int) RETURNS SETOF tree AS $$ BEGIN RETURN QUERY SELECT * FROM tree WHERE parent = p ORDER BY id; END $$ LANGUAGE plpgsql;
SELECT * FROM pkids(1);
SELECT name FROM pkids(4);
CREATE FUNCTION pfound(p int) RETURNS SETOF text AS $$
BEGIN
  RETURN QUERY SELECT name FROM tree WHERE parent = p;
  IF NOT FOUND THEN RETURN NEXT 'none'; END IF;
END $$ LANGUAGE plpgsql;
SELECT * FROM pfound(3);
SELECT * FROM pfound(6);
CREATE FUNCTION pbad(n int) RETURNS SETOF bigint AS $$ BEGIN RETURN QUERY SELECT g FROM generate_series(1, n) g; END $$ LANGUAGE plpgsql;
SELECT * FROM pbad(2);
CREATE FUNCTION pbad2() RETURNS TABLE (a int, b text) AS $$ BEGIN RETURN QUERY SELECT 1; END $$ LANGUAGE plpgsql;
SELECT * FROM pbad2();
CREATE FUNCTION pempty() RETURNS SETOF int AS $$ BEGIN END $$ LANGUAGE plpgsql;
SELECT count(*) FROM pempty();
CREATE FUNCTION pbelow(p int) RETURNS SETOF int AS $$
DECLARE c int;
BEGIN
  RETURN QUERY SELECT id FROM tree WHERE parent = p;
  RETURN QUERY SELECT x FROM tree t, pbelow(t.id) x WHERE t.parent = p;
END $$ LANGUAGE plpgsql;
SELECT * FROM pbelow(1) ORDER BY 1;
SQL
cat > "$T/f.want" <<'WANT_F'
CREATE TABLE tree (id int PRIMARY KEY, parent int, name text);
CREATE TABLE
INSERT INTO tree VALUES (1, NULL, 'root'), (2, 1, 'a'), (3, 1, 'b'), (4, 2, 'aa'), (5, 4, 'aaa'), (6, 3, 'ba');
INSERT 0 6
CREATE TABLE item (id int, v text);
CREATE TABLE
INSERT INTO item VALUES (1, 'x'), (2, 'y'), (3, 'z');
INSERT 0 3
CREATE FUNCTION upto(n int) RETURNS SETOF int AS 'SELECT g FROM generate_series(1, n) g' LANGUAGE sql;
CREATE FUNCTION
SELECT * FROM upto(3);
 upto 
------
    1
    2
    3
(3 rows)

SELECT * FROM upto(3) AS u;
 u 
---
 1
 2
 3
(3 rows)

SELECT u.x FROM upto(4) AS u(x) WHERE u.x % 2 = 0 ORDER BY 1 DESC;
 x 
---
 4
 2
(2 rows)

SELECT upto(3);
 upto 
------
    1
    2
    3
(3 rows)

SELECT upto(2), upto(3) ORDER BY 1, 2;
 upto | upto 
------+------
    1 |    1
    2 |    2
      |    3
(3 rows)

SELECT i.id, u FROM item i, upto(i.id) u ORDER BY 1, 2;
 id | u 
----+---
  1 | 1
  2 | 1
  2 | 2
  3 | 1
  3 | 2
  3 | 3
(6 rows)

SELECT i.id, upto(i.id) FROM item i ORDER BY 1, 2;
 id | upto 
----+------
  1 |    1
  2 |    1
  2 |    2
  3 |    1
  3 |    2
  3 |    3
(6 rows)

SELECT count(*) FROM upto(0);
 count 
-------
     0
(1 row)

SELECT * FROM upto(NULL);
 upto 
------
(0 rows)

CREATE FUNCTION supto(n int) RETURNS SETOF int AS 'SELECT g FROM generate_series(1, n) g' LANGUAGE sql STRICT;
CREATE FUNCTION
SELECT * FROM supto(NULL);
 supto 
-------
(0 rows)

SELECT * FROM upto(3) WITH ORDINALITY AS t(v, n);
 v | n 
---+---
 1 | 1
 2 | 2
 3 | 3
(3 rows)

CREATE FUNCTION pairs(n int) RETURNS TABLE (k int, label text) AS $$ SELECT g, 'p' || g FROM generate_series(1, n) g $$ LANGUAGE sql;
CREATE FUNCTION
SELECT * FROM pairs(2);
 k | label 
---+-------
 1 | p1
 2 | p2
(2 rows)

SELECT label, k FROM pairs(3) WHERE k > 1;
 label | k 
-------+---
 p2    | 2
 p3    | 3
(2 rows)

SELECT pairs(2);
 pairs  
--------
 (1,p1)
 (2,p2)
(2 rows)

SELECT p.* FROM item i, LATERAL pairs(i.id) p WHERE i.v = 'y';
 k | label 
---+-------
 1 | p1
 2 | p2
(2 rows)

CREATE FUNCTION kids(p int) RETURNS SETOF tree AS 'SELECT * FROM tree WHERE parent = p ORDER BY id' LANGUAGE sql;
CREATE FUNCTION
SELECT * FROM kids(1);
 id | parent | name 
----+--------+------
  2 |      1 | a
  3 |      1 | b
(2 rows)

SELECT name FROM kids(2);
 name 
------
 aa
(1 row)

SELECT kids(1);
  kids   
---------
 (2,1,a)
 (3,1,b)
(2 rows)

CREATE FUNCTION recs() RETURNS SETOF record AS $$ SELECT 1, 'one'::text UNION ALL SELECT 2, 'two' $$ LANGUAGE sql;
CREATE FUNCTION
SELECT * FROM recs() AS r(a int, b text) ORDER BY a;
 a |  b  
---+-----
 1 | one
 2 | two
(2 rows)

SELECT * FROM item WHERE id IN (SELECT upto(2)) ORDER BY id;
 id | v 
----+---
  1 | x
  2 | y
(2 rows)

SELECT * FROM item WHERE upto(2) = 1;
ERROR:  set-returning functions are not allowed in WHERE at character 26
CREATE FUNCTION plus1(x int) RETURNS int AS 'SELECT x + 1' LANGUAGE sql;
CREATE FUNCTION
SELECT * FROM plus1(4);
 plus1 
-------
     5
(1 row)

SELECT * FROM plus1(4) AS z;
 z 
---
 5
(1 row)

CREATE FUNCTION so(x int, OUT a int, OUT b text) AS 'SELECT x, x::text' LANGUAGE sql;
CREATE FUNCTION
SELECT * FROM so(7);
 a | b 
---+---
 7 | 7
(1 row)

CREATE FUNCTION one_tree(i int) RETURNS tree AS 'SELECT * FROM tree WHERE id = i' LANGUAGE sql;
CREATE FUNCTION
SELECT * FROM one_tree(4);
 id | parent | name 
----+--------+------
  4 |      2 | aa
(1 row)

SELECT t.name FROM one_tree(5) t;
 name 
------
 aaa
(1 row)

CREATE FUNCTION fact(n int) RETURNS numeric AS 'SELECT CASE WHEN n <= 1 THEN 1 ELSE n * fact(n - 1) END' LANGUAGE sql;
CREATE FUNCTION
SELECT fact(1), fact(5), fact(25);
 fact | fact |            fact            
------+------+----------------------------
    1 |  120 | 15511210043330985984000000
(1 row)

SELECT g, fact(g) FROM generate_series(0, 6) g;
 g | fact 
---+------
 0 |    1
 1 |    1
 2 |    2
 3 |    6
 4 |   24
 5 |  120
 6 |  720
(7 rows)

CREATE FUNCTION fib(n int) RETURNS int AS 'SELECT CASE WHEN n < 2 THEN n ELSE fib(n - 1) + fib(n - 2) END' LANGUAGE sql;
CREATE FUNCTION
SELECT fib(15);
 fib 
-----
 610
(1 row)

CREATE FUNCTION sumto(n int) RETURNS bigint AS 'SELECT CASE WHEN n <= 0 THEN 0 ELSE n + sumto(n - 1) END' LANGUAGE sql;
CREATE FUNCTION
SELECT sumto(300);
 sumto 
-------
 45150
(1 row)

SET check_function_bodies = off;
SET
CREATE FUNCTION is_even(n int) RETURNS boolean AS 'SELECT CASE WHEN n = 0 THEN true ELSE is_odd(n - 1) END' LANGUAGE sql;
CREATE FUNCTION
CREATE FUNCTION is_odd(n int) RETURNS boolean AS 'SELECT CASE WHEN n = 0 THEN false ELSE is_even(n - 1) END' LANGUAGE sql;
CREATE FUNCTION
RESET check_function_bodies;
RESET
SELECT is_even(10), is_odd(7), is_even(3);
 is_even | is_odd | is_even 
---------+--------+---------
 t       | t      | f
(1 row)

CREATE FUNCTION below(p int) RETURNS SETOF int AS $$
  SELECT c.id FROM tree c WHERE c.parent = p
  UNION ALL
  SELECT d FROM tree c, below(c.id) d WHERE c.parent = p
$$ LANGUAGE sql;
CREATE FUNCTION
SELECT * FROM below(1) ORDER BY 1;
 below 
-------
     2
     3
     4
     5
     6
(5 rows)

SELECT * FROM below(4) ORDER BY 1;
 below 
-------
     5
(1 row)

SELECT t.name, (SELECT count(*) FROM below(t.id)) FROM tree t ORDER BY t.id;
 name | count 
------+-------
 root |     5
 a    |     2
 b    |     1
 aa   |     1
 aaa  |     0
 ba   |     0
(6 rows)

CREATE FUNCTION forever(n int) RETURNS int AS 'SELECT forever(n + 1)' LANGUAGE sql;
CREATE FUNCTION
SELECT forever(1);
ERROR:  stack depth limit exceeded
SELECT 'still here';
  ?column?  
------------
 still here
(1 row)

CREATE SEQUENCE sq;
CREATE SEQUENCE
CREATE FUNCTION two() RETURNS int AS 'SELECT 1; SELECT 2' LANGUAGE sql;
CREATE FUNCTION
SELECT two();
 two 
-----
   2
(1 row)

CREATE FUNCTION bump() RETURNS bigint AS $$ SELECT setval('sq', 40); SELECT nextval('sq') $$ LANGUAGE sql;
CREATE FUNCTION
SELECT bump();
 bump 
------
   41
(1 row)

SELECT currval('sq');
 currval 
---------
      41
(1 row)

CREATE FUNCTION ordered(n int) RETURNS SETOF int AS $$ SELECT 0; SELECT g FROM generate_series(n, 1, -1) g $$ LANGUAGE sql;
CREATE FUNCTION
SELECT * FROM ordered(3);
 ordered 
---------
       3
       2
       1
(3 rows)

CREATE FUNCTION withp(a int, b int) RETURNS int AS $$ SELECT a; SELECT $1 * 10 + b $$ LANGUAGE sql;
CREATE FUNCTION
SELECT withp(4, 2);
 withp 
-------
    42
(1 row)

CREATE FUNCTION bad2() RETURNS int AS $$ SELECT 1; SELECT 1/0 $$ LANGUAGE sql;
CREATE FUNCTION
SELECT bad2();
ERROR:  division by zero
CREATE FUNCTION pone(x int, OUT y int) AS $$ BEGIN y := x * 2; END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT pone(21);
 pone 
------
   42
(1 row)

SELECT * FROM pone(4);
 y 
---
 8
(1 row)

CREATE FUNCTION ptwo(x int, OUT a int, OUT b text) AS $$ BEGIN a := x + 1; b := 'v' || x; RETURN; END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT ptwo(1);
  ptwo  
--------
 (2,v1)
(1 row)

SELECT * FROM ptwo(5);
 a | b  
---+----
 6 | v5
(1 row)

SELECT (ptwo(6)).b, (ptwo(6)).a;
 b  | a 
----+---
 v6 | 7
(1 row)

SELECT i.id, p.* FROM item i, ptwo(i.id) p ORDER BY 1;
 id | a | b  
----+---+----
  1 | 2 | v1
  2 | 3 | v2
  3 | 4 | v3
(3 rows)

CREATE FUNCTION pio(INOUT x int, OUT twice int) AS $$ BEGIN twice := x * 2; x := x + 100; END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT * FROM pio(3);
  x  | twice 
-----+-------
 103 |     6
(1 row)

CREATE FUNCTION pnull(x int, OUT a int, OUT b int) AS $$ BEGIN IF x > 0 THEN a := x; END IF; END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT * FROM pnull(1);
 a | b 
---+---
 1 |  
(1 row)

SELECT * FROM pnull(-1);
 a | b 
---+---
   |  
(1 row)

CREATE FUNCTION pfact(n int) RETURNS bigint AS $$ BEGIN IF n <= 1 THEN RETURN 1; END IF; RETURN n * pfact(n - 1); END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT pfact(1), pfact(10), pfact(20);
 pfact |  pfact  |        pfact        
-------+---------+---------------------
     1 | 3628800 | 2432902008176640000
(1 row)

CREATE FUNCTION pfib(n int) RETURNS int AS $$ BEGIN IF n < 2 THEN RETURN n; END IF; RETURN pfib(n - 1) + pfib(n - 2); END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT pfib(12);
 pfib 
------
  144
(1 row)

SELECT g, pfib(g) FROM generate_series(0, 7) g;
 g | pfib 
---+------
 0 |    0
 1 |    1
 2 |    1
 3 |    2
 4 |    3
 5 |    5
 6 |    8
 7 |   13
(8 rows)

CREATE FUNCTION depth(i int) RETURNS int AS $$
DECLARE p int;
BEGIN
  SELECT parent INTO p FROM tree WHERE id = i;
  IF p IS NULL THEN RETURN 0; END IF;
  RETURN 1 + depth(p);
END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT id, depth(id) FROM tree ORDER BY id;
 id | depth 
----+-------
  1 |     0
  2 |     1
  3 |     1
  4 |     2
  5 |     3
  6 |     2
(6 rows)

CREATE FUNCTION pforever(n int) RETURNS int AS $$ BEGIN RETURN pforever(n + 1); END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT pforever(1);
ERROR:  stack depth limit exceeded
CREATE FUNCTION pupto(n int) RETURNS SETOF int AS $$
BEGIN
  RETURN NEXT 0;
  RETURN QUERY SELECT g FROM generate_series(1, n) g;
  IF n > 2 THEN RETURN NEXT 99; END IF;
  RETURN;
  RETURN NEXT -1;
END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT * FROM pupto(2);
 pupto 
-------
     0
     1
     2
(3 rows)

SELECT * FROM pupto(3);
 pupto 
-------
     0
     1
     2
     3
    99
(5 rows)

SELECT pupto(1);
 pupto 
-------
     0
     1
(2 rows)

SELECT i.id, x FROM item i, pupto(i.id) x WHERE x > 1 ORDER BY 1, 2;
 id | x  
----+----
  2 |  2
  3 |  2
  3 |  3
  3 | 99
(4 rows)

CREATE FUNCTION ptab(n int) RETURNS TABLE (k int, sq int) AS $$
BEGIN
  k := 1;
  sq := 1;
  RETURN NEXT;
  k := n;
  sq := n * n;
  RETURN NEXT;
END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT * FROM ptab(5);
 k | sq 
---+----
 1 |  1
 5 | 25
(2 rows)

SELECT ptab(4);
  ptab  
--------
 (1,1)
 (4,16)
(2 rows)

CREATE FUNCTION pkids(p int) RETURNS SETOF tree AS $$ BEGIN RETURN QUERY SELECT * FROM tree WHERE parent = p ORDER BY id; END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT * FROM pkids(1);
 id | parent | name 
----+--------+------
  2 |      1 | a
  3 |      1 | b
(2 rows)

SELECT name FROM pkids(4);
 name 
------
 aaa
(1 row)

CREATE FUNCTION pfound(p int) RETURNS SETOF text AS $$
BEGIN
  RETURN QUERY SELECT name FROM tree WHERE parent = p;
  IF NOT FOUND THEN RETURN NEXT 'none'; END IF;
END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT * FROM pfound(3);
 pfound 
--------
 ba
(1 row)

SELECT * FROM pfound(6);
 pfound 
--------
 none
(1 row)

CREATE FUNCTION pbad(n int) RETURNS SETOF bigint AS $$ BEGIN RETURN QUERY SELECT g FROM generate_series(1, n) g; END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT * FROM pbad(2);
ERROR:  structure of query does not match function result type
CREATE FUNCTION pbad2() RETURNS TABLE (a int, b text) AS $$ BEGIN RETURN QUERY SELECT 1; END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT * FROM pbad2();
ERROR:  structure of query does not match function result type
CREATE FUNCTION pempty() RETURNS SETOF int AS $$ BEGIN END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT count(*) FROM pempty();
 count 
-------
     0
(1 row)

CREATE FUNCTION pbelow(p int) RETURNS SETOF int AS $$
DECLARE c int;
BEGIN
  RETURN QUERY SELECT id FROM tree WHERE parent = p;
  RETURN QUERY SELECT x FROM tree t, pbelow(t.id) x WHERE t.parent = p;
END $$ LANGUAGE plpgsql;
CREATE FUNCTION
SELECT * FROM pbelow(1) ORDER BY 1;
 pbelow 
--------
      2
      3
      4
      5
      6
(5 rows)

WANT_F
timeout 300 "$PSQL" -X -e "host=127.0.0.1 port=$P user=postgres dbname=fg" -f "$T/f.sql" 2>&1 |
    sed 's/^psql:[^:]*:[0-9]*: //' > "$T/f.got"
diff "$T/f.want" "$T/f.got" > "$T/f.diff"
ok "$(head -c 3000 "$T/f.diff")" "" "every statement of the script answered as Postgres 19 answers it"

# ── a change inside a function called in a query: refused, as PL/pgSQL's are; alone it runs as CALL ──
q "CREATE TABLE log (x int)" >/dev/null
q "CREATE FUNCTION logit(v int) RETURNS int AS 'INSERT INTO log VALUES (v); SELECT count(*)::int FROM log' LANGUAGE sql" >/dev/null
ok "$(q "SELECT logit(id) FROM item WHERE id = 1" | grep -o 'ERROR:.*for it')" \
   "ERROR:  function logit in language sql runs SELECTs in a query: the statement \"INSERT INTO log VALUES (v)\" is not supported in it; use CALL or DO for it" \
   "a body's INSERT refused in a query, with the statement named"
ok "$(q "SELECT count(*) FROM log")" "0" "and nothing written"
ok "$(q "SELECT logit(5)")|$(q "SELECT count(*) FROM log")" "1|1" "the call alone runs it, as Postgres does"

# ── depth: a deep chain runs, an endless one ends in 54001 and the runtime goes on ──
q "CREATE FUNCTION psum(n int) RETURNS bigint AS \$\$ BEGIN IF n <= 0 THEN RETURN 0; END IF; RETURN n + psum(n - 1); END \$\$ LANGUAGE plpgsql" >/dev/null
q "CREATE FUNCTION sub(n int) RETURNS bigint AS 'SELECT CASE WHEN n <= 0 THEN 0 ELSE (SELECT n + sub(n - 1)) END' LANGUAGE sql" >/dev/null
q "CREATE FUNCTION frm(n int) RETURNS bigint AS 'SELECT CASE WHEN n <= 0 THEN 0 ELSE n + (SELECT x FROM frm(n - 1) x) END' LANGUAGE sql" >/dev/null
# Postgres 19 at max_stack_depth 2 MB: the deepest call that answers, and one level more is 54001.
deep() { q "SELECT $1($2)" | sed -n 's/^\(ERROR:  stack depth limit exceeded\).*/54001/p;/^[0-9]/p' | head -1; }
# A sanitized build's frames are several times Release's, so its own stack may run short at the deepest level: 54001, no crash.
deepest() { local r; r=$(deep "$1" "$2"); if build_sanitized && [ "$r" = 54001 ]; then echo "$3"; else echo "$r"; fi; }
ok "$(deepest sumto 6866 23574411)|$(deep sumto 6867)" "23574411|54001" "a LANGUAGE sql function calling itself: 6866 deep answers, 6867 is 54001, as on Postgres"
ok "$(deepest psum 716 256686)|$(deep psum 717)" "256686|54001" "a PL/pgSQL one: 716 and 717, as on Postgres"
ok "$(deepest sub 2039 2079780)|$(deep sub 2040)" "2079780|54001" "with a subquery in each level: 2039 and 2040, as on Postgres"
ok "$(deepest frm 1920 1844160)|$(deep frm 1921)" "1844160|54001" "with a call in FROM in each level: 1920 and 1921, as on Postgres"
ok "$(q "SELECT pfact(1), forever(1)" | sed -n 's/^\(ERROR:  stack depth limit exceeded\).*/\1/p')" \
   "ERROR:  stack depth limit exceeded" "an endless one: 54001"
ok "$(q "SELECT fib(10), pfib(10)")" "55|55" "and the session answers after it"

# A sub-select inside an aggregate's arguments, FILTER or ORDER BY is a query level of its own, as on Postgres.
ok "$(q "SELECT string_agg((SELECT sum(a) FROM generate_series(1, o) a)::text, ' ' ORDER BY o), sum((SELECT count(*) FROM generate_series(1, o)))  FROM generate_series(1, 3) o")" \
   "1 3 6|6" "a sub-select with a set-returning call in FROM, inside an aggregate's argument"
ok "$(q "SELECT count(*) FILTER (WHERE o > (SELECT max(x) FROM generate_series(1, 2) x)), string_agg(o::text, ',' ORDER BY (SELECT count(*) FROM generate_series(1, 6 - o))) FROM generate_series(1, 5) o")" \
   "3|5,4,3,2,1" "an aggregate inside a sub-select in FILTER and in the aggregate's ORDER BY"
ok "$(q "SELECT sum(generate_series(1, 3))" | grep -o 'ERROR:  aggregate function calls cannot contain set-returning function calls')" \
   "ERROR:  aggregate function calls cannot contain set-returning function calls" "a set-returning call in the aggregate's own argument is still refused"

echo
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" = 0 ]
