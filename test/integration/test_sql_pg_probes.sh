#!/bin/bash
# Scripts an application runs against the sql runtime, each in a database of its own, as psql shows the answers:
# domains and casts to them, catalog reflection, updatable views and their check options, cascades, sequences and
# read-only transactions, CTEs and changes in WITH, EXPLAIN, set-returning functions of a record in a select list
# and the catalog rows pgjdbc reads (pg_proc, pg_get_keywords, a foreign key's index), enum labels in an open
# transaction (55P04), the newer types, and pg_regress' date, time and numeric finds ('now' read at the transaction's
# start, zones by name and interval, variance's digits, every regexp match over the whole string), named row types,
# json_populate_record, domains inside composites and ALTER TYPE on a composite whose records are stored.  The expected text is Postgres 18.7's for the same script.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PSQL="$(pg_bin)/psql"
[ -x "$PSQL" ] || PSQL=$(command -v psql)
[ -n "$PSQL" ] || { echo "  SKIP: psql is required"; exit 0; }

daemon_isolate sql_pg_probes
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1954))

PASS=0; FAIL=0; TOTAL=0
trap 'daemon_stop' EXIT

echo "=== Integration: application scripts as psql shows them ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
for _ in $(seq 100); do
    PGPASSWORD=app-pw "$PSQL" -X -q -c 'SELECT 1' "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" >/dev/null 2>&1 && break
    sleep 0.1
done

# One script in a new database `name`, each statement its own -c in one session, in UTC.
probe() {
    local name=$1 want=$2 got; shift 2
    local args=()
    for c in "$@"; do args+=(-c "$c"); done
    PGPASSWORD=app-pw "$PSQL" -X -q -c "CREATE DATABASE $name" "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" >/dev/null 2>&1
    got=$(PGPASSWORD=app-pw PGTZ=UTC timeout 60 "$PSQL" -X -q "${args[@]}" \
          "host=127.0.0.1 port=$P user=app dbname=$name sslmode=disable" 2>&1)
    TOTAL=$((TOTAL+1))
    if [ "$got" = "$want" ]; then
        PASS=$((PASS+1)); echo "  PASS: $name"
    else
        FAIL=$((FAIL+1)); echo "  FAIL [$name]"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'
    fi
}

probe pr_ae "$(cat <<'WANT'
   p   
-------
 {a,b}
 {b}
(2 rows)

  p  
-----
 {b}
(1 row)

   p   
-------
 {a,b}
 {b}
(2 rows)

   p   
-------
 {a,b}
 {b}
(2 rows)
WANT
)" \
    'CREATE TYPE pgenum AS ENUM ('\''a'\'', '\''b'\'', '\''c'\'')' \
    'CREATE TABLE et (id serial, p pgenum[])' \
    'INSERT INTO et (p) VALUES ('\''{a,b}'\''), ('\''{b}'\'')' \
    'SELECT p FROM et WHERE '\''b'\'' = ANY (p)' \
    'SELECT p FROM et WHERE '\''b'\'' = ALL (p)' \
    'PREPARE q(unknown) AS SELECT p FROM et WHERE $1 = ANY (p) ORDER BY id' \
    'EXECUTE q('\''b'\'')' \
    'PREPARE q2 AS SELECT p FROM et WHERE $1 = ANY (p) ORDER BY id' \
    'EXECUTE q2('\''b'\'')'
probe pr_ae2 "$(cat <<'WANT'
   p   | p | ?column? | ?column? | ?column? | ?column? 
-------+---+----------+----------+----------+----------
 {a,b} | a | f        | t        | t        | t
 {b}   | b | t        | t        | t        | t
(2 rows)

 ?column? 
----------
 t
(1 row)
WANT
)" \
    'CREATE TYPE pgenum AS ENUM ('\''a'\'', '\''b'\'', '\''c'\'')' \
    'CREATE TABLE et (id serial, p pgenum[])' \
    'INSERT INTO et (p) VALUES ('\''{a,b}'\''), ('\''{b}'\'')' \
    'SELECT p, p[1], p[1] = '\''b'\'', '\''b'\''::pgenum = ANY(p), '\''b'\'' = ANY('\''{a,b}'\''::pgenum[]), '\''b'\''::pgenum = ANY('\''{a,b}'\''::pgenum[]) FROM et' \
    'SELECT 2 = ANY('\''{1,2}'\''::int[])'
probe pr_casc "$(cat <<'WANT'
 id | parent 
----+--------
(0 rows)

     name      
---------------
 pointy haired
(1 row)

 name  |     boss      
-------+---------------
 wally | pointy haired
(1 row)

  string_agg   
---------------
 a and b and c
(1 row)

  string_agg   
---------------
 a and b and c
(1 row)

   string_agg    
-----------------
 a 🐍試 b 🐍試 c
(1 row)
WANT
)" \
    'CREATE TABLE tree (id int PRIMARY KEY, parent int REFERENCES tree ON DELETE CASCADE)' \
    'INSERT INTO tree VALUES (1, NULL), (2, 1), (3, 2), (4, 3)' \
    'DELETE FROM tree WHERE id = 1' \
    'SELECT * FROM tree' \
    'CREATE TABLE person (name text PRIMARY KEY)' \
    'CREATE TABLE manager (name text PRIMARY KEY REFERENCES person ON UPDATE CASCADE)' \
    'CREATE TABLE engineer (name text PRIMARY KEY REFERENCES person ON UPDATE CASCADE, boss text REFERENCES manager ON UPDATE CASCADE)' \
    'INSERT INTO person VALUES ('\''dogbert'\''), ('\''wally'\'')' \
    'INSERT INTO manager VALUES ('\''dogbert'\'')' \
    'INSERT INTO engineer VALUES ('\''wally'\'', '\''dogbert'\'')' \
    'UPDATE person SET name = '\''pointy haired'\'' WHERE name = '\''dogbert'\''' \
    'SELECT * FROM manager; SELECT * FROM engineer' \
    'SELECT string_agg(v, '\'' and '\'') FROM (VALUES ('\''a'\''::varchar), ('\''b'\''), (NULL), ('\''c'\'')) t(v)' \
    'CREATE TABLE vv (value varchar(42)); INSERT INTO vv VALUES ('\''a'\''), ('\''b'\''), (NULL), ('\''c'\'')' \
    'SELECT string_agg(value, '\'' and '\'') FROM vv' \
    'SELECT string_agg(CAST(value AS varchar(42)), '\'' 🐍試 '\'') FROM vv'
probe pr_casc2 "$(cat <<'WANT'
 id | b_id 
----+------
(0 rows)

 id | a_id 
----+------
(0 rows)

 id | k 
----+---
  1 | 1
(1 row)

 id | parent 
----+--------
  2 |      9
  3 |      2
  9 |       
(3 rows)
WANT
)" \
    'CREATE TABLE a (id int PRIMARY KEY, b_id int)' \
    'CREATE TABLE b (id int PRIMARY KEY, a_id int REFERENCES a ON DELETE CASCADE)' \
    'ALTER TABLE a ADD FOREIGN KEY (b_id) REFERENCES b ON DELETE CASCADE' \
    'INSERT INTO a VALUES (1, NULL), (2, NULL)' \
    'INSERT INTO b VALUES (10, 1), (20, 2)' \
    'UPDATE a SET b_id = 20 WHERE id = 1' \
    'DELETE FROM a WHERE id = 2' \
    'SELECT * FROM a; SELECT * FROM b' \
    'CREATE TABLE p (k int PRIMARY KEY)' \
    'CREATE TABLE c (id int PRIMARY KEY, k int REFERENCES p ON UPDATE CASCADE CHECK (k < 100))' \
    'INSERT INTO p VALUES (1); INSERT INTO c VALUES (1, 1)' \
    'SELECT * FROM c' \
    'CREATE TABLE t2 (id int PRIMARY KEY, parent int REFERENCES t2 ON UPDATE CASCADE)' \
    'INSERT INTO t2 VALUES (1, NULL), (2, 1), (3, 2)' \
    'UPDATE t2 SET id = 9 WHERE id = 1' \
    'SELECT * FROM t2 ORDER BY id'
probe pr_cte "$(cat <<'WANT'
 id | name 
----+------
  1 | x
  2 | y
(2 rows)

 name 
------
 x
 z
(2 rows)

   what    
-----------
 deleted z
(1 row)

 id | name 
----+------
 10 | ten
(1 row)

 id | name 
----+------
 10 | TEN
(1 row)

 id 
----
 10
(1 row)

 count 
-------
     2
(1 row)

 ?column? 
----------
        1
(1 row)

   what    
-----------
 deleted z
 unread
(2 rows)

ERROR:  WITH query "x" does not have a RETURNING clause
LINE 1: ...H x AS (INSERT INTO log (what) VALUES ('q')) SELECT * FROM x
                                                                      ^
 a  | b  
----+----
 20 | tw
(1 row)

ERROR:  WITH clause containing a data-modifying statement must be at the top level
LINE 1: SELECT * FROM (WITH x AS (DELETE FROM u RETURNING *) SELECT ...
                            ^
 what 
------
 tw
(1 row)

ERROR:  duplicate key value violates unique constraint "u_pkey"
DETAIL:  Key (id)=(1) already exists.
 id | name 
----+------
  1 | X
  2 | Y
(2 rows)
WANT
)" \
    'CREATE TABLE u (id int PRIMARY KEY, name text)' \
    'CREATE TABLE log (id serial, what text)' \
    'WITH a AS (INSERT INTO u VALUES (1, '\''x'\''), (2, '\''y'\'') RETURNING id, name) SELECT * FROM a ORDER BY id' \
    'WITH a AS (INSERT INTO u VALUES (3, '\''z'\'') RETURNING *) SELECT name FROM u WHERE id = 1 UNION SELECT name FROM a' \
    'WITH d AS (DELETE FROM u WHERE id = 3 RETURNING name) INSERT INTO log (what) SELECT '\''deleted '\'' || name FROM d' \
    'SELECT what FROM log' \
    'WITH v AS (SELECT 10 AS k) INSERT INTO u SELECT k, '\''ten'\'' FROM v RETURNING *' \
    'WITH v AS (SELECT '\''TEN'\'' AS n) UPDATE u SET name = v.n FROM v WHERE id = 10 RETURNING u.*' \
    'WITH v AS (SELECT 10 AS k) DELETE FROM u USING v WHERE u.id = v.k RETURNING u.id' \
    'WITH x AS (UPDATE u SET name = upper(name) RETURNING id) SELECT count(*) FROM x' \
    'WITH x AS (INSERT INTO log (what) VALUES ('\''unread'\'')) SELECT 1' \
    'SELECT what FROM log ORDER BY id' \
    'WITH x AS (INSERT INTO log (what) VALUES ('\''q'\'')) SELECT * FROM x' \
    'WITH x(a, b) AS (INSERT INTO u VALUES (20, '\''tw'\'') RETURNING id, name) SELECT a, b FROM x' \
    'SELECT * FROM (WITH x AS (DELETE FROM u RETURNING *) SELECT * FROM x) s' \
    'WITH x AS (DELETE FROM u WHERE id = 20 RETURNING *), y AS (INSERT INTO log (what) SELECT name FROM x RETURNING what) SELECT * FROM y' \
    'WITH x AS (INSERT INTO u VALUES (1, '\''dup'\'') RETURNING *) SELECT * FROM x' \
    'SELECT * FROM u ORDER BY id'
probe pr_dom "$(cat <<'WANT'
 id | n |   e   
----+---+-------
  1 | 4 | x@y.z
(1 row)

ERROR:  value for domain pos_int violates check constraint "pos_int_check"
ERROR:  domain pos_int does not allow null values
ERROR:  value for domain email violates check constraint "email_check"
ERROR:  value for domain pos_int violates check constraint "pos_int_check"
 typname | typtype | format_type | typnotnull |  typdefault   | typcollation 
---------+---------+-------------+------------+---------------+--------------
 email   | d       | text        | f          | 'x@y.z'::text |          950
 pos_int | d       | integer     | t          |               |            0
(2 rows)

     conname      | contype |        pg_get_constraintdef         | conrelid 
------------------+---------+-------------------------------------+----------
 email_check      | c       | CHECK (VALUE ~ '[^@]+@[^@]+'::text) |        0
 pos_int_check    | c       | CHECK (VALUE > 0)                   |        0
 pos_int_not_null | n       | NOT NULL                            |        0
(3 rows)

 attname | format_type | attnotnull 
---------+-------------+------------
 id      | integer     | t
 n       | pos_int     | f
 e       | email       | f
(3 rows)

 regtype | to_regtype 
---------+------------
 pos_int | email
(1 row)

ERROR:  cannot drop type pos_int because other objects depend on it
DETAIL:  column n of table t depends on type pos_int
HINT:  Use DROP ... CASCADE to drop the dependent objects too.
ERROR:  column "e" of table "t" contains values that violate the new constraint
   e   
-------
 a@b.c
(1 row)

ERROR:  constraint "nope" of domain "email" does not exist
ERROR:  type "pos_int" already exists
ERROR:  unique constraints not possible for domains
LINE 1: CREATE DOMAIN d2 AS varchar(5) UNIQUE
                                       ^
ERROR:  value too long for type character varying(5)
 format_type 
-------------
 vc
(1 row)

ERROR:  domain vc does not allow null values
NOTICE:  drop cascades to column v of table t2
--
(0 rows)

 count 
-------
     0
(1 row)
WANT
)" \
    'CREATE DOMAIN pos_int AS integer NOT NULL CHECK (VALUE > 0)' \
    'CREATE DOMAIN email text CHECK (VALUE ~ '\''[^@]+@[^@]+'\'') COLLATE "C" DEFAULT '\''x@y.z'\''' \
    'CREATE TABLE t (id serial PRIMARY KEY, n pos_int, e email)' \
    'INSERT INTO t (n) VALUES (4) RETURNING *' \
    'INSERT INTO t (n) VALUES (-4)' \
    'INSERT INTO t (n) VALUES (NULL)' \
    'INSERT INTO t (n, e) VALUES (5, '\''fred'\'')' \
    'UPDATE t SET n = 0' \
    'SELECT typname, typtype, format_type(typbasetype, typtypmod), typnotnull, typdefault, typcollation FROM pg_type WHERE typtype = '\''d'\'' AND typnamespace <> '\''information_schema'\''::regnamespace ORDER BY 1' \
    'SELECT conname, contype, pg_get_constraintdef(oid, true), conrelid FROM pg_constraint WHERE contypid <> 0 AND connamespace <> '\''information_schema'\''::regnamespace ORDER BY 1' \
    'SELECT attname, format_type(atttypid, atttypmod), attnotnull FROM pg_attribute WHERE attrelid = '\''t'\''::regclass AND attnum > 0 ORDER BY attnum' \
    'SELECT '\''pos_int'\''::regtype, to_regtype('\''email'\'')' \
    'DROP DOMAIN pos_int' \
    'ALTER DOMAIN email ADD CONSTRAINT long CHECK (length(VALUE) > 10)' \
    'ALTER DOMAIN email ADD CONSTRAINT short CHECK (length(VALUE) < 10)' \
    'ALTER DOMAIN email SET DEFAULT '\''a@b.c'\''' \
    'INSERT INTO t (n) VALUES (7) RETURNING e' \
    'ALTER DOMAIN email DROP CONSTRAINT short' \
    'ALTER DOMAIN email DROP CONSTRAINT nope' \
    'CREATE DOMAIN pos_int AS int' \
    'CREATE DOMAIN d2 AS varchar(5) UNIQUE' \
    'CREATE DOMAIN vc AS varchar(5)' \
    'CREATE TABLE t2 (v vc)' \
    'INSERT INTO t2 VALUES ('\''abcdefg'\'')' \
    'SELECT format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = '\''t2'\''::regclass AND attname = '\''v'\''' \
    'ALTER DOMAIN vc SET NOT NULL' \
    'INSERT INTO t2 VALUES (NULL)' \
    'DROP DOMAIN vc CASCADE' \
    'SELECT * FROM t2' \
    'DROP TABLE t' \
    'DROP DOMAIN pos_int, email' \
    'SELECT count(*) FROM pg_type WHERE typtype = '\''d'\'' AND typnamespace <> '\''information_schema'\''::regnamespace'
probe pr_dom2 "$(cat <<'WANT'
       typname       | format_type | typnotnull | typdefault | pg_type_is_visible |  nspname   | collname 
---------------------+-------------+------------+------------+--------------------+------------+----------
 Quoted.Domain       | integer     | f          | 0          | f                  | SomeSchema | 
 arraydomain         | integer[]   | f          |            | t                  | public     | 
 my_int              | integer     | f          |            | t                  | public     | 
 not_nullable_domain | text        | t          |            | t                  | public     | default
 nullable_domain     | text        | f          |            | t                  | public     | C
 testdomain          | integer     | t          | 42         | t                  | public     | 
(6 rows)

      contypid       |                            array_agg                             |                array_agg                 
---------------------+------------------------------------------------------------------+------------------------------------------
 nullable_domain     | {"CHECK (VALUE = ANY (ARRAY['FOO'::text, 'BAR'::text]))"}        | {nullable_domain_check}
 not_nullable_domain | {"NOT NULL"}                                                     | {not_nullable_domain_not_null}
 testdomain          | {"NOT NULL"}                                                     | {testdomain_not_null}
 my_int              | {"CHECK (VALUE > 1)","CHECK (VALUE < 42)","CHECK (VALUE <> 22)"} | {b_my_int_one,a_my_int_two,my_int_check}
(4 rows)

 attrelid  | attname  |         format_type          
-----------+----------+------------------------------
 testtable | question | integer
 q         | id       | integer
 testtable | answer   | testdomain
 q         | data     | "SomeSchema"."Quoted.Domain"
 q         | a        | arraydomain
(5 rows)
WANT
)" \
    'CREATE SCHEMA "SomeSchema"' \
    'CREATE DOMAIN nullable_domain AS TEXT COLLATE "C" CHECK (VALUE IN('\''FOO'\'', '\''BAR'\''))' \
    'CREATE DOMAIN not_nullable_domain AS TEXT NOT NULL' \
    'CREATE DOMAIN testdomain INTEGER NOT NULL DEFAULT 42' \
    'CREATE DOMAIN "SomeSchema"."Quoted.Domain" INTEGER DEFAULT 0' \
    'CREATE DOMAIN arraydomain AS INTEGER[]' \
    'CREATE DOMAIN my_int AS int CONSTRAINT b_my_int_one CHECK (VALUE > 1) CONSTRAINT a_my_int_two CHECK (VALUE < 42) CHECK(VALUE != 22)' \
    'CREATE TABLE testtable (question integer, answer testdomain)' \
    'CREATE TABLE q (id integer, data "SomeSchema"."Quoted.Domain", a arraydomain)' \
    'SELECT t.typname, format_type(t.typbasetype, t.typtypmod), t.typnotnull, t.typdefault, pg_type_is_visible(t.oid), n.nspname, c.collname
 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace LEFT JOIN pg_collation c ON c.oid = t.typcollation WHERE t.typtype = '\''d'\'' AND t.typnamespace <> '\''information_schema'\''::regnamespace ORDER BY 6, 1' \
    'SELECT contypid::regtype, array_agg(pg_get_constraintdef(oid, true)), array_agg(conname::text) FROM pg_constraint WHERE contypid != 0 AND connamespace <> '\''information_schema'\''::regnamespace GROUP BY contypid ORDER BY 1::text' \
    'SELECT attrelid::regclass, attname, format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid IN ('\''testtable'\''::regclass, '\''q'\''::regclass) AND attnum > 0 ORDER BY 1::text, attnum'
probe pr_ex "$(cat <<'WANT'
 a_id 
------
    1
    2
(2 rows)

 x 
---
 1
  
(2 rows)

ERROR:  UNION types text and integer cannot be matched
LINE 1: ...CT * FROM (SELECT 1 AS a, NULL AS b) s UNION ALL SELECT 2, 3
                                                                      ^
 conrelid | confrelid 
----------+-----------
 ts.t     | t
(1 row)
WANT
)" \
    'CREATE TABLE a (id int PRIMARY KEY, b_ids varchar(50))' \
    'CREATE TABLE b (id varchar(10) PRIMARY KEY)' \
    'INSERT INTO a VALUES (1, '\''1'\''), (2, '\''2 3'\''); INSERT INTO b VALUES ('\''1'\''), ('\''2'\''), ('\''3'\'')' \
    'SELECT a.id AS a_id FROM a WHERE EXISTS (SELECT 1 FROM b, (SELECT a.id AS aid, b.id AS id FROM a JOIN b ON a.b_ids LIKE ('\''%'\'' || b.id || '\''%'\'')) AS anon_1 WHERE a.id = anon_1.aid AND b.id = anon_1.id) ORDER BY 1' \
    'SELECT 1 AS x UNION ALL SELECT NULL' \
    'SELECT * FROM (SELECT 1 AS a, NULL AS b) s UNION ALL SELECT 2, 3' \
    'CREATE TABLE t (id int PRIMARY KEY); CREATE SCHEMA ts; CREATE TABLE ts.t (id1 int, FOREIGN KEY (id1) REFERENCES t (id))' \
    'SELECT conrelid::regclass, confrelid::regclass FROM pg_constraint WHERE contype = '\''f'\'''
probe pr_ex2 "$(cat <<'WANT'
 id 
----
  1
  2
(2 rows)

 id 
----
  1
  2
(2 rows)

 id 
----
  1
  2
(2 rows)

 id | count 
----+-------
  1 |     1
  2 |     2
(2 rows)

 x 
---
 1
  
(2 rows)

ERROR:  UNION types text and integer cannot be matched
LINE 1: SELECT NULL UNION SELECT NULL UNION SELECT 1
                                                   ^
 conrelid | confrelid 
----------+-----------
 ts.t     | t
(1 row)
WANT
)" \
    'CREATE TABLE a (id int PRIMARY KEY, b_ids varchar(50))' \
    'CREATE TABLE b (id varchar(10) PRIMARY KEY)' \
    'INSERT INTO a VALUES (1, '\''1'\''), (2, '\''2 3'\''); INSERT INTO b VALUES ('\''1'\''), ('\''2'\''), ('\''3'\'')' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM b, (SELECT a.id AS aid, b.id AS id FROM a JOIN b ON a.b_ids LIKE ('\''%'\'' || b.id || '\''%'\'')) AS anon_1 WHERE a.id + 0 = anon_1.aid AND b.id = anon_1.id) ORDER BY 1' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM (SELECT a.id AS aid, b.id AS id FROM a JOIN b ON a.b_ids LIKE ('\''%'\'' || b.id || '\''%'\'')) AS anon_1 WHERE a.id = anon_1.aid) ORDER BY 1' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM b, (SELECT a2.id AS aid, b2.id AS id FROM a a2 JOIN b b2 ON a2.b_ids LIKE ('\''%'\'' || b2.id || '\''%'\'')) AS anon_1 WHERE a.id = anon_1.aid AND b.id = anon_1.id) ORDER BY 1' \
    'SELECT a.id, (SELECT count(*) FROM b, (SELECT a.id AS aid, b.id AS id FROM a JOIN b ON a.b_ids LIKE ('\''%'\'' || b.id || '\''%'\'')) AS anon_1 WHERE a.id = anon_1.aid AND b.id = anon_1.id) FROM a ORDER BY 1' \
    'SELECT 1 AS x UNION ALL SELECT NULL' \
    'SELECT NULL UNION SELECT NULL UNION SELECT 1' \
    'CREATE TABLE t (id int PRIMARY KEY); CREATE SCHEMA ts; CREATE TABLE ts.t (id1 int, FOREIGN KEY (id1) REFERENCES t (id))' \
    'SELECT conrelid::regclass, confrelid::regclass FROM pg_constraint WHERE contype = '\''f'\'''
probe pr_ex3 "$(cat <<'WANT'
 id 
----
  1
  2
(2 rows)

 id 
----
  1
  2
(2 rows)

 id 
----
  1
  2
(2 rows)

 id 
----
  1
  2
(2 rows)

 id 
----
  1
(1 row)

 id 
----
  1
(1 row)
WANT
)" \
    'CREATE TABLE a (id int PRIMARY KEY, b_ids varchar(50))' \
    'CREATE TABLE b (id varchar(10) PRIMARY KEY)' \
    'INSERT INTO a VALUES (1, '\''1'\''), (2, '\''2 3'\''); INSERT INTO b VALUES ('\''1'\''), ('\''2'\''), ('\''3'\'')' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM (SELECT a2.id AS aid FROM a a2) s WHERE a.id = s.aid)' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM (SELECT a2.id AS aid FROM a a2 JOIN b b2 ON true) s WHERE a.id = s.aid)' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM (SELECT a2.id AS aid FROM a a2 JOIN b b2 ON a2.b_ids LIKE ('\''%'\'' || b2.id || '\''%'\'')) s WHERE a.id = s.aid)' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM (SELECT a2.id AS aid FROM a a2, b b2 WHERE a2.b_ids LIKE ('\''%'\'' || b2.id || '\''%'\'')) s WHERE a.id = s.aid)' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM (SELECT a2.id AS aid FROM b b2 JOIN a a2 ON a2.b_ids = b2.id) s WHERE a.id = s.aid)' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM (SELECT a2.id AS aid FROM a a2 JOIN b b2 ON a2.b_ids = b2.id) s WHERE a.id = s.aid)'
probe pr_ex4 "$(cat <<'WANT'
 id 
----
  1
  2
(2 rows)

 id 
----
  1
  2
(2 rows)

 id 
----
  1
  2
(2 rows)

 id 
----
  1
  2
(2 rows)

 id | count 
----+-------
  1 |     3
  2 |     3
(2 rows)

 id 
----
  1
  2
(2 rows)

 id | c 
----+---
  1 | 3
  2 | 3
(2 rows)
WANT
)" \
    'CREATE TABLE a (id int PRIMARY KEY, b_ids varchar(50))' \
    'CREATE TABLE b (id varchar(10) PRIMARY KEY)' \
    'INSERT INTO a VALUES (1, '\''1'\''), (2, '\''2 3'\''); INSERT INTO b VALUES ('\''1'\''), ('\''2'\''), ('\''3'\'')' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM a a2 JOIN b b2 ON true WHERE a.id = a2.id)' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM b b2 JOIN a a2 ON true WHERE a.id = a2.id)' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM b b2 , a a2 WHERE a.id = a2.id)' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM b b2 , a a2 WHERE a.id = a2.id and b2.id = '\''1'\'')' \
    'SELECT a.id, (SELECT count(*) FROM b b2, a a2 WHERE a.id = a2.id) FROM a' \
    'SELECT a.id FROM a WHERE a.id IN (SELECT a2.id FROM b b2, a a2 WHERE a.id = a2.id)' \
    'SELECT a.id, s.c FROM a, LATERAL (SELECT count(*) c FROM b b2, a a2 WHERE a.id = a2.id) s'
probe pr_ex5 "$(cat <<'WANT'
 id 
----
  1
  2
(2 rows)

 id | count 
----+-------
  1 |     3
  2 |     3
(2 rows)

 id | count 
----+-------
  1 |     2
  2 |     2
(2 rows)

 id | count 
----+-------
  1 |     2
  2 |     2
(2 rows)

 id | count 
----+-------
  1 |     2
  2 |     2
(2 rows)

 id | array_agg 
----+-----------
  1 | {5,6}
  2 | {5,6}
(2 rows)
WANT
)" \
    'CREATE TABLE a (id int PRIMARY KEY, b_ids varchar(50))' \
    'CREATE TABLE b (id varchar(10) PRIMARY KEY)' \
    'CREATE TABLE c (k int)' \
    'INSERT INTO a VALUES (1, '\''1'\''), (2, '\''2 3'\''); INSERT INTO b VALUES ('\''1'\''), ('\''2'\''), ('\''3'\''); INSERT INTO c VALUES (5),(6)' \
    'SELECT a.id FROM a WHERE EXISTS (SELECT 1 FROM b b2 , a a2 WHERE a2.id = 1)' \
    'SELECT a.id, (SELECT count(*) FROM b b2, a a2 WHERE a2.id = a.id + 0) FROM a' \
    'SELECT a.id, (SELECT count(*) FROM c, a a2 WHERE a2.id = a.id) FROM a' \
    'SELECT a.id, (SELECT count(*) FROM c, a a2 WHERE a2.id = c.k - 4) FROM a' \
    'SELECT a.id, (SELECT count(*) FROM c, a a2 WHERE a2.id = c.k - 4 + a.id - a.id) FROM a' \
    'SELECT a.id, (SELECT array_agg(c.k) FROM c, a a2 WHERE a2.id = a.id) FROM a'
probe pr_ex6 "$(cat <<'WANT'

WANT
)" \
    'CREATE TABLE a (id int PRIMARY KEY, b_ids varchar(50))' \
    'CREATE TABLE c (k int)'
probe pr_ex7 "$(cat <<'WANT'
 count 
-------
     2
(1 row)

 id | count 
----+-------
  1 |     2
  2 |     2
(2 rows)

 id | count 
----+-------
  1 |     2
  2 |     2
(2 rows)

 id | count 
----+-------
  1 |     2
  2 |     2
(2 rows)
WANT
)" \
    'CREATE TABLE a (id int PRIMARY KEY, b_ids varchar(50))' \
    'CREATE TABLE c (k int)' \
    'INSERT INTO a VALUES (1, '\''1'\''), (2, '\''2 3'\''); INSERT INTO c VALUES (5),(6)' \
    'SET enable_hashjoin = off; SET enable_mergejoin = off' \
    'SELECT count(*) FROM c, a a2 WHERE a2.id = c.k - 4' \
    'SELECT a.id, (SELECT count(*) FROM c, a a2 WHERE a2.id = c.k - 4 + a.id - a.id) FROM a' \
    'SELECT a.id, (SELECT count(*) FROM c, a a2 WHERE a2.id = a.id and c.k > a.id) FROM a' \
    'SELECT a.id, (SELECT count(*) FROM c, a a2 WHERE a2.id = a.id + c.k - c.k) FROM a'
probe pr_ext "$(cat <<'WANT'
           uuid_generate_v5           |           uuid_generate_v3           |               uuid_nil               |             uuid_ns_x500             
--------------------------------------+--------------------------------------+--------------------------------------+--------------------------------------
 2ed6657d-e927-568b-95e1-2665a8aea6a2 | 53b14841-9895-312b-bb91-82c1f08c9edd | 00000000-0000-0000-0000-000000000000 | 6ba7b814-9dad-11d1-80b4-00c04fd430c8
(1 row)

  extname  | extnamespace | extrelocatable | extversion | extconfig | extcondition 
-----------+--------------+----------------+------------+-----------+--------------
 plpgsql   | pg_catalog   | f              | 1.0        |           | 
 uuid-ossp | public       | t              | 1.1        |           | 
(2 rows)

ERROR:  extension "uuid-ossp" already exists
NOTICE:  extension "uuid-ossp" already exists, skipping
ERROR:  extension "pgcrypto" has no installation script nor update path for version "9.9"
 count 
-------
     0
(1 row)

 extname  | extnamespace 
----------+--------------
 pgcrypto | ext
(1 row)

 extname 
---------
 plpgsql
(1 row)
WANT
)" \
    'CREATE EXTENSION IF NOT EXISTS "uuid-ossp"' \
    'SELECT uuid_generate_v5(uuid_ns_dns(), '\''www.example.com'\''), uuid_generate_v3(uuid_ns_url(), '\''http://x'\''), uuid_nil(), uuid_ns_x500()' \
    'SELECT extname, extnamespace::regnamespace, extrelocatable, extversion, extconfig, extcondition FROM pg_extension ORDER BY 1' \
    'CREATE EXTENSION "uuid-ossp"' \
    'CREATE EXTENSION IF NOT EXISTS "uuid-ossp"' \
    'CREATE EXTENSION pgcrypto VERSION '\''9.9'\''' \
    'BEGIN; CREATE EXTENSION pgcrypto; ROLLBACK' \
    'SELECT count(*) FROM pg_extension WHERE extname='\''pgcrypto'\''' \
    'CREATE SCHEMA ext; CREATE EXTENSION pgcrypto SCHEMA ext' \
    'SELECT extname, extnamespace::regnamespace FROM pg_extension WHERE extname='\''pgcrypto'\''' \
    'DROP EXTENSION pgcrypto, "uuid-ossp"' \
    'SELECT extname FROM pg_extension'
probe pr_from "$(cat <<'WANT'
 pg_typeof 
-----------
 date
(1 row)

 lower 
-------
 a
(1 row)

 x 
---
 a
(1 row)

 count | count 
-------+-------
     1 |     0
(1 row)

 value 
-------
 1
 "a"
(2 rows)

 value 
-------
 1
 a
 
(3 rows)

 a | b | c 
---+---+---
 1 | x | 
 2 |   | t
(2 rows)

 a |     j      | m 
---+------------+---
 7 | {"k": [1]} | 
(1 row)

ERROR:  a column definition list is required for functions returning "record"
LINE 1: SELECT * FROM json_to_recordset('[{"a":1}]')
                      ^
ERROR:  cannot call json_to_recordset on an object
ERROR:  invalid input syntax for type integer: "x"
   text   |   text   
----------+----------
 pg_class | pg_class
(1 row)
WANT
)" \
    'SELECT pg_typeof(d)::text FROM current_date AS d' \
    'SELECT * FROM lower('\''A'\'')' \
    'SELECT x FROM lower('\''A'\'') x' \
    'SELECT count(*), count(l) FROM lower(NULL) l' \
    'SELECT elem.value FROM jsonb_array_elements('\''[1,"a"]'\'') AS elem' \
    'SELECT * FROM json_array_elements_text('\''[1,"a",null]'\'') e' \
    'SELECT * FROM json_to_recordset('\''[{"a":1,"b":"x"},{"a":2,"c":true}]'\'') AS t(a int, b text, c bool)' \
    'SELECT a, j::text, m FROM jsonb_to_record('\''{"a":"7","j":{"k":[1]},"m":null}'\'') AS t(a int, j jsonb, m text)' \
    'SELECT * FROM json_to_recordset('\''[{"a":1}]'\'')' \
    'SELECT * FROM json_to_recordset('\''{"a":1}'\'') AS t(a int)' \
    'SELECT * FROM json_to_recordset('\''[{"a":"x"}]'\'') AS t(a int)' \
    'SELECT 1259::int2::regclass::text, 1259::int8::regclass::text'
probe pr_gen "$(cat <<'WANT'
 id | side | area | perim 
----+------+------+-------
  1 |   10 |  100 |    40
  2 |    3 |    9 |    12
(2 rows)

 area 
------
   25
(1 row)

ERROR:  cannot insert a non-DEFAULT value into column "area"
DETAIL:  Column "area" is a generated column.
 id | side | area | perim 
----+------+------+-------
  1 |   11 |  121 |    44
(1 row)

ERROR:  column "area" can only be updated to DEFAULT
DETAIL:  Column "area" is a generated column.
 id | side | area | perim 
----+------+------+-------
  2 |    3 |    9 |    12
(1 row)

 id | side | area | perim 
----+------+------+-------
  2 |    9 |   81 |    36
(1 row)

 id | side | area | perim 
----+------+------+-------
  1 |   11 |  121 |    44
  2 |    9 |   81 |    36
  3 |    5 |   25 |    20
(3 rows)

 id | side | area | perim | dbl 
----+------+------+-------+-----
  1 |   11 |  121 |    44 |  22
  2 |    9 |   81 |    36 |  18
  3 |    5 |   25 |    20 |  10
(3 rows)

 pid |  g  
-----+-----
   5 | 105
(1 row)

ERROR:  new row for relation "ck" violates check constraint "ck_b_check"
DETAIL:  Failing row contains (6, 12).
WANT
)" \
    'CREATE TABLE sq (id int PRIMARY KEY, side int, area int GENERATED ALWAYS AS (side * side) STORED, perim int GENERATED ALWAYS AS (4 * side) STORED)' \
    'INSERT INTO sq (id, side) VALUES (1, 10), (2, 3) RETURNING *' \
    'INSERT INTO sq VALUES (3, 5, DEFAULT, DEFAULT) RETURNING area' \
    'INSERT INTO sq VALUES (4, 5, 7)' \
    'UPDATE sq SET side = side + 1 WHERE id = 1 RETURNING *' \
    'UPDATE sq SET area = 5' \
    'UPDATE sq SET area = DEFAULT WHERE id = 2 RETURNING *' \
    'INSERT INTO sq (id, side) VALUES (2, 9) ON CONFLICT (id) DO UPDATE SET side = excluded.side RETURNING *' \
    'SELECT * FROM sq ORDER BY id' \
    'ALTER TABLE sq ADD COLUMN dbl int GENERATED ALWAYS AS (side * 2) STORED' \
    'SELECT * FROM sq ORDER BY id' \
    'CREATE TABLE p (id int PRIMARY KEY)' \
    'CREATE TABLE c (pid int REFERENCES p ON UPDATE CASCADE, g int GENERATED ALWAYS AS (pid + 100) STORED)' \
    'INSERT INTO p VALUES (1); INSERT INTO c (pid) VALUES (1)' \
    'UPDATE p SET id = 5' \
    'SELECT * FROM c' \
    'CREATE TABLE ck (a int, b int GENERATED ALWAYS AS (a * 2) STORED CHECK (b < 10))' \
    'INSERT INTO ck (a) VALUES (6)'
probe pr_ht "$(cat <<'WANT'
  relname   
------------
 test_table
 user_tmp_v
 user_tmp_x
 vv
(4 rows)

  relname   
------------
 new_table
 user_tmp_v
 user_tmp_x
(3 rows)
WANT
)" \
    'CREATE TABLE test_table (id int PRIMARY KEY, data varchar(50))' \
    'CREATE VIEW vv AS SELECT id, data FROM test_table' \
    'CREATE TEMPORARY TABLE user_tmp_x (id int PRIMARY KEY, name varchar(50))' \
    'create temporary view user_tmp_v as select * from user_tmp_x' \
    'SELECT relname FROM pg_class WHERE relname IN ('\''user_tmp_x'\'','\''user_tmp_v'\'','\''test_table'\'','\''vv'\'') ORDER BY 1' \
    'CREATE TABLE new_table (col int)' \
    'SELECT relname FROM pg_class WHERE relname IN ('\''user_tmp_x'\'','\''user_tmp_v'\'','\''new_table'\'') ORDER BY 1' \
    'DROP TABLE new_table' \
    'CREATE TABLE new_table2 (col int)' \
    'DROP TABLE new_table2'
probe pr_iso "$(cat <<'WANT'
 transaction_isolation 
-----------------------
 read committed
(1 row)

 transaction_isolation 
-----------------------
 read uncommitted
(1 row)

 transaction_isolation 
-----------------------
 read committed
(1 row)

 transaction_isolation 
-----------------------
 repeatable read
(1 row)

 current_setting 
-----------------
 repeatable read
(1 row)

 transaction_isolation 
-----------------------
 read committed
(1 row)

 transaction_isolation 
-----------------------
 read committed
(1 row)

 default_transaction_isolation 
-------------------------------
 read committed
(1 row)

 transaction_isolation 
-----------------------
 repeatable read
(1 row)
WANT
)" \
    'SHOW transaction_isolation' \
    'BEGIN ISOLATION LEVEL READ UNCOMMITTED; SHOW transaction_isolation; COMMIT' \
    'SHOW transaction_isolation' \
    'BEGIN ISOLATION LEVEL REPEATABLE READ; SHOW transaction_isolation; SELECT current_setting('\''transaction_isolation'\''); ROLLBACK' \
    'SET default_transaction_isolation = '\''repeatable read'\''; SHOW transaction_isolation; BEGIN; SHOW transaction_isolation; COMMIT' \
    'SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ COMMITTED; SHOW default_transaction_isolation; SHOW transaction_isolation'
probe pr_js "$(cat <<'WANT'
        v        
-----------------
 {"x": {"y": 1}}
(1 row)

            v            
-------------------------
 {"2": 1, "x": {"y": 1}}
(1 row)

        v        
-----------------
 [null, null, 1]
(1 row)

              v              
-----------------------------
 {"a": 2, "b": [{"c": "z"}]}
(1 row)

            v             
--------------------------
 [1, null, null, null, 9]
(1 row)

ERROR:  path element at position 1 is out of range: -9
ERROR:  cannot replace existing key
DETAIL:  The path assumes key is a composite object, but it is a scalar value.
ERROR:  cannot replace existing key
DETAIL:  The path assumes key is a composite object, but it is a scalar value.
ERROR:  jsonb subscript in assignment must not be null
ERROR:  subscript type numeric is not supported
LINE 1: UPDATE j SET v[1.5] = '9' WHERE id = 5
                       ^
HINT:  jsonb subscript must be coercible to either integer or text.
 v | v | jsonb | jsonb | jsonb | jsonb 
---+---+-------+-------+-------+-------
 2 |   | 3     | 2     | 2     | 3
(1 row)

ERROR:  jsonb subscript does not support slices
LINE 1: SELECT ('{"a":1}'::jsonb)[1:2]
                                    ^
ERROR:  cannot subscript type json because it does not support subscripting
LINE 1: SELECT ('{"a":1}'::json)['a']
                ^
ERROR:  subscript type boolean is not supported
LINE 1: SELECT ('{"a":1}'::jsonb)[true]
                                  ^
HINT:  jsonb subscript must be coercible to either integer or text.
ERROR:  jsonb subscript does not support slices
LINE 1: UPDATE j SET v[1:2] = '9' WHERE id = 3
                         ^
                   v                    
----------------------------------------
 {"a": 2, "b": [{"c": "z"}], "q": null}
(1 row)

                   v                    
----------------------------------------
 {"a": 2, "b": [{"c": "z"}], "q": null}
(1 row)
WANT
)" \
    'CREATE TEMP TABLE j (id int, v jsonb)' \
    'INSERT INTO j VALUES (1, NULL), (2, '\''{"a":1}'\''), (3, '\''[1]'\''), (4, '\''5'\''), (5, '\''{"a":5}'\'')' \
    'UPDATE j SET v['\''x'\'']['\''y'\''] = '\''1'\'' WHERE id = 1; SELECT v FROM j WHERE id = 1' \
    'UPDATE j SET v[2] = '\''1'\'' WHERE id = 1; SELECT v FROM j WHERE id = 1' \
    'UPDATE j SET v = NULL WHERE id = 1; UPDATE j SET v[2] = '\''1'\'' WHERE id = 1; SELECT v FROM j WHERE id = 1' \
    'UPDATE j SET v['\''b'\'']['\''0'\'']['\''c'\''] = '\''"z"'\'', v['\''a'\''] = '\''2'\'' WHERE id = 2; SELECT v FROM j WHERE id = 2' \
    'UPDATE j SET v[4] = '\''9'\'' WHERE id = 3; SELECT v FROM j WHERE id = 3' \
    'UPDATE j SET v[-9] = '\''9'\'' WHERE id = 3' \
    'UPDATE j SET v['\''a'\''] = '\''9'\'' WHERE id = 4' \
    'UPDATE j SET v['\''a'\'']['\''b'\''] = '\''9'\'' WHERE id = 5' \
    'UPDATE j SET v[NULL::text] = '\''9'\'' WHERE id = 5' \
    'UPDATE j SET v[1.5] = '\''9'\'' WHERE id = 5' \
    'SELECT v['\''a'\''], v[0], ('\''[1,2,3]'\''::jsonb)[-1], ('\''[1,2,3]'\''::jsonb)['\''1'\''], ('\''{"a":{"b":2}}'\''::jsonb)['\''a'\'']['\''b'\''], ('\''{"1":3}'\''::jsonb)[1] FROM j WHERE id = 2' \
    'SELECT ('\''{"a":1}'\''::jsonb)[1:2]' \
    'SELECT ('\''{"a":1}'\''::json)['\''a'\'']' \
    'SELECT ('\''{"a":1}'\''::jsonb)[true]' \
    'UPDATE j SET v[1:2] = '\''9'\'' WHERE id = 3' \
    'UPDATE j SET v['\''q'\''] = '\''null'\'' WHERE id = 2; SELECT v FROM j WHERE id = 2' \
    'UPDATE j SET v['\''q'\''] = NULL WHERE id = 2; SELECT v FROM j WHERE id = 2'
probe pr_rec "$(cat <<'WANT'
 array 
-------
     3
(1 row)

 int4 | ?column? 
------+----------
    3 | t
(1 row)

     array     
---------------
 {{1,2},{3,4}}
(1 row)

     int4      
---------------
 {{5,6},{8,9}}
(1 row)

     int4      
---------------
 {{4,5},{7,8}}
(1 row)

   int4    
-----------
 {{4,5,6}}
(1 row)

 int4  | int4  | int4  |   int4    
-------+-------+-------+-----------
 {2,3} | {1,2} | {3,4} | {1,2,3,4}
(1 row)

 ?column? | int4 
----------+------
 t        | {}
(1 row)

 int4 | int4  
------+-------
    7 | {7,8}
(1 row)

 ?column? |     text     
----------+--------------
 t        | {{b},{NULL}}
(1 row)

           row            
--------------------------
 (1,"a b",,"","x""y",2.5)
(1 row)

     row_to_json     
---------------------
 {"f1":1,"f2":"foo"}
(1 row)

 row_to_json  
--------------
 {"f1":1,    +
  "f2":"foo"}
(1 row)

                   to_json                   
---------------------------------------------
 {"f1":1,"f2":[1,2],"f3":{"k": 1},"f4":null}
(1 row)

       to_jsonb       
----------------------
 {"f1": 1, "f2": "q"}
(1 row)

     rr     
------------
 (1,a,1.5)
 (2,,2)
 (3,"c d",)
(3 rows)

         row_to_json         
-----------------------------
 {"id":1,"x":"a","y":1.5}
 {"id":2,"x":null,"y":2}
 {"id":3,"x":"c d","y":null}
(3 rows)

    row_to_json    
-------------------
 {"id":1,"x":"a"}
 {"id":2,"x":null}
(2 rows)

           json_agg            
-------------------------------
 [{"id":1,"x":"a","y":1.5},   +
  {"id":2,"x":null,"y":2},    +
  {"id":3,"x":"c d","y":null}]
(1 row)

                                            jsonb_agg                                            
-------------------------------------------------------------------------------------------------
 [{"x": "a", "y": 1.5, "id": 1}, {"x": null, "y": 2, "id": 2}, {"x": "c d", "y": null, "id": 3}]
(1 row)

  json_agg   
-------------
 [{"id":1}, +
  {"id":2}, +
  {"id":3}]
(1 row)

  x  
-----
 a
 
 c d
(3 rows)

 id | row_to_json  
----+--------------
  1 | {"xx":"a"}
  2 | {"xx":null}
  3 | {"xx":"c d"}
(3 rows)

 count 
-------
     3
(1 row)

 ?column? 
----------
 f
 f
 f
(3 rows)

       a       |   b   
---------------+-------
 {{1,2},{3,4}} | {2,3}
(1 row)
WANT
)" \
    'SELECT (ARRAY[ARRAY[1,2],ARRAY[3,4]])[2][1]' \
    'SELECT ('\''{{1,2},{3,4}}'\''::int[])[2][1], ('\''{{1,2},{3,4}}'\''::int[])[2] IS NULL' \
    'SELECT (ARRAY[ARRAY[1,2],ARRAY[3,4]])[1:2][2]' \
    'SELECT ('\''{{1,2,3},{4,5,6},{7,8,9}}'\''::int[])[2:3][2:3]' \
    'SELECT ('\''{{1,2,3},{4,5,6},{7,8,9}}'\''::int[])[2:][:2]' \
    'SELECT ('\''{{1,2,3},{4,5,6}}'\''::int[])[2:2]' \
    'SELECT ('\''{1,2,3,4}'\''::int[])[2:3], ('\''{1,2,3,4}'\''::int[])[:2], ('\''{1,2,3,4}'\''::int[])[3:], ('\''{1,2,3,4}'\''::int[])[:]' \
    'SELECT ('\''{1,2,3}'\''::int[])[1][1] IS NULL, ('\''{1,2,3}'\''::int[])[5:9]' \
    'SELECT ('\''[0:2]={7,8,9}'\''::int[])[0], ('\''[0:2]={7,8,9}'\''::int[])[0:1]' \
    'SELECT ('\''{{a,b},{c,NULL}}'\''::text[])[2][2] IS NULL, ('\''{{a,b},{c,NULL}}'\''::text[])[1:2][2:2]' \
    'SELECT row(1,'\''a b'\'',null,'\'''\'', '\''x"y'\'', 2.5)' \
    'SELECT row_to_json(row(1,'\''foo'\''))' \
    'SELECT row_to_json(row(1,'\''foo'\''), true)' \
    'SELECT to_json(row(1, ARRAY[1,2], '\''{"k":1}'\''::jsonb, NULL::text))' \
    'SELECT to_jsonb(row(1, '\''q'\''))' \
    'CREATE TABLE rr (id int PRIMARY KEY, x text, y numeric)' \
    'INSERT INTO rr VALUES (1,'\''a'\'',1.5),(2,NULL,2),(3,'\''c d'\'',NULL)' \
    'SELECT rr FROM rr ORDER BY id' \
    'SELECT row_to_json(rr) FROM rr ORDER BY id' \
    'SELECT row_to_json(q) FROM (SELECT id, x FROM rr WHERE id < 3 ORDER BY id) q' \
    'SELECT json_agg(rr ORDER BY id) FROM rr' \
    'SELECT jsonb_agg(t ORDER BY t.id) FROM rr t' \
    'SELECT json_agg(t.*) FROM (SELECT id FROM rr ORDER BY id) t' \
    'SELECT (rr).x FROM rr ORDER BY id' \
    'SELECT id, (SELECT row_to_json(s) FROM (SELECT rr.x AS xx) s) FROM rr ORDER BY id' \
    'SELECT count(rr) FROM rr' \
    'SELECT rr IS NULL FROM rr ORDER BY id' \
    'CREATE VIEW rv AS SELECT ('\''{{1,2},{3,4}}'\''::int[])[1:2][2] AS a, ('\''{1,2,3}'\''::int[])[2:] AS b' \
    'SELECT * FROM rv'
probe pr_refl "$(cat <<'WANT'
       conname       |             pg_get_constraintdef             
---------------------+----------------------------------------------
 referer_id_not_null | NOT NULL id
 referer_pkey        | PRIMARY KEY (id)
 referer_ref_fkey    | FOREIGN KEY (ref) REFERENCES ts2.subject(id)
(3 rows)

     relname     | relpersistence | pg_table_is_visible | ?column? 
-----------------+----------------+---------------------+----------
 some_temp_table | t              | t                   | t
(1 row)

                                 pg_get_indexdef                                  |                             pg_get_indexdef                             
----------------------------------------------------------------------------------+-------------------------------------------------------------------------
 CREATE INDEX idx2 ON public.party USING btree (name DESC, aname DESC NULLS LAST) | CREATE INDEX idx3 ON public.party USING btree (name NULLS FIRST, aname)
(1 row)

 indoption 
-----------
 3 1
 2 0
(2 rows)

     conname      | obj_description 
------------------+-----------------
 ch_1             | ch comment
 foo_id_not_null  | 
 foo_id_value_key | 
 foo_pk           | pk comment
(4 rows)

            pg_get_expr             
------------------------------------
 nextval('foobar_id_seq'::regclass)
(1 row)

   reloptions    
-----------------
 {fillfactor=50}
(1 row)

 attname |        format_type        
---------+---------------------------
 a       | interval day to second(3)
 b       | interval(6)
 c       | interval year
(3 rows)

                                        pg_get_constraintdef                                         
-----------------------------------------------------------------------------------------------------
 FOREIGN KEY (tid, fk_id_del_set_null) REFERENCES fk2(id, x) ON DELETE SET NULL (fk_id_del_set_null)
(1 row)
WANT
)" \
    'CREATE SCHEMA ts1; CREATE SCHEMA ts2' \
    'CREATE TABLE ts2.subject (id int PRIMARY KEY)' \
    'CREATE TABLE ts1.referer (id int PRIMARY KEY, ref int REFERENCES ts2.subject(id))' \
    'SELECT conname, pg_get_constraintdef(oid, true) FROM pg_constraint WHERE conrelid = '\''ts1.referer'\''::regclass ORDER BY 1' \
    'CREATE TEMP TABLE some_temp_table (id int PRIMARY KEY, name varchar(50))' \
    'SELECT relname, relpersistence, pg_table_is_visible(c.oid), n.nspname LIKE '\''pg_temp%'\'' FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE relname = '\''some_temp_table'\''' \
    'CREATE TABLE party (id varchar(10) NOT NULL, name varchar(20), aname varchar(20))' \
    'CREATE INDEX idx2 ON party (name DESC NULLS FIRST, aname DESC NULLS LAST)' \
    'CREATE INDEX idx3 ON party (name ASC NULLS FIRST, aname ASC NULLS LAST)' \
    'SELECT pg_get_indexdef('\''idx2'\''::regclass), pg_get_indexdef('\''idx3'\''::regclass)' \
    'SELECT indoption FROM pg_index WHERE indexrelid IN ('\''idx2'\''::regclass, '\''idx3'\''::regclass) ORDER BY indexrelid' \
    'CREATE TABLE foo (id int, value int, CONSTRAINT foo_pk PRIMARY KEY (id), CONSTRAINT ch_1 CHECK (id > 0), UNIQUE (id) INCLUDE (value))' \
    'COMMENT ON CONSTRAINT foo_pk ON foo IS '\''pk comment'\''' \
    'COMMENT ON CONSTRAINT ch_1 ON foo IS '\''ch comment'\''' \
    'SELECT conname, obj_description(oid, '\''pg_constraint'\'') FROM pg_constraint WHERE conrelid = '\''foo'\''::regclass ORDER BY 1' \
    'CREATE TABLE t (id serial PRIMARY KEY)' \
    'ALTER SEQUENCE t_id_seq RENAME TO foobar_id_seq' \
    'SELECT pg_get_expr(adbin, adrelid) FROM pg_attrdef WHERE adrelid = '\''t'\''::regclass' \
    'CREATE TABLE fk2 (id int, x int, PRIMARY KEY (id, x))' \
    'CREATE TABLE fk (id int PRIMARY KEY, tid int, fk_id_del_set_null int, FOREIGN KEY (tid, fk_id_del_set_null) REFERENCES fk2 (id, x) ON DELETE SET NULL (fk_id_del_set_null))' \
    'CREATE INDEX idxs ON party (id) WITH (fillfactor = 50)' \
    'SELECT reloptions FROM pg_class WHERE relname = '\''idxs'\''' \
    'CREATE TABLE ival (a interval DAY TO SECOND(3), b interval(6), c interval YEAR)' \
    'SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = '\''ival'\''::regclass AND attnum > 0 ORDER BY attnum' \
    'SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = '\''fk'\''::regclass AND contype = '\''f'\'''
probe pr_refl2 "$(cat <<'WANT'
     conname     | description |   classoid    | objsubid 
-----------------+-------------+---------------+----------
 fk_1            | fk comment  | pg_constraint |        0
 foo_id_not_null |             |               |         
 foo_pk          | pk comment  | pg_constraint |        0
 un_1            | un comment  | pg_constraint |        0
(4 rows)

 conname | attnum | ord | indnkeyatts | description 
---------+--------+-----+-------------+-------------
 foo_pk  |      1 |   0 |           1 | pk comment
(1 row)

 id 
----
  1
(1 row)

ERROR:  cannot move an owned sequence into another schema
DETAIL:  Sequence "foobar_id_seq" is linked to table "t".
            pg_get_expr             
------------------------------------
 nextval('foobar_id_seq'::regclass)
(1 row)

 id | a | b 
----+---+---
  1 | 1 |  
(1 row)

 id | a | b 
----+---+---
  1 | 1 | 8
  2 | 2 | 2
(2 rows)

 id | a | b 
----+---+---
  1 | 1 | 8
  2 | 7 | 8
(2 rows)

ERROR:  column "b" referenced in ON DELETE SET action must be part of foreign key
                                 pg_get_constraintdef                                  | confdelsetcols 
---------------------------------------------------------------------------------------+----------------
 FOREIGN KEY (a, b) REFERENCES p(a, b) ON DELETE SET NULL (b)                          | {3}
 FOREIGN KEY (a, b) REFERENCES p(a, b) ON UPDATE SET DEFAULT ON DELETE SET DEFAULT (b) | {3}
 FOREIGN KEY (a, b) REFERENCES p(a, b) ON DELETE SET NULL (b, a)                       | {3,2}
(3 rows)

ERROR:  value 5 out of bounds for option "fillfactor"
DETAIL:  Valid values are between "10" and "100".
ERROR:  invalid value for integer option "fillfactor": x
ERROR:  unrecognized parameter "foo"
              reloptions               
---------------------------------------
 {deduplicate_items=off,fillfactor=80}
(1 row)

   reloptions    
-----------------
 {fillfactor=80}
(1 row)

 indexrelid  
-------------
 inc_a_b_key
 inc_b_a_idx
(2 rows)
WANT
)" \
    'CREATE TABLE foo (id int, foo_id int, CONSTRAINT foo_pk PRIMARY KEY (id), CONSTRAINT un_1 UNIQUE (id, foo_id), CONSTRAINT fk_1 FOREIGN KEY (foo_id) REFERENCES foo (id))' \
    'COMMENT ON CONSTRAINT foo_pk ON foo IS '\''pk comment'\''' \
    'COMMENT ON CONSTRAINT un_1 ON foo IS '\''un comment'\''' \
    'COMMENT ON CONSTRAINT fk_1 ON foo IS '\''fk comment'\''' \
    'SELECT c.conname, d.description, d.classoid::regclass, d.objsubid FROM pg_constraint c LEFT JOIN pg_description d ON d.objoid = c.oid WHERE c.conrelid = '\''foo'\''::regclass ORDER BY 1' \
    'SELECT c.conname, unnest(i.indkey) AS attnum, generate_subscripts(i.indkey, 1) AS ord, i.indnkeyatts, d.description FROM pg_constraint c JOIN pg_index i ON c.conindid = i.indexrelid LEFT JOIN pg_description d ON d.objoid = c.oid WHERE c.contype = '\''p'\'' AND c.conrelid IN ('\''foo'\''::regclass)' \
    'CREATE TABLE t (id serial PRIMARY KEY)' \
    'ALTER SEQUENCE t_id_seq RENAME TO foobar_id_seq' \
    'INSERT INTO t DEFAULT VALUES' \
    'SELECT * FROM t' \
    'CREATE SCHEMA s9; ALTER SEQUENCE foobar_id_seq SET SCHEMA s9' \
    'INSERT INTO t DEFAULT VALUES' \
    'SELECT pg_get_expr(adbin, adrelid) FROM pg_attrdef WHERE adrelid = '\''t'\''::regclass' \
    'CREATE TABLE p (a int, b int, PRIMARY KEY (a, b))' \
    'CREATE TABLE c (id int PRIMARY KEY, a int DEFAULT 7, b int DEFAULT 8, FOREIGN KEY (a, b) REFERENCES p ON DELETE SET NULL (b))' \
    'CREATE TABLE c2 (id int PRIMARY KEY, a int DEFAULT 7, b int DEFAULT 8, FOREIGN KEY (a, b) REFERENCES p ON DELETE SET DEFAULT (b) ON UPDATE SET DEFAULT)' \
    'INSERT INTO p VALUES (1, 1), (1, 8), (7, 8), (2, 2)' \
    'INSERT INTO c VALUES (1, 1, 1)' \
    'INSERT INTO c2 VALUES (1, 1, 1), (2, 2, 2)' \
    'DELETE FROM p WHERE a = 1 AND b = 1' \
    'SELECT * FROM c' \
    'SELECT * FROM c2 ORDER BY id' \
    'UPDATE p SET a = 3 WHERE a = 2' \
    'SELECT * FROM c2 ORDER BY id' \
    'CREATE TABLE c3 (id int PRIMARY KEY, a int, b int, FOREIGN KEY (a) REFERENCES p (a) ON DELETE SET NULL (b))' \
    'CREATE TABLE c4 (id int PRIMARY KEY, a int, b int, FOREIGN KEY (a, b) REFERENCES p ON DELETE SET NULL (b, a))' \
    'SELECT pg_get_constraintdef(oid), confdelsetcols FROM pg_constraint WHERE conrelid IN ('\''c'\''::regclass, '\''c2'\''::regclass, '\''c4'\''::regclass) AND contype = '\''f'\'' ORDER BY conrelid' \
    'CREATE INDEX ff ON p (a) WITH (fillfactor = 5)' \
    'CREATE INDEX ff ON p (a) WITH (fillfactor = '\''x'\'')' \
    'CREATE INDEX ff ON p (a) WITH (foo = 1)' \
    'CREATE INDEX ff ON p (a) WITH (fillfactor = 70, deduplicate_items = off)' \
    'ALTER INDEX ff SET (fillfactor = 80)' \
    'SELECT reloptions FROM pg_class WHERE relname = '\''ff'\''' \
    'ALTER INDEX ff RESET (deduplicate_items)' \
    'SELECT reloptions FROM pg_class WHERE relname = '\''ff'\''' \
    'CREATE TABLE inc (a int, b int, UNIQUE (a) INCLUDE (b)); CREATE INDEX ON inc (b) INCLUDE (a)' \
    'SELECT indexrelid::regclass FROM pg_index WHERE indrelid = '\''inc'\''::regclass ORDER BY 1::text'
probe pr_schema "$(cat <<'WANT'
 nextval | nextval 
---------+---------
     100 |     105
(1 row)
WANT
)" \
    'CREATE TYPE mood AS ENUM ('\''sad'\'', '\''ok'\'', '\''happy'\'')' \
    'CREATE TABLE author (id serial PRIMARY KEY, name text NOT NULL UNIQUE, born date, mood mood DEFAULT '\''ok'\'')' \
    'CREATE TABLE book (
    id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    author_id int NOT NULL REFERENCES author (id) ON DELETE CASCADE,
    title varchar(200) NOT NULL,
    price numeric(8,2) CHECK (price >= 0),
    tags text[],
    meta jsonb,
    added timestamptz NOT NULL DEFAULT '\''2026-01-01 00:00:00+00'\'')' \
    'CREATE INDEX book_title ON book (title)' \
    'CREATE UNIQUE INDEX book_author_title ON book (author_id, title)' \
    'CREATE VIEW cheap AS SELECT id, title, price FROM book WHERE price < 10' \
    'CREATE SEQUENCE ticket START 100 INCREMENT 5' \
    'COMMENT ON TABLE book IS '\''the books'\''' \
    'INSERT INTO author (name, born, mood) VALUES ('\''Ada'\'', '\''1815-12-10'\'', '\''happy'\''), ('\''Grace'\'', '\''1906-12-09'\'', NULL), ('\''O'\'''\''Brien'\'', NULL, '\''sad'\'')' \
    'INSERT INTO book (author_id, title, price, tags, meta)
    SELECT 1 + g % 3, '\''title '\'' || g, (g % 40) * 0.75, ARRAY['\''t'\'' || g % 5, '\''x'\''], ('\''{"n": '\'' || g || '\'', "s": "a\tb"}'\'')::jsonb
    FROM generate_series(1, 500) g' \
    'INSERT INTO book (author_id, title, price) VALUES (2, E'\''line\nbreak and \\ backslash'\'', NULL)' \
    'SELECT nextval('\''ticket'\''), nextval('\''ticket'\'')'
probe pr_seqn "$(cat <<'WANT'
NOTICE:  identifier "tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1" will be truncated to "tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1"
                             relname                             
-----------------------------------------------------------------
 tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1t_abc_seq
 tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1_q_key
 tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1t_pkey
 tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1
(4 rows)

NOTICE:  identifier "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" will be truncated to "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
NOTICE:  identifier "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" will be truncated to "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                             relname                             
-----------------------------------------------------------------
 xx
 xx_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_seq
 xx_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb_key
(3 rows)
WANT
)" \
    'CREATE TABLE "tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1tb1" (abc serial PRIMARY KEY, q text, UNIQUE (q))' \
    'SELECT relname FROM pg_class WHERE relname LIKE '\''tb1%'\'' ORDER BY 1' \
    'CREATE TABLE xx (aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa serial, bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb int UNIQUE)' \
    'SELECT relname FROM pg_class WHERE relname LIKE '\''xx%'\'' ORDER BY 1'
probe pr_types "$(cat <<'WANT'
   text    |    text    |   text    |  text   | text  |  text  
-----------+------------+-----------+---------+-------+--------
 $1,234.57 | -$1,234.50 | $1,234.56 | -$12.34 | $1.01 | -$1.01
(1 row)

 text  |  text  | text  | text  | text  | ?column? | text  
-------+--------+-------+-------+-------+----------+-------
 $3.50 | -$2.00 | $3.00 | $6.00 | $2.50 |      2.5 | $3.33
(1 row)

 text  | text  | numeric | numeric 
-------+-------+---------+---------
 $5.00 | $5.68 |    5.50 |   -0.07
(1 row)

  sum  |  min   |  max  
-------+--------+-------
 $0.50 | -$3.00 | $2.50
(1 row)

     array     | ?column? |     text      
---------------+----------+---------------
 {$1.00,$2.50} | t        | {$2.00,$3.00}
(1 row)

       text        |       text        |       text        |       text        |       text        
-------------------+-------------------+-------------------+-------------------+-------------------
 08:00:2b:01:02:03 | 08:00:2b:01:02:03 | 08:00:2b:01:02:03 | 08:00:2b:01:02:03 | 08:00:2b:01:02:03
(1 row)

          text           |          text           |          text           |       trunc       |       text        
-------------------------+-------------------------+-------------------------+-------------------+-------------------
 08:00:2b:01:02:03:04:05 | 08:00:2b:ff:fe:01:02:03 | 08:00:2b:01:02:03:04:05 | 08:00:2b:00:00:00 | 08:00:2b:01:02:03
(1 row)

 ?column? |       text        |       text        
----------+-------------------+-------------------
 t        | f7:ff:d4:fe:fd:fc | 0f:00:0b:01:02:03
(1 row)

ERROR:  invalid input syntax for type macaddr: "zz"
LINE 1: SELECT 'zz'::macaddr
               ^
ERROR:  macaddr8 data out of range to convert to macaddr
HINT:  Only addresses that have FF and FE as values in the 4th and 5th bytes from the left, for example xx:xx:xx:ff:fe:xx:xx:xx, are eligible to be converted from macaddr8 to macaddr.
 text | text | text | text |   text   |   text   
------+------+------+------+----------+----------
 1    | 101  | 1010 | 101  | 00011111 | 00011111
(1 row)

 text  | text | text | text | text | text 
-------+------+------+------+------+------
 10111 | 1000 | 0110 | 0011 | 1000 | 0011
(1 row)

 length | text | text | int4 | get_bit | set_bit | substring | position | bit_count | octet_length 
--------+------+------+------+---------+---------+-----------+----------+-----------+--------------
      5 | 0101 | 111  |    5 |       1 | 1101    | 101       |        3 |         3 |            2
(1 row)

 ?column? | ?column? | ?column? | ?column? | ?column? 
----------+----------+----------+----------+----------
 t        | t        | t        | t        | f
(1 row)

ERROR:  cannot AND bit strings of different sizes
ERROR:  "2" is not a valid binary digit
LINE 1: SELECT B'12'
               ^
    text     |        text        |    text     |       text        
-------------+--------------------+-------------+-------------------
 12:34:56+02 | 12:34:56.789-05:30 | 12:34:56+00 | 12:34:56+05:30:15
(1 row)

 ?column? | ?column? |   text   |    text     |    text     
----------+----------+----------+-------------+-------------
 f        | t        | 12:00:00 | 12:00:00+00 | 12:00:00+00
(1 row)

    text     |    text     |    text     |          text          |      pg_typeof      
-------------+-------------+-------------+------------------------+---------------------
 13:00:00+01 | 00:30:00+01 | 23:00:00+01 | 2020-01-01 11:00:00+00 | time with time zone
(1 row)

ERROR:  invalid input syntax for type time with time zone: "x"
LINE 1: SELECT 'x'::timetz
               ^
ERROR:  bit string length 2 does not match type bit(3)
ERROR:  bit string too long for type bit varying(2)
 id |   m    |         a         |           a8            | b | b3  |  v   | v2 |       t       |     t0      
----+--------+-------------------+-------------------------+---+-----+------+----+---------------+-------------
  1 | $12.50 | 08:00:2b:01:02:03 | 08:00:2b:01:02:03:04:05 | 1 | 101 | 1111 | 11 | 12:00:00.6+01 | 12:00:01+01
  4 | $3.00  |                   |                         |   | 011 |      |    | 11:00:00+00   | 
  5 | -$1.00 |                   |                         |   | 111 |      |    | 13:00:00+02   | 
(3 rows)

 id 
----
  4
  1
  5
(3 rows)

 id 
----
  1
  4
  5
(3 rows)

      format_type       
------------------------
 money
 macaddr
 macaddr8
 bit(1)
 bit(3)
 bit varying
 bit varying(2)
 time with time zone
 time(0) with time zone
(9 rows)

      data_type      
---------------------
 money
 macaddr
 macaddr8
 bit
 bit
 bit varying
 bit varying
 time with time zone
 time with time zone
(9 rows)
WANT
)" \
    'SELECT '\''1234.567'\''::money::text, '\''-1234.5'\''::money::text, '\''$1,234.56'\''::money::text, '\''(12.34)'\''::money::text, '\''1.005'\''::money::text, '\''-1.005'\''::money::text' \
    'SELECT ('\''1'\''::money + '\''2.50'\''::money)::text, ('\''5'\''::money - '\''7'\''::money)::text, ('\''2'\''::money * 1.5)::text, (3 * '\''2'\''::money)::text, ('\''10'\''::money / 4)::text, '\''10'\''::money / '\''4'\''::money, ('\''10'\''::money / 3.0::float8)::text' \
    'SELECT 5::money::text, 5.678::numeric::money::text, '\''5.5'\''::money::numeric, '\''-0.07'\''::money::numeric' \
    'SELECT sum(x)::text, min(x)::text, max(x)::text FROM (VALUES ('\''1'\''::money), ('\''2.5'\''), ('\''-3'\'')) v(x)' \
    'SELECT ARRAY['\''1'\''::money, '\''2.5'\'']::text, '\''{1,"$2.50"}'\''::money[] @> ARRAY['\''2.5'\''::money], ('\''{1,2,3}'\''::money[])[2:3]::text' \
    'SELECT '\''08:00:2b:01:02:03'\''::macaddr::text, '\''08-00-2b-01-02-03'\''::macaddr::text, '\''08002b:010203'\''::macaddr::text, '\''0800.2b01.0203'\''::macaddr::text, '\''08002b010203'\''::macaddr::text' \
    'SELECT '\''08:00:2B:01:02:03:04:05'\''::macaddr8::text, '\''08:00:2b:01:02:03'\''::macaddr8::text, '\''0800.2b01.0203.0405'\''::macaddr8::text, trunc('\''08:00:2b:01:02:03'\''::macaddr)::text, '\''08:00:2b:ff:fe:01:02:03'\''::macaddr8::macaddr::text' \
    'SELECT '\''08:00:2b:01:02:03'\''::macaddr < '\''08:00:2b:01:02:04'\''::macaddr, (~'\''08:00:2b:01:02:03'\''::macaddr)::text, ('\''ff:00:2b:01:02:03'\''::macaddr & '\''0f:0f:0f:0f:0f:0f'\''::macaddr)::text' \
    'SELECT '\''zz'\''::macaddr' \
    'SELECT '\''08:00:2b:01:02:03:04:05'\''::macaddr8::macaddr' \
    'SELECT '\''101'\''::bit::text, '\''101'\''::varbit::text, B'\''101'\''::bit(4)::text, B'\''10101'\''::bit(3)::text, x'\''1F'\''::bit(8)::text, '\''x1F'\''::varbit::text' \
    'SELECT (B'\''101'\'' || B'\''11'\'')::text, (B'\''1100'\'' & B'\''1010'\'')::text, (B'\''1100'\'' # B'\''1010'\'')::text, (~B'\''1100'\'')::text, (B'\''1100'\'' << 1)::text, (B'\''1100'\'' >> 2)::text' \
    'SELECT length(B'\''10101'\''), 5::bit(4)::text, (-1)::bit(3)::text, B'\''0101'\''::int4, get_bit(B'\''0101'\'', 1), set_bit(B'\''0101'\'', 0, 1)::text, substring(B'\''110101'\'' from 2 for 3)::text, position(B'\''01'\'' in B'\''11010'\''), bit_count(B'\''1101'\''), octet_length(B'\''110101101'\'')' \
    'SELECT B'\''1'\'' < B'\''10'\'', B'\''1'\'' < B'\''100000000'\'', B'\''0'\'' < B'\''00'\'', B'\''11'\'' > B'\''1'\'', B'\''100000000'\'' > B'\''10000000000000000000000000000000000000000000000000'\''' \
    'SELECT B'\''1100'\'' & B'\''10'\''' \
    'SELECT B'\''12'\''' \
    'SELECT '\''12:34:56+02'\''::timetz::text, '\''12:34:56.789-05:30'\''::timetz::text, '\''12:34:56'\''::timetz::text, '\''12:34:56+05:30:15'\''::timetz::text' \
    'SELECT '\''12:00+01'\''::timetz = '\''11:00+00'\''::timetz, '\''12:00+01'\''::timetz < '\''11:00+00'\''::timetz, '\''12:00+01'\''::timetz::time::text, '\''12:00'\''::time::timetz::text, '\''2020-01-01 12:00+00'\''::timestamptz::timetz::text' \
    'SELECT ('\''12:00+01'\''::timetz + '\''1 hour'\''::interval)::text, ('\''23:30+01'\''::timetz + '\''1 hour'\''::interval)::text, ('\''12:00+01'\''::timetz - '\''13 hours'\''::interval)::text, (date '\''2020-01-01'\'' + '\''12:00+01'\''::timetz)::text, pg_typeof(current_time)::text' \
    'SELECT '\''x'\''::timetz' \
    'CREATE TABLE ty (id int PRIMARY KEY, m money, a macaddr, a8 macaddr8, b bit, b3 bit(3), v varbit, v2 varbit(2), t timetz, t0 timetz(0))' \
    'INSERT INTO ty VALUES (1, '\''12.5'\'', '\''08:00:2b:01:02:03'\'', '\''08:00:2b:01:02:03:04:05'\'', '\''1'\'', '\''101'\'', '\''1111'\'', '\''11'\'', '\''12:00:00.6+01'\'', '\''12:00:00.6+01'\'')' \
    'INSERT INTO ty (id, b3) VALUES (2, '\''10'\'')' \
    'INSERT INTO ty (id, v2) VALUES (3, '\''101'\'')' \
    'INSERT INTO ty (id, m, b3, t) VALUES (4, 3, B'\''011'\'', '\''11:00+00'\''), (5, '\''-1'\'', B'\''111'\'', '\''13:00+02'\'')' \
    'SELECT id, m::text, a::text, a8::text, b::text, b3::text, v::text, v2::text, t::text, t0::text FROM ty ORDER BY id' \
    'SELECT id FROM ty WHERE b3 IS NOT NULL ORDER BY b3, id' \
    'SELECT id FROM ty WHERE t IS NOT NULL ORDER BY t DESC, id' \
    'SELECT format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = '\''ty'\''::regclass AND attnum > 1 ORDER BY attnum' \
    'SELECT data_type FROM information_schema.columns WHERE table_name = '\''ty'\'' AND column_name <> '\''id'\'' ORDER BY ordinal_position'
probe pr_uv "$(cat <<'WANT'
 id | a  | b | c  
----+----+---+----
  1 | x  | 1 | 10
  2 | y! | 2 | 20
  4 | w! | 7 |   
(3 rows)

ERROR:  cannot update column "ua" of view "v2"
DETAIL:  View columns that are not columns of their base relation are not updatable.
 k | ua | b 
---+----+---
 5 |    | 5
(1 row)

ERROR:  cannot insert into view "v3"
DETAIL:  Views containing GROUP BY are not automatically updatable.
HINT:  To enable inserting into the view, provide an INSTEAD OF INSERT trigger or an unconditional ON INSERT DO INSTEAD rule.
ERROR:  new row violates check option for view "vc"
DETAIL:  Failing row contains (6, n, 0, null).
ERROR:  new row violates check option for view "vc"
DETAIL:  Failing row contains (2, y!, 0, 20).
 table_name | is_updatable | is_insertable_into 
------------+--------------+--------------------
 v1         | YES          | YES
 v2         | YES          | YES
 v3         | NO           | NO
 vc         | YES          | YES
(4 rows)

 table_name | column_name | is_updatable 
------------+-------------+--------------
 v2         | k           | YES
 v2         | ua          | NO
 v2         | b           | YES
(3 rows)

 pg_relation_is_updatable | pg_relation_is_updatable | pg_column_is_updatable 
--------------------------+--------------------------+------------------------
                       28 |                        0 | f
(1 row)

 id | a  | b | c  
----+----+---+----
  1 | x  | 9 | 10
  2 | y! | 2 | 20
  4 | w! | 7 |   
  5 |    | 5 |   
  6 | n  | 6 |   
(5 rows)

 id | a  |  b  
----+----+-----
  2 | y! | 102
(1 row)

 id | a  |  b  | c  
----+----+-----+----
  1 | x  |   9 | 10
  2 | y! | 102 | 20
  4 | w! |   7 |   
  5 |    |   5 |   
  6 | n  |   6 |   
(5 rows)
WANT
)" \
    'CREATE TABLE base (id int PRIMARY KEY, a text, b int DEFAULT 7, c int)' \
    'INSERT INTO base VALUES (1, '\''x'\'', 1, 10), (2, '\''y'\'', 2, 20), (3, '\''z'\'', 3, 30)' \
    'CREATE VIEW v1 AS SELECT id, a, b FROM base WHERE b > 1' \
    'CREATE VIEW v2 AS SELECT id AS k, upper(a) AS ua, b FROM base' \
    'CREATE VIEW v3 AS SELECT b, count(*) FROM base GROUP BY b' \
    'CREATE VIEW vc AS SELECT id, a, b FROM base WHERE b > 1 WITH CHECK OPTION' \
    'INSERT INTO v1 (id, a) VALUES (4, '\''w'\'')' \
    'UPDATE v1 SET a = a || '\''!'\'' WHERE id >= 2' \
    'DELETE FROM v1 WHERE id = 3' \
    'SELECT * FROM base ORDER BY id' \
    'UPDATE v2 SET b = 9 WHERE k = 1' \
    'UPDATE v2 SET ua = '\''q'\''' \
    'INSERT INTO v2 (k, b) VALUES (5, 5) RETURNING *' \
    'INSERT INTO v3 VALUES (1, 1)' \
    'INSERT INTO vc VALUES (6, '\''n'\'', 0)' \
    'UPDATE vc SET b = 0 WHERE id = 2' \
    'INSERT INTO vc VALUES (6, '\''n'\'', 6)' \
    'SELECT table_name, is_updatable, is_insertable_into FROM information_schema.views WHERE table_schema = '\''public'\'' ORDER BY 1' \
    'SELECT table_name, column_name, is_updatable FROM information_schema.columns WHERE table_name IN ('\''v2'\'') ORDER BY ordinal_position' \
    'SELECT pg_relation_is_updatable('\''v1'\''::regclass, false), pg_relation_is_updatable('\''v3'\''::regclass, false), pg_column_is_updatable('\''v2'\''::regclass, 2::smallint, false)' \
    'SELECT * FROM base ORDER BY id' \
    'CREATE VIEW vv AS SELECT * FROM v1 WHERE id < 100' \
    'UPDATE vv SET b = b + 100 WHERE id = 2 RETURNING *' \
    'SELECT * FROM base ORDER BY id'
probe pr_uv2 "$(cat <<'WANT'
ERROR:  WITH CHECK OPTION is supported only on automatically updatable views
HINT:  Views containing GROUP BY are not automatically updatable.
ERROR:  WITH CHECK OPTION is supported only on automatically updatable views
HINT:  Views containing DISTINCT are not automatically updatable.
ERROR:  new row violates check option for view "lo"
DETAIL:  Failing row contains (11, 5, dflt, 5).
ERROR:  new row violates check option for view "hi_local"
DETAIL:  Failing row contains (12, 500, dflt, 5).
 id | a  
----+----
 13 | 50
(1 row)

 k | val |  ren  
---+-----+-------
 1 |   2 | (1,2)
(1 row)

ERROR:  column "hidden" of relation "ren" does not exist
LINE 1: UPDATE ren SET hidden = 1
                       ^
ERROR:  column "hidden" does not exist
LINE 1: SELECT hidden FROM ren
               ^
 id | a  |   b    | note 
----+----+--------+------
  2 | 20 | twox   | x
  3 | 30 | threey | y
(2 rows)

 id | a  |   b    
----+----+--------
  3 | 30 | threey
(1 row)

 id | n | a  
----+---+----
  2 | 1 | 21
(1 row)

ERROR:  cannot update column "n" of view "sub"
DETAIL:  View columns that are not columns of their base relation are not updatable.
 id | n | a  
----+---+----
 20 | 0 | 20
(1 row)

ERROR:  null value in column "id" of relation "t" violates not-null constraint
DETAIL:  Failing row contains (null, null, dflt, 5).
 id | a |  b   
----+---+------
 30 |   | dflt
(1 row)

 id | a  |  b   | hidden 
----+----+------+--------
  1 |  2 | one  |      0
  2 | 42 | pair |      0
 10 |  5 | dflt |      5
 13 | 50 | dflt |      5
 20 | 20 | dflt |      5
 30 |    | dflt |      5
(6 rows)

 table_name | check_option | is_updatable | is_insertable_into 
------------+--------------+--------------+--------------------
 hi_casc    | CASCADED     | YES          | YES
 hi_local   | LOCAL        | YES          | YES
 lo         | NONE         | YES          | YES
 ren        | NONE         | YES          | YES
 sub        | NONE         | YES          | YES
(5 rows)

 column_name | is_updatable 
-------------+--------------
 id          | YES
 n           | NO
 a           | YES
(3 rows)

             QUERY PLAN             
------------------------------------
 Update on t
   ->  Index Scan using t_pkey on t
         Index Cond: (id = 2)
         Filter: (a > 10)
(4 rows)
WANT
)" \
    'CREATE TABLE t (id int PRIMARY KEY, a int, b text DEFAULT '\''dflt'\'', hidden int DEFAULT 5)' \
    'CREATE TABLE o (id int, note text)' \
    'INSERT INTO t VALUES (1, 1, '\''one'\'', 0), (2, 20, '\''two'\'', 0), (3, 30, '\''three'\'', 0)' \
    'INSERT INTO o VALUES (2, '\''x'\''), (3, '\''y'\'')' \
    'CREATE VIEW lo AS SELECT id, a, b FROM t WHERE a > 10' \
    'CREATE VIEW hi_local AS SELECT id, a FROM lo WHERE a < 100 WITH LOCAL CHECK OPTION' \
    'CREATE VIEW hi_casc AS SELECT id, a FROM lo WHERE a < 100 WITH CASCADED CHECK OPTION' \
    'CREATE VIEW ren (k, val) AS SELECT id, a FROM t' \
    'CREATE VIEW sub AS SELECT id, (SELECT count(*) FROM o WHERE o.id = t.id) AS n, a FROM t' \
    'CREATE VIEW bad WITH (check_option = local) AS SELECT a, count(*) FROM t GROUP BY a' \
    'CREATE VIEW bad2 AS SELECT DISTINCT a FROM t WITH CHECK OPTION' \
    'INSERT INTO hi_local VALUES (10, 5)' \
    'INSERT INTO hi_casc VALUES (11, 5)' \
    'INSERT INTO hi_local VALUES (12, 500)' \
    'INSERT INTO hi_casc VALUES (13, 50) RETURNING *' \
    'UPDATE ren SET val = val + 1 WHERE k = 1 RETURNING k, val, ren' \
    'UPDATE ren SET hidden = 1' \
    'SELECT hidden FROM ren' \
    'UPDATE lo SET b = lo.b || o.note FROM o WHERE o.id = lo.id RETURNING lo.*, o.note' \
    'DELETE FROM lo WHERE id = 3 RETURNING *' \
    'UPDATE sub SET a = a + n WHERE id = 2 RETURNING *' \
    'UPDATE sub SET n = 1' \
    'INSERT INTO sub (id, a) VALUES (20, 20) RETURNING id, n, a' \
    'INSERT INTO lo DEFAULT VALUES' \
    'INSERT INTO lo (id) VALUES (30) RETURNING *' \
    'UPDATE lo SET (a, b) = (a * 2, '\''pair'\'') WHERE id = 2' \
    'SELECT * FROM t ORDER BY id' \
    'SELECT table_name, check_option, is_updatable, is_insertable_into FROM information_schema.views WHERE table_schema = '\''public'\'' ORDER BY 1' \
    'SELECT column_name, is_updatable FROM information_schema.columns WHERE table_name = '\''sub'\'' ORDER BY ordinal_position' \
    'EXPLAIN (COSTS OFF) UPDATE lo SET a = 11 WHERE id = 2'
probe pr_uvt "$(cat <<'WANT'
ERROR:  WITH CHECK OPTION is supported only on automatically updatable views
HINT:  Views containing DISTINCT are not automatically updatable.
 id | a  |   b    | note 
----+----+--------+------
  2 | 20 | twox   | x
  3 | 30 | threey | y
(2 rows)

 id | a |  b   
----+---+------
 30 |   | dflt
(1 row)

 id | a  |   b    
----+----+--------
  3 | 30 | threey
(1 row)

 k | val |  ren  
---+-----+-------
 1 |   2 | (1,2)
(1 row)

ERROR:  column "hidden" of relation "ren" does not exist
LINE 1: UPDATE ren SET hidden = 1
                       ^
ERROR:  column "hidden" does not exist
LINE 1: SELECT hidden FROM ren
               ^
 id | n | a  
----+---+----
  2 | 1 | 21
(1 row)

ERROR:  cannot update column "n" of view "sub"
DETAIL:  View columns that are not columns of their base relation are not updatable.
ERROR:  cannot insert into column "n" of view "sub"
DETAIL:  View columns that are not columns of their base relation are not updatable.
 id | n | a  
----+---+----
 20 | 0 | 20
(1 row)

ERROR:  cannot insert into view "grp"
DETAIL:  Views containing GROUP BY are not automatically updatable.
HINT:  To enable inserting into the view, provide an INSTEAD OF INSERT trigger or an unconditional ON INSERT DO INSTEAD rule.
ERROR:  new row violates check option for view "lo"
DETAIL:  Failing row contains (11, 5, dflt, 5).
ERROR:  new row violates check option for view "hi_local"
DETAIL:  Failing row contains (12, 500, dflt, 5).
ERROR:  new row violates check option for view "hi_casc"
DETAIL:  Failing row contains (2, 200, twox, 0).
 id | a  |  b   | hidden 
----+----+------+--------
  1 |  2 | one  |      0
  2 | 21 | twox |      0
 10 |  5 | dflt |      5
 20 | 20 | dflt |      5
 30 |    | dflt |      5
(5 rows)

 table_name | check_option | is_updatable | is_insertable_into 
------------+--------------+--------------+--------------------
 lo         | NONE         | YES          | YES
 hi_local   | LOCAL        | YES          | YES
 hi_casc    | CASCADED     | YES          | YES
 ren        | NONE         | YES          | YES
 sub        | NONE         | YES          | YES
 grp        | NONE         | NO           | NO
(6 rows)

 column_name | is_updatable 
-------------+--------------
 id          | YES
 n           | NO
 a           | YES
(3 rows)

ERROR:  syntax error at end of input
LINE 1: ...regclass, false), pg_relation_is_updatable('grp'::regclass, 
                                                                       ^
WANT
)" \
    'CREATE TABLE t (id int PRIMARY KEY, a int, b text DEFAULT '\''dflt'\'', hidden int DEFAULT 5)' \
    'CREATE TABLE o (id int, note text)' \
    'INSERT INTO t VALUES (1, 1, '\''one'\'', 0), (2, 20, '\''two'\'', 0), (3, 30, '\''three'\'', 0)' \
    'INSERT INTO o VALUES (2, '\''x'\''), (3, '\''y'\'')' \
    'CREATE VIEW lo AS SELECT id, a, b FROM t WHERE a > 10' \
    'CREATE VIEW hi_local AS SELECT id, a FROM lo WHERE a < 100 WITH LOCAL CHECK OPTION' \
    'CREATE VIEW hi_casc AS SELECT id, a FROM lo WHERE a < 100 WITH CASCADED CHECK OPTION' \
    'CREATE VIEW ren (k, val) AS SELECT id, a FROM t' \
    'CREATE VIEW sub AS SELECT id, (SELECT count(*) FROM o WHERE o.id = t.id) AS n, a FROM t' \
    'CREATE VIEW grp AS SELECT a, count(*) FROM t GROUP BY a' \
    'CREATE VIEW bad AS SELECT DISTINCT a FROM t WITH CHECK OPTION' \
    'UPDATE lo SET b = lo.b || o.note FROM o WHERE o.id = lo.id RETURNING lo.*, o.note' \
    'UPDATE lo SET b = '\''never'\'' WHERE id = 1' \
    'INSERT INTO lo (id) VALUES (30) RETURNING *' \
    'DELETE FROM lo WHERE id = 3 RETURNING *' \
    'UPDATE ren SET val = val + 1 WHERE k = 1 RETURNING k, val, ren' \
    'UPDATE ren SET hidden = 1' \
    'SELECT hidden FROM ren' \
    'UPDATE sub SET a = a + n WHERE id = 2 RETURNING *' \
    'UPDATE sub SET n = 1' \
    'INSERT INTO sub VALUES (40, 0, 4)' \
    'INSERT INTO sub (id, a) VALUES (20, 20) RETURNING id, n, a' \
    'INSERT INTO grp VALUES (1, 1)' \
    'INSERT INTO hi_local VALUES (10, 5)' \
    'INSERT INTO hi_casc VALUES (11, 5)' \
    'INSERT INTO hi_local VALUES (12, 500)' \
    'UPDATE hi_casc SET a = 200 WHERE id = 2' \
    'SELECT id, a, b, hidden FROM t ORDER BY id' \
    'SELECT table_name, check_option, is_updatable, is_insertable_into FROM information_schema.views WHERE table_schema = '\''public'\'' ' \
    'SELECT column_name, is_updatable FROM information_schema.columns WHERE table_name = '\''sub'\'' ' \
    'SELECT pg_relation_is_updatable('\''lo'\''::regclass, false), pg_relation_is_updatable('\''grp'\''::regclass, '
probe pr_uvt2 "$(cat <<'WANT'
ERROR:  WITH CHECK OPTION is supported only on automatically updatable views
HINT:  Views containing DISTINCT are not automatically updatable.
 id | a  |   b    | note 
----+----+--------+------
  2 | 20 | twox   | x
  3 | 30 | threey | y
(2 rows)

 id | a |  b   
----+---+------
 30 |   | dflt
(1 row)

 id | a  |   b    
----+----+--------
  3 | 30 | threey
(1 row)

 k | val |  ren  
---+-----+-------
 1 |   2 | (1,2)
(1 row)

ERROR:  column "hidden" of relation "ren" does not exist
LINE 1: UPDATE ren SET hidden = 1
                       ^
ERROR:  column "hidden" does not exist
LINE 1: SELECT hidden FROM ren
               ^
 id | n | a  
----+---+----
  2 | 1 | 21
(1 row)

ERROR:  cannot update column "n" of view "sub"
DETAIL:  View columns that are not columns of their base relation are not updatable.
ERROR:  cannot insert into column "n" of view "sub"
DETAIL:  View columns that are not columns of their base relation are not updatable.
 id | n | a  
----+---+----
 20 | 0 | 20
(1 row)

ERROR:  cannot insert into view "grp"
DETAIL:  Views containing GROUP BY are not automatically updatable.
HINT:  To enable inserting into the view, provide an INSTEAD OF INSERT trigger or an unconditional ON INSERT DO INSTEAD rule.
ERROR:  new row violates check option for view "lo"
DETAIL:  Failing row contains (11, 5, dflt, 5).
ERROR:  new row violates check option for view "hi_local"
DETAIL:  Failing row contains (12, 500, dflt, 5).
ERROR:  new row violates check option for view "hi_casc"
DETAIL:  Failing row contains (2, 200, twox, 0).
 id | a  |  b   | hidden 
----+----+------+--------
  1 |  2 | one  |      0
  2 | 21 | twox |      0
 10 |  5 | dflt |      5
 20 | 20 | dflt |      5
 30 |    | dflt |      5
(5 rows)

 table_name | check_option | is_updatable | is_insertable_into 
------------+--------------+--------------+--------------------
 lo         | NONE         | YES          | YES
 hi_local   | LOCAL        | YES          | YES
 hi_casc    | CASCADED     | YES          | YES
 ren        | NONE         | YES          | YES
 sub        | NONE         | YES          | YES
 grp        | NONE         | NO           | NO
(6 rows)

 column_name | is_updatable 
-------------+--------------
 id          | YES
 n           | NO
 a           | YES
(3 rows)

ERROR:  syntax error at end of input
LINE 1: ...regclass, false), pg_relation_is_updatable('grp'::regclass, 
                                                                       ^
WANT
)" \
    'CREATE TABLE t (id int PRIMARY KEY, a int, b text DEFAULT '\''dflt'\'', hidden int DEFAULT 5)' \
    'CREATE TABLE o (id int, note text)' \
    'INSERT INTO t VALUES (1, 1, '\''one'\'', 0), (2, 20, '\''two'\'', 0), (3, 30, '\''three'\'', 0)' \
    'INSERT INTO o VALUES (2, '\''x'\''), (3, '\''y'\'')' \
    'CREATE VIEW lo AS SELECT id, a, b FROM t WHERE a > 10' \
    'CREATE VIEW hi_local AS SELECT id, a FROM lo WHERE a < 100 WITH LOCAL CHECK OPTION' \
    'CREATE VIEW hi_casc AS SELECT id, a FROM lo WHERE a < 100 WITH CASCADED CHECK OPTION' \
    'CREATE VIEW ren (k, val) AS SELECT id, a FROM t' \
    'CREATE VIEW sub AS SELECT id, (SELECT count(*) FROM o WHERE o.id = t.id) AS n, a FROM t' \
    'CREATE VIEW grp AS SELECT a, count(*) FROM t GROUP BY a' \
    'CREATE VIEW bad AS SELECT DISTINCT a FROM t WITH CHECK OPTION' \
    'UPDATE lo SET b = lo.b || o.note FROM o WHERE o.id = lo.id RETURNING lo.*, o.note' \
    'UPDATE lo SET b = '\''never'\'' WHERE id = 1' \
    'INSERT INTO lo (id) VALUES (30) RETURNING *' \
    'DELETE FROM lo WHERE id = 3 RETURNING *' \
    'UPDATE ren SET val = val + 1 WHERE k = 1 RETURNING k, val, ren' \
    'UPDATE ren SET hidden = 1' \
    'SELECT hidden FROM ren' \
    'UPDATE sub SET a = a + n WHERE id = 2 RETURNING *' \
    'UPDATE sub SET n = 1' \
    'INSERT INTO sub VALUES (40, 0, 4)' \
    'INSERT INTO sub (id, a) VALUES (20, 20) RETURNING id, n, a' \
    'INSERT INTO grp VALUES (1, 1)' \
    'INSERT INTO hi_local VALUES (10, 5)' \
    'INSERT INTO hi_casc VALUES (11, 5)' \
    'INSERT INTO hi_local VALUES (12, 500)' \
    'UPDATE hi_casc SET a = 200 WHERE id = 2' \
    'SELECT id, a, b, hidden FROM t ORDER BY id' \
    'SELECT table_name, check_option, is_updatable, is_insertable_into FROM information_schema.views WHERE table_schema = '\''public'\'' ' \
    'SELECT column_name, is_updatable FROM information_schema.columns WHERE table_name = '\''sub'\'' ' \
    'SELECT pg_relation_is_updatable('\''lo'\''::regclass, false), pg_relation_is_updatable('\''grp'\''::regclass, '

probe pr_ro "$(cat <<'WANT'
ERROR:  cannot execute nextval() in a read-only transaction
ERROR:  cannot execute setval() in a read-only transaction
 nextval 
---------
       1
(1 row)

 setval 
--------
     10
(1 row)

 currval 
---------
      10
(1 row)

ERROR:  cannot execute nextval() in a read-only transaction
 default_transaction_read_only 
-------------------------------
 on
(1 row)

 transaction_read_only 
-----------------------
 on
(1 row)

ERROR:  cannot execute nextval() in a read-only transaction
ERROR:  cannot execute setval() in a read-only transaction
ERROR:  cannot execute INSERT in a read-only transaction
 default_transaction_read_only 
-------------------------------
 on
(1 row)

ERROR:  parameter "default_transaction_read_only" requires a Boolean value
 default_transaction_read_only 
-------------------------------
 off
(1 row)

 default_transaction_read_only 
-------------------------------
 on
(1 row)

ERROR:  cannot execute INSERT in a read-only transaction
 default_transaction_read_only 
-------------------------------
 off
(1 row)

 nextval 
---------
       1
(1 row)

 a 
---
 2
(1 row)

ERROR:  cannot execute DELETE in a read-only transaction
ERROR:  cannot execute SELECT in a read-only transaction
 a 
---
 2
(1 row)

ERROR:  cannot execute SELECT FOR UPDATE in a read-only transaction
ERROR:  current transaction is aborted, commands ignored until end of transaction block
ERROR:  constraints on permanent tables may reference only permanent tables
ERROR:  constraints on temporary tables may reference only temporary tables
WANT
)" \
    'CREATE SEQUENCE s' \
    'CREATE TEMP SEQUENCE ts' \
    'CREATE TABLE x (a int PRIMARY KEY)' \
    'BEGIN READ ONLY' \
    'SELECT nextval('\''s'\'')' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'SELECT setval('\''s'\'', 5)' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'SELECT nextval('\''ts'\'')' \
    'SELECT setval('\''ts'\'', 10)' \
    'SELECT currval('\''ts'\'')' \
    'ROLLBACK' \
    'BEGIN' \
    'SET TRANSACTION READ ONLY' \
    'SELECT nextval('\''s'\'')' \
    'ROLLBACK' \
    'SET default_transaction_read_only = on' \
    'SHOW default_transaction_read_only' \
    'SHOW transaction_read_only' \
    'SELECT nextval('\''s'\'')' \
    'SELECT setval('\''s'\'', 3, false)' \
    'INSERT INTO x VALUES (1)' \
    'BEGIN READ WRITE' \
    'INSERT INTO x VALUES (2)' \
    'COMMIT' \
    'SET default_transaction_read_only = yes' \
    'SHOW default_transaction_read_only' \
    'SET default_transaction_read_only = maybe' \
    'SET default_transaction_read_only = 0' \
    'SHOW default_transaction_read_only' \
    'SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY' \
    'SHOW default_transaction_read_only' \
    'INSERT INTO x VALUES (3)' \
    'RESET default_transaction_read_only' \
    'SHOW default_transaction_read_only' \
    'SELECT nextval('\''s'\'')' \
    'SELECT a FROM x ORDER BY a' \
    'CREATE TEMP TABLE tt (a int)' \
    'BEGIN READ ONLY' \
    'DELETE FROM x WHERE false' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'WITH w AS (INSERT INTO x VALUES (9) RETURNING a) SELECT * FROM w' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'INSERT INTO tt VALUES (1)' \
    'UPDATE tt SET a = 2' \
    'SELECT a FROM tt' \
    'SELECT * FROM x FOR UPDATE' \
    'SELECT * FROM tt FOR UPDATE' \
    'ROLLBACK' \
    'CREATE TEMP TABLE tp (id int PRIMARY KEY)' \
    'CREATE TABLE pc (id int REFERENCES tp)' \
    'CREATE TABLE pp (id int PRIMARY KEY)' \
    'CREATE TEMP TABLE tc (id int REFERENCES pp)'
probe pr_dmlcte "$(cat <<'WANT'
 id | v  
----+----
  1 | 10
  2 | 20
(2 rows)

 count 
-------
     2
(1 row)

 id | v  
----+----
  1 | 11
(1 row)

 count | count 
-------+-------
     1 |     1
(1 row)

  v  | v  
-----+----
 100 | 11
(1 row)

 count | count 
-------+-------
     1 |     0
(1 row)

 id |  v  
----+-----
  1 | 100
  3 |  30
  4 |  40
(3 rows)

 id | v 
----+---
  1 | 6
(1 row)

 id | v  
----+----
  1 |  6
  3 | 30
  4 | 40
(3 rows)

 id | v 
----+---
  3 | 7
(1 row)

 id | v 
----+---
  1 | 6
(1 row)

 id | v  
----+----
  3 |  7
  4 | 40
(2 rows)

ERROR:  duplicate key value violates unique constraint "t_pkey"
DETAIL:  Key (id)=(9) already exists.
ERROR:  duplicate key value violates unique constraint "t_pkey"
DETAIL:  Key (id)=(10) already exists.
 id | v  
----+----
  3 |  7
  4 | 40
(2 rows)

 id | v 
----+---
(0 rows)

 id |  v  
----+-----
 10 | 102
(1 row)

  v  |  v  
-----+-----
 200 | 201
(1 row)

  v  
-----
 201
(1 row)

 pid 
-----
   1
(1 row)
WANT
)" \
    'create table t(id int primary key, v int)' \
    'insert into t values (1, 10), (2, 20)' \
    'with u as (update t set v = v + 1 where id = 1 returning *) select * from t order by id' \
    'with d as (delete from t where id = 2 returning *) select count(*) from t' \
    'select * from t order by id' \
    'with i as (insert into t values (3, 30) returning *) select (select count(*) from t), (select count(*) from i)' \
    'with a as (update t set v = 100 where id = 1 returning v), b as (select v from t where id = 1) select (select v from a), (select v from b)' \
    'with a as (insert into t values (4, 40) returning id), b as (update t set v = -1 where id = 4 returning id) select (select count(*) from a), (select count(*) from b)' \
    'select * from t order by id' \
    'with a as (update t set v = 5 where id = 1 returning id) update t set v = 6 where id = 1 returning *' \
    'select * from t order by id' \
    'with a as (delete from t where id = 3 returning id) update t set v = 7 where id = 3 returning *' \
    'with a as (update t set v = 8 where id = 1 returning id) delete from t where id = 1 returning *' \
    'select * from t order by id' \
    'with a as (insert into t values (9, 90) returning id) insert into t values (9, 91) on conflict (id) do update set v = excluded.v returning *' \
    'with a as (insert into t values (10, 100) returning id) insert into t values (10, 101) on conflict (id) do nothing returning *' \
    'select * from t order by id' \
    'with a as (update t set v = 11 where id = 1 returning id) select * from t where id = 1 for update' \
    'with a as (delete from t where id = 10 returning id) insert into t values (10, 102) returning *' \
    'begin' \
    'insert into t values (20, 200)' \
    'with a as (update t set v = 201 where id = 20 returning v) select v, (select v from a) from t where id = 20' \
    'select v from t where id = 20' \
    'commit' \
    'create table p(id int primary key)' \
    'create table c(pid int references p)' \
    'with x as (insert into p values (1) returning id) insert into c select id from x' \
    'select * from c'
probe pr_domcast "$(cat <<'WANT'
 posint 
--------
      5
(1 row)

ERROR:  value for domain posint violates check constraint "posint_check"
 posint 
--------
       
(1 row)

ERROR:  domain nn does not allow null values
 nn 
----
 x
(1 row)

ERROR:  value for domain posint violates check constraint "posint_check"
ERROR:  value for domain small violates check constraint "small_check1"
ERROR:  value for domain small violates check constraint "small_check"
 ?column? 
----------
        8
(1 row)

ERROR:  value for domain posint violates check constraint "posint_check"
ERROR:  value for domain posint violates check constraint "posint_check"
LINE 1: SELECT '{1,-1}'::posint[]
               ^
 posint 
--------
 {1,2}
(1 row)

ERROR:  value for domain posint violates check constraint "posint_check"
 array 
-------
 {1,2}
(1 row)

ERROR:  domain nn does not allow null values
LINE 1: SELECT '{a,NULL}'::nn[]
               ^
ERROR:  value for domain posint violates check constraint "posint_check"
 case 
------
    1
     
(2 rows)

 coalesce 
----------
        5
(1 row)

ERROR:  value for domain posint violates check constraint "posint_check"
LINE 1: INSERT INTO t VALUES (1, '{1,-1}')
                                 ^
ERROR:  value for domain posint violates check constraint "posint_check"
ERROR:  value for domain posint violates check constraint "posint_check"
 a |    b    
---+---------
 1 | {1,2,3}
 2 | 
(2 rows)

ERROR:  value for domain posint violates check constraint "posint_check"
ERROR:  domain nn does not allow null values
LINE 1: INSERT INTO u VALUES ('{a,NULL}')
                              ^
   c   
-------
 {a,b}
(1 row)

ERROR:  value for domain posint violates check constraint "posint_check"
 x 
---
 1
 2
(2 rows)

ERROR:  value for domain posint violates check constraint "posint_check"
 ?column? 
----------
        5
(1 row)

ERROR:  domain nn does not allow null values
 atttypid 
----------
 posint
 posint[]
(2 rows)
WANT
)" \
    'CREATE DOMAIN posint AS int CHECK (VALUE > 0)' \
    'CREATE DOMAIN nn AS text NOT NULL' \
    'CREATE DOMAIN small AS int CHECK (VALUE < 10) CHECK (VALUE <> 5)' \
    'SELECT 5::posint' \
    'SELECT (-1)::posint' \
    'SELECT NULL::posint' \
    'SELECT NULL::nn' \
    'SELECT '\''x'\''::nn' \
    'SELECT CAST(-3 AS posint)' \
    'SELECT 5::small' \
    'SELECT 12::small' \
    'SELECT '\''7'\''::posint + 1' \
    'SELECT (-1)::posint::int' \
    'SELECT '\''{1,-1}'\''::posint[]' \
    'SELECT '\''{1,2}'\''::posint[]' \
    'SELECT ARRAY[1,-2]::posint[]' \
    'SELECT ARRAY[1,2]::posint[]' \
    'SELECT '\''{a,NULL}'\''::nn[]' \
    'SELECT a FROM (VALUES (1), (-1)) v(a) WHERE a::posint > 0' \
    'SELECT CASE WHEN a > 0 THEN a::posint END FROM (VALUES (1), (-1)) v(a) ORDER BY 1' \
    'SELECT coalesce(NULL, 5)::posint' \
    'CREATE TABLE t (a posint, b posint[])' \
    'INSERT INTO t VALUES (1, '\''{1,-1}'\'')' \
    'INSERT INTO t VALUES (1, ARRAY[2,-2])' \
    'INSERT INTO t VALUES (1, '\''{1,2}'\'')' \
    'INSERT INTO t VALUES (2, NULL)' \
    'UPDATE t SET b = b || -3 WHERE a = 1' \
    'UPDATE t SET b = b || 3 WHERE a = 1' \
    'SELECT a, b FROM t ORDER BY a' \
    'INSERT INTO t SELECT v, ARRAY[v] FROM (VALUES (4), (-4)) s(v)' \
    'CREATE TABLE u (c nn[])' \
    'INSERT INTO u VALUES ('\''{a,NULL}'\'')' \
    'INSERT INTO u VALUES ('\''{a,b}'\'')' \
    'SELECT c FROM u' \
    'CREATE VIEW vv AS SELECT a::posint AS x FROM (VALUES (1), (-1)) v(a)' \
    'SELECT * FROM vv' \
    'CREATE VIEW vok AS SELECT a::posint AS x FROM (VALUES (1), (2)) v(a)' \
    'SELECT * FROM vok ORDER BY x' \
    'PREPARE p(posint) AS SELECT $1' \
    'EXECUTE p(-5)' \
    'EXECUTE p(5)' \
    'PREPARE q(nn) AS SELECT $1' \
    'EXECUTE q(NULL)' \
    'SELECT atttypid::regtype FROM pg_attribute WHERE attrelid = '\''t'\''::regclass AND attnum > 0 ORDER BY attnum'

probe pr_seqdep "$(cat <<'WANT'
ERROR:  cannot drop sequence t1_f1_seq because other objects depend on it
DETAIL:  default value for column f1 of table t1 depends on sequence t1_f1_seq
HINT:  Use DROP ... CASCADE to drop the dependent objects too.
ERROR:  cannot drop sequence myseq2 because other objects depend on it
DETAIL:  default value for column f2 of table t1 depends on sequence myseq2
HINT:  Use DROP ... CASCADE to drop the dependent objects too.
 column_name |           column_default            
-------------+-------------------------------------
 f1          | nextval('t1_f1_seq'::regclass)
 f2          | nextval('myseq2'::regclass)
 f3          | nextval(('myseq3'::text)::regclass)
(3 rows)

NOTICE:  drop cascades to default value for column a of table t9
NOTICE:  drop cascades to default value for column b of table t9
 column_name | column_default 
-------------+----------------
 a           | 
 b           | 
(2 rows)

ERROR:  null value in column "b" of relation "t9" violates not-null constraint
DETAIL:  Failing row contains (null, null).
 a | b 
---+---
(0 rows)

ERROR:  sequence "t1_f1_seq" does not exist
 nextval 
---------
       1
(1 row)

 lastval 
---------
       1
(1 row)

ERROR:  lastval is not yet defined in this session
 nextval 
---------
       1
(1 row)

 last_value | is_called 
------------+-----------
          1 | t
(1 row)
WANT
)" \
    'CREATE TEMP SEQUENCE myseq2' \
    'CREATE TEMP SEQUENCE myseq3' \
    'CREATE TEMP TABLE t1 (f1 serial, f2 int DEFAULT nextval('\''myseq2'\''), f3 int DEFAULT nextval('\''myseq3'\''::text))' \
    'DROP SEQUENCE t1_f1_seq' \
    'DROP SEQUENCE myseq2' \
    'DROP SEQUENCE myseq3' \
    'SELECT column_name, column_default FROM information_schema.columns WHERE table_name = '\''t1'\'' ORDER BY ordinal_position' \
    'CREATE SEQUENCE s9' \
    'CREATE TABLE t9 (a int DEFAULT nextval('\''s9'\''), b serial)' \
    'DROP SEQUENCE s9 CASCADE' \
    'DROP SEQUENCE t9_b_seq CASCADE' \
    'SELECT column_name, column_default FROM information_schema.columns WHERE table_name = '\''t9'\'' ORDER BY ordinal_position' \
    'INSERT INTO t9 DEFAULT VALUES' \
    'SELECT * FROM t9' \
    'DROP TABLE t1' \
    'DROP SEQUENCE t1_f1_seq' \
    'DROP SEQUENCE myseq2' \
    'CREATE SEQUENCE seq2' \
    'SELECT nextval('\''seq2'\'')' \
    'SELECT lastval()' \
    'DROP SEQUENCE seq2' \
    'SELECT lastval()' \
    'CREATE SEQUENCE test_seq1' \
    'SELECT nextval('\''test_seq1'\'')' \
    'SELECT * FROM pg_get_sequence_data('\''test_seq1'\'')'
probe pr_oc "$(cat <<'WANT'
 key | fruit 
-----+-------
(0 rows)

 key |   fruit   
-----+-----------
  23 | Jackfruit
(1 row)

 key | fruit 
-----+-------
(0 rows)

 key | fruit 
-----+-------
  23 | Apple
(1 row)

 key | fruit 
-----+-------
  24 | n
(1 row)

ERROR:  ON CONFLICT DO UPDATE requires inference specification or constraint name
LINE 1: INSERT INTO ict VALUES (1, 'Apple') ON CONFLICT DO UPDATE SE...
                                            ^
HINT:  For example, ON CONFLICT (column_name).
ERROR:  there is no unique or exclusion constraint matching the ON CONFLICT specification
ERROR:  there is no unique or exclusion constraint matching the ON CONFLICT specification
 a | b 
---+---
 1 | 2
(1 row)
WANT
)" \
    'CREATE TABLE ict (key int PRIMARY KEY, fruit text)' \
    'INSERT INTO ict VALUES (23, '\''Jackfruit'\'')' \
    'INSERT INTO ict AS i VALUES (23, '\''Jackfruit'\'') ON CONFLICT (key) DO UPDATE SET fruit = excluded.fruit WHERE i.* != excluded.* RETURNING *' \
    'INSERT INTO ict AS i VALUES (23, '\''Jackfruit'\'') ON CONFLICT (key) DO UPDATE SET fruit = excluded.fruit WHERE i.* = excluded.* RETURNING *' \
    'INSERT INTO ict AS i VALUES (23, '\''Apple'\'') ON CONFLICT (key) DO UPDATE SET fruit = excluded.fruit WHERE i.* = excluded.* RETURNING *' \
    'INSERT INTO ict AS i VALUES (23, '\''Apple'\'') ON CONFLICT (key) DO UPDATE SET fruit = excluded.fruit WHERE i.* <> excluded.* RETURNING *' \
    'INSERT INTO ict VALUES (24, NULL)' \
    'INSERT INTO ict AS i VALUES (24, NULL) ON CONFLICT (key) DO UPDATE SET fruit = '\''n'\'' WHERE i.* = excluded.* RETURNING *' \
    'INSERT INTO ict VALUES (1, '\''Apple'\'') ON CONFLICT DO UPDATE SET fruit = excluded.fruit' \
    'CREATE TABLE ic (a bigint, b bigint)' \
    'CREATE UNIQUE INDEX ici1 ON ic (coalesce(a, 0))' \
    'CREATE UNIQUE INDEX ici2 ON ic (b) WHERE coalesce(a, 1) > 0' \
    'INSERT INTO ic VALUES (1, 2) ON CONFLICT (b) WHERE coalesce(a, 1) > 0 DO NOTHING' \
    'INSERT INTO ic VALUES (1, 2) ON CONFLICT (b) WHERE coalesce(a, 1) > 1 DO NOTHING' \
    'INSERT INTO ic VALUES (1, 2) ON CONFLICT (b) WHERE coalesce(a, 1) >= 5 AND b = 2 DO NOTHING' \
    'INSERT INTO ic VALUES (1, 2) ON CONFLICT (b) WHERE coalesce(a, 1) > -1 DO NOTHING' \
    'INSERT INTO ic VALUES (1, 2) ON CONFLICT (b) WHERE coalesce(a, 1) = 0 DO NOTHING' \
    'SELECT * FROM ic'

probe pr_vdef "$(cat <<'WANT'
 ?column? | ?column? 
----------+----------
 t        | t
(1 row)

 ?column? 
----------
 t
(1 row)

 ?column? 
----------
 t
(1 row)

 ?column? 
----------
 t
(1 row)

 ?column? 
----------
 t
(1 row)

 ?column? 
----------
 t
(1 row)

 ?column? 
----------
 t
(1 row)

ERROR:  relation "nosuch" does not exist
ERROR:  relation "mixed" does not exist
ERROR:  invalid name syntax
ERROR:  relation "12345" does not exist
 ?column? 
----------
 t
(1 row)

 ?column? 
----------
 t
(1 row)
WANT
)" \
    'CREATE TABLE t (a int, b text)' \
    'CREATE VIEW vv AS SELECT a FROM t' \
    'CREATE SCHEMA s2' \
    'CREATE VIEW s2.w AS SELECT b FROM t' \
    'CREATE VIEW "Mixed" AS SELECT 1 AS one' \
    'SELECT pg_get_viewdef('\''vv'\'') IS NOT NULL, pg_get_viewdef('\''vv'\'') = pg_get_viewdef('\''vv'\''::regclass)' \
    'SELECT pg_get_viewdef('\''vv'\'', true) = pg_get_viewdef('\''vv'\''::regclass, true)' \
    'SELECT pg_get_viewdef('\''s2.w'\'') = pg_get_viewdef('\''s2.w'\''::regclass)' \
    'SELECT pg_get_viewdef('\''public.vv'\''::text) = pg_get_viewdef('\''vv'\''::regclass)' \
    'SELECT pg_get_viewdef('\''"Mixed"'\'') = pg_get_viewdef('\''"Mixed"'\''::regclass)' \
    'SELECT pg_get_viewdef('\''VV'\'') = pg_get_viewdef('\''vv'\''::regclass)' \
    'SELECT pg_get_viewdef('\''t'\'') IS NULL' \
    'SELECT pg_get_viewdef('\''nosuch'\'')' \
    'SELECT pg_get_viewdef('\''Mixed'\'')' \
    'SELECT pg_get_viewdef('\'''\'')' \
    'SELECT pg_get_viewdef('\''12345'\'')' \
    'SELECT pg_get_viewdef(NULL::text) IS NULL' \
    'SELECT pg_get_viewdef(c.oid) = pg_get_viewdef('\''vv'\'') FROM pg_class c WHERE relname = '\''vv'\'''
probe pr_domty "$(cat <<'WANT'
 pg_typeof | pg_typeof | pg_typeof | pg_typeof 
-----------+-----------+-----------+-----------
 pos       | word      | pos       | nn
(1 row)

 pg_typeof | pg_typeof | pg_typeof | pg_typeof 
-----------+-----------+-----------+-----------
 pos       | word      | pos[]     | integer
(1 row)

 pg_typeof | pg_typeof | pg_typeof | pg_typeof 
-----------+-----------+-----------+-----------
 pos[]     | pos[]     | integer   | integer
(1 row)

 pg_typeof | pg_typeof 
-----------+-----------
 pos       | pos
(1 row)

 pg_typeof | pg_typeof 
-----------+-----------
 pos       | text
(1 row)

ERROR:  value for domain pos violates check constraint "pos_check"
 pg_typeof 
-----------
 pos
(1 row)

ERROR:  domain nn does not allow null values
 pg_typeof | ?column? 
-----------+----------
 pos       |        5
(1 row)
WANT
)" \
    'CREATE DOMAIN pos AS int CHECK (VALUE > 0)' \
    'CREATE DOMAIN word AS text' \
    'CREATE DOMAIN nn AS int NOT NULL' \
    'CREATE TABLE t (x pos, y word, z pos[], w int)' \
    'INSERT INTO t VALUES (1, '\''a'\'', '\''{2}'\'', 3)' \
    'SELECT pg_typeof(1::pos), pg_typeof('\''q'\''::word), pg_typeof(NULL::pos), pg_typeof(5::nn)' \
    'SELECT pg_typeof(x), pg_typeof(y), pg_typeof(z), pg_typeof(w) FROM t' \
    'SELECT pg_typeof('\''{1,2}'\''::pos[]), pg_typeof(ARRAY[1]::pos[]), pg_typeof(x::int), pg_typeof(x + 1) FROM t' \
    'SELECT pg_typeof(t.x), pg_typeof((x)) FROM t' \
    'SELECT pg_typeof(CAST(2 AS pos)), pg_typeof(y || '\''b'\'') FROM t' \
    'SELECT pg_typeof(0::pos)' \
    'SELECT pg_typeof(x) FROM (SELECT x FROM t) s' \
    'SELECT pg_typeof(NULL::nn)' \
    'PREPARE p(pos) AS SELECT pg_typeof($1), $1 + 1' \
    'EXECUTE p(4)'
probe pr_ro2 "$(cat <<'WANT'
ERROR:  cannot execute CREATE TABLE in a read-only transaction
ERROR:  cannot execute CREATE TABLE in a read-only transaction
ERROR:  cannot execute DROP TABLE in a read-only transaction
ERROR:  cannot execute DROP VIEW in a read-only transaction
ERROR:  cannot execute ALTER TABLE in a read-only transaction
ERROR:  cannot execute ALTER VIEW in a read-only transaction
ERROR:  cannot execute ALTER TABLE in a read-only transaction
ERROR:  cannot execute CREATE INDEX in a read-only transaction
ERROR:  cannot execute CREATE VIEW in a read-only transaction
ERROR:  cannot execute COMMENT in a read-only transaction
ERROR:  cannot execute CREATE DOMAIN in a read-only transaction
ERROR:  cannot execute ALTER DOMAIN in a read-only transaction
ERROR:  cannot execute TRUNCATE TABLE in a read-only transaction
ERROR:  cannot execute CREATE SEQUENCE in a read-only transaction
ERROR:  cannot execute ALTER SEQUENCE in a read-only transaction
ERROR:  cannot execute DROP SEQUENCE in a read-only transaction
ERROR:  cannot execute GRANT in a read-only transaction
ERROR:  cannot execute REVOKE in a read-only transaction
ERROR:  cannot execute CREATE SCHEMA in a read-only transaction
ERROR:  cannot execute CREATE TYPE in a read-only transaction
ERROR:  cannot execute ALTER TYPE in a read-only transaction
ERROR:  cannot execute DROP TYPE in a read-only transaction
ERROR:  cannot execute CREATE ROLE in a read-only transaction
ERROR:  cannot execute DROP ROLE in a read-only transaction
ERROR:  cannot execute CREATE MATERIALIZED VIEW in a read-only transaction
ERROR:  cannot execute CREATE TABLE in a read-only transaction
ERROR:  cannot execute DROP DOMAIN in a read-only transaction
WANT
)" \
    'CREATE TABLE t (a int)' \
    'CREATE VIEW vv AS SELECT a FROM t' \
    'CREATE SEQUENCE s' \
    'CREATE DOMAIN d AS int' \
    'CREATE TYPE en AS ENUM ('\''a'\'')' \
    'BEGIN READ ONLY' \
    'CREATE TABLE q (a int)' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'CREATE TEMP TABLE tt (a int)' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'DROP TABLE t' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'DROP VIEW vv' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'ALTER TABLE t ADD COLUMN w int' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'ALTER VIEW vv RENAME TO v2' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'ALTER TABLE t RENAME TO t2' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'CREATE INDEX ON t (a)' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'CREATE VIEW v3 AS SELECT 1' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'COMMENT ON TABLE t IS '\''x'\''' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'CREATE DOMAIN f AS int' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'ALTER DOMAIN d SET DEFAULT 1' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'TRUNCATE t' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'CREATE SEQUENCE s2' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'ALTER SEQUENCE s RESTART' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'DROP SEQUENCE s' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'GRANT SELECT ON t TO PUBLIC' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'REVOKE SELECT ON t FROM PUBLIC' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'CREATE SCHEMA s1' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'CREATE TYPE e2 AS ENUM ('\''a'\'')' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'ALTER TYPE en ADD VALUE '\''b'\''' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'DROP TYPE en' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'CREATE ROLE r1' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'DROP ROLE IF EXISTS r1' \
    'ROLLBACK' \
    'BEGIN READ ONLY' \
    'CREATE MATERIALIZED VIEW mv AS SELECT 1' \
    'ROLLBACK' \
    'SET default_transaction_read_only = on' \
    'CREATE TABLE q (a int)' \
    'DROP DOMAIN d'

probe pr_srf "$(cat <<'WANT'
 g | c 
---+---
 1 | x
 2 | x
(2 rows)

 n | one 
---+-----
 2 |   1
 3 |   1
(2 rows)

 x | n 
---+---
 b | 2
(1 row)

 _pg_expandarray 
-----------------
 (7,1)
 (8,2)
(2 rows)

 x | n 
---+---
 6 | 2
 5 | 1
(2 rows)

 json_each 
-----------
 (a,1)
 (b,[2])
(2 rows)

 f2  
-----
 two
(1 row)

 n 
---
 1
(1 row)

 oid | regproc |        regprocedure         
-----+---------+-----------------------------
 750 | int4in  | float8out(double precision)
(1 row)

 max_index_keys 
----------------
 32
(1 row)

 block_size 
------------
 8192
(1 row)

       name        | setting 
-------------------+---------
 block_size        | 8192
 max_function_args | 100
 max_index_keys    | 32
(3 rows)

     word      | catcode | barelabel |                   catdesc                    |     baredesc      
---------------+---------+-----------+----------------------------------------------+-------------------
 abort         | U       | t         | unreserved                                   | can be bare label
 as            | R       | f         | reserved                                     | requires AS
 authorization | T       | t         | reserved (can be function or type name)      | can be bare label
 between       | C       | t         | unreserved (cannot be function or type name) | can be bare label
 select        | R       | t         | reserved                                     | can be bare label
 zone          | U       | t         | unreserved                                   | can be bare label
(6 rows)

 count | count 
-------+-------
   494 |    78
(1 row)

    typname    |    typinput    |    typoutput    |    typreceive    |     typsend      
---------------+----------------+-----------------+------------------+------------------
 _regnamespace | array_in       | array_out       | array_recv       | array_send
 regnamespace  | regnamespacein | regnamespaceout | regnamespacerecv | regnamespacesend
(2 rows)

   conname    | conindid 
--------------+----------
 fk1_y_x_fkey | pk1_pkey
(1 row)

 relname  | relpages | reltuples 
----------+----------+-----------
 pk1_ba   |        1 |         0
 pk1_pkey |        1 |         0
(2 rows)

 attname 
---------
 b
 a
(2 rows)

  proname   |        prorettype        | proretset | proisstrict | provolatile | pronargs | prokind 
------------+--------------------------+-----------+-------------+-------------+----------+---------
 count      | bigint                   | f         | f           | i           |        0 | a
 count      | bigint                   | f         | f           | i           |        1 | a
 lower      | text                     | f         | t           | i           |        1 | f
 now        | timestamp with time zone | f         | t           | s           |        0 | f
 row_number | bigint                   | f         | f           | i           |        0 | w
(5 rows)
WANT
)" \
    'SELECT * FROM (SELECT generate_series(1, 4) AS g, '\''x'\'' AS c) s WHERE g <= 2' \
    'SELECT * FROM (SELECT (information_schema._pg_expandarray(ARRAY[30, 40, 50])).n AS n, 1 AS one) s WHERE n > 1 ORDER BY n' \
    'SELECT (s.k).x, (s.k).n FROM (SELECT information_schema._pg_expandarray(ARRAY['\''a'\'', '\''b'\'']) AS k) s WHERE (s.k).n = 2' \
    'SELECT information_schema._pg_expandarray(ARRAY[7, 8])' \
    'SELECT * FROM information_schema._pg_expandarray(ARRAY[5, 6]) ORDER BY n DESC' \
    'SELECT json_each('\''{"a":1,"b":[2]}'\''::json)' \
    'SELECT (s.r).f2 FROM (SELECT ROW(1, '\''two'\''::text) AS r) s' \
    'SELECT (s.k).n FROM (SELECT information_schema._pg_expandarray(ARRAY[1, 2]) AS k, generate_series(1, 2) AS g) s WHERE g = 1' \
    'SELECT '\''pg_catalog.array_in'\''::regproc::oid, '\''pg_catalog.int4in'\''::regproc, '\''float8out'\''::regproc::oid::regprocedure' \
    'SHOW max_index_keys' \
    'SHOW block_size' \
    'SELECT name, setting FROM pg_settings WHERE name IN ('\''max_index_keys'\'', '\''max_function_args'\'', '\''block_size'\'') ORDER BY 1' \
    'SELECT word, catcode, barelabel, catdesc, baredesc FROM pg_get_keywords() WHERE word IN ('\''select'\'', '\''abort'\'', '\''between'\'', '\''authorization'\'', '\''as'\'', '\''zone'\'') ORDER BY 1' \
    'SELECT count(*), count(*) FILTER (WHERE catcode = '\''R'\'') FROM pg_get_keywords()' \
    'SELECT typname, typinput, typoutput, typreceive, typsend FROM pg_type WHERE oid IN (4089, 4090) ORDER BY 1' \
    'CREATE TABLE pk1 (a int, b int, PRIMARY KEY (a, b))' \
    'CREATE UNIQUE INDEX pk1_ba ON pk1 (b, a)' \
    'CREATE TABLE fk1 (x int, y int, FOREIGN KEY (y, x) REFERENCES pk1 (b, a))' \
    'SELECT conname, conindid::regclass FROM pg_constraint WHERE contype = '\''f'\''' \
    'SELECT relname, relpages, reltuples FROM pg_class WHERE relname IN ('\''pk1_pkey'\'', '\''pk1_ba'\'') ORDER BY 1' \
    'SELECT a.attname FROM pg_index i, pg_attribute a, (SELECT information_schema._pg_expandarray(indkey) AS k, indexrelid FROM pg_index) e WHERE e.indexrelid = i.indexrelid AND i.indexrelid = '\''pk1_ba'\''::regclass AND a.attrelid = i.indrelid AND a.attnum = (e.k).x ORDER BY (e.k).n' \
    'SELECT proname, prorettype::regtype, proretset, proisstrict, provolatile, pronargs, prokind FROM pg_proc WHERE proname IN ('\''lower'\'', '\''now'\'', '\''count'\'', '\''row_number'\'') AND pronargs < 2 AND prorettype <> '\''anyelement'\''::regtype ORDER BY 1, 6'

probe pr_rg1 "$(cat <<'WANT'
 pg_sleep 
----------
 
(1 row)

 pg_sleep 
----------
 
(1 row)

 two 
-----
   2
(1 row)

 two 
-----
   2
(1 row)

 three | two | two_tz 
-------+-----+--------
     3 |   2 |      2
(1 row)

 today | two_days 
-------+----------
 t     |        2
(1 row)

 same | later | clock 
------+-------+-------
 t    | t     | t
(1 row)

 fresh 
-------
 t
(1 row)

 a | b | c 
---+---+---
 t | t | t
(1 row)

ERROR:  step size cannot be infinite
ERROR:  step size cannot be infinite
      timezone       
---------------------
 1997-02-10 20:32:01
(1 row)

      sydney_trunc      
------------------------
 2001-02-16 05:00:00-08
(1 row)

       vet_trunc        
------------------------
 2001-02-15 20:00:00-08
(1 row)

ERROR:  unit "ago" not recognized for type timestamp with time zone
        date_add        
------------------------
 2021-10-31 16:00:00-07
(1 row)

     date_subtract      
------------------------
 2022-10-28 16:00:00-07
(1 row)

    generate_series     
------------------------
 2021-12-31 15:00:00-08
 2021-11-30 15:00:00-08
 2021-10-31 16:00:00-07
(3 rows)

       column1       
---------------------
 1978-07-08 01:38:00
(1 row)

        column1         
------------------------
 1978-07-07 19:38:00+02
(1 row)

 q1 | q2 | q3 
----+----+----
 -2 | -1 |  2
(1 row)

ERROR:  value out of range: overflow
 t 
---
 t
(1 row)

ERROR:  cannot add infinite interval to time
ERROR:  cannot subtract infinite interval from time
ERROR:  cannot convert infinite interval to time
 empty 
-------
 t
(1 row)

ERROR:  unit "week" not supported for type interval
DETAIL:  Months usually have fractional weeks.
ERROR:  interval time zone "infinity" must be finite
ERROR:  interval time zone "1 day" must not include months or days
      timezone       |        timezone        
---------------------+------------------------
 1995-08-06 06:42:12 | 1995-08-06 03:12:12-07
(1 row)

  timezone   
-------------
 14:12:12+02
(1 row)

  format_type  
---------------
 numeric(3,-6)
 numeric(3,0)
(2 rows)

 v  | vp 
----+----
 12 | 10
(1 row)

      variance      |       stddev       
--------------------+--------------------
 2.5000000000000000 | 1.5811388300841897
(1 row)

ERROR:  value overflows numeric format
 y 
---
 1
 2
(2 rows)

ERROR:  table "f" has 2 columns available but 3 columns specified
ERROR:  table "s" has 2 columns available but 3 columns specified
                          QUERY PLAN                          
--------------------------------------------------------------
 Seq Scan on gu
   Filter: (u = '11111111-1111-1111-1111-111111111111'::uuid)
(2 rows)
WANT
)" \
    'SET TimeZone = '\''PST8PDT'\''' \
    'CREATE TABLE tt (d1 timestamp(2) without time zone, d2 timestamptz(3), d3 date)' \
    'INSERT INTO tt VALUES ('\''now'\'', '\''now'\'', '\''today'\'')' \
    'SELECT pg_sleep(0.05)' \
    'BEGIN' \
    'INSERT INTO tt VALUES ('\''now'\'', '\''now'\'', '\''today'\'')' \
    'SELECT pg_sleep(0.05)' \
    'INSERT INTO tt VALUES ('\''now'\'', '\''now'\'', '\''today'\'')' \
    'SELECT count(*) AS two FROM tt WHERE d1 = timestamp(2) without time zone '\''now'\''' \
    'SELECT count(*) AS two FROM tt WHERE d2 = timestamptz(3) '\''now'\''' \
    'SELECT count(d1) AS three, count(DISTINCT d1) AS two, count(DISTINCT d2) AS two_tz FROM tt' \
    'SELECT d3 = current_date AS today, '\''tomorrow'\''::date - '\''yesterday'\''::date AS two_days FROM tt LIMIT 1' \
    'SELECT now() = transaction_timestamp() AS same, statement_timestamp() > now() AS later, clock_timestamp() > now() AS clock' \
    'COMMIT' \
    'PREPARE p(timestamptz) AS SELECT $1 > '\''2026-01-01'\''::timestamptz AS fresh' \
    'EXECUTE p('\''now'\'')' \
    'SELECT '\''now'\''::timestamp > '\''2026-01-01'\'' AS a, '\''now'\''::timestamptz(2) > '\''2026-01-01'\'' AS b, '\''today'\''::date > '\''2026-01-01'\'' AS c' \
    'select generate_series(timestamp '\''1995-08-06 12:12:12'\'', timestamp '\''1996-08-06 12:12:12'\'', interval '\''infinity'\'')' \
    'select generate_series(timestamptz '\''1995-08-06 12:12:12'\'', timestamptz '\''1996-08-06 12:12:12'\'', interval '\''-infinity'\'')' \
    'SELECT '\''19970210 173201'\'' AT TIME ZONE '\''America/New_York'\''' \
    'SELECT date_trunc('\''day'\'', timestamp with time zone '\''2001-02-16 20:38:40+00'\'', '\''Australia/Sydney'\'') as sydney_trunc' \
    'SELECT date_trunc('\''day'\'', timestamp with time zone '\''2001-02-16 20:38:40+00'\'', '\''VET'\'') as vet_trunc' \
    'SELECT date_trunc('\''ago'\'', timestamp with time zone '\''infinity'\'', '\''GMT'\'')' \
    'SELECT date_add('\''2021-10-31 00:00:00+02'\''::timestamptz, '\''1 day'\''::interval, '\''Europe/Warsaw'\'')' \
    'SELECT date_subtract('\''2022-10-30 00:00:00+01'\''::timestamptz, '\''1 day'\''::interval)' \
    'SELECT * FROM generate_series('\''2021-12-31 23:00:00+00'\''::timestamptz, '\''2021-09-30 23:00:00+00'\''::timestamptz, '\''-1 month'\''::interval, '\''Europe/Warsaw'\'')' \
    'BEGIN' \
    'SET LOCAL TIME ZONE '\''Europe/Paris'\''' \
    'VALUES (CAST('\''1978-07-07 19:38 America/New_York'\'' AS TIMESTAMP WITH TIME ZONE) AT LOCAL)' \
    'VALUES (TIMESTAMP '\''1978-07-07 19:38'\'' AT LOCAL)' \
    'COMMIT' \
    'SELECT EXTRACT(QUARTER FROM interval '\''-3 months'\'') AS q1, EXTRACT(QUARTER FROM interval '\''-34 years'\'') AS q2, EXTRACT(QUARTER FROM interval '\''5 months'\'') AS q3' \
    'select make_interval(secs := 1e308)' \
    'select interval_hash('\''30 days'\''::interval) = interval_hash('\''1 month'\''::interval) as t' \
    'SELECT timetz '\''11:27:42'\'' + interval '\''infinity'\''' \
    'SELECT timetz '\''11:27:42'\'' - interval '\''-infinity'\''' \
    'SELECT '\''infinity'\''::interval::time' \
    'SELECT to_char('\''infinity'\''::interval, '\''YYYY'\'') IS NULL AS empty' \
    'SELECT date_trunc('\''week'\'', interval '\''infinity'\'')' \
    'SELECT timezone('\''infinity'\''::interval, '\''1995-08-06 12:12:12'\''::timestamp)' \
    'SELECT timezone('\''1 day'\''::interval, '\''1995-08-06 12:12:12'\''::timestamptz)' \
    'SELECT timezone('\''-05:30'\''::interval, '\''1995-08-06 12:12:12+00'\''::timestamptz), timezone('\''+02:00'\''::interval, '\''1995-08-06 12:12:12'\''::timestamp)' \
    'SELECT timezone('\''+02:00'\''::interval, '\''12:12:12+00'\''::timetz)' \
    'CREATE TABLE ntm (millions numeric(3, -6), units numeric(3, 0))' \
    'SELECT format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = '\''ntm'\''::regclass AND attnum > 0 ORDER BY attnum' \
    'CREATE TABLE nv (a numeric)' \
    'INSERT INTO nv VALUES (0), (3e-500), (-3e-500), (4e-500 - 1e-16383), (-4e-500 + 1e-16383)' \
    'SELECT trim_scale(variance(a) * 1e1000) AS v, trim_scale(var_pop(a) * 1e1000) AS vp FROM nv' \
    'CREATE TABLE nv2 (a numeric)' \
    'INSERT INTO nv2 SELECT 9e131071 + x FROM generate_series(1, 5) x' \
    'SELECT variance(a), stddev(a) FROM nv2' \
    'SELECT lcm(9999 * (10::numeric)^131068 + (10::numeric^131068 - 1), 2)' \
    'SELECT y FROM (SELECT 1 AS y UNION ALL SELECT 2) ORDER BY y' \
    'SELECT * FROM ntm AS f(a, b, c)' \
    'SELECT * FROM (TABLE ntm) AS s (a, b, c)' \
    'CREATE TABLE gu (u uuid)' \
    'EXPLAIN (COSTS OFF) SELECT * FROM gu WHERE u = '\''11111111111111111111111111111111'\'''

probe pr_rg2 "$(cat <<'WANT'
 regexp_matches 
----------------
 {bar,beque}
 {bazil,barf}
(2 rows)

 regexp_matches 
----------------
 {""}
 {""}
 {""}
 {""}
(4 rows)

 regexp_matches 
----------------
 {1}
 {2}
 {3}
 {4}
 {""}
(5 rows)

 regexp_matches 
----------------
 {""}
 {1}
 {""}
 {2}
 {""}
 {3}
 {""}
 {4}
 {""}
(9 rows)

 foo | length 
-----+--------
 t   |      1
 h   |      1
 e   |      1
 q   |      1
 u   |      1
 i   |      1
 c   |      1
 k   |      1
 b   |      1
 r   |      1
 o   |      1
 w   |      1
 n   |      1
(13 rows)

       regexp_split_to_array       
-----------------------------------
 {t,h,e,q,u,i,c,k,b,r,o,w,n,f,o,x}
(1 row)

ERROR:  regexp_split_to_table() does not support the "global" option
ERROR:  invalid regular expression: parentheses () not balanced
ERROR:  invalid regular expression: invalid repetition count(s)
 abcdefg 
---------
 abcdefg
(1 row)

 bcdef 
-------
 bcdef
(1 row)

ERROR:  cannot take logarithm of a negative number
CONTEXT:  SQL function "log" statement 1
      timezone       |        timezone        
---------------------+------------------------
 1978-07-08 01:38:00 | 1978-07-07 19:38:00+02
(1 row)
WANT
)" \
    'SELECT regexp_matches('\''foobarbequebazilbarfbonk'\'', $re$(b[^b]+)(b[^b]+)$re$, '\''g'\'')' \
    'SELECT regexp_matches('\''foo'\'' || chr(10) || '\''bar'\'' || chr(10) || '\''bequq'\'' || chr(10) || '\''baz'\'', '\''^'\'', '\''mg'\'')' \
    'SELECT regexp_matches('\''1'\'' || chr(10) || '\''2'\'' || chr(10) || '\''3'\'' || chr(10) || '\''4'\'' || chr(10), '\''^.?'\'', '\''mg'\'')' \
    'SELECT regexp_matches(chr(10) || '\''1'\'' || chr(10) || '\''2'\'' || chr(10) || '\''3'\'' || chr(10) || '\''4'\'', '\''.?$'\'', '\''mg'\'')' \
    'SELECT foo, length(foo) FROM regexp_split_to_table('\''the quick brown'\'', $re$\s*$re$) AS foo' \
    'SELECT regexp_split_to_array('\''the quick brown fox'\'', $re$\s*$re$)' \
    'SELECT foo FROM regexp_split_to_table('\''thE QUick'\'', '\''e'\'', '\''g'\'') AS foo' \
    'SELECT regexp_matches('\''foobarbequebaz'\'', $re$(barbeque$re$)' \
    'SELECT regexp_matches('\''foobarbequebaz'\'', $re$(bar)(beque){2,1}$re$)' \
    'SELECT SUBSTRING('\''abcdefg'\'' SIMILAR '\''a*#"%#"g*'\'' ESCAPE '\''#'\'') AS "abcdefg"' \
    'SELECT SUBSTRING('\''abcdefg'\'' SIMILAR '\''a#"%#"g'\'' ESCAPE '\''#'\'') AS "bcdef"' \
    'SELECT log(-12.34)' \
    'SET TimeZone = '\''Europe/Paris'\''' \
    'SELECT timezone(timestamptz '\''1978-07-07 19:38 America/New_York'\''), timezone(timestamp '\''1978-07-07 19:38'\'')'

probe pr_lsn "$(cat <<'WANT'
ERROR:  invalid input syntax for type pg_lsn: "G/0"
LINE 1: INSERT INTO pg_lsn_tbl VALUES ('G/0')
                                       ^
ERROR:  invalid input syntax for type pg_lsn: "-1/0"
LINE 1: INSERT INTO pg_lsn_tbl VALUES ('-1/0')
                                       ^
ERROR:  invalid input syntax for type pg_lsn: " 0/12345678"
LINE 1: INSERT INTO pg_lsn_tbl VALUES (' 0/12345678')
                                       ^
ERROR:  invalid input syntax for type pg_lsn: "ABCD/"
LINE 1: INSERT INTO pg_lsn_tbl VALUES ('ABCD/')
                                       ^
ERROR:  invalid input syntax for type pg_lsn: "/ABCD"
LINE 1: INSERT INTO pg_lsn_tbl VALUES ('/ABCD')
                                       ^
ERROR:  invalid input syntax for type pg_lsn: "123456789/0"
LINE 1: INSERT INTO pg_lsn_tbl VALUES ('123456789/0')
                                       ^
 pg_input_is_valid 
-------------------
 f
(1 row)

                     message                     | detail | hint | sql_error_code 
-------------------------------------------------+--------+------+----------------
 invalid input syntax for type pg_lsn: "16AE7F7" |        |      | 22P02
(1 row)

 min |        max        
-----+-------------------
 0/0 | FFFFFFFF/FFFFFFFF
(1 row)

        f1         
-------------------
 0/0
 ABC/DEF
 7FFFFFFF/FFFFFFFF
 80000000/1
 FFFFFFFF/FFFFFFFF
(5 rows)

        f1         
-------------------
 FFFFFFFF/FFFFFFFF
 80000000/1
 7FFFFFFF/FFFFFFFF
(3 rows)

        f1         
-------------------
 ABC/DEF
 7FFFFFFF/FFFFFFFF
 80000000/1
(3 rows)

 ?column? 
----------
 t
(1 row)

 ?column? 
----------
 t
(1 row)

 ?column? 
----------
 t
(1 row)

 ?column? 
----------
 t
(1 row)

 ?column? 
----------
       -1
(1 row)

 ?column? 
----------
        1
(1 row)

 ?column?  
-----------
 0/16AE807
(1 row)

 ?column?  
-----------
 0/16AE807
(1 row)

 ?column?  
-----------
 0/16AE7E7
(1 row)

     ?column?      
-------------------
 FFFFFFFF/FFFFFFFF
(1 row)

ERROR:  pg_lsn out of range
 ?column? 
----------
 0/0
(1 row)

ERROR:  pg_lsn out of range
     ?column?      
-------------------
 FFFFFFFF/FFFFFFFF
(1 row)

 ?column? 
----------
 0/0
(1 row)

ERROR:  cannot add NaN to pg_lsn
ERROR:  cannot subtract NaN from pg_lsn
 ?column? 
----------
 0/13
(1 row)

 pg_lsn |      pg_lsn       | pg_lsn 
--------+-------------------+--------
 0/0    | FFFFFFFF/FFFFFFFF | 0/0
(1 row)

ERROR:  pg_lsn out of range
ERROR:  pg_lsn out of range
ERROR:  cannot convert NaN to pg_lsn
ERROR:  cannot convert infinity to pg_lsn
 pg_wal_lsn_diff |    pg_wal_lsn_diff    
-----------------+-----------------------
               1 | -18446744073709551615
(1 row)

 pg_lsn_larger | pg_lsn_smaller 
---------------+----------------
 80000000/0    | 1/0
(1 row)

  f  
-----
 1/1
 1/2
 1/3
 2/1
 2/2
 2/3
 3/1
 3/2
 3/3
 4/1
 4/2
 4/3
(12 rows)

   array   | pg_typeof | format_type 
-----------+-----------+-------------
 {0/1,A/B} | pg_lsn    | pg_lsn
(1 row)

 ?column? | ?column? | ?column? 
----------+----------+----------
 t        | t        | t
(1 row)

 pg_last_wal_receive_lsn | pg_last_wal_replay_lsn 
-------------------------+------------------------
                         | 
(1 row)
WANT
)" \
    'CREATE TABLE pg_lsn_tbl (f1 pg_lsn)' \
    'INSERT INTO pg_lsn_tbl VALUES ('\''0/0'\'')' \
    'INSERT INTO pg_lsn_tbl VALUES ('\''FFFFFFFF/FFFFFFFF'\'')' \
    'INSERT INTO pg_lsn_tbl VALUES ('\''G/0'\'')' \
    'INSERT INTO pg_lsn_tbl VALUES ('\''-1/0'\'')' \
    'INSERT INTO pg_lsn_tbl VALUES ('\'' 0/12345678'\'')' \
    'INSERT INTO pg_lsn_tbl VALUES ('\''ABCD/'\'')' \
    'INSERT INTO pg_lsn_tbl VALUES ('\''/ABCD'\'')' \
    'INSERT INTO pg_lsn_tbl VALUES ('\''123456789/0'\'')' \
    'INSERT INTO pg_lsn_tbl VALUES ('\''80000000/1'\''), ('\''7FFFFFFF/FFFFFFFF'\''), ('\''abc/def'\'')' \
    'SELECT pg_input_is_valid('\''16AE7F7'\'', '\''pg_lsn'\'')' \
    'SELECT * FROM pg_input_error_info('\''16AE7F7'\'', '\''pg_lsn'\'')' \
    'SELECT MIN(f1), MAX(f1) FROM pg_lsn_tbl' \
    'SELECT f1 FROM pg_lsn_tbl ORDER BY f1' \
    'CREATE INDEX pg_lsn_i ON pg_lsn_tbl (f1)' \
    'SELECT f1 FROM pg_lsn_tbl WHERE f1 > '\''7FFFFFFF/0'\'' ORDER BY f1 DESC' \
    'SELECT f1 FROM pg_lsn_tbl WHERE f1 BETWEEN '\''0/1'\'' AND '\''90000000/0'\'' ORDER BY f1' \
    'SELECT '\''0/16AE7F8'\'' = '\''0/16AE7F8'\''::pg_lsn' \
    'SELECT '\''0/16AE7F8'\''::pg_lsn != '\''0/16AE7F7'\''' \
    'SELECT '\''0/16AE7F7'\'' < '\''0/16AE7F8'\''::pg_lsn' \
    'SELECT '\''0/16AE7F8'\'' > pg_lsn '\''0/16AE7F7'\''' \
    'SELECT '\''0/16AE7F7'\''::pg_lsn - '\''0/16AE7F8'\''::pg_lsn' \
    'SELECT '\''0/16AE7F8'\''::pg_lsn - '\''0/16AE7F7'\''::pg_lsn' \
    'SELECT '\''0/16AE7F7'\''::pg_lsn + 16::numeric' \
    'SELECT 16::numeric + '\''0/16AE7F7'\''::pg_lsn' \
    'SELECT '\''0/16AE7F7'\''::pg_lsn - 16::numeric' \
    'SELECT '\''FFFFFFFF/FFFFFFFE'\''::pg_lsn + 1::numeric' \
    'SELECT '\''FFFFFFFF/FFFFFFFE'\''::pg_lsn + 2::numeric' \
    'SELECT '\''0/1'\''::pg_lsn - 1::numeric' \
    'SELECT '\''0/1'\''::pg_lsn - 2::numeric' \
    'SELECT '\''0/0'\''::pg_lsn + ('\''FFFFFFFF/FFFFFFFF'\''::pg_lsn - '\''0/0'\''::pg_lsn)' \
    'SELECT '\''FFFFFFFF/FFFFFFFF'\''::pg_lsn - ('\''FFFFFFFF/FFFFFFFF'\''::pg_lsn - '\''0/0'\''::pg_lsn)' \
    'SELECT '\''0/16AE7F7'\''::pg_lsn + '\''NaN'\''::numeric' \
    'SELECT '\''0/16AE7F7'\''::pg_lsn - '\''NaN'\''::numeric' \
    'SELECT '\''0/10'\''::pg_lsn + 2.5' \
    'SELECT pg_lsn(0::numeric), pg_lsn(18446744073709551615::numeric), pg_lsn(-0.4)' \
    'SELECT pg_lsn(-1::numeric)' \
    'SELECT pg_lsn(18446744073709551616::numeric)' \
    'SELECT pg_lsn('\''NaN'\''::numeric)' \
    'SELECT pg_lsn('\''Infinity'\''::numeric)' \
    'SELECT pg_wal_lsn_diff('\''1/0'\'', '\''0/FFFFFFFF'\''), pg_wal_lsn_diff('\''0/0'\'', '\''FFFFFFFF/FFFFFFFF'\'')' \
    'SELECT pg_lsn_larger('\''80000000/0'\'', '\''1/0'\''), pg_lsn_smaller('\''80000000/0'\'', '\''1/0'\'')' \
    'SELECT DISTINCT (i || '\''/'\'' || j)::pg_lsn f FROM generate_series(1, 4) i, generate_series(1, 3) j, generate_series(1, 2) k WHERE i <= 10 AND j > 0 AND j <= 10 ORDER BY f' \
    'SELECT ARRAY['\''0/1'\'', '\''A/B'\'']::pg_lsn[], pg_typeof('\''0/1'\''::pg_lsn), format_type('\''pg_lsn'\''::regtype, -1)' \
    'SELECT pg_current_wal_lsn() > '\''0/0'\'', pg_current_wal_insert_lsn() >= pg_current_wal_lsn(), pg_current_wal_flush_lsn() IS NOT NULL' \
    'SELECT pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()' \
    'DROP TABLE pg_lsn_tbl'

probe pr_hix "$(cat <<'WANT'
ERROR:  access method "hash" does not support unique indexes
ERROR:  access method "hash" does not support multicolumn indexes
ERROR:  access method "hash" does not support included columns
ERROR:  access method "hash" does not support ASC/DESC options
ERROR:  access method "hash" does not support ASC/DESC options
ERROR:  access method "hash" does not support NULLS FIRST/LAST options
ERROR:  unrecognized parameter "deduplicate_items"
 indexname |                                                 indexdef                                                 
-----------+----------------------------------------------------------------------------------------------------------
 hx_ff     | CREATE INDEX hx_ff ON public.hx USING btree (n) WITH (fillfactor='80', deduplicate_items=off)
 hx_low    | CREATE INDEX hx_low ON public.hx USING hash (lower(t)) WHERE (n > 0)
 hx_nnd    | CREATE UNIQUE INDEX hx_nnd ON public.hx USING btree (id, n) INCLUDE (t) NULLS NOT DISTINCT WHERE (n < 5)
 hx_pkey   | CREATE UNIQUE INDEX hx_pkey ON public.hx USING btree (id)
 hx_t_hash | CREATE INDEX hx_t_hash ON public.hx USING hash (t) WITH (fillfactor='70')
 hx_u_hash | CREATE INDEX hx_u_hash ON public.hx USING hash (u)
(6 rows)

  relname  | amname 
-----------+--------
 hx        | heap
 hx_ff     | btree
 hx_low    | hash
 hx_nnd    | btree
 hx_pkey   | btree
 hx_t_hash | hash
 hx_u_hash | hash
(7 rows)

                              pg_get_indexdef                              
---------------------------------------------------------------------------
 CREATE INDEX hx_t_hash ON public.hx USING hash (t) WITH (fillfactor='70')
(1 row)

   reloptions    
-----------------
 {fillfactor=70}
(1 row)

 amname | amtype 
--------+--------
 heap   | t
 btree  | i
 hash   | i
(3 rows)

 id 
----
 42
(1 row)

 count 
-------
     7
(1 row)

 count 
-------
     4
(1 row)

 id 
----
  3
(1 row)

 count 
-------
     5
(1 row)

 count 
-------
     5
(1 row)
WANT
)" \
    'CREATE TABLE hx (id int PRIMARY KEY, u uuid, t text, n int)' \
    'INSERT INTO hx SELECT g, ('\''00000000-0000-0000-0000-'\'' || lpad(g::text, 12, '\''0'\''))::uuid, '\''v'\'' || (g % 7), g % 3 FROM generate_series(1, 50) g' \
    'CREATE INDEX hx_u_hash ON hx USING HASH (u)' \
    'CREATE INDEX hx_t_hash ON hx USING hash (t) WITH (fillfactor = 70)' \
    'CREATE INDEX hx_low ON hx USING hash (lower(t)) WHERE n > 0' \
    'CREATE INDEX hx_ff ON hx (n) WITH (fillfactor = 80, deduplicate_items = off)' \
    'CREATE UNIQUE INDEX hx_nnd ON hx (id, n) INCLUDE (t) NULLS NOT DISTINCT WHERE n < 5' \
    'CREATE UNIQUE INDEX hx_bad1 ON hx USING hash (u)' \
    'CREATE INDEX hx_bad2 ON hx USING hash (u, t)' \
    'CREATE INDEX hx_bad3 ON hx USING hash (u) INCLUDE (t)' \
    'CREATE INDEX hx_bad4 ON hx USING hash (u DESC)' \
    'CREATE INDEX hx_bad5 ON hx USING hash (u ASC)' \
    'CREATE INDEX hx_bad6 ON hx USING hash (u NULLS FIRST)' \
    'CREATE INDEX hx_bad7 ON hx USING hash (u) WITH (deduplicate_items = off)' \
    'SELECT indexname, indexdef FROM pg_indexes WHERE tablename = '\''hx'\'' ORDER BY 1' \
    'SELECT c.relname, a.amname FROM pg_class c JOIN pg_am a ON a.oid = c.relam WHERE c.relname LIKE '\''hx%'\'' ORDER BY 1' \
    'SELECT pg_get_indexdef('\''hx_t_hash'\''::regclass)' \
    'SELECT reloptions FROM pg_class WHERE relname = '\''hx_t_hash'\''' \
    'SELECT amname, amtype FROM pg_am WHERE amname IN ('\''heap'\'', '\''btree'\'', '\''hash'\'') ORDER BY oid' \
    'SELECT id FROM hx WHERE u = '\''00000000-0000-0000-0000-000000000042'\''' \
    'SELECT count(*) FROM hx WHERE t = '\''v3'\''' \
    'SELECT count(*) FROM hx WHERE lower(t) = '\''v3'\'' AND n > 0' \
    'UPDATE hx SET t = '\''w'\'' WHERE id = 3' \
    'DELETE FROM hx WHERE id = 10' \
    'SELECT id FROM hx WHERE t = '\''w'\''' \
    'SELECT count(*) FROM hx WHERE t = '\''v3'\''' \
    'DROP INDEX hx_t_hash' \
    'SELECT count(*) FROM pg_class WHERE relname LIKE '\''hx%'\'' AND relkind = '\''i'\''' \
    'DROP TABLE hx'

probe pr_js2 "$(cat <<'WANT'
              row_to_json               
----------------------------------------
 {"b":"a1","z":[{"f1":1,"f2":[1,2,3]}]}
 {"b":"a2","z":[{"f1":2,"f2":[1,2,3]}]}
(2 rows)

   row_to_json   
-----------------
 {"f1":1,"f2":5}
 {"f1":2,"f2":5}
(2 rows)

     row     
-------------
 (1,"{1,2}")
(1 row)

 array_to_json 
---------------
 [{"b":1},    +
  {"b":2}]
(1 row)

      array_to_json       
--------------------------
 [{"a": 1},{"b": [2, 3]}]
(1 row)

      json_build_object      
-----------------------------
 {"f" : {"name":"pg_class"}}
(1 row)

    TimeZone    
----------------
 <+10:30>-10:30
(1 row)

        timestamptz        
---------------------------
 2000-01-01 10:30:00+10:30
(1 row)

 TimeZone 
----------
 <-08>+08
(1 row)

 int4 | numeric | bool | int8 | numeric  
------+---------+------+------+----------
      |         |      |   13 | 12345.05
(1 row)

ERROR:  cannot cast jsonb string to type double precision
ERROR:  cannot cast jsonb array to type boolean
  jsonb_agg   |  jsonb_agg   | string_agg 
--------------+--------------+------------
 [null, 1, 2] | [null, 2, 1] | 2,1
(1 row)

      ia       |     o     
---------------+-----------
 {{1,2},{3,4}} | {"k" : 1}
(1 row)

ERROR:  expected JSON array
HINT:  See the array element [1] of key "ia".
ERROR:  expected JSON array
HINT:  See the value of key "ia".
ERROR:  malformed JSON array
DETAIL:  Multidimensional arrays must have sub-arrays with matching dimensions.
   row   |    row_to_json    | f3 
---------+-------------------+----
 (1,x,9) | {"f1":1,"f2":"x"} |  9
(1 row)

 array_agg 
-----------
 {"(1,x)"}
(1 row)

 count | count 
-------+-------
    13 |    14
(1 row)

        j         | count 
------------------+-------
 []               |     1
 null             |     1
 "s"              |     1
 3                |     1
 [3]              |     1
 [1, 2]           |     1
 {}               |     1
 {"aa": 1}        |     1
 {"age": 25}      |     2
 {"b": 1}         |     1
 {"p": 1}         |     1
 {"p": 2}         |     1
 {"a": 1, "b": 2} |     1
(13 rows)

        j         
------------------
 {"p": 2}
 {"a": 1, "b": 2}
(2 rows)

  j   
------
 3
 "s"
 null
 []
(4 rows)

                      json_object                      |     jsonb_object     |      json_object       
-------------------------------------------------------+----------------------+------------------------
 {"a" : "1", "b" : "2", "3" : null, "d e f" : "a b c"} | {"a": "1", "b": "2"} | {"a" : "1", "b" : "2"}
(1 row)

ERROR:  array must have even number of elements
ERROR:  array must have two columns
ERROR:  null value not allowed for object key
    json_strip_nulls    | json_strip_nulls | jsonb_strip_nulls 
------------------------+------------------+-------------------
 {"a":1,"c":[2,null,3]} | [1,{}]           | [1]
(1 row)

 jsonb_set_lax |  jsonb_set_lax   |    jsonb_set_lax    
---------------+------------------+---------------------
 {"a": 1}      | {"a": 1, "b": 2} | {"a": 1, "b": null}
(1 row)

ERROR:  JSON value must not be null
DETAIL:  Exception was raised because null_value_treatment is "raise_exception".
HINT:  To avoid, either change the null_value_treatment argument or ensure that an SQL NULL is not passed.
 jsonb_contains | jsonb_contained | jsonb_exists | jsonb_exists_any | jsonb_exists_all 
----------------+-----------------+--------------+------------------+------------------
 t              | t               | t            | t                | f
(1 row)

 jsonb_delete | jsonb_delete | jsonb_delete_path |   jsonb_concat   
--------------+--------------+-------------------+------------------
 {"b": 2}     | [1, 3]       | {"a": {"c": 2}}   | {"a": 1, "b": 2}
(1 row)

ERROR:  duplicate JSON object key value: "a"
 json_object_agg_strict | jsonb_object_agg_strict 
------------------------+-------------------------
 { "a" : 1 }            | {"a": 1}
(1 row)

ERROR:  argument list must have even number of elements
HINT:  The arguments of json_build_object() must consist of alternating keys and values.
ERROR:  null value not allowed for object key
ERROR:  cannot replace existing key
HINT:  Try using the function jsonb_set to replace key value.
  json_each_text   
-------------------
 (f1,"[1,2,3]")
 (f2,"{""f3"":1}")
(2 rows)

    out     
------------
 {"key": 1}
(1 row)

    out     
------------
 {"key": 1}
(1 row)

 ?column? 
----------
 t
(1 row)

     float8send     | float4send 
--------------------+------------
 \x0010000000000000 | \x3fc00000
(1 row)
WANT
)" \
    'SELECT row_to_json(q) FROM (SELECT '\''a'\'' || x AS b, ARRAY[ROW(x.*,ARRAY[1,2,3])] AS z FROM generate_series(1,2) x) q' \
    'SELECT row_to_json(ROW(x.*, 5)) FROM generate_series(1,2) x' \
    'SELECT ROW(x.*, ARRAY[1,2]) FROM generate_series(1,1) x' \
    'SELECT array_to_json(array_agg(q), true) FROM (SELECT x AS b FROM generate_series(1,2) x) q' \
    'SELECT array_to_json(ARRAY[jsonb '\''{"a":1}'\'', jsonb '\''{"b":[2,3]}'\''])' \
    'SELECT json_build_object('\''f'\'', (SELECT row_to_json(r) FROM (SELECT oid::regclass AS name FROM pg_class WHERE relname = '\''pg_class'\'') r))' \
    'SET TIME ZONE 10.5' \
    'SHOW timezone' \
    'SELECT '\''2000-01-01 00:00 UTC'\''::timestamptz' \
    'SET TIME ZONE -8' \
    'SHOW timezone' \
    'SELECT '\''null'\''::jsonb::int4, '\''null'\''::jsonb::numeric, '\''null'\''::jsonb::bool, '\''12.5'\''::jsonb::int8, '\''12345.05'\''::jsonb::numeric' \
    'SELECT '\''"x"'\''::jsonb::float8' \
    'SELECT '\''[]'\''::jsonb::bool' \
    'SELECT jsonb_agg(x ORDER BY x NULLS FIRST), jsonb_agg(x ORDER BY x DESC), string_agg(x::text, '\'','\'' ORDER BY x DESC NULLS LAST) FROM (VALUES (1),(NULL),(2)) v(x)' \
    'SELECT * FROM json_to_record('\''{"ia": [[1, 2], [3, 4]], "o": {"k" : 1}}'\'') AS x(ia int[], o json)' \
    'SELECT * FROM jsonb_to_record('\''{"ia": [[1], 2]}'\'') AS x(ia int[])' \
    'SELECT * FROM json_to_record('\''{"ia": 123}'\'') AS x(ia int[])' \
    'SELECT * FROM json_to_record('\''{"ia": [[1], [2, 3]]}'\'') AS x(ia int[])' \
    'CREATE TABLE rt (a int, b text)' \
    'INSERT INTO rt VALUES (1, '\''x'\'')' \
    'SELECT ROW(rt.*, 9), row_to_json(ROW(rt.*)), (ROW(rt.*, 9)).f3 FROM rt' \
    'SELECT array_agg(rt) FROM rt' \
    'CREATE TABLE jt (j jsonb)' \
    'INSERT INTO jt VALUES ('\''{"age": 25}'\''), ('\''{"age": 25.0}'\''), ('\''{"p": 1}'\''), ('\''{"p": 2}'\''), ('\''{"a": 1, "b": 2}'\''), ('\''[1, 2]'\''), ('\''[3]'\''), ('\''3'\''), ('\''"s"'\''), ('\''null'\''), ('\''{}'\''), ('\''[]'\''), ('\''{"aa": 1}'\''), ('\''{"b": 1}'\'')' \
    'SELECT count(DISTINCT j), count(*) FROM jt' \
    'SELECT j, count(*) FROM jt GROUP BY j ORDER BY j' \
    'CREATE INDEX jt_j ON jt (j)' \
    'SELECT j FROM jt WHERE j > '\''{"p": 1}'\'' ORDER BY j' \
    'SELECT j FROM jt WHERE j < '\''[3]'\'' ORDER BY j DESC' \
    'SELECT json_object('\''{a,1,b,2,3,NULL,"d e f","a b c"}'\''), jsonb_object('\''{{a,1},{b,2}}'\''), json_object('\''{a,b}'\'', '\''{1,2}'\'')' \
    'SELECT json_object('\''{a,b,c}'\'')' \
    'SELECT json_object('\''{{a,b,c},{b,c,d}}'\'')' \
    'SELECT json_object('\''{a,b,NULL}'\'', '\''{1,2,3}'\'')' \
    'SELECT json_strip_nulls('\''{"a":1,"b":null,"c":[2,null,3]}'\''), json_strip_nulls('\''[1,null,{"x":null}]'\'', true), jsonb_strip_nulls('\''[1,null]'\'', true)' \
    'SELECT jsonb_set_lax('\''{"a":1,"b":2}'\'', '\''{b}'\'', null, true, '\''delete_key'\''), jsonb_set_lax('\''{"a":1,"b":2}'\'', '\''{b}'\'', null, true, '\''return_target'\''), jsonb_set_lax('\''{"a":1,"b":2}'\'', '\''{b}'\'', null)' \
    'SELECT jsonb_set_lax('\''{"a":1,"b":2}'\'', '\''{b}'\'', null, null_value_treatment => '\''raise_exception'\'')' \
    'SELECT jsonb_contains('\''{"a":1,"b":2}'\'', '\''{"a":1}'\''), jsonb_contained('\''{"a":1}'\'', '\''{"a":1,"b":2}'\''), jsonb_exists('\''{"a":1}'\'', '\''a'\''), jsonb_exists_any('\''{"a":1}'\'', '\''{b,a}'\''), jsonb_exists_all('\''{"a":1}'\'', '\''{b,a}'\'')' \
    'SELECT jsonb_delete('\''{"a":1,"b":2}'\'', '\''a'\''), jsonb_delete('\''[1,2,3]'\'', 1), jsonb_delete_path('\''{"a":{"b":1,"c":2}}'\'', '\''{a,b}'\''), jsonb_concat('\''{"a":1}'\'', '\''{"b":2}'\'')' \
    'SELECT json_object_agg_unique(k, v) FROM (VALUES ('\''a'\'', 1), ('\''a'\'', 2)) t(k, v)' \
    'SELECT json_object_agg_strict(k, v), jsonb_object_agg_strict(k, v) FROM (VALUES ('\''a'\'', 1), ('\''b'\'', NULL)) t(k, v)' \
    'SELECT json_build_object('\''a'\'', '\''b'\'', '\''c'\'')' \
    'SELECT json_build_object(NULL, 1)' \
    'SELECT jsonb_insert('\''{"a": {"b": "value"}}'\'', '\''{a, b}'\'', '\''"new_value"'\'')' \
    'SELECT json_each_text('\''{"f1":[1,2,3],"f2":{"f3":1}}'\'')' \
    'SELECT * FROM json_to_record('\''{"out": {"key": 1}}'\'') AS x(out json)' \
    'SELECT * FROM jsonb_to_record('\''{"out": {"key": 1}}'\'') AS x(out json)' \
    'SELECT pg_column_size('\''{"aa":1}'\''::jsonb || '\''{"b":2}'\''::jsonb) = pg_column_size('\''{"aa":1, "b":2}'\''::jsonb)' \
    'SELECT float8send(2.2250738585072014E-308::float8), float4send(1.5::float4)'

probe pr_cfl "$(cat <<'WANT'
ERROR:  value too long for type character varying(5)
ERROR:  numeric field overflow
DETAIL:  A field with precision 3, scale 1 must round to an absolute value less than 10^2.
 count 
-------
     0
(1 row)

 id | name | mail |     tag     
----+------+------+-------------
  1 | n1   | m2   | unique_name
(1 row)

 id | name | mail |     tag     
----+------+------+-------------
  1 | n1   | m3   | unique_name
(1 row)

ERROR:  there is no unique or exclusion constraint matching the ON CONFLICT specification
 id | name | mail |     tag     
----+------+------+-------------
  1 | n1   | m3   | unique_name
(1 row)

ERROR:  there is no unique or exclusion constraint matching the ON CONFLICT specification
WANT
)" \
    'CREATE TABLE od (col1 varchar(5) DEFAULT '\''more than 5 chars'\'', col2 varchar(5))' \
    'INSERT INTO od (col2) SELECT '\''a'\'' WHERE false' \
    'INSERT INTO od (col1, col2) SELECT '\''x'\'', '\''a'\'' WHERE false' \
    'CREATE TABLE onum (a numeric(3,1) DEFAULT 12345.6, b int)' \
    'INSERT INTO onum (b) SELECT 1 WHERE false' \
    'SELECT count(*) FROM od' \
    'CREATE TABLE ux (id serial PRIMARY KEY, name varchar(50), mail varchar(50), tag varchar(50))' \
    'CREATE UNIQUE INDEX ux_part ON ux (name, tag) WHERE tag = '\''unique_name'\''' \
    'INSERT INTO ux (name, mail, tag) VALUES ('\''n1'\'', '\''m1'\'', '\''unique_name'\'')' \
    'INSERT INTO ux (name, mail, tag) VALUES ('\''n1'\'', '\''m2'\'', '\''unique_name'\'') ON CONFLICT (name, tag) WHERE tag = '\''unique_name'\''::varchar DO UPDATE SET mail = excluded.mail' \
    'SELECT id, name, mail, tag FROM ux ORDER BY id' \
    'PREPARE up(varchar, varchar) AS INSERT INTO ux (name, mail, tag) VALUES ('\''n1'\'', $1, '\''unique_name'\'') ON CONFLICT (name, tag) WHERE tag = $2::varchar DO UPDATE SET mail = excluded.mail' \
    'EXECUTE up('\''m3'\'', '\''unique_name'\'')' \
    'SELECT id, name, mail, tag FROM ux ORDER BY id' \
    'EXECUTE up('\''m4'\'', '\''other'\'')' \
    'SELECT id, name, mail, tag FROM ux ORDER BY id' \
    'INSERT INTO ux (name, mail, tag) VALUES ('\''n1'\'', '\''m5'\'', '\''unique_name'\'') ON CONFLICT (name, tag) WHERE tag = '\''other'\''::varchar DO NOTHING'

probe pr_scs "$(cat <<'WANT'
 standard_conforming_strings 
-----------------------------
 on
(1 row)

 standard_conforming_strings 
-----------------------------
 off
(1 row)

WARNING:  nonstandard use of escape in a string literal
LINE 1: SELECT 'a\tb' AS x, 'a\\b' AS y, E'c\td' AS z, 'plain' AS w
               ^
HINT:  Use the escape string syntax for escapes, e.g., E'\r\n'.
WARNING:  nonstandard use of \\ in a string literal
LINE 1: SELECT 'a\tb' AS x, 'a\\b' AS y, E'c\td' AS z, 'plain' AS w
                            ^
HINT:  Use the escape string syntax for backslashes, e.g., E'\\'.
     x     |  y  |     z     |   w   
-----------+-----+-----------+-------
 a       b | a\b | c       d | plain
(1 row)

WARNING:  nonstandard use of \' in a string literal
LINE 1: SELECT 'it\'s', 'x''y'
               ^
HINT:  Use '' to write quotes in strings, or use the escape string syntax (E'...').
 ?column? | ?column? 
----------+----------
 it's     | x'y
(1 row)

WARNING:  nonstandard use of \\ in a string literal
LINE 1: SELECT N'n\\m'
                ^
HINT:  Use the escape string syntax for backslashes, e.g., E'\\'.
 bpchar 
--------
 n\m
(1 row)

WARNING:  nonstandard use of escape in a string literal
LINE 1: SELECT length('a\
                      ^
HINT:  Use the escape string syntax for escapes, e.g., E'\r\n'.
 length 
--------
      3
(1 row)

 ?column?  
-----------
 q       r
(1 row)

ERROR:  parameter "standard_conforming_strings" requires a Boolean value
 standard_conforming_strings 
-----------------------------
 on
(1 row)

 ?column? 
----------
 a\tb
(1 row)

WARNING:  nonstandard use of escape in a string literal
LINE 1: SELECT 'a\x41b', 'a\101b'
               ^
HINT:  Use the escape string syntax for escapes, e.g., E'\r\n'.
WARNING:  nonstandard use of escape in a string literal
LINE 1: SELECT 'a\x41b', 'a\101b'
                         ^
HINT:  Use the escape string syntax for escapes, e.g., E'\r\n'.
 ?column? | ?column? 
----------+----------
 aAb      | aAb
(1 row)

 ?column? 
----------
 in\tx
(1 row)

WARNING:  nonstandard use of escape in a string literal
LINE 1: SELECT 'out\tx'
               ^
HINT:  Use the escape string syntax for escapes, e.g., E'\r\n'.
 ?column?  
-----------
 out     x
(1 row)

 ?column? 
----------
 r\tx
(1 row)
WANT
)" \
    'SHOW standard_conforming_strings' \
    'SET standard_conforming_strings = off' \
    'SHOW standard_conforming_strings' \
    'SELECT '\''a\tb'\'' AS x, '\''a\\b'\'' AS y, E'\''c\td'\'' AS z, '\''plain'\'' AS w' \
    'SELECT '\''it\'\''s'\'', '\''x'\'''\''y'\''' \
    'SELECT N'\''n\\m'\''' \
    'SELECT length('\''a\
b'\'')' \
    'SET escape_string_warning = off' \
    'SELECT '\''q\tr'\''' \
    'RESET escape_string_warning' \
    'SET standard_conforming_strings = '\''nope'\''' \
    'SET standard_conforming_strings = true' \
    'SHOW standard_conforming_strings' \
    'SELECT '\''a\tb'\''' \
    'SET standard_conforming_strings = 0' \
    'SELECT '\''a\x41b'\'', '\''a\101b'\''' \
    'BEGIN' \
    'SET LOCAL standard_conforming_strings = on' \
    'SELECT '\''in\tx'\''' \
    'COMMIT' \
    'SELECT '\''out\tx'\''' \
    'RESET standard_conforming_strings' \
    'SELECT '\''r\tx'\'''

probe pr_jse "$(cat <<'WANT'
ERROR:  invalid input syntax for type json
LINE 1: SELECT 'true false'::json
               ^
DETAIL:  Expected end of input, but found "false".
CONTEXT:  JSON data, line 1: true false
ERROR:  invalid input syntax for type json
LINE 1: SELECT '[1,2,3x]'::jsonb
               ^
DETAIL:  Token "3x" is invalid.
CONTEXT:  JSON data, line 1: [1,2,3x...
ERROR:  invalid input syntax for type json
LINE 1: SELECT '{"a":1,}'::json
               ^
DETAIL:  Expected string, but found "}".
CONTEXT:  JSON data, line 1: {"a":1,}
ERROR:  invalid input syntax for type json
LINE 1: SELECT '{"a" 1}'::jsonb
               ^
DETAIL:  Expected ":", but found "1".
CONTEXT:  JSON data, line 1: {"a" 1...
ERROR:  invalid input syntax for type json
LINE 1: SELECT '{1:2}'::json
               ^
DETAIL:  Expected string or "}", but found "1".
CONTEXT:  JSON data, line 1: {1...
ERROR:  invalid input syntax for type json
LINE 1: SELECT '[1,]'::jsonb
               ^
DETAIL:  Expected JSON value, but found "]".
CONTEXT:  JSON data, line 1: [1,]
ERROR:  invalid input syntax for type json
LINE 1: SELECT '["abc'::json
               ^
DETAIL:  Token ""abc" is invalid.
CONTEXT:  JSON data, line 1: ["abc
ERROR:  invalid input syntax for type json
LINE 1: SELECT '"\v"'::jsonb
               ^
DETAIL:  Escape sequence "\v" is invalid.
CONTEXT:  JSON data, line 1: "\v...
ERROR:  invalid input syntax for type json
LINE 1: SELECT '"\u00zz"'::json
               ^
DETAIL:  "\u" must be followed by four hexadecimal digits.
CONTEXT:  JSON data, line 1: "\u00z...
      json      
----------------
 "\ud83d\ud83d"
(1 row)

ERROR:  invalid input syntax for type json
LINE 1: SELECT '"\ud83d\ud83d"'::jsonb
               ^
DETAIL:  Unicode high surrogate must not follow a high surrogate.
CONTEXT:  JSON data, line 1: "\ud83d\ud83d...
ERROR:  invalid input syntax for type json
LINE 1: SELECT '"\ud83d"'::jsonb
               ^
DETAIL:  Unicode low surrogate must follow a high surrogate.
CONTEXT:  JSON data, line 1: "\ud83d"
   json   
----------
 "\u0000"
(1 row)

ERROR:  unsupported Unicode escape sequence
LINE 1: SELECT '"\u0000"'::jsonb
               ^
DETAIL:  \u0000 cannot be converted to text.
CONTEXT:  JSON data, line 1: "\u0000...
 jsonb 
-------
 "😀"
(1 row)

ERROR:  invalid input syntax for type json
LINE 1: SELECT '{"a":true,"b":nul}'::jsonb
               ^
DETAIL:  Token "nul" is invalid.
CONTEXT:  JSON data, line 1: {"a":true,"b":nul...
ERROR:  invalid input syntax for type json
LINE 1: SELECT '   '::json
               ^
DETAIL:  The input string ended unexpectedly.
CONTEXT:  JSON data, line 1:    
ERROR:  invalid input syntax for type json
LINE 1: SELECT E'{\n"a":1,\n"b" 2}'::jsonb
               ^
DETAIL:  Expected ":", but found "2".
CONTEXT:  JSON data, line 3: "b" 2...
ERROR:  invalid input syntax for type json
LINE 1: SELECT '{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...
               ^
DETAIL:  Token "x" is invalid.
CONTEXT:  JSON data, line 1: ...aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":1,"b":x...
ERROR:  invalid input syntax for type json
LINE 1: SELECT E'"a\tb"'::json
               ^
DETAIL:  Character with value 0x09 must be escaped.
CONTEXT:  JSON data, line 1: "a...
 pg_input_is_valid | pg_input_is_valid 
-------------------+-------------------
 f                 | t
(1 row)

              message               |             detail              | hint | sql_error_code 
------------------------------------+---------------------------------+------+----------------
 invalid input syntax for type json | Expected string, but found "}". |      | 22P02
(1 row)

ERROR:  value overflows numeric format
LINE 1: SELECT '{"a":1e1000000}'::jsonb
               ^
   json    
-----------
 1e1000000
(1 row)

            message             | detail | hint | sql_error_code 
--------------------------------+--------+------+----------------
 value overflows numeric format |        |      | 22003
(1 row)
WANT
)" \
    'SELECT '\''true false'\''::json' \
    'SELECT '\''[1,2,3x]'\''::jsonb' \
    'SELECT '\''{"a":1,}'\''::json' \
    'SELECT '\''{"a" 1}'\''::jsonb' \
    'SELECT '\''{1:2}'\''::json' \
    'SELECT '\''[1,]'\''::jsonb' \
    'SELECT '\''["abc'\''::json' \
    'SELECT '\''"\v"'\''::jsonb' \
    'SELECT '\''"\u00zz"'\''::json' \
    'SELECT '\''"\ud83d\ud83d"'\''::json' \
    'SELECT '\''"\ud83d\ud83d"'\''::jsonb' \
    'SELECT '\''"\ud83d"'\''::jsonb' \
    'SELECT '\''"\u0000"'\''::json' \
    'SELECT '\''"\u0000"'\''::jsonb' \
    'SELECT '\''"😀"'\''::jsonb' \
    'SELECT '\''{"a":true,"b":nul}'\''::jsonb' \
    'SELECT '\''   '\''::json' \
    'SELECT E'\''{\n"a":1,\n"b" 2}'\''::jsonb' \
    'SELECT '\''{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":1,"b":x}'\''::json' \
    'SELECT E'\''"a\tb"'\''::json' \
    'SELECT pg_input_is_valid('\''{"a":1,}'\'', '\''json'\''), pg_input_is_valid('\''[1]'\'', '\''jsonb'\'')' \
    'SELECT * FROM pg_input_error_info('\''{"a":1,}'\'', '\''jsonb'\'')' \
    'SELECT '\''{"a":1e1000000}'\''::jsonb' \
    'SELECT '\''1e1000000'\''::json' \
    'SELECT * FROM pg_input_error_info('\''{"a":1e1000000}'\'', '\''jsonb'\'')'
probe pr_scs2 "$(cat <<'WANT'
ERROR:  unsafe use of string constant with Unicode escapes
LINE 1: SELECT U&'d\0061t'
               ^
DETAIL:  String constants with Unicode escapes cannot be used when "standard_conforming_strings" is off.
 dat 
-----
   1
(1 row)

ERROR:  unsafe use of string constant with Unicode escapes
LINE 1: SELECT 'x', U&'d!0061t' UESCAPE '!'
                    ^
DETAIL:  String constants with Unicode escapes cannot be used when "standard_conforming_strings" is off.
 ?column? 
----------
 dat
(1 row)
WANT
)" \
    'SET standard_conforming_strings = off' \
    'SELECT U&'\''d\0061t'\''' \
    'SELECT 1 AS U&"d\0061t"' \
    'SELECT '\''x'\'', U&'\''d!0061t'\'' UESCAPE '\''!'\''' \
    'RESET standard_conforming_strings' \
    'SELECT U&'\''d\0061t'\'''

probe pr_rowtype "$(cat <<'WANT'
    row    |          row           
-----------+------------------------
 (1.1,2.2) | ("(3.3,4.4)","(5.5,)")
(1 row)

    row     |  fullname  |    fullname     | fullname 
------------+------------+-----------------+----------
 (Joe,Blow) | (Joe,Blow) | (Joe,"Blow,Jr") | (Joe,)
(1 row)

ERROR:  malformed record literal: "(Joe)"
LINE 1: select '(Joe)'::fullname;
               ^
DETAIL:  Too few columns.
ERROR:  malformed record literal: "(Joe,Blow) /"
LINE 1: select '(Joe,Blow) /'::fullname;
               ^
DETAIL:  Junk after right parenthesis.
                        message                        | detail | hint | sql_error_code 
-------------------------------------------------------+--------+------+----------------
 invalid input syntax for type double precision: "zed" |        |      | 22P02
(1 row)

 f1 |    c1     |  i  
----+-----------+-----
  1 | (3.3,4.4) | 4.4
  2 | (12,4.4)  | 4.4
(2 rows)

ERROR:  could not identify column "nosuch" in record data type
LINE 1: select (row(1, 2.0)).nosuch;
                ^
 f1 | f2  
----+-----
  1 | 2.0
(1 row)

 ?column? | ?column? 
----------+----------
 t        | f
(1 row)

ERROR:  cannot compare dissimilar column types integer and text at record column 2
ERROR:  function text(record) does not exist
LINE 1: select row_to_json(row(1,2)::testtype1), text(row('Jim', 'Be...
                                                 ^
DETAIL:  No function of that name accepts the given argument types.
HINT:  You might need to add explicit type casts.
 f1 
----
  3
(1 row)

ERROR:  cannot open relation "complex"
LINE 1: select * from complex;
                      ^
DETAIL:  This operation is not supported for composite types.
ERROR:  cannot drop type complex because other objects depend on it
DETAIL:  column c2 of composite type quad depends on type complex
column c1 of composite type quad depends on type complex
HINT:  Use DROP ... CASCADE to drop the dependent objects too.
NOTICE:  drop cascades to 2 other objects
DETAIL:  drop cascades to column c2 of composite type quad
drop cascades to column c1 of composite type quad
 typname  | typtype 
----------+---------
 _quad    | b
 fullname | c
 quad     | c
(3 rows)
WANT
)" \
    'create type complex as (r float8, i float8);' \
    'create type quad as (c1 complex, c2 complex);' \
    'select (1.1,2.2)::complex, row((3.3,4.4),(5.5,null))::quad;' \
    'create table fullname (first text, last text);' \
    'select row('\''Joe'\'', '\''Blow'\'')::fullname, '\''(Joe,Blow)'\''::fullname, '\''(Joe,"Blow,Jr")'\''::fullname, '\''(Joe,)'\''::fullname;' \
    'select '\''(Joe)'\''::fullname;' \
    'select '\''(Joe,Blow) /'\''::fullname;' \
    'SELECT * FROM pg_input_error_info('\''(1,zed)'\'', '\''complex'\'');' \
    'create table quadtable(f1 int, q quad);' \
    'insert into quadtable values (1, ((3.3,4.4),(5.5,6.6))), (2, ((null,4.4),(5.5,6.6)));' \
    'update quadtable set q.c1.r = 12 where f1 = 2;' \
    'select f1, (q).c1, (qq.q).c1.i from quadtable qq order by f1;' \
    'select (row(1, 2.0)).nosuch;' \
    'select (r).* from (select row(1, 2.0) as r) ss;' \
    'create type testtype1 as (a int, b int);' \
    'create type testtype3 as (a int, b text);' \
    'select row(1, 2)::testtype1 < row(1, 3)::testtype1, row(1, -2)::testtype1 *< row(1, -3)::testtype1;' \
    'select row(1, 2)::testtype1 < row(1, '\''abc'\'')::testtype3;' \
    'select row_to_json(row(1,2)::testtype1), text(row('\''Jim'\'', '\''Beam'\''));' \
    'select (select (c1).f1 from (select r as c1) s) from (select row(3,4) as r) x;' \
    'select * from complex;' \
    'drop type complex;' \
    'drop type complex cascade;' \
    'select typname, typtype from pg_type where typname in ('\''quad'\'','\''_quad'\'','\''fullname'\'') order by 1;'

probe pr_populate "$(cat <<'WANT'
   a    | b | c 
--------+---+---
 blurfl |   | 
(1 row)

        a        | b |          c          
-----------------+---+---------------------
 [100,200,false] | 3 | 2012-12-31 15:30:56
(1 row)

 p | q |   j   
---+---+-------
   | 1 | (,7,)
(1 row)

ERROR:  value for domain dpos violates check constraint "dpos_check"
 p | q | j 
---+---+---
   | 1 | 
(1 row)

 jsonb_populate_record_valid | jsonb_populate_record_valid 
-----------------------------+-----------------------------
 f                           | t
(1 row)

 a | b | c 
---+---+---
 x | 1 | 
   | 2 | 
(2 rows)

 a | b | c 
---+---+---
 x | 9 | 
 d | 2 | 
(2 rows)

  x  | y 
-----+---
 776 |  
(1 row)

ERROR:  could not determine row type for result of json_populate_record
HINT:  Provide a non-null record argument, or call the function in the FROM clause using a column definition list.
 json_populate_recordset 
-------------------------
 (0,1)
(1 row)

ERROR:  function return row and query-specified return row do not match
DETAIL:  Returned row contains 1 attribute, but query expects 2.
       a       | b | c 
---------------+---+---
 [[1, 2], [3]] |   | 
(1 row)

ERROR:  malformed JSON array
DETAIL:  Multidimensional arrays must have sub-arrays with matching dimensions.
       x       
---------------
 {{1,2},{3,4}}
(1 row)

ERROR:  expected JSON array
HINT:  See the value of key "x".
ERROR:  cannot call populate_composite on an array
WANT
)" \
    'create domain dpos as int check (value > 0);' \
    'create type jpop as (a text, b int, c timestamp);' \
    'create type wd as (p dpos, q int, j jpop);' \
    'select * from json_populate_record(null::jpop, '\''{"a":"blurfl","x":43.2}'\'');' \
    'select * from json_populate_record(row('\''x'\'',3,'\''2012-12-31 15:30:56'\'')::jpop, '\''{"a":[100,200,false]}'\'');' \
    'select * from jsonb_populate_record(null::wd, '\''{"q": 1, "j": {"b": "7"}}'\'');' \
    'select * from json_populate_record(null::wd, '\''{"p": -1}'\'');' \
    'select * from json_populate_record(null::wd, '\''{"q": 1}'\'');' \
    'select jsonb_populate_record_valid(null::wd, '\''{"p": -1}'\''), jsonb_populate_record_valid(null::wd, '\''{"p": 3}'\'');' \
    'select * from jsonb_populate_recordset(null::jpop, '\''[{"a": "x", "b": 1}, {"b": 2}]'\'');' \
    'select * from json_populate_recordset(row('\''d'\'',9,null)::jpop, '\''[{"a": "x"}, {"b": 2}]'\'');' \
    'select * from json_populate_record(null::record, '\''{"x": 776}'\'') AS (x int, y int);' \
    'select json_populate_record(null::record, '\''{"x": 0}'\'');' \
    'select json_populate_recordset(row(1,2), '\''[{"f1": 0, "f2": 1}]'\'');' \
    'select * from json_populate_recordset(row(0::int),'\''[{"a":"1"}]'\'') q (a text, b text);' \
    'select * from jsonb_populate_record(null::jpop, '\''{"a": [[1,2],[3]]}'\'');' \
    'create type ia as (x int[]);' \
    'select * from json_populate_record(null::ia, '\''{"x": [[1,2],[3]]}'\'');' \
    'select * from json_populate_record(null::ia, '\''{"x": [[1,2],[3,4]]}'\'');' \
    'select * from json_populate_record(null::ia, '\''{"x": 5}'\'');' \
    'select * from json_populate_record(null::jpop, '\''[1]'\'');'

probe pr_cdom "$(cat <<'WANT'
ERROR:  value for domain dpos violates check constraint "dpos_check"
LINE 1: select '(-1,2)'::wd;
               ^
ERROR:  value for domain dpos violates check constraint "dpos_check"
  row  |  wd   
-------+-------
 (1,2) | (3,4)
(1 row)

ERROR:  value for domain dpos violates check constraint "dpos_check"
LINE 1: insert into twd values ('(-3,1)');
                                ^
ERROR:  value for domain dpos violates check constraint "dpos_check"
   x   
-------
 (3,1)
(1 row)

ERROR:  value for domain dwd violates check constraint "dwd_check"
  row  
-------
 (5,1)
(1 row)
WANT
)" \
    'create domain dpos as int check (value > 0);' \
    'create type wd as (p dpos, q int);' \
    'select '\''(-1,2)'\''::wd;' \
    'select row(-1,2)::wd;' \
    'select row(1,2)::wd, '\''(3,4)'\''::wd;' \
    'create table twd (x wd);' \
    'insert into twd values ('\''(-3,1)'\'');' \
    'insert into twd values (row(3,1));' \
    'update twd set x.p = -5;' \
    'select * from twd;' \
    'create domain dwd as wd check ((value).p < 10);' \
    'select row(11,1)::dwd;' \
    'select row(5,1)::dwd;'

probe pr_cdom_arrays "$(cat <<'WANT'
     c1      |     c2      
-------------+-------------
 ("{1,2}",3) | ("{1,2}",3)
(1 row)

ERROR:  value for domain dpos violates check constraint "dpos_check"
LINE 1: select '("{1,-2}",3)'::c1;
               ^
ERROR:  value for domain dpos violates check constraint "dpos_check"
LINE 1: select '("{1,-2}",3)'::c2;
               ^
ERROR:  value for domain dposarr2 violates check constraint "dposarr2_check"
LINE 1: select '("{1,2,3}")'::c3;
               ^
ERROR:  value for domain dpos violates check constraint "dpos_check"
LINE 1: select '("{1,-3}")'::c3;
               ^
ERROR:  value for domain dpos violates check constraint "dpos_check"
ERROR:  value for domain dpos violates check constraint "dpos_check"
LINE 1: select '{1,-2}'::dposarr;
               ^
ERROR:  value for domain dpos violates check constraint "dpos_check"
LINE 1: select '("(""{1,2}"",3)","{""(\\""{-5}\\"",1)""}")'::c4;
               ^
ERROR:  value for domain dpos violates check constraint "dpos_check"
LINE 1: insert into t (b) values ('{-1}');
                                  ^
ERROR:  value for domain dpos violates check constraint "dpos_check"
ERROR:  value for domain dpos violates check constraint "dpos_check"
    v    |  a  |   b   
---------+-----+-------
 ({4},1) | {1} | {2,3}
(1 row)

ERROR:  value for domain dpos violates check constraint "dpos_check"
ERROR:  value for domain dpos violates check constraint "dpos_check"
ERROR:  value for domain dpos violates check constraint "dpos_check"
 x |     y      
---+------------
   | {"({7},)"}
(1 row)

 format_type 
-------------
 dpos[]
(1 row)

ERROR:  cannot drop type dpos because other objects depend on it
DETAIL:  type dposarr depends on type dpos[]
column a of composite type c2 depends on type dposarr
column b of table t depends on type dposarr
type dposarr2 depends on type dpos[]
column a of composite type c3 depends on type dposarr2
column a of composite type c1 depends on type dpos[]
column a of table t depends on type dpos[]
HINT:  Use DROP ... CASCADE to drop the dependent objects too.
NOTICE:  drop cascades to 7 other objects
DETAIL:  drop cascades to type dposarr
drop cascades to column a of composite type c2
drop cascades to column b of table t
drop cascades to type dposarr2
drop cascades to column a of composite type c3
drop cascades to column a of composite type c1
drop cascades to column a of table t
  v  
-----
 (1)
(1 row)

 typname 
---------
(0 rows)

 attname 
---------
 b
(1 row)
WANT
)" \
    'create domain dpos as int check (value > 0);' \
    'create domain dposarr as dpos[];' \
    'create domain dposarr2 as dpos[] check (cardinality(value) < 3);' \
    'create type c1 as (a dpos[], b int);' \
    'create type c2 as (a dposarr, b int);' \
    'create type c3 as (a dposarr2);' \
    'create type c4 as (x c1, y c2[]);' \
    'select '\''("{1,2}",3)'\''::c1, '\''("{1,2}",3)'\''::c2;' \
    'select '\''("{1,-2}",3)'\''::c1;' \
    'select '\''("{1,-2}",3)'\''::c2;' \
    'select '\''("{1,2,3}")'\''::c3;' \
    'select '\''("{1,-3}")'\''::c3;' \
    'select row(array[1,-1], 2)::c1;' \
    'select '\''{1,-2}'\''::dposarr;' \
    'select '\''("(""{1,2}"",3)","{""(\\""{-5}\\"",1)""}")'\''::c4;' \
    'create table t (v c2, a dpos[], b dposarr);' \
    'insert into t values ('\''("{1}",1)'\'', '\''{1}'\'', '\''{2}'\'');' \
    'insert into t (b) values ('\''{-1}'\'');' \
    'update t set v.a = array[-1];' \
    'update t set b[1] = -5;' \
    'update t set v.a = array[4], b[2] = 3;' \
    'select * from t;' \
    'select * from json_populate_record(null::t, '\''{"b":[-1]}'\'');' \
    'select * from json_populate_record(null::c1, '\''{"a":[1,-1],"b":2}'\'');' \
    'select * from json_populate_record(null::c4, '\''{"y":[{"a":[-1]}]}'\'');' \
    'select * from json_populate_record(null::c4, '\''{"y":[{"a":[7]}]}'\'');' \
    'select format_type(typbasetype, null) from pg_type where typname = '\''dposarr'\'';' \
    'drop domain dpos;' \
    'drop domain dpos cascade;' \
    'select * from t;' \
    'select typname from pg_type where typtype = '\''d'\'' and typnamespace = '\''public'\''::regnamespace order by 1;' \
    'select attname from pg_attribute where attrelid = '\''c1'\''::regclass and attnum > 0 and not attisdropped order by attnum;'

probe pr_alttype "$(cat <<'WANT'
   x    |     y      
--------+------------
 (1,a,) | {"(3,b,)"}
(1 row)

 ss | ss 
----+----
 a  | b
(1 row)

 count 
-------
     1
(1 row)

ERROR:  cannot alter type "wd" because column "twd.y" uses it
NOTICE:  column "nope" of relation "wd" does not exist, skipping
ERROR:  column "p" of relation "wd" already exists
ERROR:  "wd" is a composite type
HINT:  Use ALTER TYPE instead.
ERROR:  "twd" is not a composite type
ERROR:  column "a" of relation "cc" already exists
 attname | atttypid 
---------+----------
 a       | text
 bb      | integer
(2 rows)

    x    |     y      
---------+------------
 (1,a,9) | {"(3,b,)"}
(1 row)

   h    | c 
--------+---
 (1,2,) | 2
(1 row)

ERROR:  cannot alter table "base" because column "holder.h" uses its row type
      o      
-------------
 ("(1,2)",3)
(1 row)
WANT
)" \
    'create type wd as (p int, q int, s text);' \
    'create table twd (x wd, y wd[]);' \
    'insert into twd values (row(1,2,'\''a'\''), array[row(3,4,'\''b'\'')::wd]);' \
    'alter type wd add attribute r text;' \
    'alter type wd drop attribute q;' \
    'select * from twd;' \
    'alter type wd rename attribute s to ss;' \
    'select (x).ss, (y[1]).ss from twd;' \
    'select count(*) from twd where x = row(1,'\''a'\'',null)::wd;' \
    'alter type wd alter attribute p type bigint;' \
    'alter type wd add attribute z int, drop attribute r;' \
    'alter type wd drop attribute if exists nope;' \
    'alter type wd add attribute p int;' \
    'alter table wd add column k int;' \
    'alter type twd add attribute k int;' \
    'create type cc as (a int, b int);' \
    'alter type cc alter attribute a set data type text;' \
    'alter type cc rename attribute b to a;' \
    'alter type cc rename attribute b to bb cascade;' \
    'select attname, atttypid::regtype from pg_attribute where attrelid = '\''cc'\''::regclass and attnum > 0 and not attisdropped order by attnum;' \
    'update twd set x.z = 9;' \
    'select * from twd;' \
    'create table base (a int, b text, c int);' \
    'create table holder (h base);' \
    'insert into base values (1,'\''x'\'',2);' \
    'insert into holder select base from base;' \
    'alter table base drop column b;' \
    'alter table base add column d int;' \
    'select h, (h).c from holder;' \
    'alter table base alter column a type bigint;' \
    'create type outer_t as (i wd, n int);' \
    'create table tout (o outer_t);' \
    'insert into tout values (row(row(1,'\''q'\'',2)::wd, 3));' \
    'alter type wd drop attribute ss;' \
    'select * from tout;'

# jsonpath: its text form, the @? and @@ operators, jsonb_path_* with vars and silent, keyvalue ids, datetime, errors.
probe pr_jsonpath "$(cat <<'WANT'
                     jsonpath                      |              jsonpath              
---------------------------------------------------+------------------------------------
 $."a"[*]?(@ > $"x" && @ like_regex "^1" flag "i") | strict $."x"[1 to last].keyvalue()
(1 row)

 e | m | s 
---+---+---
 t | t | 
(1 row)

 jsonb_path_query 
------------------
 12
 3
(2 rows)

                              jsonb_path_query_array                              
----------------------------------------------------------------------------------
 [{"id": 16, "key": "b", "value": 1}, {"id": 16, "key": "c", "value": [2, true]}]
(1 row)

   jsonb_path_query_first    
-----------------------------
 "2017-03-10T12:34:56+05:20"
(1 row)

ERROR:  argument "a" of jsonpath item method .double() is invalid for type double precision
 jsonb_path_query 
------------------
 1
(1 row)

ERROR:  single boolean result is expected
 jsonb_path_match | jsonb_path_exists 
------------------+-------------------
 f                | 
(1 row)

ERROR:  cannot convert value from time to timetz without time zone usage
HINT:  Use *_tz() function for time zone support.
ERROR:  jsonpath item method .timestamp_tz() can only be applied to a string
      jsonb_path_query       
-----------------------------
 "2017-03-10T12:34:00+03:00"
(1 row)

WARNING:  TIME(8) precision reduced to maximum allowed, 6
 jsonb_path_query  
-------------------
 "12:34:56.123456"
(1 row)

 jsonb_path_query 
------------------
 6
(1 row)

ERROR:  LAST is allowed only in array subscripts
LINE 1: select 'last'::jsonpath;
               ^
     jsonpath      | jsonpath 
-------------------+----------
 $?(@."a" < -0.01) | $[0.5]
(1 row)

ERROR:  syntax error at end of jsonpath input
LINE 1: select '$ ? (@.a == 1'::jsonpath;
               ^
 jsonb_path_query 
------------------
 1
 22
(2 rows)

 jsonb_path_query | to_jsonb 
------------------+----------
 "\b\f"           | "\b\f"
(1 row)

ERROR:  could not find jsonpath variable "x"
ERROR:  "vars" argument is not an object
DETAIL:  Jsonpath parameters should be encoded as key-value pairs of "vars" object.
WANT
)" \
    'select '\''$.a[*] ? (@ > $x && @ like_regex "^1" flag "i")'\''::jsonpath, '\''strict $.x[1 to last].keyvalue()'\''::jsonpath;' \
    'select '\''{"a":[1,12,3]}'\''::jsonb @? '\''$.a[*] ? (@ > 2)'\'' as e, '\''{"a":[1,12,3]}'\''::jsonb @@ '\''$.a[0] == 1'\'' as m, '\''1'\''::jsonb @? '\''strict $.a'\'' as s;' \
    'select jsonb_path_query('\''{"a":[1,12,3,"x"]}'\'', '\''$.a[*] ? (@ >= $min)'\'', '\''{"min": 3}'\'');' \
    'select jsonb_path_query_array('\''{"a":{"b":1,"c":[2,true]}}'\'', '\''$.a.keyvalue()'\'');' \
    'select jsonb_path_query_first('\''[{"t":"2017-03-10 12:34:56+05:20"}]'\'', '\''$[0].t.datetime()'\'');' \
    'select jsonb_path_query('\''[1, "a", null]'\'', '\''strict $[*].double()'\'');' \
    'select jsonb_path_query('\''[1, "a", null]'\'', '\''strict $[*].double()'\'', silent => true);' \
    'select jsonb_path_match('\''{"a":1}'\'', '\''$.a'\'');' \
    'select jsonb_path_match('\''{"a":1}'\'', '\''exists($.b)'\''), jsonb_path_exists('\''{"a":1}'\'', '\''strict $.b'\'', '\''{}'\'', true);' \
    'select jsonb_path_query('\''"12:34:56"'\'', '\''$.time_tz()'\'');' \
    'select jsonb_path_query_tz('\''"2017-03-10 12:34:56"'\'', '\''$.datetime().timestamp_tz()'\'');' \
    'select jsonb_path_query('\''"10-03-2017 12:34 MSK"'\'', '\''$.datetime("dd-mm-yyyy HH24:MI TZ")'\'');' \
    'select jsonb_path_query('\''"12:34:56.123456"'\'', '\''$.time(8)'\'');' \
    'select jsonb_path_query('\''{"x":[1,2,3]}'\'', '\''lax $.x.size() + $.x[last]'\'');' \
    'select '\''last'\''::jsonpath;' \
    'select '\''$ ? (@.a < -.1e-1)'\''::jsonpath, '\''$[.5]'\''::jsonpath;' \
    'select '\''$ ? (@.a == 1'\''::jsonpath;' \
    'select jsonb_path_query('\''[1.5, "2.25e1"]'\'', '\''$[*].number().floor()'\'');' \
    'select jsonb_path_query('\''{"a":"\b\f"}'\'', '\''$.a'\''), to_jsonb(E'\''\b\f'\''::text);' \
    'select '\''{}'\''::jsonb @? '\''$x'\'';' \
    'select jsonb_path_query('\''{}'\'', '\''$'\'', '\''[1]'\'');'

echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
