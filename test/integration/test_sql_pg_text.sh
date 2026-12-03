#!/bin/bash
# What psql shows of the sql runtime's answers, as Postgres 18 shows them: column names, an error's position, hint and
# detail, and values' text under the session's DateStyle, IntervalStyle, TimeZone and extra_float_digits, given at
# startup (PGDATESTYLE, PGTZ, PGOPTIONS' -c) or by SET and RESET; date and time input read in that DateStyle with the
# zone abbreviations and names Postgres reads.  The expected text is Postgres 18.7's for the same statements.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

# psql of the server's install, else the client's on PATH; the checks need nothing else of Postgres.
PSQL="$(pg_bin)/psql"
[ -x "$PSQL" ] || PSQL=$(command -v psql)
[ -n "$PSQL" ] || { echo "  SKIP: psql is required"; exit 0; }

daemon_isolate sql_pg_text
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1953))

PASS=0; FAIL=0; TOTAL=0
trap 'daemon_stop' EXIT

echo "=== Integration: values and errors as psql shows them ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
for _ in $(seq 100); do
    PGPASSWORD=app-pw "$PSQL" -X -q -c 'SELECT 1' "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" >/dev/null 2>&1 && break
    sleep 0.1
done

# One statement list through psql: "iso" in UTC, "pg" with the session pg_regress uses (Postgres, MDY; PST8PDT;
# postgres_verbose given as an option).
check() {
    local mode=$1 sql=$2 want=$3 got
    local conn="host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable"
    if [ "$mode" = pg ]; then
        got=$(PGPASSWORD=app-pw PGDATESTYLE='Postgres, MDY' PGTZ=PST8PDT PGOPTIONS='-c intervalstyle=postgres_verbose' \
              timeout 30 "$PSQL" -X -q -c "$sql" "$conn" 2>&1)
    else
        got=$(PGPASSWORD=app-pw PGTZ=UTC timeout 30 "$PSQL" -X -q -c "$sql" "$conn" 2>&1)
    fi
    TOTAL=$((TOTAL+1))
    if [ "$got" = "$want" ]; then
        PASS=$((PASS+1)); echo "  PASS: $sql"
    else
        FAIL=$((FAIL+1)); echo "  FAIL [$sql]"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'
    fi
}

# The same with `data` on psql's stdin and each statement its own -c, as a COPY FROM STDIN needs.
check_in() {
    local mode=$1 data=$2 want=$3 got; shift 3
    local conn="host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" args=()
    for c in "$@"; do args+=(-c "$c"); done
    if [ "$mode" = pg ]; then
        got=$(printf '%s' "$data" | PGPASSWORD=app-pw PGDATESTYLE='Postgres, MDY' PGTZ=PST8PDT \
              PGOPTIONS='-c intervalstyle=postgres_verbose' timeout 30 "$PSQL" -X -q "${args[@]}" "$conn" 2>&1)
    else
        got=$(printf '%s' "$data" | PGPASSWORD=app-pw PGTZ=UTC timeout 30 "$PSQL" -X -q "${args[@]}" "$conn" 2>&1)
    fi
    TOTAL=$((TOTAL+1))
    if [ "$got" = "$want" ]; then
        PASS=$((PASS+1)); echo "  PASS: $*"
    else
        FAIL=$((FAIL+1)); echo "  FAIL [$*]"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'
    fi
}

# Every ptx_ table, view and sequence a check left, so the next one starts clean.
drop_ptx() {
    local conn="host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" objs
    objs=$(PGPASSWORD=app-pw "$PSQL" -X -q -At -c "SELECT string_agg(relname, ', ') FROM pg_class WHERE relname LIKE 'ptx\_%' AND relkind IN ('r', 'v')" "$conn" 2>/dev/null)
    [ -n "$objs" ] && PGPASSWORD=app-pw "$PSQL" -X -q -c "DROP VIEW IF EXISTS $(echo "$objs" | tr ',' '\n' | grep -o 'ptx_v[0-9a-z_]*' | paste -sd, -) CASCADE" -c "DROP TABLE IF EXISTS $objs CASCADE" "$conn" >/dev/null 2>&1
    return 0
}

check iso 'SELECT '\''nan'\''::numeric::float8, (SELECT 1)::int4, CASE WHEN true THEN 1 END' "$(cat <<'WANT'
 float8 | ?column? | case 
--------+----------+------
    NaN |        1 |    1
(1 row)
WANT
)"
check iso 'SELECT nosuchcol FROM (SELECT 1) s' "$(cat <<'WANT'
ERROR:  column "nosuchcol" does not exist
LINE 1: SELECT nosuchcol FROM (SELECT 1) s
               ^
WANT
)"
check iso 'SELECT nosuchfunc(1)' "$(cat <<'WANT'
ERROR:  function nosuchfunc(integer) does not exist
LINE 1: SELECT nosuchfunc(1)
               ^
HINT:  No function matches the given name and argument types. You might need to add explicit type casts.
WANT
)"
check iso 'SELECT '\''1.0'\''::numeric(4,4)' "$(cat <<'WANT'
ERROR:  numeric field overflow
DETAIL:  A field with precision 4, scale 4 must round to an absolute value less than 1.
WANT
)"
check iso 'SELECT * FROM generate_series(0::numeric, '\''nan'\''::numeric, 1::numeric)' "$(cat <<'WANT'
ERROR:  stop value cannot be NaN
WANT
)"
check iso 'SELECT bool '\''yeah'\''' "$(cat <<'WANT'
ERROR:  invalid input syntax for type boolean: "yeah"
LINE 1: SELECT bool 'yeah'
                    ^
WANT
)"
check pg 'SELECT '\''1997-02-10 17:32:01'\''::timestamptz, '\''1997-02-10'\''::date, '\''1997-02-10 17:32:01.5'\''::timestamp, '\''1997-07-10 17:32:01'\''::timestamptz' "$(cat <<'WANT'
         timestamptz          |    date    |         timestamp          |         timestamptz          
------------------------------+------------+----------------------------+------------------------------
 Mon Feb 10 17:32:01 1997 PST | 02-10-1997 | Mon Feb 10 17:32:01.5 1997 | Thu Jul 10 17:32:01 1997 PDT
(1 row)
WANT
)"
check pg 'SELECT interval '\''1 day 2 hours'\'', interval '\''-1 year 2 mons -3 days 04:05:06.7'\'', interval '\''0'\''' "$(cat <<'WANT'
    interval     |                    interval                     | interval 
-----------------+-------------------------------------------------+----------
 @ 1 day 2 hours | @ 10 mons 3 days -4 hours -5 mins -6.7 secs ago | @ 0
(1 row)
WANT
)"
check pg 'SELECT timestamp '\''Mon Feb 10 17:32:01 1997 PST'\'', timestamptz '\''Mon Feb 10 17:32:01 1997 PST'\'', timestamptz '\''19970210 173201 -0800'\''' "$(cat <<'WANT'
        timestamp         |         timestamptz          |         timestamptz          
--------------------------+------------------------------+------------------------------
 Mon Feb 10 17:32:01 1997 | Mon Feb 10 17:32:01 1997 PST | Mon Feb 10 17:32:01 1997 PST
(1 row)
WANT
)"
check pg 'SELECT timestamptz '\''1997-06-10 18:32:01 PDT'\'', timestamptz '\''Jan 01 17:32:01 2001 America/New_York'\''' "$(cat <<'WANT'
         timestamptz          |         timestamptz          
------------------------------+------------------------------
 Tue Jun 10 18:32:01 1997 PDT | Mon Jan 01 14:32:01 2001 PST
(1 row)
WANT
)"
check pg 'SELECT timestamptz '\''Feb 16 17:32:01 -0097'\''' "$(cat <<'WANT'
ERROR:  time zone displacement out of range: "Feb 16 17:32:01 -0097"
LINE 1: SELECT timestamptz 'Feb 16 17:32:01 -0097'
                           ^
WANT
)"
check pg 'SELECT time '\''02:03 PST'\'', time '\''11:59 EDT'\''' "$(cat <<'WANT'
   time   |   time   
----------+----------
 02:03:00 | 11:59:00
(1 row)
WANT
)"
check pg 'SELECT time '\''15:36:39 America/New_York'\''' "$(cat <<'WANT'
ERROR:  invalid input syntax for type time: "15:36:39 America/New_York"
LINE 1: SELECT time '15:36:39 America/New_York'
                    ^
WANT
)"
check pg 'SELECT timestamptz '\''2000-03-15 13:14:02 GMT-1'\'', timestamptz '\''2000-03-15 02:14:05 MST+7:00'\'', timestamptz '\''1997.041 17:32:01 UTC'\''' "$(cat <<'WANT'
         timestamptz          |         timestamptz          |         timestamptz          
------------------------------+------------------------------+------------------------------
 Wed Mar 15 04:14:02 2000 PST | Wed Mar 15 01:14:05 2000 PST | Mon Feb 10 09:32:01 1997 PST
(1 row)
WANT
)"
check pg 'SELECT date '\''J2451187'\'', timestamp '\''epoch'\'', date '\''1999-Jan-08'\'', date '\''08-Jan-99'\'', date '\''January 8, 99 BC'\''' "$(cat <<'WANT'
    date    |        timestamp         |    date    |    date    |     date      
------------+--------------------------+------------+------------+---------------
 01-08-1999 | Thu Jan 01 00:00:00 1970 | 01-08-1999 | 01-08-1999 | 01-08-0099 BC
(1 row)
WANT
)"
check pg 'SELECT date '\''99-01-08'\''' "$(cat <<'WANT'
ERROR:  date/time field value out of range: "99-01-08"
LINE 1: SELECT date '99-01-08'
                    ^
HINT:  Perhaps you need a different "DateStyle" setting.
WANT
)"
check pg 'SET DateStyle = '\''YMD'\''; SELECT date '\''99-01-08'\'', date '\''1/8/1999'\''' "$(cat <<'WANT'
ERROR:  date/time field value out of range: "1/8/1999"
LINE 1: ...T DateStyle = 'YMD'; SELECT date '99-01-08', date '1/8/1999'
                                                             ^
HINT:  Perhaps you need a different "DateStyle" setting.
WANT
)"
check pg 'SELECT timestamp '\''infinity'\'' = timestamp '\''+infinity'\'', date '\''tomorrow'\'' - date '\''today'\'', timestamptz '\''2001-09-22T18:19:20'\''' "$(cat <<'WANT'
 ?column? | ?column? |         timestamptz          
----------+----------+------------------------------
 t        |        1 | Sat Sep 22 18:19:20 2001 PDT
(1 row)
WANT
)"
check pg 'SET DateStyle = '\''SQL, DMY'\''; SELECT '\''10/2/1997'\''::date, '\''1997-02-10 17:32:01'\''::timestamptz; SHOW DateStyle' "$(cat <<'WANT'
    date    |       timestamptz       
------------+-------------------------
 10/02/1997 | 10/02/1997 17:32:01 PST
(1 row)

 DateStyle 
-----------
 SQL, DMY
(1 row)
WANT
)"
check pg 'SET DateStyle = '\''German'\''; SHOW DateStyle; SELECT '\''1997-02-10 17:32:01'\''::timestamptz' "$(cat <<'WANT'
  DateStyle  
-------------
 German, DMY
(1 row)

       timestamptz       
-------------------------
 10.02.1997 17:32:01 PST
(1 row)
WANT
)"
check pg 'SET DateStyle = '\''foo'\''' "$(cat <<'WANT'
ERROR:  invalid value for parameter "DateStyle": "foo"
DETAIL:  Unrecognized key word: "foo".
WANT
)"
check pg 'SET DateStyle = '\''ISO, Postgres'\''' "$(cat <<'WANT'
ERROR:  invalid value for parameter "DateStyle": "ISO, Postgres"
DETAIL:  Conflicting "DateStyle" specifications.
WANT
)"
check pg 'SET IntervalStyle = sql_standard; SELECT interval '\''-1 day -02:03:04'\'', interval '\''1 year 2 mons'\''' "$(cat <<'WANT'
  interval  | interval 
------------+----------
 -1 2:03:04 | 1-2
(1 row)
WANT
)"
check pg 'SET IntervalStyle = iso_8601; SELECT interval '\''1 year 2 mons 3 days 04:05:06.5'\'', interval '\''0'\''' "$(cat <<'WANT'
     interval     | interval 
------------------+----------
 P1Y2M3DT4H5M6.5S | PT0S
(1 row)
WANT
)"
check pg 'SET IntervalStyle = foo' "$(cat <<'WANT'
ERROR:  invalid value for parameter "IntervalStyle": "foo"
HINT:  Available values: postgres, postgres_verbose, sql_standard, iso_8601.
WANT
)"
check pg 'SET extra_float_digits = 0; SELECT sinh(1::float8), 0.1::float4, 1e100::float8' "$(cat <<'WANT'
      sinh       | float4 | float8 
-----------------+--------+--------
 1.1752011936438 |    0.1 | 1e+100
(1 row)
WANT
)"
check pg 'SET extra_float_digits = 4' "$(cat <<'WANT'
ERROR:  4 is outside the valid range for parameter "extra_float_digits" (-15 .. 3)
WANT
)"
check pg 'RESET DateStyle; SHOW DateStyle; SELECT '\''1997-02-10'\''::date' "$(cat <<'WANT'
   DateStyle   
---------------
 Postgres, MDY
(1 row)

    date    
------------
 02-10-1997
(1 row)
WANT
)"

check pg 'BEGIN; SET LOCAL TimeZone = '\''UTC'\''; SELECT '\''1997-02-10 17:32:01'\''::timestamptz; COMMIT; SHOW TimeZone' "$(cat <<'WANT'
         timestamptz          
------------------------------
 Mon Feb 10 17:32:01 1997 UTC
(1 row)

 TimeZone 
----------
 PST8PDT
(1 row)
WANT
)"
check pg 'SET LOCAL DateStyle = '\''ISO'\''; SHOW DateStyle' "$(cat <<'WANT'
 DateStyle 
-----------
 ISO, MDY
(1 row)
WANT
)"
check pg 'BEGIN; SET DateStyle = '\''German'\''; ROLLBACK; SELECT '\''1997-02-10'\''::date' "$(cat <<'WANT'
    date    
------------
 02-10-1997
(1 row)
WANT
)"
check pg 'SELECT timezone('\''PDT'\'', timestamptz '\''1997-06-10 18:32:01 UTC'\''), timestamptz '\''2005-04-02 12:00 UTC'\'' AT TIME ZONE '\''MSK'\''' "$(cat <<'WANT'
         timezone         |         timezone         
--------------------------+--------------------------
 Tue Jun 10 11:32:01 1997 | Sat Apr 02 15:00:00 2005
(1 row)
WANT
)"
check pg 'SELECT make_timestamptz(2010, 2, 27, 3, 45, 0, '\''+1:'\''), make_timestamptz(2010, 2, 27, 3, 45, 0, '\''EST5EDT'\''), make_timestamptz(1973, 07, 15, 08, 15, 55.33, '\''+2'\'')' "$(cat <<'WANT'
       make_timestamptz       |       make_timestamptz       |        make_timestamptz         
------------------------------+------------------------------+---------------------------------
 Fri Feb 26 18:45:00 2010 PST | Sat Feb 27 00:45:00 2010 PST | Sat Jul 14 23:15:55.33 1973 PDT
(1 row)
WANT
)"
check pg 'SELECT make_timestamptz(2010, 2, 27, 3, 45, 0, '\''2'\'')' "$(cat <<'WANT'
ERROR:  invalid input syntax for type numeric time zone: "2"
HINT:  Numeric time zones must have "-" or "+" as first character.
WANT
)"
check pg 'SELECT make_timestamptz(2010, 2, 27, 3, 45, 0, '\''+16'\'')' "$(cat <<'WANT'
ERROR:  numeric time zone "+16" out of range
WANT
)"
check pg 'SELECT to_char(timestamptz '\''2010-02-27 03:45'\'', '\''tzh:tzm TZH TZ OF'\''), to_char(interval '\''-13 months'\'', '\''RM|rm'\'')' "$(cat <<'WANT'
      to_char       |  to_char  
--------------------+-----------
 -08:00 -08 PST -08 | XII |xii 
(1 row)
WANT
)"
check pg 'SELECT EXTRACT(CENTURY FROM CURRENT_DATE) >= 21, LOCALTIMESTAMP(0) IS NOT NULL, pg_sleep(0.01)' "$(cat <<'WANT'
 ?column? | ?column? | pg_sleep 
----------+----------+----------
 t        | t        | 
(1 row)
WANT
)"
check pg 'SELECT -('\''-2147483648 days'\''::interval)' "$(cat <<'WANT'
ERROR:  interval out of range
WANT
)"
check pg 'SELECT interval '\''2562047788:00:54.775807'\'' second(2)' "$(cat <<'WANT'
ERROR:  interval out of range
LINE 1: SELECT interval '2562047788:00:54.775807' second(2)
                        ^
WANT
)"
check pg 'SELECT '\''infinity'\''::interval::interval day to minute, '\''-infinity'\''::interval::interval year' "$(cat <<'WANT'
 interval | interval  
----------+-----------
 infinity | -infinity
(1 row)
WANT
)"
check pg 'SELECT round(avg(x), 2), array_to_json(array_agg(x)) FROM (VALUES (1), (2), (4)) v(x)' "$(cat <<'WANT'
 round | array_to_json 
-------+---------------
  2.33 | [1,2,4]
(1 row)
WANT
)"

check iso 'SELECT E'\''wrong: \u061'\''' "$(cat <<'WANT'
ERROR:  invalid Unicode escape
LINE 1: SELECT E'wrong: \u061'
                        ^
HINT:  Unicode escapes must be \uXXXX or \UXXXXXXXX.
WANT
)"
check iso 'SELECT E'\''wrong: \udb99xy'\''' "$(cat <<'WANT'
ERROR:  invalid Unicode surrogate pair at or near "x"
LINE 1: SELECT E'wrong: \udb99xy'
                              ^
WANT
)"
check iso 'SELECT E'\''wrong: \udb99'\''' "$(cat <<'WANT'
ERROR:  invalid Unicode surrogate pair at or near "'"
LINE 1: SELECT E'wrong: \udb99'
                              ^
WANT
)"
check iso 'SELECT E'\''wrong: \udb99a'\''' "$(cat <<'WANT'
ERROR:  invalid Unicode surrogate pair at or near "a"
LINE 1: SELECT E'wrong: \udb99a'
                              ^
WANT
)"
check iso 'SELECT E'\''wrong: \U002FFFFF'\''' "$(cat <<'WANT'
ERROR:  invalid Unicode escape value at or near "\U002FFFFF"
LINE 1: SELECT E'wrong: \U002FFFFF'
                        ^
WANT
)"
check iso 'SELECT U&'\''wrong: \061'\''' "$(cat <<'WANT'
ERROR:  invalid Unicode escape
LINE 1: SELECT U&'wrong: \061'
                         ^
HINT:  Unicode escapes must be \XXXX or \+XXXXXX.
WANT
)"
check iso 'SELECT U&'\''wrong: +0061'\'' UESCAPE +' "$(cat <<'WANT'
ERROR:  UESCAPE must be followed by a simple string literal at or near "+"
LINE 1: SELECT U&'wrong: +0061' UESCAPE +
                                        ^
WANT
)"
check iso 'SET bytea_output TO escape; SELECT E'\''\\xDe00BeEf'\''::bytea, E'\''a\\134b'\''::bytea; RESET bytea_output; SELECT '\''ab'\''::bytea' "$(cat <<'WANT'
      bytea       | bytea 
------------------+-------
 \336\000\276\357 | a\\b
(1 row)

 bytea  
--------
 \x6162
(1 row)
WANT
)"
check iso 'SELECT regexp_replace('\''A PostgreSQL function'\'', '\''a|e|i|o|u'\'', '\''X'\'', '\''1'\'')' "$(cat <<'WANT'
ERROR:  invalid regular expression option: "1"
HINT:  If you meant to use regexp_replace() with a start parameter, cast the fourth argument to integer explicitly.
WANT
)"
check iso 'SELECT format('\''Hello %x'\'', 20)' "$(cat <<'WANT'
ERROR:  unrecognized format() type specifier "x"
HINT:  For a single "%" use "%%".
WANT
)"
check iso 'SELECT unistr('\''\061'\'')' "$(cat <<'WANT'
ERROR:  invalid Unicode escape
HINT:  Unicode escapes must be \XXXX, \+XXXXXX, \uXXXX, or \UXXXXXXXX.
WANT
)"

check iso 'SELECT E'\''\\xDeAdBeEx'\''::bytea' "$(cat <<'WANT'
ERROR:  invalid hexadecimal digit: "x"
LINE 1: SELECT E'\\xDeAdBeEx'::bytea
               ^
WANT
)"

check iso 'BEGIN; CREATE SEQUENCE ptx_s1; SELECT nextval('\''ptx_s1'\''), nextval('\''ptx_s1'\''); SELECT setval('\''ptx_s1'\'', 10); SELECT nextval('\''ptx_s1'\''); COMMIT; SELECT nextval('\''ptx_s1'\''); DROP SEQUENCE ptx_s1' "$(cat <<'WANT'
 nextval | nextval 
---------+---------
       1 |       2
(1 row)

 setval 
--------
     10
(1 row)

 nextval 
---------
      11
(1 row)

 nextval 
---------
      12
(1 row)
WANT
)"
check iso 'BEGIN; CREATE TABLE ptx_t1 (a int); INSERT INTO ptx_t1 VALUES (1), (2); SELECT count(*) FROM ptx_t1; COMMIT; INSERT INTO ptx_t1 VALUES (3); SELECT count(*) FROM ptx_t1; DROP TABLE ptx_t1' "$(cat <<'WANT'
 count 
-------
     2
(1 row)

 count 
-------
     3
(1 row)
WANT
)"
check iso 'BEGIN; CREATE SEQUENCE ptx_s2; SELECT nextval('\''ptx_s2'\''); ROLLBACK; SELECT nextval('\''ptx_s2'\'')' "$(cat <<'WANT'
 nextval 
---------
       1
(1 row)

ERROR:  relation "ptx_s2" does not exist
LINE 1: ...SELECT nextval('ptx_s2'); ROLLBACK; SELECT nextval('ptx_s2')
                                                              ^
WANT
)"
check iso 'CREATE SEQUENCE ptx_s4 AS smallint MAXVALUE 100000' "$(cat <<'WANT'
ERROR:  MAXVALUE (100000) is out of range for sequence data type smallint
WANT
)"
check iso 'CREATE SEQUENCE ptx_s5 AS nosuchtype' "$(cat <<'WANT'
ERROR:  type "nosuchtype" does not exist
LINE 1: CREATE SEQUENCE ptx_s5 AS nosuchtype
                                  ^
WANT
)"
check iso 'CREATE SEQUENCE ptx_s6 AS smallint INCREMENT -1; SELECT nextval('\''ptx_s6'\''); ALTER SEQUENCE ptx_s6 AS integer MAXVALUE -5; SELECT nextval('\''ptx_s6'\''); DROP SEQUENCE ptx_s6' "$(cat <<'WANT'
 nextval 
---------
      -1
(1 row)

ERROR:  START value (-1) cannot be greater than MAXVALUE (-5)
WANT
)"
check iso 'CREATE SEQUENCE ptx_s7 OWNED BY nobody' "$(cat <<'WANT'
ERROR:  invalid OWNED BY option
HINT:  Specify OWNED BY table.column or OWNED BY NONE.
WANT
)"
check iso 'CREATE TABLE ptx_t2 (f1 text, f2 serial, f3 int DEFAULT 7); INSERT INTO ptx_t2 VALUES ('\''foo'\''); INSERT INTO ptx_t2 VALUES ('\''bar'\'', DEFAULT); SELECT * FROM ptx_t2 ORDER BY f2; DROP TABLE ptx_t2' "$(cat <<'WANT'
 f1  | f2 | f3 
-----+----+----
 foo |  1 |  7
 bar |  2 |  7
(2 rows)
WANT
)"
check iso 'CREATE TABLE ptx_t3 (a int); CREATE SEQUENCE ptx_s8 OWNED BY ptx_t3.b' "$(cat <<'WANT'
ERROR:  column "b" of relation "ptx_t3" does not exist
WANT
)"
check iso 'CREATE TABLE ptx_t4 (a int, b int); INSERT INTO ptx_t4 VALUES (1), (2, 3)' "$(cat <<'WANT'
ERROR:  VALUES lists must all be the same length
LINE 1: ...ptx_t4 (a int, b int); INSERT INTO ptx_t4 VALUES (1), (2, 3)
                                                                  ^
WANT
)"

# CREATE TABLE LIKE, COPY's errors, CONTEXT and options, and what a catalog expression may hold.
drop_ptx
check iso 'CREATE TABLE ptx_l1 (id int GENERATED BY DEFAULT AS IDENTITY (START 5 INCREMENT 2) PRIMARY KEY, a text NOT NULL DEFAULT '\''x'\'', b int UNIQUE); CREATE TABLE ptx_l2 (z int, LIKE ptx_l1 INCLUDING ALL, y int); INSERT INTO ptx_l2 (a, b) VALUES ('\''q'\'', 4), (DEFAULT, 5) RETURNING *; INSERT INTO ptx_l2 (b) VALUES (4); DROP TABLE ptx_l2, ptx_l1' "$(cat <<'WANT'
 z | id | a | b | y 
---+----+---+---+---
   |  5 | q | 4 |  
   |  7 | x | 5 |  
(2 rows)

ERROR:  duplicate key value violates unique constraint "ptx_l2_b_key"
DETAIL:  Key (b)=(4) already exists.
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_l1 (a int DEFAULT 3 CHECK (a > 0), b serial); CREATE TABLE ptx_l2 (LIKE ptx_l1); INSERT INTO ptx_l2 VALUES (-1, 1) RETURNING *; INSERT INTO ptx_l2 (b) VALUES (2) RETURNING *; DROP TABLE ptx_l2, ptx_l1' "$(cat <<'WANT'
 a  | b 
----+---
 -1 | 1
(1 row)

 a | b 
---+---
   | 2
(1 row)
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_l1 (a int); CREATE TABLE ptx_l2 (a int, LIKE ptx_l1)' "$(cat <<'WANT'
ERROR:  column "a" specified more than once
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_l2 (LIKE ptx_nosuch)' "$(cat <<'WANT'
ERROR:  relation "ptx_nosuch" does not exist
LINE 1: CREATE TABLE ptx_l2 (LIKE ptx_nosuch)
                                  ^
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_l2 (LIKE ptx_l1 INCLUDING bogus)' "$(cat <<'WANT'
ERROR:  syntax error at or near "bogus"
LINE 1: CREATE TABLE ptx_l2 (LIKE ptx_l1 INCLUDING bogus)
                                                   ^
WANT
)"
drop_ptx
check_in iso $'a\tb\tc\n1\tx\ty\n' "$(cat <<'WANT'
ERROR:  column name mismatch in header line field 1: got "a", expected "c"
CONTEXT:  COPY ptx_c1, line 1: "a	b	c"
WANT
)" 'CREATE TABLE ptx_c1 (a int, b text, c text)' 'COPY ptx_c1 (c, b, a) FROM STDIN WITH (HEADER MATCH)'
drop_ptx
check_in iso $'a\tb\t\\N\n' "$(cat <<'WANT'
ERROR:  column name mismatch in header line field 3: got null value ("\N"), expected "c"
CONTEXT:  COPY ptx_c1, line 1: "a	b	\N"
WANT
)" 'CREATE TABLE ptx_c1 (a int, b text, c text)' 'COPY ptx_c1 FROM STDIN WITH (HEADER MATCH)'
drop_ptx
check_in iso $'a,b\n' "$(cat <<'WANT'
ERROR:  wrong number of fields in header line: got 2, expected 3
CONTEXT:  COPY ptx_c1, line 1: "a,b"
WANT
)" 'CREATE TABLE ptx_c1 (a int, b text, c text)' 'COPY ptx_c1 FROM STDIN WITH (HEADER MATCH, FORMAT csv)'
drop_ptx
check_in iso $'a,b,c\n1,x,y\n' "$(cat <<'WANT'
 a | b | c 
---+---+---
 1 | x | y
(1 row)
WANT
)" 'CREATE TABLE ptx_c1 (a int, b text, c text)' 'COPY ptx_c1 FROM STDIN WITH (HEADER MATCH, FORMAT csv)' 'SELECT * FROM ptx_c1'
drop_ptx
check_in iso $'line1\nfoo\\.\nline3\n' "$(cat <<'WANT'
ERROR:  end-of-copy marker is not alone on its line
CONTEXT:  COPY ptx_c1, line 2
WANT
)" 'CREATE TABLE ptx_c1 (t text)' 'COPY ptx_c1 FROM STDIN'
drop_ptx
check_in iso $'a\nb\r\nc\n' "$(cat <<'WANT'
ERROR:  literal carriage return found in data
HINT:  Use "\r" to represent carriage return.
CONTEXT:  COPY ptx_c1, line 2
WANT
)" 'CREATE TABLE ptx_c1 (t text)' 'COPY ptx_c1 FROM STDIN'
drop_ptx
check_in iso $'a\r\nb\nc\r\n' "$(cat <<'WANT'
ERROR:  literal newline found in data
HINT:  Use "\n" to represent newline.
CONTEXT:  COPY ptx_c1, line 2
WANT
)" 'CREATE TABLE ptx_c1 (t text)' 'COPY ptx_c1 FROM STDIN'
drop_ptx
check_in iso $'a\r\nb\\\r\nc\r\n' "$(cat <<'WANT'
ERROR:  literal newline found in data
HINT:  Use "\n" to represent newline.
CONTEXT:  COPY ptx_c1, line 2
 t | length 
---+--------
(0 rows)
WANT
)" 'CREATE TABLE ptx_c1 (t text)' 'COPY ptx_c1 FROM STDIN' 'SELECT t, length(t) FROM ptx_c1'
drop_ptx
check_in iso $'1\n' "$(cat <<'WANT'
ERROR:  missing data for column "b"
CONTEXT:  COPY ptx_c1, line 1: "1"
WANT
)" 'CREATE TABLE ptx_c1 (a int, b text)' 'COPY ptx_c1 FROM STDIN'
drop_ptx
check_in iso $'1\tx\t3\n' "$(cat <<'WANT'
ERROR:  extra data after last expected column
CONTEXT:  COPY ptx_c1, line 1: "1	x	3"
WANT
)" 'CREATE TABLE ptx_c1 (a int, b text)' 'COPY ptx_c1 FROM STDIN'
drop_ptx
check_in iso $'\n' "$(cat <<'WANT'
ERROR:  invalid input syntax for type integer: ""
CONTEXT:  COPY ptx_c1, line 1, column a: ""
WANT
)" 'CREATE TABLE ptx_c1 (a int, b text)' 'COPY ptx_c1 FROM STDIN'
drop_ptx
check_in iso $'zz\tx\n' "$(cat <<'WANT'
ERROR:  invalid input syntax for type integer: "zz"
CONTEXT:  COPY ptx_c1, line 1, column a: "zz"
WANT
)" 'CREATE TABLE ptx_c1 (a int, b text)' 'COPY ptx_c1 FROM STDIN'
drop_ptx
check_in iso $'1\txxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\t\n' "$(cat <<'WANT'
ERROR:  extra data after last expected column
CONTEXT:  COPY ptx_c1, line 1: "1	xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx..."
WANT
)" 'CREATE TABLE ptx_c1 (a int, b text)' 'COPY ptx_c1 FROM STDIN'
drop_ptx
check_in iso $'1,"x\n' "$(cat <<'WANT'
ERROR:  unterminated CSV quoted field
CONTEXT:  COPY ptx_c1, line 1: "1,"x
"
WANT
)" 'CREATE TABLE ptx_c1 (a int, b text)' 'COPY ptx_c1 FROM STDIN CSV'
drop_ptx
check_in iso $'1\t\\D\t\\D\n2\tx\t\\D\n3\t\\N\t7\n' "$(cat <<'WANT'
 id |  t   | n 
----+------+---
  1 | dflt | 1
  2 | x    | 2
  3 |      | 7
(3 rows)
WANT
)" 'CREATE TABLE ptx_c1 (id int, t text DEFAULT '\''dflt'\'', n serial)' 'COPY ptx_c1 FROM STDIN WITH (DEFAULT '\''\D'\'')' 'SELECT * FROM ptx_c1 ORDER BY id'
drop_ptx
check_in iso $'1,D\n2,"D"\n' "$(cat <<'WANT'
 id |  t   
----+------
  1 | dflt
  2 | D
(2 rows)
WANT
)" 'CREATE TABLE ptx_c1 (id int, t text DEFAULT '\''dflt'\'')' 'COPY ptx_c1 FROM STDIN WITH (FORMAT csv, DEFAULT '\''D'\'')' 'SELECT * FROM ptx_c1 ORDER BY id'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  COPY default representation cannot use newline or carriage return
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (DEFAULT E'\''\n'\'')'
drop_ptx
check_in iso $'1\t1\ta\nb\t2\tb\n3\t99999\tc\n4\t4\td\n' "$(cat <<'WANT'
NOTICE:  skipping row due to data type incompatibility at line 2 for column "n": "b"
NOTICE:  skipping row due to data type incompatibility at line 3 for column "k": "99999"
NOTICE:  2 rows were skipped due to data type incompatibility
 n | k | t 
---+---+---
 1 | 1 | a
 4 | 4 | d
(2 rows)
WANT
)" 'CREATE TABLE ptx_c1 (n int, k int2, t text)' 'COPY ptx_c1 FROM STDIN WITH (ON_ERROR ignore, LOG_VERBOSITY verbose)' 'SELECT * FROM ptx_c1 ORDER BY n'
drop_ptx
check_in iso $'1\t1\nb\t2\nc\t3\n' "$(cat <<'WANT'
ERROR:  skipped more than REJECT_LIMIT (1) rows due to data type incompatibility
CONTEXT:  COPY ptx_c1, line 3: "c	3"
WANT
)" 'CREATE TABLE ptx_c1 (n int, k int2)' 'COPY ptx_c1 FROM STDIN WITH (ON_ERROR ignore, REJECT_LIMIT 1)'
drop_ptx
check_in iso $'1\nx\n3\n' "$(cat <<'WANT'
 count 
-------
     2
(1 row)
WANT
)" 'CREATE TABLE ptx_c1 (n int)' 'COPY ptx_c1 FROM STDIN WITH (ON_ERROR ignore, LOG_VERBOSITY silent)' 'SELECT count(*) FROM ptx_c1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  COPY REJECT_LIMIT requires ON_ERROR to be set to IGNORE
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (REJECT_LIMIT 2)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  conflicting or redundant options
LINE 1: COPY ptx_c1 FROM STDIN WITH (ON_ERROR ignore, ON_ERROR stop)
                                                      ^
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (ON_ERROR ignore, ON_ERROR stop)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  COPY ON_ERROR "maybe" not recognized
LINE 1: COPY ptx_c1 FROM STDIN WITH (ON_ERROR maybe)
                                     ^
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (ON_ERROR maybe)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  COPY ON_ERROR cannot be used with COPY TO
LINE 1: COPY ptx_c1 TO STDOUT WITH (ON_ERROR ignore)
                                    ^
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 TO STDOUT WITH (ON_ERROR ignore)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  only ON_ERROR STOP is allowed in BINARY mode
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (FORMAT binary, ON_ERROR ignore)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  conflicting or redundant options
LINE 1: COPY ptx_c1 FROM STDIN WITH (delimiter ',', delimiter ',')
                                                    ^
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (delimiter '\'','\'', delimiter '\'','\'')'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  column "a" specified more than once
WANT
)" 'CREATE TABLE ptx_c1 (a int, b int)' 'COPY ptx_c1 (a, b, a) FROM STDIN'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  column "b" is a generated column
DETAIL:  Generated columns cannot be used in COPY.
WANT
)" 'CREATE TABLE ptx_c1 (a int, b int GENERATED ALWAYS AS (a + 1) STORED)' 'COPY ptx_c1 (a, b) FROM STDIN'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  cannot copy to view "ptx_v1"
HINT:  To enable copying to a view, provide an INSTEAD OF INSERT trigger.
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'CREATE VIEW ptx_v1 AS SELECT * FROM ptx_c1' 'COPY ptx_v1 FROM STDIN'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  cannot perform COPY FREEZE because the table was not created or truncated in the current subtransaction
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (FREEZE)'
drop_ptx
check_in iso $'5\n' "$(cat <<'WANT'
 a 
---
 5
(1 row)
WANT
)" 'BEGIN' 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (FREEZE)' 'SELECT * FROM ptx_c1' 'COMMIT'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  cannot use subquery in COPY FROM WHERE condition
LINE 1: COPY ptx_c1 FROM STDIN WHERE a > (SELECT 1)
                                         ^
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WHERE a > (SELECT 1)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  aggregate functions are not allowed in COPY FROM WHERE conditions
LINE 1: COPY ptx_c1 FROM STDIN WHERE count(*) > 1
                                     ^
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WHERE count(*) > 1'
drop_ptx
check_in iso $'"",\n' "$(cat <<'WANT'
 ?column? | ?column? 
----------+----------
 t        | t
(1 row)
WANT
)" 'CREATE TABLE ptx_c1 (a text, b text NOT NULL)' 'COPY ptx_c1 FROM STDIN WITH (FORMAT csv, FORCE_NOT_NULL *, FORCE_NULL *)' 'SELECT a IS NULL, b = '\'''\'' FROM ptx_c1'
drop_ptx
check iso 'COPY ptx_nosuch FROM STDIN' "$(cat <<'WANT'
ERROR:  relation "ptx_nosuch" does not exist
WANT
)"
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  COPY FORCE_NULL requires CSV mode
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (FORCE_NULL (a))'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  column "b" of relation "ptx_c1" does not exist
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (FORMAT csv, FORCE_NULL (b))'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  header requires a Boolean value or "match"
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (HEADER maybe)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  cannot use "match" with HEADER in COPY TO
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 TO STDOUT WITH (HEADER match)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  argument to option "encoding" must be a valid encoding name
LINE 1: COPY ptx_c1 FROM STDIN WITH (ENCODING 'nonsense')
                                     ^
WANT
)" 'CREATE TABLE ptx_c1 (a int)' 'COPY ptx_c1 FROM STDIN WITH (ENCODING '\''nonsense'\'')'
drop_ptx
check iso 'CREATE TABLE ptx_e1 (a int CHECK (a > (SELECT 1)))' "$(cat <<'WANT'
ERROR:  cannot use subquery in check constraint
LINE 1: CREATE TABLE ptx_e1 (a int CHECK (a > (SELECT 1)))
                                              ^
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_e1 (a int DEFAULT generate_series(1, 2))' "$(cat <<'WANT'
ERROR:  set-returning functions are not allowed in DEFAULT expressions
LINE 1: CREATE TABLE ptx_e1 (a int DEFAULT generate_series(1, 2))
                                           ^
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_e1 (a int, b int DEFAULT a)' "$(cat <<'WANT'
ERROR:  cannot use column reference in DEFAULT expression
LINE 1: CREATE TABLE ptx_e1 (a int, b int DEFAULT a)
                                                  ^
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_e1 (a int DEFAULT count(*))' "$(cat <<'WANT'
ERROR:  aggregate functions are not allowed in DEFAULT expressions
LINE 1: CREATE TABLE ptx_e1 (a int DEFAULT count(*))
                                           ^
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_e1 (a int); CREATE INDEX ON ptx_e1 ((a + random()::int))' "$(cat <<'WANT'
ERROR:  functions in index expression must be marked IMMUTABLE
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_e1 (a int); CREATE INDEX ON ptx_e1 (a) WHERE a > (SELECT 1)' "$(cat <<'WANT'
ERROR:  cannot use subquery in index predicate
LINE 1: ..._e1 (a int); CREATE INDEX ON ptx_e1 (a) WHERE a > (SELECT 1)
                                                             ^
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_e1 (a int, g float8 GENERATED ALWAYS AS (a + random()) STORED)' "$(cat <<'WANT'
ERROR:  generation expression is not immutable
WANT
)"
drop_ptx
check iso 'CREATE TABLE ptx_e1 (a int, b int UNIQUE, UNIQUE (b)); SELECT count(*) FROM pg_index WHERE indrelid = '\''ptx_e1'\''::regclass; INSERT INTO ptx_e1 VALUES (1, 1), (2, 1)' "$(cat <<'WANT'
 count 
-------
     1
(1 row)

ERROR:  duplicate key value violates unique constraint "ptx_e1_b_key"
DETAIL:  Key (b)=(1) already exists.
WANT
)"
drop_ptx

# A violated constraint's failing row, deferrable UNIQUE, SET CONSTRAINTS, expression indexes, tid and ctid, named
# not-null constraints, transaction warnings, set_config, SQL PREPARE/EXECUTE, ON CONFLICT arbiters, SET's forms,
# inet and cidr, to_regtype and its kin.
check_in iso $'' "$(cat <<'WANT'
ERROR:  null value in column "b" of relation "ptx_k1" violates not-null constraint
DETAIL:  Failing row contains (1, null, z).
WANT
)" 'CREATE TABLE ptx_k1 (a int, b text NOT NULL, c text)' 'INSERT INTO ptx_k1 VALUES (1, NULL, '\''z'\'')'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  new row for relation "ptx_k1" violates check constraint "ptx_k1_b_check"
DETAIL:  Failing row contains (1, -1, xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx...).
ERROR:  null value in column "a" of relation "ptx_k1" violates not-null constraint
DETAIL:  Failing row contains (null, 2, null).
WANT
)" 'CREATE TABLE ptx_k1 (a int PRIMARY KEY, b int CHECK (b > 0), c text)' 'INSERT INTO ptx_k1 VALUES (1, -1, '\''xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'\'')' 'INSERT INTO ptx_k1 (b) VALUES (2)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  new row for relation "ptx_k1" violates check constraint "ptx_k1_b_check"
DETAIL:  Failing row contains (1, 0).
WANT
)" 'CREATE TABLE ptx_k1 (a int, d int, b int CHECK (b > 0))' 'ALTER TABLE ptx_k1 DROP COLUMN d' 'INSERT INTO ptx_k1 VALUES (1, 0)' 'UPDATE ptx_k1 SET b = 0'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  null value in column "b" of relation "ptx_k1" violates not-null constraint
DETAIL:  Failing row contains (1, null).
WANT
)" 'CREATE TABLE ptx_k1 (a int, b int NOT NULL)' 'INSERT INTO ptx_k1 VALUES (1, 1)' 'UPDATE ptx_k1 SET b = NULL'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
 i | t 
---+---
 1 | a
 2 | b
 3 | c
(3 rows)

ERROR:  duplicate key value violates unique constraint "ptx_k1_i_key"
DETAIL:  Key (i)=(2) already exists.
WANT
)" 'CREATE TABLE ptx_k1 (i int UNIQUE DEFERRABLE, t text)' 'INSERT INTO ptx_k1 VALUES (0, '\''a'\''), (1, '\''b'\''), (2, '\''c'\'')' 'UPDATE ptx_k1 SET i = i + 1' 'SELECT * FROM ptx_k1 ORDER BY i' 'UPDATE ptx_k1 SET i = 2 WHERE i = 1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
 i | t 
---+---
 1 | c
 2 | b
 3 | a
(3 rows)
WANT
)" 'CREATE TABLE ptx_k1 (i int UNIQUE DEFERRABLE INITIALLY DEFERRED, t text)' 'INSERT INTO ptx_k1 VALUES (1, '\''a'\''), (2, '\''b'\'')' 'BEGIN' 'INSERT INTO ptx_k1 VALUES (1, '\''c'\'')' 'UPDATE ptx_k1 SET i = 3 WHERE t = '\''a'\''' 'COMMIT' 'SELECT * FROM ptx_k1 ORDER BY i'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  duplicate key value violates unique constraint "ptx_k1_i_key"
DETAIL:  Key (i)=(1) already exists.
 count 
-------
     1
(1 row)
WANT
)" 'CREATE TABLE ptx_k1 (i int UNIQUE DEFERRABLE INITIALLY DEFERRED)' 'INSERT INTO ptx_k1 VALUES (1)' 'BEGIN' 'INSERT INTO ptx_k1 VALUES (1)' 'COMMIT' 'SELECT count(*) FROM ptx_k1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  duplicate key value violates unique constraint "ptx_k1_i_key"
DETAIL:  Key (i)=(1) already exists.
WANT
)" 'CREATE TABLE ptx_k1 (i int UNIQUE DEFERRABLE INITIALLY DEFERRED)' 'INSERT INTO ptx_k1 VALUES (1)' 'BEGIN' 'SET CONSTRAINTS ALL IMMEDIATE' 'INSERT INTO ptx_k1 VALUES (1)' 'COMMIT'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  duplicate key value violates unique constraint "ptx_k1_i_key"
DETAIL:  Key (i)=(1) already exists.
WANT
)" 'CREATE TABLE ptx_k1 (i int UNIQUE DEFERRABLE)' 'INSERT INTO ptx_k1 VALUES (1)' 'BEGIN' 'SET CONSTRAINTS ptx_k1_i_key DEFERRED' 'INSERT INTO ptx_k1 VALUES (1)' 'SET CONSTRAINTS ptx_k1_i_key IMMEDIATE' 'COMMIT'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
WARNING:  SET CONSTRAINTS can only be used in transaction blocks
ERROR:  constraint "ptx_k1_i_key" is not deferrable
ERROR:  constraint "ptx_nosuch" does not exist
ERROR:  syntax error at or near "ALL"
LINE 1: SET CONSTRAINTS public.ptx_nosuch, ALL DEFERRED
                                           ^
WANT
)" 'CREATE TABLE ptx_k1 (i int UNIQUE)' 'SET CONSTRAINTS ALL DEFERRED' 'BEGIN' 'SET CONSTRAINTS ptx_k1_i_key DEFERRED' 'ROLLBACK' 'BEGIN' 'SET CONSTRAINTS ptx_nosuch IMMEDIATE' 'ROLLBACK' 'BEGIN' 'SET CONSTRAINTS public.ptx_nosuch, ALL DEFERRED'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  insert or update on table "ptx_c1" violates foreign key constraint "ptx_c1_p_fkey"
DETAIL:  Key (p)=(8) is not present in table "ptx_p1".
ERROR:  insert or update on table "ptx_c1" violates foreign key constraint "ptx_c1_p_fkey"
DETAIL:  Key (p)=(9) is not present in table "ptx_p1".
 p 
---
 7
(1 row)
WANT
)" 'CREATE TABLE ptx_p1 (id int PRIMARY KEY)' 'CREATE TABLE ptx_c1 (p int REFERENCES ptx_p1 DEFERRABLE)' 'BEGIN' 'SET CONSTRAINTS ptx_c1_p_fkey DEFERRED' 'INSERT INTO ptx_c1 VALUES (7)' 'INSERT INTO ptx_p1 VALUES (7)' 'COMMIT' 'BEGIN' 'INSERT INTO ptx_c1 VALUES (8)' 'ROLLBACK' 'BEGIN' 'SET CONSTRAINTS ALL DEFERRED' 'INSERT INTO ptx_c1 VALUES (9)' 'SET CONSTRAINTS ALL IMMEDIATE' 'COMMIT' 'SELECT * FROM ptx_c1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  duplicate key value violates unique constraint "ptx_x1_email"
DETAIL:  Key (lower(email))=(a@x.org) already exists.
ERROR:  duplicate key value violates unique constraint "ptx_x1_email"
DETAIL:  Key (lower(email))=(b@x.org) already exists.
 id |  email  
----+---------
  1 | c@x.org
  3 | A@x.org
  4 | B@x.org
(3 rows)
WANT
)" 'CREATE TABLE ptx_x1 (id int PRIMARY KEY, email text)' 'CREATE UNIQUE INDEX ptx_x1_email ON ptx_x1 (lower(email))' 'INSERT INTO ptx_x1 VALUES (1, '\''A@x.org'\''), (2, '\''b@x.org'\'')' 'INSERT INTO ptx_x1 VALUES (3, '\''a@X.org'\'')' 'UPDATE ptx_x1 SET email = '\''B@X.ORG'\'' WHERE id = 1' 'UPDATE ptx_x1 SET email = '\''c@x.org'\'' WHERE id = 1' 'INSERT INTO ptx_x1 VALUES (3, '\''A@x.org'\'') ON CONFLICT (id) DO NOTHING' 'DELETE FROM ptx_x1 WHERE id = 2' 'INSERT INTO ptx_x1 VALUES (4, '\''B@x.org'\'')' 'SELECT * FROM ptx_x1 ORDER BY id'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  could not create unique index "ptx_x1_expr_idx"
DETAIL:  Key ((a + b))=(3) is duplicated.
ERROR:  duplicate key value violates unique constraint "ptx_x1_pa"
DETAIL:  Key (a)=(1) already exists.
 count 
-------
     4
(1 row)
WANT
)" 'CREATE TABLE ptx_x1 (a int, b int)' 'INSERT INTO ptx_x1 VALUES (1, 2), (2, 1), (3, 3)' 'CREATE UNIQUE INDEX ON ptx_x1 ((a + b))' 'CREATE UNIQUE INDEX ptx_x1_pa ON ptx_x1 (a) WHERE b > 1' 'INSERT INTO ptx_x1 VALUES (1, 0)' 'INSERT INTO ptx_x1 VALUES (1, 5)' 'SELECT count(*) FROM ptx_x1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  could not create unique index "ptx_x1_s"
DETAIL:  Key ((a * b))=(2) is duplicated.
WANT
)" 'CREATE TABLE ptx_x1 (a int, b int)' 'INSERT INTO ptx_x1 VALUES (1, 2), (2, 1)' 'CREATE UNIQUE INDEX ptx_x1_s ON ptx_x1 ((a * b))'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  duplicate key value violates unique constraint "ptx_x1_upper_idx"
DETAIL:  Key (upper(a))=(Q) already exists.
WANT
)" 'CREATE TABLE ptx_x1 (a text)' 'CREATE UNIQUE INDEX ON ptx_x1 (upper(a)) WHERE a <> '\'''\''' 'INSERT INTO ptx_x1 VALUES ('\'''\''), ('\'''\''), ('\''q'\'')' 'INSERT INTO ptx_x1 VALUES ('\''Q'\'')'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
  tid  |        tid         |      tid       
-------+--------------------+----------------
 (0,1) | (4294967295,65535) | (4294967295,0)
(1 row)

ERROR:  invalid input syntax for type tid: "( 1 , 2)"
LINE 1: SELECT '( 1 , 2)'::tid
               ^
ERROR:  invalid input syntax for type tid: "(1,65536)"
LINE 1: SELECT '(1,65536)'::tid
               ^
ERROR:  invalid input syntax for type tid: "1,2"
LINE 1: SELECT '1,2'::tid
               ^
 ?column? | ?column? | pg_typeof 
----------+----------+-----------
 t        | t        | tid
(1 row)
WANT
)" 'SELECT '\''(0,1)'\''::tid, '\''(4294967295,65535)'\''::tid, '\''(-1,0)'\''::tid' 'SELECT '\''( 1 , 2)'\''::tid' 'SELECT '\''(1,65536)'\''::tid' 'SELECT '\''1,2'\''::tid' 'SELECT '\''(0,1)'\''::tid < '\''(1,0)'\''::tid, '\''(0,2)'\''::tid = '\''(0,2)'\''::tid, pg_typeof('\''(0,2)'\''::tid)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
 ctid  | a 
-------+---
 (0,1) | 1
 (0,2) | 2
 (0,3) | 3
(3 rows)

 a 
---
 2
(1 row)

 a | b 
---+---
 2 | y
 3 | z
(2 rows)

 ?column? | count 
----------+-------
 t        |     2
(1 row)

 ?column? 
----------
 t
(1 row)

ERROR:  column reference "ctid" is ambiguous
LINE 1: SELECT ctid FROM ptx_t1 t, ptx_t1 u
               ^
WANT
)" 'CREATE TABLE ptx_t1 (a int, b text)' 'INSERT INTO ptx_t1 VALUES (1, '\''x'\''), (2, '\''y'\''), (3, '\''z'\'')' 'SELECT ctid, a FROM ptx_t1 ORDER BY a' 'SELECT a FROM ptx_t1 WHERE ctid = '\''(0,2)'\''' 'DELETE FROM ptx_t1 WHERE ctid = '\''(0,1)'\''' 'SELECT a, b FROM ptx_t1 WHERE ctid > '\''(0,1)'\'' ORDER BY 1' 'SELECT tableoid = '\''ptx_t1'\''::regclass, count(*) FROM ptx_t1 GROUP BY 1' 'SELECT t.ctid IS NOT NULL FROM ptx_t1 t, ptx_t1 u WHERE t.a = u.a ORDER BY 1 LIMIT 1' 'SELECT ctid FROM ptx_t1 t, ptx_t1 u'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
      conname      | contype | conkey | convalidated | connoinherit | pg_get_constraintdef 
-------------------+---------+--------+--------------+--------------+----------------------
 ptx_cc            | n       | {3}    | t            | f            | NOT NULL c
 ptx_n1_a_not_null | n       | {1}    | t            | f            | NOT NULL a
 ptx_n1_b_not_null | n       | {2}    | t            | f            | NOT NULL b
 ptx_n1_d_not_null | n       | {4}    | t            | f            | NOT NULL d
 ptx_n1_e_not_null | n       | {5}    | t            | f            | NOT NULL e
 ptx_n1_pkey       | p       | {1}    | t            | t            | PRIMARY KEY (a)
(6 rows)

      conname      | contype | conkey 
-------------------+---------+--------
 ptx_n1_a_not_null | n       | {1}
 ptx_n1_d_not_null | n       | {4}
 ptx_n1_e_not_null | n       | {5}
 ptx_n1_f_not_null | n       | {6}
 ptx_n1_pkey       | p       | {1}
(5 rows)

ERROR:  column "a" is in a primary key
ERROR:  null value in column "f" of relation "ptx_n1" violates not-null constraint
DETAIL:  Failing row contains (1, null, null, 1, 1, null).
 attname | attnotnull 
---------+------------
 a       | t
 b       | f
 c       | f
 d       | t
 e       | t
 f       | t
(6 rows)
WANT
)" 'CREATE TABLE ptx_n1 (a int PRIMARY KEY, b int NOT NULL, c int CONSTRAINT ptx_cc NOT NULL, d serial, e int GENERATED ALWAYS AS IDENTITY, f int)' 'SELECT conname, contype, conkey, convalidated, connoinherit, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = '\''ptx_n1'\''::regclass ORDER BY conname' 'ALTER TABLE ptx_n1 ALTER COLUMN f SET NOT NULL' 'ALTER TABLE ptx_n1 ALTER COLUMN b DROP NOT NULL' 'ALTER TABLE ptx_n1 DROP CONSTRAINT ptx_cc' 'SELECT conname, contype, conkey FROM pg_constraint WHERE conrelid = '\''ptx_n1'\''::regclass ORDER BY conname' 'ALTER TABLE ptx_n1 DROP CONSTRAINT ptx_n1_a_not_null' 'INSERT INTO ptx_n1 (a, c) VALUES (1, NULL)' 'SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = '\''ptx_n1'\''::regclass AND attnum > 0 ORDER BY attnum'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  conflicting not-null constraint names "x" and "y"
 conname 
---------
 x
(1 row)
WANT
)" 'CREATE TABLE ptx_n2 (a int CONSTRAINT x NOT NULL, CONSTRAINT y NOT NULL a)' 'CREATE TABLE ptx_n2 (a int CONSTRAINT x NOT NULL, CONSTRAINT x NOT NULL a)' 'SELECT conname FROM pg_constraint WHERE conrelid = '\''ptx_n2'\''::regclass'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  null value in column "a" of relation "ptx_n3" violates not-null constraint
DETAIL:  Failing row contains (null, 2).
 conname | convalidated 
---------+--------------
 ptx_n3a | f
(1 row)

ERROR:  column "a" of relation "ptx_n3" contains null values
 conname | convalidated 
---------+--------------
 ptx_n3a | t
(1 row)

ERROR:  cannot create not-null constraint "ptx_n3a2" on column "a" of table "ptx_n3"
DETAIL:  A not-null constraint named "ptx_n3a" already exists for this column.
      conname      | pg_get_constraintdef 
-------------------+----------------------
 ptx_n3_b_not_null | NOT NULL bb
 ptx_n3a           | NOT NULL a
(2 rows)

  constraint_name  | constraint_type 
-------------------+-----------------
 ptx_n3_b_not_null | CHECK
 ptx_n3a           | CHECK
(2 rows)

      conname      
-------------------
 ptx_n3_b_not_null
 ptx_n3a
(2 rows)
WANT
)" 'CREATE TABLE ptx_n3 (a int, b int)' 'INSERT INTO ptx_n3 VALUES (NULL, 1)' 'ALTER TABLE ptx_n3 ADD CONSTRAINT ptx_n3a NOT NULL a NOT VALID' 'INSERT INTO ptx_n3 VALUES (NULL, 2)' 'SELECT conname, convalidated FROM pg_constraint WHERE conrelid = '\''ptx_n3'\''::regclass' 'ALTER TABLE ptx_n3 VALIDATE CONSTRAINT ptx_n3a' 'UPDATE ptx_n3 SET a = 0' 'ALTER TABLE ptx_n3 VALIDATE CONSTRAINT ptx_n3a' 'SELECT conname, convalidated FROM pg_constraint WHERE conrelid = '\''ptx_n3'\''::regclass' 'ALTER TABLE ptx_n3 ADD CONSTRAINT ptx_n3a2 NOT NULL a' 'ALTER TABLE ptx_n3 ADD NOT NULL b' 'ALTER TABLE ptx_n3 RENAME COLUMN b TO bb' 'SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = '\''ptx_n3'\''::regclass ORDER BY 1' 'SELECT constraint_name, constraint_type FROM information_schema.table_constraints WHERE table_name = '\''ptx_n3'\'' ORDER BY 1' 'CREATE TABLE ptx_n4 (LIKE ptx_n3)' 'SELECT conname FROM pg_constraint WHERE conrelid = '\''ptx_n4'\''::regclass ORDER BY 1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
WARNING:  there is no transaction in progress
WARNING:  there is no transaction in progress
WARNING:  there is already a transaction in progress
WARNING:  SET LOCAL can only be used in transaction blocks
WANT
)" 'COMMIT' 'ROLLBACK' 'BEGIN' 'BEGIN' 'COMMIT' 'SET LOCAL timezone = '\''UTC'\'''
drop_ptx
check_in iso $'' "$(cat <<'WANT'
 set_config 
------------
 UTC
(1 row)

 set_config  | current_setting 
-------------+-----------------
 German, DMY | German, DMY
(1 row)

 set_config | current_setting 
------------+-----------------
 v1         | v1
(1 row)

 set_config 
------------
 x
(1 row)

 search_path 
-------------
 x
(1 row)

   search_path   
-----------------
 "$user", public
(1 row)

ERROR:  SET requires parameter name
WANT
)" 'SELECT set_config('\''TimeZone'\'', '\''UTC'\'', false)' 'SELECT set_config('\''datestyle'\'', '\''german'\'', false), current_setting('\''datestyle'\'')' 'SELECT set_config('\''my.var'\'', '\''v1'\'', false), current_setting('\''my.var'\'')' 'BEGIN' 'SELECT set_config('\''search_path'\'', '\''x'\'', true)' 'SHOW search_path' 'COMMIT' 'SHOW search_path' 'SELECT set_config(NULL, '\''x'\'', false)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
 a | b 
---+---
 1 | x
(1 row)

 a  | b 
----+---
 -2 | 
(1 row)

 a  | b 
----+---
 -2 | 
  1 | x
(2 rows)

ERROR:  wrong number of parameters for prepared statement "ptx_q"
DETAIL:  Expected 1 parameters but got 2.
ERROR:  prepared statement "ptx_nosuch" does not exist
ERROR:  prepared statement "ptx_ins" already exists
ERROR:  prepared statement "ptx_ins" does not exist
 a  | b 
----+---
 -2 | 
  1 | z
(2 rows)
WANT
)" 'CREATE TABLE ptx_p1 (a int, b text)' 'PREPARE ptx_ins(int, text) AS INSERT INTO ptx_p1 VALUES ($1, $2) RETURNING *' 'EXECUTE ptx_ins(1, '\''x'\'')' 'EXECUTE ptx_ins(-2, NULL)' 'PREPARE ptx_q AS SELECT * FROM ptx_p1 WHERE a > $1 ORDER BY a' 'EXECUTE ptx_q(-5)' 'EXECUTE ptx_q(1, 2)' 'EXECUTE ptx_nosuch(1)' 'PREPARE ptx_ins AS SELECT 1' 'DEALLOCATE ptx_ins' 'EXECUTE ptx_ins(1, '\''y'\'')' 'PREPARE ptx_u AS UPDATE ptx_p1 SET b = $2 WHERE a = $1' 'EXECUTE ptx_u(1, '\''z'\'')' 'SELECT * FROM ptx_p1 ORDER BY a'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  there is no unique or exclusion constraint matching the ON CONFLICT specification
 key | fruit 
-----+-------
   0 | b
(1 row)

 key | fruit 
-----+-------
   0 | a
(1 row)

 key | fruit 
-----+-------
   0 | B!
(1 row)

 key | fruit 
-----+-------
   0 | B
(1 row)

                                               pg_get_indexdef                                               
-------------------------------------------------------------------------------------------------------------
 CREATE UNIQUE INDEX ptx_o1_ex ON public.ptx_o1 USING btree (key, lower(fruit) COLLATE "C" text_pattern_ops)
(1 row)

 key | fruit 
-----+-------
   0 | B
   0 | B!
   0 | a
(3 rows)
WANT
)" 'CREATE TABLE ptx_o1 (key int, fruit text)' 'CREATE UNIQUE INDEX ptx_o1_op ON ptx_o1 (key, fruit text_pattern_ops)' 'CREATE UNIQUE INDEX ptx_o1_co ON ptx_o1 (key, fruit COLLATE "C")' 'CREATE UNIQUE INDEX ptx_o1_ex ON ptx_o1 (key, lower(fruit) COLLATE "C" text_pattern_ops)' 'INSERT INTO ptx_o1 VALUES (0, '\''a'\'') ON CONFLICT (key) DO NOTHING' 'INSERT INTO ptx_o1 VALUES (0, '\''a'\'') ON CONFLICT (fruit, key) DO NOTHING' 'INSERT INTO ptx_o1 VALUES (0, '\''a'\'') ON CONFLICT (key, fruit COLLATE "C") DO UPDATE SET fruit = '\''b'\'' RETURNING *' 'INSERT INTO ptx_o1 VALUES (0, '\''a'\'') ON CONFLICT (key, fruit COLLATE "C") DO UPDATE SET fruit = '\''c'\'' RETURNING *' 'INSERT INTO ptx_o1 VALUES (0, '\''B'\'') ON CONFLICT (key, lower(fruit) text_pattern_ops) DO UPDATE SET fruit = excluded.fruit || '\''!'\'' RETURNING *' 'INSERT INTO ptx_o1 VALUES (0, '\''B'\'') ON CONFLICT DO NOTHING RETURNING *' 'SELECT pg_get_indexdef('\''ptx_o1_ex'\''::regclass)' 'SELECT * FROM ptx_o1 ORDER BY fruit'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  there is no unique or exclusion constraint matching the ON CONFLICT specification
 key | fruit  
-----+--------
   1 | xberry
(1 row)

 key | fruit  
-----+--------
   1 | xberry
(1 row)

ERROR:  there is no unique or exclusion constraint matching the ON CONFLICT specification
ERROR:  column "ptx_o2" of relation "ptx_o2" does not exist
LINE 1: ...S (1, 'z') ON CONFLICT (key, fruit) DO UPDATE SET ptx_o2.fru...
                                                             ^
HINT:  SET target columns cannot be qualified with the relation name.
ERROR:  ON CONFLICT does not support deferrable unique constraints/exclusion constraints as arbiters
ERROR:  ON CONFLICT does not support deferrable unique constraints/exclusion constraints as arbiters
WANT
)" 'CREATE TABLE ptx_o2 (key int, fruit text)' 'CREATE UNIQUE INDEX ptx_o2_p ON ptx_o2 (key) WHERE fruit LIKE '\''%berry'\''' 'INSERT INTO ptx_o2 VALUES (1, '\''x'\'') ON CONFLICT (key) DO NOTHING' 'INSERT INTO ptx_o2 VALUES (1, '\''xberry'\'') ON CONFLICT (key) WHERE fruit LIKE '\''%berry'\'' DO UPDATE SET fruit = '\''y'\'' RETURNING *' 'INSERT INTO ptx_o2 VALUES (1, '\''xberry'\'') ON CONFLICT (key) WHERE fruit LIKE '\''%berry'\'' AND fruit = '\''q'\'' DO UPDATE SET fruit = excluded.fruit RETURNING *' 'INSERT INTO ptx_o2 VALUES (1, '\''xberry'\'') ON CONFLICT (key) WHERE fruit LIKE '\''%berry'\'' OR fruit = '\''q'\'' DO NOTHING' 'INSERT INTO ptx_o2 VALUES (1, '\''z'\'') ON CONFLICT (key, fruit) DO UPDATE SET ptx_o2.fruit = '\''m'\''' 'CREATE TABLE ptx_o3 (a int UNIQUE DEFERRABLE)' 'INSERT INTO ptx_o3 VALUES (1) ON CONFLICT (a) DO NOTHING' 'INSERT INTO ptx_o3 VALUES (1) ON CONFLICT DO NOTHING'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
 key | fruit | n 
-----+-------+---
   1 | b     | 3
   2 | c     | 3
(2 rows)

ERROR:  invalid reference to FROM-clause entry for table "excluded"
LINE 1: ...y) DO UPDATE SET fruit = excluded.fruit RETURNING excluded.f...
                                                             ^
DETAIL:  There is an entry for table "excluded", but it cannot be referenced from this part of the query.
ERROR:  invalid reference to FROM-clause entry for table "ptx_o4"
LINE 1: ... (1, 'b') ON CONFLICT (key) DO UPDATE SET fruit = ptx_o4.fru...
                                                             ^
HINT:  Perhaps you meant to reference the table alias "t".
 key | fruit | n 
-----+-------+---
   1 | bq    | 3
(1 row)

ERROR:  column excluded.ctid does not exist
LINE 1: ...ALUES (1) ON CONFLICT (key) DO UPDATE SET fruit = excluded.c...
                                                             ^
ERROR:  ON CONFLICT DO UPDATE command cannot affect row a second time
HINT:  Ensure that no rows proposed for insertion within the same command have duplicate constrained values.
ERROR:  invalid reference to FROM-clause entry for table "ptx_o4"
LINE 1: SELECT u.fruit FROM ptx_o4 u WHERE ptx_o4.key = 1
                                           ^
HINT:  Perhaps you meant to reference the table alias "u".
 key | fruit | n 
-----+-------+---
   1 | bq    | 3
   2 | c     | 3
(2 rows)
WANT
)" 'CREATE TABLE ptx_o4 (key int PRIMARY KEY, fruit text, n int)' 'INSERT INTO ptx_o4 VALUES (1, '\''a'\'', 1)' 'INSERT INTO ptx_o4 VALUES (1, '\''b'\'', 2), (2, '\''c'\'', 3) ON CONFLICT (key) DO UPDATE SET (fruit, n) = (excluded.fruit, ptx_o4.n + excluded.n) RETURNING *' 'INSERT INTO ptx_o4 VALUES (1, '\''b'\'') ON CONFLICT (key) DO UPDATE SET fruit = excluded.fruit RETURNING excluded.fruit' 'INSERT INTO ptx_o4 AS t VALUES (1, '\''b'\'') ON CONFLICT (key) DO UPDATE SET fruit = ptx_o4.fruit' 'INSERT INTO ptx_o4 AS t VALUES (1, '\''q'\'') ON CONFLICT (key) DO UPDATE SET fruit = t.fruit || excluded.fruit WHERE t.n > 0 RETURNING *' 'INSERT INTO ptx_o4 VALUES (1) ON CONFLICT (key) DO UPDATE SET fruit = excluded.ctid::text' 'INSERT INTO ptx_o4 VALUES (3, '\''x'\''), (3, '\''y'\'') ON CONFLICT (key) DO UPDATE SET n = 0' 'SELECT u.fruit FROM ptx_o4 u WHERE ptx_o4.key = 1' 'SELECT * FROM ptx_o4 ORDER BY key'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  table reference "excluded" is ambiguous
LINE 1: ...S (1, '2') ON CONFLICT (key) DO UPDATE SET data = excluded.d...
                                                             ^
 key | data 
-----+------
   1 | 2
(1 row)

 key | data 
-----+------
   1 | 23
(1 row)
WANT
)" 'CREATE TABLE excluded (key int PRIMARY KEY, data text)' 'INSERT INTO excluded VALUES (1, '\''1'\'')' 'INSERT INTO excluded VALUES (1, '\''2'\'') ON CONFLICT (key) DO UPDATE SET data = excluded.data RETURNING *' 'INSERT INTO excluded AS target VALUES (1, '\''2'\'') ON CONFLICT (key) DO UPDATE SET data = excluded.data RETURNING *' 'INSERT INTO excluded AS target VALUES (1, '\''3'\'') ON CONFLICT (key) DO UPDATE SET data = target.data || excluded.data RETURNING *' 'DROP TABLE excluded'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  cannot insert a non-DEFAULT value into column "k"
DETAIL:  Column "k" is an identity column defined as GENERATED ALWAYS.
HINT:  Use OVERRIDING SYSTEM VALUE to override.
ERROR:  column "k" can only be updated to DEFAULT
DETAIL:  Column "k" is an identity column defined as GENERATED ALWAYS.
 k 
---
 2
(1 row)

ERROR:  cannot subscript type integer because it does not support subscripting
LINE 1: UPDATE ptx_g1 SET a[1] = 3
                          ^
ERROR:  cannot assign to field "x" of column "a" because its type integer is not a composite type
LINE 1: UPDATE ptx_g1 SET a.x = 3
                          ^
ERROR:  column "ptx_g1" of relation "ptx_g1" does not exist
LINE 1: UPDATE ptx_g1 SET ptx_g1.a = 3
                          ^
HINT:  SET target columns cannot be qualified with the relation name.
ERROR:  multiple assignments to same column "a"
ERROR:  column "a" is of type integer but expression is of type text
LINE 1: UPDATE ptx_g1 SET a = 'x'::text
                              ^
HINT:  You will need to rewrite or cast the expression.
ERROR:  column "a" is of type integer but expression is of type timestamp with time zone
LINE 1: INSERT INTO ptx_g1 (a) VALUES (now())
                                       ^
HINT:  You will need to rewrite or cast the expression.
 a 
---
 7
(1 row)
WANT
)" 'CREATE TABLE ptx_g1 (k int GENERATED ALWAYS AS IDENTITY, a int)' 'INSERT INTO ptx_g1 (a) VALUES (1)' 'INSERT INTO ptx_g1 (k, a) VALUES (5, 1)' 'UPDATE ptx_g1 SET k = 3' 'UPDATE ptx_g1 SET k = DEFAULT RETURNING k' 'UPDATE ptx_g1 SET a[1] = 3' 'UPDATE ptx_g1 SET a.x = 3' 'UPDATE ptx_g1 SET ptx_g1.a = 3' 'UPDATE ptx_g1 SET a = 1, a = 2' 'UPDATE ptx_g1 SET a = '\''x'\''::text' 'INSERT INTO ptx_g1 (a) VALUES (now())' 'UPDATE ptx_g1 SET (a) = ROW(7) RETURNING a'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
         a          
--------------------
 [3:3]={7}
 [3:3]={7}
 {1,2,7}
 [0:3]={1,2,NULL,7}
(4 rows)

            a             
--------------------------
 [-1:3]={0,NULL,9,NULL,7}
 [-1:3]={0,NULL,9,NULL,7}
 [-1:3]={0,NULL,9,2,7}
 [-1:3]={0,1,9,NULL,7}
(4 rows)

            a            
-------------------------
 [-1:4]={0,NULL,9,5,6,7}
 [-1:4]={0,NULL,9,5,6,7}
 [-1:4]={0,NULL,9,5,6,7}
 [-1:4]={0,1,9,5,6,7}
(4 rows)

ERROR:  source array too small
ERROR:  array subscript in assignment must not be null
              a              
-----------------------------
 [-1:4]={0,NULL,11,NULL,1,1}
 [-1:4]={0,NULL,11,NULL,1,1}
 [-1:4]={0,NULL,11,NULL,1,1}
 [-1:4]={0,1,11,NULL,1,1}
(4 rows)

              a              
-----------------------------
 [-1:4]={0,NULL,11,NULL,1,1}
(1 row)

ERROR:  array slice subscript must provide both boundaries
DETAIL:  When assigning to a slice of an empty array value, slice boundaries must be fully specified.
ERROR:  value too long for type character varying(2)
     v      
------------
 [2:2]={ab}
(1 row)
WANT
)" 'CREATE TABLE ptx_h1 (id int, a int[], v varchar(2)[])' 'INSERT INTO ptx_h1 VALUES (1, NULL), (2, '\''{}'\''), (3, '\''{1,2}'\''), (4, '\''[0:1]={1,2}'\'')' 'UPDATE ptx_h1 SET a[3] = 7' 'SELECT a FROM ptx_h1 ORDER BY id' 'UPDATE ptx_h1 SET a[-1] = 0, a[1] = 9' 'SELECT a FROM ptx_h1 ORDER BY id' 'UPDATE ptx_h1 SET a[2:4] = '\''{5,6,7}'\''' 'SELECT a FROM ptx_h1 ORDER BY id' 'UPDATE ptx_h1 SET a[2:4] = '\''{5}'\''' 'UPDATE ptx_h1 SET a[NULL] = 1' 'UPDATE ptx_h1 SET a[1:] = '\''{1,1,1,1,1,1,1,1}'\''' 'UPDATE ptx_h1 SET (a[1], a[2]) = (11, NULL) RETURNING a' 'UPDATE ptx_h1 SET a[2:3] = NULL WHERE id = 1 RETURNING a' 'UPDATE ptx_h1 SET a = NULL WHERE id = 1' 'UPDATE ptx_h1 SET a[:2] = '\''{1}'\'' WHERE id = 1' 'UPDATE ptx_h1 SET v[1] = '\''abc'\'' WHERE id = 1' 'UPDATE ptx_h1 SET v[2] = '\''ab'\'' WHERE id = 1 RETURNING v' 'UPDATE ptx_h1 SET a[2:1] = '\''{1}'\'' WHERE id = 1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  number of columns does not match number of values
LINE 1: UPDATE ptx_m1 SET (x, y) = (SELECT 2)
                                   ^
ERROR:  number of columns does not match number of values
LINE 1: UPDATE ptx_m1 SET (x, y) = (SELECT 2, 'b', 3)
                                   ^
ERROR:  source for a multiple-column UPDATE item must be a sub-SELECT or ROW() expression
LINE 1: UPDATE ptx_m1 SET (x, y) = (2)
                                    ^
ERROR:  number of columns does not match number of values
LINE 1: UPDATE ptx_m1 SET (x, y) = (2, 'b', 3)
                                   ^
 x | y 
---+---
 2 | b
(1 row)

 x | y 
---+---
 3 | c
(1 row)

 x | y 
---+---
   | 
(1 row)

 x | y 
---+---
 5 | e
(1 row)

 x | y 
---+---
 5 | z
(1 row)

ERROR:  multiple assignments to same column "x"
WANT
)" 'CREATE TABLE ptx_m1 (x int, y text)' 'INSERT INTO ptx_m1 VALUES (1, '\''a'\'')' 'UPDATE ptx_m1 SET (x, y) = (SELECT 2)' 'UPDATE ptx_m1 SET (x, y) = (SELECT 2, '\''b'\'', 3)' 'UPDATE ptx_m1 SET (x, y) = (2)' 'UPDATE ptx_m1 SET (x, y) = (2, '\''b'\'', 3)' 'UPDATE ptx_m1 SET (x, y) = ROW(2, '\''b'\'') RETURNING *' 'UPDATE ptx_m1 SET (y, x) = (SELECT '\''c'\'', x + 1 FROM ptx_m1 u WHERE u.x = ptx_m1.x) RETURNING *' 'UPDATE ptx_m1 SET (x, y) = (SELECT 3, '\''c'\'' FROM ptx_m1 WHERE false) RETURNING *' 'UPDATE ptx_m1 SET (x, y) = (SELECT 5, '\''e'\'' ORDER BY 1) RETURNING *' 'UPDATE ptx_m1 SET (y) = (SELECT '\''z'\'') RETURNING *' 'UPDATE ptx_m1 SET (x, x) = (1, 2)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
    cidr    |    cidr     |     cidr     |      cidr      |    inet    |      inet      |     cidr      |    inet     
------------+-------------+--------------+----------------+------------+----------------+---------------+-------------
 10.0.0.0/8 | 10.1.0.0/16 | 128.0.0.0/16 | 192.168.0.0/24 | 10.1.2.3/8 | ::ffff:1.2.3.4 | 2001:db8::/32 | 2001:db8::1
(1 row)

ERROR:  invalid input syntax for type inet: "10.1"
LINE 1: SELECT '10.1'::inet
               ^
ERROR:  invalid cidr value: "10.1.2.3/8"
LINE 1: SELECT '10.1.2.3/8'::cidr
               ^
DETAIL:  Value has bits set to right of mask.
ERROR:  invalid input syntax for type inet: "1.2.3.4/33"
LINE 1: SELECT '1.2.3.4/33'::inet
               ^
    text    |  host   | abbrev  | abbrev  |  network   |    netmask    |  hostmask  |   broadcast   | masklen | family | set_masklen | set_masklen 
------------+---------+---------+---------+------------+---------------+------------+---------------+---------+--------+-------------+-------------
 1.2.3.4/32 | 1.2.3.4 | 10.1/16 | 1.2.3.4 | 1.2.3.0/24 | 255.255.240.0 | 0.0.15.255 | 1.2.15.255/20 |      64 |      6 | 1.2.3.4/16  | 1.2.0.0/16
(1 row)

 ?column? | ?column?  | ?column? | ?column? | ?column? | ?column? | ?column? 
----------+-----------+----------+----------+----------+----------+----------
 1.2.4.48 | 1.2.2.255 |        4 | t        | t        | t        | t
(1 row)

    ?column?     | ?column? | ?column?  | inet_same_family | inet_merge  
-----------------+----------+-----------+------------------+-------------
 254.253.252.251 | 1.0.0.0  | 1.2.3.255 | f                | 10.0.0.0/14
(1 row)

ERROR:  result is out of range
ERROR:  invalid mask length: 40
WANT
)" 'SELECT '\''10'\''::cidr, '\''10.1'\''::cidr, '\''128'\''::cidr, '\''192.168'\''::cidr, '\''10.1.2.3/8'\''::inet, '\''::ffff:1.2.3.4'\''::inet, '\''2001:db8::/32'\''::cidr, '\''2001:0db8:0:0:0:0:0:1'\''::inet' 'SELECT '\''10.1'\''::inet' 'SELECT '\''10.1.2.3/8'\''::cidr' 'SELECT '\''1.2.3.4/33'\''::inet' 'SELECT '\''1.2.3.4'\''::inet::text, host('\''1.2.3.4/24'\''::inet), abbrev('\''10.1.0.0/16'\''::cidr), abbrev('\''1.2.3.4/32'\''::inet), network('\''1.2.3.4/24'\''), netmask('\''1.2.3.4/20'\''), hostmask('\''1.2.3.4/20'\''), broadcast('\''1.2.3.4/20'\''), masklen('\''::1/64'\''), family('\''::1'\''), set_masklen('\''1.2.3.4/24'\''::inet, 16), set_masklen('\''1.2.0.0/24'\''::cidr, 16)' 'SELECT '\''1.2.3.4'\''::inet + 300, '\''1.2.3.4'\''::inet - 5, '\''1.2.3.4'\''::inet - '\''1.2.3.0'\''::inet, '\''10.0.0.0/8'\''::inet >> '\''10.1.0.0/16'\'', '\''10.0.0.0/8'\''::inet >>= '\''10.0.0.0/8'\'', '\''10.1.0.0/16'\''::inet << '\''10.0.0.0/8'\'', '\''10.0.0.0/8'\''::inet && '\''10.1.0.0/16'\''' 'SELECT ~'\''1.2.3.4'\''::inet, '\''1.2.3.4'\''::inet & '\''255.0.0.0'\'', '\''1.2.3.4'\''::inet | '\''0.0.0.255'\'', inet_same_family('\''1.2.3.4'\'', '\''::1'\''), inet_merge('\''10.1.0.0/16'\'', '\''10.2.0.0/16'\'')' 'SELECT '\''255.255.255.255'\''::inet + 1' 'SELECT '\''1.2.3.4/24'\''::inet::cidr, '\''10.0.0.0/8'\''::cidr::inet, pg_typeof(network('\''1.2.3.4'\'')), '\''::1'\''::inet - '\''::'\''::inet, set_masklen('\''1.2.3.4'\''::inet, 40)'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
 id |       a       |      c      
----+---------------+-------------
  5 | 9.255.255.255 | 9.0.0.0/8
  2 | 10.0.0.0/8    | 10.0.0.0/8
  6 | 10.0.0.5/8    | 
  3 | 10.0.0.0/16   | 
  1 | 10.1.0.0/16   | 10.1.0.0/16
  4 | ::1           | ::/0
(6 rows)

 id 
----
  1
  3
(2 rows)

 id 
----
  6
(1 row)

      min      | max | count 
---------------+-----+-------
 9.255.255.255 | ::1 |     4
(1 row)

     c      
------------
 10.0.0.0/8
(1 row)

ERROR:  invalid input syntax for type inet: "x"
LINE 1: INSERT INTO ptx_i1 VALUES (7, 'x', NULL)
                                      ^
      a      |      c      |   host   
-------------+-------------+----------
 10.1.0.0/16 | 10.1.0.0/16 | 10.1.0.0
(1 row)

 to_regtype | to_regtype | ?column? | ?column? | ?column? | to_regnamespace 
------------+------------+----------+----------+----------+-----------------
         23 |       1007 | t        | t        | t        |            2200
(1 row)
WANT
)" 'CREATE TABLE ptx_i1 (id int PRIMARY KEY, a inet, c cidr)' 'INSERT INTO ptx_i1 VALUES (1, '\''10.1.0.0/16'\'', '\''10.1.0.0/16'\''), (2, '\''10.0.0.0/8'\'', '\''10.0.0.0/8'\''), (3, '\''10.0.0.0/16'\'', NULL), (4, '\''::1'\'', '\''::/0'\''), (5, '\''9.255.255.255'\'', '\''9.0.0.0/8'\''), (6, '\''10.0.0.5/8'\'', NULL)' 'SELECT id, a, c FROM ptx_i1 ORDER BY a' 'SELECT id FROM ptx_i1 WHERE a << '\''10.0.0.0/8'\'' ORDER BY id' 'CREATE INDEX ON ptx_i1 (a)' 'SELECT id FROM ptx_i1 WHERE a = '\''10.0.0.5/8'\''' 'SELECT min(a), max(a), count(DISTINCT c) FROM ptx_i1' 'UPDATE ptx_i1 SET c = a WHERE id = 6 RETURNING c' 'INSERT INTO ptx_i1 VALUES (7, '\''x'\'', NULL)' 'SELECT a::text, c::varchar, host(a) FROM ptx_i1 WHERE id = 1' 'SELECT to_regtype('\''integer'\'')::oid, to_regtype('\''int4[]'\'')::oid, to_regtype('\''nosuch'\'') IS NULL, to_regclass('\''ptx_i1'\'') = '\''ptx_i1'\''::regclass, to_regclass('\''public.nosuch'\'') IS NULL, to_regnamespace('\''public'\'')::oid'
drop_ptx
# pg_regress constraints, foreign_key and copy2: checks' names and order, NOT ENFORCED, ALTER CONSTRAINT, names taken
# twice, foreign keys' type checks, DETAILs and cascades, regclass[], COMMENT ON CONSTRAINT ON DOMAIN, COPY's default
# marker, a NOT NULL domain's NULL and NO INHERIT on not-null; the expected text is Postgres 18.7's psql output.
check_in iso $'' "$(cat <<'WANT'
    conname     | conenforced | convalidated |     pg_get_constraintdef     
----------------+-------------+--------------+------------------------------
 aa             | t           | t            | CHECK ((b < 100))
 ptx_k2_a_check | t           | t            | CHECK ((a > 0))
 ptx_k2_check   | t           | t            | CHECK (((a + b) > 0))
 zz             | f           | f            | CHECK ((b > 0)) NOT ENFORCED
(4 rows)

ERROR:  new row for relation "ptx_k2" violates check constraint "ptx_k2_a_check"
DETAIL:  Failing row contains (-1, -5).
ERROR:  new row for relation "ptx_k2" violates check constraint "aa"
DETAIL:  Failing row contains (1, 200).
ERROR:  new row for relation "ptx_k2" violates check constraint "ptx_k2_check"
DETAIL:  Failing row contains (1, -200).
ERROR:  new row for relation "ptx_k2" violates check constraint "ptx_k2_check"
DETAIL:  Failing row contains (1, -1).
 constraint_name | enforced 
-----------------+----------
 aa              | YES
 ptx_k2_a_check  | YES
 ptx_k2_check    | YES
 zz              | NO
(4 rows)
WANT
)" 'CREATE TABLE ptx_k2 (a int, b int, CHECK (a > 0), CHECK (a + b > 0), CONSTRAINT zz CHECK (b > 0) NOT ENFORCED, CONSTRAINT aa CHECK (b < 100))' 'SELECT conname, conenforced, convalidated, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = '\''ptx_k2'\''::regclass ORDER BY 1' 'INSERT INTO ptx_k2 VALUES (-1, -5)' 'INSERT INTO ptx_k2 VALUES (1, 200)' 'INSERT INTO ptx_k2 VALUES (1, -200)' 'INSERT INTO ptx_k2 VALUES (1, -1) RETURNING *' 'SELECT constraint_name, enforced FROM information_schema.table_constraints WHERE table_name = '\''ptx_k2'\'' AND constraint_type = '\''CHECK'\'' ORDER BY 1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  misplaced NOT ENFORCED clause
LINE 1: CREATE TABLE ptx_k2 (a int UNIQUE NOT ENFORCED)
                                          ^
ERROR:  misplaced ENFORCED clause
LINE 1: CREATE TABLE ptx_k2 (a int UNIQUE ENFORCED)
                                          ^
ERROR:  UNIQUE constraints cannot be marked NOT ENFORCED
LINE 1: CREATE TABLE ptx_k2 (a int, UNIQUE (a) NOT ENFORCED)
                                               ^
ERROR:  PRIMARY KEY constraints cannot be marked NOT ENFORCED
LINE 1: CREATE TABLE ptx_k2 (a int, PRIMARY KEY (a) NOT ENFORCED)
                                                    ^
ERROR:  system column "ctid" reference in check constraint is invalid
LINE 1: ...REATE TABLE ptx_k2 (a int, c int CHECK (c > 0 AND ctid::text...
                                                             ^
WANT
)" 'CREATE TABLE ptx_k2 (a int UNIQUE NOT ENFORCED)' 'CREATE TABLE ptx_k2 (a int UNIQUE ENFORCED)' 'CREATE TABLE ptx_k2 (a int, UNIQUE (a) NOT ENFORCED)' 'CREATE TABLE ptx_k2 (a int, PRIMARY KEY (a) NOT ENFORCED)' 'CREATE TABLE ptx_k2 (a int, c int CHECK (c > 0 AND ctid::text <> '\'''\''))' 'CREATE TABLE ptx_k2 (a int CHECK (tableoid > 0))'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
    conname    | condeferrable | condeferred | conenforced | convalidated |                               pg_get_constraintdef                               
---------------+---------------+-------------+-------------+--------------+----------------------------------------------------------------------------------
 ptx_f2_a_fkey | t             | t           | f           | f            | FOREIGN KEY (a) REFERENCES ptx_p2(id) DEFERRABLE INITIALLY DEFERRED NOT ENFORCED
(1 row)

ERROR:  insert or update on table "ptx_f2" violates foreign key constraint "ptx_f2_a_fkey"
DETAIL:  Key (a)=(5) is not present in table "ptx_p2".
 condeferrable | condeferred | conenforced | convalidated 
---------------+-------------+-------------+--------------
 f             | f           | t           | t
(1 row)

ERROR:  insert or update on table "ptx_f2" violates foreign key constraint "ptx_f2_a_fkey"
DETAIL:  Key (a)=(6) is not present in table "ptx_p2".
ERROR:  update or delete on table "ptx_p2" violates foreign key constraint "ptx_f2_a_fkey" on table "ptx_f2"
DETAIL:  Key (id)=(1) is still referenced from table "ptx_f2".
 condeferrable | condeferred | conenforced | convalidated |                               pg_get_constraintdef                               
---------------+-------------+-------------+--------------+----------------------------------------------------------------------------------
 t             | t           | f           | f            | FOREIGN KEY (a) REFERENCES ptx_p2(id) DEFERRABLE INITIALLY DEFERRED NOT ENFORCED
(1 row)

 a | b 
---+---
 1 | 2
(1 row)
WANT
)" 'CREATE TABLE ptx_p2 (id int PRIMARY KEY)' 'INSERT INTO ptx_p2 VALUES (1)' 'CREATE TABLE ptx_f2 (a int REFERENCES ptx_p2 NOT ENFORCED DEFERRABLE INITIALLY DEFERRED, b int)' 'SELECT conname, condeferrable, condeferred, conenforced, convalidated, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = '\''ptx_f2'\''::regclass' 'INSERT INTO ptx_f2 VALUES (5, 1), (1, 2)' 'DELETE FROM ptx_p2' 'INSERT INTO ptx_p2 VALUES (1)' 'ALTER TABLE ptx_f2 ALTER CONSTRAINT ptx_f2_a_fkey ENFORCED' 'DELETE FROM ptx_f2 WHERE a = 5' 'ALTER TABLE ptx_f2 ALTER CONSTRAINT ptx_f2_a_fkey ENFORCED' 'ALTER TABLE ptx_f2 ALTER CONSTRAINT ptx_f2_a_fkey NOT DEFERRABLE' 'SELECT condeferrable, condeferred, conenforced, convalidated FROM pg_constraint WHERE conname = '\''ptx_f2_a_fkey'\''' 'INSERT INTO ptx_f2 VALUES (6, 3)' 'DELETE FROM ptx_p2' 'ALTER TABLE ptx_f2 ALTER CONSTRAINT ptx_f2_a_fkey DEFERRABLE INITIALLY DEFERRED NOT ENFORCED' 'SELECT condeferrable, condeferred, conenforced, convalidated, pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = '\''ptx_f2_a_fkey'\''' 'DELETE FROM ptx_p2' 'SELECT * FROM ptx_f2'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  cannot alter enforceability of constraint "zz" of relation "ptx_f2"
ERROR:  constraint "aa" of relation "ptx_f2" is not a foreign key constraint
ERROR:  constraint "ptx_p2_pkey" of relation "ptx_p2" is not a foreign key constraint
ERROR:  constraints cannot be altered to be NOT VALID
LINE 1: ALTER TABLE ptx_f2 ALTER CONSTRAINT aa NOT VALID
                                               ^
ERROR:  constraint "nosuch" of relation "ptx_f2" does not exist
ERROR:  constraint "ptx_f2_a_fkey" of relation "ptx_f2" is not a not-null constraint
ERROR:  constraint "aa" of relation "ptx_f2" is not a not-null constraint
WANT
)" 'CREATE TABLE ptx_p2 (id int PRIMARY KEY)' 'CREATE TABLE ptx_f2 (a int REFERENCES ptx_p2, b int, CONSTRAINT aa CHECK (b < 100), CONSTRAINT zz CHECK (b > 0) NOT ENFORCED)' 'ALTER TABLE ptx_f2 ALTER CONSTRAINT zz ENFORCED' 'ALTER TABLE ptx_f2 ALTER CONSTRAINT aa DEFERRABLE' 'ALTER TABLE ptx_p2 ALTER CONSTRAINT ptx_p2_pkey DEFERRABLE' 'ALTER TABLE ptx_f2 ALTER CONSTRAINT aa NOT VALID' 'ALTER TABLE ptx_f2 ALTER CONSTRAINT nosuch DEFERRABLE' 'ALTER TABLE ptx_f2 ALTER CONSTRAINT ptx_f2_a_fkey NO INHERIT' 'ALTER TABLE ptx_f2 ALTER CONSTRAINT aa NO INHERIT'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  constraint "blah" for relation "ptx_k3" already exists
ERROR:  check constraint "blah" already exists
ERROR:  constraint "blah" for relation "ptx_k3" already exists
ERROR:  constraint "x" for relation "ptx_k3" already exists
ERROR:  constraint "ptx_k3_a_not_null" for relation "ptx_k3" already exists
ERROR:  constraint "x" for relation "ptx_k3" already exists
ERROR:  constraint "x" for relation "ptx_k3" already exists
      conname      | contype 
-------------------+---------
 ptx_k3_a_not_null | n
 x                 | c
(2 rows)
WANT
)" 'CREATE TABLE ptx_k3 (a int CONSTRAINT blah NOT NULL, b int CONSTRAINT blah NOT NULL)' 'CREATE TABLE ptx_k3 (a int CONSTRAINT blah CHECK (a > 0), b int CONSTRAINT blah CHECK (b > 0))' 'CREATE TABLE ptx_k3 (a int, CONSTRAINT blah CHECK (a > 0), CONSTRAINT blah UNIQUE (a))' 'CREATE TABLE ptx_k3 (a int, b int CONSTRAINT ptx_k3_a_not_null NOT NULL, CONSTRAINT x CHECK (a > b))' 'ALTER TABLE ptx_k3 ADD CONSTRAINT x CHECK (a > 0)' 'ALTER TABLE ptx_k3 ADD CONSTRAINT ptx_k3_a_not_null CHECK (a > 0)' 'ALTER TABLE ptx_k3 ADD COLUMN c int CONSTRAINT x NOT NULL' 'ALTER TABLE ptx_k3 ADD CONSTRAINT x FOREIGN KEY (a) REFERENCES ptx_k3 (a)' 'SELECT conname, contype FROM pg_constraint WHERE conrelid = '\''ptx_k3'\''::regclass ORDER BY 1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  foreign key constraint "ptx_f3_x_fkey" cannot be implemented
DETAIL:  Key columns "x" of the referencing table and "id" of the referenced table are of incompatible types: double precision and integer.
ERROR:  foreign key constraint "ptx_f3_y_fkey" cannot be implemented
DETAIL:  Key columns "y" of the referencing table and "id" of the referenced table are of incompatible types: character varying and integer.
ERROR:  foreign key constraint "fkz" cannot be implemented
DETAIL:  Key columns "z" of the referencing table and "id" of the referenced table are of incompatible types: integer[] and integer.
ERROR:  insert or update on table "ptx_f3" violates foreign key constraint "ptx_f3_i_fkey"
DETAIL:  Key (i)=(43) is not present in table "ptx_p3".
ERROR:  insert or update on table "ptx_f3" violates foreign key constraint "ptx_f3_t_fkey"
DETAIL:  Key (t)=(q) is not present in table "ptx_p3".
WANT
)" 'CREATE TABLE ptx_p3 (id int PRIMARY KEY, n numeric UNIQUE, s varchar(10) UNIQUE)' 'CREATE TABLE ptx_f3 (x float8, y varchar, z int[], i int, t text)' 'ALTER TABLE ptx_f3 ADD FOREIGN KEY (x) REFERENCES ptx_p3 (id)' 'ALTER TABLE ptx_f3 ADD FOREIGN KEY (y) REFERENCES ptx_p3 (id)' 'ALTER TABLE ptx_f3 ADD CONSTRAINT fkz FOREIGN KEY (z) REFERENCES ptx_p3 (id)' 'ALTER TABLE ptx_f3 ADD FOREIGN KEY (i) REFERENCES ptx_p3 (n)' 'ALTER TABLE ptx_f3 ADD FOREIGN KEY (t) REFERENCES ptx_p3 (s)' 'INSERT INTO ptx_p3 VALUES (1, 42, '\''k'\'')' 'INSERT INTO ptx_f3 (i, t) VALUES (42, '\''k'\'')' 'INSERT INTO ptx_f3 (i) VALUES (43)' 'INSERT INTO ptx_f3 (t) VALUES ('\''q'\'')'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  insert or update on table "ptx_f4" violates foreign key constraint "ptx_f4_a_b_fkey"
DETAIL:  MATCH FULL does not allow mixing of null and nonnull key values.
ERROR:  insert or update on table "ptx_f4" violates foreign key constraint "ptx_f4_a_b_fkey"
DETAIL:  Key (a, b)=(1, 2) is not present in table "ptx_p4".
ERROR:  cannot drop table ptx_p4 because other objects depend on it
DETAIL:  constraint ptx_f4_fk on table ptx_f4 depends on table ptx_p4
HINT:  Use DROP ... CASCADE to drop the dependent objects too.
ERROR:  cannot drop constraint ptx_p4_pkey on table ptx_p4 because other objects depend on it
DETAIL:  constraint ptx_f4_fk on table ptx_f4 depends on index ptx_p4_pkey
HINT:  Use DROP ... CASCADE to drop the dependent objects too.
WANT
)" 'CREATE TABLE ptx_p4 (a int, b int, PRIMARY KEY (a, b))' 'CREATE TABLE ptx_f4 (a int, b int)' 'INSERT INTO ptx_f4 VALUES (1, NULL)' 'ALTER TABLE ptx_f4 ADD FOREIGN KEY (a, b) REFERENCES ptx_p4 MATCH FULL' 'UPDATE ptx_f4 SET b = 2' 'ALTER TABLE ptx_f4 ADD FOREIGN KEY (a, b) REFERENCES ptx_p4' 'INSERT INTO ptx_p4 VALUES (1, 2)' 'ALTER TABLE ptx_f4 ADD CONSTRAINT ptx_f4_fk FOREIGN KEY (a, b) REFERENCES ptx_p4' 'DROP TABLE ptx_p4' 'ALTER TABLE ptx_p4 DROP CONSTRAINT ptx_p4_pkey'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
    regclass     |   regclass    
-----------------+---------------
 {ptx_r1,ptx_r2} | {ptx_r1,NULL}
(1 row)

ERROR:  relation "ptx_nosuch" does not exist
LINE 1: SELECT '{ptx_r1,ptx_nosuch}'::regclass[]
               ^
    regtype     
----------------
 {integer,text}
(1 row)

 relname 
---------
 ptx_r1
 ptx_r2
(2 rows)
WANT
)" 'CREATE TABLE ptx_r1 (a int)' 'CREATE TABLE ptx_r2 (a int)' 'SELECT '\''{ptx_r1, "ptx_r2"}'\''::regclass[], '\''{ptx_r1,NULL}'\''::regclass[]' 'SELECT '\''{ptx_r1,ptx_nosuch}'\''::regclass[]' 'SELECT '\''{int4,text}'\''::regtype[]' 'PREPARE ptx_rq(regclass[]) AS SELECT relname FROM pg_class WHERE oid = ANY ($1) ORDER BY 1' 'EXECUTE ptx_rq('\''{ptx_r2,ptx_r1}'\'')'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  constraint "nosuch" for domain ptx_dpos does not exist
ERROR:  type "ptx_nosuchdom" does not exist
 obj_description 
-----------------
 positive
(1 row)

 ?column? 
----------
 t
(1 row)
WANT
)" 'CREATE DOMAIN ptx_dpos AS int CONSTRAINT ptx_dpos_check CHECK (VALUE > 0) NOT NULL' 'COMMENT ON CONSTRAINT ptx_dpos_check ON DOMAIN ptx_dpos IS '\''positive'\''' 'COMMENT ON CONSTRAINT nosuch ON DOMAIN ptx_dpos IS '\''x'\''' 'COMMENT ON CONSTRAINT ptx_dpos_check ON DOMAIN ptx_nosuchdom IS '\''x'\''' 'SELECT obj_description(oid, '\''pg_constraint'\'') FROM pg_constraint WHERE conname = '\''ptx_dpos_check'\''' 'COMMENT ON CONSTRAINT ptx_dpos_check ON DOMAIN ptx_dpos IS NULL' 'SELECT obj_description(oid, '\''pg_constraint'\'') IS NULL FROM pg_constraint WHERE conname = '\''ptx_dpos_check'\''' 'DROP DOMAIN ptx_dpos'
drop_ptx
check_in iso $'\\D\tvalue\n' "$(cat <<'WANT'
ERROR:  unexpected default marker in COPY data
DETAIL:  Column "id" has no default value.
CONTEXT:  COPY ptx_c3, line 1: "\D	value"
WANT
)" 'CREATE TABLE ptx_c3 (id int NOT NULL, v text, d int DEFAULT 7)' 'COPY ptx_c3 FROM STDIN WITH (DEFAULT '\''\D'\'')'
drop_ptx
check_in iso $'1\t\\D\t\\D\n' "$(cat <<'WANT'
ERROR:  unexpected default marker in COPY data
DETAIL:  Column "v" has no default value.
CONTEXT:  COPY ptx_c3, line 1: "1	\D	\D"
 id | v | d 
----+---+---
(0 rows)
WANT
)" 'CREATE TABLE ptx_c3 (id int NOT NULL, v text, d int DEFAULT 7)' 'COPY ptx_c3 FROM STDIN WITH (DEFAULT '\''\D'\'')' 'SELECT * FROM ptx_c3'
drop_ptx
check_in iso $'1\tx\n2\t\\N\n3\ty\n' "$(cat <<'WANT'
NOTICE:  skipping row due to data type incompatibility at line 2 for column "l": null input
NOTICE:  1 row was skipped due to data type incompatibility
 n | l 
---+---
 1 | x
 3 | y
(2 rows)
WANT
)" 'CREATE DOMAIN ptx_dnn AS varchar(15) NOT NULL' 'CREATE TABLE ptx_c3 (n int, l ptx_dnn)' 'COPY ptx_c3 FROM STDIN WITH (ON_ERROR ignore, LOG_VERBOSITY verbose)' 'SELECT * FROM ptx_c3 ORDER BY n' 'DROP TABLE ptx_c3' 'DROP DOMAIN ptx_dnn'
drop_ptx
check_in iso $'1\tx\n2\t\\N\n' "$(cat <<'WANT'
ERROR:  domain ptx_dnn does not allow null values
CONTEXT:  COPY ptx_c3, line 2, column l: null input
WANT
)" 'CREATE DOMAIN ptx_dnn AS varchar(15) NOT NULL' 'CREATE TABLE ptx_c3 (n int, l ptx_dnn)' 'COPY ptx_c3 FROM STDIN' 'DROP TABLE ptx_c3' 'DROP DOMAIN ptx_dnn'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  update or delete on table "ptx_p5" violates RESTRICT setting of foreign key constraint "ptx_f5_a_fkey" on table "ptx_f5"
DETAIL:  Key (id)=(1) is referenced from table "ptx_f5".
ERROR:  update or delete on table "ptx_p5" violates RESTRICT setting of foreign key constraint "ptx_f5_a_fkey" on table "ptx_f5"
DETAIL:  Key (id)=(1) is referenced from table "ptx_f5".
ERROR:  system columns cannot be used in foreign keys
ERROR:  multiple ENFORCED/NOT ENFORCED clauses not allowed
LINE 1: ...TE TABLE ptx_f6 (a int REFERENCES ptx_p5 ENFORCED NOT ENFORC...
                                                             ^
ERROR:  multiple DEFERRABLE/NOT DEFERRABLE clauses not allowed
LINE 1: ... TABLE ptx_f6 (a int REFERENCES ptx_p5 DEFERRABLE NOT DEFERR...
                                                             ^
 count 
-------
     0
(1 row)
WANT
)" 'CREATE TABLE ptx_p5 (id int PRIMARY KEY)' 'CREATE TABLE ptx_f5 (a int REFERENCES ptx_p5 ON DELETE RESTRICT ON UPDATE RESTRICT)' 'INSERT INTO ptx_p5 VALUES (1), (2)' 'INSERT INTO ptx_f5 VALUES (1)' 'DELETE FROM ptx_p5 WHERE id = 1' 'UPDATE ptx_p5 SET id = 3 WHERE id = 1' 'CREATE TABLE ptx_f6 (a int, CONSTRAINT x FOREIGN KEY (tableoid) REFERENCES ptx_p5 (id))' 'CREATE TABLE ptx_f6 (a int REFERENCES ptx_p5 ENFORCED NOT ENFORCED)' 'CREATE TABLE ptx_f6 (a int REFERENCES ptx_p5 DEFERRABLE NOT DEFERRABLE)' 'DROP TABLE ptx_p5, ptx_f5' 'SELECT count(*) FROM pg_class WHERE relname IN ('\''ptx_p5'\'', '\''ptx_f5'\'')'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
 f1 
----
  0
(1 row)

ERROR:  update or delete on table "ptx_p6" violates foreign key constraint "ptx_f6_f1_fkey" on table "ptx_f6"
DETAIL:  Key (f1)=(0) is still referenced from table "ptx_f6".
ERROR:  insert or update on table "ptx_f6" violates foreign key constraint "ptx_f6_f1_fkey"
DETAIL:  Key (f1)=(9) is not present in table "ptx_p6".
WANT
)" 'CREATE TABLE ptx_p6 (f1 int PRIMARY KEY)' 'CREATE TABLE ptx_f6 (f1 int DEFAULT 0 REFERENCES ptx_p6 ON DELETE SET DEFAULT)' 'INSERT INTO ptx_p6 VALUES (0), (1), (2)' 'INSERT INTO ptx_f6 VALUES (2)' 'DELETE FROM ptx_p6 WHERE f1 = 2' 'SELECT * FROM ptx_f6' 'DELETE FROM ptx_p6 WHERE f1 = 0' 'ALTER TABLE ptx_f6 ALTER COLUMN f1 SET DEFAULT 9' 'DELETE FROM ptx_p6 WHERE f1 = 0'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  constraint declared INITIALLY DEFERRED must be DEFERRABLE
LINE 1: ...Y INITIALLY DEFERRED, b int UNIQUE NOT DEFERRABLE INITIALLY ...
                                                             ^
   conname    | condeferrable | condeferred 
--------------+---------------+-------------
 ptx_k7_b_key | t             | f
 ptx_k7_pkey  | t             | t
 ptx_k8_b_key | t             | f
 ptx_k8_pkey  | t             | t
(4 rows)
WANT
)" 'CREATE TABLE ptx_k7 (a int PRIMARY KEY INITIALLY DEFERRED, b int UNIQUE NOT DEFERRABLE INITIALLY DEFERRED)' 'CREATE TABLE ptx_k7 (a int PRIMARY KEY INITIALLY DEFERRED, b int UNIQUE DEFERRABLE)' 'CREATE TABLE ptx_k8 (LIKE ptx_k7 INCLUDING INDEXES)' 'SELECT conname, condeferrable, condeferred FROM pg_constraint WHERE conrelid IN ('\''ptx_k7'\''::regclass, '\''ptx_k8'\''::regclass) AND contype IN ('\''p'\'', '\''u'\'') ORDER BY 1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
 x | y  | z  
---+----+----
 1 | r1 | -1
 2 | r2 | -2
 3 | r3 | -3
 4 | r4 | -4
(4 rows)
WANT
)" 'CREATE SEQUENCE ptx_s9' 'CREATE TABLE ptx_k9 (x int DEFAULT nextval('\''ptx_s9'\''), y text, z int DEFAULT -1 * currval('\''ptx_s9'\''))' 'INSERT INTO ptx_k9 (y) SELECT '\''r'\'' || g FROM generate_series(1, 4) g' 'SELECT * FROM ptx_k9 ORDER BY x' 'DROP TABLE ptx_k9' 'DROP SEQUENCE ptx_s9'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  insert or update on table "ptx_fa" violates foreign key constraint "ptx_fa_a_fkey"
DETAIL:  Key (a)=(5) is not present in table "ptx_pa".
ERROR:  insert or update on table "ptx_fa" violates foreign key constraint "ptx_fa_g_fkey"
DETAIL:  Key (g)=(1.1) is not present in table "ptx_pa".
ERROR:  update or delete on table "ptx_pa" violates foreign key constraint "ptx_fa_a_fkey" on table "ptx_fa"
DETAIL:  Key (id)=(-5) is still referenced from table "ptx_fa".
 a  |  g  
----+-----
 -5 | 0.5
  8 |    
(2 rows)
WANT
)" 'CREATE TABLE ptx_pa (id int8 PRIMARY KEY, f float8 UNIQUE)' 'CREATE TABLE ptx_fa (a int4 REFERENCES ptx_pa ON UPDATE CASCADE, g float4 REFERENCES ptx_pa (f))' 'INSERT INTO ptx_pa VALUES (-5, 0.5), (7, 1.1), (5000000000, 2)' 'INSERT INTO ptx_fa VALUES (-5, 0.5), (7, NULL)' 'INSERT INTO ptx_fa VALUES (5, NULL)' 'INSERT INTO ptx_fa VALUES (NULL, 1.1)' 'DELETE FROM ptx_pa WHERE id = -5' 'DELETE FROM ptx_pa WHERE id = 5000000000' 'UPDATE ptx_pa SET id = 8 WHERE id = 7' 'SELECT * FROM ptx_fa ORDER BY a'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  insert or update on table "ptx_fb" violates foreign key constraint "ptx_fb_fk_fkey"
DETAIL:  Key (fk)=(20) is not present in table "ptx_pb".
 id | fk 
----+----
  1 |  5
(1 row)
WANT
)" 'CREATE TABLE ptx_pb (id int PRIMARY KEY)' 'INSERT INTO ptx_pb VALUES (5)' 'CREATE TABLE ptx_fb (id int PRIMARY KEY, fk int REFERENCES ptx_pb DEFERRABLE INITIALLY DEFERRED)' 'BEGIN' 'INSERT INTO ptx_fb VALUES (0, 20)' 'UPDATE ptx_fb SET id = id + 1' 'COMMIT' 'BEGIN' 'INSERT INTO ptx_fb VALUES (0, 5)' 'UPDATE ptx_fb SET id = id + 1' 'COMMIT' 'SELECT * FROM ptx_fb'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
  a  |  b  
-----+-----
   1 |   1
   2 | 123
 123 | 123
(3 rows)

 a | b 
---+---
 1 | 1
(1 row)
WANT
)" 'CREATE TABLE ptx_sr (a int PRIMARY KEY, b int, FOREIGN KEY (b) REFERENCES ptx_sr (a) ON UPDATE CASCADE ON DELETE CASCADE)' 'INSERT INTO ptx_sr VALUES (0, 0), (1, 1), (2, 0)' 'UPDATE ptx_sr SET a = 123 WHERE a = 0' 'SELECT * FROM ptx_sr ORDER BY a' 'DELETE FROM ptx_sr WHERE a = 123' 'SELECT * FROM ptx_sr ORDER BY a'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
 x | y  
---+----
 0 | -0
(1 row)
WANT
)" 'CREATE TABLE ptx_pz (a float8, b float8, PRIMARY KEY (a, b))' 'CREATE TABLE ptx_fz (x float8, y float8, FOREIGN KEY (x, y) REFERENCES ptx_pz (a, b) ON UPDATE CASCADE)' 'INSERT INTO ptx_pz VALUES ('\''-0'\'', '\''-0'\'')' 'INSERT INTO ptx_fz VALUES ('\''-0'\'', '\''-0'\'')' 'UPDATE ptx_pz SET a = '\''0'\'' WHERE a = '\''-0'\''' 'SELECT * FROM ptx_fz'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  a column list with SET NULL is only supported for ON DELETE actions
LINE 1: ... int, f int, FOREIGN KEY (t, f) REFERENCES ptx_pc ON UPDATE ...
                                                             ^
ERROR:  a column list with SET DEFAULT is only supported for ON DELETE actions
LINE 1: ... int, f int, FOREIGN KEY (t, f) REFERENCES ptx_pc ON UPDATE ...
                                                             ^
ERROR:  column "b" referenced in foreign key constraint does not exist
ERROR:  column "w" referenced in foreign key constraint does not exist
ERROR:  conflicting constraint properties
LINE 1: ...AINT x FOREIGN KEY (a) REFERENCES ptx_pc ENFORCED NOT ENFORC...
                                                             ^
ERROR:  conflicting constraint properties
LINE 1: ALTER TABLE ptx_fc ALTER CONSTRAINT x ENFORCED NOT ENFORCED
                                                       ^
ERROR:  conflicting constraint properties
LINE 1: ALTER TABLE ptx_fc ALTER CONSTRAINT x DEFERRABLE NOT DEFERRA...
                                                         ^
WANT
)" 'CREATE TABLE ptx_pc (id int PRIMARY KEY, v int)' 'CREATE TABLE ptx_fc (t int, f int, FOREIGN KEY (t, f) REFERENCES ptx_pc ON UPDATE SET NULL (f))' 'CREATE TABLE ptx_fc (t int, f int, FOREIGN KEY (t, f) REFERENCES ptx_pc ON UPDATE SET DEFAULT (f))' 'CREATE TABLE ptx_fc (a int, CONSTRAINT x FOREIGN KEY (b) REFERENCES ptx_pc)' 'CREATE TABLE ptx_fc (a int, CONSTRAINT x FOREIGN KEY (a) REFERENCES ptx_pc (w))' 'CREATE TABLE ptx_fc (a int, CONSTRAINT x FOREIGN KEY (a) REFERENCES ptx_pc ENFORCED NOT ENFORCED)' 'CREATE TABLE ptx_fc (a int, CONSTRAINT x CHECK (a > 0) ENFORCED ENFORCED)' 'ALTER TABLE ptx_fc ALTER CONSTRAINT x ENFORCED NOT ENFORCED' 'ALTER TABLE ptx_fc ALTER CONSTRAINT x DEFERRABLE NOT DEFERRABLE'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  conflicting NO INHERIT declarations for not-null constraints on column "a"
ERROR:  conflicting NO INHERIT declaration for not-null constraint on column "a"
ERROR:  conflicting not-null constraint names "foo" and "bar"
ERROR:  conflicting not-null constraint names "foo" and "bar"
ERROR:  conflicting NO INHERIT declaration for not-null constraint on column "a"
ERROR:  conflicting NO INHERIT declarations for not-null constraints on column "a"
ERROR:  conflicting NO INHERIT declarations for not-null constraints on column "a"
ERROR:  conflicting NO INHERIT declarations for not-null constraints on column "a"
ERROR:  conflicting NO INHERIT declaration for not-null constraint on column "a"
ERROR:  conflicting NO INHERIT declaration for not-null constraint on column "a"
ERROR:  conflicting NO INHERIT declaration for not-null constraint on column "a"
ERROR:  conflicting NO INHERIT declarations for not-null constraints on column "a"
      conname      
-------------------
 ptx_nf_a_not_null
 ptx_nf_b_not_null
(2 rows)
WANT
)" 'create table ptx_nf (a serial constraint foo not null no inherit constraint foo not null)' 'create table ptx_nf (a int constraint foo not null, constraint foo not null a no inherit)' 'create table ptx_nf (a serial constraint foo not null, constraint bar not null a)' 'create table ptx_nf (a serial, constraint foo not null a, constraint bar not null a)' 'create table ptx_nf (a serial, constraint foo not null a no inherit)' 'create table ptx_nf (a serial not null no inherit)' 'create table ptx_nf (a int primary key constraint foo not null no inherit)' 'create table ptx_nf (a int not null no inherit primary key)' 'create table ptx_nf (a int primary key, not null a no inherit)' 'create table ptx_nf (a int, primary key(a), not null a no inherit)' 'create table ptx_nf (a int generated by default as identity, constraint foo not null a no inherit)' 'create table ptx_nf (a int generated by default as identity not null no inherit)' 'create table ptx_nf (a int not null no inherit, b int, not null b no inherit)' 'SELECT conname FROM pg_constraint WHERE conrelid = '\''ptx_nf'\''::regclass ORDER BY 1'
drop_ptx
check_in iso $'' "$(cat <<'WANT'
ERROR:  cannot ALTER TABLE "ptx_fe" because it has pending trigger events
ERROR:  cannot ALTER TABLE "ptx_fe" because it has pending trigger events
ERROR:  cannot DROP TABLE "ptx_fe" because it has pending trigger events
ERROR:  cannot TRUNCATE "ptx_fe" because it has pending trigger events
 count 
-------
     0
(1 row)
WANT
)" 'CREATE TABLE ptx_pe (f1 int PRIMARY KEY)' 'CREATE TABLE ptx_fe (f1 int REFERENCES ptx_pe DEFERRABLE INITIALLY DEFERRED)' 'INSERT INTO ptx_pe VALUES (1)' 'BEGIN' 'INSERT INTO ptx_fe VALUES (2)' 'ALTER TABLE ptx_fe DROP CONSTRAINT ptx_fe_f1_fkey' 'ROLLBACK' 'BEGIN' 'INSERT INTO ptx_fe VALUES (1)' 'DELETE FROM ptx_pe WHERE f1 = 1' 'ALTER TABLE ptx_fe DROP CONSTRAINT ptx_fe_f1_fkey' 'ROLLBACK' 'BEGIN' 'INSERT INTO ptx_fe VALUES (2)' 'DROP TABLE ptx_fe' 'ROLLBACK' 'BEGIN' 'INSERT INTO ptx_fe VALUES (2)' 'TRUNCATE ptx_fe' 'ROLLBACK' 'BEGIN' 'INSERT INTO ptx_fe VALUES (2)' 'ALTER TABLE ptx_pe ADD COLUMN z int' 'ROLLBACK' 'BEGIN' 'SAVEPOINT s' 'INSERT INTO ptx_fe VALUES (2)' 'ROLLBACK TO s' 'ALTER TABLE ptx_fe ADD COLUMN z int' 'COMMIT' 'SELECT count(*) FROM ptx_fe'
drop_ptx

enc() {
    local name=$1 want=$2 got; shift 2
    got=$(PGPASSWORD=app-pw PGCLIENTENCODING=$name timeout 30 "$PSQL" -X -q -A -t "$@" \
          "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" 2>&1)
    TOTAL=$((TOTAL+1))
    # shellcheck disable=SC2254
    case "$got" in
        $want) PASS=$((PASS+1)); echo "  PASS: client_encoding $name";;
        *) FAIL=$((FAIL+1)); echo "  FAIL [client_encoding $name]: $got";;
    esac
}
enc LATIN1 '*only the UTF8 client encoding is supported*' -c 'SHOW client_encoding'
enc UTF8 'UTF8' -c "SET client_encoding = 'utf-8'" -c 'SHOW client_encoding'
enc UTF8 '*only the UTF8 client encoding is supported*' -c "SET client_encoding = 'win1252'"
echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
