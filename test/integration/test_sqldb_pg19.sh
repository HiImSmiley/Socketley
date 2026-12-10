#!/bin/bash
# The functions, jsonpath methods and constructors Postgres 19 added or changed, as psql shows their answers: encode and
# decode in base64url and base32hex, uuid to bytea and back, error_on_null, tid_block and tid_offset, random(min, max)
# after setseed, jsonpath's string methods, JSON_ARRAY(query) of no rows, the window functions' IGNORE and RESPECT NULLS
# with EXCLUDE beside them, the keywords 19 added, IS JSON over its input types and domains, INSERT ... ON CONFLICT DO
# SELECT with EXPLAIN's conflict lines, regrole and regdatabase, COPY's FORMAT json, HEADER n and ON_ERROR SET_NULL, the
# type oid8, GRANTED BY, CHECKPOINT's options, ALTER CONSTRAINT [NOT] ENFORCED of a CHECK, CREATE SCHEMA's forward
# foreign keys, the settings 19 changed, REPACK beside CLUSTER, WAIT FOR LSN, the catalog views 19 added, the warning
# for a password near its VALID UNTIL, the plans of IS DISTINCT FROM NULL and NOT IN, table_privileges, aclexplode and
# aclitem, pg_settings, PL/pgSQL's CONTEXT lines, pg_operator and pg_cast, and FOR ALL SEQUENCES with what a 19
# subscriber asks of it. The expected text is Postgres 19.0's for the
# same statements.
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

daemon_isolate sql_pg19
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2147))

PASS=0; FAIL=0; TOTAL=0
trap 'daemon_stop' EXIT

echo "=== Integration: what Postgres 19 added, answered as 19 answers ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
for _ in $(seq 100); do
    PGPASSWORD=app-pw "$PSQL" -X -q -c 'SELECT 1' "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" >/dev/null 2>&1 && break
    sleep 0.1
done

# psql's major: a display only psql 19 makes (oid8 aligned as a number, \dRp's columns of 19) is skipped by an older one.
PSQL_MAJOR=$("$PSQL" --version | awk '{print $3}')
PSQL_MAJOR=${PSQL_MAJOR%%[!0-9]*}
SKIP=0

check() {
    local sql=$2 want=$3 got
    if [ "$1" = psql19 ] && [ "${PSQL_MAJOR:-0}" -lt 19 ]; then
        SKIP=$((SKIP+1)); echo "  SKIP [$sql]: psql $PSQL_MAJOR shows it otherwise than psql 19"; return
    fi
    got=$(PGPASSWORD=app-pw PGTZ=UTC timeout 30 "$PSQL" -X -q -c "$sql" \
          "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" 2>&1)
    TOTAL=$((TOTAL+1))
    if [ "$got" = "$want" ]; then
        PASS=$((PASS+1)); echo "  PASS: $sql"
    else
        FAIL=$((FAIL+1)); echo "  FAIL [$sql]"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'
    fi
}

# COPY FROM STDIN with its data, printf %b escapes, on psql's stdin.
checkin() {
    local sql=$1 data=$2 want=$3 got
    got=$(printf '%b' "$data" | PGPASSWORD=app-pw PGTZ=UTC timeout 30 "$PSQL" -X -q -c "$sql" \
          "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" 2>&1)
    TOTAL=$((TOTAL+1))
    if [ "$got" = "$want" ]; then
        PASS=$((PASS+1)); echo "  PASS: $sql"
    else
        FAIL=$((FAIL+1)); echo "  FAIL [$sql]"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'
    fi
}

# One statement or psql meta-command (\bind) on psql's stdin, in a session of its own.
checkf() {
    local sql=$2 want=$3 got
    got=$(printf '%s\n' "$sql" | PGPASSWORD=app-pw PGTZ=UTC timeout 30 "$PSQL" -X -q -f - \
          "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" 2>&1)
    TOTAL=$((TOTAL+1))
    if [ "$got" = "$want" ]; then
        PASS=$((PASS+1)); echo "  PASS: $sql"
    else
        FAIL=$((FAIL+1)); echo "  FAIL [$sql]"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'
    fi
}

check iso 'SELECT encode('\''\xff'\''::bytea, '\''base64url'\''), encode('\''\xffee'\''::bytea, '\''base64url'\''), encode('\''\x00ff7e3f'\''::bytea, '\''base64url'\''), encode('\'''\''::bytea, '\''base64url'\'')' "$(cat <<'WANT'
 encode | encode | encode | encode 
--------+--------+--------+--------
 _w     | _-4    | AP9-Pw | 
(1 row)
WANT
)"
check iso 'SELECT encode('\''\xff'\''::bytea, '\''base32hex'\''), encode('\''\xffee'\''::bytea, '\''base32hex'\''), encode('\''hello world'\''::bytea, '\''base32hex'\''), encode('\'''\''::bytea, '\''base32hex'\'')' "$(cat <<'WANT'
  encode  |  encode  |          encode          | encode 
----------+----------+--------------------------+--------
 VS====== | VVN0==== | D1IMOR3F41RMUSJCCG====== | 
(1 row)
WANT
)"
check iso 'SELECT decode('\''_w'\'', '\''base64url'\''), decode('\''_-4'\'', '\''base64url'\''), decode('\''_w='\'', '\''base64url'\''), decode('\''AP9-Pw'\'', '\''base64url'\''), decode('\''AP9-Pw=='\'', '\''base64url'\''), decode('\'' A P 9 - '\'', '\''base64url'\'')' "$(cat <<'WANT'
 decode | decode | decode |   decode   |   decode   |  decode  
--------+--------+--------+------------+------------+----------
 \xff   | \xffee | \xff00 | \x00ff7e3f | \x00ff7e3f | \x00ff7e
(1 row)
WANT
)"
check iso 'SELECT decode('\''11'\'', '\''base32hex'\''), decode('\''VS====='\'', '\''base32hex'\''), decode('\''vvn0===='\'', '\''base32hex'\''), decode('\''D1IMOR3F41RMUSJCCG'\'', '\''base32hex'\''), decode('\'''\'', '\''base32hex'\'')' "$(cat <<'WANT'
 decode | decode | decode |          decode          | decode 
--------+--------+--------+--------------------------+--------
 \x08   | \xff   | \xffee | \x68656c6c6f20776f726c64 | \x
(1 row)
WANT
)"
check iso 'SELECT decode('\''a'\'', '\''base64url'\'')' "$(cat <<'WANT'
ERROR:  invalid base64url end sequence
HINT:  Input data is missing padding, is truncated, or is otherwise corrupted.
WANT
)"
check iso 'SELECT decode('\''a!b'\'', '\''base64url'\'')' "$(cat <<'WANT'
ERROR:  invalid symbol "!" found while decoding base64url sequence
WANT
)"
check iso 'SELECT decode('\''a='\'', '\''base64url'\'')' "$(cat <<'WANT'
ERROR:  unexpected "=" while decoding base64url sequence
WANT
)"
check iso 'SELECT decode('\''a='\'', '\''base64'\'')' "$(cat <<'WANT'
ERROR:  unexpected "=" while decoding base64 sequence
WANT
)"
check iso 'SELECT decode('\''abc'\'', '\''base64'\'')' "$(cat <<'WANT'
ERROR:  invalid base64 end sequence
HINT:  Input data is missing padding, is truncated, or is otherwise corrupted.
WANT
)"
check iso 'SELECT decode('\''!!'\'', '\''base64'\'')' "$(cat <<'WANT'
ERROR:  invalid symbol "!" found while decoding base64 sequence
WANT
)"
check iso 'SELECT decode('\''YQ==YQ=='\'', '\''base64'\''), decode('\''YW Jj'\'', '\''base64'\'')' "$(cat <<'WANT'
 decode |  decode  
--------+----------
 \x6161 | \x616263
(1 row)
WANT
)"
check iso 'SELECT decode('\''W'\'', '\''base32hex'\'')' "$(cat <<'WANT'
ERROR:  invalid symbol "W" found while decoding base32hex sequence
WANT
)"
check iso 'SELECT decode('\''1='\'', '\''base32hex'\'')' "$(cat <<'WANT'
ERROR:  unexpected "=" while decoding base32hex sequence
WANT
)"
check iso 'SELECT decode('\''11=1'\'', '\''base32hex'\'')' "$(cat <<'WANT'
ERROR:  invalid symbol "1" found while decoding base32hex sequence
WANT
)"
check iso 'SELECT decode('\''1é'\'', '\''base32hex'\'')' "$(cat <<'WANT'
ERROR:  invalid symbol "é" found while decoding base32hex sequence
WANT
)"
check iso 'SELECT encode('\''a'\'', '\''nope'\'')' "$(cat <<'WANT'
ERROR:  unrecognized encoding: "nope"
HINT:  Valid encodings are "base32hex", "base64", "base64url", "escape", and "hex".
WANT
)"
check iso 'SELECT decode('\''a'\'', '\''BASE64URL'\''), encode('\''a'\'', '\''Base32Hex'\'')' "$(cat <<'WANT'
ERROR:  invalid base64url end sequence
HINT:  Input data is missing padding, is truncated, or is otherwise corrupted.
WANT
)"
check iso 'SELECT '\''\x0102030405060708090a0b0c0d0e0f10'\''::bytea::uuid, '\''a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'\''::uuid::bytea' "$(cat <<'WANT'
                 uuid                 |               bytea                
--------------------------------------+------------------------------------
 01020304-0506-0708-090a-0b0c0d0e0f10 | \xa0eebc999c0b4ef8bb6d6bb9bd380a11
(1 row)
WANT
)"
check iso 'SELECT '\''\x0102'\''::bytea::uuid' "$(cat <<'WANT'
ERROR:  invalid input length for type uuid
DETAIL:  Expected 16 bytes, got 2.
WANT
)"
check iso 'SELECT error_on_null(1), error_on_null('\''x'\''::text), error_on_null(ARRAY[1,NULL])' "$(cat <<'WANT'
 error_on_null | error_on_null | error_on_null 
---------------+---------------+---------------
             1 | x             | {1,NULL}
(1 row)
WANT
)"
check iso 'SELECT error_on_null(NULL::int)' "$(cat <<'WANT'
ERROR:  null value not allowed
WANT
)"
check iso 'SELECT tid_block('\''(42,7)'\''::tid), tid_offset('\''(42,7)'\''::tid), tid_block('\''(4294967295,65535)'\''), tid_offset('\''(4294967295,65535)'\''), pg_typeof(tid_block('\''(0,0)'\'')), pg_typeof(tid_offset('\''(0,0)'\''))' "$(cat <<'WANT'
 tid_block | tid_offset | tid_block  | tid_offset | pg_typeof | pg_typeof 
-----------+------------+------------+------------+-----------+-----------
        42 |          7 | 4294967295 |      65535 | bigint    | integer
(1 row)
WANT
)"
check iso 'SELECT setseed(0.25); SELECT random(1, 10) a, random(-5::bigint, 5) b, random(1.5, 9.25) c, random(-1.000001, 2) d, random(0::numeric, 99999999999.12345) e' "$(cat <<'WANT'
 setseed 
---------
 
(1 row)

 a | b  |  c   |    d     |         e         
---+----+------+----------+-------------------
 4 | -2 | 3.07 | 0.442051 | 48903782208.16881
(1 row)
WANT
)"
check iso 'SELECT setseed(0.75); SELECT random('\''2020-01-01'\''::date, '\''2021-01-01'\'') a, random('\''2020-01-01'\''::timestamp, '\''2020-02-01'\'') b, random('\''2020-01-01 00:00+00'\''::timestamptz, '\''2020-01-02 00:00+00'\'') c, random(-2147483648, 2147483647) d, random(-9223372036854775808, 9223372036854775807) e' "$(cat <<'WANT'
 setseed 
---------
 
(1 row)

     a      |             b              |               c               |     d     |          e          
------------+----------------------------+-------------------------------+-----------+---------------------
 2020-08-26 | 2020-01-22 01:23:08.970067 | 2020-01-01 00:56:37.436557+00 | 605856444 | 4984461037979359936
(1 row)
WANT
)"
check iso 'SELECT random(5, 1)' "$(cat <<'WANT'
ERROR:  lower bound must be less than or equal to upper bound
WANT
)"
check iso 'SELECT random(5.5, 1)' "$(cat <<'WANT'
ERROR:  lower bound must be less than or equal to upper bound
WANT
)"
check iso 'SELECT random('\''-infinity'\''::date, '\''2020-01-01'\'')' "$(cat <<'WANT'
ERROR:  lower and upper bounds must be finite
WANT
)"
check iso 'SELECT random('\''2020-01-01'\''::timestamp, '\''infinity'\'')' "$(cat <<'WANT'
ERROR:  lower and upper bounds must be finite
WANT
)"
check iso 'SELECT random('\''NaN'\''::numeric, 1)' "$(cat <<'WANT'
ERROR:  lower bound cannot be NaN
WANT
)"
check iso 'SELECT random(1::numeric, '\''infinity'\'')' "$(cat <<'WANT'
ERROR:  upper bound cannot be infinity
WANT
)"
check iso 'SELECT random(3, 3), random(2.50, 2.50), random('\''2020-01-01'\''::date, '\''2020-01-01'\'')' "$(cat <<'WANT'
 random | random |   random   
--------+--------+------------
      3 |   2.50 | 2020-01-01
(1 row)
WANT
)"
check iso 'SELECT jsonb_path_query('\''"  Hello World  "'\'', '\''$.btrim()'\''), jsonb_path_query('\''"xxHixx"'\'', '\''$.ltrim("x")'\''), jsonb_path_query('\''"xxHixx"'\'', '\''$.rtrim("x")'\''), jsonb_path_query('\''"  a  "'\'', '\''$.ltrim()'\''), jsonb_path_query('\''"  a  "'\'', '\''$.rtrim()'\'')' "$(cat <<'WANT'
 jsonb_path_query | jsonb_path_query | jsonb_path_query | jsonb_path_query | jsonb_path_query 
------------------+------------------+------------------+------------------+------------------
 "Hello World"    | "Hixx"           | "xxHi"           | "a  "            | "  a"
(1 row)
WANT
)"
check iso 'SELECT jsonb_path_query('\''"hello wORLD-foo bar"'\'', '\''$.initcap()'\''), jsonb_path_query('\''"Straße"'\'', '\''$.upper()'\''), jsonb_path_query('\''"ÄÖÜ ABC"'\'', '\''$.lower()'\'')' "$(cat <<'WANT'
   jsonb_path_query    | jsonb_path_query | jsonb_path_query 
-----------------------+------------------+------------------
 "Hello World-Foo Bar" | "STRAßE"         | "äöü abc"
(1 row)
WANT
)"
check iso 'SELECT jsonb_path_query('\''"a,b,c"'\'', '\''$.split_part(",", 2)'\''), jsonb_path_query('\''"a,b,c"'\'', '\''$.split_part(",", -1)'\''), jsonb_path_query('\''"a,b,c"'\'', '\''$.split_part(",", 9)'\''), jsonb_path_query('\''"abcabc"'\'', '\''$.replace("b", "XY")'\'')' "$(cat <<'WANT'
 jsonb_path_query | jsonb_path_query | jsonb_path_query | jsonb_path_query 
------------------+------------------+------------------+------------------
 "b"              | "c"              | ""               | "aXYcaXYc"
(1 row)
WANT
)"
check iso 'SELECT jsonb_path_query('\''["Ab", "cD"]'\'', '\''$.lower()'\''), jsonb_path_query('\''{"a": " x "}'\'', '\''$.a.btrim().upper()'\'')' "$(cat <<'WANT'
 jsonb_path_query | jsonb_path_query 
------------------+------------------
 "ab"             | "X"
 "cd"             | 
(2 rows)
WANT
)"
check iso 'SELECT jsonb_path_query('\''"a,b"'\'', '\''$.split_part(",", 0)'\'')' "$(cat <<'WANT'
ERROR:  field position of jsonpath item method .split_part() must not be zero
WANT
)"
check iso 'SELECT jsonb_path_query('\''"a,b"'\'', '\''$.split_part(",", 3000000000)'\'')' "$(cat <<'WANT'
ERROR:  field position of jsonpath item method .split_part() is out of range for type integer
WANT
)"
check iso 'SELECT jsonb_path_query('\''1'\'', '\''$.lower()'\'')' "$(cat <<'WANT'
ERROR:  jsonpath item method .lower() can only be applied to a string
WANT
)"
check iso 'SELECT jsonb_path_query('\''1'\'', '\''lax $.upper()'\'', silent => true), jsonb_path_exists('\''[1]'\'', '\''strict $.lower()'\'', silent => true)' "$(cat <<'WANT'
 jsonb_path_query | jsonb_path_exists 
------------------+-------------------
(0 rows)
WANT
)"
check iso 'SELECT jsonb_path_query('\''[1, "A"]'\'', '\''strict $[*].lower()'\'')' "$(cat <<'WANT'
ERROR:  jsonpath item method .lower() can only be applied to a string
WANT
)"
check iso 'SELECT '\''$.replace("a","b").split_part(",",-2).ltrim().rtrim("xy").btrim().lower().upper().initcap()'\''::jsonpath, '\''$.LOWER()'\''::jsonpath, '\''$.lower'\''::jsonpath, '\''$.split_part("a", +3)'\''::jsonpath' "$(cat <<'WANT'
                                          jsonpath                                           | jsonpath  | jsonpath  |      jsonpath       
---------------------------------------------------------------------------------------------+-----------+-----------+---------------------
 $.replace("a","b").split_part(",",-2).ltrim().rtrim("xy").btrim().lower().upper().initcap() | $.lower() | $."lower" | $.split_part("a",3)
(1 row)
WANT
)"
check iso 'SELECT '\''$.split_part("a", 1.5)'\''::jsonpath' "$(cat <<'WANT'
ERROR:  syntax error at or near "1.5" of jsonpath input
LINE 1: SELECT '$.split_part("a", 1.5)'::jsonpath
               ^
WANT
)"
check iso 'SELECT '\''$.replace("a")'\''::jsonpath' "$(cat <<'WANT'
ERROR:  syntax error at or near ")" of jsonpath input
LINE 1: SELECT '$.replace("a")'::jsonpath
               ^
WANT
)"
check iso 'SELECT '\''$.lower("a")'\''::jsonpath' "$(cat <<'WANT'
ERROR:  syntax error at or near """ of jsonpath input
LINE 1: SELECT '$.lower("a")'::jsonpath
               ^
WANT
)"
check iso 'SELECT json_array(SELECT 1 WHERE false), json_array(SELECT 1 WHERE false RETURNING jsonb), json_array(SELECT 1 WHERE false RETURNING text), json_array(SELECT x FROM generate_series(1, 3) x RETURNING jsonb)' "$(cat <<'WANT'
 json_array | json_array | json_array | json_array 
------------+------------+------------+------------
 []         | []         | []         | [1, 2, 3]
(1 row)
WANT
)"
check iso 'SELECT json_array(SELECT NULL::int), json_array(VALUES (1), (NULL), (2))' "$(cat <<'WANT'
 json_array | json_array 
------------+------------
 []         | [1, 2]
(1 row)
WANT
)"
check iso 'SELECT x, lag(x) IGNORE NULLS OVER w lag1, lag(x, 2) IGNORE NULLS OVER w lag2, lead(x) IGNORE NULLS OVER w lead1, lead(x, 2, -1) IGNORE NULLS OVER w lead2, lag(x, 0) IGNORE NULLS OVER w lag0, lag(x, -1) IGNORE NULLS OVER w lagm1, lag(x) RESPECT NULLS OVER w r FROM (VALUES (1, 10), (2, NULL), (3, 30), (4, NULL), (5, NULL), (6, 60), (7, 70)) v(i, x) WINDOW w AS (ORDER BY i) ORDER BY i' "$(cat <<'WANT'
 x  | lag1 | lag2 | lead1 | lead2 | lag0 | lagm1 | r  
----+------+------+-------+-------+------+-------+----
 10 |      |      |    30 |    60 |   10 |    30 |   
    |   10 |      |    30 |    60 |      |    30 | 10
 30 |   10 |      |    60 |    70 |   30 |    60 |   
    |   30 |   10 |    60 |    70 |      |    60 | 30
    |   30 |   10 |    60 |    70 |      |    60 |   
 60 |   30 |   10 |    70 |    -1 |   60 |    70 |   
 70 |   60 |   30 |       |    -1 |   70 |       | 60
(7 rows)
WANT
)"
check iso 'SELECT i, x, first_value(x) IGNORE NULLS OVER w fv, last_value(x) IGNORE NULLS OVER w lv, nth_value(x, 2) IGNORE NULLS OVER w n2, first_value(x) OVER w f, nth_value(x, 2) OVER w n FROM (VALUES (1, NULL), (2, 20), (3, NULL), (4, 40), (5, 50), (6, NULL)) v(i, x) WINDOW w AS (ORDER BY i ROWS BETWEEN 1 PRECEDING AND 2 FOLLOWING) ORDER BY i' "$(cat <<'WANT'
 i | x  | fv | lv | n2 | f  | n  
---+----+----+----+----+----+----
 1 |    | 20 | 20 |    |    | 20
 2 | 20 | 20 | 40 | 40 |    | 20
 3 |    | 20 | 50 | 40 | 20 |   
 4 | 40 | 40 | 50 | 50 |    | 40
 5 | 50 | 40 | 50 | 50 | 40 | 50
 6 |    | 50 | 50 |    | 50 |   
(6 rows)
WANT
)"
check iso 'SELECT i, first_value(i) OVER w fv, last_value(i) OVER w lv, nth_value(i, 2) OVER w n2 FROM generate_series(1, 5) i WINDOW w AS (ORDER BY i ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING EXCLUDE CURRENT ROW) ORDER BY i' "$(cat <<'WANT'
 i | fv | lv | n2 
---+----+----+----
 1 |  2 |  2 |   
 2 |  1 |  3 |  3
 3 |  2 |  4 |  4
 4 |  3 |  5 |  5
 5 |  4 |  4 |   
(5 rows)
WANT
)"
check iso 'SELECT i, g, first_value(i) OVER w fv, last_value(i) OVER w lv, nth_value(i, 2) OVER w n2 FROM (SELECT i, i / 2 g FROM generate_series(1, 6) i) s WINDOW w AS (ORDER BY g ROWS BETWEEN 2 PRECEDING AND 2 FOLLOWING EXCLUDE GROUP) ORDER BY i' "$(cat <<'WANT'
 i | g | fv | lv | n2 
---+---+----+----+----
 1 | 0 |  2 |  3 |  3
 2 | 1 |  1 |  4 |  4
 3 | 1 |  1 |  5 |  4
 4 | 2 |  2 |  6 |  3
 5 | 2 |  3 |  6 |  6
 6 | 3 |  4 |  5 |  5
(6 rows)
WANT
)"
check iso 'SELECT i, g, first_value(i) OVER w fv, last_value(i) OVER w lv, nth_value(i, 3) OVER w n3 FROM (SELECT i, i / 2 g FROM generate_series(1, 6) i) s WINDOW w AS (ORDER BY g ROWS BETWEEN 2 PRECEDING AND 2 FOLLOWING EXCLUDE TIES) ORDER BY i' "$(cat <<'WANT'
 i | g | fv | lv | n3 
---+---+----+----+----
 1 | 0 |  1 |  3 |  3
 2 | 1 |  1 |  4 |  4
 3 | 1 |  1 |  5 |  4
 4 | 2 |  2 |  6 |  4
 5 | 2 |  3 |  6 |  6
 6 | 3 |  4 |  6 |  6
(6 rows)
WANT
)"
check iso 'SELECT i, x, first_value(x) IGNORE NULLS OVER w fv, last_value(x) IGNORE NULLS OVER w lv FROM (VALUES (1, 1), (2, NULL), (3, 3)) v(i, x) WINDOW w AS (ORDER BY i ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING EXCLUDE CURRENT ROW) ORDER BY i' "$(cat <<'WANT'
 i | x | fv | lv 
---+---+----+----
 1 | 1 |    |   
 2 |   |  1 |  3
 3 | 3 |    |   
(3 rows)
WANT
)"
check iso 'SELECT row_number() IGNORE NULLS OVER () FROM generate_series(1, 2)' "$(cat <<'WANT'
ERROR:  function row_number does not allow RESPECT/IGNORE NULLS
WANT
)"
check iso 'SELECT rank() RESPECT NULLS OVER () FROM generate_series(1, 2) WHERE false' "$(cat <<'WANT'
 rank 
------
(0 rows)
WANT
)"
check iso 'SELECT ntile(2) RESPECT NULLS OVER () FROM generate_series(1, 2)' "$(cat <<'WANT'
ERROR:  function ntile does not allow RESPECT/IGNORE NULLS
WANT
)"
check iso 'SELECT sum(i) IGNORE NULLS OVER () FROM generate_series(1, 2) i' "$(cat <<'WANT'
ERROR:  aggregate functions do not accept RESPECT/IGNORE NULLS
LINE 1: SELECT sum(i) IGNORE NULLS OVER () FROM generate_series(1, 2...
               ^
WANT
)"
check iso 'SELECT sum(i) IGNORE NULLS FROM generate_series(1, 2) i' "$(cat <<'WANT'
ERROR:  aggregate functions do not accept RESPECT/IGNORE NULLS
LINE 1: SELECT sum(i) IGNORE NULLS FROM generate_series(1, 2) i
               ^
WANT
)"
check iso 'SELECT lower('\''a'\'') IGNORE NULLS' "$(cat <<'WANT'
ERROR:  RESPECT/IGNORE NULLS specified, but lower is not a window function
LINE 1: SELECT lower('a') IGNORE NULLS
               ^
WANT
)"
check iso 'SELECT lag(1) IGNORE NULLS' "$(cat <<'WANT'
ERROR:  window function lag requires an OVER clause
LINE 1: SELECT lag(1) IGNORE NULLS
               ^
WANT
)"
check iso 'SELECT 1 ignore' "$(cat <<'WANT'
ERROR:  syntax error at or near "ignore"
LINE 1: SELECT 1 ignore
                 ^
WANT
)"
check iso 'SELECT 1 respect, 2 AS ignore' "$(cat <<'WANT'
ERROR:  syntax error at or near "respect"
LINE 1: SELECT 1 respect, 2 AS ignore
                 ^
WANT
)"
check iso 'SELECT word, catcode, barelabel FROM pg_get_keywords() WHERE word IN ('\''ignore'\'', '\''respect'\'', '\''lsn'\'', '\''repack'\'', '\''wait'\'') ORDER BY word' "$(cat <<'WANT'
  word   | catcode | barelabel 
---------+---------+-----------
 ignore  | U       | f
 lsn     | U       | t
 repack  | U       | t
 respect | U       | f
 wait    | U       | t
(5 rows)
WANT
)"
check iso 'CREATE TEMP VIEW pg19_wv AS SELECT i, lag(i) IGNORE NULLS OVER (ORDER BY i) a, lag(i) RESPECT NULLS OVER (ORDER BY i) b FROM generate_series(1, 3) i; SELECT pg_get_viewdef('\''pg19_wv'\'') LIKE '\''%lag(i) IGNORE NULLS OVER (ORDER BY i) AS a,%'\'' a, pg_get_viewdef('\''pg19_wv'\'') NOT LIKE '\''%RESPECT%'\'' b; SELECT * FROM pg19_wv' "$(cat <<'WANT'
 a | b 
---+---
 t | t
(1 row)

 i | a | b 
---+---+---
 1 |   |  
 2 | 1 | 1
 3 | 2 | 2
(3 rows)
WANT
)"
check iso 'SELECT '\''{}'\'' IS JSON a, '\''[1'\'' IS JSON b, '\''{}'\'' IS JSON OBJECT c, '\''[]'\'' IS JSON ARRAY d, '\''1'\'' IS JSON SCALAR e, '\''"x"'\'' IS JSON VALUE f, '\''{}'\'' IS NOT JSON g, '\''[]'\'' IS NOT JSON OBJECT h, NULL IS JSON i' "$(cat <<'WANT'
 a | b | c | d | e | f | g | h | i 
---+---+---+---+---+---+---+---+---
 t | f | t | t | t | t | f | t | 
(1 row)
WANT
)"
check iso 'SELECT '\''{"a":1,"a":2}'\'' IS JSON WITH UNIQUE KEYS a, '\''{"a":1,"a":2}'\'' IS JSON b, '\''{"a":1,"a":2}'\''::json IS JSON WITH UNIQUE b2, '\''{"a":1,"a":2}'\''::jsonb IS JSON WITH UNIQUE KEYS c, '\''[{"a":1},{"a":2}]'\'' IS JSON ARRAY WITH UNIQUE KEYS d, '\''{"x":{"b":1,"b":1}}'\'' IS JSON OBJECT WITH UNIQUE KEYS e, '\''{"a":1}'\'' IS JSON WITHOUT UNIQUE KEYS f' "$(cat <<'WANT'
 a | b | b2 | c | d | e | f 
---+---+----+---+---+---+---
 f | t | f  | t | t | f | t
(1 row)
WANT
)"
check iso 'SELECT '\''\x7b7d'\''::bytea IS JSON OBJECT a, '\'' 1 '\'' IS JSON SCALAR b, '\'''\'' IS JSON c, '\''nul'\'' IS JSON SCALAR d, '\''"a"'\''::jsonb IS JSON SCALAR e, '\''[1]'\''::jsonb IS JSON SCALAR f, '\''null'\''::json IS JSON ARRAY g' "$(cat <<'WANT'
 a | b | c | d | e | f | g 
---+---+---+---+---+---+---
 t | t | f | f | t | f | f
(1 row)
WANT
)"
check iso 'SELECT '\''x'\''::varchar IS JSON a, '\''{}'\''::name IS JSON OBJECT b, '\''[]'\''::character(2) IS JSON ARRAY c' "$(cat <<'WANT'
 a | b | c 
---+---+---
 f | t | t
(1 row)
WANT
)"
check iso 'SELECT '\''\xff'\''::bytea IS JSON' "$(cat <<'WANT'
ERROR:  invalid byte sequence for encoding "UTF8": 0xff
WANT
)"
check iso 'SELECT 1 IS JSON' "$(cat <<'WANT'
ERROR:  cannot use type integer in IS JSON predicate
LINE 1: SELECT 1 IS JSON
               ^
WANT
)"
check iso 'SELECT '\''a'\''::"char" IS JSON' "$(cat <<'WANT'
ERROR:  cannot use type "char" in IS JSON predicate
LINE 1: SELECT 'a'::"char" IS JSON
               ^
WANT
)"
check iso 'SELECT now() IS NOT JSON' "$(cat <<'WANT'
ERROR:  cannot use type timestamp with time zone in IS JSON predicate
LINE 1: SELECT now() IS NOT JSON
               ^
WANT
)"
check iso 'CREATE DOMAIN pg19_jd AS text; CREATE DOMAIN pg19_jbd AS jsonb; CREATE DOMAIN pg19_id AS int; SELECT '\''{}'\''::pg19_jd IS JSON a, '\''[1'\''::pg19_jd IS JSON b, '\''{}'\''::pg19_jbd IS JSON OBJECT c, '\''{}'\''::pg19_jd IS JSON SCALAR d' "$(cat <<'WANT'
 a | b | c | d 
---+---+---+---
 t | f | t | f
(1 row)
WANT
)"
check iso 'SELECT 1::pg19_id IS JSON' "$(cat <<'WANT'
ERROR:  cannot use type pg19_id in IS JSON predicate
LINE 1: SELECT 1::pg19_id IS JSON
               ^
WANT
)"
check iso 'CREATE TEMP VIEW pg19_jv AS SELECT '\''{}'\''::text IS JSON a, '\''1'\'' IS NOT JSON SCALAR b, '\''[]'\''::jsonb IS JSON ARRAY WITH UNIQUE KEYS c, '\''{}'\''::json IS JSON VALUE WITHOUT UNIQUE d, NULL::text IS JSON e, ('\''{}'\'' IS JSON) = true f; SELECT pg_get_viewdef('\''pg19_jv'\'') LIKE '\''%(NOT (%IS JSON SCALAR)) AS b,%'\'' b, pg_get_viewdef('\''pg19_jv'\'') LIKE '\''%IS JSON ARRAY WITH UNIQUE KEYS) AS c,%'\'' c, pg_get_viewdef('\''pg19_jv'\'') LIKE '\''%::json IS JSON) AS d,%'\'' OR pg_get_viewdef('\''pg19_jv'\'') LIKE '\''%AS pg_catalog.json) IS JSON) AS d,%'\'' d; SELECT * FROM pg19_jv' "$(cat <<'WANT'
 b | c | d 
---+---+---
 t | t | t
(1 row)

 a | b | c | d | e | f 
---+---+---+---+---+---
 t | f | t | t |   | t
(1 row)
WANT
)"
check iso 'SELECT x IS JSON OBJECT, count(*) FROM (VALUES ('\''{}'\''), ('\''[]'\''), ('\''{"k":1}'\''), (NULL)) v(x) GROUP BY 1 ORDER BY 1' "$(cat <<'WANT'
 ?column? | count 
----------+-------
 f        |     1
 t        |     2
          |     1
(3 rows)
WANT
)"
check iso 'DROP DOMAIN pg19_jd, pg19_jbd, pg19_id' "$(cat <<'WANT'

WANT
)"
# ON CONFLICT DO SELECT, and EXPLAIN's conflict lines
check iso 'CREATE TABLE pg19_oc (k int PRIMARY KEY, v text, u int UNIQUE)' "$(cat <<'WANT'

WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''a'\'', 10)' "$(cat <<'WANT'

WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 11), (2, '\''c'\'', 12) ON CONFLICT (k) DO SELECT RETURNING *' "$(cat <<'WANT'
 k | v | u  
---+---+----
 1 | a | 10
 2 | c | 12
(2 rows)
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 13) ON CONFLICT (k) DO SELECT WHERE pg19_oc.v = '\''zz'\'' RETURNING *' "$(cat <<'WANT'
 k | v | u 
---+---+---
(0 rows)
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 13) ON CONFLICT (k) DO SELECT FOR UPDATE WHERE excluded.v = '\''b'\'' RETURNING k, v' "$(cat <<'WANT'
 k | v 
---+---
 1 | a
(1 row)
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 13) ON CONFLICT (k) DO SELECT WHERE pg19_oc.v = '\''a'\'' RETURNING *, excluded.v' "$(cat <<'WANT'
ERROR:  invalid reference to FROM-clause entry for table "excluded"
LINE 1: ... (k) DO SELECT WHERE pg19_oc.v = 'a' RETURNING *, excluded.v
                                                             ^
DETAIL:  There is an entry for table "excluded", but it cannot be referenced from this part of the query.
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 13) ON CONFLICT DO SELECT RETURNING k' "$(cat <<'WANT'
ERROR:  ON CONFLICT DO SELECT requires inference specification or constraint name
LINE 1: INSERT INTO pg19_oc VALUES (1, 'b', 13) ON CONFLICT DO SELEC...
                                                ^
HINT:  For example, ON CONFLICT (column_name).
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 13) ON CONFLICT (k) DO SELECT' "$(cat <<'WANT'
ERROR:  ON CONFLICT DO SELECT requires a RETURNING clause
LINE 1: INSERT INTO pg19_oc VALUES (1, 'b', 13) ON CONFLICT (k) DO S...
                                                ^
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 13) ON CONFLICT DO SELECT' "$(cat <<'WANT'
ERROR:  ON CONFLICT DO SELECT requires a RETURNING clause
LINE 1: INSERT INTO pg19_oc VALUES (1, 'b', 13) ON CONFLICT DO SELEC...
                                                ^
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 13) ON CONFLICT (k) DO SELECT FOR NO KEY UPDATE RETURNING u' "$(cat <<'WANT'
 u  
----
 10
(1 row)
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 13) ON CONFLICT (k) DO SELECT FOR KEY SHARE RETURNING u' "$(cat <<'WANT'
 u  
----
 10
(1 row)
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 13) ON CONFLICT (k) DO SELECT FOR SHARE RETURNING u' "$(cat <<'WANT'
 u  
----
 10
(1 row)
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''b'\'', 13) ON CONFLICT (k) DO SELECT FOR UPDATE OF pg19_oc RETURNING u' "$(cat <<'WANT'
ERROR:  syntax error at or near "OF"
LINE 1: ...(1, 'b', 13) ON CONFLICT (k) DO SELECT FOR UPDATE OF pg19_oc...
                                                             ^
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (1, '\''x'\'', 20), (1, '\''y'\'', 21) ON CONFLICT (k) DO SELECT RETURNING *' "$(cat <<'WANT'
 k | v | u  
---+---+----
 1 | a | 10
 1 | a | 10
(2 rows)
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (3, '\''x'\'', 30), (3, '\''y'\'', 31) ON CONFLICT (k) DO SELECT RETURNING *' "$(cat <<'WANT'
 k | v | u  
---+---+----
 3 | x | 30
 3 | x | 30
(2 rows)
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (9, '\''q'\'', 10) ON CONFLICT ON CONSTRAINT pg19_oc_u_key DO SELECT RETURNING k, v' "$(cat <<'WANT'
 k | v 
---+---
 1 | a
(1 row)
WANT
)"
check iso 'INSERT INTO pg19_oc VALUES (9, '\''q'\'', 10) ON CONFLICT (u) DO SELECT WHERE pg19_oc.k > 5 RETURNING k' "$(cat <<'WANT'
 k 
---
(0 rows)
WANT
)"
check iso 'WITH s AS (INSERT INTO pg19_oc VALUES (2, '\''n'\'', 99), (4, '\''d'\'', 40) ON CONFLICT (k) DO SELECT RETURNING k, v) SELECT * FROM s ORDER BY k' "$(cat <<'WANT'
 k | v 
---+---
 2 | c
 4 | d
(2 rows)
WANT
)"
check iso 'EXPLAIN (COSTS OFF) INSERT INTO pg19_oc VALUES (1, '\''b'\'') ON CONFLICT DO NOTHING' "$(cat <<'WANT'
           QUERY PLAN           
--------------------------------
 Insert on pg19_oc
   Conflict Resolution: NOTHING
   ->  Result
(3 rows)
WANT
)"
check iso 'EXPLAIN (COSTS OFF) INSERT INTO pg19_oc VALUES (1, '\''b'\'') ON CONFLICT (k) DO NOTHING' "$(cat <<'WANT'
                QUERY PLAN                
------------------------------------------
 Insert on pg19_oc
   Conflict Resolution: NOTHING
   Conflict Arbiter Indexes: pg19_oc_pkey
   ->  Result
(4 rows)
WANT
)"
check iso 'EXPLAIN (COSTS OFF) INSERT INTO pg19_oc VALUES (1, '\''b'\'') ON CONFLICT ON CONSTRAINT pg19_oc_u_key DO NOTHING' "$(cat <<'WANT'
                QUERY PLAN                 
-------------------------------------------
 Insert on pg19_oc
   Conflict Resolution: NOTHING
   Conflict Arbiter Indexes: pg19_oc_u_key
   ->  Result
(4 rows)
WANT
)"
check iso 'EXPLAIN (COSTS OFF) INSERT INTO pg19_oc VALUES (1, '\''b'\'') ON CONFLICT (k) DO UPDATE SET v = excluded.v WHERE pg19_oc.v <> excluded.v' "$(cat <<'WANT'
                  QUERY PLAN                  
----------------------------------------------
 Insert on pg19_oc
   Conflict Resolution: UPDATE
   Conflict Arbiter Indexes: pg19_oc_pkey
   Conflict Filter: (pg19_oc.v <> excluded.v)
   ->  Result
(5 rows)
WANT
)"
check iso 'EXPLAIN (COSTS OFF) INSERT INTO pg19_oc VALUES (1, '\''b'\'') ON CONFLICT (k) DO SELECT WHERE excluded.v = '\''x'\'' RETURNING *' "$(cat <<'WANT'
                 QUERY PLAN                  
---------------------------------------------
 Insert on pg19_oc
   Conflict Resolution: SELECT
   Conflict Arbiter Indexes: pg19_oc_pkey
   Conflict Filter: (excluded.v = 'x'::text)
   ->  Result
(5 rows)
WANT
)"
check iso 'EXPLAIN (COSTS OFF) INSERT INTO pg19_oc VALUES (1, '\''b'\'') ON CONFLICT (k) DO SELECT FOR KEY SHARE RETURNING *' "$(cat <<'WANT'
                 QUERY PLAN                  
---------------------------------------------
 Insert on pg19_oc
   Conflict Resolution: SELECT FOR KEY SHARE
   Conflict Arbiter Indexes: pg19_oc_pkey
   ->  Result
(4 rows)
WANT
)"
check iso 'EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF, BUFFERS OFF) INSERT INTO pg19_oc VALUES (1, '\''b'\''), (7, '\''c'\'') ON CONFLICT (k) DO SELECT WHERE pg19_oc.v = '\''zz'\'' RETURNING *' "$(cat <<'WANT'
                         QUERY PLAN                         
------------------------------------------------------------
 Insert on pg19_oc (actual rows=1.00 loops=1)
   Conflict Resolution: SELECT
   Conflict Arbiter Indexes: pg19_oc_pkey
   Conflict Filter: (pg19_oc.v = 'zz'::text)
   Rows Removed by Conflict Filter: 1
   Tuples Inserted: 1
   Conflicting Tuples: 1
   ->  Values Scan on "*VALUES*" (actual rows=2.00 loops=1)
(8 rows)
WANT
)"
check iso 'EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF, BUFFERS OFF) INSERT INTO pg19_oc VALUES (1, '\''b'\'') ON CONFLICT (k) DO NOTHING' "$(cat <<'WANT'
                  QUERY PLAN                  
----------------------------------------------
 Insert on pg19_oc (actual rows=0.00 loops=1)
   Conflict Resolution: NOTHING
   Conflict Arbiter Indexes: pg19_oc_pkey
   Tuples Inserted: 0
   Conflicting Tuples: 1
   ->  Result (actual rows=1.00 loops=1)
(6 rows)
WANT
)"
check iso 'SELECT * FROM pg19_oc ORDER BY k' "$(cat <<'WANT'
 k | v | u  
---+---+----
 1 | a | 10
 2 | c | 12
 3 | x | 30
 4 | d | 40
 7 | c |   
(5 rows)
WANT
)"
check iso 'DROP TABLE pg19_oc' "$(cat <<'WANT'

WANT
)"
# regrole and regdatabase
check iso 'CREATE ROLE pg19_r' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE ROLE "Pg19 Mixed"' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT '\''postgres'\''::regdatabase a, '\'' postgres '\''::regdatabase b, '\''pg19_r'\''::regrole c, '\''"Pg19 Mixed"'\''::regrole d, 0::regrole e, 0::regdatabase f, '\''-'\''::regrole g, '\''-'\''::regdatabase h' "$(cat <<'WANT'
    a     |    b     |   c    |      d       | e | f | g | h 
----------+----------+--------+--------------+---+---+---+---
 postgres | postgres | pg19_r | "Pg19 Mixed" | - | - | - | -
(1 row)
WANT
)"
check iso 'SELECT '\''postgres'\''::regdatabase::oid = (SELECT oid FROM pg_database WHERE datname = '\''postgres'\'') a, '\''pg19_r'\''::regrole::oid = (SELECT oid FROM pg_roles WHERE rolname = '\''pg19_r'\'') b, '\''pg19_r'\''::regrole = '\''pg19_r'\''::regrole c' "$(cat <<'WANT'
 a | b | c 
---+---+---
 t | t | t
(1 row)
WANT
)"
check iso 'SELECT (SELECT oid FROM pg_database WHERE datname = '\''postgres'\'')::regdatabase a, (SELECT oid FROM pg_roles WHERE rolname = '\''pg19_r'\'')::regrole b, '\''postgres'\''::regdatabase::text c, '\''pg19_r'\''::regrole::text d' "$(cat <<'WANT'
    a     |   b    |    c     |   d    
----------+--------+----------+--------
 postgres | pg19_r | postgres | pg19_r
(1 row)
WANT
)"
check iso 'SELECT to_regdatabase('\''postgres'\'') a, to_regdatabase('\''nope'\'') b, to_regrole('\''pg19_r'\'') c, to_regrole('\''nope'\'') d, pg_typeof(to_regrole('\''pg19_r'\'')) e, pg_typeof(to_regdatabase('\''postgres'\'')) f' "$(cat <<'WANT'
    a     | b |   c    | d |    e    |      f      
----------+---+--------+---+---------+-------------
 postgres |   | pg19_r |   | regrole | regdatabase
(1 row)
WANT
)"
check iso 'SELECT '\''{postgres}'\''::regdatabase[] a, '\''{pg19_r,"Pg19 Mixed"}'\''::regrole[] b' "$(cat <<'WANT'
ERROR:  invalid name syntax
LINE 1: SELECT '{postgres}'::regdatabase[] a, '{pg19_r,"Pg19 Mixed"}...
                                              ^
WANT
)"
check iso 'SELECT '\''nope'\''::regdatabase' "$(cat <<'WANT'
ERROR:  database "nope" does not exist
LINE 1: SELECT 'nope'::regdatabase
               ^
WANT
)"
check iso 'SELECT '\''nope'\''::regrole' "$(cat <<'WANT'
ERROR:  role "nope" does not exist
LINE 1: SELECT 'nope'::regrole
               ^
WANT
)"
check iso 'SELECT '\''a.b'\''::regrole' "$(cat <<'WANT'
ERROR:  invalid name syntax
LINE 1: SELECT 'a.b'::regrole
               ^
WANT
)"
check iso 'SELECT '\''a.b'\''::regdatabase' "$(cat <<'WANT'
ERROR:  invalid name syntax
LINE 1: SELECT 'a.b'::regdatabase
               ^
WANT
)"
check iso 'SELECT '\''Pg19 Mixed'\''::regrole' "$(cat <<'WANT'
ERROR:  invalid name syntax
LINE 1: SELECT 'Pg19 Mixed'::regrole
               ^
WANT
)"
check iso 'SELECT '\''postgres'\''::regdatabase::regrole' "$(cat <<'WANT'
ERROR:  cannot cast type regdatabase to regrole
LINE 1: SELECT 'postgres'::regdatabase::regrole
                                      ^
WANT
)"
check iso 'SELECT typname, typcategory, typlen, typinput::text, typoutput::text, typreceive::text, typsend::text FROM pg_type WHERE typname IN ('\''regrole'\'', '\''regdatabase'\'', '\''_regrole'\'', '\''_regdatabase'\'') ORDER BY 1' "$(cat <<'WANT'
   typname    | typcategory | typlen |   typinput    |   typoutput    |   typreceive    |     typsend     
--------------+-------------+--------+---------------+----------------+-----------------+-----------------
 _regdatabase | A           |     -1 | array_in      | array_out      | array_recv      | array_send
 _regrole     | A           |     -1 | array_in      | array_out      | array_recv      | array_send
 regdatabase  | N           |      4 | regdatabasein | regdatabaseout | regdatabaserecv | regdatabasesend
 regrole      | N           |      4 | regrolein     | regroleout     | regrolerecv     | regrolesend
(4 rows)
WANT
)"
check iso 'SELECT format_type('\''regdatabase'\''::regtype, NULL) a, format_type('\''_regrole'\''::regtype, NULL) b, '\''regdatabase'\''::regtype c' "$(cat <<'WANT'
      a      |     b     |      c      
-------------+-----------+-------------
 regdatabase | regrole[] | regdatabase
(1 row)
WANT
)"
check iso 'SELECT to_json('\''pg19_r'\''::regrole) a, to_jsonb('\''postgres'\''::regdatabase) b' "$(cat <<'WANT'
    a     |     b      
----------+------------
 "pg19_r" | "postgres"
(1 row)
WANT
)"
check iso 'CREATE TEMP VIEW pg19_rv AS SELECT '\''pg19_r'\''::regrole r, '\''postgres'\''::regdatabase d; SELECT * FROM pg19_rv; SELECT pg_get_viewdef('\''pg19_rv'\'') LIKE '\''%'\'''\''pg19_r'\'''\''::regrole%'\'' a, pg_get_viewdef('\''pg19_rv'\'') LIKE '\''%'\'''\''postgres'\'''\''::regdatabase%'\'' b' "$(cat <<'WANT'
ERROR:  constant of the type regrole cannot be used here
WANT
)"
check iso 'DROP ROLE pg19_r, "Pg19 Mixed"' "$(cat <<'WANT'

WANT
)"
# COPY's FORMAT json and FORCE_ARRAY, HEADER n, ON_ERROR SET_NULL, and system columns refused in COPY FROM's WHERE
check iso 'CREATE TABLE pg19_cj (a int, b text, c jsonb, d float8, e bool, f int[], g timestamptz, h numeric, i bytea)' "$(cat <<'WANT'

WANT
)"
check iso 'INSERT INTO pg19_cj VALUES (1, '\''x"y'\'', '\''{"k":[1,2]}'\'', 1.5, true, '\''{1,2}'\'', '\''2026-01-02 03:04:05+00'\'', 1.50, '\''\x0102'\''), (2, null, null, '\''NaN'\'', false, null, null, '\''NaN'\'', null), (3, e'\''tab\there\nnl\\'\'', '\''"s"'\'', '\''Infinity'\'', null, '\''{}'\'', '\''infinity'\'', 12345678901234567890.5, '\''\x'\'')' "$(cat <<'WANT'

WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json)' "$(cat <<'WANT'
{"a":1,"b":"x\"y","c":{"k": [1, 2]},"d":1.5,"e":true,"f":[1,2],"g":"2026-01-02T03:04:05+00:00","h":1.50,"i":"\\x0102"}
{"a":2,"b":null,"c":null,"d":"NaN","e":false,"f":null,"g":null,"h":"NaN","i":null}
{"a":3,"b":"tab\there\nnl\\","c":"s","d":"Infinity","e":null,"f":[],"g":"infinity","h":12345678901234567890.5,"i":"\\x"}
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, FORCE_ARRAY)' "$(cat <<'WANT'
[
 {"a":1,"b":"x\"y","c":{"k": [1, 2]},"d":1.5,"e":true,"f":[1,2],"g":"2026-01-02T03:04:05+00:00","h":1.50,"i":"\\x0102"}
,{"a":2,"b":null,"c":null,"d":"NaN","e":false,"f":null,"g":null,"h":"NaN","i":null}
,{"a":3,"b":"tab\there\nnl\\","c":"s","d":"Infinity","e":null,"f":[],"g":"infinity","h":12345678901234567890.5,"i":"\\x"}
]
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, FORCE_ARRAY false)' "$(cat <<'WANT'
{"a":1,"b":"x\"y","c":{"k": [1, 2]},"d":1.5,"e":true,"f":[1,2],"g":"2026-01-02T03:04:05+00:00","h":1.50,"i":"\\x0102"}
{"a":2,"b":null,"c":null,"d":"NaN","e":false,"f":null,"g":null,"h":"NaN","i":null}
{"a":3,"b":"tab\there\nnl\\","c":"s","d":"Infinity","e":null,"f":[],"g":"infinity","h":12345678901234567890.5,"i":"\\x"}
WANT
)"
check iso 'COPY (SELECT a, b FROM pg19_cj WHERE a = 1) TO STDOUT (FORMAT json, FORCE_ARRAY true)' "$(cat <<'WANT'
[
 {"a":1,"b":"x\"y"}
]
WANT
)"
check iso 'COPY (SELECT 1 WHERE false) TO STDOUT (FORMAT json, FORCE_ARRAY)' "$(cat <<'WANT'
[
]
WANT
)"
check iso 'COPY (SELECT 1 WHERE false) TO STDOUT (FORMAT json)' "$(cat <<'WANT'

WANT
)"
check iso 'COPY (SELECT a AS "A b", b AS "a" FROM pg19_cj WHERE a = 1) TO STDOUT (FORMAT json)' "$(cat <<'WANT'
{"A b":1,"a":"x\"y"}
WANT
)"
check iso 'COPY pg19_cj (a, c) TO STDOUT (FORMAT json)' "$(cat <<'WANT'
{"a":1,"c":{"k": [1, 2]}}
{"a":2,"c":null}
{"a":3,"c":"s"}
WANT
)"
check iso 'COPY pg19_cj TO STDOUT JSON' "$(cat <<'WANT'
{"a":1,"b":"x\"y","c":{"k": [1, 2]},"d":1.5,"e":true,"f":[1,2],"g":"2026-01-02T03:04:05+00:00","h":1.50,"i":"\\x0102"}
{"a":2,"b":null,"c":null,"d":"NaN","e":false,"f":null,"g":null,"h":"NaN","i":null}
{"a":3,"b":"tab\there\nnl\\","c":"s","d":"Infinity","e":null,"f":[],"g":"infinity","h":12345678901234567890.5,"i":"\\x"}
WANT
)"
check iso 'COPY pg19_cj (a) TO STDOUT WITH (FORMAT '\''json'\'')' "$(cat <<'WANT'
{"a":1}
{"a":2}
{"a":3}
WANT
)"
check iso 'COPY (SELECT row(1,'\''a'\'') r, array[row(1,2)] ar, 1::int2 s, 2::float4 f, '\''a'\''::char(3) c, '\''12:00'\''::time t, '\''2026-01-01'\''::date d, '\''1 day'\''::interval i, '\''[1, 2]'\''::json j, null::json nj, '\''Infinity'\''::numeric ni, '\''-Infinity'\''::float8 fi, '\''{"a":{"b":1}}'\''::jsonb jb, array['\''a'\'',null] ta, '\''{{1,2},{3,4}}'\''::int[] ma, '\''{"[1,2]"}'\''::json[] ja) TO STDOUT (FORMAT json)' "$(cat <<'WANT'
{"r":{"f1":1,"f2":"a"},"ar":[{"f1":1,"f2":2}],"s":1,"f":2,"c":"a  ","t":"12:00:00","d":"2026-01-01","i":"1 day","j":[1, 2],"nj":null,"ni":"Infinity","fi":"-Infinity","jb":{"a": {"b": 1}},"ta":["a",null],"ma":[[1,2],[3,4]],"ja":[[1,2]]}
WANT
)"
check iso 'COPY (SELECT 1 a, 1 a) TO STDOUT (FORMAT json)' "$(cat <<'WANT'
{"a":1,"a":1}
WANT
)"
check iso 'COPY (SELECT 1) TO STDOUT (FORMAT json)' "$(cat <<'WANT'
{"?column?":1}
WANT
)"
check iso 'COPY (SELECT 1 AS "x\y", '\''é'\'' AS "é", e'\''\x01'\'' AS c, '\''a/b'\'' AS d) TO STDOUT (FORMAT json)' "$(cat <<'WANT'
{"x\\y":1,"é":"é","c":"\u0001","d":"a/b"}
WANT
)"
check iso 'COPY (SELECT '\''pg_class'\''::regclass r, '\''int4'\''::regtype t, '\''pg_catalog.lower(text)'\''::regprocedure p) TO STDOUT (FORMAT json)' "$(cat <<'WANT'
{"r":"pg_class","t":"integer","p":"lower(text)"}
WANT
)"
check iso 'COPY (SELECT '\''pg_class'\''::regclass r, '\''int4'\''::regtype t) TO STDOUT' "$(cat <<'WANT'
pg_class	integer
WANT
)"
check iso 'COPY (SELECT 1/0 x) TO STDOUT (FORMAT json, FORCE_ARRAY)' "$(cat <<'WANT'
ERROR:  division by zero
WANT
)"
check iso 'COPY pg19_cj FROM STDIN (FORMAT json)' "$(cat <<'WANT'
ERROR:  COPY FORMAT JSON is not supported for COPY FROM
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, HEADER)' "$(cat <<'WANT'
ERROR:  cannot specify HEADER in JSON mode
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, HEADER false)' "$(cat <<'WANT'
{"a":1,"b":"x\"y","c":{"k": [1, 2]},"d":1.5,"e":true,"f":[1,2],"g":"2026-01-02T03:04:05+00:00","h":1.50,"i":"\\x0102"}
{"a":2,"b":null,"c":null,"d":"NaN","e":false,"f":null,"g":null,"h":"NaN","i":null}
{"a":3,"b":"tab\there\nnl\\","c":"s","d":"Infinity","e":null,"f":[],"g":"infinity","h":12345678901234567890.5,"i":"\\x"}
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, DELIMITER '\'','\'')' "$(cat <<'WANT'
ERROR:  cannot specify DELIMITER in JSON mode
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, NULL '\''x'\'')' "$(cat <<'WANT'
ERROR:  cannot specify NULL in JSON mode
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, DEFAULT '\''x'\'')' "$(cat <<'WANT'
ERROR:  cannot specify DEFAULT in JSON mode
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT csv, FORCE_ARRAY)' "$(cat <<'WANT'
ERROR:  COPY FORCE_ARRAY can only be used with JSON mode
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT text, FORCE_ARRAY false)' "$(cat <<'WANT'
1	x"y	{"k": [1, 2]}	1.5	t	{1,2}	2026-01-02 03:04:05+00	1.50	\\x0102
2	\N	\N	NaN	f	\N	\N	NaN	\N
3	tab\there\nnl\\	"s"	Infinity	\N	{}	infinity	12345678901234567890.5	\\x
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORCE_ARRAY)' "$(cat <<'WANT'
ERROR:  COPY FORCE_ARRAY can only be used with JSON mode
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, FORCE_QUOTE *)' "$(cat <<'WANT'
ERROR:  COPY FORCE_QUOTE requires CSV mode
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, FORCE_NULL (a))' "$(cat <<'WANT'
ERROR:  COPY FORCE_NULL requires CSV mode
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, QUOTE '\''"'\'')' "$(cat <<'WANT'
ERROR:  COPY QUOTE requires CSV mode
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, ESCAPE '\''"'\'')' "$(cat <<'WANT'
ERROR:  COPY ESCAPE requires CSV mode
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, ON_ERROR ignore)' "$(cat <<'WANT'
ERROR:  COPY ON_ERROR cannot be used with COPY TO
LINE 1: COPY pg19_cj TO STDOUT (FORMAT json, ON_ERROR ignore)
                                             ^
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, FORCE_ARRAY '\''maybe'\'')' "$(cat <<'WANT'
ERROR:  force_array requires a Boolean value
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, FORCE_ARRAY, FORCE_ARRAY)' "$(cat <<'WANT'
ERROR:  conflicting or redundant options
LINE 1: COPY pg19_cj TO STDOUT (FORMAT json, FORCE_ARRAY, FORCE_ARRA...
                                                          ^
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT json, FREEZE)' "$(cat <<'WANT'
ERROR:  COPY FREEZE cannot be used with COPY TO
WANT
)"
check iso 'COPY pg19_cj FROM STDIN (FORMAT json, FREEZE)' "$(cat <<'WANT'
ERROR:  COPY FORMAT JSON is not supported for COPY FROM
WANT
)"
check iso 'COPY pg19_cj TO STDOUT (FORMAT jsonl)' "$(cat <<'WANT'
ERROR:  COPY format "jsonl" not recognized
LINE 1: COPY pg19_cj TO STDOUT (FORMAT jsonl)
                                ^
WANT
)"
check iso 'CREATE VIEW pg19_cv AS SELECT 1 a' "$(cat <<'WANT'

WANT
)"
check iso 'COPY pg19_cv TO STDOUT' "$(cat <<'WANT'
ERROR:  cannot copy from view "pg19_cv"
HINT:  Try the COPY (SELECT ...) TO variant.
WANT
)"
check iso 'CREATE MATERIALIZED VIEW pg19_cmv AS SELECT 1 a WITH NO DATA' "$(cat <<'WANT'

WANT
)"
check iso 'COPY pg19_cmv TO STDOUT' "$(cat <<'WANT'
ERROR:  cannot copy from unpopulated materialized view "pg19_cmv"
HINT:  Use the REFRESH MATERIALIZED VIEW command.
WANT
)"
check iso 'REFRESH MATERIALIZED VIEW pg19_cmv' "$(cat <<'WANT'

WANT
)"
check iso 'COPY pg19_cmv TO STDOUT (FORMAT json)' "$(cat <<'WANT'
{"a":1}
WANT
)"
check iso 'CREATE SEQUENCE pg19_cs' "$(cat <<'WANT'

WANT
)"
check iso 'COPY pg19_cs TO STDOUT' "$(cat <<'WANT'
ERROR:  cannot copy from sequence "pg19_cs"
WANT
)"
check iso 'CREATE TABLE pg19_ch (a int, b text)' "$(cat <<'WANT'

WANT
)"
checkin 'COPY pg19_ch FROM STDIN (HEADER 2)' 'x\ny\n1\tone\n' "$(cat <<'WANT'

WANT
)"
checkin 'COPY pg19_ch FROM STDIN (FORMAT csv, HEADER 3)' 'h1\n"h2\nstill h2"\nh3\n2,two\n' "$(cat <<'WANT'

WANT
)"
checkin 'COPY pg19_ch FROM STDIN (HEADER 0)' '3\tthree\n' "$(cat <<'WANT'

WANT
)"
checkin 'COPY pg19_ch FROM STDIN (HEADER '\''1'\'')' 'h\n4\tfour\n' "$(cat <<'WANT'

WANT
)"
checkin 'COPY pg19_ch FROM STDIN (HEADER on)' 'h\n5\tfive\n' "$(cat <<'WANT'

WANT
)"
checkin 'COPY pg19_ch FROM STDIN (HEADER 5)' 'a\nb\n' "$(cat <<'WANT'

WANT
)"
checkin 'COPY pg19_ch FROM STDIN (HEADER 2)' 'h\nh\n7\n' "$(cat <<'WANT'
ERROR:  missing data for column "b"
CONTEXT:  COPY pg19_ch, line 3: "7"
WANT
)"
checkin 'COPY pg19_ch FROM STDIN (HEADER 2)' 'h\nh\nx\tseven\n' "$(cat <<'WANT'
ERROR:  invalid input syntax for type integer: "x"
CONTEXT:  COPY pg19_ch, line 3, column a: "x"
WANT
)"
check iso 'COPY pg19_ch FROM STDIN (HEADER -1)' "$(cat <<'WANT'
ERROR:  a negative integer value cannot be specified for header
WANT
)"
check iso 'COPY pg19_ch FROM STDIN (HEADER '\''-2'\'')' "$(cat <<'WANT'
ERROR:  a negative integer value cannot be specified for header
WANT
)"
check iso 'COPY pg19_ch FROM STDIN (HEADER 1.5)' "$(cat <<'WANT'
ERROR:  header requires a Boolean value, an integer value greater than or equal to zero, or the string "match"
WANT
)"
check iso 'COPY pg19_ch FROM STDIN (HEADER '\''yes'\'')' "$(cat <<'WANT'
ERROR:  header requires a Boolean value, an integer value greater than or equal to zero, or the string "match"
WANT
)"
check iso 'COPY pg19_ch FROM STDIN (HEADER 3000000000)' "$(cat <<'WANT'
ERROR:  header requires a Boolean value, an integer value greater than or equal to zero, or the string "match"
WANT
)"
check iso 'COPY pg19_ch TO STDOUT (HEADER 2)' "$(cat <<'WANT'
ERROR:  cannot use multi-line header in COPY TO
WANT
)"
check iso 'COPY pg19_ch TO STDOUT (HEADER 1)' "$(cat <<'WANT'
a	b
1	one
2	two
3	three
4	four
5	five
WANT
)"
check iso 'COPY pg19_ch TO STDOUT (FORMAT csv, HEADER 0)' "$(cat <<'WANT'
1,one
2,two
3,three
4,four
5,five
WANT
)"
check iso 'COPY pg19_ch TO STDOUT (HEADER '\''match'\'')' "$(cat <<'WANT'
ERROR:  cannot use "match" with HEADER in COPY TO
WANT
)"
check iso 'COPY pg19_ch TO STDOUT (FORMAT binary, HEADER 2)' "$(cat <<'WANT'
ERROR:  cannot use multi-line header in COPY TO
WANT
)"
check iso 'SELECT * FROM pg19_ch ORDER BY a' "$(cat <<'WANT'
 a |   b   
---+-------
 1 | one
 2 | two
 3 | three
 4 | four
 5 | five
(5 rows)
WANT
)"
check iso 'COPY pg19_ch FROM STDIN WHERE xmin = '\''0'\''' "$(cat <<'WANT'
ERROR:  system columns are not supported in COPY FROM WHERE conditions
DETAIL:  Column "xmin" is a system column.
WANT
)"
check iso 'COPY pg19_ch FROM STDIN WHERE ctid IS NULL' "$(cat <<'WANT'
ERROR:  system columns are not supported in COPY FROM WHERE conditions
DETAIL:  Column "ctid" is a system column.
WANT
)"
check iso 'COPY pg19_ch FROM STDIN WHERE pg19_ch.tableoid > 0' "$(cat <<'WANT'
ERROR:  system columns are not supported in COPY FROM WHERE conditions
DETAIL:  Column "tableoid" is a system column.
WANT
)"
check iso 'COPY pg19_ch FROM STDIN WHERE pg19_ch.cmax = '\''0'\''' "$(cat <<'WANT'
ERROR:  system columns are not supported in COPY FROM WHERE conditions
DETAIL:  Column "cmax" is a system column.
WANT
)"
checkin 'COPY pg19_ch FROM STDIN WHERE a > 100' '1\tskipped\n101\tkept\n' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT * FROM pg19_ch WHERE a > 100' "$(cat <<'WANT'
  a  |  b   
-----+------
 101 | kept
(1 row)
WANT
)"
check iso 'CREATE DOMAIN pg19_dnn AS int NOT NULL' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE DOMAIN pg19_dck AS int CHECK (VALUE > 0)' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE TABLE pg19_sn (a int, b date, c pg19_dck, d text)' "$(cat <<'WANT'

WANT
)"
checkin 'COPY pg19_sn FROM STDIN (ON_ERROR set_null)' '1\t2026-01-01\t1\tx\nzz\tbad\t2\ty\n3\t2026-02-30\t3\tz\n' "$(cat <<'WANT'
NOTICE:  in 2 rows, columns were set to null due to data type incompatibility
WANT
)"
checkin 'COPY pg19_sn FROM STDIN (ON_ERROR SET_NULL, LOG_VERBOSITY verbose)' 'q\t\\N\t4\tw\nr\t2026-01-01\ts\tv\n' "$(cat <<'WANT'
NOTICE:  setting to null due to data type incompatibility at line 1 for column "a": "q"
NOTICE:  setting to null due to data type incompatibility at line 2 for column "a": "r"
NOTICE:  setting to null due to data type incompatibility at line 2 for column "c": "s"
NOTICE:  in 2 rows, columns were set to null due to data type incompatibility
WANT
)"
checkin 'COPY pg19_sn FROM STDIN (ON_ERROR set_null, LOG_VERBOSITY silent)' 'q\tq\t5\tw\n' "$(cat <<'WANT'

WANT
)"
checkin 'COPY pg19_sn FROM STDIN (ON_ERROR set_null, FORMAT csv)' 'x,y,6,"z"\n' "$(cat <<'WANT'
NOTICE:  in 1 row, columns were set to null due to data type incompatibility
WANT
)"
checkin 'COPY pg19_sn FROM STDIN (ON_ERROR set_null)' '7\t2026-01-01\t-1\tx\n' "$(cat <<'WANT'
NOTICE:  in 1 row, columns were set to null due to data type incompatibility
WANT
)"
checkin 'COPY pg19_sn FROM STDIN (ON_ERROR set_null)' '8\t2026-01-01\n' "$(cat <<'WANT'
ERROR:  missing data for column "c"
CONTEXT:  COPY pg19_sn, line 1: "8	2026-01-01"
WANT
)"
checkin 'COPY pg19_sn FROM STDIN (ON_ERROR set_null)' '9\t2026-01-01\t9\tx\textra\n' "$(cat <<'WANT'
ERROR:  extra data after last expected column
CONTEXT:  COPY pg19_sn, line 1: "9	2026-01-01	9	x	extra"
WANT
)"
checkin 'COPY pg19_sn FROM STDIN (ON_ERROR set_null)' '10\t2026-01-01\t10\tx\n11\tq\t11\n' "$(cat <<'WANT'
ERROR:  missing data for column "d"
CONTEXT:  COPY pg19_sn, line 2: "11	q	11"
WANT
)"
check iso 'SELECT * FROM pg19_sn ORDER BY c, a' "$(cat <<'WANT'
 a |     b      | c | d 
---+------------+---+---
 1 | 2026-01-01 | 1 | x
   |            | 2 | y
 3 |            | 3 | z
   |            | 4 | w
   |            | 5 | w
   |            | 6 | z
 7 | 2026-01-01 |   | x
   | 2026-01-01 |   | v
(8 rows)
WANT
)"
check iso 'CREATE TABLE pg19_sn2 (a pg19_dnn, b int NOT NULL)' "$(cat <<'WANT'

WANT
)"
checkin 'COPY pg19_sn2 FROM STDIN (ON_ERROR set_null)' 'x\t1\n' "$(cat <<'WANT'
ERROR:  domain pg19_dnn does not allow null values
DETAIL:  ON_ERROR SET_NULL cannot be applied because column "a" (domain pg19_dnn) does not accept null values.
CONTEXT:  COPY pg19_sn2, line 1, column a: "x"
WANT
)"
checkin 'COPY pg19_sn2 FROM STDIN (ON_ERROR set_null)' '\\N\t1\n' "$(cat <<'WANT'
ERROR:  domain pg19_dnn does not allow null values
DETAIL:  ON_ERROR SET_NULL cannot be applied because column "a" (domain pg19_dnn) does not accept null values.
CONTEXT:  COPY pg19_sn2, line 1, column a: null input
WANT
)"
checkin 'COPY pg19_sn2 FROM STDIN (ON_ERROR set_null)' '1\tx\n' "$(cat <<'WANT'
ERROR:  null value in column "b" of relation "pg19_sn2" violates not-null constraint
DETAIL:  Failing row contains (1, null).
CONTEXT:  COPY pg19_sn2, line 1: "1	x"
WANT
)"
checkin 'COPY pg19_sn2 FROM STDIN (ON_ERROR ignore)' 'x\t1\n2\t2\n' "$(cat <<'WANT'
NOTICE:  1 row was skipped due to data type incompatibility
WANT
)"
check iso 'SELECT * FROM pg19_sn2' "$(cat <<'WANT'
 a | b 
---+---
 2 | 2
(1 row)
WANT
)"
check iso 'COPY pg19_sn FROM STDIN (ON_ERROR set_null, REJECT_LIMIT 1)' "$(cat <<'WANT'
ERROR:  COPY REJECT_LIMIT requires ON_ERROR to be set to IGNORE
WANT
)"
check iso 'COPY pg19_sn FROM STDIN (FORMAT binary, ON_ERROR set_null)' "$(cat <<'WANT'
ERROR:  only ON_ERROR STOP is allowed in BINARY mode
WANT
)"
check iso 'COPY pg19_sn TO STDOUT (ON_ERROR set_null)' "$(cat <<'WANT'
ERROR:  COPY ON_ERROR cannot be used with COPY TO
LINE 1: COPY pg19_sn TO STDOUT (ON_ERROR set_null)
                                ^
WANT
)"
check iso 'COPY pg19_sn FROM STDIN (ON_ERROR set_nul)' "$(cat <<'WANT'
ERROR:  COPY ON_ERROR "set_nul" not recognized
LINE 1: COPY pg19_sn FROM STDIN (ON_ERROR set_nul)
                                 ^
WANT
)"
check iso 'DROP TABLE pg19_cj, pg19_ch, pg19_sn, pg19_sn2' "$(cat <<'WANT'

WANT
)"
check iso 'DROP VIEW pg19_cv' "$(cat <<'WANT'

WANT
)"
check iso 'DROP MATERIALIZED VIEW pg19_cmv' "$(cat <<'WANT'

WANT
)"
check iso 'DROP SEQUENCE pg19_cs' "$(cat <<'WANT'

WANT
)"
check iso 'DROP DOMAIN pg19_dnn, pg19_dck' "$(cat <<'WANT'

WANT
)"
# oid8: input as strtoull reads it, unsigned order in a sort and a key, its casts, functions and operator class
check iso 'SELECT '\''18446744073709551615'\''::oid8 a, '\''-1'\''::oid8 b, '\''0'\''::oid8 c, '\'' 42 '\''::oid8 d' "$(cat <<'WANT'
          a           |          b           | c | d  
----------------------+----------------------+---+----
 18446744073709551615 | 18446744073709551615 | 0 | 42
(1 row)
WANT
)"
check iso 'SELECT '\''18446744073709551616'\''::oid8' "$(cat <<'WANT'
ERROR:  value "18446744073709551616" is out of range for type oid8
LINE 1: SELECT '18446744073709551616'::oid8
               ^
WANT
)"
check iso 'SELECT '\''-18446744073709551616'\''::oid8' "$(cat <<'WANT'
ERROR:  value "-18446744073709551616" is out of range for type oid8
LINE 1: SELECT '-18446744073709551616'::oid8
               ^
WANT
)"
check iso 'SELECT '\''x'\''::oid8' "$(cat <<'WANT'
ERROR:  invalid input syntax for type oid8: "x"
LINE 1: SELECT 'x'::oid8
               ^
WANT
)"
check iso 'SELECT '\'''\''::oid8' "$(cat <<'WANT'
ERROR:  invalid input syntax for type oid8: ""
LINE 1: SELECT ''::oid8
               ^
WANT
)"
check iso 'SELECT '\''-9223372036854775808'\''::oid8 a, '\''9223372036854775808'\''::oid8 b' "$(cat <<'WANT'
          a          |          b          
---------------------+---------------------
 9223372036854775808 | 9223372036854775808
(1 row)
WANT
)"
check iso 'SELECT 1::oid8 < '\''18446744073709551615'\''::oid8 a, '\''-1'\''::oid8 > 5::oid8 b, 3::oid8 = 3 c, 2::oid8 <> 3::oid8 d' "$(cat <<'WANT'
 a | b | c | d 
---+---+---+---
 t | t | t | t
(1 row)
WANT
)"
check psql19 'SELECT pg_typeof(1::int2::oid8), 5::int8::oid8, (-5)::int8::oid8, '\''18446744073709551615'\''::oid8::int8' "$(cat <<'WANT'
 pg_typeof | oid8 |         oid8         | int8 
-----------+------+----------------------+------
 oid8      |    5 | 18446744073709551611 |   -1
(1 row)

WANT
)"
check psql19 'SELECT 42::oid::oid8, oid8(7::oid), pg_typeof(oid8(7::oid))' "$(cat <<'WANT'
 oid8 | oid8 | pg_typeof 
------+------+-----------
   42 |    7 | oid8
(1 row)
WANT
)"
check psql19 'SELECT max(x), min(x) FROM (VALUES ('\''5'\''::oid8), ('\''-1'\''::oid8), ('\''3'\''::oid8)) v(x)' "$(cat <<'WANT'
         max          | min 
----------------------+-----
 18446744073709551615 |   3
(1 row)
WANT
)"
check psql19 'SELECT x FROM (VALUES ('\''5'\''::oid8), ('\''-1'\''::oid8), ('\''3'\''::oid8)) v(x) ORDER BY x' "$(cat <<'WANT'
          x           
----------------------
                    3
                    5
 18446744073709551615
(3 rows)
WANT
)"
check iso 'SELECT array['\''1'\'','\''-1'\'']::oid8[], pg_typeof(array['\''1'\'']::oid8[])' "$(cat <<'WANT'
          array           | pg_typeof 
--------------------------+-----------
 {1,18446744073709551615} | oid8[]
(1 row)
WANT
)"
check iso 'SELECT typname, typlen, typbyval, typcategory, typalign, typarray::regtype FROM pg_type WHERE typname IN ('\''oid8'\'', '\''_oid8'\'')' "$(cat <<'WANT'
 typname | typlen | typbyval | typcategory | typalign | typarray 
---------+--------+----------+-------------+----------+----------
 oid8    |      8 | t        | N           | d        | oid8[]
 _oid8   |     -1 | f        | A           | d        | -
(2 rows)
WANT
)"
check iso 'SELECT 1::oid8 + 1' "$(cat <<'WANT'
ERROR:  operator does not exist: oid8 + integer
LINE 1: SELECT 1::oid8 + 1
                       ^
DETAIL:  No operator of that name accepts the given argument types.
HINT:  You might need to add explicit type casts.
WANT
)"
check iso 'SELECT 1::oid8::oid' "$(cat <<'WANT'
ERROR:  cannot cast type oid8 to oid
LINE 1: SELECT 1::oid8::oid
                      ^
WANT
)"
check iso 'SELECT 1::oid8::int4' "$(cat <<'WANT'
ERROR:  cannot cast type oid8 to integer
LINE 1: SELECT 1::oid8::int4
                      ^
WANT
)"
check iso 'SELECT 1::oid8::numeric' "$(cat <<'WANT'
ERROR:  cannot cast type oid8 to numeric
LINE 1: SELECT 1::oid8::numeric
                      ^
WANT
)"
check iso 'SELECT 1.5::oid8' "$(cat <<'WANT'
ERROR:  cannot cast type numeric to oid8
LINE 1: SELECT 1.5::oid8
                  ^
WANT
)"
check psql19 'SELECT '\''1'\''::oid8::text, '\''1'\''::text::oid8' "$(cat <<'WANT'
 text | oid8 
------+------
 1    |    1
(1 row)
WANT
)"
check iso 'SELECT to_json('\''18446744073709551615'\''::oid8), to_jsonb('\''18446744073709551615'\''::oid8)' "$(cat <<'WANT'
        to_json         |        to_jsonb        
------------------------+------------------------
 "18446744073709551615" | "18446744073709551615"
(1 row)
WANT
)"
check iso 'SELECT castsource::regtype, casttarget::regtype, castcontext, castmethod FROM pg_cast WHERE castsource = '\''oid8'\''::regtype OR casttarget = '\''oid8'\''::regtype ORDER BY 1, 2' "$(cat <<'WANT'
 castsource | casttarget | castcontext | castmethod 
------------+------------+-------------+------------
 bigint     | oid8       | i           | b
 smallint   | oid8       | i           | f
 integer    | oid8       | i           | f
 oid        | oid8       | a           | f
 oid8       | bigint     | a           | b
(5 rows)
WANT
)"
check iso 'SELECT oprname, oprleft::regtype, oprright::regtype, oprcode FROM pg_operator WHERE oprleft = '\''oid8'\''::regtype ORDER BY 1' "$(cat <<'WANT'
 oprname | oprleft | oprright | oprcode 
---------+---------+----------+---------
 <       | oid8    | oid8     | oid8lt
 <=      | oid8    | oid8     | oid8le
 <>      | oid8    | oid8     | oid8ne
 =       | oid8    | oid8     | oid8eq
 >       | oid8    | oid8     | oid8gt
 >=      | oid8    | oid8     | oid8ge
(6 rows)
WANT
)"
check iso 'SELECT '\''0x10'\''::oid8 a, '\''010'\''::oid8 b, '\''+7'\''::oid8 c' "$(cat <<'WANT'
 a  | b | c 
----+---+---
 16 | 8 | 7
(1 row)
WANT
)"
check psql19 'SELECT oid8larger(1, '\''-1'\''), oid8smaller(1, '\''-1'\''), btoid8cmp(1, '\''-1'\''), btoid8cmp(2, 2)' "$(cat <<'WANT'
      oid8larger      | oid8smaller | btoid8cmp | btoid8cmp 
----------------------+-------------+-----------+-----------
 18446744073709551615 |           1 |        -1 |         0
(1 row)
WANT
)"
check iso 'SELECT hashoid8(1) a, hashoid8('\''-1'\'') b, hashoid8('\''4294967296'\'') c, hashoid8extended(1, 0) d, hashoid8extended('\''-1'\'', 42) e' "$(cat <<'WANT'
      a      |     b     |      c      |          d           |          e           
-------------+-----------+-------------+----------------------+----------------------
 -1905060026 | 385747274 | -1905060026 | -3670598878359251130 | -2218543911767281624
(1 row)
WANT
)"
check iso 'SELECT opcname, opcfamily, opcintype::regtype, opcdefault FROM pg_opclass WHERE opcname = '\''oid8_ops'\'' AND opcmethod = 403' "$(cat <<'WANT'
 opcname  | opcfamily | opcintype | opcdefault 
----------+-----------+-----------+------------
 oid8_ops |      6460 | oid8      | t
(1 row)
WANT
)"
check iso 'CREATE TABLE pg19_o8 (k oid8 PRIMARY KEY, v int)' "$(cat <<'WANT'

WANT
)"
check iso 'INSERT INTO pg19_o8 VALUES ('\''-1'\'', 1), (5, 2), ('\''9223372036854775808'\'', 3), (0, 4)' "$(cat <<'WANT'

WANT
)"
check psql19 'SELECT * FROM pg19_o8 ORDER BY k' "$(cat <<'WANT'
          k           | v 
----------------------+---
                    0 | 4
                    5 | 2
  9223372036854775808 | 3
 18446744073709551615 | 1
(4 rows)
WANT
)"
check psql19 'SELECT * FROM pg19_o8 WHERE k > '\''9223372036854775807'\'' ORDER BY k' "$(cat <<'WANT'
          k           | v 
----------------------+---
  9223372036854775808 | 3
 18446744073709551615 | 1
(2 rows)
WANT
)"
check iso 'SELECT * FROM pg19_o8 WHERE k = 18446744073709551615' "$(cat <<'WANT'
ERROR:  operator does not exist: oid8 = numeric
LINE 1: SELECT * FROM pg19_o8 WHERE k = 18446744073709551615
                                      ^
DETAIL:  No operator of that name accepts the given argument types.
HINT:  You might need to add explicit type casts.
WANT
)"
check iso 'COPY (SELECT * FROM pg19_o8 ORDER BY v) TO STDOUT' "$(cat <<'WANT'
18446744073709551615	1
5	2
9223372036854775808	3
0	4
WANT
)"
check iso 'DROP TABLE pg19_o8' "$(cat <<'WANT'

WANT
)"
# GRANT and REVOKE ... GRANTED BY: that role grants with its own grant options, an item per grantor
check iso 'CREATE ROLE pg19_g1' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE ROLE pg19_g2' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE ROLE pg19_g3' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE TABLE pg19_gt (a int)' "$(cat <<'WANT'

WANT
)"
check iso 'GRANT SELECT, UPDATE ON pg19_gt TO pg19_g1 WITH GRANT OPTION' "$(cat <<'WANT'

WANT
)"
check iso 'GRANT SELECT ON pg19_gt TO pg19_g2 GRANTED BY pg19_g1' "$(cat <<'WANT'

WANT
)"
check iso 'GRANT INSERT ON pg19_gt TO pg19_g2 GRANTED BY pg19_g1' "$(cat <<'WANT'
WARNING:  no privileges were granted for "pg19_gt"
WANT
)"
check iso 'GRANT SELECT, INSERT, UPDATE ON pg19_gt TO pg19_g3 GRANTED BY pg19_g1' "$(cat <<'WANT'
WARNING:  not all privileges were granted for "pg19_gt"
WANT
)"
check iso 'GRANT SELECT ON pg19_gt TO pg19_g3 GRANTED BY pg19_g2' "$(cat <<'WANT'
WARNING:  no privileges were granted for "pg19_gt"
WANT
)"
check iso 'GRANT SELECT ON pg19_gt TO pg19_g1 GRANTED BY pg19_g3' "$(cat <<'WANT'
WARNING:  no privileges were granted for "pg19_gt"
WANT
)"
check iso 'GRANT SELECT ON pg19_gt TO pg19_g2 GRANTED BY pg19_nobody' "$(cat <<'WANT'
ERROR:  role "pg19_nobody" does not exist
WANT
)"
check iso 'SELECT regexp_replace(a.x::text, '\''/'\'' || pg_get_userbyid(c.relowner) || '\''$'\'', '\''/owner'\'') AS item FROM pg_class c, unnest(c.relacl) a(x) WHERE relname = '\''pg19_gt'\'' AND a.x::text LIKE '\''pg19%'\'' ORDER BY 1' "$(cat <<'WANT'
        item        
--------------------
 pg19_g1=r*w*/owner
 pg19_g2=r/pg19_g1
 pg19_g3=rw/pg19_g1
(3 rows)
WANT
)"
check iso 'SET ROLE pg19_g2; GRANT SELECT ON pg19_gt TO pg19_g3 GRANTED BY pg19_g1' "$(cat <<'WANT'
ERROR:  must inherit privileges of role "pg19_g1"
WANT
)"
check iso 'GRANT pg19_g1 TO pg19_g2' "$(cat <<'WANT'

WANT
)"
check iso 'SET ROLE pg19_g2; GRANT UPDATE ON pg19_gt TO pg19_g3 GRANTED BY pg19_g1' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT regexp_replace(a.x::text, '\''/'\'' || pg_get_userbyid(c.relowner) || '\''$'\'', '\''/owner'\'') AS item FROM pg_class c, unnest(c.relacl) a(x) WHERE relname = '\''pg19_gt'\'' AND a.x::text LIKE '\''pg19%'\'' ORDER BY 1' "$(cat <<'WANT'
        item        
--------------------
 pg19_g1=r*w*/owner
 pg19_g2=r/pg19_g1
 pg19_g3=rw/pg19_g1
(3 rows)
WANT
)"
check iso 'REVOKE UPDATE ON pg19_gt FROM pg19_g3 GRANTED BY pg19_g1' "$(cat <<'WANT'

WANT
)"
check iso 'SET ROLE pg19_g3; REVOKE SELECT ON pg19_gt FROM pg19_g2 GRANTED BY pg19_g1' "$(cat <<'WANT'
ERROR:  must inherit privileges of role "pg19_g1"
WANT
)"
check iso 'GRANT SELECT ON pg19_gt TO pg19_g3 GRANTED BY CURRENT_USER' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT regexp_replace(a.x::text, '\''/'\'' || pg_get_userbyid(c.relowner) || '\''$'\'', '\''/owner'\'') AS item FROM pg_class c, unnest(c.relacl) a(x) WHERE relname = '\''pg19_gt'\'' AND a.x::text LIKE '\''pg19%'\'' ORDER BY 1' "$(cat <<'WANT'
        item        
--------------------
 pg19_g1=r*w*/owner
 pg19_g2=r/pg19_g1
 pg19_g3=r/owner
 pg19_g3=r/pg19_g1
(4 rows)
WANT
)"
check iso 'DROP TABLE pg19_gt' "$(cat <<'WANT'

WANT
)"
check iso 'DROP ROLE pg19_g1, pg19_g2, pg19_g3' "$(cat <<'WANT'

WANT
)"

# CHECKPOINT's options, ALTER CONSTRAINT [NOT] ENFORCED of a CHECK, and CREATE SCHEMA's foreign keys after its tables
check iso 'CHECKPOINT' "$(cat <<'WANT'

WANT
)"
check iso 'CHECKPOINT (MODE FAST)' "$(cat <<'WANT'

WANT
)"
check iso 'CHECKPOINT (MODE SPREAD, FLUSH_UNLOGGED)' "$(cat <<'WANT'

WANT
)"
check iso 'CHECKPOINT (FLUSH_UNLOGGED false)' "$(cat <<'WANT'

WANT
)"
check iso 'CHECKPOINT (MODE fast)' "$(cat <<'WANT'

WANT
)"
check iso 'CHECKPOINT (MODE '\''spread'\'')' "$(cat <<'WANT'

WANT
)"
check iso 'CHECKPOINT (MODE slow)' "$(cat <<'WANT'
ERROR:  unrecognized value for CHECKPOINT option "mode": "slow"
LINE 1: CHECKPOINT (MODE slow)
                    ^
WANT
)"
check iso 'CHECKPOINT (FLUSH_UNLOGGED maybe)' "$(cat <<'WANT'
ERROR:  flush_unlogged requires a Boolean value
WANT
)"
check iso 'CHECKPOINT (WAIT)' "$(cat <<'WANT'
ERROR:  unrecognized CHECKPOINT option "wait"
LINE 1: CHECKPOINT (WAIT)
                    ^
WANT
)"
check iso 'CHECKPOINT (MODE FAST, MODE SPREAD)' "$(cat <<'WANT'

WANT
)"
check iso 'CHECKPOINT ()' "$(cat <<'WANT'
ERROR:  syntax error at or near ")"
LINE 1: CHECKPOINT ()
                    ^
WANT
)"
check iso 'CREATE TABLE pg19_ce (a int, CONSTRAINT pg19_ce_pos CHECK (a > 0))' "$(cat <<'WANT'

WANT
)"
check iso 'INSERT INTO pg19_ce VALUES (1)' "$(cat <<'WANT'

WANT
)"
check iso 'ALTER TABLE pg19_ce ALTER CONSTRAINT pg19_ce_pos NOT ENFORCED' "$(cat <<'WANT'

WANT
)"
check iso 'INSERT INTO pg19_ce VALUES (-1)' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT conname, conenforced, convalidated FROM pg_constraint WHERE conname = '\''pg19_ce_pos'\''' "$(cat <<'WANT'
   conname   | conenforced | convalidated 
-------------+-------------+--------------
 pg19_ce_pos | f           | f
(1 row)
WANT
)"
check iso 'ALTER TABLE pg19_ce ALTER CONSTRAINT pg19_ce_pos ENFORCED' "$(cat <<'WANT'
ERROR:  check constraint "pg19_ce_pos" of relation "pg19_ce" is violated by some row
WANT
)"
check iso 'DELETE FROM pg19_ce WHERE a < 0' "$(cat <<'WANT'

WANT
)"
check iso 'ALTER TABLE pg19_ce ALTER CONSTRAINT pg19_ce_pos ENFORCED' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT conname, conenforced, convalidated FROM pg_constraint WHERE conname = '\''pg19_ce_pos'\''' "$(cat <<'WANT'
   conname   | conenforced | convalidated 
-------------+-------------+--------------
 pg19_ce_pos | t           | t
(1 row)
WANT
)"
check iso 'INSERT INTO pg19_ce VALUES (-2)' "$(cat <<'WANT'
ERROR:  new row for relation "pg19_ce" violates check constraint "pg19_ce_pos"
DETAIL:  Failing row contains (-2).
WANT
)"
check iso 'ALTER TABLE pg19_ce ALTER CONSTRAINT pg19_ce_pos NOT ENFORCED NOT VALID' "$(cat <<'WANT'
ERROR:  constraints cannot be altered to be NOT VALID
LINE 1: ALTER TABLE pg19_ce ALTER CONSTRAINT pg19_ce_pos NOT ENFORCE...
                                                         ^
WANT
)"
check iso 'ALTER TABLE pg19_ce ALTER CONSTRAINT pg19_ce_pos DEFERRABLE' "$(cat <<'WANT'
ERROR:  constraint "pg19_ce_pos" of relation "pg19_ce" is not a foreign key constraint
WANT
)"
check iso 'ALTER TABLE pg19_ce ALTER CONSTRAINT pg19_ce_nope NOT ENFORCED' "$(cat <<'WANT'
ERROR:  constraint "pg19_ce_nope" of relation "pg19_ce" does not exist
WANT
)"
check iso 'ALTER TABLE pg19_ce ADD CONSTRAINT pg19_ce_u UNIQUE (a)' "$(cat <<'WANT'

WANT
)"
check iso 'ALTER TABLE pg19_ce ALTER CONSTRAINT pg19_ce_u NOT ENFORCED' "$(cat <<'WANT'
ERROR:  cannot alter enforceability of constraint "pg19_ce_u" of relation "pg19_ce"
HINT:  Only foreign key and check constraints can change enforceability.
WANT
)"
check iso 'ALTER TABLE pg19_ce ALTER CONSTRAINT pg19_ce_pos NOT ENFORCED' "$(cat <<'WANT'

WANT
)"
check iso 'ALTER TABLE pg19_ce ALTER CONSTRAINT pg19_ce_pos NOT ENFORCED' "$(cat <<'WANT'

WANT
)"
check iso 'INSERT INTO pg19_ce VALUES (-3)' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = '\''pg19_ce_pos'\''' "$(cat <<'WANT'
     pg_get_constraintdef     
------------------------------
 CHECK ((a > 0)) NOT ENFORCED
(1 row)
WANT
)"
check iso 'ALTER TABLE pg19_ce VALIDATE CONSTRAINT pg19_ce_pos' "$(cat <<'WANT'
ERROR:  cannot validate NOT ENFORCED constraint
WANT
)"
check iso 'DROP TABLE pg19_ce' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE SCHEMA pg19_s CREATE TABLE c (id int PRIMARY KEY, p int REFERENCES p (id)) CREATE TABLE p (id int PRIMARY KEY)' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT conname, conrelid::regclass, confrelid::regclass FROM pg_constraint WHERE connamespace = '\''pg19_s'\''::regnamespace AND contype = '\''f'\''' "$(cat <<'WANT'
 conname  | conrelid | confrelid 
----------+----------+-----------
 c_p_fkey | pg19_s.c | pg19_s.p
(1 row)
WANT
)"
check iso 'CREATE SCHEMA pg19_s2 CREATE TABLE c (id int PRIMARY KEY, p int, FOREIGN KEY (p) REFERENCES nothere (id))' "$(cat <<'WANT'
ERROR:  relation "nothere" does not exist
WANT
)"
check iso 'DROP SCHEMA pg19_s CASCADE' "$(cat <<'WANT'
NOTICE:  drop cascades to 2 other objects
DETAIL:  drop cascades to table pg19_s.c
drop cascades to table pg19_s.p
WANT
)"
# The settings 19 changed: standard_conforming_strings only on, two removed, new defaults and new ones, NULL for an
# empty list
check iso 'SHOW standard_conforming_strings' "$(cat <<'WANT'
 standard_conforming_strings 
-----------------------------
 on
(1 row)
WANT
)"
check iso 'SET standard_conforming_strings = off' "$(cat <<'WANT'
ERROR:  non-standard string literals are not supported
WANT
)"
check iso 'SET standard_conforming_strings = on' "$(cat <<'WANT'

WANT
)"
check iso 'SET standard_conforming_strings = maybe' "$(cat <<'WANT'
ERROR:  parameter "standard_conforming_strings" requires a Boolean value
WANT
)"
check iso 'SHOW escape_string_warning' "$(cat <<'WANT'
ERROR:  unrecognized configuration parameter "escape_string_warning"
WANT
)"
check iso 'SHOW io_workers' "$(cat <<'WANT'
ERROR:  unrecognized configuration parameter "io_workers"
WANT
)"
check iso 'SELECT name, setting, unit, context, vartype, boot_val, min_val, max_val FROM pg_settings WHERE name IN ('\''max_locks_per_transaction'\'', '\''jit'\'', '\''log_lock_waits'\'', '\''default_toast_compression'\'', '\''password_expiration_warning_threshold'\'', '\''md5_password_warnings'\'', '\''standard_conforming_strings'\'') ORDER BY 1' "$(cat <<'WANT'
                 name                  | setting | unit |  context   | vartype | boot_val | min_val |  max_val   
---------------------------------------+---------+------+------------+---------+----------+---------+------------
 default_toast_compression             | lz4     |      | user       | enum    | lz4      |         | 
 jit                                   | off     |      | user       | bool    | off      |         | 
 log_lock_waits                        | on      |      | superuser  | bool    | on       |         | 
 max_locks_per_transaction             | 128     |      | postmaster | integer | 128      | 10      | 2147483647
 md5_password_warnings                 | on      |      | user       | bool    | on       |         | 
 password_expiration_warning_threshold | 604800  | s    | sighup     | integer | 604800   | 0       | 2147483647
 standard_conforming_strings           | on      |      | user       | bool    | on       |         | 
(7 rows)
WANT
)"
# effective_wal_level follows wal_level, which is replica in the reference and logical here.
check iso 'SELECT context, vartype, setting = current_setting('\''wal_level'\'') AS follows FROM pg_settings WHERE name = '\''effective_wal_level'\''' "$(cat <<'WANT'
 context  | vartype | follows 
----------+---------+---------
 internal | enum    | t
(1 row)
WANT
)"
check iso 'SHOW password_expiration_warning_threshold' "$(cat <<'WANT'
 password_expiration_warning_threshold 
---------------------------------------
 7d
(1 row)
WANT
)"
check iso 'SET password_expiration_warning_threshold = '\''1d'\''' "$(cat <<'WANT'
ERROR:  parameter "password_expiration_warning_threshold" cannot be changed now
WANT
)"
check iso 'SET md5_password_warnings = off' "$(cat <<'WANT'

WANT
)"
check iso 'SET effective_wal_level = minimal' "$(cat <<'WANT'
ERROR:  parameter "effective_wal_level" cannot be changed
WANT
)"
check iso 'SET search_path = NULL; SHOW search_path' "$(cat <<'WANT'
 search_path 
-------------
 
(1 row)
WANT
)"
check iso 'SET search_path = NULL, public' "$(cat <<'WANT'
ERROR:  syntax error at or near ","
LINE 1: SET search_path = NULL, public
                              ^
WANT
)"
check iso 'SET temp_tablespaces = NULL; SHOW temp_tablespaces' "$(cat <<'WANT'
 temp_tablespaces 
------------------
 
(1 row)
WANT
)"
check iso 'SET work_mem = NULL' "$(cat <<'WANT'
ERROR:  NULL is an invalid value for work_mem
WANT
)"
check iso 'SELECT set_config('\''search_path'\'', NULL, false)' "$(cat <<'WANT'
   set_config    
-----------------
 "$user", public
(1 row)
WANT
)"
check iso 'SET search_path = '\''a'\'', '\''b'\''; SET search_path = NULL; SELECT current_setting('\''search_path'\'') = '\'''\'' AS empty' "$(cat <<'WANT'
 empty 
-------
 t
(1 row)
WANT
)"
check iso 'SET escape_string_warning = off' "$(cat <<'WANT'
ERROR:  unrecognized configuration parameter "escape_string_warning"
WANT
)"
check iso 'RESET standard_conforming_strings' "$(cat <<'WANT'

WANT
)"
check iso 'SET LOCAL standard_conforming_strings TO off' "$(cat <<'WANT'
WARNING:  SET LOCAL can only be used in transaction blocks
ERROR:  non-standard string literals are not supported
WANT
)"
check iso 'SELECT set_config('\''standard_conforming_strings'\'', '\''off'\'', false)' "$(cat <<'WANT'
ERROR:  non-standard string literals are not supported
WANT
)"
check iso 'SELECT short_desc FROM pg_settings WHERE name = '\''standard_conforming_strings'\''' "$(cat <<'WANT'
                             short_desc                              
---------------------------------------------------------------------
 Nonstandard strings are no longer supported; this can only be true.
(1 row)
WANT
)"
# REPACK and CLUSTER: their options, the cases refused, USING INDEX and the clustered index, the progress views
check iso 'CREATE TABLE pg19_rp (k int PRIMARY KEY, v text)' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE INDEX pg19_rp_v ON pg19_rp (v)' "$(cat <<'WANT'

WANT
)"
check iso 'INSERT INTO pg19_rp SELECT g, '\''v'\'' || g FROM generate_series(1, 100) g' "$(cat <<'WANT'

WANT
)"
check iso 'DELETE FROM pg19_rp WHERE k % 2 = 0' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK pg19_rp' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK (VERBOSE false) pg19_rp' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK (ANALYZE) pg19_rp' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK (ANALYZE) pg19_rp (v)' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK pg19_rp (v)' "$(cat <<'WANT'
ERROR:  ANALYZE option must be specified when a column list is provided
WANT
)"
check iso 'REPACK pg19_rp USING INDEX pg19_rp_v' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK pg19_rp USING INDEX pg19_rp_pkey' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK pg19_rp USING INDEX' "$(cat <<'WANT'

WANT
)"
check iso 'ALTER TABLE pg19_rp CLUSTER ON pg19_rp_v' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK pg19_rp USING INDEX' "$(cat <<'WANT'

WANT
)"
check iso 'CLUSTER pg19_rp' "$(cat <<'WANT'

WANT
)"
check iso 'CLUSTER pg19_rp USING pg19_rp_pkey' "$(cat <<'WANT'

WANT
)"
check iso 'CLUSTER (VERBOSE false) pg19_rp' "$(cat <<'WANT'

WANT
)"
check iso 'CLUSTER (ANALYZE) pg19_rp' "$(cat <<'WANT'
ERROR:  ANALYZE option not supported for CLUSTER
WANT
)"
check iso 'CLUSTER (CONCURRENTLY) pg19_rp' "$(cat <<'WANT'
ERROR:  CONCURRENTLY option not supported for CLUSTER
WANT
)"
check iso 'REPACK (FAST) pg19_rp' "$(cat <<'WANT'
ERROR:  unrecognized REPACK option "fast"
LINE 1: REPACK (FAST) pg19_rp
                ^
WANT
)"
check iso 'REPACK pg19_nope' "$(cat <<'WANT'
ERROR:  relation "pg19_nope" does not exist
WANT
)"
check iso 'REPACK pg19_rp USING INDEX pg19_nope' "$(cat <<'WANT'
ERROR:  index "pg19_nope" for table "pg19_rp" does not exist
WANT
)"
check iso 'BEGIN; REPACK pg19_rp; COMMIT' "$(cat <<'WANT'

WANT
)"
check iso 'BEGIN; REPACK (CONCURRENTLY) pg19_rp; COMMIT' "$(cat <<'WANT'
ERROR:  REPACK (CONCURRENTLY) cannot run inside a transaction block
WANT
)"
check iso 'BEGIN; REPACK (ANALYZE) pg19_rp; COMMIT' "$(cat <<'WANT'
ERROR:  REPACK (ANALYZE) cannot run inside a transaction block
WANT
)"
check iso 'BEGIN; CLUSTER pg19_rp; COMMIT' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK (ANALYZE)' "$(cat <<'WANT'
ERROR:  cannot execute REPACK (ANALYZE) on multiple tables
WANT
)"
check iso 'REPACK (CONCURRENTLY)' "$(cat <<'WANT'
ERROR:  REPACK (CONCURRENTLY) requires an explicit table name
WANT
)"
check iso 'REPACK (CONCURRENTLY) pg19_rp' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT count(*), min(k), max(k) FROM pg19_rp' "$(cat <<'WANT'
 count | min | max 
-------+-----+-----
    50 |   1 |  99
(1 row)
WANT
)"
check iso 'CREATE VIEW pg19_rpv AS SELECT 1 a' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK pg19_rpv' "$(cat <<'WANT'
ERROR:  "pg19_rpv" is not a table or materialized view
WANT
)"
check iso 'SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = '\''pg_stat_progress_repack'\''::regclass ORDER BY attnum' "$(cat <<'WANT'
       attname        | format_type 
----------------------+-------------
 pid                  | integer
 datid                | oid
 datname              | name
 relid                | oid
 command              | text
 phase                | text
 repack_index_relid   | oid
 heap_tuples_scanned  | bigint
 heap_tuples_inserted | bigint
 heap_tuples_updated  | bigint
 heap_tuples_deleted  | bigint
 heap_blks_total      | bigint
 heap_blks_scanned    | bigint
 index_rebuild_count  | bigint
(14 rows)
WANT
)"
check iso 'SELECT count(*) FROM pg_stat_progress_repack' "$(cat <<'WANT'
 count 
-------
     0
(1 row)
WANT
)"
check iso 'SELECT count(*) FROM pg_stat_progress_cluster' "$(cat <<'WANT'
 count 
-------
     0
(1 row)
WANT
)"
check iso 'SELECT c.relname, i.indisclustered FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE i.indrelid = '\''pg19_rp'\''::regclass ORDER BY 1' "$(cat <<'WANT'
   relname    | indisclustered 
--------------+----------------
 pg19_rp_pkey | t
 pg19_rp_v    | f
(2 rows)
WANT
)"
check iso 'ALTER TABLE pg19_rp CLUSTER ON pg19_nope' "$(cat <<'WANT'
ERROR:  index "pg19_nope" for table "pg19_rp" does not exist
WANT
)"
check iso 'CREATE INDEX pg19_rp_h ON pg19_rp USING hash (v)' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE INDEX pg19_rp_p ON pg19_rp (v) WHERE k > 10' "$(cat <<'WANT'

WANT
)"
check iso 'CLUSTER pg19_rp USING pg19_rp_h' "$(cat <<'WANT'
ERROR:  cannot cluster on index "pg19_rp_h" because access method does not support clustering
WANT
)"
check iso 'REPACK pg19_rp USING INDEX pg19_rp_p' "$(cat <<'WANT'
ERROR:  cannot cluster on partial index "pg19_rp_p"
WANT
)"
check iso 'ALTER TABLE pg19_rp CLUSTER ON pg19_rp_p' "$(cat <<'WANT'
ERROR:  cannot cluster on partial index "pg19_rp_p"
WANT
)"
check iso 'CREATE TABLE pg19_rq (k int PRIMARY KEY)' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK pg19_rp USING INDEX pg19_rq_pkey' "$(cat <<'WANT'
ERROR:  "pg19_rq_pkey" is not an index for table "pg19_rp"
WANT
)"
check iso 'CLUSTER pg19_rp_pkey ON pg19_rp' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT c.relname, i.indisclustered FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE i.indrelid = '\''pg19_rp'\''::regclass ORDER BY 1' "$(cat <<'WANT'
   relname    | indisclustered 
--------------+----------------
 pg19_rp_h    | f
 pg19_rp_p    | f
 pg19_rp_pkey | t
 pg19_rp_v    | f
(4 rows)
WANT
)"
check iso 'CLUSTER pg19_rq' "$(cat <<'WANT'
ERROR:  there is no previously clustered index for table "pg19_rq"
WANT
)"
check iso 'BEGIN; CLUSTER; COMMIT' "$(cat <<'WANT'
ERROR:  CLUSTER cannot run inside a transaction block
WANT
)"
check iso 'BEGIN; REPACK; COMMIT' "$(cat <<'WANT'
ERROR:  REPACK cannot run inside a transaction block
WANT
)"
check iso 'CLUSTER' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK' "$(cat <<'WANT'

WANT
)"
check iso 'REPACK (VERBOSE maybe) pg19_rp' "$(cat <<'WANT'
ERROR:  verbose requires a Boolean value
WANT
)"
check iso 'ALTER TABLE pg19_rp SET WITHOUT CLUSTER' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT count(*) FROM pg_index WHERE indrelid = '\''pg19_rp'\''::regclass AND indisclustered' "$(cat <<'WANT'
 count 
-------
     0
(1 row)
WANT
)"
check iso 'REPACK pg19_rp USING INDEX' "$(cat <<'WANT'
ERROR:  there is no previously clustered index for table "pg19_rp"
WANT
)"
check iso 'SELECT count(*), sum(k) FROM pg19_rp' "$(cat <<'WANT'
 count | sum  
-------+------
    50 | 2500
(1 row)
WANT
)"
check iso 'DROP TABLE pg19_rq' "$(cat <<'WANT'

WANT
)"
check iso 'DROP VIEW pg19_rpv' "$(cat <<'WANT'

WANT
)"
check iso 'DROP TABLE pg19_rp' "$(cat <<'WANT'

WANT
)"

# WAIT FOR LSN on the owner: primary_flush, the standby modes refused or answered, TIMEOUT and NO_THROW, its option
# errors, and WAIT, VACUUM, REPACK and CLUSTER refused inside PL/pgSQL
check iso 'WAIT FOR LSN '\''0/0'\''' "$(cat <<'WANT'
ERROR:  recovery is not in progress
HINT:  Waiting for the standby_replay LSN can only be executed during recovery.
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (NO_THROW)' "$(cat <<'WANT'
     status      
-----------------
 not in recovery
(1 row)
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (MODE '\''primary_flush'\'')' "$(cat <<'WANT'
 status  
---------
 success
(1 row)
WANT
)"
check iso 'WAIT FOR LSN '\''0/10'\'' WITH (MODE '\''PRIMARY_FLUSH'\'', TIMEOUT 100)' "$(cat <<'WANT'
 status  
---------
 success
(1 row)
WANT
)"
check iso 'WAIT FOR LSN '\''FFFFFFFF/0'\'' WITH (MODE '\''primary_flush'\'', TIMEOUT 10, NO_THROW)' "$(cat <<'WANT'
 status  
---------
 timeout
(1 row)
WANT
)"
check iso 'WAIT FOR LSN '\''FFFFFFFF/0'\'' WITH (MODE '\''primary_flush'\'', TIMEOUT '\''20ms'\'', NO_THROW true)' "$(cat <<'WANT'
 status  
---------
 timeout
(1 row)
WANT
)"
check iso 'WAIT FOR LSN '\''FFFFFFFF/0'\'' WITH (MODE '\''standby_write'\'', NO_THROW)' "$(cat <<'WANT'
     status      
-----------------
 not in recovery
(1 row)
WANT
)"
check iso 'WAIT FOR LSN '\''FFFFFFFF/0'\'' WITH (MODE '\''standby_flush'\'')' "$(cat <<'WANT'
ERROR:  recovery is not in progress
HINT:  Waiting for the standby_flush LSN can only be executed during recovery.
WANT
)"
check iso 'WAIT FOR LSN '\''FFFFFFFF/0'\'' WITH (MODE '\''standby_write'\'')' "$(cat <<'WANT'
ERROR:  recovery is not in progress
HINT:  Waiting for the standby_write LSN can only be executed during recovery.
WANT
)"
check iso 'WAIT FOR LSN '\''zz'\''' "$(cat <<'WANT'
ERROR:  invalid input syntax for type pg_lsn: "zz"
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (MODE '\''fast'\'')' "$(cat <<'WANT'
ERROR:  unrecognized value for WAIT option "mode": "fast"
LINE 1: WAIT FOR LSN '0/0' WITH (MODE 'fast')
                                 ^
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (MODE primary_flush)' "$(cat <<'WANT'
 status  
---------
 success
(1 row)
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (TIMEOUT '\''1 week'\'')' "$(cat <<'WANT'
ERROR:  invalid timeout value: "1 week"
LINE 1: WAIT FOR LSN '0/0' WITH (TIMEOUT '1 week')
                                 ^
HINT:  Valid units for this parameter are "us", "ms", "s", "min", "h", and "d".
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (TIMEOUT '\''x'\'')' "$(cat <<'WANT'
ERROR:  invalid timeout value: "x"
LINE 1: WAIT FOR LSN '0/0' WITH (TIMEOUT 'x')
                                 ^
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (TIMEOUT -5)' "$(cat <<'WANT'
ERROR:  timeout cannot be negative
LINE 1: WAIT FOR LSN '0/0' WITH (TIMEOUT -5)
                                 ^
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (TIMEOUT 5, TIMEOUT 6)' "$(cat <<'WANT'
ERROR:  conflicting or redundant options
LINE 1: WAIT FOR LSN '0/0' WITH (TIMEOUT 5, TIMEOUT 6)
                                            ^
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (NO_THROW, NO_THROW false)' "$(cat <<'WANT'
ERROR:  conflicting or redundant options
LINE 1: WAIT FOR LSN '0/0' WITH (NO_THROW, NO_THROW false)
                                           ^
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (MODE '\''primary_flush'\'', MODE '\''standby_flush'\'')' "$(cat <<'WANT'
ERROR:  conflicting or redundant options
LINE 1: WAIT FOR LSN '0/0' WITH (MODE 'primary_flush', MODE 'standby...
                                                       ^
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (FAST)' "$(cat <<'WANT'
ERROR:  option "fast" not recognized
LINE 1: WAIT FOR LSN '0/0' WITH (FAST)
                                 ^
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (NO_THROW '\''maybe'\'')' "$(cat <<'WANT'
ERROR:  no_throw requires a Boolean value
WANT
)"
check iso 'WAIT FOR LSN '\''0/0'\'' WITH (MODE)' "$(cat <<'WANT'
ERROR:  mode requires a parameter
WANT
)"
check iso 'WAIT FOR LSN 0' "$(cat <<'WANT'
ERROR:  syntax error at or near "0"
LINE 1: WAIT FOR LSN 0
                     ^
WANT
)"
check iso 'WAIT FOR '\''0/0'\''' "$(cat <<'WANT'
ERROR:  syntax error at or near "'0/0'"
LINE 1: WAIT FOR '0/0'
                 ^
WANT
)"
check iso 'DO $$BEGIN WAIT FOR LSN '\''0/0'\''; END$$' "$(cat <<'WANT'
ERROR:  WAIT can only be executed as a top-level statement
DETAIL:  WAIT cannot be used within a function, procedure, or DO block.
CONTEXT:  SQL statement "WAIT FOR LSN '0/0'"
PL/pgSQL function inline_code_block line 1 at SQL statement
WANT
)"
check iso 'BEGIN; WAIT FOR LSN '\''0/0'\'' WITH (MODE '\''primary_flush'\''); COMMIT' "$(cat <<'WANT'
 status  
---------
 success
(1 row)
WANT
)"
check iso 'BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT 1; WAIT FOR LSN '\''0/0'\'' WITH (MODE '\''primary_flush'\''); COMMIT' "$(cat <<'WANT'
 ?column? 
----------
        1
(1 row)

ERROR:  WAIT cannot be executed while the current transaction holds a snapshot
DETAIL:  This transaction runs at an isolation level higher than READ COMMITTED, so it holds a snapshot from its first query until it ends.
WANT
)"
check iso 'BEGIN ISOLATION LEVEL REPEATABLE READ; WAIT FOR LSN '\''0/0'\'' WITH (MODE '\''primary_flush'\''); COMMIT' "$(cat <<'WANT'
 status  
---------
 success
(1 row)
WANT
)"
check iso 'DO $$BEGIN VACUUM; END$$' "$(cat <<'WANT'
ERROR:  VACUUM cannot be executed from a function or procedure
CONTEXT:  SQL statement "VACUUM"
PL/pgSQL function inline_code_block line 1 at SQL statement
WANT
)"
check iso 'DO $$BEGIN REPACK; END$$' "$(cat <<'WANT'
ERROR:  REPACK cannot be executed from a function or procedure
CONTEXT:  SQL statement "REPACK"
PL/pgSQL function inline_code_block line 1 at SQL statement
WANT
)"
check iso 'DO $$BEGIN CLUSTER; END$$' "$(cat <<'WANT'
ERROR:  CLUSTER cannot be executed from a function or procedure
CONTEXT:  SQL statement "CLUSTER"
PL/pgSQL function inline_code_block line 1 at SQL statement
WANT
)"
check iso 'PREPARE pw AS WAIT FOR LSN '\''0/0'\'' WITH (MODE '\''primary_flush'\'')' "$(cat <<'WANT'
ERROR:  syntax error at or near "WAIT"
LINE 1: PREPARE pw AS WAIT FOR LSN '0/0' WITH (MODE 'primary_flush')
                      ^
WANT
)"

# The catalog 19 added: pg_stat_lock, pg_stat_recovery (no row on the owner), pg_available_extensions.location
check iso 'SELECT locktype, waits, wait_time, fastpath_exceeded, stats_reset IS NOT NULL AS reset_set FROM pg_stat_lock' "$(cat <<'WANT'
     locktype     | waits | wait_time | fastpath_exceeded | reset_set 
------------------+-------+-----------+-------------------+-----------
 relation         |     0 |         0 |                 0 | t
 extend           |     0 |         0 |                 0 | t
 frozenid         |     0 |         0 |                 0 | t
 page             |     0 |         0 |                 0 | t
 tuple            |     0 |         0 |                 0 | t
 transactionid    |     0 |         0 |                 0 | t
 virtualxid       |     0 |         0 |                 0 | t
 spectoken        |     0 |         0 |                 0 | t
 object           |     0 |         0 |                 0 | t
 userlock         |     0 |         0 |                 0 | t
 advisory         |     0 |         0 |                 0 | t
 applytransaction |     0 |         0 |                 0 | t
(12 rows)
WANT
)"
check iso 'SELECT * FROM pg_stat_recovery' "$(cat <<'WANT'
 promote_triggered | last_replayed_read_lsn | last_replayed_end_lsn | last_replayed_tli | replay_end_lsn | replay_end_tli | recovery_last_xact_time | current_chunk_start_time | pause_state 
-------------------+------------------------+-----------------------+-------------------+----------------+----------------+-------------------------+--------------------------+-------------
(0 rows)
WANT
)"
check iso 'SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = '\''pg_stat_recovery'\''::regclass ORDER BY attnum' "$(cat <<'WANT'
         attname          |       format_type        
--------------------------+--------------------------
 promote_triggered        | boolean
 last_replayed_read_lsn   | pg_lsn
 last_replayed_end_lsn    | pg_lsn
 last_replayed_tli        | integer
 replay_end_lsn           | pg_lsn
 replay_end_tli           | integer
 recovery_last_xact_time  | timestamp with time zone
 current_chunk_start_time | timestamp with time zone
 pause_state              | text
(9 rows)
WANT
)"
check iso 'SELECT name, location FROM pg_available_extensions WHERE name = '\''plpgsql'\''' "$(cat <<'WANT'
  name   | location 
---------+----------
 plpgsql | $system
(1 row)
WANT
)"
check iso 'SELECT name, location FROM pg_available_extensions() WHERE name = '\''plpgsql'\''' "$(cat <<'WANT'
  name   | location 
---------+----------
 plpgsql | $system
(1 row)
WANT
)"
check iso 'SELECT attname FROM pg_attribute WHERE attrelid = '\''pg_available_extensions'\''::regclass ORDER BY attnum' "$(cat <<'WANT'
      attname      
-------------------
 name
 default_version
 installed_version
 location
 comment
(5 rows)
WANT
)"

# A password whose VALID UNTIL is within a week: the sign-in succeeds with 19's warning, the time left in days, else
# hours; none a month ahead.
signin() {
    local label=$1 until=$2 want=$3 got
    check iso "ALTER ROLE pg19_exp VALID UNTIL '$until+00'" ""
    got=$(PGPASSWORD=exp-pw timeout 30 "$PSQL" -X -q -c 'SELECT 1 AS one' \
          "host=127.0.0.1 port=$P user=pg19_exp dbname=postgres sslmode=disable" 2>&1)
    TOTAL=$((TOTAL+1))
    if [ "$got" = "$want" ]; then
        PASS=$((PASS+1)); echo "  PASS: sign-in $label"
    else
        FAIL=$((FAIL+1)); echo "  FAIL [sign-in $label]"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'
    fi
}
check iso "CREATE ROLE pg19_exp LOGIN PASSWORD 'exp-pw'" ""
signin "3 days ahead" "$(date -u -d '+3 days' '+%Y-%m-%d %H:%M:%S')" "$(cat <<'WANT'
WARNING:  role password will expire soon
DETAIL:  The password for role "pg19_exp" will expire in 2 days.
 one 
-----
   1
(1 row)
WANT
)"
signin "90 minutes ahead" "$(date -u -d '+90 minutes' '+%Y-%m-%d %H:%M:%S')" "$(cat <<'WANT'
WARNING:  role password will expire soon
DETAIL:  The password for role "pg19_exp" will expire in 1 hour.
 one 
-----
   1
(1 row)
WANT
)"
signin "30 days ahead" "$(date -u -d '+30 days' '+%Y-%m-%d')" "$(cat <<'WANT'
 one 
-----
   1
(1 row)
WANT
)"
check iso "DROP ROLE pg19_exp" ""


# Postgres 19 plans x IS [NOT] DISTINCT FROM NULL as x IS [NOT] NULL, and NOT IN as an anti join where both sides are
# NOT NULL. A NOT IN over a side that may hold NULL stays a null-aware hash anti join here, the same work as 19's
# hashed SubPlan, so its EXPLAIN is left out.
check iso 'CREATE TABLE pg19_qa (k int PRIMARY KEY, v int NOT NULL, w int)' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE TABLE pg19_qb (k int PRIMARY KEY, v int NOT NULL, w int)' "$(cat <<'WANT'

WANT
)"
check iso 'EXPLAIN (COSTS OFF) SELECT * FROM pg19_qa WHERE w IS NOT DISTINCT FROM NULL' "$(cat <<'WANT'
      QUERY PLAN       
-----------------------
 Seq Scan on pg19_qa
   Filter: (w IS NULL)
(2 rows)
WANT
)"
check iso 'EXPLAIN (COSTS OFF) SELECT * FROM pg19_qa WHERE w IS DISTINCT FROM NULL' "$(cat <<'WANT'
        QUERY PLAN         
---------------------------
 Seq Scan on pg19_qa
   Filter: (w IS NOT NULL)
(2 rows)
WANT
)"
check iso 'EXPLAIN (COSTS OFF) SELECT * FROM pg19_qa WHERE NULL IS DISTINCT FROM w' "$(cat <<'WANT'
        QUERY PLAN         
---------------------------
 Seq Scan on pg19_qa
   Filter: (w IS NOT NULL)
(2 rows)
WANT
)"
check iso 'EXPLAIN (COSTS OFF) SELECT * FROM pg19_qa WHERE v NOT IN (SELECT v FROM pg19_qb)' "$(cat <<'WANT'
              QUERY PLAN              
--------------------------------------
 Hash Anti Join
   Hash Cond: (pg19_qa.v = pg19_qb.v)
   ->  Seq Scan on pg19_qa
   ->  Hash
         ->  Seq Scan on pg19_qb
(5 rows)
WANT
)"
check iso 'EXPLAIN (COSTS OFF) SELECT * FROM pg19_qa WHERE v NOT IN (SELECT w FROM pg19_qb WHERE w IS NOT NULL)' "$(cat <<'WANT'
              QUERY PLAN               
---------------------------------------
 Hash Anti Join
   Hash Cond: (pg19_qa.v = pg19_qb.w)
   ->  Seq Scan on pg19_qa
   ->  Hash
         ->  Seq Scan on pg19_qb
               Filter: (w IS NOT NULL)
(6 rows)
WANT
)"
check iso 'SELECT count(*) FROM pg19_qa WHERE v NOT IN (SELECT v FROM pg19_qb)' "$(cat <<'WANT'
 count 
-------
     0
(1 row)
WANT
)"
check iso 'DROP TABLE pg19_qa, pg19_qb' "$(cat <<'WANT'

WANT
)"

# information_schema.table_privileges and aclexplode over aclitem[], the settings 19 removed or changed, SET LOCAL
# outside a transaction, pg_settings' metadata, PL/pgSQL's CONTEXT lines, pg_operator and pg_cast.
check iso 'CREATE ROLE pg19_tp_a' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE ROLE pg19_tp_b' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE TABLE pg19_tp (k int)' "$(cat <<'WANT'

WANT
)"
check iso 'GRANT SELECT, INSERT ON pg19_tp TO pg19_tp_a WITH GRANT OPTION' "$(cat <<'WANT'

WANT
)"
check iso 'GRANT UPDATE ON pg19_tp TO PUBLIC' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT grantor, grantee, table_schema, table_name, privilege_type, is_grantable, with_hierarchy FROM information_schema.table_privileges WHERE table_name = '\''pg19_tp'\'' ORDER BY grantee, privilege_type' "$(cat <<'WANT'
 grantor |  grantee  | table_schema | table_name | privilege_type | is_grantable | with_hierarchy 
---------+-----------+--------------+------------+----------------+--------------+----------------
 app     | PUBLIC    | public       | pg19_tp    | UPDATE         | NO           | NO
 app     | app       | public       | pg19_tp    | DELETE         | YES          | NO
 app     | app       | public       | pg19_tp    | INSERT         | YES          | NO
 app     | app       | public       | pg19_tp    | REFERENCES     | YES          | NO
 app     | app       | public       | pg19_tp    | SELECT         | YES          | YES
 app     | app       | public       | pg19_tp    | TRIGGER        | YES          | NO
 app     | app       | public       | pg19_tp    | TRUNCATE       | YES          | NO
 app     | app       | public       | pg19_tp    | UPDATE         | YES          | NO
 app     | pg19_tp_a | public       | pg19_tp    | INSERT         | YES          | NO
 app     | pg19_tp_a | public       | pg19_tp    | SELECT         | YES          | YES
(10 rows)
WANT
)"
check iso 'SET ROLE pg19_tp_a; GRANT SELECT ON pg19_tp TO pg19_tp_b' "$(cat <<'WANT'

WANT
)"
check iso 'SET ROLE pg19_tp_b; SELECT grantor, grantee, privilege_type, is_grantable FROM information_schema.table_privileges WHERE table_name = '\''pg19_tp'\'' ORDER BY grantee, privilege_type, grantor' "$(cat <<'WANT'
  grantor  |  grantee  | privilege_type | is_grantable 
-----------+-----------+----------------+--------------
 app       | PUBLIC    | UPDATE         | NO
 pg19_tp_a | pg19_tp_b | SELECT         | NO
(2 rows)
WANT
)"
check iso 'SELECT a.grantor::regrole, a.grantee::regrole, a.privilege_type, a.is_grantable FROM pg_class c, aclexplode(c.relacl) a WHERE c.relname = '\''pg19_tp'\'' ORDER BY a.grantor::regrole::text, a.grantee::regrole::text, 3' "$(cat <<'WANT'
  grantor  |  grantee  | privilege_type | is_grantable 
-----------+-----------+----------------+--------------
 app       | -         | UPDATE         | f
 app       | app       | DELETE         | f
 app       | app       | INSERT         | f
 app       | app       | MAINTAIN       | f
 app       | app       | REFERENCES     | f
 app       | app       | SELECT         | f
 app       | app       | TRIGGER        | f
 app       | app       | TRUNCATE       | f
 app       | app       | UPDATE         | f
 app       | pg19_tp_a | INSERT         | t
 app       | pg19_tp_a | SELECT         | t
 pg19_tp_a | pg19_tp_b | SELECT         | f
(12 rows)
WANT
)"
check iso 'SELECT * FROM aclexplode(NULL)' "$(cat <<'WANT'
 grantor | grantee | privilege_type | is_grantable 
---------+---------+----------------+--------------
(0 rows)
WANT
)"
check iso 'SELECT '\''app=rw*/app'\''::aclitem, '\''=r/app'\''::aclitem, '\''{=r/app,app=a*w/app}'\''::aclitem[]' "$(cat <<'WANT'
   aclitem   | aclitem |       aclitem        
-------------+---------+----------------------
 app=rw*/app | =r/app  | {=r/app,app=a*w/app}
(1 row)
WANT
)"
check iso 'SELECT '\''app=rx/app'\''::aclitem' "$(cat <<'WANT'
  aclitem   
------------
 app=rx/app
(1 row)
WANT
)"
check iso 'SELECT '\''app/app'\''::aclitem' "$(cat <<'WANT'
ERROR:  unrecognized key word: "app"
LINE 1: SELECT 'app/app'::aclitem
               ^
HINT:  ACL key word must be "group" or "user".
WANT
)"
check iso 'SELECT '\''app=r/'\''::aclitem' "$(cat <<'WANT'
ERROR:  a name must follow the "/" sign
LINE 1: SELECT 'app=r/'::aclitem
               ^
WANT
)"
check iso 'SELECT pg_typeof(relacl), pg_typeof(acldefault('\''r'\'', 10)) FROM pg_class WHERE relname = '\''pg_class'\''' "$(cat <<'WANT'
 pg_typeof | pg_typeof 
-----------+-----------
 aclitem[] | aclitem[]
(1 row)
WANT
)"
check iso 'DROP TABLE pg19_tp' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT grantor::regrole, grantee::regrole, privilege_type, is_grantable FROM aclexplode('\''{=r/app,pg19_tp_a=a*w/app,pg19_tp_b=X/pg19_tp_a}'\''::aclitem[]) ORDER BY grantee::regrole::text, 3' "$(cat <<'WANT'
  grantor  |  grantee  | privilege_type | is_grantable 
-----------+-----------+----------------+--------------
 app       | -         | SELECT         | f
 app       | pg19_tp_a | INSERT         | t
 app       | pg19_tp_a | UPDATE         | f
 pg19_tp_a | pg19_tp_b | EXECUTE        | f
(4 rows)
WANT
)"
check iso 'DROP ROLE pg19_tp_a, pg19_tp_b' "$(cat <<'WANT'

WANT
)"
check iso 'SET escape_string_warning = on' "$(cat <<'WANT'
ERROR:  unrecognized configuration parameter "escape_string_warning"
WANT
)"
check iso 'SET io_workers = 3' "$(cat <<'WANT'
ERROR:  unrecognized configuration parameter "io_workers"
WANT
)"
check iso 'SET nosuch_setting = 1' "$(cat <<'WANT'
ERROR:  unrecognized configuration parameter "nosuch_setting"
WANT
)"
check iso 'SET my.custom = '\''x'\''' "$(cat <<'WANT'

WANT
)"
check iso 'SET LOCAL work_mem = '\''8MB'\''' "$(cat <<'WANT'
WARNING:  SET LOCAL can only be used in transaction blocks
WANT
)"
check iso 'SET LOCAL work_mem = '\''lots'\''' "$(cat <<'WANT'
WARNING:  SET LOCAL can only be used in transaction blocks
ERROR:  invalid value for parameter "work_mem": "lots"
WANT
)"
check iso 'SET search_path = NULL' "$(cat <<'WANT'

WANT
)"
check iso 'SET temp_tablespaces = NULL' "$(cat <<'WANT'

WANT
)"
check iso 'SET work_mem = NULL' "$(cat <<'WANT'
ERROR:  NULL is an invalid value for work_mem
WANT
)"
check iso 'SELECT name, unit, category, vartype, min_val, max_val, boot_val, context FROM pg_settings WHERE name IN ('\''work_mem'\'', '\''statement_timeout'\'', '\''shared_buffers'\'', '\''search_path'\'', '\''log_min_messages'\'', '\''max_connections'\'') ORDER BY name' "$(cat <<'WANT'
       name        | unit |                       category                       | vartype | min_val |  max_val   |    boot_val     |  context   
-------------------+------+------------------------------------------------------+---------+---------+------------+-----------------+------------
 log_min_messages  |      | Reporting and Logging / When to Log                  | string  |         |            | warning         | superuser
 max_connections   |      | Connections and Authentication / Connection Settings | integer | 1       | 262143     | 100             | postmaster
 search_path       |      | Client Connection Defaults / Statement Behavior      | string  |         |            | "$user", public | user
 shared_buffers    | 8kB  | Resource Usage / Memory                              | integer | 16      | 1073741823 | 16384           | postmaster
 statement_timeout | ms   | Client Connection Defaults / Statement Behavior      | integer | 0       | 2147483647 | 0               | user
 work_mem          | kB   | Resource Usage / Memory                              | integer | 64      | 2147483647 | 4096            | user
(6 rows)
WANT
)"
check iso 'SELECT enumvals FROM pg_settings WHERE name = '\''wal_level'\''' "$(cat <<'WANT'
         enumvals          
---------------------------
 {minimal,replica,logical}
(1 row)
WANT
)"
check iso 'SET my.custom = '\''x'\''; SELECT name, setting, category, vartype, context FROM pg_settings WHERE name = '\''my.custom'\''' "$(cat <<'WANT'
 name | setting | category | vartype | context 
------+---------+----------+---------+---------
(0 rows)
WANT
)"
check iso 'DO $$ BEGIN PERFORM 1/0; END $$' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  SQL statement "SELECT 1/0"
PL/pgSQL function inline_code_block line 1 at PERFORM
WANT
)"
check iso 'DO $$ DECLARE x int; BEGIN x := 1/0; END $$' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  PL/pgSQL assignment "x := 1/0"
PL/pgSQL function inline_code_block line 1 at assignment
WANT
)"
check iso 'DO $$ DECLARE x int := 1/0; BEGIN NULL; END $$' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  PL/pgSQL expression "1/0"
PL/pgSQL function inline_code_block line 1 during statement block local variable initialization
WANT
)"
check iso 'DO $$ DECLARE x int; BEGIN
  x := 2;
  x := x / 0;
END $$' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  PL/pgSQL function inline_code_block line 3 at assignment
WANT
)"
check iso 'DO $$ BEGIN
  BEGIN
    RAISE '\''inner'\'';
  END;
END $$' "$(cat <<'WANT'
ERROR:  inner
CONTEXT:  PL/pgSQL function inline_code_block line 3 at RAISE
WANT
)"
check iso 'DO $$ BEGIN IF 1/0 = 1 THEN NULL; END IF; END $$' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  PL/pgSQL expression "1/0 = 1"
PL/pgSQL function inline_code_block line 1 at IF
WANT
)"
check iso 'DO $$ BEGIN RAISE EXCEPTION '\''boom %'\'', 1; END $$' "$(cat <<'WANT'
ERROR:  boom 1
CONTEXT:  PL/pgSQL function inline_code_block line 1 at RAISE
WANT
)"
check iso 'DO $$ BEGIN ASSERT 1 = 2, '\''no'\''; END $$' "$(cat <<'WANT'
ERROR:  no
CONTEXT:  PL/pgSQL function inline_code_block line 1 at ASSERT
WANT
)"
check iso 'DO $$ BEGIN INSERT INTO nosuch VALUES (1); END $$' "$(cat <<'WANT'
ERROR:  relation "nosuch" does not exist
LINE 1: INSERT INTO nosuch VALUES (1)
                    ^
QUERY:  INSERT INTO nosuch VALUES (1)
CONTEXT:  PL/pgSQL function inline_code_block line 1 at SQL statement
WANT
)"
check iso 'DO $$ BEGIN
  CREATE TEMP TABLE pg19_t (k int); INSERT INTO pg19_t VALUES (1/0); END $$' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  SQL statement "INSERT INTO pg19_t VALUES (1/0)"
PL/pgSQL function inline_code_block line 2 at SQL statement
WANT
)"
check iso 'CREATE FUNCTION pg19_f(a int) RETURNS int LANGUAGE plpgsql AS $$ BEGIN RETURN a / 0; END $$' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT pg19_f(3)' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  PL/pgSQL function pg19_f(integer) line 1 at RETURN
WANT
)"
check iso 'CREATE FUNCTION pg19_g(a int, b text) RETURNS int LANGUAGE plpgsql AS $$ BEGIN
  RETURN pg19_f(a); END $$' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT pg19_g(3, '\''x'\'')' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  PL/pgSQL function pg19_f(integer) line 1 at RETURN
PL/pgSQL function pg19_g(integer,text) line 2 at RETURN
WANT
)"
check iso 'CREATE PROCEDURE pg19_p(a int) LANGUAGE plpgsql AS $$ BEGIN
  PERFORM 1/a; END $$' "$(cat <<'WANT'

WANT
)"
check iso 'CALL pg19_p(0)' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  SQL statement "SELECT 1/a"
PL/pgSQL function pg19_p(integer) line 2 at PERFORM
WANT
)"
check iso 'DO $$ BEGIN CALL pg19_p(0); END $$' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  SQL statement "SELECT 1/a"
PL/pgSQL function pg19_p(integer) line 2 at PERFORM
SQL statement "CALL pg19_p(0)"
PL/pgSQL function inline_code_block line 1 at CALL
WANT
)"
check iso 'CREATE TABLE pg19_tt (k int)' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE FUNCTION pg19_tf() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.k := NEW.k / 0; RETURN NEW; END $$' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE TRIGGER pg19_tr BEFORE INSERT ON pg19_tt FOR EACH ROW EXECUTE FUNCTION pg19_tf()' "$(cat <<'WANT'

WANT
)"
check iso 'INSERT INTO pg19_tt VALUES (1)' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  PL/pgSQL function pg19_tf() line 1 at assignment
WANT
)"
check iso 'CREATE FUNCTION pg19_tf2() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
  NEW.k := nosuch; RETURN NEW; END $$' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE TRIGGER pg19_tr2 BEFORE UPDATE ON pg19_tt FOR EACH ROW EXECUTE FUNCTION pg19_tf2()' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE FUNCTION pg19_tf3() RETURNS trigger LANGUAGE plpgsql AS $$ DECLARE d int := 1/0; BEGIN RETURN NEW; END $$' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE TRIGGER pg19_tr3 BEFORE DELETE ON pg19_tt FOR EACH ROW EXECUTE FUNCTION pg19_tf3()' "$(cat <<'WANT'

WANT
)"
check iso 'DROP TRIGGER pg19_tr ON pg19_tt; INSERT INTO pg19_tt VALUES (1)' "$(cat <<'WANT'

WANT
)"
check iso 'UPDATE pg19_tt SET k = 2' "$(cat <<'WANT'
ERROR:  column "nosuch" does not exist
LINE 1: NEW.k := nosuch
                 ^
QUERY:  NEW.k := nosuch
CONTEXT:  PL/pgSQL function pg19_tf2() line 2 at assignment
WANT
)"
check iso 'DELETE FROM pg19_tt' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  PL/pgSQL expression "1/0"
PL/pgSQL function pg19_tf3() line 1 during statement block local variable initialization
WANT
)"
check iso 'DROP TABLE pg19_tt' "$(cat <<'WANT'

WANT
)"
check iso 'CREATE FUNCTION pg19_h() RETURNS int LANGUAGE plpgsql AS $$ BEGIN
  RETURN 1/0; END $$' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT pg19_h()' "$(cat <<'WANT'
ERROR:  division by zero
CONTEXT:  PL/pgSQL expression "1/0"
PL/pgSQL function pg19_h() line 2 at RETURN
WANT
)"
check iso 'CREATE FUNCTION pg19_i() RETURNS int LANGUAGE plpgsql AS $$ BEGIN
  RETURN nosuch + 1; END $$' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT pg19_i()' "$(cat <<'WANT'
ERROR:  column "nosuch" does not exist
LINE 1: nosuch + 1
        ^
QUERY:  nosuch + 1
CONTEXT:  PL/pgSQL function pg19_i() line 2 at RETURN
WANT
)"
check iso 'DROP FUNCTION pg19_h(), pg19_i()' "$(cat <<'WANT'

WANT
)"
check iso 'DO $$ DECLARE x int; BEGIN x := nosuch + 1; END $$' "$(cat <<'WANT'
ERROR:  column "nosuch" does not exist
LINE 1: x := nosuch + 1
             ^
QUERY:  x := nosuch + 1
CONTEXT:  PL/pgSQL function inline_code_block line 1 at assignment
WANT
)"
check iso 'DO $$ BEGIN IF nosuch THEN NULL; END IF; END $$' "$(cat <<'WANT'
ERROR:  column "nosuch" does not exist
LINE 1: nosuch
        ^
QUERY:  nosuch
CONTEXT:  PL/pgSQL function inline_code_block line 1 at IF
WANT
)"
check iso 'DO $$ DECLARE x int := nosuch; BEGIN NULL; END $$' "$(cat <<'WANT'
ERROR:  column "nosuch" does not exist
LINE 1: nosuch
        ^
QUERY:  nosuch
CONTEXT:  PL/pgSQL function inline_code_block line 1 during statement block local variable initialization
WANT
)"
check iso 'DROP FUNCTION pg19_tf(), pg19_tf2(), pg19_tf3(), pg19_g(int, text), pg19_f(int)' "$(cat <<'WANT'

WANT
)"
check iso 'DROP PROCEDURE pg19_p(int)' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT oid, oprname, oprkind, oprleft::regtype, oprright::regtype, oprresult::regtype, oprcom, oprnegate, oprcode, oprcanmerge, oprcanhash, oprrest, oprjoin FROM pg_operator WHERE oprname = '\''='\'' AND oprleft = '\''int4'\''::regtype AND oprright = '\''int4'\''::regtype' "$(cat <<'WANT'
 oid | oprname | oprkind | oprleft | oprright | oprresult | oprcom | oprnegate | oprcode | oprcanmerge | oprcanhash | oprrest |  oprjoin  
-----+---------+---------+---------+----------+-----------+--------+-----------+---------+-------------+------------+---------+-----------
  96 | =       | b       | integer | integer  | boolean   |     96 |       518 | int4eq  | t           | t          | eqsel   | eqjoinsel
(1 row)
WANT
)"
check iso 'SELECT oid, oprname, oprcode FROM pg_operator WHERE oprname = '\''||'\'' AND oprleft = '\''text'\''::regtype AND oprright = '\''text'\''::regtype' "$(cat <<'WANT'
 oid | oprname | oprcode 
-----+---------+---------
 654 | ||      | textcat
(1 row)
WANT
)"
check iso 'SELECT oid, oprname, oprkind, oprcode FROM pg_operator WHERE oprname = '\''-'\'' AND oprleft = 0 AND oprright = '\''int4'\''::regtype' "$(cat <<'WANT'
 oid | oprname | oprkind | oprcode 
-----+---------+---------+---------
 558 | -       | l       | int4um
(1 row)
WANT
)"
check iso 'SELECT int4eq(1, 1), texteq('\''a'\'', '\''b'\''), int4pl(2, 3)' "$(cat <<'WANT'
 int4eq | texteq | int4pl 
--------+--------+--------
 t      | f      |      5
(1 row)
WANT
)"
check iso 'SELECT proname, prorettype::regtype FROM pg_proc WHERE oid = 65' "$(cat <<'WANT'
 proname | prorettype 
---------+------------
 int4eq  | boolean
(1 row)
WANT
)"
check iso 'SELECT oid, castsource::regtype, casttarget::regtype, castfunc, castcontext, castmethod FROM pg_cast WHERE castsource = '\''int4'\''::regtype AND casttarget IN ('\''int8'\''::regtype, '\''text'\''::regtype, '\''numeric'\''::regtype, '\''bool'\''::regtype) ORDER BY casttarget' "$(cat <<'WANT'
  oid  | castsource | casttarget | castfunc | castcontext | castmethod 
-------+------------+------------+----------+-------------+------------
 10034 | integer    | boolean    |     2557 | e           | f
 10010 | integer    | bigint     |      481 | i           | f
 10014 | integer    | numeric    |     1740 | i           | f
(3 rows)
WANT
)"
check iso 'SELECT oid, castsource::regtype, casttarget::regtype, castfunc, castcontext, castmethod FROM pg_cast WHERE castsource = '\''varchar'\''::regtype AND casttarget = '\''text'\''::regtype' "$(cat <<'WANT'
  oid  |    castsource     | casttarget | castfunc | castcontext | castmethod 
-------+-------------------+------------+----------+-------------+------------
 10141 | character varying | text       |        0 | i           | b
(1 row)
WANT
)"

# regprocedure of a built-in by its signature, schema-qualified or not; RESET's refusals in Postgres' order
check iso 'SELECT '\''pg_catalog.lower(text)'\''::regprocedure, '\''int4eq(int4, int4)'\''::regprocedure, '\''now()'\''::regprocedure, '\''substr(text,int,int)'\''::regprocedure' "$(cat <<'WANT'
 regprocedure |      regprocedure       | regprocedure |         regprocedure         
--------------+-------------------------+--------------+------------------------------
 lower(text)  | int4eq(integer,integer) | now()        | substr(text,integer,integer)
(1 row)
WANT
)"
check iso 'SELECT '\''lower(int4)'\''::regprocedure' "$(cat <<'WANT'
ERROR:  function "lower(int4)" does not exist
LINE 1: SELECT 'lower(int4)'::regprocedure
               ^
WANT
)"
check iso 'SELECT '\''lower(nosuch)'\''::regprocedure' "$(cat <<'WANT'
ERROR:  type "nosuch" does not exist
LINE 1: SELECT 'lower(nosuch)'::regprocedure
               ^
WANT
)"
check iso 'SELECT '\''lower(text'\''::regprocedure' "$(cat <<'WANT'
ERROR:  expected a right parenthesis
LINE 1: SELECT 'lower(text'::regprocedure
               ^
WANT
)"
check iso 'RESET escape_string_warning' "$(cat <<'WANT'
ERROR:  unrecognized configuration parameter "escape_string_warning"
WANT
)"
check iso 'RESET transaction_isolation' "$(cat <<'WANT'
ERROR:  parameter "transaction_isolation" cannot be reset
WANT
)"
check iso 'RESET seed' "$(cat <<'WANT'
ERROR:  parameter "seed" cannot be reset
WANT
)"
check iso 'RESET server_version' "$(cat <<'WANT'
ERROR:  parameter "server_version" cannot be changed
WANT
)"
check iso 'RESET max_locks_per_transaction' "$(cat <<'WANT'
ERROR:  parameter "max_locks_per_transaction" cannot be changed without restarting the server
WANT
)"
check iso 'RESET nosuch.x' "$(cat <<'WANT'

WANT
)"

# the catalog columns Postgres 19 added, which pg_dump 19 and psql 19 read
check iso 'SELECT attrelid::regclass, attname, atttypid::regtype FROM pg_attribute WHERE attname IN ('\''fdwconnection'\'', '\''puballsequences'\'', '\''prexcept'\'', '\''slotsync_skip_reason'\'', '\''subretaindeadtuples'\'', '\''submaxretention'\'', '\''subretentionactive'\'', '\''subserver'\'', '\''subwalrcvtimeout'\'', '\''rngconstruct2'\'', '\''rngconstruct3'\'', '\''rngmltconstruct0'\'', '\''rngmltconstruct1'\'', '\''rngmltconstruct2'\'', '\''tableid'\'') AND attrelid::regclass::text NOT LIKE '\''pg_stats_ext%'\'' OR (attrelid = '\''pg_stats'\''::regclass AND attname = '\''attnum'\'') ORDER BY 1::text, 2' "$(cat <<'WANT'
        attrelid         |       attname        | atttypid 
-------------------------+----------------------+----------
 pg_stats                | attnum               | smallint
 pg_foreign_data_wrapper | fdwconnection        | oid
 pg_publication_rel      | prexcept             | boolean
 pg_publication          | puballsequences      | boolean
 pg_range                | rngconstruct2        | regproc
 pg_range                | rngconstruct3        | regproc
 pg_range                | rngmltconstruct0     | regproc
 pg_range                | rngmltconstruct1     | regproc
 pg_range                | rngmltconstruct2     | regproc
 pg_replication_slots    | slotsync_skip_reason | text
 pg_subscription         | submaxretention      | integer
 pg_subscription         | subretaindeadtuples  | boolean
 pg_subscription         | subretentionactive   | boolean
 pg_subscription         | subserver            | oid
 pg_subscription         | subwalrcvtimeout     | text
 pg_stats                | tableid              | oid
(16 rows)
WANT
)"
check iso 'CREATE TABLE pg19_st (a int, b text); INSERT INTO pg19_st VALUES (1, '\''x'\''), (2, '\''y'\''); ANALYZE pg19_st; SELECT tablename, tableid = '\''pg19_st'\''::regclass AS same, attname, attnum FROM pg_stats WHERE tablename = '\''pg19_st'\'' ORDER BY attnum; DROP TABLE pg19_st' "$(cat <<'WANT'
 tablename | same | attname | attnum 
-----------+------+---------+--------
 pg19_st   | t    | a       |      1
 pg19_st   | t    | b       |      2
(2 rows)
WANT
)"

# A row a CHECK refuses after the reader read past its first MiB: the batch keeps its rows' text, so CONTEXT quotes it.
big=$(awk 'BEGIN { for (i = 1; i <= 30000; i++) printf "%d\\t%s\\n", i, i == 18585 ? "bad" : sprintf("%050d", i) }')
checkin 'CREATE TABLE pg19_cbig (id int, s text CHECK (s <> '\''bad'\'')); COPY pg19_cbig FROM STDIN' "$big" "$(cat <<'WANT'
ERROR:  new row for relation "pg19_cbig" violates check constraint "pg19_cbig_s_check"
DETAIL:  Failing row contains (18585, bad).
CONTEXT:  COPY pg19_cbig, line 18585: "18585	bad"
WANT
)"

# the cumulative statistics, each statement in a session of its own: Postgres' counters reach its views when the session that made them ends
checkf iso 'CREATE TABLE pg19_sc (id int PRIMARY KEY, v int, w text); CREATE INDEX pg19_sc_v ON pg19_sc (v); INSERT INTO pg19_sc SELECT g, g, '\''x'\'' FROM generate_series(1, 5) g' "$(cat <<'WANT'

WANT
)"
checkf iso 'UPDATE pg19_sc SET v = 0 WHERE id = 2' "$(cat <<'WANT'

WANT
)"
checkf iso 'DELETE FROM pg19_sc WHERE id = 5' "$(cat <<'WANT'

WANT
)"
checkf iso 'BEGIN; INSERT INTO pg19_sc VALUES (9, 9, '\''y'\''); ROLLBACK' "$(cat <<'WANT'

WANT
)"
checkf iso 'SELECT count(*) FROM pg19_sc' "$(cat <<'WANT'
 count 
-------
     4
(1 row)
WANT
)"
checkf iso 'SELECT v FROM pg19_sc WHERE id = 3' "$(cat <<'WANT'
 v 
---
 3
(1 row)
WANT
)"
checkf iso 'SELECT v FROM pg19_sc WHERE id = $1 \bind 4 \g' "$(cat <<'WANT'
 v 
---
 4
(1 row)
WANT
)"
checkf iso 'SELECT v FROM pg19_sc WHERE id = $1 \bind 42 \g' "$(cat <<'WANT'
 v 
---
(0 rows)
WANT
)"
checkf iso 'UPDATE pg19_sc SET w = '\''z'\'' WHERE id = $1 \bind 1 \g' "$(cat <<'WANT'

WANT
)"
checkf iso 'SELECT * FROM pg19_sc WHERE id = $1 FOR UPDATE \bind 3 \g' "$(cat <<'WANT'
 id | v | w 
----+---+---
  3 | 3 | x
(1 row)
WANT
)"
checkf iso 'SET enable_bitmapscan = off; SET enable_seqscan = off; SELECT id, w FROM pg19_sc WHERE v = 3' "$(cat <<'WANT'
 id | w 
----+---
  3 | x
(1 row)
WANT
)"
checkf iso 'SELECT relname, seq_scan, seq_tup_read, idx_scan, idx_tup_fetch, n_tup_ins, n_tup_upd, n_tup_del, n_live_tup, n_dead_tup, n_mod_since_analyze, n_ins_since_vacuum, last_seq_scan IS NOT NULL AS seq_at, last_idx_scan IS NOT NULL AS idx_at, vacuum_count, analyze_count, last_analyze IS NULL AS never_analyzed, stats_reset FROM pg_stat_user_tables WHERE relname = '\''pg19_sc'\''' "$(cat <<'WANT'
 relname | seq_scan | seq_tup_read | idx_scan | idx_tup_fetch | n_tup_ins | n_tup_upd | n_tup_del | n_live_tup | n_dead_tup | n_mod_since_analyze | n_ins_since_vacuum | seq_at | idx_at | vacuum_count | analyze_count | never_analyzed | stats_reset 
---------+----------+--------------+----------+---------------+-----------+-----------+-----------+------------+------------+---------------------+--------------------+--------+--------+--------------+---------------+----------------+-------------
 pg19_sc |        3 |            4 |        8 |             7 |         6 |         2 |         1 |          4 |          4 |                   8 |                  6 | t      | t      |            0 |             0 | t              | 
(1 row)
WANT
)"
checkf iso 'SELECT indexrelname, idx_scan, idx_tup_read, idx_tup_fetch, last_idx_scan IS NOT NULL AS at FROM pg_stat_user_indexes WHERE relname = '\''pg19_sc'\'' ORDER BY 1' "$(cat <<'WANT'
 indexrelname | idx_scan | idx_tup_read | idx_tup_fetch | at 
--------------+----------+--------------+---------------+----
 pg19_sc_pkey |        7 |            6 |             6 | t
 pg19_sc_v    |        1 |            1 |             1 | t
(2 rows)
WANT
)"
checkf iso 'ANALYZE pg19_sc' "$(cat <<'WANT'

WANT
)"
checkf iso 'VACUUM pg19_sc' "$(cat <<'WANT'

WANT
)"
checkf iso 'SELECT n_live_tup, n_dead_tup, n_mod_since_analyze, n_ins_since_vacuum, vacuum_count, analyze_count, last_vacuum IS NOT NULL AS vacuumed, last_analyze IS NOT NULL AS analyzed, total_analyze_time >= 0 AS timed FROM pg_stat_all_tables WHERE relname = '\''pg19_sc'\''' "$(cat <<'WANT'
 n_live_tup | n_dead_tup | n_mod_since_analyze | n_ins_since_vacuum | vacuum_count | analyze_count | vacuumed | analyzed | timed 
------------+------------+---------------------+--------------------+--------------+---------------+----------+----------+-------
          4 |          0 |                   0 |                  0 |            1 |             1 | t        | t        | t
(1 row)
WANT
)"
checkf iso 'SELECT relname FROM pg_stat_sys_tables WHERE relname = '\''pg19_sc'\'' UNION ALL SELECT schemaname || '\''.'\'' || relname FROM pg_stat_sys_tables WHERE relname = '\''pg_class'\''' "$(cat <<'WANT'
       relname       
---------------------
 pg_catalog.pg_class
(1 row)
WANT
)"
checkf iso 'SELECT pg_stat_reset_single_table_counters('\''pg19_sc'\''::regclass)' "$(cat <<'WANT'
 pg_stat_reset_single_table_counters 
-------------------------------------
 
(1 row)
WANT
)"
checkf iso 'SELECT n_tup_ins, n_live_tup, seq_scan, stats_reset IS NOT NULL AS reset FROM pg_stat_user_tables WHERE relname = '\''pg19_sc'\''' "$(cat <<'WANT'
 n_tup_ins | n_live_tup | seq_scan | reset 
-----------+------------+----------+-------
         0 |          0 |        0 | t
(1 row)
WANT
)"
checkf iso 'SELECT indexrelname, idx_scan, stats_reset IS NOT NULL AS reset FROM pg_stat_user_indexes WHERE relname = '\''pg19_sc'\'' ORDER BY 1' "$(cat <<'WANT'
 indexrelname | idx_scan | reset 
--------------+----------+-------
 pg19_sc_pkey |        7 | f
 pg19_sc_v    |        1 | f
(2 rows)
WANT
)"
checkf iso 'SELECT datname, confl_tablespace, confl_lock, confl_snapshot, confl_bufferpin, confl_deadlock, confl_active_logicalslot FROM pg_stat_database_conflicts WHERE datname = current_database()' "$(cat <<'WANT'
 datname  | confl_tablespace | confl_lock | confl_snapshot | confl_bufferpin | confl_deadlock | confl_active_logicalslot 
----------+------------------+------------+----------------+-----------------+----------------+--------------------------
 postgres |                0 |          0 |              0 |               0 |              0 |                        0
(1 row)
WANT
)"
checkf iso 'SELECT count(*) FROM pg_stat_user_functions' "$(cat <<'WANT'
 count 
-------
     0
(1 row)
WANT
)"
# What a Postgres 19 subscriber asks its publisher at CREATE SUBSCRIPTION: the sequences beside the tables.
check iso 'CREATE TABLE pg19_pubt (id int PRIMARY KEY); CREATE PUBLICATION pg19_pub FOR TABLE pg19_pubt' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT * FROM pg_publication_sequences' "$(cat <<'WANT'
 pubname | schemaname | sequencename 
---------+------------+--------------
(0 rows)
WANT
)"
check iso 'SELECT * FROM pg_get_publication_sequences('\''pg19_pub'\'')' "$(cat <<'WANT'
 relid 
-------
(0 rows)
WANT
)"
check iso 'SELECT * FROM pg_get_publication_sequences('\''nopub'\'')' "$(cat <<'WANT'
ERROR:  publication "nopub" does not exist
WANT
)"
check iso 'SELECT attname, atttypid::regtype FROM pg_attribute WHERE attrelid = '\''pg_publication_sequences'\''::regclass ORDER BY attnum' "$(cat <<'WANT'
   attname    | atttypid 
--------------+----------
 pubname      | name
 schemaname   | name
 sequencename | name
(3 rows)
WANT
)"
check iso 'SELECT DISTINCT n.nspname, c.relname, c.relkind, gpt.attrs FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN (SELECT (pg_get_publication_tables(VARIADIC array_agg(pubname::text))).* FROM pg_publication WHERE pubname IN ('\''pg19_pub'\'')) AS gpt ON gpt.relid = c.oid UNION ALL SELECT DISTINCT s.schemaname, s.sequencename, '\''S'\''::"char" AS relkind, NULL::int2vector AS attrs FROM pg_catalog.pg_publication_sequences s WHERE s.pubname IN ('\''pg19_pub'\'')' "$(cat <<'WANT'
 nspname |  relname  | relkind | attrs 
---------+-----------+---------+-------
 public  | pg19_pubt | r       | 1
(1 row)
WANT
)"

# The tablesync of a Postgres 19 subscriber: one table's column list and row filter, from pg_get_publication_tables of
# the subscription's publications and the table's OID.
check iso 'CREATE TABLE pg19_pt2 (id int PRIMARY KEY, v text, w int); CREATE TABLE pg19_pu2 (id int PRIMARY KEY); CREATE PUBLICATION pg19_p1 FOR TABLE pg19_pt2 (id, v) WHERE (id > 1), pg19_pu2; CREATE PUBLICATION pg19_p2 FOR TABLE pg19_pt2' "$(cat <<'WANT'

WANT
)"
check iso 'SELECT DISTINCT  (CASE WHEN (array_length(gpt.attrs, 1) = c.relnatts)   THEN NULL ELSE gpt.attrs END)  FROM pg_get_publication_tables(ARRAY['\''pg19_p1'\''], '\''pg19_pt2'\''::regclass) gpt,  pg_class c WHERE c.oid = gpt.relid' "$(cat <<'WANT'
 attrs 
-------
 1 2
(1 row)
WANT
)"
check iso 'SELECT DISTINCT pg_get_expr(gpt.qual, gpt.relid)  FROM pg_get_publication_tables(ARRAY['\''pg19_p1'\''], '\''pg19_pt2'\''::regclass) gpt' "$(cat <<'WANT'
 pg_get_expr 
-------------
 (id > 1)
(1 row)
WANT
)"
check iso 'SELECT p.pubname, g.attrs, g.qual IS NULL AS unfiltered FROM pg_get_publication_tables(ARRAY['\''pg19_p1'\'', '\''pg19_p2'\''], '\''pg19_pt2'\''::regclass) g JOIN pg_publication p ON p.oid = g.pubid ORDER BY 1' "$(cat <<'WANT'
 pubname | attrs | unfiltered 
---------+-------+------------
 pg19_p1 | 1 2   | f
 pg19_p2 | 1 2 3 | t
(2 rows)
WANT
)"
check iso 'SELECT count(*) FROM pg_get_publication_tables(ARRAY['\''pg19_p1'\''], 0) a, pg_get_publication_tables(ARRAY['\''nop'\''], '\''pg19_pu2'\''::regclass) b' "$(cat <<'WANT'
 count 
-------
     0
(1 row)
WANT
)"
checkf iso 'SELECT count(*) FROM pg_stat_subscription_stats' "$(cat <<'WANT'
 count 
-------
     0
(1 row)
WANT
)"
checkf iso 'SELECT type, count(*) FROM pg_wait_events GROUP BY 1 ORDER BY type COLLATE "C"' "$(cat <<'WANT'
   type    | count 
-----------+-------
 Activity  |    18
 Buffer    |     4
 Client    |     9
 Extension |     1
 IO        |    83
 IPC       |    62
 LWLock    |    87
 Lock      |    12
 Timeout   |    11
(9 rows)
WANT
)"
checkf iso 'SELECT * FROM pg_wait_events WHERE type = '\''Buffer'\'' ORDER BY name COLLATE "C"' "$(cat <<'WANT'
  type  |         name         |                                                                                 description                                                                                 
--------+----------------------+-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------
 Buffer | BufferCleanup        | Waiting to acquire an exclusive pin on a buffer. Buffer pin waits can be protracted if another process holds an open cursor that last read data from the buffer in question
 Buffer | BufferExclusive      | Waiting to acquire an exclusive lock on a buffer
 Buffer | BufferShareExclusive | Waiting to acquire a share exclusive lock on a buffer
 Buffer | BufferShared         | Waiting to acquire a shared lock on a buffer
(4 rows)
WANT
)"
checkf iso 'DROP TABLE pg19_sc' "$(cat <<'WANT'

WANT
)"

# COPY TO of a partitioned table (Postgres 19): each leaf whole, breadth first and by oid, columns by the root's names,
# under the root's rights alone; with the root's row security, as COPY (SELECT ...) reads it
check iso 'CREATE TABLE pg19_cp (k int, v text, w int) PARTITION BY RANGE (k)' ""
check iso 'CREATE TABLE pg19_cp_hi PARTITION OF pg19_cp FOR VALUES FROM (100) TO (200) PARTITION BY LIST (w)' ""
check iso 'CREATE TABLE pg19_cp_lo (v text, w int, k int)' ""
check iso 'ALTER TABLE pg19_cp ATTACH PARTITION pg19_cp_lo FOR VALUES FROM (0) TO (100)' ""
check iso 'CREATE TABLE pg19_cp_hi_a PARTITION OF pg19_cp_hi FOR VALUES IN (1)' ""
check iso 'CREATE TABLE pg19_cp_hi_b PARTITION OF pg19_cp_hi FOR VALUES IN (2)' ""
check iso 'CREATE TABLE pg19_cp_mid PARTITION OF pg19_cp FOR VALUES FROM (200) TO (300)' ""
check iso 'INSERT INTO pg19_cp VALUES (150, '\''b2'\'', 2), (5, '\''a'\'', 1), (250, '\''m'\'', 9), (120, '\''b1'\'', 1), (7, '\''c'\'', NULL)' ""
check iso 'COPY pg19_cp TO STDOUT' "$(cat <<'WANT'
5	a	1
7	c	\N
250	m	9
120	b1	1
150	b2	2
WANT
)"
check iso 'COPY pg19_cp (w, k) TO STDOUT WITH (FORMAT csv, HEADER)' "$(cat <<'WANT'
w,k
1,5
,7
9,250
1,120
2,150
WANT
)"
check iso 'COPY pg19_cp TO STDOUT WITH (FORMAT json)' "$(cat <<'WANT'
{"k":5,"v":"a","w":1}
{"k":7,"v":"c","w":null}
{"k":250,"v":"m","w":9}
{"k":120,"v":"b1","w":1}
{"k":150,"v":"b2","w":2}
WANT
)"
check iso 'COPY pg19_cp_hi TO STDOUT' "$(cat <<'WANT'
120	b1	1
150	b2	2
WANT
)"
check iso 'CREATE ROLE pg19_cpr' ""
check iso 'GRANT SELECT ON pg19_cp TO pg19_cpr' ""
check iso 'SET ROLE pg19_cpr; COPY pg19_cp TO STDOUT' "$(cat <<'WANT'
5	a	1
7	c	\N
250	m	9
120	b1	1
150	b2	2
WANT
)"
check iso 'SET ROLE pg19_cpr; SELECT count(*) FROM pg19_cp_lo' "$(cat <<'WANT'
ERROR:  permission denied for table pg19_cp_lo
WANT
)"
check iso 'ALTER TABLE pg19_cp ENABLE ROW LEVEL SECURITY' ""
check iso 'CREATE POLICY pg19_cpp ON pg19_cp USING (k < 200)' ""
check iso 'SET ROLE pg19_cpr; COPY pg19_cp TO STDOUT' "$(cat <<'WANT'
5	a	1
7	c	\N
120	b1	1
150	b2	2
WANT
)"
check iso 'CREATE TABLE pg19_cpe (a int) PARTITION BY LIST (a)' ""
check iso 'COPY pg19_cpe TO STDOUT (FORMAT csv, HEADER)' "a"
check iso 'COPY pg19_cp (nope) TO STDOUT' "ERROR:  column \"nope\" of relation \"pg19_cp\" does not exist"
check iso 'SELECT pg_partition_root('\''pg19_cp_hi_a'\'')::text, pg_partition_root('\''pg19_cp'\'')::text, pg_partition_root('\''pg19_cp_lo'\'')::text, pg_partition_root('\''pg_class'\'') IS NULL' "$(cat <<'WANT'
 pg_partition_root | pg_partition_root | pg_partition_root | ?column? 
-------------------+-------------------+-------------------+----------
 pg19_cp           | pg19_cp           | pg19_cp           | t
(1 row)
WANT
)"
check iso 'DROP TABLE pg19_cp, pg19_cpe; DROP ROLE pg19_cpr' ""
# FOR ALL SEQUENCES, Postgres 19's publication of every sequence, which its subscribers synchronize.
check iso 'CREATE SEQUENCE pg19_sq1 START 5; CREATE TABLE pg19_sqt (id serial PRIMARY KEY, v text); SELECT nextval('\''pg19_sq1'\'')' "$(cat <<'WANT'
 nextval 
---------
       5
(1 row)
WANT
)"
check iso 'CREATE PUBLICATION pg19_qa FOR ALL SEQUENCES; CREATE PUBLICATION pg19_qb FOR ALL TABLES, ALL SEQUENCES; CREATE PUBLICATION pg19_qc FOR ALL SEQUENCES, ALL TABLES WITH (publish = '\''insert'\'')' "$(cat <<'WANT'
NOTICE:  publication parameters are not applicable to sequence synchronization and will be ignored for sequences
WANT
)"
check iso 'CREATE PUBLICATION pg19_qd FOR ALL SEQUENCES, ALL SEQUENCES' "$(cat <<'WANT'
ERROR:  invalid publication object list
LINE 1: CREATE PUBLICATION pg19_qd FOR ALL SEQUENCES, ALL SEQUENCES
                                                      ^
DETAIL:  ALL SEQUENCES can be specified only once.
WANT
)"
check iso 'CREATE PUBLICATION pg19_qd FOR ALL TABLES, ALL TABLES' "$(cat <<'WANT'
ERROR:  invalid publication object list
LINE 1: CREATE PUBLICATION pg19_qd FOR ALL TABLES, ALL TABLES
                                                   ^
DETAIL:  ALL TABLES can be specified only once.
WANT
)"
check iso 'CREATE PUBLICATION pg19_qd FOR ALL SEQUENCES, TABLE pg19_sqt' "$(cat <<'WANT'
ERROR:  syntax error at or near "TABLE"
LINE 1: CREATE PUBLICATION pg19_qd FOR ALL SEQUENCES, TABLE pg19_sqt
                                                      ^
WANT
)"
check iso 'CREATE PUBLICATION pg19_qd FOR TABLE pg19_sqt, ALL SEQUENCES' "$(cat <<'WANT'
ERROR:  syntax error at or near "ALL"
LINE 1: CREATE PUBLICATION pg19_qd FOR TABLE pg19_sqt, ALL SEQUENCES
                                                       ^
WANT
)"
check iso 'SELECT pubname, puballtables, puballsequences, pubinsert, pubupdate FROM pg_publication WHERE pubname LIKE '\''pg19_q_'\'' ORDER BY 1' "$(cat <<'WANT'
 pubname | puballtables | puballsequences | pubinsert | pubupdate 
---------+--------------+-----------------+-----------+-----------
 pg19_qa | f            | t               | t         | t
 pg19_qb | t            | t               | t         | t
 pg19_qc | t            | t               | t         | f
(3 rows)
WANT
)"
check iso 'SELECT * FROM pg_publication_sequences WHERE pubname LIKE '\''pg19_q_'\'' ORDER BY 1, 2, 3' "$(cat <<'WANT'
 pubname | schemaname |  sequencename   
---------+------------+-----------------
 pg19_qa | public     | pg19_sq1
 pg19_qa | public     | pg19_sqt_id_seq
 pg19_qb | public     | pg19_sq1
 pg19_qb | public     | pg19_sqt_id_seq
 pg19_qc | public     | pg19_sq1
 pg19_qc | public     | pg19_sqt_id_seq
(6 rows)
WANT
)"
check iso 'SELECT relid::regclass FROM pg_get_publication_sequences('\''pg19_qa'\'') ORDER BY 1::text' "$(cat <<'WANT'
      relid      
-----------------
 pg19_sq1
 pg19_sqt_id_seq
(2 rows)
WANT
)"
check iso 'SELECT last_value, is_called, page_lsn IS NOT NULL AS has_lsn FROM pg_get_sequence_data('\''pg19_sq1'\'')' "$(cat <<'WANT'
 last_value | is_called | has_lsn 
------------+-----------+---------
          5 | t         | t
(1 row)
WANT
)"
check iso 'SELECT * FROM pg_get_sequence_data('\''pg19_sqt'\''::regclass)' "$(cat <<'WANT'
 last_value | is_called | page_lsn 
------------+-----------+----------
            |           | 
(1 row)
WANT
)"
check iso 'ALTER PUBLICATION pg19_qa ADD TABLE pg19_sqt' "$(cat <<'WANT'
ERROR:  publication "pg19_qa" is defined as FOR ALL SEQUENCES
DETAIL:  Tables or sequences cannot be added to or dropped from FOR ALL SEQUENCES publications.
WANT
)"
check iso 'ALTER PUBLICATION pg19_qb ADD TABLES IN SCHEMA public' "$(cat <<'WANT'
ERROR:  publication "pg19_qb" is defined as FOR ALL TABLES, ALL SEQUENCES
DETAIL:  Schemas cannot be added to or dropped from FOR ALL TABLES, ALL SEQUENCES publications.
WANT
)"
check iso 'ALTER PUBLICATION pg19_qa SET (publish = '\''insert'\'')' "$(cat <<'WANT'
NOTICE:  publication parameters are not applicable to sequence synchronization and will be ignored for sequences
WANT
)"
check psql19 '\dRp pg19_q*' "$(cat <<'WANT'
                                                 List of publications
  Name   | Owner | All tables | All sequences | Inserts | Updates | Deletes | Truncates | Generated columns | Via root 
---------+-------+------------+---------------+---------+---------+---------+-----------+-------------------+----------
 pg19_qa | app   | f          | t             | t       | f       | f       | f         | none              | f
 pg19_qb | app   | t          | t             | t       | t       | t       | t         | none              | f
 pg19_qc | app   | t          | t             | t       | f       | f       | f         | none              | f
(3 rows)
WANT
)"
check iso 'CREATE ROLE pg19_np; GRANT CREATE ON DATABASE postgres TO pg19_np; SET ROLE pg19_np; CREATE PUBLICATION pg19_qx FOR ALL SEQUENCES' "$(cat <<'WANT'
ERROR:  must be superuser to create a FOR ALL TABLES or ALL SEQUENCES publication
WANT
)"
check iso 'SELECT s.seqidx, has_sequence_privilege(c.oid, '\''SELECT'\''), ps.last_value, ps.is_called, seq.seqtypid, seq.seqstart, seq.seqincrement, seq.seqmin, seq.seqmax, seq.seqcycle FROM ( VALUES ('\''public'\'', '\''pg19_sq1'\'', 0), ('\''public'\'', '\''pg19_sqt_id_seq'\'', 1) ) AS s (schname, seqname, seqidx) JOIN pg_namespace n ON n.nspname = s.schname JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = s.seqname JOIN pg_sequence seq ON seq.seqrelid = c.oid JOIN LATERAL pg_get_sequence_data(seq.seqrelid) AS ps ON true ORDER BY 1' "$(cat <<'WANT'
 seqidx | has_sequence_privilege | last_value | is_called | seqtypid | seqstart | seqincrement | seqmin |       seqmax        | seqcycle 
--------+------------------------+------------+-----------+----------+----------+--------------+--------+---------------------+----------
      0 | t                      |          5 | t         |       20 |        5 |            1 |      1 | 9223372036854775807 | f
      1 | t                      |          1 | f         |       23 |        1 |            1 |      1 |          2147483647 | f
(2 rows)
WANT
)"

echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
