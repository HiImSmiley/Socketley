#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# PL/pgSQL's loops: LOOP, WHILE, FOR over integers (REVERSE, BY), over a query's rows and over EXECUTE's, FOREACH over
# an array (SLICE), EXIT and CONTINUE with WHEN and labels, record and %ROWTYPE variables, and EXECUTE itself, in the
# three places a body runs: a DO block or a procedure (the session runs it statement by statement), a function a query
# calls and a BEFORE ROW trigger (compiled to programs). The shapes are the ones migration tools and ORMs write: a DO
# block dropping every table of a schema through EXECUTE, a procedure committing in batches, a set-returning function
# with RETURN NEXT in a loop. Errors are compared on their ERROR line as Postgres 19 words them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a loop that runs once too often or too few (a bound read again, REVERSE or BY wrong, the last turn lost)
#   * EXIT or CONTINUE taken by the wrong loop, a label not followed, a CONTINUE that ends the loop
#   * a loop variable seen outside its loop, or its declared namesake changed by it
#   * a record's fields not taking each row, a %ROWTYPE variable not taking the table's columns
#   * EXECUTE that sees the body's variables, drops its USING values, or runs only the first of its statements
#   * a refusal with other words or another SQLSTATE than Postgres', a check of labels that lets a wrong one pass
#   * an endless loop statement_timeout does not stop, in a block and in a function a query calls
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_plpgsql_loops
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2407))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: PL/pgSQL loops ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
s() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ $//'; }
# The ERROR and DETAIL lines alone.
e() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | grep -E '^(ERROR|DETAIL)' | tr '\n' ' ' | sed 's/ $//'; }

# ── a DO block: the session runs each statement ─────────────────────────────
ok "$(s <<'SQL'
CREATE TABLE lg (n int, v text);
DO $$
DECLARE s int := 0; r record; t text := '';
BEGIN
  FOR i IN 1..5 LOOP s := s + i; END LOOP;
  INSERT INTO lg VALUES (1, s::text);
  FOR i IN REVERSE 10..1 BY 3 LOOP t := t || i || ','; END LOOP;
  INSERT INTO lg VALUES (2, t);
  s := 0;
  WHILE s < 100 LOOP s := s * 2 + 1; END LOOP;
  INSERT INTO lg VALUES (3, s::text);
  s := 0;
  LOOP
    s := s + 1;
    CONTINUE WHEN s % 2 = 0;
    EXIT WHEN s > 7;
    INSERT INTO lg VALUES (4, s::text);
  END LOOP;
  <<outer>>
  FOR a IN 1..3 LOOP
    FOR b IN 1..3 LOOP
      CONTINUE outer WHEN b > a;
      EXIT outer WHEN a = 3;
      INSERT INTO lg VALUES (5, a || '-' || b);
    END LOOP;
  END LOOP outer;
  FOR r IN SELECT n, v FROM lg WHERE n = 4 ORDER BY v LOOP t := r.v; END LOOP;
  INSERT INTO lg VALUES (6, t);
  FOREACH t IN ARRAY ARRAY['x', 'y'] LOOP INSERT INTO lg VALUES (7, t); END LOOP;
  FOR r IN EXECUTE 'SELECT $1 * g AS p FROM generate_series(1, 3) g' USING 10 LOOP
    INSERT INTO lg VALUES (8, r.p::text);
  END LOOP;
  EXECUTE 'INSERT INTO lg VALUES ($1, $2)' USING 9, 'dyn';
  EXECUTE 'SELECT count(*) FROM lg WHERE n = $1' INTO s USING 4;
  INSERT INTO lg VALUES (10, s::text);
  <<blk>> BEGIN
    INSERT INTO lg VALUES (11, 'in');
    EXIT blk;
    INSERT INTO lg VALUES (11, 'past');
  END blk;
END $$;
SELECT string_agg(n || ':' || v, ' ' ORDER BY n, v) FROM lg;
SQL
)" \
   '1:15 2:10,7,4,1, 3:127 4:1 4:3 4:5 4:7 5:1-1 5:2-1 5:2-2 6:7 7:x 7:y 8:10 8:20 8:30 9:dyn 10:4 11:in' \
   'a DO block: FOR (REVERSE, BY), WHILE, LOOP with EXIT/CONTINUE WHEN, labels, FOR over rows and EXECUTE, FOREACH'

# FOUND after a FOR, a loop variable hidden outside its loop, a record of two shapes, EXECUTE INTO a record.
ok "$(s <<'SQL'
CREATE TABLE lg2 (k text, v text);
DO $$
DECLARE i int := 42; r record; f1 bool; f2 bool;
BEGIN
  FOR i IN 1..3 LOOP NULL; END LOOP;
  f1 := FOUND;
  FOR j IN 1..0 LOOP NULL; END LOOP;
  f2 := FOUND;
  INSERT INTO lg2 VALUES ('found', f1 || '/' || f2), ('i', i::text);
  FOR r IN SELECT 1 AS a LOOP INSERT INTO lg2 VALUES ('a', r.a::text); END LOOP;
  FOR r IN SELECT 'q' AS b, 2 AS c LOOP INSERT INTO lg2 VALUES ('bc', r.b || r.c); END LOOP;
  EXECUTE 'SELECT $1::text AS z' INTO r USING 'zz';
  INSERT INTO lg2 VALUES ('z', r.z);
  SELECT 7 AS w INTO r;
  INSERT INTO lg2 VALUES ('w', r.w::text);
END $$;
SELECT string_agg(k || '=' || v, ' ' ORDER BY k) FROM lg2;
SQL
)" 'a=1 bc=q2 found=true/false i=42 w=7 z=zz' \
   'FOUND after FOR loops, the loop variable apart from its declared namesake, a RECORD of several shapes'

# ── functions a query calls, compiled ─────────────────────────────────────────
ok "$(s <<'SQL'
CREATE FUNCTION fsum(n int) RETURNS bigint LANGUAGE plpgsql AS $$ DECLARE s bigint := 0; BEGIN FOR i IN 1..n LOOP CONTINUE WHEN i % 3 = 0; s := s + i; END LOOP; RETURN s; END $$;
CREATE FUNCTION fwhile(x int) RETURNS int LANGUAGE plpgsql AS $$ DECLARE c int := 0; BEGIN WHILE x > 1 LOOP IF x % 2 = 0 THEN x := x / 2; ELSE x := 3 * x + 1; END IF; c := c + 1; END LOOP; RETURN c; END $$;
CREATE FUNCTION frows(lim int) RETURNS text LANGUAGE plpgsql AS $$ DECLARE r record; o text := ''; BEGIN FOR r IN SELECT g, g * g AS sq FROM generate_series(1, lim) g LOOP EXIT WHEN r.sq > 10; o := o || r.g || '=' || r.sq || ' '; END LOOP; RETURN rtrim(o); END $$;
CREATE FUNCTION farr(a int[]) RETURNS int LANGUAGE plpgsql AS $$ DECLARE x int; s int := 0; BEGIN FOREACH x IN ARRAY a LOOP s := s + coalesce(x, 100); END LOOP; RETURN s; END $$;
CREATE FUNCTION fslice(a int[]) RETURNS text LANGUAGE plpgsql AS $$ DECLARE x int[]; o text := ''; BEGIN FOREACH x SLICE 1 IN ARRAY a LOOP o := o || x::text; END LOOP; RETURN o; END $$;
CREATE FUNCTION fpairs() RETURNS int LANGUAGE plpgsql AS $$ DECLARE c int := 0; BEGIN <<o>> FOR a IN 1..5 LOOP FOR b IN 1..5 LOOP IF a * b > 6 THEN CONTINUE o; END IF; c := c + 1; END LOOP; END LOOP o; RETURN c; END $$;
CREATE FUNCTION fshadow() RETURNS text LANGUAGE plpgsql AS $$ DECLARE i int := 42; s int := 0; BEGIN FOR i IN 1..3 LOOP s := s + i; END LOOP; RETURN i || '/' || s; END $$;
CREATE FUNCTION fstr(n int) RETURNS int LANGUAGE plpgsql AS $$ DECLARE t text := ''; BEGIN FOR i IN 1..n LOOP t := t || 'abcdefghij'; END LOOP; RETURN length(t); END $$;
SELECT fsum(10), fsum(0), fwhile(27), fwhile(1), frows(5), farr(ARRAY[[1,2],[3,NULL]]), fslice(ARRAY[[1,2],[3,4]]), fpairs(), fshadow(), fstr(20000);
SQL
)" '37|0|111|0|1=1 2=4 3=9|106|{1,2}{3,4}|12|42/6|200000' \
   'functions a query calls: FOR with CONTINUE, WHILE over a parameter, FOR over rows, FOREACH and SLICE, labels'

ok "$(s <<'SQL'
CREATE TABLE acct (id int, bal numeric);
INSERT INTO acct VALUES (1, 10.5), (2, 20);
CREATE FUNCTION ftotal() RETURNS numeric LANGUAGE plpgsql AS $$ DECLARE a acct%ROWTYPE; t numeric := 0; BEGIN FOR a IN SELECT * FROM acct ORDER BY id LOOP t := t + a.bal * a.id; END LOOP; RETURN t; END $$;
CREATE FUNCTION evens(n int) RETURNS SETOF int LANGUAGE plpgsql AS $$ BEGIN FOR i IN 1..n LOOP IF i % 2 = 0 THEN RETURN NEXT i; END IF; END LOOP; RETURN; END $$;
CREATE FUNCTION pairs() RETURNS TABLE(a int, b text) LANGUAGE plpgsql AS $$ BEGIN FOR a, b IN SELECT id, bal::text FROM acct ORDER BY id LOOP RETURN NEXT; END LOOP; END $$;
SELECT ftotal();
SELECT string_agg(e::text, ',') FROM evens(9) e;
SELECT * FROM pairs();
SQL
)" '50.5 2,4,6,8 1|10.5 2|20' \
   'a %ROWTYPE loop variable, RETURN NEXT inside a loop, FOR over rows into OUT parameters'

# A BEFORE ROW trigger's loop runs inside the change.
ok "$(s <<'SQL'
CREATE TABLE tg (s text);
CREATE FUNCTION tg_rep() RETURNS trigger LANGUAGE plpgsql AS $$ DECLARE o text := ''; BEGIN FOR i IN 1..3 LOOP o := o || NEW.s; END LOOP; NEW.s := o; RETURN NEW; END $$;
CREATE TRIGGER tg_b BEFORE INSERT ON tg FOR EACH ROW EXECUTE FUNCTION tg_rep();
INSERT INTO tg VALUES ('ab'), ('c');
SELECT string_agg(s, ',' ORDER BY s) FROM tg;
SQL
)" 'ababab,ccc' 'a BEFORE ROW trigger with a loop'

# ── what migration tools and ORMs write ─────────────────────────────────────
ok "$(s <<'SQL'
CREATE SCHEMA mig;
CREATE TABLE mig.a (id int);
CREATE TABLE mig.b (id int);
CREATE TABLE mig."Odd Name" (id int);
DO $$ DECLARE r RECORD; BEGIN FOR r IN (SELECT tablename FROM pg_tables WHERE schemaname = 'mig') LOOP EXECUTE 'DROP TABLE IF EXISTS mig.' || quote_ident(r.tablename) || ' CASCADE'; END LOOP; END $$;
SELECT count(*) FROM pg_tables WHERE schemaname = 'mig';
CREATE TABLE bt (i int);
CREATE PROCEDURE batches() LANGUAGE plpgsql AS $$ BEGIN FOR i IN 1..3 LOOP INSERT INTO bt VALUES (i); COMMIT; END LOOP; END $$;
CALL batches();
SELECT string_agg(i::text, ',' ORDER BY i) FROM bt;
DO $$ BEGIN EXECUTE 'CREATE TABLE dd1 (x int); CREATE TABLE dd2 (y int)'; END $$;
SELECT count(*) FROM pg_tables WHERE tablename IN ('dd1', 'dd2');
SQL
)" '0 1,2,3 2' 'a DO block dropping a schema'\''s tables through EXECUTE, a procedure committing in a loop, EXECUTE of two statements'

# ── refusals ────────────────────────────────────────────────────────────────
ok "$(e <<'SQL'
DO $$ BEGIN EXIT; END $$;
DO $$ BEGIN CONTINUE; END $$;
DO $$ BEGIN LOOP EXIT nope; END LOOP; END $$;
DO $$ <<b>> BEGIN LOOP CONTINUE b; END LOOP; END $$;
DO $$ BEGIN <<a>> LOOP EXIT; END LOOP b; END $$;
DO $$ BEGIN LOOP EXIT; END LOOP b; END $$;
DO $$ BEGIN FOR i, j IN 1..2 LOOP END LOOP; END $$;
DO $$ BEGIN FOR i IN REVERSE SELECT 1 LOOP END LOOP; END $$;
SQL
)" 'ERROR:  EXIT cannot be used outside a loop, unless it has a label ERROR:  CONTINUE cannot be used outside a loop ERROR:  there is no label "nope" attached to any block or loop enclosing this statement ERROR:  block label "b" cannot be used in CONTINUE ERROR:  end label "b" differs from block'\''s label "a" ERROR:  end label "b" specified for unlabeled block ERROR:  integer FOR loop must have only one target variable ERROR:  cannot specify REVERSE in query FOR loop' \
   'labels and loop heads refused as Postgres refuses them'

ok "$(e <<'SQL'
DO $$ BEGIN FOR i IN 1..NULL LOOP END LOOP; END $$;
DO $$ BEGIN FOR i IN NULL..1 LOOP END LOOP; END $$;
DO $$ BEGIN FOR i IN 1..3 BY 0 LOOP END LOOP; END $$;
DO $$ DECLARE x int; BEGIN FOREACH x IN ARRAY NULL::int[] LOOP END LOOP; END $$;
DO $$ DECLARE x int; BEGIN FOREACH x IN ARRAY 5 LOOP END LOOP; END $$;
DO $$ DECLARE x int[]; BEGIN FOREACH x IN ARRAY ARRAY[1] LOOP END LOOP; END $$;
DO $$ DECLARE x int; BEGIN FOREACH x SLICE 1 IN ARRAY ARRAY[1] LOOP END LOOP; END $$;
DO $$ DECLARE x int[]; BEGIN FOREACH x SLICE 2 IN ARRAY ARRAY[1] LOOP END LOOP; END $$;
DO $$ BEGIN EXECUTE NULL; END $$;
DO $$ DECLARE x int; BEGIN EXECUTE 'SELECT 1 WHERE false' INTO STRICT x; END $$;
DO $$ DECLARE x int; BEGIN EXECUTE 'SELECT 1 UNION ALL SELECT 2' INTO STRICT x; END $$;
DO $$ DECLARE x int; BEGIN EXECUTE 'CREATE TABLE zz (a int)' INTO x; END $$;
DO $$ BEGIN EXECUTE 'COMMIT'; END $$;
DO $$ DECLARE r record; BEGIN PERFORM r.x; END $$;
DO $$ DECLARE a int; BEGIN FOR a IN SELECT 1, 2 LOOP END LOOP; FOR nope IN SELECT 1 LOOP END LOOP; END $$;
SQL
)" 'ERROR:  upper bound of FOR loop cannot be null ERROR:  lower bound of FOR loop cannot be null ERROR:  BY value of FOR loop must be greater than zero ERROR:  FOREACH expression must not be null ERROR:  FOREACH expression must yield an array, not type integer ERROR:  FOREACH loop variable must not be of an array type ERROR:  FOREACH ... SLICE loop variable must be of an array type ERROR:  slice dimension (2) is out of the valid range 0..1 ERROR:  query string argument of EXECUTE is null ERROR:  query returned no rows ERROR:  query returned more than one row ERROR:  INTO used with a command that cannot return data ERROR:  EXECUTE of transaction commands is not implemented ERROR:  record "r" is not assigned yet DETAIL:  The tuple structure of a not-yet-assigned record is indeterminate. ERROR:  loop variable of loop over rows must be a record variable or list of scalar variables' \
   'what a loop or EXECUTE refuses while it runs, in Postgres 19 words'

ok "$(timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 <<'SQL' | sed 's/^psql:<stdin>:[0-9]*: //' | grep -E '^(ERROR|CONTEXT)' | tr '\n' ' ' | sed 's/ $//'
DO $$ BEGIN FOR i IN 1..NULL LOOP END LOOP; END $$;
SQL
)" 'ERROR:  upper bound of FOR loop cannot be null CONTEXT:  PL/pgSQL function inline_code_block line 1 at FOR with integer loop variable' \
   'CONTEXT names the loop statement as Postgres does'

ok "$(e <<'SQL'
CREATE FUNCTION fnull(n int) RETURNS int LANGUAGE plpgsql AS $$ BEGIN FOR i IN 1..n LOOP NULL; END LOOP; RETURN 1; END $$;
SELECT fnull(NULL);
CREATE FUNCTION fby(n int) RETURNS int LANGUAGE plpgsql AS $$ BEGIN FOR i IN 1..3 BY n LOOP NULL; END LOOP; RETURN 1; END $$;
SELECT fby(-1);
CREATE FUNCTION fea() RETURNS int LANGUAGE plpgsql AS $$ DECLARE x int; BEGIN FOREACH x IN ARRAY 5 LOOP END LOOP; RETURN 1; END $$;
SELECT fea();
SQL
)" 'ERROR:  upper bound of FOR loop cannot be null ERROR:  BY value of FOR loop must be greater than zero ERROR:  FOREACH expression must yield an array, not type integer' \
   'the same refusals in a function a query calls'

# An endless loop ends at statement_timeout, in a block and in a function a query calls, and the session goes on.
ok "$(s <<'SQL'
SET statement_timeout = '300ms';
DO $$ BEGIN LOOP NULL; END LOOP; END $$;
DO $$ DECLARE n bigint := 0; BEGIN LOOP n := n + 1; END LOOP; END $$;
CREATE FUNCTION forever() RETURNS int LANGUAGE plpgsql AS $$ DECLARE n bigint := 0; BEGIN LOOP n := n + 1; END LOOP; END $$;
SELECT forever();
RESET statement_timeout;
SELECT 1;
SQL
)" 'ERROR:  canceling statement due to statement timeout CONTEXT:  PL/pgSQL function inline_code_block line 1 at LOOP ERROR:  canceling statement due to statement timeout CONTEXT:  PL/pgSQL function inline_code_block line 1 at assignment ERROR:  canceling statement due to statement timeout CONTEXT:  PL/pgSQL function forever() line 1 at assignment 1' \
   'statement_timeout stops an endless loop, naming the statement that was to start as Postgres does'

# ── after a restart ─────────────────────────────────────────────────────────
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" >/dev/null || { echo "  FAIL: the runtime does not answer after a restart"; exit 1; }
ok "$(echo "SELECT fsum(10), frows(3), fpairs()" | s)" '37|1=1 2=4 3=9|12' 'the functions with loops after a restart'

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
