#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# PL/pgSQL expressions the session computes in place: an assignment, IF, WHILE or EXIT WHEN whose expression reads only
# the block's variables runs without a statement, and the step after it starts at once instead of on a later turn.
# The values must be the ones a statement gives, and the block must still yield to other sessions and to a timeout.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * steps run back to back without bound: a long loop overflows the stack, or holds the engine so another session
#     waits for the whole block
#   * a reg* value written as its OID instead of its name, or its name not read back as its OID
#   * a NULL or a type's text form that differs from a statement's
#   * a volatile call (nextval, random) computed once and reused, or taken out of its statement
#   * a record field or loop variable read from the wrong slot, a slot the expression does not read made its type anyway
#   * an error inside such an expression without its SQLSTATE, or a block statement_timeout no longer stops
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_plpgsql_simple
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2412))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: PL/pgSQL simple expressions ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
s() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ $//'; }
e() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | grep -E '^(ERROR|NOTICE)' | tr '\n' ' ' | sed 's/ $//'; }

# A long loop of assignments, an IF and EXIT WHEN, all over variables: deep enough to overflow a stack run unbounded.
ok "$(s <<'SQL'
CREATE TABLE out1 (k text, v text);
DO $$
DECLARE s bigint := 0; odd int := 0; i int := 0;
BEGIN
  LOOP
    i := i + 1;
    EXIT WHEN i > 300000;
    s := s + i;
    IF i % 2 = 1 THEN odd := odd + 1; END IF;
  END LOOP;
  INSERT INTO out1 VALUES ('long', s || '/' || odd);
END $$;
SELECT v FROM out1 WHERE k = 'long';
SQL
)" '45000150000/150000' 'a 300000-turn loop of in-place steps ends with the right sums'

# Another session is served while a block of in-place steps runs.
( echo "DO \$\$ DECLARE i bigint := 0; BEGIN WHILE i < 3000000 LOOP i := i + 1; END LOOP; END \$\$;" | s >/dev/null ) &
bg=$!
sleep 0.3
t0=$(date +%s%N)
got=$(echo "SELECT 41 + 1" | s)
t1=$(date +%s%N)
wait $bg
ms=$(( (t1 - t0) / 1000000 ))
ok "$got" '42' 'another session answers while a long block runs'
ok "$([ "$ms" -lt 1000 ] && echo fast || echo "slow ${ms}ms")" 'fast' 'and does not wait for the block to end'

# Values as a statement gives them: reg* by name, NULLs, dates, numerics, text, booleans, arrays.
ok "$(e <<'SQL'
CREATE TABLE named (a int);
DO $$
DECLARE c regclass; ty regtype; d date := '2024-02-28'; n numeric := 1.10; t text; b boolean; x int; y int; a int[];
BEGIN
  c := 'named'::regclass;
  ty := 'int4'::regtype;
  d := d + 1;
  n := n * 3;
  t := 'a' || null;
  y := coalesce(x, 7);
  b := y > 6 AND t IS NULL;
  a := ARRAY[y, y + 1];
  RAISE NOTICE '% % % % % % % %', c, ty, d, n, coalesce(t, '<null>'), y, b, a;
END $$;
SQL
)" 'NOTICE:  named integer 2024-02-29 3.30 <null> 7 t {7,8}' 'reg*, dates, numerics, NULLs, booleans and arrays as a statement writes them'

# reg* values the frame holds by name read back as their OIDs: a condition, an array and FOREACH over it.
ok "$(e <<'SQL'
DO $$
DECLARE c regclass := 'named'; cs regclass[]; k regclass; n int := 0; ty regtype := 'text';
BEGIN
  cs := ARRAY['named'::regclass, 'pg_class'::regclass];
  FOREACH k IN ARRAY cs LOOP
    IF k = 'named'::regclass THEN n := n + 1; END IF;
  END LOOP;
  IF c = 'named'::regclass AND ty = 'text'::regtype THEN n := n + 10; END IF;
  RAISE NOTICE '% % %', n, cs, ty;
END $$;
SQL
)" 'NOTICE:  11 {named,pg_class} text' 'reg* variables and arrays read back in conditions and FOREACH'

# A volatile call stays a statement's: each turn a new value.
ok "$(s <<'SQL'
CREATE SEQUENCE sq;
CREATE TABLE got (v bigint);
DO $$
DECLARE v bigint; r float8; seen int := 0; last float8 := -1;
BEGIN
  FOR i IN 1..10 LOOP
    v := nextval('sq');
    INSERT INTO got VALUES (v);
    r := random();
    IF r <> last THEN seen := seen + 1; END IF;
    last := r;
  END LOOP;
  INSERT INTO got VALUES (seen * 1000);
END $$;
SELECT string_agg(v::text, ',' ORDER BY v) FROM got;
SQL
)" '1,2,3,4,5,6,7,8,9,10,10000' 'nextval and random run on every turn'

# Record fields and the loop variable read from their own slots.
ok "$(s <<'SQL'
CREATE TABLE src (n int, w text);
INSERT INTO src VALUES (1, 'a'), (2, 'bb'), (3, NULL);
CREATE TABLE out2 (v text);
DO $$
DECLARE r record; s int := 0; l int := 0; nulls int := 0;
BEGIN
  FOR r IN SELECT n, w FROM src ORDER BY n LOOP
    s := s + r.n * 10;
    l := l + coalesce(length(r.w), 0);
    IF r.w IS NULL THEN nulls := nulls + 1; END IF;
  END LOOP;
  INSERT INTO out2 VALUES (s || ':' || l || ':' || nulls);
END $$;
SELECT v FROM out2;
SQL
)" '60:3:1' 'record fields in expressions take each row'

# An error inside such an expression, a timeout over a loop of them, and the session after.
ok "$(e <<'SQL'
DO $$ DECLARE x int; BEGIN x := 1 / 0; END $$;
DO $$ DECLARE x int := 2147483647; BEGIN x := x + 1; END $$;
SET statement_timeout = '300ms';
DO $$ DECLARE n bigint := 0; BEGIN WHILE n >= 0 LOOP n := n + 1; END LOOP; END $$;
RESET statement_timeout;
SQL
)" 'ERROR:  division by zero ERROR:  integer out of range ERROR:  canceling statement due to statement timeout' 'errors and the timeout as a statement gives them'

# A procedure and an AFTER trigger run their bodies the same way.
ok "$(s <<'SQL'
CREATE TABLE tr (n int);
CREATE TABLE tr_log (v int);
CREATE FUNCTION tr_after() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE k int := 0;
BEGIN
  WHILE k < NEW.n LOOP k := k + 2; END LOOP;
  INSERT INTO tr_log VALUES (k);
  RETURN NULL;
END $$;
CREATE TRIGGER tr_a AFTER INSERT ON tr FOR EACH ROW EXECUTE FUNCTION tr_after();
CREATE PROCEDURE p_sum(n int, INOUT s bigint) LANGUAGE plpgsql AS $$
BEGIN s := 0; FOR i IN 1..n LOOP s := s + i * i; END LOOP; END $$;
INSERT INTO tr VALUES (5), (8);
CALL p_sum(100, NULL);
SELECT string_agg(v::text, ',' ORDER BY v) FROM tr_log;
SQL
)" '338350 6,8' 'a procedure and an AFTER ROW trigger compute their loops'

# A loop whose body only assigns, tests, exits and continues runs its later turns over typed values: IF/ELSIF/ELSE,
# CONTINUE WHEN, a labelled EXIT WHEN, numerics, and the values set seen after the loop.
ok "$(e <<'SQL'
DO $$
DECLARE s numeric := 0; a int := 0; b int := 0; c int := 0; last int;
BEGIN
  <<outer>>
  FOR i IN 1..200000 LOOP
    CONTINUE WHEN i % 5 = 0;
    IF i % 3 = 0 THEN a := a + 1; ELSIF i % 3 = 1 THEN b := b + 1; ELSE c := c + 1; END IF;
    s := s + i * 0.5;
    last := i;
    EXIT outer WHEN i >= 150001;
  END LOOP;
  RAISE NOTICE '% % % % %', a, b, c, s, last;
END $$;
DO $$
DECLARE t text := ''; k int := 0;
BEGIN
  WHILE k < 20000 LOOP k := k + 1; t := t || chr(65 + k % 26); END LOOP;
  RAISE NOTICE '% % %', length(t), left(t, 5), right(t, 5);
END $$;
SQL
)" 'NOTICE:  40000 40001 40000 4500075000.5 150001 NOTICE:  20000 BCDEF CDEFG' 'a loop of in-place steps over typed values: branches, CONTINUE, a labelled EXIT, a text that grows'

# An error on a later turn of such a loop reads as the same error on its first turn.
ec() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
       grep -E '^(ERROR|CONTEXT)' | tr '\n' ' ' | sed 's/ $//'; }
late=$(ec <<'SQL'
DO $$ DECLARE x int := 0; BEGIN FOR i IN 1..10000 LOOP x := x + 100 / (5000 - i); END LOOP; END $$;
DO $$ DECLARE x int NOT NULL := 0; y int; BEGIN FOR i IN 1..100 LOOP x := CASE WHEN i = 50 THEN y ELSE x END; END LOOP; END $$;
DO $$ DECLARE x int := 0; BEGIN WHILE x < 100 LOOP x := x + 1; IF x = 70 THEN x := x / 0; END IF; END LOOP; END $$;
SQL
)
first=$(ec <<'SQL'
DO $$ DECLARE x int := 0; BEGIN FOR i IN 5000..10000 LOOP x := x + 100 / (5000 - i); END LOOP; END $$;
DO $$ DECLARE x int NOT NULL := 0; y int; BEGIN FOR i IN 50..100 LOOP x := CASE WHEN i = 50 THEN y ELSE x END; END LOOP; END $$;
DO $$ DECLARE x int := 69; BEGIN WHILE x < 100 LOOP x := x + 1; IF x = 70 THEN x := x / 0; END IF; END LOOP; END $$;
SQL
)
ok "$(echo "$late" | grep -o ERROR | wc -l)/$([ "$late" = "$first" ] && echo same || echo "differs: $late | $first")" '3/same' \
   'errors on a later turn: division by zero, NULL into NOT NULL, inside an IF, named as on the first turn'

# The same loops compiled in a function a query calls: their turns run without a step's coroutine or evaluator.
ok "$(s <<'SQL'
CREATE FUNCTION fl_mix(n int) RETURNS text LANGUAGE plpgsql AS $$
DECLARE s numeric := 0; a int := 0; b int := 0; c int := 0; last int; t text := ''; k int := 0;
BEGIN
  <<outer>>
  FOR i IN 1..n LOOP
    CONTINUE WHEN i % 5 = 0;
    IF i % 3 = 0 THEN a := a + 1; ELSIF i % 3 = 1 THEN b := b + 1; ELSE c := c + 1; END IF;
    s := s + i * 0.5;
    last := i;
    EXIT outer WHEN i >= 150001;
  END LOOP;
  WHILE k < 20000 LOOP k := k + 1; t := t || chr(65 + k % 26); END LOOP;
  RETURN a || ' ' || b || ' ' || c || ' ' || s || ' ' || last || ' ' || length(t) || ' ' || left(t, 5) || ' ' || right(t, 5);
END $$;
SELECT fl_mix(200000);
SQL
)" '40000 40001 40000 4500075000.5 150001 20000 BCDEF CDEFG' 'a compiled loop of in-place steps: branches, CONTINUE, a labelled EXIT, a text that grows'

# A call of a SQL function in such a loop, which may wait on the session, keeps the general way and its value.
ok "$(s <<'SQL'
CREATE FUNCTION sq(x int) RETURNS int LANGUAGE sql AS 'SELECT x * x';
CREATE FUNCTION fl_sq(n int) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE s bigint := 0; BEGIN FOR i IN 1..n LOOP s := s + sq(i); END LOOP; RETURN s; END $$;
SELECT fl_sq(100);
DO $$ DECLARE s bigint := 0; BEGIN FOR i IN 1..100 LOOP s := s + sq(i); END LOOP; RAISE NOTICE '%', s; END $$;
SQL
)" '338350 NOTICE:  338350' 'a SQL function called on every turn of a compiled loop and of a block'

late=$(ec <<'SQL'
CREATE FUNCTION fl_div(lo int) RETURNS int LANGUAGE plpgsql AS $$
DECLARE x int := 0; BEGIN FOR i IN lo..10000 LOOP x := x + 100 / (5000 - i); END LOOP; RETURN x; END $$;
CREATE FUNCTION fl_nn(lo int) RETURNS int LANGUAGE plpgsql AS $$
DECLARE x int NOT NULL := 0; y int; BEGIN FOR i IN lo..100 LOOP x := CASE WHEN i = 50 THEN y ELSE x END; END LOOP; RETURN x; END $$;
CREATE FUNCTION fl_while(x int) RETURNS int LANGUAGE plpgsql AS $$
BEGIN WHILE x < 100 LOOP x := x + 1; IF x = 70 THEN x := x / 0; END IF; END LOOP; RETURN x; END $$;
SELECT fl_div(1); SELECT fl_nn(1); SELECT fl_while(0);
SQL
)
first=$(ec <<'SQL'
SELECT fl_div(5000); SELECT fl_nn(50); SELECT fl_while(69);
SQL
)
ok "$(echo "$late" | grep -o ERROR | wc -l)/$([ "$late" = "$first" ] && echo same || echo "differs: $late | $first")" '3/same' \
   'a compiled loop: errors on a later turn named as on the first'

# Integer steps run inline: mixed widths, NULL, a compare of a product, each width's overflow, in a block and compiled
# (RAISE writes a boolean by its output function, t; text || boolean casts it, true).
ok "$(s <<'SQL'
DO $$ DECLARE s bigint := 0; m smallint := 0; k int := 0; z int; big int := 0;
BEGIN FOR i IN 1..1000 LOOP
  s := s + i; m := m + 1; k := k - i * 2; z := z + 1;
  IF i::bigint * 4000000 > 2000000000 THEN big := big + 1; END IF;
END LOOP; RAISE NOTICE '% % % % %', s, m, k, z IS NULL, big; END $$;
CREATE FUNCTION fl_int(n int) RETURNS text LANGUAGE plpgsql AS $$
DECLARE s bigint := 0; m smallint := 0; k int := 0; z int; big int := 0;
BEGIN FOR i IN 1..n LOOP
  s := s + i; m := m + 1; k := k - i * 2; z := z + 1;
  IF i::bigint * 4000000 > 2000000000 THEN big := big + 1; END IF;
END LOOP; RETURN s || ' ' || m || ' ' || k || ' ' || (z IS NULL) || ' ' || big; END $$;
SELECT fl_int(1000);
SQL
)" 'NOTICE:  500500 1000 -1001000 t 500 500500 1000 -1001000 true 500' 'integer steps of mixed widths, NULL and a compare, in a block and a compiled loop'
ok "$(ec <<'SQL' | grep -oE 'ERROR:  [a-z]+ out of range' | tr '\n' ',' | sed 's/,$//'
DO $$ DECLARE x int := 2147483600; BEGIN FOR i IN 1..100 LOOP x := x + 1; END LOOP; END $$;
DO $$ DECLARE x smallint := 32760; y smallint := 1; BEGIN FOR i IN 1..100 LOOP x := x + y; END LOOP; END $$;
DO $$ DECLARE x bigint := 9223372036854775800; BEGIN FOR i IN 1..100 LOOP x := x + i; END LOOP; END $$;
DO $$ DECLARE x int := 1; BEGIN FOR i IN 1..40 LOOP x := x * 2; END LOOP; END $$;
CREATE FUNCTION fl_ovf(x bigint) RETURNS bigint LANGUAGE plpgsql AS $$
BEGIN FOR i IN 1..100 LOOP x := x - i; END LOOP; RETURN x; END $$;
SELECT fl_ovf(-9223372036854775800);
SQL
)" 'ERROR:  integer out of range,ERROR:  smallint out of range,ERROR:  bigint out of range,ERROR:  integer out of range,ERROR:  bigint out of range' \
   'an integer step past its width: integer, smallint and bigint out of range, a product, a compiled loop'

# Each loop twice: as written, its body integer steps alone that run over registers, and with a text assignment more
# on the loop's first line, which keeps it on the general way.  Answers, errors and their lines the same.
int_loops=$(cat <<'SQL'
DO $$ DECLARE s bigint := 0; c int := 0; d int := 0; t text; BEGIN
FOR i IN 1..100000 LOOP @
  CONTINUE WHEN i % 7 = 0;
  IF i % 3 = 0 THEN s := s + i / 3; ELSIF i % 3 = 1 THEN c := c + 1; ELSE d := d - (i % 5); END IF;
  EXIT WHEN s > 100000000;
END LOOP; RAISE NOTICE 'a % % %', s, c, d; END $$;
DO $$ DECLARE s bigint := 1; t text; BEGIN
FOR i IN REVERSE 1000..1 BY 7 LOOP @ s := s * 3 % 1000003 + i; END LOOP; RAISE NOTICE 'b %', s; END $$;
DO $$ DECLARE k int := 0; m bigint := 1; t text; BEGIN
WHILE k > -500 LOOP @ k := k - 3; m := -m + k; END LOOP; RAISE NOTICE 'c % %', k, m; END $$;
DO $$ DECLARE z int; n int := 0; q smallint := 0; t text; BEGIN
FOR i IN 1..300 LOOP @ z := z + 1; IF z IS NULL THEN n := n + 1; END IF; IF i > 250 THEN EXIT; END IF; q := q + 2; END LOOP;
RAISE NOTICE 'd % % %', z IS NULL, n, q; END $$;
DO $$ DECLARE x int := 0; t text; BEGIN FOR i IN 1..100 LOOP @ x := x + 100 / (50 - i); END LOOP; END $$;
DO $$ DECLARE x int := 0; t text; BEGIN FOR i IN 1..100 LOOP @ x := x + i % (60 - i); END LOOP; END $$;
DO $$ DECLARE x int := -2147483648; y int; t text; BEGIN FOR i IN 1..3 LOOP @ y := x % (-1); y := x / (-1); END LOOP; END $$;
DO $$ DECLARE x bigint := -9223372036854775807; y bigint; t text; BEGIN FOR i IN 1..3 LOOP @ x := x - 1; y := -x; END LOOP; END $$;
DO $$ DECLARE m smallint := 0; t text; BEGIN FOR i IN 1..100 LOOP @ m := i * 1000; END LOOP; END $$;
DO $$ DECLARE nn int NOT NULL := 0; z int; t text; BEGIN FOR i IN 1..100 LOOP @ nn := nn + 1; IF i = 77 THEN nn := z; END IF; END LOOP; END $$;
DO $$ DECLARE s bigint := 0; t text; BEGIN FOR i IN 2147483000..2147483647 LOOP @ s := s + i; END LOOP; RAISE NOTICE 'e %', s; END $$;
SQL
)
il() { timeout 120 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
       grep -E '^(ERROR|NOTICE|CONTEXT)' | tr '\n' ' ' | sed 's/ $//'; }
fast=$(echo "${int_loops//@/}" | il)
general="t := 'x';"
slow=$(echo "${int_loops//@/$general}" | il)
ok "$fast" "$slow" 'integer loops over registers answer as the general way: branches, CONTINUE/EXIT WHEN, REVERSE BY, WHILE, NULL, each error'
# The same loops as functions, whose compiled bodies read their frame another way.
as_fns() { awk '/^DO \$\$/ { n++; sub(/^DO \$\$/, "CREATE OR REPLACE FUNCTION il_" n "() RETURNS void LANGUAGE plpgsql AS $$") }
                /END \$\$;/ { sub(/END \$\$;/, "END $$; SELECT il_" n "();") } { print }'; }
ffast=$(echo "${int_loops//@/}" | as_fns | il)
fslow=$(echo "${int_loops//@/$general}" | as_fns | il)
ok "$ffast" "$fslow" 'integer loops of functions over registers answer as the general way'
ok "$(echo "$ffast" | grep -oE "NOTICE:  [a-e][-0-9 t]+|ERROR:  [a-z ]+" | sed 's/ *$//' | tr '\n' ',' | sed 's/,$//')" \
   "$(echo "$fast" | grep -oE "NOTICE:  [a-e][-0-9 t]+|ERROR:  [a-z ]+" | sed 's/ *$//' | tr '\n' ',' | sed 's/,$//')" \
   'integer loops of functions: the values and errors of the blocks'
ok "$(echo "$fast" | grep -oE "NOTICE:  [a-e][-0-9 t]+|ERROR:  [a-z ]+" | sed 's/ *$//' | tr '\n' ',' | sed 's/,$//')" \
   "NOTICE:  a 100014155 13094 -26188,NOTICE:  b 348802,NOTICE:  c -501 -253,NOTICE:  d t 251 500,ERROR:  division by zero,ERROR:  division by zero,ERROR:  integer out of range,ERROR:  bigint out of range,ERROR:  smallint out of range,ERROR:  null value cannot be assigned to variable,NOTICE:  e 1391569193628" \
   'integer loops over registers: their values and errors'

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
