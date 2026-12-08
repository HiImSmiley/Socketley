#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# CREATE OPERATOR and CREATE CAST (plan sqlext_P58 6.2): operators over functions in sql, plpgsql and lua, prefix
# operators, a commutator and a negator made as shells, operands cast implicitly, an operator beside a built-in one
# of the same name; casts WITH FUNCTION, WITH INOUT and AS IMPLICIT; the refusals, DROP and the dependencies on
# functions and types; pg_operator and pg_cast. Every expected answer but the lua ones is what Postgres 19.0 gave to the
# same psql -XAtq (~/socketley-perf/sqlext/pg19cases.sh); the lua ones are what the same function in sql gives.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an operator resolved by the built-in operators alone, or a user one winning over a built-in of exact types
#   * an unknown operand not taking the other side's type, or no implicit cast tried when no exact operator fits
#   * a COMMUTATOR or NEGATOR not made as a shell, or not linked back when its operator is defined
#   * a refusal Postgres gives accepted, or worded otherwise; BOGUS refused where Postgres only warns
#   * DROP FUNCTION or DROP TYPE leaving an operator or cast behind, or taking one without CASCADE
#   * a cast applied only where CAST is written, or an I/O conversion not standing aside for a cast that replaces it
#   * an operator or cast lost on a restart
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate test_sqldb_user_operators
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2402))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: test_sqldb_user_operators ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
s() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ $//'; }

ok "$(s <<'SQL'
CREATE FUNCTION approx_eq(float8, float8) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT abs($1 - $2) < 0.01';
CREATE OPERATOR =~= (FUNCTION = approx_eq, LEFTARG = float8, RIGHTARG = float8, COMMUTATOR = =~=);
SELECT 1.0::float8 =~= 1.001::float8, 1.0::float8 =~= 1.1::float8, 2 =~= 2.005, 2.5 =~= '2.501';
SELECT oprname, oprkind, oprleft::regtype, oprright::regtype, oprresult::regtype, oprcom = oid, oprcode::text FROM pg_operator WHERE oprname = '=~=';
SQL
)" \
   't|f|t|t =~=|b|double precision|double precision|boolean|t|approx_eq' \
   'CREATE OPERATOR over a sql function, its own commutator, operands cast implicitly, and pg_operator'

ok "$(s <<'SQL'
CREATE FUNCTION fact(int) RETURNS bigint LANGUAGE plpgsql IMMUTABLE AS $$ DECLARE r bigint; BEGIN IF $1 < 2 THEN RETURN 1; END IF; SELECT round(exp(sum(ln(g))))::bigint INTO r FROM generate_series(2, $1) g; RETURN r; END $$;
CREATE OPERATOR !!! (FUNCTION = fact, RIGHTARG = int);
SELECT !!! 5, !!! 0;
CREATE TABLE nums (n int);
INSERT INTO nums VALUES (3), (1), (4);
SELECT n, !!! n FROM nums WHERE !!! n > 2 ORDER BY !!! n DESC;
SQL
)" \
   '120|1 4|24 3|6' \
   'a prefix operator over a plpgsql function, in a select list, WHERE and ORDER BY'

ok "$(s <<'SQL'
CREATE TYPE pt AS (x int, y int);
CREATE FUNCTION pt_add(pt, pt) RETURNS pt LANGUAGE sql IMMUTABLE AS 'SELECT ROW(($1).x + ($2).x, ($1).y + ($2).y)::pt';
CREATE OPERATOR + (FUNCTION = pt_add, LEFTARG = pt, RIGHTARG = pt);
SELECT ROW(1,2)::pt + ROW(3,4)::pt, ROW(1,2)::pt + '(10,20)', 1 + 2, ROW(1,1)::pt OPERATOR(public.+) ROW(2,2)::pt;
SQL
)" \
   '(4,6)|(11,22)|3|(3,3)' \
   'an operator over a composite type beside the built-in one of the same name'

ok "$(s <<'SQL'
CREATE FUNCTION lt_len(text, text) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT length($1) < length($2)';
CREATE FUNCTION ge_len(text, text) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT length($1) >= length($2)';
CREATE OPERATOR <<< (FUNCTION = lt_len, LEFTARG = text, RIGHTARG = text, NEGATOR = >>=>);
SELECT oprname, oprcode::text FROM pg_operator WHERE oprname IN ('<<<', '>>=>') ORDER BY 1;
CREATE OPERATOR >>=> (FUNCTION = ge_len, LEFTARG = text, RIGHTARG = text, NEGATOR = <<<);
SELECT 'ab' <<< 'abc', 'ab' >>=> 'abc', (SELECT o.oprnegate = n.oid FROM pg_operator o, pg_operator n WHERE o.oprname = '<<<' AND n.oprname = '>>=>');
SQL
)" \
   '<<<|lt_len >>=>|- t|f|t' \
   'a commutator and a negator made as shells, then defined'

ok "$(s <<'SQL'
CREATE OPERATOR === (LEFTARG = int, RIGHTARG = int);
CREATE OPERATOR === (FUNCTION = nosuch, LEFTARG = int, RIGHTARG = int);
CREATE OPERATOR === (FUNCTION = approx_eq, LEFTARG = float8);
CREATE OPERATOR =~= (FUNCTION = approx_eq, LEFTARG = float8, RIGHTARG = float8);
CREATE OPERATOR ## (FUNCTION = pt_add, LEFTARG = pt, RIGHTARG = pt, HASHES);
CREATE OPERATOR ## (FUNCTION = approx_eq, LEFTARG = float8, RIGHTARG = float8, NEGATOR = ##);
CREATE OPERATOR ~=~ (FUNCTION = approx_eq, LEFTARG = float8, RIGHTARG = float8, BOGUS = 1);
SELECT 1.0::float8 ~=~ 1.0::float8;
SELECT 1 ==== 2;
SQL
)" \
   'ERROR:  operator function must be specified ERROR:  function nosuch(integer, integer) does not exist ERROR:  operator right argument type must be specified DETAIL:  Postfix operators are not supported. ERROR:  operator =~= already exists ERROR:  only boolean operators can hash ERROR:  operator cannot be its own negator WARNING:  operator attribute "bogus" not recognized t ERROR:  operator does not exist: integer ==== integer LINE 1: SELECT 1 ==== 2;                  ^ DETAIL:  There is no operator of that name.' \
   'the refusals and warnings of CREATE OPERATOR'

ok "$(s <<'SQL'
DROP FUNCTION approx_eq(float8, float8);
DROP OPERATOR ~=~ (float8, float8);
DROP OPERATOR IF EXISTS ~=~ (float8, float8);
DROP OPERATOR ~=~ (float8, float8);
DROP OPERATOR !!! (NONE, int);
SELECT !!! 3;
DROP OPERATOR + (int, int);
DROP FUNCTION approx_eq(float8, float8) CASCADE;
SELECT count(*) FROM pg_operator WHERE oprname IN ('=~=', '~=~', '!!!');
SQL
)" \
   'ERROR:  cannot drop function approx_eq(double precision,double precision) because other objects depend on it DETAIL:  operator =~=(double precision,double precision) depends on function approx_eq(double precision,double precision) operator ~=~(double precision,double precision) depends on function approx_eq(double precision,double precision) HINT:  Use DROP ... CASCADE to drop the dependent objects too. NOTICE:  operator ~=~ does not exist, skipping ERROR:  operator does not exist: double precision ~=~ double precision ERROR:  operator does not exist: !!! integer LINE 1: SELECT !!! 3;                ^ DETAIL:  There is no operator of that name. ERROR:  cannot drop operator +(integer,integer) because it is required by the database system NOTICE:  drop cascades to operator =~=(double precision,double precision) 0' \
   'DROP OPERATOR and DROP FUNCTION of an operator'\''s function'

ok "$(s <<'SQL'
CREATE TYPE money2 AS (cents bigint);
CREATE FUNCTION money2_of(int) RETURNS money2 LANGUAGE sql IMMUTABLE AS 'SELECT ROW($1::bigint * 100)::money2';
CREATE CAST (int AS money2) WITH FUNCTION money2_of(int);
SELECT CAST(5 AS money2), 7::money2, (3::money2).cents;
SELECT castcontext, castmethod, castfunc::regproc::text FROM pg_cast WHERE casttarget = 'money2'::regtype;
SQL
)" \
   '(500)|(700)|300 e|f|money2_of' \
   'CREATE CAST with a sql function, written as CAST and ::, and pg_cast'

ok "$(s <<'SQL'
CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy');
CREATE CAST (text AS mood) WITH INOUT AS IMPLICIT;
CREATE TABLE moods (m mood);
INSERT INTO moods SELECT 'ok'::text;
INSERT INTO moods VALUES ('happy'::text);
SELECT m FROM moods ORDER BY m;
SELECT castcontext, castmethod FROM pg_cast WHERE casttarget = 'mood'::regtype;
SQL
)" \
   'ok happy i|i' \
   'WITH INOUT AS IMPLICIT over an enum, used where a value is stored'

ok "$(s <<'SQL'
CREATE CAST (int AS money2) WITH FUNCTION money2_of(int);
CREATE CAST (int AS bigint) WITH INOUT;
CREATE FUNCTION vol(int) RETURNS money2 LANGUAGE sql VOLATILE AS 'SELECT ROW(1)::money2';
CREATE CAST (bigint AS money2) WITH FUNCTION vol(int);
CREATE CAST (int AS mood) WITH FUNCTION vol(int);
CREATE CAST (int2 AS money2) WITH FUNCTION vol(int);
CREATE CAST (text AS text) WITH INOUT;
CREATE FUNCTION vol8(bigint) RETURNS money2 LANGUAGE sql VOLATILE AS 'SELECT ROW(1)::money2';
CREATE CAST (bigint AS money2) WITH FUNCTION vol8(bigint);
DROP FUNCTION vol8(bigint);
DROP CAST (int AS bigint);
DROP CAST IF EXISTS (text AS money2);
DROP CAST (text AS money2);
DROP FUNCTION money2_of(int);
DROP FUNCTION money2_of(int) CASCADE;
SELECT count(*) FROM pg_cast WHERE casttarget = 'money2'::regtype;
SELECT 5::money2;
SQL
)" \
   'ERROR:  cast from type integer to type money2 already exists ERROR:  cast from type integer to type bigint already exists ERROR:  argument of cast function must match or be binary-coercible from source data type ERROR:  return data type of cast function must match or be binary-coercible to target data type ERROR:  argument of cast function must match or be binary-coercible from source data type ERROR:  source data type and target data type are the same ERROR:  cannot drop function vol8(bigint) because other objects depend on it DETAIL:  cast from bigint to money2 depends on function vol8(bigint) HINT:  Use DROP ... CASCADE to drop the dependent objects too. ERROR:  cannot drop cast from integer to bigint because it is required by the database system NOTICE:  cast from type text to type money2 does not exist, skipping ERROR:  cast from type text to type money2 does not exist ERROR:  cannot drop function money2_of(integer) because other objects depend on it DETAIL:  cast from integer to money2 depends on function money2_of(integer) HINT:  Use DROP ... CASCADE to drop the dependent objects too. NOTICE:  drop cascades to cast from integer to money2 1 ERROR:  cannot cast type integer to money2 LINE 1: SELECT 5::money2;                 ^' \
   'the refusals of CREATE CAST and DROP CAST'

ok "$(s <<'SQL'
DROP TYPE pt;
DROP TYPE pt CASCADE;
SELECT count(*) FROM pg_operator WHERE oprleft = 0 AND oprname = '+' AND oprresult NOT IN (SELECT oid FROM pg_type);
DROP TYPE mood CASCADE;
SELECT count(*) FROM pg_cast WHERE castsource = 'text'::regtype AND casttarget NOT IN (SELECT oid FROM pg_type);
SQL
)" \
   'ERROR:  cannot drop type pt because other objects depend on it DETAIL:  function pt_add(pt,pt) depends on type pt operator +(pt,pt) depends on type pt HINT:  Use DROP ... CASCADE to drop the dependent objects too. NOTICE:  drop cascades to 2 other objects DETAIL:  drop cascades to function pt_add(pt,pt) drop cascades to operator +(pt,pt) 0 NOTICE:  drop cascades to 2 other objects DETAIL:  drop cascades to cast from text to mood drop cascades to column m of table moods 0' \
   'DROP TYPE of a type an operator and a cast stand on'

# ── LANGUAGE lua: no Postgres to ask, each answer what the same function in sql gives ──────────────────────────
ok "$(s <<'SQL'
CREATE FUNCTION near(a float8, b float8) RETURNS bool LANGUAGE lua IMMUTABLE AS 'return math.abs(a - b) < 0.5';
CREATE OPERATOR ~~~ (FUNCTION = near, LEFTARG = float8, RIGHTARG = float8);
SELECT 1.0::float8 ~~~ 1.2::float8, 1::float8 ~~~ 3::float8, 2 ~~~ 2.25;
SQL
)" 't|f|t' 'an operator over a lua function, its operands cast implicitly'

ok "$(s <<'SQL'
CREATE FUNCTION b2i8(b bool) RETURNS bigint LANGUAGE lua IMMUTABLE AS 'if b then return 1 end return 0';
CREATE CAST (bool AS bigint) WITH FUNCTION b2i8(bool) AS ASSIGNMENT;
CREATE TABLE bi (v bigint);
INSERT INTO bi VALUES (true), (false);
SELECT CAST(true AS bigint), false::bigint, string_agg(v::text, ',' ORDER BY v) FROM bi;
SQL
)" '1|0|0,1' 'a cast over a lua function, written and applied where a value is stored'

# A sql cast function is bound again over the argument as CAST writes it; where no CAST is written there is no text to
# bind, so that context refuses.
ok "$(s <<'SQL'
CREATE FUNCTION m_of(int) RETURNS money2 LANGUAGE sql IMMUTABLE AS 'SELECT ROW($1)::money2';
CREATE CAST (int AS money2) WITH FUNCTION m_of(int) AS ASSIGNMENT;
CREATE TABLE mt (m money2);
INSERT INTO mt VALUES (4);
SELECT CAST(4 AS money2);
SQL
)" 'ERROR:  cast from integer to money2 calls function m_of in language sql, which is applied where CAST names it, not implicitly here LINE 1: INSERT INTO mt VALUES (4);                                ^ HINT:  Write the cast as CAST(value AS type), or make the function LANGUAGE lua. (4)' \
   'a sql cast function where no CAST is written: refused, and applied where it is'

"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || echo "  FAIL: the runtime does not answer after its restart"
ok "$(s <<'SQL'
SELECT 'ab' <<< 'abc', 1.0::float8 ~~~ 1.2::float8, CAST(true AS bigint), CAST(4 AS money2);
SQL
)" 't|t|1|(4)' 'the operators and casts after a restart'

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
