#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# CREATE TYPE with LANGUAGE lua (plan sqlext_P58 6.3): a shell type, its input and output functions in lua, the base
# type over them, its arrays, a btree operator class with a comparison (FUNCTION 1) and the sql runtime's own sort key
# (FUNCTION 99), ORDER BY, GROUP BY, an index and a primary key over it, after a restart, and DROP TYPE. Postgres has
# no lua: each answer is what the same type written in C gives there, worked out by hand, and the refusals are
# Postgres 19's words for the same statements over LANGUAGE internal functions.
#
# The semver type stores its three numbers little-endian, so its stored bytes do not order as its values: an order
# taken from the bytes instead of the class's functions sorts 0.1.0 after 1.2.0.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a shell refused as an argument or a result of a lua function, or taken as a column's type
#   * a value stored as its text rather than the bytes its input returned, or printed without its output function
#   * an array of the type not made with it, or its elements read or written without the type's functions
#   * ORDER BY over the stored bytes, or allowed before an operator class gives the type an order
#   * the class's comparison or sort key not called, an index or a key over a class with no sort key accepted
#   * an output function's error lost (the row printed empty) instead of failing the statement
#   * the type's functions lost on restart, so its stored values no longer print
#   * DROP TYPE leaving the functions, operators and class over the type, or dropping them without CASCADE
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_user_types
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2403))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: sqldb_user_types ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
# The statements on stdin, every line of the answers on one, LINE and caret lines left out.
s() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | grep -v '^LINE \|^ *\^' | tr '\n' ' ' | sed 's/ $//'; }

# ── a shell, its functions, the type ────────────────────────────────────────
ok "$(s <<'SQL'
CREATE TYPE semver;
CREATE FUNCTION semver_in(cstring) RETURNS semver LANGUAGE lua IMMUTABLE STRICT AS $$
  local s = ...
  local a, b, c = string.match(s, '^%s*(%d+)%.(%d+)%.(%d+)%s*$')
  if not a then error('invalid input syntax for type semver: "' .. s .. '"', 0) end
  local function le(n)
    n = tonumber(n)
    if n > 4294967295 then error('semver part out of range: ' .. s, 0) end
    return string.char(n % 256, math.floor(n / 256) % 256, math.floor(n / 65536) % 256, math.floor(n / 16777216) % 256)
  end
  return le(a) .. le(b) .. le(c)
$$;
CREATE FUNCTION semver_out(semver) RETURNS cstring LANGUAGE lua IMMUTABLE STRICT AS $$
  local v = ...
  local function part(i)
    local w, z, y, x = string.byte(v, i, i + 3)
    return ((x * 256 + y) * 256 + z) * 256 + w
  end
  return string.format('%d.%d.%d', part(1), part(5), part(9))
$$;
SELECT typname, typtype, typisdefined FROM pg_type WHERE typname = 'semver';
SQL
)" 'NOTICE:  return type semver is only a shell NOTICE:  argument type semver is only a shell semver|p|f' \
   'a shell, and lua functions over it with Postgres NOTICEs'

ok "$(s <<'SQL'
CREATE TABLE early (v semver);
CREATE FUNCTION sql_over_shell(semver) RETURNS int LANGUAGE sql AS 'SELECT 1';
SELECT '1.2.3'::semver;
SQL
)" 'ERROR:  type "semver" is only a shell ERROR:  SQL function cannot accept shell type semver ERROR:  type "semver" is only a shell' \
   'a shell is no column type, no sql argument, and has no values'

ok "$(s <<'SQL'
CREATE TYPE semver (INPUT = semver_in, OUTPUT = semver_out, INTERNALLENGTH = 12);
SELECT '1.2.3'::semver, ' 01.20.3 '::semver, pg_typeof('1.2.3'::semver), '4294967295.0.1'::semver;
SELECT t.typtype, t.typlen, t.typcategory, t.typisdefined, a.typname, a.typelem = t.oid FROM pg_type t JOIN pg_type a ON a.oid = t.typarray WHERE t.typname = 'semver';
SQL
)" '1.2.3|1.20.3|semver|4294967295.0.1 b|12|U|t|_semver|t' 'the type over its functions, its array type made with it'

ok "$(s <<'SQL'
SELECT 'x.y'::semver;
SELECT '4294967296.0.0'::semver;
SQL
)" 'ERROR:  invalid input syntax for type semver: "x.y" ERROR:  semver part out of range: 4294967296.0.0' \
   'the input function refuses with its own words'

ok "$(s <<'SQL'
SELECT ARRAY['1.0.0'::semver, '2.0.10'], '{3.0.0, 0.1.0}'::semver[], ('{1.2.3,4.5.6}'::semver[])[2], array_length('{1.0.0,1.0.1}'::semver[], 1);
SQL
)" '{1.0.0,2.0.10}|{3.0.0,0.1.0}|4.5.6|2' 'arrays of the type, read and written element by element'

# ── no order before a class ─────────────────────────────────────────────────
ok "$(s <<'SQL'
CREATE TABLE rel (id int, v semver);
INSERT INTO rel VALUES (1, '1.10.0'), (2, '1.2.0'), (3, '1.9.9'), (4, '0.1.0'), (5, NULL), (6, '01.2.0'),
                       (7, '1.256.0'), (8, '1.255.0');
SELECT v FROM rel ORDER BY v;
SELECT count(DISTINCT v), count(v) FROM rel;
SQL
)" 'ERROR:  could not identify an ordering operator for type semver HINT:  Use an explicit ordering operator or modify the query. 6|7' \
   'without a class: no order (42883), equality over the stored bytes'

# ── operators and a btree class with a comparison alone ─────────────────────
ok "$(s <<'SQL'
CREATE FUNCTION semver_cmp(semver, semver) RETURNS int LANGUAGE lua IMMUTABLE STRICT AS $$
  local a, b = ...
  for i = 1, 12, 4 do
    local function part(v) local w, z, y, x = string.byte(v, i, i + 3) return ((x * 256 + y) * 256 + z) * 256 + w end
    local x, y = part(a), part(b)
    if x ~= y then return x < y and -1 or 1 end
  end
  return 0
$$;
CREATE FUNCTION semver_lt(semver, semver) RETURNS bool LANGUAGE sql IMMUTABLE AS 'SELECT semver_cmp($1, $2) < 0';
CREATE FUNCTION semver_le(semver, semver) RETURNS bool LANGUAGE sql IMMUTABLE AS 'SELECT semver_cmp($1, $2) <= 0';
CREATE FUNCTION semver_eq(semver, semver) RETURNS bool LANGUAGE sql IMMUTABLE AS 'SELECT semver_cmp($1, $2) = 0';
CREATE FUNCTION semver_ge(semver, semver) RETURNS bool LANGUAGE sql IMMUTABLE AS 'SELECT semver_cmp($1, $2) >= 0';
CREATE FUNCTION semver_gt(semver, semver) RETURNS bool LANGUAGE sql IMMUTABLE AS 'SELECT semver_cmp($1, $2) > 0';
CREATE OPERATOR < (FUNCTION = semver_lt, LEFTARG = semver, RIGHTARG = semver);
CREATE OPERATOR <= (FUNCTION = semver_le, LEFTARG = semver, RIGHTARG = semver);
CREATE OPERATOR = (FUNCTION = semver_eq, LEFTARG = semver, RIGHTARG = semver);
CREATE OPERATOR >= (FUNCTION = semver_ge, LEFTARG = semver, RIGHTARG = semver);
CREATE OPERATOR > (FUNCTION = semver_gt, LEFTARG = semver, RIGHTARG = semver);
CREATE OPERATOR CLASS semver_ops DEFAULT FOR TYPE semver USING btree AS
  OPERATOR 1 <, OPERATOR 2 <=, OPERATOR 3 =, OPERATOR 4 >=, OPERATOR 5 >, FUNCTION 1 semver_cmp(semver, semver);
SELECT string_agg(v::text, ',' ORDER BY v) FROM rel;
SELECT string_agg(id::text, ',' ORDER BY v DESC NULLS LAST, id) FROM rel;
SELECT string_agg(id::text, ',' ORDER BY id) FROM rel WHERE v > '1.2.0';
SELECT opcname, opcdefault, opcintype::regtype FROM pg_opclass WHERE opcname = 'semver_ops';
SQL
)" '0.1.0,1.2.0,1.2.0,1.9.9,1.10.0,1.255.0,1.256.0 7,8,1,3,2,6,4,5 1,3,7,8 semver_ops|t|semver' \
   'ORDER BY through the class comparison, not the stored bytes; the operators over sql functions'

ok "$(s <<'SQL'
CREATE INDEX rel_v ON rel (v);
CREATE TABLE pk0 (v semver PRIMARY KEY);
SQL
)" 'ERROR:  operator class semver_ops orders type semver by a comparison alone HINT:  An index here keeps a key whose bytes order as the type does: give the class FUNCTION 99, a function from semver to bytea. ERROR:  operator class semver_ops orders type semver by a comparison alone HINT:  An index here keeps a key whose bytes order as the type does: give the class FUNCTION 99, a function from semver to bytea.' \
   'no index and no key over a class without a sort key'

# ── the sort key ────────────────────────────────────────────────────────────
ok "$(s <<'SQL'
CREATE FUNCTION semver_key(semver) RETURNS bytea LANGUAGE lua IMMUTABLE STRICT AS $$
  local v = ...
  local out = {}
  for i = 1, 12, 4 do out[#out + 1] = string.reverse(string.sub(v, i, i + 3)) end
  return table.concat(out)
$$;
DROP OPERATOR CLASS semver_ops USING btree;
CREATE OPERATOR CLASS semver_ops DEFAULT FOR TYPE semver USING btree AS
  OPERATOR 1 <, OPERATOR 3 =, OPERATOR 5 >, FUNCTION 1 semver_cmp(semver, semver), FUNCTION 99 semver_key(semver);
CREATE INDEX rel_v ON rel (v);
SELECT string_agg(v::text, ',' ORDER BY v) FROM rel;
SELECT v, count(*) FROM rel GROUP BY v ORDER BY v;
SELECT DISTINCT v FROM rel WHERE v IS NOT NULL ORDER BY v DESC;
CREATE TABLE pk (v semver PRIMARY KEY, n text);
INSERT INTO pk VALUES ('2.0.0', 'b'), ('1.0.0', 'a'), ('10.0.0', 'c');
INSERT INTO pk VALUES ('01.0.0', 'dup');
SELECT n FROM pk ORDER BY v;
SQL
)" '0.1.0,1.2.0,1.2.0,1.9.9,1.10.0,1.255.0,1.256.0 0.1.0|1 1.2.0|2 1.9.9|1 1.10.0|1 1.255.0|1 1.256.0|1 |1 1.256.0 1.255.0 1.10.0 1.9.9 1.2.0 0.1.0 ERROR:  duplicate key value violates unique constraint "pk_pkey" DETAIL:  Key (v)=(1.0.0) already exists. a b c' \
   'an index, GROUP BY, DISTINCT and a primary key over the sort key, its DETAIL through the output function'

# ── an output function that refuses ─────────────────────────────────────────
ok "$(s <<'SQL'
CREATE TYPE picky;
CREATE FUNCTION picky_in(cstring) RETURNS picky LANGUAGE lua IMMUTABLE STRICT AS 'return ...';
CREATE FUNCTION picky_out(picky) RETURNS cstring LANGUAGE lua IMMUTABLE STRICT AS $$
  local v = ...
  if v == 'bad' then error('picky cannot print ' .. v, 0) end
  return v
$$;
CREATE TYPE picky (INPUT = picky_in, OUTPUT = picky_out, BOGUS = 1);
SELECT 'fine'::picky;
SELECT 'bad'::picky;
SELECT 'still fine'::picky;
SQL
)" 'NOTICE:  return type picky is only a shell NOTICE:  argument type picky is only a shell WARNING:  type attribute "bogus" not recognized fine ERROR:  picky cannot print bad still fine' \
   'an output function error fails its statement alone; an unknown attribute is a WARNING'

# ── refusals, in Postgres 19's words ─────────────────────────────────────────
ok "$(s <<'SQL'
CREATE TYPE semver;
CREATE TYPE semver2;
CREATE TYPE semver2 (INPUT = semver_in);
CREATE TYPE semver2 (INPUT = semver_in, OUTPUT = semver_out);
CREATE TYPE semver2 (INPUT = nope_in, OUTPUT = semver_out);
CREATE TYPE semver2 (INPUT = semver_in, OUTPUT = semver_out, CATEGORY = 'U', INPUT = semver_in);
CREATE TYPE semver2 (INPUT = semver_in, OUTPUT = semver_out, ALIGNMENT = weird);
CREATE TYPE semver3 (INPUT = semver_in, OUTPUT = semver_out);
CREATE OPERATOR CLASS semver_ops2 DEFAULT FOR TYPE semver USING btree AS OPERATOR 1 <;
CREATE OPERATOR CLASS semver_ops3 FOR TYPE semver USING btree AS OPERATOR 6 <;
CREATE OPERATOR CLASS semver_ops3 FOR TYPE semver USING btree AS FUNCTION 1 semver_key(semver);
CREATE OPERATOR CLASS semver_ops3 FOR TYPE semver USING nope AS OPERATOR 1 <;
DROP OPERATOR CLASS nope USING btree;
DROP OPERATOR CLASS IF EXISTS nope USING btree;
SQL
)" 'ERROR:  type "semver" already exists ERROR:  type output function must be specified ERROR:  type input function semver_in must return type semver2 ERROR:  function nope_in(cstring) does not exist ERROR:  conflicting or redundant options ERROR:  alignment "weird" not recognized ERROR:  type "semver3" does not exist HINT:  Create the type as a shell type, then create its I/O functions, then do a full CREATE TYPE. ERROR:  could not make operator class "semver_ops2" be default for type semver DETAIL:  Operator class "semver_ops" already is the default. ERROR:  invalid operator number 6, must be between 1 and 5 ERROR:  ordering comparison functions must have two arguments ERROR:  access method "nope" does not exist ERROR:  operator class "nope" does not exist for access method "btree" NOTICE:  operator class "nope" does not exist for access method "btree", skipping' \
   'CREATE TYPE and CREATE/DROP OPERATOR CLASS refused as Postgres refuses them'

# A shell, a domain and an enum share pg_type's names, so none takes the name another holds.
ok "$(s <<'SQL'
CREATE TYPE sh3;
CREATE DOMAIN sh3 AS int;
CREATE DOMAIN dm1 AS int;
CREATE TYPE dm1 AS ENUM ('a');
ALTER DOMAIN dm1 RENAME TO sh3;
SELECT typname, typtype FROM pg_type WHERE typname IN ('sh3', 'dm1') ORDER BY 1, 2;
DROP DOMAIN dm1;
DROP TYPE sh3;
SQL
)" 'ERROR:  type "sh3" already exists ERROR:  type "dm1" already exists ERROR:  type "sh3" already exists dm1|d sh3|p' \
   'a domain or an enum does not take the name of a shell type or of a domain'

# ── after a restart ─────────────────────────────────────────────────────────
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || echo "  FAIL: the runtime does not answer after its restart"
ok "$(s <<'SQL'
SELECT string_agg(v::text, ',' ORDER BY v) FROM rel;
SELECT n FROM pk WHERE v = '10.0.0';
SELECT '3.2.1'::semver, 'fine'::picky;
SQL
)" '0.1.0,1.2.0,1.2.0,1.9.9,1.10.0,1.255.0,1.256.0 c 3.2.1|fine' 'the types, their order and their keys after a restart'

# ── DROP TYPE ───────────────────────────────────────────────────────────────
ok "$(s <<'SQL'
DROP FUNCTION semver_out(semver);
DROP TYPE semver;
SQL
)" 'ERROR:  cannot drop function semver_out(semver) because other objects depend on it DETAIL:  type semver depends on function semver_out(semver) function semver_in(cstring) depends on type semver column v of table rel depends on type semver function semver_cmp(semver,semver) depends on type semver function semver_lt(semver,semver) depends on type semver function semver_le(semver,semver) depends on type semver function semver_eq(semver,semver) depends on type semver function semver_ge(semver,semver) depends on type semver function semver_gt(semver,semver) depends on type semver operator <(semver,semver) depends on type semver operator <=(semver,semver) depends on type semver operator =(semver,semver) depends on type semver operator >=(semver,semver) depends on type semver operator >(semver,semver) depends on type semver function semver_key(semver) depends on type semver operator class semver_ops for access method btree depends on type semver column v of table pk depends on type semver HINT:  Use DROP ... CASCADE to drop the dependent objects too. ERROR:  cannot drop type semver because other objects depend on it DETAIL:  function semver_in(cstring) depends on type semver function semver_out(semver) depends on type semver column v of table rel depends on type semver function semver_cmp(semver,semver) depends on type semver function semver_lt(semver,semver) depends on type semver function semver_le(semver,semver) depends on type semver function semver_eq(semver,semver) depends on type semver function semver_ge(semver,semver) depends on type semver function semver_gt(semver,semver) depends on type semver operator <(semver,semver) depends on type semver operator <=(semver,semver) depends on type semver operator =(semver,semver) depends on type semver operator >=(semver,semver) depends on type semver operator >(semver,semver) depends on type semver function semver_key(semver) depends on type semver operator class semver_ops for access method btree depends on type semver column v of table pk depends on type semver HINT:  Use DROP ... CASCADE to drop the dependent objects too.' \
   'DROP FUNCTION and DROP TYPE refuse while the type is in use'

ok "$(s <<'SQL'
DROP TYPE semver CASCADE;
SELECT count(*) FROM pg_type WHERE typname IN ('semver', '_semver');
SELECT count(*) FROM pg_proc WHERE proname LIKE 'semver%';
SELECT count(*) FROM pg_opclass WHERE opcname = 'semver_ops';
SELECT * FROM rel ORDER BY id LIMIT 1;
SQL
)" 'NOTICE:  drop cascades to 17 other objects DETAIL:  drop cascades to function semver_in(cstring) drop cascades to function semver_out(semver) drop cascades to column v of table rel drop cascades to function semver_cmp(semver,semver) drop cascades to function semver_lt(semver,semver) drop cascades to function semver_le(semver,semver) drop cascades to function semver_eq(semver,semver) drop cascades to function semver_ge(semver,semver) drop cascades to function semver_gt(semver,semver) drop cascades to operator <(semver,semver) drop cascades to operator <=(semver,semver) drop cascades to operator =(semver,semver) drop cascades to operator >=(semver,semver) drop cascades to operator >(semver,semver) drop cascades to function semver_key(semver) drop cascades to operator class semver_ops for access method btree drop cascades to column v of table pk 0 0 0 1' \
   'DROP TYPE CASCADE takes the functions, operators, class and columns over it'

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
