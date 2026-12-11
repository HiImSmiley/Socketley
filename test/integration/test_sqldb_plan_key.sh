#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# The plan cache's key keeps the session's settings part and its search path between statements: each change of a
# setting, of the role or of the temporary schema makes them anew, so one text planned before and after reads anew.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a SET or RESET of a planner switch (enable_*) the cached key does not see: the old plan reused
#   * a SET search_path, SET ROLE under "$user", RESET ALL or SET LOCAL the kept path does not see
#   * the temporary schema made after the path was kept, missing from an explicit pg_temp in it
#   * a lifted ORDER BY literal keyed without its class: f(x, 1) after f(x, 1.5) runs the numeric overload
#   * the same for an operator, an unknown string or NULL, a COLLATE or a direction on the argument
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_plan_key
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2312))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: the plan key's settings and search path, kept between changes ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
s() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ $//'; }

s >/dev/null <<'SQL'
CREATE TABLE k (id int PRIMARY KEY, v text, d date);
INSERT INTO k SELECT g, 'v' || g, date '2020-01-01' + g FROM generate_series(1, 2000) g;
CREATE INDEX k_v ON k (v);
ANALYZE k;
CREATE SCHEMA a; CREATE SCHEMA b; CREATE SCHEMA alice;
CREATE TABLE a.w (x text); INSERT INTO a.w VALUES ('a');
CREATE TABLE b.w (x text); INSERT INTO b.w VALUES ('b');
CREATE TABLE alice.w (x text); INSERT INTO alice.w VALUES ('alice');
CREATE TABLE public.w (x text); INSERT INTO public.w VALUES ('public');
CREATE ROLE alice; GRANT USAGE ON SCHEMA a, b, alice TO alice; GRANT SELECT ON a.w, b.w, alice.w, public.w TO alice;
SQL

# Three rows of k_v's range without ORDER BY: by the table's key from a scan of it, by v from the index (10, 100, 1000).
ok "$(s <<'SQL'
SELECT string_agg(id::text, ',') FROM (SELECT id FROM k WHERE v > 'v1' AND v < 'v2' LIMIT 3) x;
SET enable_seqscan = off;
SELECT string_agg(id::text, ',') FROM (SELECT id FROM k WHERE v > 'v1' AND v < 'v2' LIMIT 3) x;
RESET enable_seqscan;
SELECT string_agg(id::text, ',') FROM (SELECT id FROM k WHERE v > 'v1' AND v < 'v2' LIMIT 3) x;
SQL
)" "10,11,12 10,100,1000 10,11,12" "one text planned again after each SET and RESET of a planner switch"

ok "$(echo "$(s <<'SQL'
SELECT x FROM w;
SET search_path = a; SELECT x FROM w;
SET search_path = b, a; SELECT x FROM w;
SET search_path = "$user", public; SELECT x FROM w;
SET ROLE alice; SELECT x FROM w;
RESET ROLE; SELECT x FROM w;
SET LOCAL search_path = a; SELECT x FROM w;
RESET ALL; SELECT x FROM w;
SQL
)" | sed 's/WARNING:  SET LOCAL can only be used in transaction blocks //')" "public a b public alice public public public" \
   "one text bound again after search_path, SET ROLE under \$user, SET LOCAL outside a transaction and RESET ALL"

ok "$(s <<'SQL'
SET search_path = public, pg_temp;
SELECT x FROM w;
CREATE TEMP TABLE w (x text); INSERT INTO w VALUES ('temp');
SELECT x FROM w;
SELECT x FROM pg_temp.w;
SQL
)" "public public temp" "the temporary schema, made after the path was kept, takes the place the path gives it"

ok "$(s <<'SQL'
SELECT id FROM k WHERE d = '01/02/2020';
SET datestyle = 'ISO, DMY'; SELECT id FROM k WHERE d = '01/02/2020';
SQL
)" "1 31" "a date read by the DateStyle set after the text was planned"

# An ORDER BY argument lifted into the plan key keeps its class: each overload as Postgres resolves it, every time
# (### binds looser than +, as any operator of its own does there).
s >/dev/null <<'SQL'
CREATE TABLE o (x int, s text); INSERT INTO o VALUES (1, 'b'), (2, 'B'), (3, 'a');
CREATE FUNCTION g(a int, b int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT a';
CREATE FUNCTION g(a int, b numeric) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT -a';
CREATE FUNCTION g(a int, b text) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT a % 3';
CREATE OPERATOR ### (LEFTARG = int, RIGHTARG = int, FUNCTION = g);
CREATE OPERATOR ### (LEFTARG = int, RIGHTARG = numeric, FUNCTION = g);
CREATE OPERATOR ### (LEFTARG = int, RIGHTARG = text, FUNCTION = g);
SQL
ok "$(s <<'SQL'
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY g(x, 1)) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY g(x, 1.5)) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY g(x, 1)) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY g(x, '1')) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY g(x, 1.5)) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY g(x, 1)) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY g(x, 3000000000)) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY g(x, NULL)) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY g(x, '7')) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY g(x, 2)) q;
SQL
)" "123 321 123 312 321 123 321 312 312 123" "an overloaded function in ORDER BY: int, numeric, int, text, numeric, int, bigint, NULL, text, int"

ok "$(s <<'SQL'
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY abs((x ### 1) + 10), x) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY abs((x ### 1.5) + 10), x) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY abs((x ### 1) + 10), x) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY abs((x ### '1') + 10), x) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY abs((x ### '1'::text) + 10), x) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY abs((x ### 2.5) + 10), x) q;
SELECT string_agg(x::text, '') FROM (SELECT x FROM o ORDER BY abs((x ### 2) + 10), x) q;
SQL
)" "123 321 123 123 312 321 123" "an overloaded operator in ORDER BY: int, numeric, int, unknown as int, text, numeric, int"

ok "$(s <<'SQL'
SELECT string_agg(s, '') FROM (SELECT s FROM o ORDER BY ltrim(s || ' ' COLLATE "C")) q;
SELECT string_agg(s, '') FROM (SELECT s FROM o ORDER BY ltrim(s || ' ' COLLATE "und-x-icu")) q;
SELECT string_agg(s, '') FROM (SELECT s FROM o ORDER BY ltrim(s || ' ' COLLATE "C")) q;
SELECT string_agg(s, '') FROM (SELECT s FROM o ORDER BY ltrim(s || ' ' COLLATE "und-x-icu")) q;
SELECT string_agg(s, '') FROM (SELECT s FROM o ORDER BY ltrim(s || ' ' COLLATE "C") DESC) q;
SELECT string_agg(s, '') FROM (SELECT s FROM o ORDER BY ltrim(s || '  ' COLLATE "C")) q;
SQL
)" "Bab abB Bab abB baB Bab" "COLLATE and DESC on a lifted ORDER BY argument: C, ICU, C, ICU, C descending, C"

echo ""
echo "plan key: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
