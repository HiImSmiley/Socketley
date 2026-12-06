#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# Collations (plan sqldb_P61 P3): COLLATE on an expression and on a column takes ICU's predefined collations, text
# sorts, compares, takes min/max and keys an index by them, and the collation of an expression follows Postgres'
# rules (explicit wins, two explicit ones refuse, two implicit ones refuse at a comparison). Every expected answer is
# what Postgres 18.7 gave to the same statements.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * COLLATE "de-x-icu" refused or ignored (bytes order: B,Z,a,b,z,Ä,ä)
#   * a column's collation not reaching ORDER BY, <, min/max, or its index's order and range bounds
#   * an explicit COLLATE losing to a column's, or two explicit ones not refused (42P21)
#   * two columns of different collations compared without a refusal (42P22)
#   * COLLATE accepted on a type that has none (42804)
#   * an index of one collation used for an ORDER BY or a range in another
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_collation
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2380))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: collations ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
s() { timeout 60 "$PSQL" -XAtq -v VERBOSITY="${V:-terse}" "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ $//'; }

s <<'SQL' >/dev/null
CREATE TABLE ct (x text);
INSERT INTO ct VALUES ('a'), ('B'), ('ä'), ('z'), ('Z'), ('b'), ('Ä');
CREATE TABLE cd (x text COLLATE "de-x-icu", y text COLLATE "C");
INSERT INTO cd SELECT x, x FROM ct;
SQL

ok "$(s <<'SQL'
SELECT string_agg(x, ',' ORDER BY x COLLATE "C") FROM ct;
SELECT string_agg(x, ',' ORDER BY x COLLATE "de-x-icu") FROM ct;
SELECT string_agg(x, ',' ORDER BY x COLLATE "sv-x-icu") FROM ct;
SQL
)" 'B,Z,a,b,z,Ä,ä a,ä,Ä,b,B,z,Z a,b,B,z,Z,ä,Ä' \
   "ORDER BY x COLLATE sorts by C's bytes, German's and Swedish' (ä after z) rules"

ok "$(s <<'SQL'
SELECT 'a' < 'B' COLLATE "C", 'a' < 'B' COLLATE "en-x-icu", 'ä' < 'z' COLLATE "sv-x-icu";
SQL
)" 'f|t|f' "< compares by the explicit collation of either side"

ok "$(s <<'SQL'
SELECT string_agg(x, ',' ORDER BY x) FROM cd;
SELECT string_agg(y, ',' ORDER BY y) FROM cd;
SELECT x FROM cd ORDER BY x LIMIT 3;
SELECT min(x), max(x), min(y), max(y) FROM cd;
SQL
)" 'a,ä,Ä,b,B,z,Z B,Z,a,b,z,Ä,ä a ä Ä a|Z|B|ä' \
   "a column's COLLATE orders ORDER BY, a top-N and min/max"

ok "$(s <<'SQL'
SELECT count(*) FROM cd WHERE x < y COLLATE "C";
SELECT count(*) FROM cd WHERE x > 'Z';
SELECT count(*) FROM cd WHERE x > 'Z' COLLATE "C";
SELECT string_agg(x, ',' ORDER BY upper(x) COLLATE "C", x) FROM cd;
SQL
)" '0 0 5 a,b,B,z,Z,ä,Ä' \
   "an explicit COLLATE wins over the column's; a literal takes the column's; a function result keeps it"

ok "$(V=sqlstate s <<'SQL'
SELECT 'a' COLLATE "C" < 'b' COLLATE "de-x-icu";
SELECT count(*) FROM cd WHERE x < y;
SELECT 1 COLLATE "C";
SQL
)" 'ERROR:  42P21 ERROR:  42P22 ERROR:  42804' \
   "two explicit collations, two columns' implicit ones at a comparison, COLLATE on an integer: refused"

ok "$(s <<'SQL'
SELECT 'a' COLLATE "C" < 'b' COLLATE "de-x-icu";
SELECT 1 COLLATE "C";
SQL
)" 'ERROR:  collation mismatch between explicit collations "C" and "de-x-icu" at character 30 ERROR:  collations are not supported by type integer at character 10' \
   "the refusals in Postgres' words, at the second COLLATE and at the COLLATE on an integer"

ok "$(s <<'SQL'
CREATE INDEX cd_x ON cd (x);
SET enable_seqscan = off;
SELECT string_agg(x, ',') FROM (SELECT x FROM cd WHERE x >= 'a' ORDER BY x) s;
SELECT string_agg(x, ',') FROM (SELECT x FROM cd ORDER BY x COLLATE "C") s;
SELECT count(*) FROM cd WHERE x > 'Z';
SELECT count(*) FROM cd WHERE x = 'ä';
SQL
)" 'a,ä,Ä,b,B,z,Z B,Z,a,b,z,Ä,ä 0 1' \
   "an index on a German column: its order and range bounds are German's, an ORDER BY in C does not take it"

ok "$(s <<'SQL'
CREATE INDEX cd_yc ON cd (y COLLATE "de-x-icu");
INSERT INTO cd VALUES ('c', 'c');
SELECT string_agg(y, ',') FROM (SELECT y FROM cd WHERE y >= 'a' ORDER BY y COLLATE "de-x-icu") s;
SELECT string_agg(y, ',') FROM (SELECT y FROM cd ORDER BY y COLLATE "de-x-icu") s;
SELECT indexdef FROM pg_indexes WHERE indexname = 'cd_yc';
SQL
)" 'a,ä,Ä,b,c,z a,ä,Ä,b,B,c,z,Z CREATE INDEX cd_yc ON public.cd USING btree (y COLLATE "de-x-icu")' \
   "an index part's own COLLATE: built over the rows there and kept by a later INSERT, named by pg_indexes"

ok "$(V=sqlstate s <<'SQL'
CREATE INDEX cd_bad ON cd ((1) COLLATE "C");
CREATE INDEX cd_bad2 ON cd (x COLLATE "nope");
SQL
)" 'ERROR:  42804 ERROR:  42704' "an index part's COLLATE on an integer, or of a collation that does not exist: refused"

ok "$(s <<'SQL'
SELECT upper('i' COLLATE "tr-x-icu"), lower('I' COLLATE "tr-x-icu"), upper('i' COLLATE "de-x-icu"), lower('ÄI' COLLATE "de-x-icu");
CREATE TABLE up (x text COLLATE "tr-x-icu");
INSERT INTO up VALUES ('istanbul');
SELECT upper(x) FROM up;
SQL
)" 'İ|ı|I|äi İSTANBUL' "upper() and lower() by the collation's language: Turkish dotted and dotless i"

ok "$(V=sqlstate s <<'SQL'
CREATE COLLATION c1 (provider = icu, locale = 'de-u-ks-level2', deterministic = false);
CREATE COLLATION c1 (provider = icu, locale = 'de');
CREATE COLLATION c2 (provider = icu);
CREATE COLLATION c5 (provider = icu, locale = 'en', foo = 1);
CREATE COLLATION c7 (provider = libc, locale = 'C', deterministic = false);
CREATE COLLATION cz FROM nosuch;
SQL
)" 'ERROR:  42710 ERROR:  42P17 ERROR:  42601 ERROR:  0A000 ERROR:  42704' \
   "CREATE COLLATION: a second of one name, no locale, an attribute it does not know, a nondeterministic libc one, FROM one that does not exist"

ok "$(s <<'SQL'
CREATE COLLATION IF NOT EXISTS c1 (provider = icu, locale = 'de');
CREATE COLLATION c3 (provider = icu, locale = 'de_DE');
CREATE COLLATION c6 FROM c1;
CREATE COLLATION c8 (provider = icu, locale = 'und', rules = '&a < g');
CREATE COLLATION c9 (provider = builtin, locale = 'C');
SELECT collname, collprovider, collisdeterministic, collencoding, collcollate, collctype, colllocale, collicurules, collversion
  FROM pg_collation WHERE collnamespace = 'public'::regnamespace ORDER BY 1;
SQL
)" 'NOTICE:  collation "c1" already exists, skipping NOTICE:  using standard form "de-DE" for ICU locale "de_DE" c1|i|f|-1|||de-u-ks-level2||153.136 c3|i|t|-1|||de-DE||153.136 c6|i|f|-1|||de-u-ks-level2||153.136 c8|i|t|-1|||und|&a < g|153.136 c9|b|t|-1|||C||1' \
   "CREATE COLLATION's rows in pg_collation: ICU's standard form, FROM a copy, rules, builtin"

ok "$(s <<'SQL'
SELECT 'Ab' = 'ab' COLLATE c1, 'Ä' = 'a' COLLATE c1, 'b' < 'g' COLLATE c8, 'g' < 'b' COLLATE c8;
CREATE TABLE nd (x text COLLATE c1);
INSERT INTO nd VALUES ('Ab'), ('ab'), ('AB'), ('x');
SELECT count(DISTINCT x) FROM nd;
SELECT count(*) FROM nd GROUP BY x ORDER BY 1;
SELECT count(*) FROM nd WHERE x LIKE 'a%';
SELECT count(*) FROM nd WHERE x = 'aB';
SQL
)" 't|f|f|t 2 1 3 3 3' \
   "a nondeterministic collation: = by its strength, DISTINCT, GROUP BY and LIKE alike; ICU rules order g before b"

ok "$(V=sqlstate s <<'SQL'
CREATE UNIQUE INDEX nd_u ON nd (x);
DROP COLLATION c1;
SQL
)" 'ERROR:  23505 ERROR:  2BP01' "a UNIQUE index refuses values the collation calls equal; DROP refuses while a column uses it"

ok "$(s <<'SQL'
DROP COLLATION c1 CASCADE;
DROP COLLATION IF EXISTS cz;
DROP COLLATION c3, c6, c8, c9;
SELECT count(*) FROM pg_collation WHERE collnamespace = 'public'::regnamespace;
SELECT attname FROM pg_attribute WHERE attrelid = 'nd'::regclass AND attnum > 0 AND NOT attisdropped;
SQL
)" 'NOTICE:  drop cascades to column x of table nd NOTICE:  collation "cz" does not exist, skipping 0' \
   "DROP COLLATION CASCADE takes the column; IF EXISTS skips"

ok "$(s <<'SQL'
CREATE COLLATION ca (provider = icu, locale = 'de');
ALTER COLLATION ca OWNER TO postgres;
ALTER COLLATION ca REFRESH VERSION;
ALTER COLLATION ca RENAME TO cb;
CREATE SCHEMA s2;
ALTER COLLATION cb SET SCHEMA s2;
SELECT collname, collnamespace::regnamespace FROM pg_collation WHERE collname = 'cb';
SELECT 'b' < 'B' COLLATE s2.cb;
DROP COLLATION s2.cb;
SQL
)" 'NOTICE:  version has not changed cb|s2 t' "ALTER COLLATION OWNER TO (as pg_dump writes it), REFRESH VERSION, RENAME TO, SET SCHEMA"

ok "$(V=sqlstate s <<'SQL'
ALTER COLLATION nosuch RENAME TO x;
SQL
)" 'ERROR:  42704' "ALTER COLLATION of one that does not exist"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -gt 0 ]
