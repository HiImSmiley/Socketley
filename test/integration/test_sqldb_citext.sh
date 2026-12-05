#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# citext (plan sqldb_P61 6.2, CREATE EXTENSION citext): text that compares, sorts, hashes, matches LIKE and regular
# expressions and keys a UNIQUE index or an ON CONFLICT without regard to case, as lower() makes it, while each value
# keeps the case it was written in. Every expected answer is what Postgres 18.7 with its citext 1.8 gave to the same psql.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * citext known to a database that never made the extension, or an extension version other than PG 18's
#   * an index or UNIQUE key written from the value's bytes rather than its folded form (two cases both kept, a lookup
#     by another case missing the row, a range scan out of order)
#   * = or LIKE resolved to text's operators (exact), citext = text resolved to citext's (Postgres compares as text)
#   * DISTINCT, GROUP BY, UNION or min/max hashing or comparing the bytes
#   * DROP EXTENSION leaving columns of a type that no longer exists, or CASCADE leaving them
#   * a notice sent although client_min_messages keeps it back
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_citext
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2350))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: citext ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
s() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 |
      sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ $//'; }

ok "$(s <<'SQL'
CREATE TABLE early (a citext);
CREATE EXTENSION citext;
SELECT extversion FROM pg_extension WHERE extname = 'citext';
SQL
)" \
   'ERROR:  type "citext" does not exist LINE 1: CREATE TABLE early (a citext);                               ^ 1.8' \
   "the type exists only once CREATE EXTENSION citext made it, at PG 18's version"

ok "$(s <<'SQL'
CREATE TABLE u (id int PRIMARY KEY, email citext UNIQUE, nick text);
INSERT INTO u VALUES (1, 'Ann@Example.com', 'Ann'), (2, 'bob@example.com', 'bob'), (3, 'ÄRGER@x.de', 'Ärger');
INSERT INTO u VALUES (4, 'ann@EXAMPLE.com', 'x');
SQL
)" \
   'ERROR:  duplicate key value violates unique constraint "u_email_key" DETAIL:  Key (email)=(ann@EXAMPLE.com) already exists.' \
   "a UNIQUE citext column refuses a second value that differs in case alone"

ok "$(s <<'SQL'
SELECT id FROM u WHERE email = 'ANN@example.COM';
SELECT id FROM u WHERE email = 'ärger@X.DE';
SELECT id FROM u WHERE email LIKE 'BOB%';
SELECT id FROM u WHERE email NOT LIKE '%EXAMPLE%';
SELECT id FROM u WHERE email ~ '^ANN';
SELECT id FROM u WHERE email ILIKE '%EXAMPLE%' ORDER BY id;
SQL
)" \
   '1 3 2 3 1 1 2' \
   "=, LIKE, NOT LIKE, ~ and ILIKE without regard to case, non-ASCII letters too"

ok "$(s <<'SQL'
SELECT count(*) FROM u WHERE email = 'ann@example.com'::text;
SELECT count(*) FROM u WHERE nick = 'ANN';
SELECT 'Abc'::citext = 'aBC'::citext, 'a'::citext < 'B'::citext, 'a'::text < 'B'::text, 'x'::citext <> 'X';
SQL
)" \
   '0 0 t|t|f|f' \
   "citext against text compares as text; text stays exact; the operators of citext"

ok "$(s <<'SQL'
SELECT email FROM u ORDER BY email;
SELECT email FROM u ORDER BY email DESC LIMIT 1;
SELECT lower(email), upper(email), length(email) FROM u WHERE id = 3;
SELECT email || '!' FROM u WHERE id = 1;
SQL
)" \
   'Ann@Example.com bob@example.com ÄRGER@x.de ÄRGER@x.de ärger@x.de|ÄRGER@X.DE|10 Ann@Example.com!' \
   "ORDER BY in lower()'s order; the value keeps its case; lower, upper, length, ||"

ok "$(s <<'SQL'
SELECT count(DISTINCT e) FROM (VALUES ('A'::citext), ('a'), ('b')) v(e);
SELECT min(e), max(e) FROM (VALUES ('b'::citext), ('A'), ('C')) v(e);
SELECT lower(e::text), count(*) FROM (VALUES ('x'::citext), ('X'), ('y')) v(e) GROUP BY e ORDER BY 1;
SELECT lower(e::text) FROM (SELECT 'Q'::citext UNION SELECT 'q') v(e);
SQL
)" \
   '2 A|C x|2 y|1 q' \
   "DISTINCT, min/max, GROUP BY and UNION fold the case"

ok "$(s <<'SQL'
SELECT pg_typeof('x'::citext), format_type('citext'::regtype, -1);
CREATE INDEX u_email ON u (email);
SET enable_seqscan = off;
SELECT id FROM u WHERE email = 'BOB@EXAMPLE.COM';
SELECT id FROM u WHERE email >= 'B' AND email < 'C';
RESET enable_seqscan;
SELECT a.id, b.id FROM u a JOIN u b ON a.email = upper(b.email)::citext ORDER BY 1;
SQL
)" \
   'citext|citext 2 2 1|1 2|2 3|3' \
   "pg_typeof and format_type; an index of citext found by any case, in a range too; a join"

ok "$(s <<'SQL'
UPDATE u SET email = 'BOB@example.com' WHERE id = 2 RETURNING email;
INSERT INTO u VALUES (5, 'ann@example.COM', 'y') ON CONFLICT (email) DO UPDATE SET nick = 'again' RETURNING id, nick;
SELECT id FROM u WHERE email IN ('ann@example.com', 'BOB@EXAMPLE.COM') ORDER BY id;
CREATE TABLE tags (t citext[]);
INSERT INTO tags VALUES (ARRAY['Red', 'blue']);
SELECT count(*) FROM tags WHERE 'RED' = ANY (t);
SQL
)" \
   'BOB@example.com 1|again 1 2 1' \
   "UPDATE, ON CONFLICT on the citext key, IN, and citext[] with ANY"

ok "$(s <<'SQL'
SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = 'u'::regclass AND attnum > 0 ORDER BY attnum;
DROP EXTENSION citext;
SQL
)" \
   'id|integer email|citext nick|text ERROR:  cannot drop extension citext because other objects depend on it DETAIL:  column t of table tags depends on type citext[] column email of table u depends on type citext HINT:  Use DROP ... CASCADE to drop the dependent objects too.' \
   "the column's type in pg_attribute; DROP EXTENSION refused while columns use it"

ok "$(s <<'SQL'
SET client_min_messages = warning;
DROP EXTENSION citext CASCADE;
SELECT attname FROM pg_attribute WHERE attrelid = 'u'::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum;
SQL
)" \
   'id nick' \
   "DROP EXTENSION CASCADE takes the columns, its notice kept back under client_min_messages = warning"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -gt 0 ]
