#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: row level security as Postgres 18 has it (plan sqldb_P61 6.2, P2): ENABLE and FORCE ROW LEVEL
# SECURITY, CREATE/ALTER/DROP POLICY, permissive and restrictive policies, policies for roles, sublinks and settings
# in them, ON CONFLICT, row_security, BYPASSRLS, COPY, views, SET ROLE, a renamed column and a restart.  Every step
# runs as the same role through psql on a real Postgres 18 and on the runtime, and the two answers are compared.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a table with row security and no policy showing rows (no default deny), or an owner, superuser or BYPASSRLS
#     role filtered where Postgres lets it through, or an owner not filtered under FORCE
#   * permissive policies ANDed instead of ORed, a restrictive one ORed or ignored, a policy for one role applied to all
#   * a policy's USING not applied to the rows an UPDATE or DELETE reaches, or its WITH CHECK not to the new row,
#     with another error or none, or the restrictive policy not named in it
#   * a policy's sublink or current_setting() reading wrong, a user's alias or join breaking its column references
#   * ON CONFLICT DO UPDATE changing a row the UPDATE policies hide, or with another error than Postgres'
#   * row_security = off reading filtered rows instead of refusing; COPY FROM taken, COPY TO showing hidden rows
#   * a policy reading its own table without end instead of 42P17
#   * a view not read as its owner, SET ROLE judged as the role signed in (a plan cached for another role)
#   * a renamed column breaking the policy, a dropped one taking it silently; pg_policies, pg_class unlike Postgres'
#   * policies or the table's row security lost by a restart (row format 12)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

echo "=== Integration: row level security, against Postgres 18 ==="
[ -n "$(psql_bin)" ] || { echo "  SKIP: no psql"; exit 0; }
[ -n "$(pg_bin)" ] || { echo "  SKIP: no Postgres server to compare with"; exit 0; }
PSQL=$(psql_bin)

daemon_isolate sqldb_rls
T="$SOCKETLEY_TMPD"
PS=$((SL_PORT_BASE + 2068)); PGP=$((SL_PORT_BASE + 2069))
PASS=0; FAIL=0; TOTAL=0
ok()   { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad()  { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
trap 'pg_stop; daemon_stop' EXIT

pg_start "$PGP" || { echo "  SKIP: Postgres did not start"; exit 0; }
for u in postgres alice bob; do sql_users "$T/users" $u $u $([ $u = postgres ] && echo --admin) || { echo "  FATAL: users"; exit 2; }; done
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$PS" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 \
    || { echo "  FATAL: create sql: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sql_ready "$PS" || { echo "  FATAL: sql does not answer"; exit 2; }
pg_sql "CREATE ROLE alice LOGIN PASSWORD 'alice'; CREATE ROLE bob LOGIN PASSWORD 'bob'" >/dev/null

# A script as `user` on one side (sl or pg), every statement run past errors: its rows and its errors, one line each.
run() {
    local side=$1 user=$2 sql=$3 port host
    if [ "$side" = sl ]; then host=127.0.0.1; port=$PS; else host=$PG_SOCK; port=$PGP; fi
    printf '%s\n' "$sql" | PGPASSWORD=$user PGCONNECT_TIMEOUT=5 timeout 30 "$PSQL" ${RUN_FLAGS:--XAtq} -v ON_ERROR_STOP=0 \
        "host=$host port=$port user=$user dbname=postgres sslmode=disable" 2>&1 | sed -E 's/^psql:<stdin>:[0-9]+: //'
}
# The same script on both, the answers compared.
both() {
    local label=$1 user=$2 sql=$3 a b
    a=$(run sl "$user" "$sql" | ${BOTH_SORT:-cat}); b=$(run pg "$user" "$sql" | ${BOTH_SORT:-cat})
    if [ "$a" = "$b" ]; then ok "$label"; else bad "$label" "socketley $(printf %q "$a") postgres $(printf %q "$b")"; fi
}
# Setup on both, as the superuser; a failure stops the test.
setup() {
    local a b
    a=$(run sl postgres "$1"); b=$(run pg postgres "$1")
    if [ -n "$a$b" ] && [ "$a" != "$b" ]; then echo "  FATAL: setup differs: sl $(printf %q "$a") pg $(printf %q "$b")"; exit 2; fi
}

setup "GRANT CREATE ON SCHEMA public TO PUBLIC;
CREATE TABLE docs (id int PRIMARY KEY, owner text, team text, body text);
INSERT INTO docs VALUES (1, 'alice', 'red', 'a1'), (2, 'alice', 'secret', 'a2'), (3, 'bob', 'red', 'b1'), (4, 'bob', 'blue', 'b2');
CREATE TABLE members (team text, who text);
INSERT INTO members VALUES ('red', 'alice'), ('blue', 'alice');
GRANT SELECT, INSERT, UPDATE, DELETE ON docs TO PUBLIC;
GRANT SELECT ON members TO PUBLIC;
ALTER TABLE docs ENABLE ROW LEVEL SECURITY"

# ─── no policy: nothing for anyone but the owner ────────────────────────────
both "row security without a policy shows no row" alice "SELECT id FROM docs ORDER BY id"
both "the owner and superuser see every row" postgres "SELECT count(*) FROM docs"
both "pg_class says so" postgres "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'docs'"

# ─── a permissive policy for all commands ───────────────────────────────────
setup "CREATE POLICY own ON docs USING (owner = current_user)"
both "a policy shows a role its rows" alice "SELECT id FROM docs ORDER BY id"
both "and another role its own, the same query text" bob "SELECT id FROM docs ORDER BY id"
both "an insert past USING, which checks it, is refused" alice "INSERT INTO docs VALUES (5, 'bob', 'red', 'x')"
both "an insert it takes" alice "INSERT INTO docs VALUES (5, 'alice', 'red', 'x') RETURNING id"
both "an update reaches only the rows it may change" alice "UPDATE docs SET body = 'z' WHERE id IN (1, 3) RETURNING id, body"
both "an update that moves a row out of reach is refused" alice "UPDATE docs SET owner = 'bob' WHERE id = 1"
both "a delete reaches only its rows" alice "DELETE FROM docs WHERE id IN (4, 5) RETURNING id"

# ─── restrictive, per role, a sublink ───────────────────────────────────────
setup "CREATE POLICY no_secret ON docs AS RESTRICTIVE USING (team <> 'secret')"
both "a restrictive policy narrows the permissive one" alice "SELECT id FROM docs ORDER BY id"
both "a new row past it names it" alice "INSERT INTO docs VALUES (6, 'alice', 'secret', 's')"
setup "CREATE ROLE auditors; GRANT auditors TO bob; CREATE POLICY audit ON docs FOR SELECT TO auditors USING (true)"
both "a policy for a role its member uses" bob "SELECT id FROM docs ORDER BY id"
both "and a role not in it does not" alice "SELECT id FROM docs ORDER BY id"
setup "CREATE POLICY team_read ON docs FOR SELECT USING (team IN (SELECT team FROM members WHERE who = current_user))"
both "a policy's sublink" alice "SELECT id FROM docs ORDER BY id"
both "under an alias and a join" alice "SELECT d.id, m.who FROM docs AS d LEFT JOIN members m ON m.team = d.team ORDER BY 1, 2"
both "a table's policies in a sublink of the query" alice "SELECT count(*) FROM members WHERE team IN (SELECT team FROM docs)"
both "an update needs its own policy, not SELECT's" alice "UPDATE docs SET body = 'y' WHERE id = 3 RETURNING id"
both "FOR UPDATE takes the UPDATE policies too" alice "SELECT id FROM docs ORDER BY id FOR UPDATE"

# ─── a setting in a policy ──────────────────────────────────────────────────
setup "CREATE TABLE t2 (id int, tenant text);
INSERT INTO t2 VALUES (1, 'x'), (2, 'y'), (3, 'x');
ALTER TABLE t2 ENABLE ROW LEVEL SECURITY;
CREATE POLICY ten ON t2 USING (tenant = current_setting('app.tenant', true));
GRANT ALL ON t2 TO PUBLIC"
both "current_setting in a policy" alice "SET app.tenant = 'x'; SELECT id FROM t2 ORDER BY id; SET app.tenant = 'y'; SELECT id FROM t2 ORDER BY id"
both "unset, nothing" bob "SELECT count(*) FROM t2"

# ─── ON CONFLICT ────────────────────────────────────────────────────────────
both "ON CONFLICT DO UPDATE of a row the UPDATE policies hide is an error" alice \
    "INSERT INTO docs VALUES (3, 'alice', 'red', 'u') ON CONFLICT (id) DO UPDATE SET body = excluded.body"
both "and of its own row it updates" alice \
    "INSERT INTO docs VALUES (1, 'alice', 'red', 'v') ON CONFLICT (id) DO UPDATE SET body = excluded.body RETURNING body"
both "an update by it past the check" alice \
    "INSERT INTO docs VALUES (1, 'alice', 'red', 'w') ON CONFLICT (id) DO UPDATE SET owner = 'bob'"

# ─── row_security, BYPASSRLS, FORCE, COPY ───────────────────────────────────
both "row_security off refuses what a policy filters" alice "SET row_security = off; SELECT id FROM docs"
both "and the superuser reads on" postgres "SET row_security = off; SELECT count(*) FROM docs"
setup "CREATE ROLE bp LOGIN PASSWORD 'bp' BYPASSRLS; GRANT SELECT ON docs TO bp"
both "BYPASSRLS sees every row" bp "SELECT count(*) FROM docs"
both "an owner passes its own policies" alice "CREATE TABLE notes (id int, who text); INSERT INTO notes VALUES (1, 'alice'), (2, 'bob');
ALTER TABLE notes ENABLE ROW LEVEL SECURITY; CREATE POLICY mine ON notes USING (who = current_user); SELECT count(*) FROM notes"
both "but not under FORCE" alice "ALTER TABLE notes FORCE ROW LEVEL SECURITY; SELECT count(*) FROM notes; ALTER TABLE notes NO FORCE ROW LEVEL SECURITY; SELECT count(*) FROM notes"
BOTH_SORT=sort both "COPY TO shows the rows the policies do, in any order" alice "COPY docs TO STDOUT"
both "COPY FROM is refused under them" alice "COPY docs FROM STDIN"

# ─── views, SET ROLE ────────────────────────────────────────────────────────
setup "CREATE VIEW v AS SELECT id FROM docs; GRANT SELECT ON v TO alice"
both "a view reads as its owner" alice "SELECT count(*) FROM v"
both "SET ROLE is judged as that role" postgres "SET ROLE alice; SELECT id FROM docs ORDER BY id; RESET ROLE; SELECT count(*) FROM docs"

# ─── refusals, catalogs, recursion ──────────────────────────────────────────
both "USING on INSERT, WITH CHECK on SELECT, a name taken, no such policy" postgres \
    "CREATE POLICY p ON docs FOR INSERT USING (true); CREATE POLICY p ON docs FOR SELECT WITH CHECK (true);
CREATE POLICY own ON docs USING (true); DROP POLICY nope ON docs; DROP POLICY IF EXISTS nope ON docs"
both "only the owner makes a policy" bob "CREATE POLICY p ON docs USING (true)"
both "pg_policies" postgres "SELECT tablename, policyname, permissive, roles, cmd FROM pg_policies ORDER BY 1, 2"
both "pg_policy" postgres "SELECT polname, polcmd, polpermissive, polroles = '{0}' FROM pg_policy ORDER BY 1"
setup "ALTER TABLE members ENABLE ROW LEVEL SECURITY; CREATE POLICY rec ON members USING (EXISTS (SELECT 1 FROM docs))"
both "a policy that reads itself again is 42P17" alice "SELECT id FROM docs"
setup "DROP POLICY rec ON members; ALTER TABLE members DISABLE ROW LEVEL SECURITY"
both "and gone again" alice "SELECT id FROM docs ORDER BY id"

# ─── a renamed column, a dropped one, ALTER and DROP POLICY ─────────────────
setup "ALTER TABLE docs RENAME COLUMN owner TO owned_by"
both "a renamed column keeps its policy" alice "SELECT id FROM docs ORDER BY id"
both "a column a policy reads is not dropped without CASCADE" postgres "ALTER TABLE docs DROP COLUMN owned_by"
setup "ALTER POLICY own ON docs RENAME TO own2; ALTER POLICY team_read ON docs USING (team = 'blue')"
both "ALTER POLICY renames and changes it" alice "SELECT id FROM docs ORDER BY id"
setup "DROP POLICY own2 ON docs"
both "DROP POLICY" alice "SELECT id FROM docs ORDER BY id"
RUN_FLAGS=-Xq both "psql's \\d lists the policies" postgres '\d docs'

# ─── a restart keeps them ───────────────────────────────────────────────────
before=$(run sl alice "SELECT id FROM docs ORDER BY id; SELECT count(*) FROM pg_policies")
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1; sql_ready "$PS"
after=$(run sl alice "SELECT id FROM docs ORDER BY id; SELECT count(*) FROM pg_policies")
if [ -n "$before" ] && [ "$before" = "$after" ]; then ok "a restart keeps the policies"; else bad "a restart keeps the policies" "before $(printf %q "$before") after $(printf %q "$after")"; fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 45 ] || exit 1
