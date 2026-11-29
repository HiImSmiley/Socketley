#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: `--rules` of the sql runtime (plan 6.10, P1 actions) in front of a real Postgres -- refuse by
# regex, kind and table with 42501 and the rule's text, a timeout by user ending with 57014, the first matching rule
# winning, the file read again on change, a broken file leaving the old rules in force with `stats` saying why, and
# the built-in profile strict.  Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a refused statement reaching the server (its effect in Postgres) or refused with another SQLSTATE or text
#   * a refusal matching too much: the same table's SELECT, another table's DELETE, a statement of another kind
#   * a timeout rule not cancelling at the server (the sleep runs out), or applied to another user
#   * a later rule winning over an earlier one that matches
#   * a changed file not read again, or a broken one replacing good rules with none
#   * profile strict letting a multi-statement query, COPY to a file, pg_read_file or DO through; or refusing them
#     on a runtime without the profile, where psql -f and schema scripts need them
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_rules
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1966))
P=$((SL_PORT_BASE + 1967))
PS=$((SL_PORT_BASE + 1968))
PN=$((SL_PORT_BASE + 1969))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql --rules ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE ROLE slowpoke LOGIN PASSWORD 'slow-pw'; GRANT ALL ON SCHEMA public TO slowpoke" app >/dev/null
pg_sql "CREATE TABLE audit (a int); CREATE TABLE notes (a int); CREATE TABLE secret (a int);
        INSERT INTO audit VALUES (1), (2); INSERT INTO notes VALUES (1), (2);
        ALTER TABLE audit OWNER TO app; ALTER TABLE notes OWNER TO app; ALTER TABLE secret OWNER TO app" app >/dev/null
for u in app:app-pw slowpoke:slow-pw; do
    sql_users "$T/users" "${u%%:*}" "${u##*:}" || { echo "  FAIL: no users line"; exit 1; }
    sql_creds "$T/creds" "${u%%:*}" "${u##*:}"
done
chmod 600 "$T/users"
cat > "$T/rules" <<'RULES'
regex     ^\s*DELETE\s+FROM\s+audit   refuse="audit is append-only"
table     notes                       log=all
kind      ddl                         refuse
table     secret                      refuse
user      slowpoke                    timeout=1s
kind      delete                      refuse="never reached for audit"
RULES
printf 'profile   strict\n' > "$T/strict"

daemon_start "$BIN"
mk() { "$BIN" create sql "$1" -p "$2" --backend "127.0.0.1:$PGP" --pool transaction --users "$T/users" \
         --credentials "$T/creds" ${3:+--rules "$3"} -s >/dev/null 2>&1; }
mk pr "$P" "$T/rules"; ok "$?" 0 "a runtime with --rules starts"
mk ps "$PS" "$T/strict"; ok "$?" 0 "a runtime with profile strict starts"
mk pn "$PN" ""; ok "$?" 0 "a runtime without rules starts"
sql_ready "$P" && sql_ready "$PS" && sql_ready "$PN" || { echo "  FAIL: a pooler never answered"; exit 1; }

# state and the error's SQLSTATE and message, one line
e() { PGPASSWORD=${4:-app-pw} timeout 20 "$(pg_bin)/psql" -XAtq -v VERBOSITY=verbose \
        "host=127.0.0.1 port=$1 user=${3:-app} dbname=app sslmode=disable" -c "$2" 2>&1 | head -1; }
sqlstate() { sed -n 's/.*ERROR: *\([0-9A-Z]\{5\}\):.*/\1/p' <<<"$1"; }

R=$(e "$P" "DELETE FROM audit WHERE a = 1")
ok "$(sqlstate "$R")" "42501" "a DELETE FROM audit is refused with 42501"
case "$R" in *"audit is append-only"*) ok text text "with the rule's own text";; *) ok "$R" "audit is append-only" "the rule's text";; esac
ok "$(pg_sql "SELECT count(*) FROM audit" app)" "2" "and never reached Postgres"
ok "$(e "$P" "SELECT count(*) FROM audit")" "2" "a SELECT of the same table is served"
ok "$(e "$P" "DELETE FROM notes WHERE a = 1")" "" "a DELETE of notes is served: its table rule matches first, so the later kind-delete refusal does not"
ok "$(pg_sql "SELECT count(*) FROM notes" app)" "1" "and it reached Postgres"
ok "$(sqlstate "$(e "$P" "CREATE TABLE made (a int)")")" "42501" "kind ddl: CREATE TABLE refused"
ok "$(pg_sql "SELECT count(*) FROM pg_class WHERE relname = 'made'" app)" "0" "and not made"
ok "$(sqlstate "$(e "$P" "SELECT * FROM secret")")" "42501" "table secret: a SELECT of it refused"
t0=$(date +%s%N)
ok "$(sqlstate "$(e "$P" "SELECT pg_sleep(5)" slowpoke slow-pw)")" "57014" "user slowpoke: timeout=1s cancels a 5 s sleep with 57014"
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
ok "$([ "$ms" -lt 3000 ] && echo yes)" "yes" "within its bound ($ms ms)"
ok "$(e "$P" "SELECT 'slept' FROM pg_sleep(1.5)")" "slept" "and app's 1.5 s sleep is not cut"

# read again on change; a broken file keeps the old rules
sed -i '/kind      ddl/d' "$T/rules"
for _ in $(seq 1 50); do [ -z "$(sqlstate "$(e "$P" "CREATE TABLE made (a int)")")" ] && break; sleep 0.2; done
ok "$(pg_sql "SELECT count(*) FROM pg_class WHERE relname = 'made'" app)" "1" "the changed file is read again: CREATE TABLE now served"
printf 'regex  (unclosed  refuse\nnonsense line here\n' >> "$T/rules"
sleep 2
ok "$(sqlstate "$(e "$P" "DELETE FROM audit WHERE a = 2")")" "42501" "a broken file leaves the old rules in force"
case "$("$BIN" stats pr 2>&1)" in *rules*line*|*rules*:*2*|*rules*regex*) ok said said "stats says why the file was not taken";;
     *) ok "$("$BIN" stats pr 2>&1 | grep -i rules | head -2 | tr '\n' ' ')" "a line naming the rules file's error" "stats says why";; esac

# profile strict, against the same statements without any rules; Postgres itself refuses a file COPY and
# pg_read_file to app with 42501 too, so the pooler's refusal is told apart by naming the profile
for st in "SELECT 1; SELECT 2" "COPY notes TO '/tmp/skl-strict-$$'" "SELECT pg_read_file('postgresql.conf')" \
          "DO \$\$ BEGIN NULL; END \$\$"; do
    R=$(e "$PS" "$st")
    ok "$(sqlstate "$R"):$(grep -c strict <<<"$R")" "42501:1" "profile strict refuses, naming the profile: $st"
done
ok "$(e "$PN" "SELECT 1; SELECT 2" | tail -1)" "1" "without the profile a multi-statement query is served"
ok "$(e "$PS" "SELECT 'plain'")" "plain" "and strict serves an ordinary statement"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
