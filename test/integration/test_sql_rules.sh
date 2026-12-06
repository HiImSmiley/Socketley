#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: `--rules` of the sql runtime (sqldb_P61 9.3) -- refuse by regex, kind and table with 42501 and the
# rule's text before the engine sees the statement, the first matching rule winning, the file read again on change, a
# broken file leaving the old rules in force with `stats` saying why, and the built-in profile strict.  A statement no
# rule refuses reaches the engine and gets its answer.  Skipped without psql.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a refused statement reaching the engine (its answer instead of 42501) or refused with another SQLSTATE or text
#   * a refusal matching too much: the same table's SELECT, another table's DELETE, a statement of another kind
#   * a later rule winning over an earlier one that matches
#   * a changed file not read again, or a broken one replacing good rules with none
#   * profile strict letting a multi-statement query, COPY to a file, pg_read_file or DO through; or refusing them
#     on a runtime without the profile, where psql -f and schema scripts need them
#   * a rule judged at Parse missing, so a driver's prepared statement gets past what a simple query cannot
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_rules
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1967))
PS=$((SL_PORT_BASE + 1968))
PN=$((SL_PORT_BASE + 1969))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: sql --rules ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line"; exit 1; }
chmod 600 "$T/users"
cat > "$T/rules" <<'RULES'
regex     ^\s*DELETE\s+FROM\s+audit   refuse="audit is append-only"
table     notes                       log=all
kind      ddl                         refuse
table     secret                      refuse
kind      delete                      refuse="never reached for audit"
RULES
printf 'profile   strict\n' > "$T/strict"

daemon_start "$BIN"
mk() { "$BIN" create sql "$1" -p "$2" --users "$T/users" ${3:+--rules "$3"} -s >/dev/null 2>&1; }
mk pr "$P" "$T/rules"; ok "$?" 0 "a runtime with --rules starts"
mk ps "$PS" "$T/strict"; ok "$?" 0 "a runtime with profile strict starts"
mk pn "$PN" ""; ok "$?" 0 "a runtime without rules starts"
sql_ready "$P" && sql_ready "$PS" && sql_ready "$PN" || { echo "  FAIL: a runtime never answered"; exit 1; }
# public gives app USAGE alone, as since Postgres 15: its tables are a GRANT's, given as the runtime itself (at pr once
# kind ddl is gone, since its rules judge the runtime's own statements too).
for r in ps pn; do "$BIN" $r query "GRANT CREATE ON SCHEMA public TO app" >/dev/null 2>&1; done

# the error's SQLSTATE and message, one line
e() { PGPASSWORD=app-pw timeout 20 "$(pg_tool psql)" -XAtq -v VERBOSITY=verbose \
        "host=127.0.0.1 port=$1 user=app dbname=postgres sslmode=disable" -c "$2" 2>&1 | head -1; }
sqlstate() { sed -n 's/.*ERROR: *\([0-9A-Z]\{5\}\):.*/\1/p' <<<"$1"; }

R=$(e "$P" "DELETE FROM audit WHERE a = 1")
ok "$(sqlstate "$R")" "42501" "a DELETE FROM audit is refused with 42501"
case "$R" in *"audit is append-only"*) ok text text "with the rule's own text";; *) ok "$R" "audit is append-only" "the rule's text";; esac
ok "$(sqlstate "$(e "$P" "SELECT count(*) FROM audit")")" "42P01" "a SELECT of the same table reaches the engine, which has no such table"
ok "$(sqlstate "$(e "$P" "DELETE FROM notes WHERE a = 1")")" "42P01" "a DELETE of notes reaches the engine: its table rule matches first"
ok "$(sqlstate "$(e "$P" "CREATE TABLE made (a int)")")" "42501" "kind ddl: CREATE TABLE refused"
ok "$(sqlstate "$(e "$P" "SELECT * FROM secret")")" "42501" "table secret: a SELECT of it refused"
# a prepared statement is judged at Parse
R=$(python3 - "$P" <<'PY' 2>&1
import sys
try:
    import psycopg
except ImportError:
    print("skip"); sys.exit(0)
c = psycopg.connect(f"host=127.0.0.1 port={sys.argv[1]} user=app password=app-pw dbname=postgres sslmode=disable", autocommit=True)
try:
    c.execute("SELECT * FROM secret WHERE a = %s", (1,), prepare=True)
except psycopg.Error as e:
    print(e.sqlstate)
PY
)
[ "$R" = skip ] || ok "$R" "42501" "a prepared SELECT of secret is refused at Parse"

# read again on change; a broken file keeps the old rules
sed -i '/kind      ddl/d' "$T/rules"
for _ in $(seq 1 50); do
    "$BIN" pr query "GRANT CREATE ON SCHEMA public TO app" >/dev/null 2>&1
    [ "$(sqlstate "$(e "$P" "CREATE TABLE made (a int)")")" != 42501 ] && break; sleep 0.2
done
ok "$(e "$P" "SELECT count(*) FROM made")" "0" "the changed file is read again: CREATE TABLE now reaches the engine"
printf 'regex  (unclosed  refuse\nnonsense line here\n' >> "$T/rules"
sleep 2
ok "$(sqlstate "$(e "$P" "DELETE FROM audit WHERE a = 2")")" "42501" "a broken file leaves the old rules in force"
case "$("$BIN" stats pr 2>&1)" in *rules_error:*) ok said said "stats says why the file was not taken";;
     *) ok "$("$BIN" stats pr 2>&1 | grep -i rules | head -2 | tr '\n' ' ')" "a rules_error line" "stats says why";; esac

# profile strict, against the same statements without any rules
for st in "SELECT 1; SELECT 2" "COPY notes TO '/tmp/skl-strict-$$'" "SELECT pg_read_file('postgresql.conf')" \
          "DO \$\$ BEGIN NULL; END \$\$"; do
    R=$(e "$PS" "$st")
    ok "$(sqlstate "$R"):$(grep -c strict <<<"$R")" "42501:1" "profile strict refuses, naming the profile: $st"
done
ok "$(e "$PN" "SELECT 1; SELECT 2")" "1" "without the profile a multi-statement query reaches the engine"
ok "$(e "$PS" "SELECT 'plain'")" "plain" "and strict lets an ordinary statement through"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
