#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: the sql runtime's own script (plan 6.10, 8.13) in front of a real Postgres -- on_query refusing
# and setting a timeout from the statement's kind, tables and application, its decision cached per (fingerprint,
# user, database, application) and seen on every call with per_call; a hook that errors or never returns taking the
# --rules default and leaving the runtime serving; on_connect refusing an application; on_auth with the last word.
# The script counts its own calls and answers them through a refusal's text.  Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * q.kind, q.tables or q.app not what the statement is, so a rule in Lua matches the wrong statements
#   * a refusal from Lua reaching the server, or coming back without its text or with another SQLSTATE than 42501
#   * the decision not cached: ten statements of one shape calling the hook ten times; or cached across users or
#     applications, so one's decision reaches another
#   * per_call not honoured: a hook asking to see every call seeing one
#   * a hook that raises or loops taking the statement or the runtime with it
#   * on_connect's false not refusing the connection; on_auth's false not having the last word over a right password
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_lua_hooks
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1962))
P=$((SL_PORT_BASE + 1963))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql's own Lua hooks ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE ROLE banned LOGIN PASSWORD 'banned-pw'; CREATE ROLE other LOGIN PASSWORD 'other-pw'" >/dev/null
pg_sql "CREATE TABLE ledger (a int); INSERT INTO ledger SELECT generate_series(1, 10); ALTER TABLE ledger OWNER TO app;
        GRANT SELECT ON ledger TO other" app >/dev/null
for u in app:app-pw banned:banned-pw other:other-pw; do
    sql_users "$T/users" "${u%%:*}" "${u##*:}" || { echo "  FAIL: no users line"; exit 1; }
    sql_creds "$T/creds" "${u%%:*}" "${u##*:}"
done
chmod 600 "$T/users"
cat > "$T/hooks.lua" <<'LUA'
calls = 0
function on_query(q)
    calls = calls + 1
    if q.text:find("hook_calls", 1, true) then return { refuse = "calls=" .. calls, per_call = true } end
    if q.kind == "delete" and q.tables and q.tables[1] == "ledger" then return { refuse = "ledger is append-only" } end
    if q.app == "batch" and q.kind == "select" then return { timeout = "1s" } end
    if q.text:find("explode", 1, true) then error("boom") end
    if q.text:find("spin_forever", 1, true) then while true do end end
    return nil
end
function on_connect(c)
    if c.app == "blocked-app" then return false end
end
function on_auth(user, method, c)
    if user == "banned" then return false end
end
LUA

daemon_start "$BIN"
"$BIN" create sql pl -p "$P" --backend "127.0.0.1:$PGP" --pool transaction --users "$T/users" \
      --credentials "$T/creds" --lua "$T/hooks.lua" -s >/dev/null 2>&1
ok "$?" 0 "a runtime with a script starts"
sql_ready "$P" || { echo "  FAIL: the pooler never answered"; exit 1; }

e() { PGAPPNAME=${3:-tests} PGPASSWORD=${5:-app-pw} timeout 20 "$(pg_bin)/psql" -XAtq -v VERBOSITY=verbose \
        "host=127.0.0.1 port=$P user=${4:-app} dbname=app sslmode=disable" -c "$1" 2>&1 | head -${2:-1}; }
sqlstate() { sed -n 's/.*ERROR: *\([0-9A-Z]\{5\}\):.*/\1/p' <<<"$1"; }
calls() { e "SELECT 'hook_calls'" | sed -n 's/.*calls=\([0-9]*\).*/\1/p'; }

R=$(e "DELETE FROM ledger WHERE a = 1")
ok "$(sqlstate "$R")" "42501" "on_query refuses a DELETE of ledger by kind and table"
case "$R" in *"ledger is append-only"*) ok text text "with the script's text";; *) ok "$R" "ledger is append-only" "the text";; esac
ok "$(pg_sql "SELECT count(*) FROM ledger" app)" "10" "and it never reached Postgres"
ok "$(e "SELECT count(*) FROM ledger")" "10" "a SELECT of ledger is served"

c0=$(calls)
for i in $(seq 1 10); do e "SELECT a FROM ledger WHERE a = $i" >/dev/null; done
c1=$(calls)
ok "$((c1 - c0))" "2" "ten statements of one shape call the hook once (and the counting query once)"
e "SELECT a FROM ledger WHERE a = 3" 1 other-app >/dev/null
e "SELECT a FROM ledger WHERE a = 3" 1 tests other other-pw >/dev/null
c2=$(calls)
ok "$((c2 - c1))" "3" "the same shape from another application and another user calls it again, once each"
c3=$(calls)
ok "$((c3 - c2))" "1" "per_call: the counting query is seen on every call"

ok "$(sqlstate "$(e "SELECT pg_sleep(3)" 1 batch)")" "57014" "application batch: the script's timeout=1s cancels a 3 s sleep"
ok "$(e "SELECT 'not cut' FROM pg_sleep(1.2)" 1 tests)" "not cut" "and another application's 1.2 s sleep is not cut"

ok "$(e "SELECT 'explode' AS x" 1)" "explode" "a hook that raises takes the default (pass) and the statement is served"
R=$(e "SELECT 'spin_forever' AS y, 2 AS z" 1)
ok "$(e "SELECT 'still serving'")" "still serving" "a hook that never returns is cut by its deadline and the runtime serves on ($R)"

R=$(e "SELECT 1" 1 blocked-app)
case "$R" in 1) ok "let in" "refused" "on_connect's false refuses the application";; *) ok refused refused "on_connect's false refuses the application";; esac
R=$(e "SELECT 1" 1 tests banned banned-pw)
case "$R" in 1) ok "let in" "refused" "on_auth's false has the last word over a right password";; *) ok refused refused "on_auth's false has the last word over a right password";; esac

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
