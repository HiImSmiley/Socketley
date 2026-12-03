#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: the sql runtime's own script (sqldb_P61 6.10) -- on_query refusing from the statement's kind,
# tables and application before the engine sees it, its decision cached per (fingerprint,
# user, database, application) and seen on every call with per_call; a hook that errors or never returns taking the
# --rules default and leaving the runtime serving; on_connect refusing an address; on_auth with the last word.
# The script counts its own calls and answers them through a refusal's text.  A statement the script lets through
# reaches the engine, which answers 0A000 until the storage lands.  Skipped without psql.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * q.kind, q.tables or q.app not what the statement is, so a rule in Lua matches the wrong statements
#   * a refusal from Lua reaching the engine, or coming back without its text or with another SQLSTATE than 42501
#   * the decision not cached: ten statements of one shape calling the hook ten times; or cached across users or
#     applications, so one's decision reaches another
#   * per_call not honoured: a hook asking to see every call seeing one
#   * a hook that raises taking the statement with it, or one that loops taking the runtime for good
#   * on_connect's false not refusing the connection; on_auth's false not having the last word over a right password
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_lua_hooks
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1963))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: sql's own Lua hooks ==="
for u in app:app-pw banned:banned-pw other:other-pw; do
    sql_users "$T/users" "${u%%:*}" "${u##*:}" || { echo "  FAIL: no users line"; exit 1; }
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
    if c.address:find("127.0.0.2", 1, true) then return false end
end
function on_auth(user, method, c)
    if user == "banned" then return false end
end
LUA

daemon_start "$BIN"
"$BIN" create sql pl -p "$P" --bind 0.0.0.0 --users "$T/users" --lua "$T/hooks.lua" -s >/dev/null 2>&1
ok "$?" 0 "a runtime with a script starts"
sql_ready "$P" || { echo "  FAIL: the runtime never answered"; exit 1; }

e() { PGAPPNAME=${3:-tests} PGPASSWORD=${5:-app-pw} timeout 20 "$(pg_bin)/psql" -XAtq -v VERBOSITY=verbose \
        "host=127.0.0.1 port=$P user=${4:-app} dbname=postgres sslmode=disable" -c "$1" 2>&1 | head -${2:-1}; }
sqlstate() { sed -n 's/.*ERROR: *\([0-9A-Z]\{5\}\):.*/\1/p' <<<"$1"; }
calls() { e "SELECT 'hook_calls'" | sed -n 's/.*calls=\([0-9]*\).*/\1/p'; }

R=$(e "DELETE FROM ledger WHERE a = 1")
ok "$(sqlstate "$R")" "42501" "on_query refuses a DELETE of ledger by kind and table"
case "$R" in *"ledger is append-only"*) ok text text "with the script's text";; *) ok "$R" "ledger is append-only" "the text";; esac
ok "$(sqlstate "$(e "SELECT count(*) FROM ledger")")" "0A000" "a SELECT of ledger reaches the engine"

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

ok "$(sqlstate "$(e "SELECT 'explode' AS x" 1)")" "0A000" "a hook that raises takes the default (pass) and the statement goes on"
# A hook past its deadline costs its worker, which the daemon replaces; the runtime serves on after it.
R=$(e "SELECT 'spin_forever' AS y, 2 AS z" 1)
sql_ready "$P"
for _ in $(seq 1 50); do [ "$(sqlstate "$(e "SELECT 'still serving'")")" = 0A000 ] && break; sleep 0.2; done
ok "$(sqlstate "$(e "SELECT 'still serving'")")" "0A000" "a hook that never returns costs its worker, and the runtime serves on ($R)"

# psql's connections to 127.0.0.2 leave from 127.0.0.1, so this client binds its source.
R=$(python3 - "$P" <<'PY' 2>&1
import socket, struct, sys
s = socket.socket(); s.settimeout(5); s.bind(("127.0.0.2", 0)); s.connect(("127.0.0.2", int(sys.argv[1])))
body = struct.pack("!I", 196608) + b"user\0app\0database\0app\0\0"
try:
    s.sendall(struct.pack("!I", len(body) + 4) + body)
    print("closed" if s.recv(1) == b"" else "answered")
except (ConnectionResetError, BrokenPipeError):
    print("closed")
except socket.timeout:
    print("no answer")
PY
)
ok "$R" "closed" "on_connect's false refuses the address before a byte is answered"
ok "$(sqlstate "$(e "SELECT 'from 127.0.0.1'")")" "0A000" "and lets another in"
R=$(e "SELECT 1" 1 tests banned banned-pw)
case "$R" in *"$SQL_NO_TABLES"*) ok "let in" "refused" "on_auth's false has the last word over a right password";;
             *"password authentication failed"*) ok refused refused "on_auth's false has the last word over a right password";;
             *) ok "$R" "password authentication failed" "on_auth's refusal";; esac

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
