#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: a sql runtime from its first moment and while it runs -- a call sent right after `create -s` is
# answered once the databases are open, an account `sql passwd` adds to a running runtime signs in at once, a users
# file that no longer parses keeps the accounts before it, the runtime's deadline is worded as Postgres words
# statement_timeout, and a script's on_start reaches the runtime through socketley.sql with a callback.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a call before the databases opened refused with 57P03, or run on a statement planned before the catalog was read
#     (the worker crashed and the daemon said "no answer from the worker")
#   * --users read only at start: a new account refused until a restart
#   * a broken users file taking every account away
#   * --query-timeout's cancel reported as a client's cancel request
#   * socketley.sql from on_start refused, or its callback never called
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_live_accounts
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1961))
SP=$((SL_PORT_BASE + 1962))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: sql accounts and calls while it runs ==="
printf 'alice-pw\n' | "$BIN" sql passwd "$T/users" alice --admin >/dev/null 2>&1
chmod 600 "$T/users"
daemon_start "$BIN"

# The call goes out the moment `create -s` returns, before the databases are open.
"$BIN" create sql pg -p "$P" --users "$T/users" --query-timeout 1 -s >/dev/null 2>&1
ok "$("$BIN" pg query 'SELECT 41 + 1 AS a' 2>&1 | tr '\n' '|')" "a|42|SELECT 1|" "a call right after create -s is answered"
sql_ready "$P" || { echo "  FAIL: the runtime never answered"; exit 1; }

q() { PGPASSWORD=$2 timeout 20 "$(pg_tool psql)" -XAtq "host=127.0.0.1 port=$P user=$1 dbname=postgres sslmode=disable" \
        -c "$3" 2>&1; }
ok "$(q alice alice-pw 'SELECT current_user')" "alice" "an account of the file at start signs in"

# Added while it runs: no restart, no wait for the next look at the file.
printf 'bob-pw\n' | "$BIN" sql passwd "$T/users" bob >/dev/null 2>&1
ok "$(q bob bob-pw 'SELECT current_user')" "bob" "an account added while it runs signs in at once"
ok "$("$BIN" pg query 'SELECT current_user' --user bob 2>&1 | sed -n 2p)" "bob" "and a call names it"
printf 'carol-pw\n' | "$BIN" sql passwd "$T/users" carol >/dev/null 2>&1
"$BIN" sql passwd "$T/users" bob --delete </dev/null >/dev/null 2>&1
sleep 1.5
R=$(q bob bob-pw 'SELECT 1')
ok "$(grep -c 'password authentication failed' <<<"$R")" "1" "a deleted account is refused once the file is read again"

# A file that no longer parses: what it held before stays, said in the log.
cp "$T/users" "$T/users.good"
printf 'this is no account line\n' >> "$T/users"
sleep 1.5
ok "$(q carol carol-pw 'SELECT current_user')" "carol" "a users file that no longer parses keeps the accounts before it"
ok "$(grep -c -- '--users kept as they were' "$SOCKETLEY_DLOG")" "1" "and says so once in the log"
cp "$T/users.good" "$T/users"

# --query-timeout 1: the deadline is statement_timeout's wording, SQLSTATE 57014.
R=$(q alice alice-pw 'SELECT pg_sleep(3)')
ok "$(grep -c 'canceling statement due to statement timeout' <<<"$R")" "1" "the runtime's deadline is worded as statement_timeout"

# A script's on_start cannot wait: its calls take a callback.
cat > "$T/start.lua" <<'LUA'
function on_start()
    socketley.sql.batch("pg", {
        { "CREATE TABLE stock (sku text PRIMARY KEY, qty int NOT NULL CHECK (qty >= 0))", {} },
        { "INSERT INTO stock VALUES ('apple', 10)", {} },
    }, nil, function(_, state, why)
        socketley.sql.query("pg", "SELECT qty FROM stock WHERE sku = $1", { "apple" }, nil, function(r, s2, w2)
            socketley.log("callback " .. (r and tostring(r.rows[1].qty) or (state or s2) .. " " .. (why or w2)))
        end)
    end)
end
LUA
"$BIN" create server shop -p "$SP" --lua "$T/start.lua" -s >/dev/null 2>&1
for _ in $(seq 1 50); do grep -q '\[lua shop\] callback' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
ok "$(grep -o 'callback [^ ]*' "$SOCKETLEY_DLOG" | head -1)" "callback 10" "on_start's batch and query answer in their callbacks"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
