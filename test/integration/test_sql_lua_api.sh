#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: socketley.sql from the scripts of other runtimes (plan 8.13) -- a server's script and an mqtt
# broker's call query, exec, batch and notify on a sql runtime in front of a real Postgres, waiting where the callback
# may and with a callback where it may not; values mapped as the plan says (int8 a number within 2^53 and a string
# beyond, numeric a string, jsonb a table, NULL, timestamps ISO-8601); errors as nil, SQLSTATE and a sentence; a batch
# atomic; the row bound kept.  Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a query's rows, columns, count or command tag otherwise than Postgres's
#   * a value mapped otherwise: an int8 past 2^53 rounded, a numeric as a float, jsonb as text, NULL as a string
#   * an error not coming back as nil, its SQLSTATE and text (a refusal read as an empty result)
#   * a batch half applied when its second statement fails
#   * NOTIFY not reaching a LISTENing session of Postgres
#   * the callback form never called, or called before the answer
#   * a result past max_rows returned whole instead of refused
#   * an unknown runtime name answered with anything but an error
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_lua_api
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1958))
P=$((SL_PORT_BASE + 1959))
PS=$((SL_PORT_BASE + 1960))
PM=$((SL_PORT_BASE + 1961))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: socketley.sql from other runtimes' scripts ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE TABLE players (id int8 PRIMARY KEY, name text, level int, score numeric, meta jsonb, seen timestamptz);
        INSERT INTO players VALUES (1, 'Merlin', 7, 12.50, '{\"class\":\"mage\",\"tags\":[1,2]}', '2026-01-02 03:04:05+00'),
                                   (9007199254740993, 'Big', 9, NULL, NULL, NULL), (3, 'Low', 1, 0.1, '{}', now());
        CREATE TABLE accounts (id int PRIMARY KEY, balance int CHECK (balance >= 0));
        INSERT INTO accounts VALUES (1, 100), (2, 0);
        CREATE TABLE many AS SELECT g AS n FROM generate_series(1, 20000) g;
        ALTER TABLE players OWNER TO app; ALTER TABLE accounts OWNER TO app; ALTER TABLE many OWNER TO app" app >/dev/null
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw

cat > "$T/api.lua" <<'LUA'
local function cat(t) local o = {} for _, v in ipairs(t) do o[#o + 1] = tostring(v) end return table.concat(o, " ") end
function answer(cmd, reply)
    local opt = { db = "app", user = "app" }
    if cmd == "query" then
        local r, code, msg = socketley.sql.query("pg", "SELECT id, name FROM players WHERE level > $1 ORDER BY id", { 5 }, opt)
        if not r then return reply("err " .. tostring(code) .. " " .. tostring(msg)) end
        local names = {}
        for _, row in ipairs(r.rows) do names[#names + 1] = row.id .. ":" .. row.name end
        reply(cat({ r.count, r.command, r.columns[1].name, r.columns[1].type, table.concat(names, ",") }))
    elseif cmd == "types" then
        local r = socketley.sql.query("pg", "SELECT id, score, meta, seen FROM players ORDER BY id", {}, opt)
        local a, big = r.rows[1], r.rows[3]
        reply(cat({ type(a.id), type(a.score), a.score, type(a.meta), a.meta.class, a.meta.tags[2], a.seen:sub(1, 19),
                    type(big.id), big.id, tostring(big.score == nil or big.score == socketley.null) }))
    elseif cmd == "exec" then
        local r, code = socketley.sql.exec("pg", "UPDATE players SET level = level + 1 WHERE id = $1", { 3 }, opt)
        reply(r and ("count " .. r.count) or ("err " .. tostring(code)))
    elseif cmd == "batch_ok" then
        local r, code = socketley.sql.batch("pg", {
            { "UPDATE accounts SET balance = balance - $1 WHERE id = $2", { 10, 1 } },
            { "UPDATE accounts SET balance = balance + $1 WHERE id = $2", { 10, 2 } } }, opt)
        reply(r and "batch ok" or ("err " .. tostring(code)))
    elseif cmd == "batch_bad" then
        local r, code = socketley.sql.batch("pg", {
            { "UPDATE accounts SET balance = balance + $1 WHERE id = $2", { 500, 1 } },
            { "UPDATE accounts SET balance = balance - $1 WHERE id = $2", { 500, 2 } } }, opt)
        reply(r and "batch applied" or ("err " .. tostring(code)))
    elseif cmd == "error" then
        local r, code, msg = socketley.sql.query("pg", "SELECT * FROM no_such_table", {}, opt)
        reply(cat({ tostring(r), tostring(code), tostring(msg ~= nil and #msg > 0) }))
    elseif cmd == "notify" then
        local r, code = socketley.sql.notify("pg", "jobs", "42", opt)
        reply(r and "notified" or ("err " .. tostring(code)))
    elseif cmd == "bound" then
        local r, code = socketley.sql.query("pg", "SELECT n FROM many", {}, { db = "app", user = "app", max_rows = 1000 })
        reply(r and ("rows " .. #r.rows) or ("err " .. tostring(code)))
    elseif cmd == "norun" then
        local r, code = socketley.sql.query("nosuch", "SELECT 1", {}, opt)
        reply(cat({ tostring(r), tostring(code ~= nil) }))
    end
end
LUA
cat "$T/api.lua" > "$T/server.lua"
cat >> "$T/server.lua" <<'LUA'
function on_client_message(id, msg)
    local cmd = msg:match("%S+")
    if cmd == "cb" then
        socketley.sql.query("pg", "SELECT name FROM players WHERE id = $1", { 1 }, { db = "app", user = "app" },
            function(r, code) self.send(id, "cb " .. (r and r.rows[1].name or tostring(code))) end)
        return
    end
    answer(cmd, function(s) self.send(id, s) end)
end
LUA
cat "$T/api.lua" > "$T/mqtt.lua"
cat >> "$T/mqtt.lua" <<'LUA'
function on_publish(client, msg)
    if msg.topic == "ask" then
        answer(msg.payload, function(s) self.publish("answer", s) end)
        return false
    end
end
LUA

daemon_start "$BIN"
"$BIN" create sql pg -p "$P" --backend "127.0.0.1:$PGP" --pool transaction --users "$T/users" \
      --credentials "$T/creds" -s >/dev/null 2>&1
ok "$?" 0 "a sql runtime starts"
"$BIN" create server sv -p "$PS" --lua "$T/server.lua" -s >/dev/null 2>&1
ok "$?" 0 "a server whose script uses socketley.sql starts"
"$BIN" create mqtt mq -p "$PM" --anonymous --lua "$T/mqtt.lua" -s >/dev/null 2>&1
ok "$?" 0 "an mqtt broker whose script uses socketley.sql starts"
sql_ready "$P" || { echo "  FAIL: the pooler never answered"; exit 1; }
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$PS) 2>/dev/null && break; sleep 0.1; done

# a LISTENing session straight on Postgres, to see the NOTIFY arrive
python3 - "$PG_SOCK" "$PGP" > "$T/listen.out" 2>&1 <<'PY' &
import sys, psycopg
c = psycopg.connect(f"host={sys.argv[1]} port={sys.argv[2]} user=postgres password=postgres dbname=app", autocommit=True)
c.execute("LISTEN jobs")
print("listening", flush=True)
for n in c.notifies(timeout=20, stop_after=1):
    print("got", n.channel, n.payload, flush=True)
PY
LISTENER=$!
for _ in $(seq 1 50); do grep -q listening "$T/listen.out" && break; sleep 0.1; done

python3 - "$PS" <<'PY' > "$T/server.out" 2>&1
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 10); s.settimeout(10)
buf = b""
for m in ["query", "types", "exec", "batch_ok", "batch_bad", "error", "notify", "bound", "norun", "cb"]:
    s.sendall((m + "\n").encode())
    while b"\n" not in buf:
        d = s.recv(65536)
        if not d: break
        buf += d
    line, _, buf = buf.partition(b"\n")
    print(m, line.decode(), flush=True)
PY
wait "$LISTENER" 2>/dev/null
v() { sed -n "s/^$1 //p" "$T/server.out" | head -1; }
ok "$(v query)" "2 SELECT id int8 1:Merlin,9007199254740993:Big" "query: rows, count, command tag and column types"
ok "$(v types)" "number string 12.50 table mage 2 2026-01-02T03:04:05 string 9007199254740993 true" \
   "values: int8 a number, numeric a string, jsonb a table, ISO time, int8 past 2^53 a string, NULL"
ok "$(v exec)" "count 1" "exec answers the rows it changed"
ok "$(v batch_ok)" "batch ok" "a batch of two updates"
ok "$(v batch_bad)" "err 23514" "a batch whose second statement fails answers its SQLSTATE"
ok "$(pg_sql "SELECT string_agg(id || '=' || balance, ',' ORDER BY id) FROM accounts" app)" "1=90,2=10" \
   "and nothing of it is kept, while the good batch is"
ok "$(v error)" "nil 42P01 true" "an error is nil, its SQLSTATE and a sentence"
ok "$(v notify)" "notified" "notify answers"
ok "$(sed -n 's/^got //p' "$T/listen.out")" "jobs 42" "and a LISTENing session of Postgres gets it"
ok "$(v bound)" "err 54000" "a result past max_rows is refused, not returned whole"
ok "$(v norun)" "nil true" "an unknown runtime is an error"
ok "$(v cb)" "cb Merlin" "the callback form is called with the answer"

python3 - "$PM" <<'PY' > "$T/mqtt.out" 2>&1
import socket, struct, sys, time
port = int(sys.argv[1])
def pkt(t, body):
    n, out = len(body), b""
    while True:
        b = n & 0x7f; n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n: break
    return bytes([t]) + out + body
def s16(x): return struct.pack("!H", len(x)) + x
s = socket.create_connection(("127.0.0.1", port), 10); s.settimeout(10)
s.sendall(pkt(0x10, s16(b"MQTT") + b"\x04\x02\x00\x3c" + s16(b"tester")))
s.recv(4)
s.sendall(pkt(0x82, b"\x00\x01" + s16(b"answer") + b"\x00"))
s.recv(5)
s.sendall(pkt(0x30, s16(b"ask") + b"query"))
data, end = b"", time.time() + 10
while b"Merlin" not in data and time.time() < end:
    data += s.recv(4096)
print("mqtt", data[data.find(b"answer") + 6:].decode(errors="replace"))
PY
ok "$(sed -n 's/^mqtt //p' "$T/mqtt.out")" "2 SELECT id int8 1:Merlin,9007199254740993:Big" "an mqtt broker's script gets the same answer"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
