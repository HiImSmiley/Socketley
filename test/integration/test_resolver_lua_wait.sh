#!/usr/bin/env bash
# Integration test: a resolver's on_query that waits (socketley.dns.resolve inside it) while the runtime answers
# everyone else; socketley.dns.stats from another runtime's script; the stats and cache verbs.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   wait      on_query waiting on a slow forwarder's answer: another client's question is answered meanwhile, and the
#             waiting one gets the verdict made from what came back
#   raise     an on_query that raises after waiting: the question answered as without it
#   stats     socketley.dns.stats("rs") from a server's script: resolver_queries, summed over two shards; the stats verb
#   cache     `cache <name>`: what the cache holds of a name, its rcode and time left; NXDOMAIN; +do; nothing after a
#             flush
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: a waiting on_query, socketley.dns.stats, the stats and cache verbs ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

ip addr add 127.0.0.50/32 dev lo 2>/dev/null
daemon_isolate resolver_lua_wait
T="$SOCKETLEY_TMPD"
FAKE=""
cleanup() {
    [ -n "$FAKE" ] && kill "$FAKE" 2>/dev/null
    for r in rs asker $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs asker $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

cat > "$T/rs.lua" <<'LUA'
function on_query(q)
    if q.name == "gate.script.lab" then
        local recs = socketley.dns.resolve("x.slow.lab", "A")
        if recs[1] then return { answer = { { type = "A", data = recs[1].data, ttl = 5 } } } end
        return { block = true }
    end
    if q.name == "late.script.lab" then
        socketley.dns.resolve("x.slow.lab", "AAAA")
        error("raised after waiting")
    end
    return nil
end
LUA
# A forwarder that takes a second over each answer.
FAKEDNS_ADDR=127.0.0.50 python3 "$HERE/lib_fake_dns.py" 5353 1000 normal x.slow.lab=198.18.7.7 >/dev/null 2>&1 &
FAKE=$!
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --forward slow.lab=127.0.0.50:5353 --lua "$T/rs.lua" \
    --shards 2 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
# socketley.dns.resolve asks the system's resolver, here this one.
lab_resolv_conf || { echo "  SKIP: /etc/resolv.conf could not be bound in the namespace"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
sleep 1

# ── wait ────────────────────────────────────────────────────────────────────
start=$(date +%s%N)
dig +tries=1 +time=6 @127.0.0.1 gate.script.lab A +short > "$T/gate.out" 2>&1 &
GATE=$!
sleep 0.2
other=$(dig +tries=1 +time=6 @127.0.0.1 www.example.lab A +short 2>/dev/null)
other_ms=$(( ($(date +%s%N) - start) / 1000000 ))
wait "$GATE"
gate_ms=$(( ($(date +%s%N) - start) / 1000000 ))
expect "another client answered while on_query waits" "$other" "198.18.0.1"
if [ "$other_ms" -lt 900 ]; then ok "and before the wait was over ($other_ms ms)"; else bad "before the wait was over" "$other_ms ms"; fi
expect "the waiting question gets the verdict made from the answer" "$(cat "$T/gate.out")" "198.18.7.7"
if [ "$gate_ms" -ge 900 ]; then ok "after the forwarder's second ($gate_ms ms)"; else bad "after the forwarder's second" "$gate_ms ms"; fi

# ── raise ───────────────────────────────────────────────────────────────────
has "an on_query that raises after waiting: answered as without it" \
    "$(dig +tries=1 +time=6 @127.0.0.1 late.script.lab A 2>/dev/null)" "status: NXDOMAIN"
has "and said in the log" "$(grep 'on_query' "$SOCKETLEY_DLOG")" "raised after waiting"

# ── stats ───────────────────────────────────────────────────────────────────
cat > "$T/asker.lua" <<'LUA'
function on_message(msg)
    local s = socketley.dns.stats("rs")
    self.broadcast("stats " .. tostring(s and s.resolver_queries) .. "\n")
end
LUA
"$BIN" create server asker -p 7071 --mode inout --lua "$T/asker.lua" -s >/dev/null 2>&1
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/7071) 2>/dev/null && break; sleep 0.1; done
for i in 1 2 3 4 5 6; do dig +tries=1 +time=3 @127.0.0.1 "n$i.many.example.lab" A +short >/dev/null 2>&1; done
sleep 0.6
got=$(python3 - <<'PY'
import socket
s = socket.create_connection(("127.0.0.1", 7071), 5); s.settimeout(5)
s.sendall(b"x\n")
print(s.recv(4096).decode().strip())
PY
)
n=${got#stats }
if [ "${n:-0}" -ge 6 ] 2>/dev/null; then ok "socketley.dns.stats: resolver_queries over both shards ($n)"; else
    bad "socketley.dns.stats: resolver_queries over both shards" "$got"; fi
has "the stats verb answers with the resolver's figures" "$("$BIN" rs stats 2>/dev/null)" "resolver_queries:"

# ── cache ───────────────────────────────────────────────────────────────────
dig +tries=1 +time=3 @127.0.0.1 mail.example.lab A +short >/dev/null 2>&1
dig +tries=1 +time=3 @127.0.0.1 nope.example.lab A +short >/dev/null 2>&1
c=$("$BIN" rs cache mail.example.lab 2>&1)
has "cache: the name's A, its rcode and answers" "$c" "mail.example.lab.	A	NOERROR	1 answer(s)"
has "with its time left" "$c" "s left"
has "cache: an NXDOMAIN" "$("$BIN" rs cache nope.example.lab 2>&1)" "NXDOMAIN"
"$BIN" rs flush >/dev/null 2>&1
has "nothing after a flush" "$("$BIN" rs cache mail.example.lab 2>&1)" "nothing for mail.example.lab"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
