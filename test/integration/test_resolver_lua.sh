#!/usr/bin/env bash
# Integration test: a resolver's script (on_query, on_answer), and socketley.dns.resolve from another runtime's.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   on_query     a table it returns answers in the runtime's place: records it gives (A, TXT), a block (with EDE 15
#                naming on_query), a refusal, a drop; nil lets the question go on as without it; one that raises is
#                said in the log and the question answered as without it; q carries the name, type, client and proto
#   on_answer    sees what came back (rcode, records, where from) and may replace it
#   resolve      socketley.dns.resolve from a server's on_message waits for the answer while the server goes on (a
#                second client answered while the first waits 800 ms on a slow forwarder); with
#                a function it returns at once and the function is given the answer; at a script's top level it is
#                answered there and then; NXDOMAIN said as such; and what it asks goes through the resolver's script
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

echo "=== Integration: the resolver's scripts ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

ip addr add 127.0.0.50/32 dev lo 2>/dev/null
daemon_isolate resolver_lua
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

cat > "$T/rs.lua" <<'LUA'
local seen = "none"
function on_query(q)
    if q.name == "canary.example.lab" then return { answer = { { type = "A", data = "192.0.2.1", ttl = 5 } } } end
    if q.name == "words.script.lab" then return { answer = { { type = "TXT", data = "from the script" } } } end
    if q.name == "who.script.lab" then
        return { answer = { { type = "TXT", data = q.name .. " " .. q.type .. " " .. q.client .. " " .. q.proto } } }
    end
    if q.name == "seen.script.lab" then return { answer = { { type = "TXT", data = seen } } } end
    if q.name == "nope.script.lab" then return { block = true } end
    if q.name == "deny.script.lab" then return { refuse = true } end
    if q.name == "drop.script.lab" then return { drop = true } end
    if q.name == "boom.script.lab" then error("raised on purpose") end
    if q.name == "alias.script.lab" then return { rewrite = "www.example.lab" } end
    if q.name == "fwd.example.lab" and q.proto == "udp" then return { forward = "127.0.0.50:5353" } end
    if q.name == "badfwd.script.lab" then return { forward = "not an address" } end
    return nil
end
function on_answer(q, a)
    if q.name == "mail.example.lab" then
        seen = a.rcode .. " " .. a.source .. " " .. #a.records .. " " .. (a.records[1] and a.records[1].data or "-")
    end
    if q.name == "www.other.lab" then return { answer = { { type = "A", data = "192.0.2.99", ttl = 7 } } } end
end
LUA
# A forwarder that takes 800 ms over each answer, for a question that keeps socketley.dns.resolve waiting.
FAKEDNS_ADDR=127.0.0.50 python3 "$HERE/lib_fake_dns.py" 5353 800 normal x.slow.lab=198.18.7.7 fwd.example.lab=198.18.9.9 >/dev/null 2>&1 &
FAKE=$!
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --forward slow.lab=127.0.0.50:5353 --lua "$T/rs.lua" -s \
    >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
lab_resolv_conf || { echo "  SKIP: /etc/resolv.conf could not be bound in the namespace"; exit 0; }

q() { dig +tries=1 +time=6 @127.0.0.1 "$@" 2>&1; }

# ── on_query ────────────────────────────────────────────────────────────────
expect "on_query's answer: an address of its own" "$(q +short canary.example.lab A)" "192.0.2.1"
expect "with its TTL" "$(q canary.example.lab A +noall +answer | awk '{print $2}')" 5
expect "a TXT record of its own" "$(q +short words.script.lab TXT)" '"from the script"'
expect "q carries the name, type, client and proto" "$(q +short who.script.lab TXT)" '"who.script.lab TXT 127.0.0.1 udp"'
expect "and over TCP, proto tcp" "$(q +tcp +short who.script.lab TXT)" '"who.script.lab TXT 127.0.0.1 tcp"'
out=$(q nope.script.lab A)
has "a block: answered 0.0.0.0" "$out" "0.0.0.0"
has "with EDE 15 naming on_query" "$out" "blocked by on_query"
out=$(q deny.script.lab A)
has "a refusal: REFUSED" "$out" "status: REFUSED"
has "naming on_query" "$out" "refused by on_query"
has "a drop: no answer at all" "$(dig +tries=1 +time=2 @127.0.0.1 drop.script.lab A 2>&1)" "timed out"
expect "nil: the question goes on as without it" "$(q +short www.example.lab A)" "198.18.0.1"
has "a callback that raises: answered as without it" "$(q boom.script.lab A)" "status: NXDOMAIN"
has "and said in the log" "$(grep 'on_query' "$SOCKETLEY_DLOG")" "raised on purpose"

# ── on_query: rewrite and forward ───────────────────────────────────────────
out=$(q alias.script.lab A +noall +answer)
has "rewrite: answered as an alias of the name it gives" "$out" "CNAME	www.example.lab."
has "with that name's answer" "$out" "198.18.0.1"
expect "forward: asked of the forwarder it names" "$(q +short fwd.example.lab A)" "198.18.9.9"
has "and what it said kept from everyone else: over TCP the zone's own answer" "$(q +tcp fwd.example.lab A)" "status: NXDOMAIN"
has "a forward that is no address: as without it, said in the log" "$(q badfwd.script.lab A; grep "on_query's forward" "$SOCKETLEY_DLOG")" \
    "not an address"

# ── on_answer ───────────────────────────────────────────────────────────────
q +short mail.example.lab A >/dev/null
expect "on_answer sees the rcode, the source, the records" "$(q +short seen.script.lab TXT)" '"NOERROR upstream 1 198.18.0.25"'
q +short mail.example.lab A >/dev/null
expect "the second time from the cache" "$(q +short seen.script.lab TXT)" '"NOERROR cache 1 198.18.0.25"'
expect "and may replace the answer" "$(q +short www.other.lab A)" "192.0.2.99"

# ── socketley.dns.resolve from another runtime ──────────────────────────────
cat > "$T/asker.lua" <<'LUA'
local r, rc = socketley.dns.resolve("www.example.lab", "AAAA")
TOP = rc .. " " .. (r[1] and r[1].data or "-")
function on_message(msg)
    msg = msg:gsub("%s+$", "")
    if msg == "top" then self.broadcast("top " .. TOP .. "\n") return end
    local kind, name = msg:match("^(%a+) (.+)$")
    if kind == "wait" then
        local recs, code = socketley.dns.resolve(name, "A")
        self.broadcast("wait " .. code .. " " .. (recs[1] and recs[1].data or "-") .. "\n")
    elseif kind == "block" or kind == "unblock" then
        local ok, why = socketley.dns.block("rs", name, kind == "unblock" and { remove = true } or nil)
        self.broadcast(kind .. " " .. tostring(ok) .. " " .. tostring(why) .. "\n")
    elseif kind == "allow" then
        local ok, why = socketley.dns.allow("rs", name, { group = "nobody" })
        self.broadcast("allow " .. tostring(ok) .. " " .. tostring(why) .. "\n")
    elseif kind == "rec" then
        local ok, why = socketley.dns.record("rs", name, "A", "192.0.2.55", { ttl = 30 })
        self.broadcast("rec " .. tostring(ok) .. " " .. tostring(why) .. "\n")
    elseif kind == "flush" then
        socketley.dns.flush("rs", name, function(ok) self.broadcast("flush " .. tostring(ok) .. "\n") end)
        self.broadcast("asked\n")
    elseif kind == "dev" then
        local d, why = socketley.dns.device("rs", name)
        self.broadcast("dev " .. (d and (#d.id .. " " .. d.dot) or ("nil " .. tostring(why))) .. "\n")
    elseif kind == "dtop" then
        local t = socketley.dns.top("rs", { count = 2 })
        self.broadcast("dtop " .. #t .. " " .. (t[1] and (t[1].name .. " " .. t[1].count) or "-") .. "\n")
    elseif kind == "other" then
        local ok, why = socketley.dns.block(name, "x.lab")
        self.broadcast("other " .. tostring(ok) .. " " .. tostring(why) .. "\n")
    elseif kind == "mx" then
        socketley.dns.resolve(name, "MX", function(recs, code)
            self.broadcast("mx " .. code .. " " .. (recs[1] and recs[1].data or "-") .. "\n")
        end)
        self.broadcast("asked\n")
    end
end
LUA
"$BIN" create server asker -p 7070 --mode inout --lua "$T/asker.lua" -s >/dev/null 2>&1
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/7070) 2>/dev/null && break; sleep 0.1; done
ask() { python3 - "$@" <<'PY'
import socket, sys, time
s = socket.create_connection(("127.0.0.1", 7070), 5); s.settimeout(8)
out = []
for m in sys.argv[1:]:
    s.sendall((m + "\n").encode())
buf, end = b"", time.time() + 8
want = len(sys.argv) - 1 + sum(1 for m in sys.argv[1:] if m.startswith("mx ") or m.startswith("flush "))
while buf.count(b"\n") < want and time.time() < end:
    try:
        d = s.recv(4096)
    except socket.timeout:
        break
    if not d:
        break
    buf += d
print(buf.decode().strip().replace("\n", " | "))
PY
}
expect "on_message waits for socketley.dns.resolve" "$(ask 'wait www.example.lab')" "wait NOERROR 198.18.0.1"
expect "a name that is not there: NXDOMAIN" "$(ask 'wait nope.example.lab')" "wait NXDOMAIN -"
expect "what it asks goes through the resolver's on_query" "$(ask 'wait canary.example.lab')" "wait NOERROR 192.0.2.1"
expect "with a function: returns at once, the function given the answer" "$(ask 'mx example.lab')" \
    "asked | mx NOERROR 10 mail.example.lab."
expect "at the script's top level: answered there and then" "$(ask top)" "top NOERROR 2001:db8::1"
# ── socketley.dns's verbs against the resolver, from the server's script ────
expect "block: true" "$(ask 'block host1.example.lab')" "block true nil"
expect "and the name blocked" "$(q +short host1.example.lab A)" "0.0.0.0"
expect "block with remove=true" "$(ask 'unblock host1.example.lab')" "unblock true nil"
expect "and answered again" "$(q +short host1.example.lab A)" "198.18.0.77"
has "a group there is not: nil and why" "$(ask 'allow host1.example.lab')" "allow nil no group is called 'nobody'"
expect "record: true" "$(ask 'rec own.home.arpa')" "rec true nil"
expect "and answered" "$(q +short own.home.arpa A)" "192.0.2.55"
q +short host2.example.lab A >/dev/null
expect "flush with a callback" "$(ask 'flush host2.example.lab')" "asked | flush true"
expect "device: its id and DoT name" "$(ask 'dev tablet' | awk '{print $1, $2}')" "dev 26"
has "top: the names asked most" "$(ask 'dtop x')" "dtop 2 "
has "a dns runtime that resolves nothing: nil and why" "$(ask 'other labex')" "other nil labex resolves for nobody"
has "one there is not" "$(ask 'other nosuch')" "other nil "

# One client's on_message waits 800 ms on a slow name; another's is answered meanwhile, the server not held by it.
out=$(python3 - <<'PY'
import socket, time
a = socket.create_connection(("127.0.0.1", 7070), 5); b = socket.create_connection(("127.0.0.1", 7070), 5)
a.settimeout(5); b.settimeout(5)
t0 = time.time()
a.sendall(b"wait x.slow.lab\n")
time.sleep(0.1)
b.sendall(b"top\n")
def line(s):
    buf = b""
    while b"\n" not in buf:
        buf += s.recv(4096)
    return buf.decode()
# A server in inout mode broadcasts, so each reply reaches both: the first line each reads is what came first.
first = line(b); tb = time.time() - t0
print(round(tb, 2), first.split()[0])
PY
)
read -r took first <<<"$out"
expect "a waiting resolve holds its own client only: another is answered first" "$first" "top"
if awk -v t="$took" 'BEGIN{exit !(t < 0.6)}'; then ok "within half a second ($took s), not after the 800 ms"; else
    bad "within half a second, not after the 800 ms" "$took s"; fi

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
