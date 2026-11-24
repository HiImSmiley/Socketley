#!/usr/bin/env bash
# Integration test: a dns runtime as the resolver of the whole daemon (daemon.resolver), and a resolver whose
# forwarder is gone.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   mailbox      with daemon.resolver = "rs" in the daemon's config.lua, a mail runtime finds MX, address and TLSA
#                records through rs's mailbox while resolv.conf names a server that is not there; rs logs its
#                questions as from the mailbox
#   DANE         the AD bit comes across the mailbox: a TLSA record of a zone the lab signed is believed (a certificate
#                it names taken over TLS, one it does not name refused with 4.7.5), and one of an unsigned zone is not
#   http()       a script's socketley.http() finds a name only rs knows through the same mailbox
#   forwarder    a forwarder that refuses at once and one that never answers: SERVFAIL with Extended DNS Error 22,
#                within the question's ten seconds, and the runtime answers the next question at once
#   checked      daemon.resolver naming no runtime, or a dns runtime that resolves nothing, is said at start, and
#                names are asked of resolv.conf until it is one; rs made after the daemon starts is still used
#
# The signed lab of lib_lab_dns.sh is the only DNS asked; nothing goes to the internet.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"
. "$HERE/lib_clock.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: the daemon's resolver ==="
for c in dig python3 openssl; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
for a in 127.0.0.4 127.0.0.97; do ip addr add "$a/32" dev lo 2>/dev/null; done

daemon_isolate resolver_daemon
T="$SOCKETLEY_TMPD"
SINK=2525 P=2526
RS="rs fwdgone fwdsilent t fetch"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# ── certificates, and the TLSA records that name them ───────────────────────
cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=test CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
leaf() {
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$1.key" -out "$1.csr" >/dev/null 2>&1
    printf 'subjectAltName=DNS:%s\n' "$2" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile "$1.ext" -out "$1.pem" \
        >/dev/null 2>&1
}
leaf mx mx.dane.example.lab
leaf wrong some.other.name
spki() { openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -c1-64; }
GOOD=$(spki mx.pem) OTHER=$(spki wrong.pem)
cd - >/dev/null || exit 2
tlsa() { printf '_%s._tcp.%s IN TYPE52 \\# 35 030101%s' "$SINK" "$1" "$2"; }
export LAB_EXAMPLE_EXTRA="dane IN MX 10 mx.dane
mx.dane IN A 127.0.0.4
$(tlsa mx.dane "$GOOD")
danebad IN MX 10 mx.danebad
mx.danebad IN A 127.0.0.4
$(tlsa mx.danebad "$OTHER")"
export LAB_OTHER_EXTRA="u IN MX 10 mx.u
mx.u IN A 127.0.0.4
$(tlsa mx.u "$OTHER")"

# ── the daemon, told to resolve through rs, with resolv.conf naming nobody ──
printf 'daemon = { resolver = "rs" }\n' > "$T/daemon.lua"
printf 'nameserver 127.0.0.99\noptions timeout:1 attempts:1\n' > "$T/resolv.conf"
export SOCKETLEY_CONFIG="$T/daemon.lua" SOCKETLEY_RESOLV_CONF="$T/resolv.conf"
export SOCKETLEY_MAIL_MX_PORT="$SINK" SOCKETLEY_MAIL_LOCAL_EXCHANGERS=1 SOCKETLEY_MAIL_TLS_CA="$T/ca.pem"
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
lab_env
daemon_start "$BIN"
lab_up "$T" signed || { echo "  FATAL: the signed lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never bound"; exit 2; }
has "the lab is signed and rs validates it: AD" "$(dig +tries=1 +time=5 @127.0.0.1 +dnssec www.example.lab A)" " ad;"

mkdir -p "$T/sink"
FAKESINK_ADDR=127.0.0.4 python3 "$HERE/lib_smtp_sink.py" "$SINK" "$T/sink" --tls "$T/mx.pem" "$T/mx.key" >/dev/null 2>&1 &
PIDS+=($!)
ready_tcp 127.0.0.4 "$SINK" || bad "the exchanger listens" "-"
"$BIN" create mail t -p "$P" --mail-domain example.test -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the mail runtime listens" "$(tail -3 "$SOCKETLEY_DLOG")"

send_to() { "$BIN" send t --from a@example.test --to "$1" --subject "to $1" --text "for $1" </dev/null 2>&1 | sed -n 's/^queued //p'; }
at_sink() { for _ in $(seq 1 100); do
        f=$(grep -l -- "$1" "$T/sink"/*.eml 2>/dev/null | head -1); [ -n "$f" ] && { echo "$f"; return 0; }; sleep 0.1
    done; return 1; }
why_of() { for _ in $(seq 1 100); do
        w=$("$BIN" mail t show "$1" 2>/dev/null | sed -n 's/^rcpt: [^\t]*\twaiting\t//p'); [ -n "$w" ] && { echo "$w"; return 0; }
        sleep 0.1; done; echo none; }

# ── DANE through the mailbox ────────────────────────────────────────────────
send_to u@dane.example.lab >/dev/null
f=$(at_sink "for u@dane.example.lab")
if [ -n "$f" ] && grep -q '^tls 1' "$f"; then ok "a TLSA record of a signed zone, found through the mailbox, takes its certificate"; else
    bad "a TLSA record of a signed zone, found through the mailbox, takes its certificate" "$(tail -3 "$SOCKETLEY_DLOG")"; fi
id=$(send_to u@danebad.example.lab)
has "one naming another certificate refuses it: 4.7.5" "$(why_of "$id")" "4.7.5"
at_sink "for u@danebad.example.lab" >/dev/null && bad "and nothing is sent" "sent" || ok "and nothing is sent"
send_to u@u.other.lab >/dev/null
if at_sink "for u@u.other.lab" >/dev/null; then ok "a TLSA record of an unsigned zone is not believed: no AD, no DANE"; else
    bad "a TLSA record of an unsigned zone is not believed: no AD, no DANE" "$(tail -3 "$SOCKETLEY_DLOG")"; fi
sleep 1.5
logf=$(find "$HOME" -path '*rs.resolver/queries-0/*' -name '*.log' | head -1)
expect "rs's log has the TLSA question, asked through the mailbox" \
    "$(grep -a -c "client=runtime:t proto=unix q=_$SINK._tcp.mx.dane.example.lab. t=52" "$logf" 2>/dev/null)" 1

# ── socketley.http() through the mailbox ────────────────────────────────────
HP=2527
python3 -c '
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "7"); self.end_headers(); self.wfile.write(b"MAILBOX")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.4", int(sys.argv[1])), H).serve_forever()' "$HP" >/dev/null 2>&1 &
PIDS+=($!)
ready_tcp 127.0.0.4 "$HP" || bad "the origin listens" "-"
cat > "$T/fetch.lua" <<EOF
function on_start()
    local r = socketley.http({ url = "http://mx.dane.example.lab:$HP/", timeout_ms = 3000 })
    socketley.log("FETCH ok=" .. tostring(r.ok) .. " body=" .. tostring(r.body) .. " err=" .. tostring(r.error))
end
EOF
"$BIN" create server fetch -p 2528 --lua "$T/fetch.lua" -s >/dev/null 2>&1
for _ in $(seq 1 100); do grep -q "FETCH ok=" "$SOCKETLEY_DLOG" 2>/dev/null && break; sleep 0.1; done
has "socketley.http() finds a name through the mailbox, resolv.conf naming nobody" \
    "$(grep -oE 'FETCH ok=.*' "$SOCKETLEY_DLOG" 2>/dev/null | tail -1)" "ok=true body=MAILBOX"

# ── a forwarder that is gone ────────────────────────────────────────────────
python3 - >/dev/null 2>&1 <<'PY' &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.97", 53))
while True:
    s.recvfrom(4096)   # and never a word back
PY
PIDS+=($!)
"$BIN" create dns fwdgone -p 53 --bind 127.0.0.2 --recursion local --forward 127.0.0.98 -s >/dev/null 2>&1
"$BIN" create dns fwdsilent -p 53 --bind 127.0.0.3 --recursion local --forward 127.0.0.97 -s >/dev/null 2>&1
lab_wait 127.0.0.2 53 && lab_wait 127.0.0.3 53 || { echo "  FATAL: the forwarding runtimes never bound"; exit 2; }
for at in 127.0.0.2:refuses 127.0.0.3:"never answers"; do
    a=${at%%:*} how=${at#*:}
    t0=$(mono_ms)
    out=$(dig +tries=1 +time=15 @"$a" www.example.lab A 2>&1)
    took=$(( $(mono_ms) - t0 ))
    has "a forwarder that $how: SERVFAIL" "$out" "status: SERVFAIL"
    has "with EDE 22 (no reachable authority)" "$out" "EDE: 22"
    if [ "$took" -le 11000 ]; then ok "within the question's ten seconds (${took} ms)"; else bad "within the question's ten seconds" "${took} ms"; fi
    t0=$(mono_ms)
    has "and the next question is answered at once" "$(dig +tries=1 +time=3 @"$a" localhost A 2>&1)" "127.0.0.1"
    took=$(( $(mono_ms) - t0 ))
    if [ "$took" -le 1000 ]; then ok "in ${took} ms"; else bad "the next question at once" "${took} ms"; fi
done

# ── daemon.resolver naming no resolver ──────────────────────────────────────
# A daemon of its own for each, the runtime it names made by its config.lua: checked once the runtimes are there.
daemon_stop
for c in "nope:no runtime of this daemon" "plain:a dns runtime without --recursion or --forward"; do
    name=${c%%:*} want=${c#*:}
    daemon_isolate resolver_daemon_check
    T2="$SOCKETLEY_TMPD"
    printf '$ORIGIN plain.lab.\n$TTL 300\n@ IN SOA ns hostmaster ( 1 1800 900 604800 60 )\n  IN NS ns\nns IN A 127.0.0.9\n' \
        > "$T2/other.zone"
    cat > "$T2/daemon.lua" <<EOF
daemon = { resolver = "$name" }
runtimes = {
    { type = "dns", name = "plain", port = 5399, bind = "127.0.0.9", zone = "$T2/other.zone", proxy = "none", start = true },
}
EOF
    export SOCKETLEY_CONFIG="$T2/daemon.lua"
    daemon_start "$BIN"
    said=""
    for _ in $(seq 1 50); do said=$(grep "daemon.resolver names '$name'" "$SOCKETLEY_DLOG"); [ -n "$said" ] && break; sleep 0.1; done
    has "daemon.resolver = \"$name\" is said at start: $want" "$said" "$want"
    has "and names go to resolv.conf until it is one" "$said" "asked of /etc/resolv.conf until it is one"
    "$BIN" remove plain >/dev/null 2>&1
    daemon_stop
done

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
