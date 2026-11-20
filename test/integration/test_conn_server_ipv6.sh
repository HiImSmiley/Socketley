#!/usr/bin/env bash
# Integration test: the runtimes on conn_server listen over IPv6 beside IPv4, and --bind is honoured.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
# conn_server::listen_tcp opened one AF_INET socket, so mcp, idp, db, web, metrics, stream and a tunnel edge were
# IPv4 only. Without --bind each now listens on every address of both families, IPv6 on a socket of its own
# (V6ONLY), or -- web, metrics and the tunnel's front, which only this machine reaches by default -- on 127.0.0.1 and
# ::1; with --bind on that address alone. Each is asked over [::1] and answers as over 127.0.0.1, and a stream client
# over IPv6 is named the broker at the address it reached.
# suite: isolated
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
# The same HTTP status over [::1] as over 127.0.0.1, and one at all: 000 is no answer either way.
same() { if [ "$2" = "$3" ] && [ "$2" != 000 ]; then ok "$1 ($2)"; else bad "$1" "[::1] '$2', 127.0.0.1 '$3'"; fi; }

echo "=== Integration: conn_server over IPv6 ==="
python3 -c 'import socket; s=socket.socket(socket.AF_INET6); s.bind(("::1", 0))' 2>/dev/null || {
    echo "  SKIP: no IPv6 loopback here"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
daemon_isolate connserver_ipv6
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 700))
RS="tools auth shop site m kb edge bound"
cleanup() {
    for r in $RS; do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS; do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
printf 'backend dbbackendsecret0123456789\n' > "$T/keys"; chmod 600 "$T/keys"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
mkdir -p "$T/site" && echo hello > "$T/site/index.html"

"$BIN" create mcp tools -p $((P + 1)) --anonymous -s >/dev/null 2>&1
"$BIN" create idp auth -p $((P + 2)) --clients "$T/clients" --issuer "http://127.0.0.1:$((P + 2))" -s >/dev/null 2>&1
"$BIN" create db shop -p $((P + 3)) --keys "$T/keys" -s >/dev/null 2>&1
"$BIN" create web site -p $((P + 4)) --root "$T/site" -s >/dev/null 2>&1
"$BIN" create metrics m -p $((P + 5)) --every 1s -s >/dev/null 2>&1
"$BIN" create stream kb -p $((P + 6)) --anonymous --dir "$T/kb" -s >/dev/null 2>&1
"$BIN" create tunnel edge --mode edge -p $((P + 7)) -s >/dev/null 2>&1
"$BIN" create db bound -p $((P + 8)) --keys "$T/keys" --bind 127.0.0.1 -s >/dev/null 2>&1
sleep 1.5

listens() { ss -ltn 2>/dev/null | awk '{print $4}' | grep -cxF "$1"; }
for n in "mcp 1" "idp 2" "db 3" "stream 6"; do
    set -- $n
    expect "$1 without --bind: IPv4 every address" "$(listens "0.0.0.0:$((P + $2))")" 1
    expect "$1 without --bind: IPv6 every address beside it" "$(listens "[::]:$((P + $2))")" 1
done
for n in "web 4" "metrics 5" "tunnel 7"; do
    set -- $n
    expect "$1 without --bind: 127.0.0.1" "$(listens "127.0.0.1:$((P + $2))")" 1
    expect "$1 without --bind: and ::1, not every IPv6 address" "$(listens "[::1]:$((P + $2))") $(listens "[::]:$((P + $2))")" "1 0"
done
expect "db --bind 127.0.0.1: that address alone" "$(listens "127.0.0.1:$((P + 8))") $(listens "[::]:$((P + 8))")" "1 0"

code() { curl -s -o /dev/null -m 5 -w '%{http_code}' "$@"; }
expect "web answers over [::1]" "$(curl -s -m 5 "http://[::1]:$((P + 4))/index.html")" "hello"
same "metrics answers over [::1]" "$(code "http://[::1]:$((P + 5))/-/healthy")" "$(code "http://127.0.0.1:$((P + 5))/-/healthy")"
same "idp answers over [::1] as over 127.0.0.1" "$(code "http://[::1]:$((P + 2))/.well-known/openid-configuration")" \
    "$(code "http://127.0.0.1:$((P + 2))/.well-known/openid-configuration")"
same "db answers over [::1] as over 127.0.0.1" "$(code "http://[::1]:$((P + 3))/")" "$(code "http://127.0.0.1:$((P + 3))/")"
same "mcp answers over [::1] as over 127.0.0.1" "$(code -X POST "http://[::1]:$((P + 1))/mcp")" \
    "$(code -X POST "http://127.0.0.1:$((P + 1))/mcp")"
# A Kafka ApiVersions request over IPv6: its answer's correlation id.
expect "stream answers a Kafka request over [::1]" "$(python3 - $((P + 6)) <<'PY'
import socket, struct, sys
s = socket.create_connection(("::1", int(sys.argv[1])), 5)
body = struct.pack("!hhih", 18, 0, 4242, 2) + b"py"
s.sendall(struct.pack("!i", len(body)) + body)
d = s.recv(64)
print(struct.unpack("!i", d[4:8])[0] if len(d) >= 8 else "-")
PY
)" 4242
# A Metadata request over IPv6: the broker it names is the address the client reached, which it dials next.
expect "stream names [::1] as its broker to a client over it" "$(python3 - $((P + 6)) <<'PY'
import socket, struct, sys
s = socket.create_connection(("::1", int(sys.argv[1])), 5)
body = struct.pack("!hhih", 3, 0, 7, 2) + b"py" + struct.pack("!i", 0)
s.sendall(struct.pack("!i", len(body)) + body)
d = b""
while len(d) < 4 or len(d) < 4 + struct.unpack("!i", d[:4])[0]:
    c = s.recv(65536)
    if not c:
        break
    d += c
n = struct.unpack("!i", d[8:12])[0]
hl = struct.unpack("!h", d[16:18])[0] if n else 0
print(d[18:18 + hl].decode() if n else "-")
PY
)" "::1"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
