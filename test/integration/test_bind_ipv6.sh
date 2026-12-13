#!/usr/bin/env bash
# Integration test: --bind and -p [address]:port take an IPv6 address on every runtime type that listens
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a runtime type whose --bind refuses ::1 (all but metrics did), or takes it and binds IPv4 or every address
#   * a request over [::1] with the runtime's own client (redis-cli, curl, psql, dig, kcat, MQTT, SMTP...) that gets
#     no answer, and one over 127.0.0.1 that still connects when only ::1 was asked for
#   * a UDP or QUIC port beside the TCP one (dns, a UDP server, the entrance's HTTP/3) left on another address
#   * :: not meaning every address as 0.0.0.0 does: kept as "unset" by a runtime that binds every address without it,
#     kept as given by one that binds loopback alone without it (metrics), which then answers on both families
#   * -p [addr]:port and --bind [addr] not taken, an unbracketed IPv6 address with a port not refused
#   * ::1 not counted as loopback where a runtime asks for one (metrics without --keys), a global IPv6 address counted
#   * the address lost by an edit, an import or a daemon restart
# suite: isolated
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_sql.sh"

PASS=0; FAIL=0; TOTAL=0
check() { TOTAL=$((TOTAL+1)); if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  PASS: $1"; else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }

echo "=== Integration: --bind takes an IPv6 address on every runtime type ==="
python3 -c 'import socket; s=socket.socket(socket.AF_INET6); s.bind(("::1", 0))' 2>/dev/null || {
    echo "  SKIP: no IPv6 loopback here"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
for tool in curl redis-cli dig kcat openssl; do command -v "$tool" >/dev/null 2>&1 || { echo "  SKIP: $tool is required"; exit 0; }; done
daemon_isolate bind_ipv6
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2530))
RS="b6_srv b6_udp b6_cache b6_web b6_proxy b6_ent b6_stg b6_dns b6_mqtt b6_mail b6_sql b6_search b6_idp b6_db b6_mcp b6_met
    b6_stream b6_tun b6_mesh b6_every b6_metany b6_bad b6_imp"
cleanup() {
    for r in $RS; do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS; do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"

# Every listener on the port, sorted, one string: "[::1]:P " when it is on ::1 alone.
tcp_on() { ss -Hltn "sport = :$1" 2>/dev/null | awk '{print $4}' | sort -u | tr '\n' ' '; }
udp_on() { ss -Hlun "sport = :$1" 2>/dev/null | awk '{print $4}' | sort -u | tr '\n' ' '; }
wait_tcp() { for _ in $(seq 1 100); do [ -n "$(tcp_on "$1")" ] && return 0; sleep 0.05; done; return 1; }
code() { curl -s -o /dev/null -m 5 -w '%{http_code}' "$@"; }
# Whether a TCP connection to address:port comes up at all.
connects() { python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 2)' "$1" "$2" \
                 >/dev/null 2>&1 && echo yes || echo no; }

printf 'admin bind6secretkey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
printf '[admin]\nAKIABINDIPV6ADDRESS1:bind-ipv6-secret-bind-ipv6-secret-bind6\nadmin = true\n' > "$T/creds"
mkdir -p "$T/site" && echo hello > "$T/site/index.html"
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
cat > "$T/z.zone" <<'EOF'
$ORIGIN example.com.
$TTL 3600
@   IN SOA ns1 hostmaster ( 1 1h 15m 1w 300 )
    IN NS  ns1
ns1 IN A   192.0.2.53
EOF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/key.pem" -out "$T/cert.pem" -days 2 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:::1" >/dev/null 2>&1

# One of each type, every one on ::1 alone, in the three ways of writing it.
"$BIN" create server b6_srv -p "[::1]:$((P + 1))" -s >/dev/null 2>&1
"$BIN" create server b6_udp -p "$((P + 2))" --bind ::1 --udp -s >/dev/null 2>&1
"$BIN" create cache b6_cache -p "$((P + 3))" --bind "[::1]" -s >/dev/null 2>&1
"$BIN" create web b6_web -p "$((P + 4))" --root "$T/site" -s >/dev/null 2>&1
"$BIN" create proxy b6_proxy -p "[::1]:$((P + 5))" --backend "127.0.0.1:$((P + 4))" --tls --cert "$T/cert.pem" \
    --key "$T/key.pem" -s >/dev/null 2>&1
# The entrance, a proxy without --backend, which offers HTTP/3 beside its TCP port.
"$BIN" create proxy b6_ent -p "[::1]:$((P + 19))" --tls --cert "$T/cert.pem" --key "$T/key.pem" -s >/dev/null 2>&1
"$BIN" create storage b6_stg -p "[::1]:$((P + 6))" --dir "$T/stg" --credentials "$T/creds" -s >/dev/null 2>&1
"$BIN" create dns b6_dns -p "$((P + 7))" --bind ::1 --zone "$T/z.zone" --proxy none -s >/dev/null 2>&1
"$BIN" create mqtt b6_mqtt -p "$((P + 8))" --bind ::1 --anonymous -s >/dev/null 2>&1
"$BIN" create mail b6_mail -p "$((P + 9))" --bind ::1 --mail-domain example.test -s >/dev/null 2>&1
"$BIN" create sql b6_sql -p "$((P + 10))" --bind ::1 --users "$T/users" --dir "$T/sql" --fsync never -s >/dev/null 2>&1
"$BIN" create search b6_search -p "$((P + 11))" --bind ::1 --keys "$T/keys" --dir "$T/search" -s >/dev/null 2>&1
"$BIN" create idp b6_idp -p "$((P + 12))" --bind ::1 --clients "$T/clients" --issuer "http://[::1]:$((P + 12))" \
    -s >/dev/null 2>&1
"$BIN" create db b6_db -p "$((P + 13))" --bind ::1 --keys "$T/keys" -s >/dev/null 2>&1
"$BIN" create mcp b6_mcp -p "$((P + 14))" --bind ::1 --anonymous -s >/dev/null 2>&1
"$BIN" create metrics b6_met -p "$((P + 15))" --bind ::1 --every 1s -s >/dev/null 2>&1
"$BIN" create stream b6_stream -p "$((P + 16))" --bind ::1 --anonymous --dir "$T/stream" -s >/dev/null 2>&1
"$BIN" create tunnel b6_tun --mode edge -p "$((P + 17))" --bind ::1 -s >/dev/null 2>&1
"$BIN" create mesh b6_mesh --mode control -p "$((P + 18))" --bind ::1 --stun 0 -s >/dev/null 2>&1
for i in 1 3 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19; do wait_tcp $((P + i)); done
for _ in $(seq 1 100); do [ -n "$(udp_on $((P + 2)))" ] && [ -n "$(udp_on $((P + 19)))" ] && break; sleep 0.05; done
# The web runtime is the proxy's backend, on its default loopback.
wait_tcp $((P + 4))

for n in "server 1" "cache 3" "proxy 5" "entrance 19" "storage 6" "dns 7" "mqtt 8" "mail 9" "sql 10" "search 11" "idp 12" "db 13" \
         "mcp 14" "metrics 15" "stream 16" "tunnel 17" "mesh 18"; do
    set -- $n
    check "$1: TCP on ::1 alone" "$(tcp_on $((P + $2)))" "[::1]:$((P + $2)) "
    check "$1: nothing over 127.0.0.1" "$(connects 127.0.0.1 $((P + $2)))" no
done
check "a UDP server: on ::1 alone" "$(udp_on $((P + 2)))" "[::1]:$((P + 2)) "
check "dns: UDP beside TCP on ::1 alone" "$(udp_on $((P + 7)))" "[::1]:$((P + 7)) "
check "the entrance: HTTP/3 beside TCP on ::1 alone" "$(udp_on $((P + 19)))" "[::1]:$((P + 19)) "

# A request each over ::1, with the runtime's own client.
# A server passes a line from one client to the others (--mode inout), over TCP and over UDP alike.
for n in "tcp 1" "udp 2"; do
    set -- $n
    check "server ($1) passes a message over ::1" "$(python3 - "$1" $((P + $2)) <<'PY'
import socket, sys, time
kind, port = sys.argv[1], int(sys.argv[2])
t = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
a, b = socket.socket(socket.AF_INET6, t), socket.socket(socket.AF_INET6, t)
for s in (a, b):
    s.settimeout(3)
    s.connect(("::1", port))
if kind == "udp":
    b.send(b"hello\n")          # a UDP peer is one once it has sent
time.sleep(0.3)
a.send(b"over six\n")
try:
    print(b.recv(100).decode().strip())
except Exception as e:
    print("-", e)
PY
)" "over six"
done
check "cache answers redis-cli over ::1" "$(redis-cli -h ::1 -p $((P + 3)) SET k v6 >/dev/null; redis-cli -h ::1 -p $((P + 3)) GET k)" v6
check "proxy answers curl over [::1] in TLS, from its backend" "$(curl -sk -m 5 "https://[::1]:$((P + 5))/b6_proxy/index.html")" hello
check "storage answers curl over [::1] (S3, unsigned refused)" "$(code "http://[::1]:$((P + 6))/")" 403
check "dns answers dig over ::1, UDP" "$(dig +short +time=2 +tries=1 @::1 -p $((P + 7)) ns1.example.com A)" 192.0.2.53
check "and TCP" "$(dig +short +tcp +time=2 +tries=1 @::1 -p $((P + 7)) ns1.example.com A)" 192.0.2.53
check "and nothing over 127.0.0.1" "$(dig +short +time=1 +tries=1 @127.0.0.1 -p $((P + 7)) ns1.example.com A 2>&1 | grep -c 192.0.2.53)" 0
# MQTT 3.1.1 CONNECT, and the CONNACK that accepts it.
check "mqtt answers a CONNECT over ::1" "$(python3 - $((P + 8)) <<'PY'
import socket, sys
s = socket.create_connection(("::1", int(sys.argv[1])), 3)
s.sendall(bytes([0x10, 14, 0, 4]) + b"MQTT" + bytes([4, 2, 0, 60, 0, 2]) + b"py")
print(s.recv(4).hex())
PY
)" 20020000
check "mail greets an SMTP client over ::1" "$(python3 - $((P + 9)) <<'PY'
import socket, sys
s = socket.create_connection(("::1", int(sys.argv[1])), 3)
print(s.recv(200).decode()[:3])
PY
)" 220
check "sql answers psql over ::1" "$(PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 20 "$(psql_bin)" -XAtq \
    "host=::1 port=$((P + 10)) user=app dbname=postgres sslmode=disable" -c 'select 40 + 2' 2>&1)" 42
check "search answers curl over [::1]" "$(code "http://[::1]:$((P + 11))/health")" 200
check "idp answers curl over [::1]" "$(curl -s -m 5 "http://[::1]:$((P + 12))/.well-known/openid-configuration" | grep -o '"issuer":"[^"]*"')" \
    "\"issuer\":\"http://[::1]:$((P + 12))\""
check "db answers curl over [::1]" "$(code -H "Authorization: Bearer bind6secretkey0123456789" "http://[::1]:$((P + 13))/")" 200
check "mcp answers curl over [::1]" "$(curl -s -m 5 -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":7,"method":"ping"}' "http://[::1]:$((P + 14))/mcp" | grep -o '"id":7')" '"id":7'
check "metrics answers curl over [::1], no --keys as ::1 is loopback" "$(code "http://[::1]:$((P + 15))/-/healthy")" 200
check "stream answers kcat over [::1]" "$(kcat -L -m 5 -b "[::1]:$((P + 16))" 2>&1 | grep -c '^ 1 brokers:')" 1
check "tunnel's front answers curl over [::1]" "$([ "$(code "http://[::1]:$((P + 17))/")" != 000 ] && echo yes)" yes
check "mesh coordination answers curl over [::1]" "$(code "http://[::1]:$((P + 18))/key")" 200

# Shown and kept as written in its own form, across an edit, an import and a daemon restart.
check "ls --json names the address" "$("$BIN" ls --json | grep -o '"name":"b6_cache"[^}]*"bind":"[^"]*"' | grep -o '"bind":"[^"]*"')" \
    '"bind":"::1"'
"$BIN" stop b6_cache >/dev/null 2>&1
"$BIN" edit b6_cache --bind 0:0:0:0:0:0:0:1 >/dev/null 2>&1
check "an edit takes it, in the short form" "$("$BIN" show b6_cache | grep -o '"bind": "[^"]*"')" '"bind": "::1"'
"$BIN" show b6_cache | sed 's/"bind": "::1"/"bind": "[::1]"/' > "$T/cache.json"
out=$("$BIN" import b6_cache < "$T/cache.json" 2>&1); rc=$?
check "an import takes it in brackets" "$rc:$("$BIN" show b6_cache | grep -o '"bind": "[^"]*"')" '0:"bind": "::1"'
sed -i 's/"bind": "\[::1\]"/"bind": "[::1]:6379"/' "$T/cache.json"
out=$("$BIN" import b6_cache < "$T/cache.json" 2>&1); rc=$?
check "and refuses what is no address, as the flag does" "$rc:$(grep -c 'invalid listen address' <<<"$out")" "1:1"
kill "$SOCKETLEY_DPID" 2>/dev/null
for _ in $(seq 1 50); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done
for _ in $(seq 1 50); do [ -z "$(tcp_on $((P + 1)))" ] && break; sleep 0.1; done
: > "$SOCKETLEY_DLOG"
daemon_start "$BIN"
"$BIN" start b6_cache >/dev/null 2>&1
wait_tcp $((P + 1)); wait_tcp $((P + 3))
check "a daemon restart binds ::1 again" "$(tcp_on $((P + 1)))$(tcp_on $((P + 3)))" "[::1]:$((P + 1)) [::1]:$((P + 3)) "
check "and answers there" "$(redis-cli -h ::1 -p $((P + 3)) PING)" PONG

# :: is every address, as 0.0.0.0 is: unset on a runtime that binds every address without it, as given on one that
# binds loopback alone without it, which then answers over both families.
"$BIN" create cache b6_every -p "$((P + 20))" --bind :: -s >/dev/null 2>&1
wait_tcp $((P + 20))
check ":: on a cache is every address, kept as unset" "$("$BIN" show b6_every | grep -c '"bind"')" 0
check "which answers over 127.0.0.1" "$(redis-cli -h 127.0.0.1 -p $((P + 20)) PING)" PONG
"$BIN" create metrics b6_metany -p "$((P + 21))" --bind :: --keys "$T/keys" --every 1s -s >/dev/null 2>&1
wait_tcp $((P + 21))
check ":: on metrics is kept as given" "$("$BIN" show b6_metany | grep -o '"bind": "[^"]*"')" '"bind": "::"'
check "and binds every address of both families" "$(tcp_on $((P + 21)))" "0.0.0.0:$((P + 21)) [::]:$((P + 21)) "
check "answering over both" "$(code "http://[::1]:$((P + 21))/-/healthy") $(code "http://127.0.0.1:$((P + 21))/-/healthy")" "200 200"

# Refusals, in the words the flag always used.
out=$("$BIN" create server b6_bad -p "::1:$((P + 22))" 2>&1); rc=$?
check "an IPv6 address with a port and no brackets is refused" "$rc:$(grep -c 'goes in brackets' <<<"$out")" "1:1"
out=$("$BIN" create server b6_bad -p "$((P + 22))" --bind "2001:db8::zz" 2>&1); rc=$?
check "and one that is no address" "$rc:$(grep -c 'invalid listen address' <<<"$out")" "1:1"
out=$("$BIN" create metrics b6_bad -p "$((P + 22))" --bind 2001:db8::1 2>&1); rc=$?
check "a global IPv6 address is no loopback to an unguarded metrics runtime" "$rc:$(grep -c 'give --keys' <<<"$out")" "1:1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || { echo "  FAILED"; exit 1; }
