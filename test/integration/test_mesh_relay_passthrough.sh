#!/usr/bin/env bash
# suite: isolated -- its own user, mount and network namespaces, a daemon, a tailscaled, sockets and a port window
# Integration test: the entrance on 443 passes a connection through by the name in its ClientHello (a `passthrough`
# line of its table) to a runtime that ends its own TLS: a server with --tls, and a mesh relay with --tls whose DERP
# front an unchanged Tailscale client reaches over 443. The entrance reads the hello's name and nothing else; the
# runtime's own certificate is the one the client sees.
#
#   bridge 10.78.0.0/24: entrance, coordination, relay and server on .1 (this namespace), tailscaled t .21
#
# What each check would catch:
#   * no passthrough line for a runtime with its own TLS and a --domain, or one for a runtime without it
#   * the entrance ending TLS for a name it passes: the client sees the entrance's certificate
#   * a hello with no name, or another name, passed rather than answered with the entrance's certificate
#   * a hello cut over two records and two reads not gathered: answered by the entrance, or the connection dropped
#   * a hello past 16 KiB held without bound, or passed on
#   * a Tailscale client's DERP over TLS on 443 not reaching the relay through the entrance
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rmn true 2>/dev/null; then
        echo "=== Integration: names passed through the entrance ==="
        echo "  SKIP: no unprivileged mount and network namespace here"
        exit 0
    fi
    exec unshare -rmn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if eval "$2"; then ok; else bad "$1" "${3:-$2}"; fi; }
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: names passed through the entrance ==="
ip link set lo up
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required"; exit 0; }

daemon_isolate meshpass
T=$SOCKETLEY_TMPD
PS=$((SL_PORT_BASE + 2260)); PC=$((SL_PORT_BASE + 2261)); PR=$((SL_PORT_BASE + 2262))
unset SOCKETLEY_CONFIG
printf '127.0.0.1 localhost\n10.78.0.1 ent.example svc.example relay.example\n' > "$T/hosts"
mount --bind "$T/hosts" /etc/hosts
for n in ent svc relay; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$n.example" \
        -addext "subjectAltName=DNS:$n.example" -keyout "$T/$n.key" -out "$T/$n.pem" >/dev/null 2>&1
done
cat "$T/ent.pem" "$T/svc.pem" "$T/relay.pem" > "$T/all.pem"
export SSL_CERT_FILE="$T/all.pem"
ip link add br0 type bridge
ip addr add 10.78.0.1/24 dev br0
ip link set br0 up
trap 'daemon_stop' EXIT
daemon_start "$BIN"

# --no-name-check: a hello with no name, or one the entrance does not route, is answered with its own certificate,
# which is how a hello that is not passed through shows here.
"$BIN" create proxy ent -p 443 --tls --cert "$T/ent.pem" --key "$T/ent.key" --no-name-check -s >/dev/null 2>&1
"$BIN" create server svc -p "$PS" --tls --cert "$T/svc.pem" --key "$T/svc.key" --domain svc.example -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :443" | grep -q LISTEN && ss -ltn "sport = :$PS" | grep -q LISTEN'
table() { find "$T" -name 'routes-ent' -exec cat {} + 2>/dev/null; }
check "the entrance's table passes svc.example through to the server's own port" \
    'until_ok 100 "table | grep -qx \"passthrough svc.example 127.0.0.1:$PS\""' "$(table)"
subject() {   # subject <servername or -> : the certificate the client is shown
    local sn=(-servername "$1"); [ "$1" = - ] && sn=(-noservername)
    openssl s_client -connect 10.78.0.1:443 "${sn[@]}" </dev/null 2>/dev/null | sed -n 's/^subject=.*CN *= *//p' | head -1
}
stat_of() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p" | head -1; }
check "a client asking for svc.example is shown the server's own certificate" 'until_ok 50 "[ \"\$(subject svc.example)\" = svc.example ]"' \
    "shown '$(subject svc.example)'; passed $(stat_of ent passed_through)"
check "and the entrance counts it passed through" '[ "$(stat_of ent passed_through)" -ge 1 ]' "$("$BIN" stats ent | grep -i pass)"
check "a hello with no name is the entrance's" '[ "$(subject -)" = ent.example ]' "shown '$(subject -)'"
check "and so is another name" '[ "$(subject other.example)" = ent.example ]' "shown '$(subject other.example)'"

frag=$(python3 - <<'PY'
import socket, ssl, time
ctx = ssl.create_default_context(cafile=__import__("os").environ["SSL_CERT_FILE"])
inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
obj = ctx.wrap_bio(inc, out, server_hostname="svc.example")
try:
    obj.do_handshake()
except ssl.SSLWantReadError:
    pass
rec = out.read()
hs = rec[5:]
cut = 60
# The hello's handshake over two records, sent in two writes a moment apart.
first = b"\x16\x03\x01" + cut.to_bytes(2, "big") + hs[:cut]
second = b"\x16\x03\x01" + (len(hs) - cut).to_bytes(2, "big") + hs[cut:]
s = socket.create_connection(("10.78.0.1", 443), timeout=5)
s.sendall(first); time.sleep(0.3); s.sendall(second)
while True:
    try:
        obj.do_handshake()
        break
    except ssl.SSLWantReadError:
        if out.pending:
            s.sendall(out.read())
        data = s.recv(65536)
        if not data:
            print("closed"); raise SystemExit
        inc.write(data)
cert = obj.getpeercert()
print(dict(x[0] for x in cert["subject"])["commonName"])
PY
)
check "a hello cut over two records and two reads is gathered and passed through" '[ "$frag" = svc.example ]' "got: $frag"

c0=$(stat_of svc total_connections); p0=$(stat_of ent passed_through)
long=$(python3 - <<'PY'
import socket, struct
# A hello for svc.example grown past 16 KiB by its padding extension, over two records.
sni = b"svc.example"
ext = struct.pack("!HH", 0, len(sni) + 5) + struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni
ext += struct.pack("!HH", 21, 17000) + bytes(17000)
body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
hs = b"\x01" + len(body).to_bytes(3, "big") + body
s = socket.create_connection(("10.78.0.1", 443), timeout=5)
for at in range(0, len(hs), 16000):
    part = hs[at:at + 16000]
    s.sendall(b"\x16\x03\x01" + struct.pack("!H", len(part)) + part)
try:
    got = s.recv(5)
    print("answered" if got else "closed")
except Exception as e:
    print("closed")
PY
)
check "a hello past 16 KiB is not passed through, and the connection is the entrance's to answer" \
    '[ "$(stat_of svc total_connections)" = "$c0" ] && [ "$(stat_of ent passed_through)" = "$p0" ] && [ -n "$long" ]' \
    "server connections $c0 -> $(stat_of svc total_connections), passed $p0 -> $(stat_of ent passed_through), client: $long"

# ─── a Tailscale client's DERP over 443, through the entrance, to the relay's own TLS ───
TSD=""
IFS=: read -r -a dirs <<<"${TAILSCALE_DIRS:-}"
for d in "${dirs[@]}"; do [ -x "$d/tailscaled" ] && [ -x "$d/tailscale" ] && TSD=$d; done
if [ -z "$TSD" ] || [ ! -c /dev/net/tun ] || ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  (no Tailscale client here: TAILSCALE_DIRS, /dev/net/tun and WireGuard are needed for the relay's checks)"
else
    ip link del sl-probe
    unshare -n sleep 100000 &
    NST=$!
    trap 'kill $TPID 2>/dev/null; kill $NST 2>/dev/null; daemon_stop' EXIT
    TPID=""
    sleep 0.3
    ip link add vt type veth peer name e0 netns "/proc/$NST/ns/net"
    ip link set vt master br0; ip link set vt up
    in_t() { nsenter -t "$NST" -n -- "$@"; }
    in_t ip link set lo up; in_t ip addr add 10.78.0.21/24 dev e0; in_t ip link set e0 up
    mkdir -p "$T/t"
    "$BIN" create mesh home --mode control -p "$PC" --bind 10.78.0.1 -s >/dev/null 2>&1
    until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
    URL="http://10.78.0.1:$PC"
    KR=$("$BIN" home key create 2>&1); K=$("$BIN" home key create --reusable 2>&1)
    "$BIN" create mesh rl --mode relay --to "$URL" --join "$KR" --region lab -p "$PR" --domain relay.example \
        --tls --cert "$T/relay.pem" --key "$T/relay.key" -s >/dev/null 2>&1
    check "the relay with its own TLS is passed through, and told as https://relay.example" \
        'until_ok 100 "table | grep -qx \"passthrough relay.example 127.0.0.1:$PR\" && \"\$BIN\" home relays | grep -qP \"^rl\tlab\thttps://relay\.example\tlinked\""' \
        "$(table); $("$BIN" home relays 2>&1)"
    in_t env HOME="$T/t" TS_LOGS_DIR="$T/t" SSL_CERT_FILE="$T/all.pem" "$TSD/tailscaled" --state="$T/t/ts.state" \
        --statedir="$T/t/var" --socket="$T/t/ts.sock" --tun=ts0 --port=41641 --no-logs-no-support >"$T/t/tailscaled.log" 2>&1 &
    TPID=$!
    until_ok 100 '[ -S "$T/t/ts.sock" ]'
    p0=$(stat_of ent passed_through)
    out=$(in_t "$TSD/tailscale" --socket="$T/t/ts.sock" up --login-server="$URL" --authkey="$K" --hostname=t --accept-dns=false \
        --netfilter-mode=off --timeout=30s 2>&1); rc=$?
    check "an unchanged Tailscale client joins" '[ "$rc" = 0 ]' "rc $rc: $out"
    check "and holds its DERP connection to the relay over TLS on 443, through the entrance" \
        'until_ok 200 "[ \"\$(stat_of rl derp_clients)\" -ge 1 ] && [ \"\$(stat_of ent passed_through)\" -gt $p0 ]"' \
        "relay: $("$BIN" stats rl 2>&1 | grep -i derp | tr '\n' ' '); passed $p0 -> $(stat_of ent passed_through); $(grep -i derp "$T/t/tailscaled.log" | tail -3)"
fi

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
