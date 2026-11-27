#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, Pebble, sockets and a port window
# Integration test: an HTTPS certificate for a member's name, as `tailscale cert` gives one. A node asks its
# coordination with `<node> cert`; the coordination proves <node>.<its --domain> to the CA over DNS-01, the answer
# published by the authoritative dns runtime of its daemon, and sends the node the certificate and its key over the
# link. Pebble is the CA.
#
#   bridge 10.68.0.0/24: coordination .1 (this namespace, with the dns runtime and Pebble), node n .2
#
# What each check would catch:
#   * no answer published: the CA's check of _acme-challenge.<name> fails and nothing is issued
#   * the mesh address published in the public zone, which the plan keeps out of it
#   * the stand-in sent: the node handed a self-signed certificate instead of the CA's
#   * a certificate for another name than the node's, or a key that is not the certificate's
#   * a coordination with no --domain taking the ask, with nowhere to prove the name
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: an HTTPS certificate for a mesh member ==="
        echo "  SKIP: no unprivileged network namespace here"
        exit 0
    fi
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_pebble.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if eval "$2"; then ok; else bad "$1" "${3:-$2}"; fi; }
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: an HTTPS certificate for a mesh member ==="
for f in "$PEBBLE" "$PEBBLE_DIR/pebble.minica.pem" "$PEBBLE_DIR/localhost-cert.pem" "$PEBBLE_DIR/localhost-key.pem"; do
    [ -r "$f" ] || { echo "  SKIP: Pebble is required ($f; set PEBBLE_DIR)"; echo "=== Results: 0 passed, 0 failed ==="; exit 0; }
done
command -v openssl >/dev/null && command -v dig >/dev/null || { echo "  SKIP: openssl and dig are needed"; exit 0; }
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshcert
PC=$((SL_PORT_BASE + 1900)); PD=$((SL_PORT_BASE + 1901)); P_DIR=$((SL_PORT_BASE + 1902)); P_MGMT=$((SL_PORT_BASE + 1903))
unset SOCKETLEY_CONFIG
T=$SOCKETLEY_TMPD
ip link add br0 type bridge
ip addr add 10.68.0.1/24 dev br0
ip link set br0 up
unshare -n sleep 100000 &
NSN=$!
until_ok 50 '[ -e /proc/$NSN/ns/net ]'
sleep 0.2
ip link add vn type veth peer name e0 netns "/proc/$NSN/ns/net"
ip link set vn master br0
ip link set vn up
nsenter -t "$NSN" -n -- ip link set lo up
nsenter -t "$NSN" -n -- ip addr add 10.68.0.2/24 dev e0
nsenter -t "$NSN" -n -- ip link set e0 up
TN=$(mktemp -d /tmp/socketley-meshcert-n-XXXXXX); mkdir -p "$TN/home"
ncli() { nsenter -t "$NSN" -n -- env HOME="$TN/home" SOCKETLEY_SOCKET="$TN/daemon.sock" "$BIN" "$@"; }
DPN=""; PEBBLE_PID=""
cleanup() {
    [ "$FAIL" -gt 0 ] && { echo "  --- coordination"; grep -i "acme\|cert\|mesh" "$SOCKETLEY_DLOG" | grep -v audit | tail -15; tail -5 "$T/pebble.log";
        for f in $(find "$SOCKETLEY_TMPD" -name 'cert.pem.log' 2>/dev/null); do echo "  --- $f"; tail -15 "$f"; done
        find "$SOCKETLEY_TMPD" -path '*.dns/names*' 2>/dev/null | head -5; }
    [ -n "$PEBBLE_PID" ] && kill "$PEBBLE_PID" 2>/dev/null
    [ -n "$DPN" ] && kill "$DPN" 2>/dev/null
    daemon_sweep "$TN/daemon.sock" 2>/dev/null
    sleep 0.3
    kill "$NSN" 2>/dev/null
    rm -rf "$TN"
    daemon_stop
}
trap cleanup EXIT

cat > "$T/example.zone" <<'EOZ'
$ORIGIN example.com.
$TTL 300
@   IN SOA ns1 hostmaster ( 2026112701 1h 15m 1w 300 )
@   IN NS  ns1
ns1 IN A   127.0.0.1
EOZ
printf '{"pebble": {"listenAddress": "127.0.0.1:%s", "managementListenAddress": "127.0.0.1:%s", "certificate": "%s", "privateKey": "%s", "httpPort": %s, "tlsPort": %s, "ocspResponderURL": "", "externalAccountBindingRequired": false}}\n' \
    "$P_DIR" "$P_MGMT" "$PEBBLE_DIR/localhost-cert.pem" "$PEBBLE_DIR/localhost-key.pem" $((SL_PORT_BASE + 1904)) $((SL_PORT_BASE + 1905)) \
    > "$T/pebble.json"
# The CA asks the coordination's dns runtime, and nobody else, for the TXT record that proves the name.
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 "$PEBBLE" -config "$T/pebble.json" -dnsserver "127.0.0.1:$PD" >"$T/pebble.log" 2>&1 &
PEBBLE_PID=$!
until_ok 100 'curl -s --cacert "$PEBBLE_DIR/pebble.minica.pem" -o /dev/null "https://127.0.0.1:$P_DIR/dir"'
# No world's DNS delegates the test's zone to this daemon, so the probe that asks it first is turned off.
SOCKETLEY_ACME_DIRECTORY="https://127.0.0.1:$P_DIR/dir" SOCKETLEY_ACME_CA="$PEBBLE_DIR/pebble.minica.pem" SOCKETLEY_ACME_DNS_WAIT=2 \
    SOCKETLEY_ACME_DNS_PROBE=off daemon_start "$BIN"
nsenter -t "$NSN" -n -- env HOME="$TN/home" SOCKETLEY_SOCKET="$TN/daemon.sock" "$BIN" daemon >>"$TN/daemon.log" 2>&1 &
DPN=$!
until_ok 100 'grep -q "daemon started" "$TN/daemon.log" 2>/dev/null'

"$BIN" create dns pub -p "$PD" --bind 127.0.0.1 --zone "$T/example.zone" -s >/dev/null 2>&1
until_ok 50 'dig @127.0.0.1 -p "$PD" +short +time=1 +tries=1 example.com SOA | grep -q ns1'
# Without --domain there is no public name to prove.
"$BIN" create mesh bare --mode control -p "$((PC + 5))" --bind 10.68.0.1 --stun 0 -s >/dev/null 2>&1
"$BIN" create mesh home --mode control -p "$PC" --bind 10.68.0.1 --domain mesh.example.com --stun 0 -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN && ss -ltn "sport = :$((PC + 5))" | grep -q LISTEN'
KB=$("$BIN" bare key create 2>&1)
K=$("$BIN" home key create 2>&1)
ncli create mesh other --mode node --to "http://10.68.0.1:$((PC + 5))" --join "$KB" --hostname other -p 41700 --no-dns -s >/dev/null 2>&1
ncli create mesh n --mode node --to "http://10.68.0.1:$PC" --join "$K" --hostname box -p 41701 --no-dns -s >/dev/null 2>&1
check "the nodes join" 'until_ok 150 "ncli stats n 2>/dev/null | grep -q ^state:running && ncli stats other 2>/dev/null | grep -q ^state:running"' \
    "$(ncli stats n 2>&1 | grep -E '^state|^why'); $(ncli stats other 2>&1 | grep -E '^state|^why')"

out=$(ncli other cert 2>&1)
check "a coordination with no --domain says it has no zone to prove a name in" \
    'until_ok 50 "ncli stats other | grep -q \"^cert:the coordination has no --domain\""' "$out; $(ncli stats other 2>&1 | grep ^cert)"
out=$(ncli n cert 2>&1); rc=$?
check "<node> cert asks, and says where the certificate lands" '[ "$rc" = 0 ] && [[ "$out" == *"box.mesh.example.com"* && "$out" == *"/cert.pem"* ]]' \
    "rc $rc: $out"
CERT=$(find "$TN/home" -path '*mesh/n/cert.pem' 2>/dev/null | head -1)
check "the CA's certificate reaches the node within a minute" \
    'until_ok 600 "CERT=\$(find \"$TN/home\" -path \"*mesh/n/cert.pem\" 2>/dev/null | head -1); [ -n \"\$CERT\" ]"' \
    "$(ncli stats n 2>&1 | grep -E '^cert'); $(grep -i 'acme' "$SOCKETLEY_DLOG" | tail -4)"
CERT=$(find "$TN/home" -path '*mesh/n/cert.pem' 2>/dev/null | head -1)
KEY=${CERT%cert.pem}key.pem
check "issued by the CA for the node's name" \
    'openssl x509 -noout -issuer -in "$CERT" 2>/dev/null | grep -qi pebble && openssl x509 -noout -ext subjectAltName -in "$CERT" | grep -q "DNS:box.mesh.example.com"' \
    "$(openssl x509 -noout -issuer -ext subjectAltName -in "$CERT" 2>&1)"
check "with its own key beside it, the node's alone" \
    '[ "$(openssl x509 -noout -pubkey -in "$CERT" | openssl sha256)" = "$(openssl pkey -pubout -in "$KEY" 2>/dev/null | openssl sha256)" ] && [ "$(stat -c %a "$KEY")" = 600 ]' \
    "$(stat -c '%a %n' "$KEY" 2>&1)"
check "and the public zone names no address of the member" \
    '[ -z "$(dig @127.0.0.1 -p "$PD" +short +time=1 +tries=1 box.mesh.example.com A)" ]' \
    "$(dig @127.0.0.1 -p "$PD" +short +time=1 +tries=1 box.mesh.example.com A)"
check "its DNS-01 answer is gone after" '[ -z "$(dig @127.0.0.1 -p "$PD" +short +time=1 +tries=1 _acme-challenge.box.mesh.example.com TXT)" ]' \
    "$(dig @127.0.0.1 -p "$PD" +short _acme-challenge.box.mesh.example.com TXT)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
