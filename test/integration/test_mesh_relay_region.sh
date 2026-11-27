#!/usr/bin/env bash
# suite: isolated -- its own user, mount and network namespaces, a daemon, Tailscale's derpprobe, a port window
# Integration test: two relays of one region (--region fra), each on 443 under its own name, link to each other and
# forward between them, as derper's --mesh-with does: a DERP client on one reaches a DERP client on the other.
# derpprobe sees the region as one with two nodes and sends a packet from a client of each to a client of the other.
#
#   this namespace: the coordination on 127.0.0.1, relay r1 on 10.79.0.11 (r1.derp.test), r2 on 10.79.0.12 (r2.derp.test)
#
# What each check would catch:
#   * the coordination not telling the relays of a region about each other: no link between them
#   * a link dialled from both sides, or refused for a key that is the region's: not exactly one link each way
#   * a packet for a client of the other relay dropped as unknown: derpprobe's 900a/900b mesh probe bad
#   * a relay that leaves the region still linked and forwarded to
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rmn true 2>/dev/null; then
        echo "=== Integration: the relays of a region ==="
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

echo "=== Integration: the relays of a region ==="
T=${DERP_TOOLS:-}
if [ -z "$T" ] || [ ! -x "$T/derpprobe" ]; then
    echo "  SKIP: DERP_TOOLS names no directory with derpprobe"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
command -v openssl >/dev/null || { echo "  SKIP: openssl is needed"; exit 0; }
ip link set lo up
ip addr add 10.79.0.11/32 dev lo
ip addr add 10.79.0.12/32 dev lo

daemon_isolate meshregion
PC=$((SL_PORT_BASE + 2270))
unset SOCKETLEY_CONFIG
W=$SOCKETLEY_TMPD
printf '127.0.0.1 localhost\n10.79.0.11 r1.derp.test\n10.79.0.12 r2.derp.test\n' > "$W/hosts"
mount --bind "$W/hosts" /etc/hosts
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=derp.test -days 2 \
    -addext "subjectAltName=DNS:r1.derp.test,DNS:r2.derp.test" -keyout "$W/key.pem" -out "$W/cert.pem" >/dev/null 2>&1
export SSL_CERT_FILE="$W/cert.pem"
trap 'daemon_stop' EXIT
# The probe's clients hold keys of no network, so the relays are told to take any.
SOCKETLEY_MESH_DERP_OPEN=1 daemon_start "$BIN"
stat_of() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p" | head -1; }

"$BIN" create mesh home --mode control -p "$PC" --bind 127.0.0.1 --stun 0 -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
KR=$("$BIN" home key create --reusable 2>&1)
for n in 1 2; do
    "$BIN" create mesh "r$n" --mode relay --to "http://127.0.0.1:$PC" --join "$KR" --region fra --domain "r$n.derp.test" \
        --bind "10.79.0.1$n" -p 443 --tls --cert "$W/cert.pem" --key "$W/key.pem" -s >/dev/null 2>&1
done
check "both relays of the region join" \
    'until_ok 150 "[ \"\$(\"\$BIN\" home relays 2>/dev/null | grep -cP \"^r[12]\tfra\thttps://r[12]\.derp\.test\tlinked\")\" = 2 ]"' \
    "$("$BIN" home relays 2>&1)"
check "each is told the other, and they hold one link between them" \
    'until_ok 150 "[ \"\$(stat_of r1 region_linked)\" = 1 ] && [ \"\$(stat_of r2 region_linked)\" = 1 ]"' \
    "r1: $(stat_of r1 region_peers)/$(stat_of r1 region_linked), r2: $(stat_of r2 region_peers)/$(stat_of r2 region_linked); $(grep -i 'region\|linked to' "$SOCKETLEY_DLOG" | tail -4)"

cat > "$W/map.json" <<'EOM'
{"Regions":{"900":{"RegionID":900,"RegionCode":"fra","RegionName":"fra","Nodes":[
{"Name":"900a","RegionID":900,"HostName":"r1.derp.test","IPv4":"10.79.0.11","DERPPort":443,"STUNPort":-1,"InsecureForTests":true},
{"Name":"900b","RegionID":900,"HostName":"r2.derp.test","IPv4":"10.79.0.12","DERPPort":443,"STUNPort":-1,"InsecureForTests":true}]}}}
EOM
probe() { timeout 90 "$T/derpprobe" -derp-map "file://$W/map.json" -once 2>&1 | grep -E "^.{20}(good|bad): "; }
out=$(probe)
check "a client of r1 reaches a client of r2 through the link between them" '[[ "$out" == *"good: derp/fra/900a/900b/mesh"* ]]' \
    "$out; r1: $(stat_of r1 peer_out)/$(stat_of r1 peer_in), r2: $(stat_of r2 peer_out)/$(stat_of r2 peer_in)"
check "and one of r2 a client of r1" '[[ "$out" == *"good: derp/fra/900b/900a/mesh"* ]]' "$out"
check "the relays count what they forwarded to each other" \
    '[ "$(stat_of r1 peer_out)" -ge 1 ] && [ "$(stat_of r2 peer_out)" -ge 1 ] && [ "$(stat_of r1 peer_in)" -ge 1 ]' \
    "r1: $(stat_of r1 peer_out)/$(stat_of r1 peer_in), r2: $(stat_of r2 peer_out)/$(stat_of r2 peer_in)"

# r2 leaves the region: the coordination tells r1, which lets the link go.
"$BIN" stop r2 >/dev/null 2>&1
check "a relay gone, the other lets its peer go" 'until_ok 200 "[ \"\$(stat_of r1 region_linked)\" = 0 ]"' \
    "r1: $(stat_of r1 region_peers)/$(stat_of r1 region_linked)"
"$BIN" start r2 >/dev/null 2>&1
check "and links to it again when it is back" \
    'until_ok 300 "[ \"\$(stat_of r1 region_linked)\" = 1 ] && [ \"\$(stat_of r2 region_linked)\" = 1 ]"' \
    "r1: $(stat_of r1 region_peers)/$(stat_of r1 region_linked), r2: $(stat_of r2 region_linked)"
echo "  derpprobe: $(echo "$out" | sed 's/^.\{20\}//' | tr '\n' ';')"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
