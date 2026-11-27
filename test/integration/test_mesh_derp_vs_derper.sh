#!/usr/bin/env bash
# suite: isolated -- its own user and network namespace, a daemon, Tailscale's derper and derpprobe, a port window
# Integration test: Tailscale's own DERP tools against a mesh relay's DERP front, and against Tailscale's derper as
# the control. derpprobe connects two DERP clients of Tailscale's code to a relay and sends a packet from one to the
# other through it; both relays stand behind the same TLS front, as a relay stands behind an entrance.
#
# The tools are not in the repository: DERP_TOOLS names a directory with `derper` and `derpprobe` built from
# tailscale.com/cmd. Without it the test is skipped.
#
# What each check would catch:
#   * the control failing: the probe or the front is what is broken, and nothing is said of the relay
#   * a DERP front Tailscale's client cannot speak to: no server key, a ClientInfo not taken, a ServerInfo not read
#   * a packet not carried from one client to the other, or carried to the wrong one
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: Tailscale's DERP tools against a mesh relay ==="
        echo "  SKIP: no unprivileged network namespace here"
        exit 0
    fi
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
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

echo "=== Integration: Tailscale's DERP tools against a mesh relay ==="
T=${DERP_TOOLS:-}
if [ -z "$T" ] || [ ! -x "$T/derper" ] || [ ! -x "$T/derpprobe" ]; then
    echo "  SKIP: DERP_TOOLS names no directory with derper and derpprobe"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
command -v openssl >/dev/null || { echo "  SKIP: openssl is needed for the TLS front"; exit 0; }
ip link set lo up

daemon_isolate meshderp
PC=$((SL_PORT_BASE + 1920)); PR=$((SL_PORT_BASE + 1921)); TR=$((SL_PORT_BASE + 1922))
PD=$((SL_PORT_BASE + 1923)); TD=$((SL_PORT_BASE + 1924)); PS=$((SL_PORT_BASE + 1925))
unset SOCKETLEY_CONFIG
W=$SOCKETLEY_TMPD
# The relay's name, which the probe's clients ask for in their TLS hello and the certificate names.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=derp.test -days 2 \
    -addext "subjectAltName=DNS:derp.test,IP:127.0.0.1" -keyout "$W/key.pem" -out "$W/cert.pem" >/dev/null 2>&1
PIDS=""
cleanup() {
    [ -n "$PIDS" ] && kill $PIDS 2>/dev/null
    daemon_stop
}
trap cleanup EXIT

# The probe's clients hold keys of no network, so the relay is told to take any.
SOCKETLEY_MESH_DERP_OPEN=1 daemon_start "$BIN"
"$BIN" create mesh home --mode control -p "$PC" --stun 0 -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
K=$("$BIN" home key create 2>&1)
"$BIN" create mesh rl --mode relay --to "http://127.0.0.1:$PC" --join "$K" --hostname rl -p "$PR" --bind 127.0.0.1 -s >/dev/null 2>&1
check "the relay joins its coordination" 'until_ok 100 "\"\$BIN\" home relays 2>/dev/null | grep -q rl"' "$("$BIN" home relays 2>&1)"
python3 "$HERE/lib_tls_forward.py" "$TR" "$PR" "$W/cert.pem" "$W/key.pem" & PIDS="$PIDS $!"
# Off 443 and with no certificate mode asked, derper speaks plain HTTP, as the relay does behind the front.
"$T/derper" -a "127.0.0.1:$PD" -http-port -1 -stun-port "$PS" -c "$W/derper.json" -hostname derp.test \
    >"$W/derper.log" 2>&1 & PIDS="$PIDS $!"
python3 "$HERE/lib_tls_forward.py" "$TD" "$PD" "$W/cert.pem" "$W/key.pem" & PIDS="$PIDS $!"
until_ok 50 'ss -ltn "sport = :$TR" | grep -q LISTEN && ss -ltn "sport = :$TD" | grep -q LISTEN && ss -ltn "sport = :$PD" | grep -q LISTEN'

probe() {   # probe <tls port>: derpprobe's verdicts on one relay behind the front
    cat > "$W/map.json" <<EOM
{"Regions":{"900":{"RegionID":900,"RegionCode":"t","RegionName":"t","Nodes":[{"Name":"900a","RegionID":900,
"HostName":"derp.test","IPv4":"127.0.0.1","DERPPort":$1,"STUNPort":-1,"InsecureForTests":true}]}}}
EOM
    timeout 60 "$T/derpprobe" -derp-map "file://$W/map.json" -once 2>&1 | grep -E "^.{20}(good|bad): "
}
ctl=$(probe "$TD")
check "the control: derpprobe carries a packet between its two clients through Tailscale's derper" \
    '[[ "$ctl" == *"good: derp/t/900a/900a/mesh"* ]]' "$ctl"
ours=$(probe "$TR")
check "derpprobe carries a packet between its two clients through the mesh relay's DERP front" \
    '[[ "$ours" == *"good: derp/t/900a/900a/mesh"* ]]' "$ours; $("$BIN" stats rl 2>&1 | grep -i derp)"
check "and its TLS probe reaches the front as it reaches derper's" \
    '[[ "$ours" == *"good: derp/t/900a/tls"* ]] || [[ "$ctl" != *"good: derp/t/900a/tls"* ]]' "ours: $ours; derper: $ctl"
check "the relay counts the clients and the packet" \
    '[ "$("$BIN" stats rl | sed -n "s/^derp_packets://p")" -ge 1 ]' "$("$BIN" stats rl 2>&1 | grep -i derp)"
echo "  derper: $(echo "$ctl" | sed 's/^.\{20\}//' | tr '\n' ';')"
echo "  ours:   $(echo "$ours" | sed 's/^.\{20\}//' | tr '\n' ';')"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
