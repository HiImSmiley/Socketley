#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: a proxy's --auth mesh:<node>[/<selector>], which lets a request in by who its address is in the
# mesh node's network, and tells the backend who that is.
#
#   this namespace: the coordination, node a, the proxies and their backend
#   a second: node b of the user alice, and the machine's own address 10.9.0.2     a third: node c, tagged tag:web
#
# What each check would catch:
#   * a member not let in, or the backend not told who it is: no Mesh-Node, Mesh-User or Mesh-Tags
#   * a client's own Mesh-User believed: the header it sent reaching the backend
#   * an address that is no member's let in, or refused without being told why
#   * guessing from one address costing nothing: no bar after five refusals
#   * a selector not applied: a tag's proxy letting a person in, a group's letting in one who is not of it
#   * a spec that names no node, or no selector after its slash, taken
#   * an mqtt broker with --auth mesh: that asks a member for a password, lets in an address that is no member's, or
#     knows the client by another name than its user's or its node's
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: --auth mesh:<node> ==="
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

echo "=== Integration: --auth mesh:<node> ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshauth
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1910)); BE=$((SL_PORT_BASE + 1911))
P_ANY=$((SL_PORT_BASE + 1912)); P_TAG=$((SL_PORT_BASE + 1913)); P_GROUP=$((SL_PORT_BASE + 1914))
P_USER=$((SL_PORT_BASE + 1915)); P_OTHER=$((SL_PORT_BASE + 1916)); P_BAD=$((SL_PORT_BASE + 1917))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0; ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up; inb ip addr add 10.9.0.2/24 dev vb1; inb ip link set vb1 up
unshare -n sleep 100000 &
NSC=$!
sleep 0.2
ip link add vc0 type veth peer name vc1 netns "/proc/$NSC/ns/net"
ip addr add 10.9.1.1/24 dev vc0; ip link set vc0 up
inc() { nsenter -t "$NSC" -n -- "$@"; }
inc ip link set lo up; inc ip addr add 10.9.1.2/24 dev vc1; inc ip link set vc1 up
inc ip route add default via 10.9.1.1
TMPB=$(mktemp -d /tmp/socketley-meshauth-XXXXXX); TMPC=$(mktemp -d /tmp/socketley-meshauth-XXXXXX)
mkdir -p "$TMPB/home" "$TMPC/home"
bcli() { inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
ccli() { inc env HOME="$TMPC/home" SOCKETLEY_SOCKET="$TMPC/daemon.sock" "$BIN" "$@"; }
DPIDB=""; DPIDC=""; BACK=""
cleanup() {
    [ -n "$BACK" ] && kill "$BACK" 2>/dev/null
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    [ -n "$DPIDC" ] && kill "$DPIDC" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    daemon_sweep "$TMPC/daemon.sock" 2>/dev/null
    kill "$NSB" "$NSC" 2>/dev/null
    rm -rf "$TMPB" "$TMPC"
    daemon_stop
}
trap cleanup EXIT
# The backend: each request answered with the header lines it came with.
python3 - "$BE" <<'PY' &
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = "".join("%s: %s\n" % (k.lower(), v) for k, v in self.headers.items()).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
BACK=$!
daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
inc env HOME="$TMPC/home" SOCKETLEY_SOCKET="$TMPC/daemon.sock" "$BIN" daemon >>"$TMPC/daemon.log" 2>&1 &
DPIDC=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && grep -q "daemon started" "$TMPC/daemon.log" 2>/dev/null && break; sleep 0.1; done

cat > "$T/rules.hujson" <<'EOF'
{
  "groups": {"group:ops": ["alice@"], "group:finance": ["carol@"]},
  "tagOwners": {"tag:web": []},
  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
}
EOF
"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 --stun 0 --acl "$T/rules.hujson" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
KA=$("$BIN" home key create --tags tag:server 2>&1)
KB=$("$BIN" home key create --user alice 2>&1)
KC=$("$BIN" home key create --tags tag:web 2>&1)
"$BIN" create mesh a --mode node --to "http://10.9.0.1:$PC" --join "$KA" --hostname a -p 41675 --no-dns -s >/dev/null 2>&1
bcli create mesh b --mode node --to "http://10.9.0.1:$PC" --join "$KB" --hostname b -p 41676 --no-dns -s >/dev/null 2>&1
ccli create mesh c --mode node --to "http://10.9.0.1:$PC" --join "$KC" --hostname c -p 41677 --no-dns -s >/dev/null 2>&1
addr_of() { "$@" peers 2>/dev/null | head -1 | awk '{print $6}'; }
for _ in $(seq 1 150); do
    [ -n "$(addr_of "$BIN" a)" ] && [ "$(addr_of "$BIN" a)" != "-" ] && [ -n "$(addr_of bcli b)" ] && [ "$(addr_of bcli b)" != "-" ] &&
        [ -n "$(addr_of ccli c)" ] && [ "$(addr_of ccli c)" != "-" ] && break
    sleep 0.1
done
AA=$(addr_of "$BIN" a); AB=$(addr_of bcli b); AC=$(addr_of ccli c)
for _ in $(seq 1 100); do [ "$("$BIN" a peers 2>/dev/null | grep -cE "^(b|c)	")" = 2 ] && break; sleep 0.1; done

# ─── what a spec may be ───
out=$("$BIN" create proxy bad -p "$P_BAD" --backend "127.0.0.1:$BE" --protocol http --auth "mesh:" 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "mesh: with no node is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"mesh: takes the name of a mesh node"* ]]' "rc $rc: $out"
out=$("$BIN" create proxy bad -p "$P_BAD" --backend "127.0.0.1:$BE" --protocol http --auth "mesh:a/" 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "mesh:<node>/ with no selector after the slash is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"mesh:<node>/<selector> takes"* ]]' "rc $rc: $out"

mk() { "$BIN" create proxy "$1" -p "$2" --backend "127.0.0.1:$BE" --protocol http --auth "$3" -s >/dev/null 2>&1; }
mk any "$P_ANY" "mesh:a"
mk tag "$P_TAG" "mesh:a/tag:web"
mk group "$P_GROUP" "mesh:a/group:ops"
mk user "$P_USER" "mesh:a/alice@"
mk other "$P_OTHER" "mesh:a/group:finance"
for p in "$P_ANY" "$P_TAG" "$P_GROUP" "$P_USER" "$P_OTHER"; do
    for _ in $(seq 1 50); do ss -ltn "sport = :$p" | grep -q LISTEN && break; sleep 0.1; done
done
# from <b|c> <proxy> <port> [curl arguments]: the body, then the status, as that node's machine is answered.
from() { local ns=$1 name=$2 port=$3; shift 3; "in$ns" curl -s -m 4 -w '\n%{http_code}' "$@" "http://$AA:$port/$name/" 2>/dev/null; }
code() { tail -1 <<<"$1"; }

# ─── any member, and what the backend is told ───
r=""
for _ in $(seq 1 60); do r=$(from b any "$P_ANY"); [ "$(code "$r")" = 200 ] && break; sleep 0.2; done
check "a member's request is let in, and the backend is told its node and its user" \
    '[ "$(code "$r")" = 200 ] && grep -qx "mesh-node: b" <<<"$r" && grep -qx "mesh-user: alice" <<<"$r" && ! grep -q "^mesh-tags:" <<<"$r"' "$r"
r=$(from c any "$P_ANY")
check "a tagged node's: its node and its tags, and no user" \
    '[ "$(code "$r")" = 200 ] && grep -qx "mesh-node: c" <<<"$r" && grep -qx "mesh-tags: tag:web" <<<"$r" && ! grep -q "^mesh-user:" <<<"$r"' "$r"
r=$(from b any "$P_ANY" -H "Mesh-User: mallory" -H "Mesh-Tags: tag:admin" -H "Mesh-Node: a")
check "what a client says of itself in those headers does not reach the backend" \
    '[ "$(code "$r")" = 200 ] && ! grep -q "mallory\|tag:admin" <<<"$r" && grep -qx "mesh-node: b" <<<"$r" && [ "$(grep -c "^mesh-node:" <<<"$r")" = 1 ]' "$r"

# ─── selectors ───
check "a tag's proxy lets the tagged node in and tells the person why not" \
    '[ "$(code "$(from c tag "$P_TAG")")" = 200 ] && r=$(from b tag "$P_TAG") && [ "$(code "$r")" = 403 ] && grep -q "not among those let in here" <<<"$r"' \
    "c: $(code "$(from c tag "$P_TAG")"), b: $(from b tag "$P_TAG")"
check "a group's proxy lets in the one who is of the group, and no tagged node" \
    '[ "$(code "$(from b group "$P_GROUP")")" = 200 ] && [ "$(code "$(from c group "$P_GROUP")")" = 403 ]' \
    "b: $(code "$(from b group "$P_GROUP")"), c: $(code "$(from c group "$P_GROUP")"); $("$BIN" mesh whois "$AB" --node a 2>&1 | tr '\n' ';')"
check "a user's proxy lets that user in" '[ "$(code "$(from b user "$P_USER")")" = 200 ] && [ "$(code "$(from c user "$P_USER")")" = 403 ]' \
    "b: $(code "$(from b user "$P_USER")"), c: $(code "$(from c user "$P_USER")")"
check "and a group the user is not of keeps it out" '[ "$(code "$(from b other "$P_OTHER")")" = 403 ]' "$(from b other "$P_OTHER")"

# ─── an address that is no member's ───
r=$(inb curl -s -m 4 -w '\n%{http_code}' "http://10.9.0.1:$P_ANY/any/")
check "an address that is no member's is refused, and told what is let in" \
    '[ "$(code "$r")" = 403 ] && grep -q "Only members of the network are let in here" <<<"$r"' "$r"
for _ in 1 2 3 4; do inb curl -s -m 4 -o /dev/null "http://10.9.0.1:$P_ANY/any/"; done
r=$(inb curl -s -m 4 -D - -o /dev/null -w '%{http_code}' "http://10.9.0.1:$P_ANY/any/")
check "after five refusals the address is barred for a while" 'grep -q "429" <<<"$r" && grep -qi "^retry-after:" <<<"$r"' "$r"
check "which bars no member" '[ "$(code "$(from b any "$P_ANY")")" = 200 ]' "$(code "$(from b any "$P_ANY")")"

# ─── an mqtt broker: the address's identity as the client's user ───
PM=$((SL_PORT_BASE + 1918)); PM2=$((SL_PORT_BASE + 1919))
cat > "$T/mqtt.acl" <<'EOF'
user alice
topic readwrite people/#
user c
topic readwrite things/#
EOF
out=$("$BIN" create mqtt bad -p "$PM" --auth "bearer:/x" 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "an mqtt broker's --auth takes mesh: alone, and says so" '[ "$rc" -ne 0 ] && [[ "$out" == *"--auth takes mesh:<node>"* ]]' "rc $rc: $out"
"$BIN" create mqtt broker -p "$PM" --auth mesh:a --acl "$T/mqtt.acl" -s >/dev/null 2>&1
"$BIN" create mqtt tagged -p "$PM2" --auth mesh:a/tag:web -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PM" | grep -q LISTEN && ss -ltn "sport = :$PM2" | grep -q LISTEN && break; sleep 0.1; done
mq() {   # mq <b|c> <source address> <host> <port> <topic>: the CONNACK code, then what a SUBSCRIBE to the topic is answered
    local ns=$1; shift
    "in$ns" env PYTHONPATH="$HERE" python3 - "$@" <<'PY'
import sys
from lib_mqtt import *
src, host, port, topic = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
try:
    c = Client(port, version=5, host=host, source=src, timeout=4)
    present, code, pr = c.connect("probe-" + src)
    if code != 0:
        print("refused %#x" % code)
    else:
        print("in", [hex(x) for x in c.subscribe((topic, 0))])
except Exception as e:
    print("failed", type(e).__name__, e)
PY
}
r=$(mq b "$AB" "$AA" "$PM" people/alice)
check "a member that gives no password is let in as its user: alice may read what the rules give alice" '[ "$r" = "in ['"'"'0x0'"'"']" ]' "$r"
r=$(mq b "$AB" "$AA" "$PM" things/x)
check "and not what they give another" '[[ "$r" == "in ['"'"'0x87'"'"']" ]]' "$r"
r=$(mq c "$AC" "$AA" "$PM" things/x)
check "a tagged node is let in under its own name" '[ "$r" = "in ['"'"'0x0'"'"']" ]' "$r"
r=$(mq b 10.9.0.2 10.9.0.1 "$PM" people/alice)
check "an address that is no member's is refused, with no password asked of anybody" '[[ "$r" == refused* ]]' "$r"
check "a selector lets in only whom it names" '[[ "$(mq c "$AC" "$AA" "$PM2" t)" == in* ]] && [[ "$(mq b "$AB" "$AA" "$PM2" t)" == refused* ]]' \
    "c: $(mq c "$AC" "$AA" "$PM2" t); b: $(mq b "$AB" "$AA" "$PM2" t)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
