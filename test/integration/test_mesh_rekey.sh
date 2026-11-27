#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: a mesh node makes itself a new WireGuard key before the one it has ends, without anybody signing
# in again, and what the coordination writes into its audit log is in the log a metrics runtime keeps.
#
# What each check would catch:
#   * a node whose key simply ends: no new key in the last tenth of its time, the node expired and without peers
#   * the new key not given to the node's peers: no way between them after it
#   * the key's time not begun anew, so the node ends a moment after it made the key
#   * a tagged node, whose key never ends, making keys all the same
#   * the change not in the audit log, or the audit log not among the logs metrics keeps
#   * a scrape target written mesh:<node>/<selector>:<port> scraping nobody, or members the selector does not name
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh node's new key before the old one ends ==="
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

echo "=== Integration: a mesh node's new key before the old one ends ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshrekey
PC=$((SL_PORT_BASE + 1880)); PM=$((SL_PORT_BASE + 1881))
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create metrics m -p "$PM" --every 1s --logs -s >/dev/null 2>&1
# A key holds a minute, so its last tenth is the six seconds before it ends.
"$BIN" create mesh home --mode control -p "$PC" --stun 0 --key-expiry 60s -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
KP=$("$BIN" home key create --reusable --user alice 2>&1)
KT=$("$BIN" home key create --tags tag:server 2>&1)
"$BIN" create mesh a --mode node --to "http://127.0.0.1:$PC" --join "$KP" --hostname a -p 41645 --no-dns -s >/dev/null 2>&1
"$BIN" create mesh b --mode node --to "http://127.0.0.1:$PC" --join "$KP" --hostname b -p 41646 --no-dns -s >/dev/null 2>&1
"$BIN" create mesh t --mode node --to "http://127.0.0.1:$PC" --join "$KT" --hostname t -p 41647 --no-dns -s >/dev/null 2>&1
addr_of() { "$BIN" "$1" peers 2>/dev/null | head -1 | awk '{print $6}'; }
for _ in $(seq 1 100); do
    [ -n "$(addr_of a)" ] && [ "$(addr_of a)" != "-" ] && [ -n "$(addr_of b)" ] && [ "$(addr_of b)" != "-" ] && [ -n "$(addr_of t)" ] && [ "$(addr_of t)" != "-" ] && break
    sleep 0.1
done
AA=$(addr_of a); AB=$(addr_of b)
key_of() { "$BIN" home show "$1" 2>/dev/null | sed -n 's/^key: //p'; }
state_of() { "$BIN" home show "$1" 2>/dev/null | sed -n 's/^state: //p'; }
KA0=$(key_of a); KB0=$(key_of b); KT0=$(key_of t)
check "the nodes are in, each with a key" '[ -n "$KA0" ] && [ -n "$KB0" ] && [ "$KA0" != "$KB0" ] && [ "$(state_of a)" = online ]' \
    "a: $KA0 $(state_of a); b: $KB0"
for _ in $(seq 1 50); do ping -c 1 -W 1 -I "$AA" "$AB" >/dev/null 2>&1 && break; sleep 0.2; done

# ─── a mesh's members as scrape targets ───
# Something that answers /metrics on every address of the machine, and a metrics runtime told to scrape the tagged
# members of node a's network there.
python3 - <<'PY' &
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = b"# TYPE mesh_test_answers counter\nmesh_test_answers 7\n"
        self.send_response(200); self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
HTTPServer(("0.0.0.0", 9177), H).serve_forever()
PY
EXPORTER=$!
trap 'kill $EXPORTER 2>/dev/null; daemon_stop' EXIT
printf 'apps mesh:a/tag:server:9177/metrics every=1s\npeople mesh:a/autogroup:member:9177 every=1s\n' > "$SOCKETLEY_TMPD/targets"
"$BIN" create metrics scr -p $((PM + 1)) --every 1s --scrape "$SOCKETLEY_TMPD/targets" -s >/dev/null 2>&1
Q() { curl -s --data-urlencode "query=$1" "http://127.0.0.1:$((PM + 1))/api/v1/query"; }
up=""
for _ in $(seq 1 100); do Q 'mesh_test_answers{job="apps-t",node="t"}' | grep -q '"7"' && up=1 && break; sleep 0.2; done
check "a scrape target that names a mesh's tagged members scrapes each at its mesh address, under its name" '[ -n "$up" ]' \
    "$(Q 'mesh_test_answers' | cut -c1-400); $("$BIN" scr targets 2>&1 | head -5); $(grep scr "$SOCKETLEY_DLOG" | tail -3)"
people=""
for _ in $(seq 1 100); do Q 'up{job="people-b"}' | grep -q '"1"' && people=1 && break; sleep 0.2; done
check "and one that names people's nodes scrapes those: b, and not the tagged t" \
    '[ -n "$people" ] && ! Q "up" | grep -q "people-t"' "$(Q 'up' | cut -c1-500); $("$BIN" scr targets 2>&1 | head -5)"

# A minute on, each person's node has made a new key, and neither has ended.
changed=""
for _ in $(seq 1 700); do [ -n "$(key_of a)" ] && [ "$(key_of a)" != "$KA0" ] && [ "$(key_of b)" != "$KB0" ] && changed=1 && break; sleep 0.1; done
check "before its key ends each person's node makes itself a new one" '[ -n "$changed" ]' "a: $KA0 -> $(key_of a); b: $KB0 -> $(key_of b)"
sleep 8
check "and is still in the network after the old key's time: the new key's time began anew" \
    '[ "$(state_of a)" = online ] && [ "$(state_of b)" = online ]' "a: $(state_of a); b: $(state_of b); $("$BIN" home nodes 2>&1)"
back=""
for _ in $(seq 1 60); do ping -c 1 -W 1 -I "$AA" "$AB" >/dev/null 2>&1 && back=1 && break; sleep 0.2; done
check "its peers were given the new key: a ping goes across again" '[ -n "$back" ]' "$("$BIN" a peers 2>&1); $("$BIN" b peers 2>&1)"
check "a tagged node, whose key never ends, keeps the key it has" '[ "$(key_of t)" = "$KT0" ]' "$KT0 -> $(key_of t)"
check "the change is in the audit log" '"$BIN" home audit | grep -q "\"event\":\"node.rekey\".*\"node\":\"a\""' "$("$BIN" home audit 2>&1 | tail -4)"

# ─── the audit log among the logs metrics keeps ───
L() { curl -s --data-urlencode "query=$1" "http://127.0.0.1:$PM/loki/api/v1/query_range"; }
logged=""
for _ in $(seq 1 50); do L '{name="home"} |= "audit"' | grep -q 'node.rekey' && logged=1 && break; sleep 0.2; done
check "what the audit log says is among the logs a metrics runtime keeps" '[ -n "$logged" ]' "$(L '{name="home"} |= "audit"' | cut -c1-400)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
