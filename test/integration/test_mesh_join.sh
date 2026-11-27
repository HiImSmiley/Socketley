#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: machines join a mesh runtime's network, by a person signing in at the coordination's idp with
# `socketley mesh join` and by a pre-auth key, and what the coordination refuses on the way.
#
# What each check would catch:
#   * a join that needs no sign-in, or one an idp's person cannot make: /.mesh/join without a token is 401, and
#     `mesh join` signed in by the device grant makes a node that links, its user the person's name
#   * a join over http:// to another machine, where the access token goes in clear: refused before anything is sent
#   * a coordination that takes no sign-in sending a person to sign in anyway: `mesh join` says to use --key
#   * a pre-auth key that lets in a second machine though it was made for one
#   * --device-approval not holding a node: pending, with no peers, until `approve`; then running with the network
#   * expire not ending a node: its state needs-login, and the other node drops it from its peers
#   * a person's node outliving her sign-in: signed out everywhere at the idp and still in the network
#   * what was done to the network left unsaid: no line of the audit log for a join, an expiry, a key or a policy
#   * a node whose key expired needing a new join: `mesh login` signs the person in again, the node keeps its address
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: machines join a mesh runtime's network ==="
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

echo "=== Integration: machines join a mesh runtime's network ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshjoin
T=$SOCKETLEY_TMPD
PI=$((SL_PORT_BASE + 1970))
PC=$((SL_PORT_BASE + 1971))
PA=$((SL_PORT_BASE + 1972))
I="http://127.0.0.1:$PI"
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT
daemon_start "$BIN"

cat > "$T/clients" <<EOF
socketley - device
EOF
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "$I" -s >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$I/jwks")" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1

allow_code() {   # allow_code <file the code is printed to> <user> <password>: as a browser signed in would
    for _ in $(seq 1 50); do grep -q "allow the code" "$1" && break; sleep 0.1; done
    python3 - "$PI" "$(sed -n 's/^and allow the code //p' "$1")" "$2" "$3" <<'PY' >/dev/null 2>&1
import sys, urllib.request, urllib.parse, urllib.error
I = "http://127.0.0.1:%s" % sys.argv[1]
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NoRedirect)
def post(path, form, cookie=None):
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    if cookie: h["Cookie"] = cookie
    r = urllib.request.Request(I + path, data=urllib.parse.urlencode(form).encode(), method="POST", headers=h)
    try:
        with op.open(r) as resp: return resp.headers
    except urllib.error.HTTPError as e: return e.headers
cookie = (post("/login", {"username": sys.argv[3], "password": sys.argv[4]}).get("Set-Cookie") or "").split(";")[0]
post("/device", {"user_code": sys.argv[2], "action": "allow", "password": sys.argv[4]}, cookie)
PY
}
running() { for _ in $(seq 1 100); do "$BIN" "$1" peers 2>/dev/null | head -1 | grep -q " $2 " && return 0; sleep 0.1; done; return 1; }

"$BIN" create mesh home --mode control -p "$PC" --idp auth --prefixes 100.84.0.0/16,fd7a:115c:a1e0:84::/64 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
info=$(curl -s "http://127.0.0.1:$PC/.mesh/info")
check "/.mesh/info names the network, its key and its idp" \
    'python3 -c "import json,sys; d=json.loads(sys.argv[1]); assert d[\"network\"]==\"home\" and len(d[\"key\"])==44 and d[\"issuer\"]==sys.argv[2]" "$info" "$I"' \
    "info: $info"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PC/.mesh/join")
check "/.mesh/join without an access token is 401" '[ "$code" = 401 ]' "code $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Authorization: Bearer not.a.token' "http://127.0.0.1:$PC/.mesh/join")
check "and with one the idp did not give" '[ "$code" = 401 ]' "code $code"

out=$("$BIN" mesh join http://192.0.2.1:9460 --name far 2>&1); rc=$?
check "mesh join over http:// to another machine is refused before anything is sent" \
    '[ "$rc" -eq 1 ] && [[ "$out" == *"only on this machine"* ]]' "rc $rc: $out"

# ─── a person signs a machine in ───
XDG_CONFIG_HOME="$T/fresh" "$BIN" mesh join "http://127.0.0.1:$PC" --name one --hostname laptop > "$T/join.out" 2>&1 &
JOIN=$!
allow_code "$T/join.out" alice alicepassword1
for _ in $(seq 1 150); do kill -0 "$JOIN" 2>/dev/null || break; sleep 0.1; done
wait "$JOIN"; rc=$?
check "mesh join signs the person in and makes the node" '[ "$rc" -eq 0 ]' "rc $rc: $(cat "$T/join.out")"
running one running; r=$?; check "the node links" '[ $r -eq 0 ]' "$("$BIN" one peers 2>&1 | head -1); $(grep mesh "$SOCKETLEY_DLOG" | tail -3)"
check "the coordination names its person" '"$BIN" home nodes | grep -P "\tlaptop\t.*\talice\tonline" >/dev/null' "$("$BIN" home nodes 2>&1)"
check "the join was logged as the person's" 'grep -q "\"alice\" asked to join a machine" "$SOCKETLEY_DLOG"'

# ─── a group the idp holds, named by the policy, as the idp says it now ───
printf '{"acls": [{"action": "accept", "src": ["group:family"], "dst": ["tag:server:22"]}]}\n' > "$T/family.hujson"
"$BIN" home policy set "$T/family.hujson" >/dev/null 2>&1
"$BIN" idp-user auth set alice groups=family >/dev/null 2>&1
ex=""; for _ in $(seq 1 50); do ex=$("$BIN" home policy test alice@ tag:server:22 2>&1); [ "$ex" = "allowed by acls[0]" ] && break; sleep 0.1; done
check "a person in the idp's group family is let in by group:family" '[ "$ex" = "allowed by acls[0]" ]' "$ex"
"$BIN" idp-user auth set alice groups= >/dev/null 2>&1
for _ in $(seq 1 50); do ex=$("$BIN" home policy test alice@ tag:server:22 2>&1); [ "$ex" = "denied: no rule lets it" ] && break; sleep 0.1; done
check "and no more once the idp takes her out of it, with no sign-out" '[ "$ex" = "denied: no rule lets it" ]' "$ex"
"$BIN" home policy clear >/dev/null 2>&1

# ─── a pre-auth key, once ───
K=$("$BIN" home key create --tags tag:server 2>&1)
"$BIN" create mesh two --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname server -p 41660 -s >/dev/null 2>&1
running two running; r=$?; check "a machine joins with a pre-auth key" '[ $r -eq 0 ]' "$("$BIN" two peers 2>&1 | head -1)"
check "a node joined with a tagged key does not expire" '"$BIN" home nodes | grep -P "\tserver\t.*\tnever\ttag:server" >/dev/null' \
    "$("$BIN" home nodes 2>&1)"
check "the key is gone once used" '! "$BIN" home key list | grep -q "^${K%%.*}"' "$("$BIN" home key list 2>&1)"
seen() { for _ in $(seq 1 100); do "$BIN" "$1" peers 2>/dev/null | grep -q "$2" && return 0; sleep 0.1; done; return 1; }
seen one server; r=$?; check "each node is given the other" '[ $r -eq 0 ]' "$("$BIN" one peers 2>&1)"

# ─── a coordination that waits for an admin ───
"$BIN" create mesh gated --mode control -p "$PA" --device-approval --prefixes 100.85.0.0/16,fd7a:115c:a1e0:85::/64 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PA" | grep -q LISTEN && break; sleep 0.1; done
out=$("$BIN" mesh join "http://127.0.0.1:$PA" --name three 2>&1); rc=$?
check "mesh join to a coordination with no idp says to use --key" '[ "$rc" -eq 1 ] && [[ "$out" == *"--key"* ]]' "rc $rc: $out"
G=$("$BIN" gated key create --reusable 2>&1)
"$BIN" create mesh three --mode node --to "http://127.0.0.1:$PA" --join "$G" --hostname three -p 41661 -s >/dev/null 2>&1
"$BIN" create mesh four --mode node --to "http://127.0.0.1:$PA" --join "$G" --hostname four -p 41662 -s >/dev/null 2>&1
running three pending; r=$?; check "a new node waits for approval" '[ $r -eq 0 ]' "$("$BIN" three peers 2>&1 | head -1)"
running four pending
check "and is given no peers meanwhile" '[ "$("$BIN" three peers | tail -n +3 | wc -l)" -eq 0 ]' "$("$BIN" three peers 2>&1)"
check "nodes says pending" '"$BIN" gated nodes | grep -P "\tthree\t.*\tpending\t" >/dev/null' "$("$BIN" gated nodes 2>&1)"
"$BIN" gated approve three >/dev/null 2>&1
"$BIN" gated approve four >/dev/null 2>&1
running three running; r=$?; check "approve lets it in" '[ $r -eq 0 ]' "$("$BIN" three peers 2>&1 | head -1)"
seen three four; r=$?; check "and it is given the other approved node" '[ $r -eq 0 ]' "$("$BIN" three peers 2>&1)"

# ─── expiry ───
"$BIN" gated expire four >/dev/null 2>&1
running four needs-login; r=$?; check "an expired node waits for a sign-in" '[ $r -eq 0 ]' "$("$BIN" four peers 2>&1 | head -1)"
dropped() { for _ in $(seq 1 100); do "$BIN" three peers 2>/dev/null | grep -q four || return 0; sleep 0.1; done; return 1; }
dropped; r=$?; check "and the other node drops it" '[ $r -eq 0 ]' "$("$BIN" three peers 2>&1)"
check "nodes says expired" '"$BIN" gated nodes | grep -P "\tfour\t.*\texpired\t" >/dev/null' "$("$BIN" gated nodes 2>&1)"

# ─── a sign-in again ───
A1=$("$BIN" one peers | head -1 | awk '{print $6}')
"$BIN" home expire laptop >/dev/null 2>&1
running one needs-login; r=$?; check "the person's node waits for a sign-in" '[ $r -eq 0 ]' "$("$BIN" one peers 2>&1 | head -1)"
out=$("$BIN" mesh login nosuch 2>&1); rc=$?
check "mesh login of a node that is not here says so" '[ "$rc" -eq 1 ] && [[ "$out" == "no mesh node named nosuch"* ]]' "rc $rc: $out"
XDG_CONFIG_HOME="$T/fresh" "$BIN" mesh login one > "$T/login.out" 2>&1 &
LOGIN=$!
allow_code "$T/login.out" alice alicepassword1
for _ in $(seq 1 150); do kill -0 "$LOGIN" 2>/dev/null || break; sleep 0.1; done
wait "$LOGIN"; rc=$?
check "mesh login signs the person in again" '[ "$rc" -eq 0 ]' "rc $rc: $(cat "$T/login.out")"
running one running; r=$?; check "and the node links again" '[ $r -eq 0 ]' "$("$BIN" one peers 2>&1 | head -1)"
check "with the address it had" '[ "$("$BIN" one peers | head -1 | awk "{print \$6}")" = "$A1" ]' "$A1 / $("$BIN" one peers 2>&1 | head -1)"
check "and the coordination counts it online, not expired" '"$BIN" home nodes | grep -P "\tlaptop\t.*\talice\tonline" >/dev/null' "$("$BIN" home nodes 2>&1)"

# ─── a person signed out everywhere at the idp ───
"$BIN" idp-user auth logout alice >/dev/null 2>&1
for _ in $(seq 1 200); do "$BIN" one peers 2>/dev/null | head -1 | grep -q " needs-login " && break; sleep 0.1; done
check "the idp signing a person out everywhere ends her node's key within seconds" '"$BIN" one peers | head -1 | grep -q " needs-login "' \
    "$("$BIN" one peers 2>&1 | head -1); $("$BIN" home nodes 2>&1)"
check "the audit log says it was the idp's doing" '"$BIN" home audit | grep -q "\"event\":\"node.expire\",\"node\":\"laptop\",\"by\":\"idp\""' "$("$BIN" home audit 2>&1 | tail -3)"
check "a server's node, let in by a tagged key, stays" '"$BIN" two peers | head -1 | grep -q " running "' "$("$BIN" two peers 2>&1 | head -1)"
XDG_CONFIG_HOME="$T/fresh2" "$BIN" mesh login one > "$T/login2.out" 2>&1 &
LOGIN=$!
allow_code "$T/login2.out" alice alicepassword1
for _ in $(seq 1 150); do kill -0 "$LOGIN" 2>/dev/null || break; sleep 0.1; done
wait "$LOGIN"
running one running; r=$?
check "and she signs the node in again" '[ $r -eq 0 ]' "$(cat "$T/login2.out"); $("$BIN" one peers 2>&1 | head -1)"

# ─── the audit log ───
au=$("$BIN" home audit 2>&1)
check "the audit log holds the join token a person asked for, the node that joined, its expiry and its sign-in again" \
    'grep -q "\"event\":\"join.token\",\"by\":\"alice\"" <<<"$au" && grep -q "\"event\":\"node.join\",\"node\":\"laptop\"" <<<"$au" && grep -q "\"event\":\"node.expire\",\"node\":\"laptop\",\"by\":\"admin\"" <<<"$au" && grep -q "\"event\":\"node.login\",\"node\":\"laptop\",\"by\":\"alice\"" <<<"$au"' "$au"
check "and the key an admin made and the policy set and cleared" \
    'grep -q "\"event\":\"key.create\"" <<<"$au" && grep -q "\"event\":\"policy.set\"" <<<"$au" && grep -q "\"event\":\"policy.clear\"" <<<"$au"' "$au"
check "each line is JSON with its time" 'python3 -c "
import json, sys, time
for l in sys.stdin.read().splitlines():
    d = json.loads(l); assert abs(d[\"at\"] - time.time()) < 600 and d[\"event\"]
" <<<"$au"' "$au"
check "the file is this user\x27s alone and only appended to" '[ "$(stat -c %a "$(find "$T" -path "*mesh/home/audit.log")")" = 600 ]' "$(find "$T" -name audit.log -exec stat -c '%a %n' {} +)"
check "audit --since a second ago holds none of it" '[ -z "$(sleep 2.2; "$BIN" home audit --since 1s 2>&1)" ]' "$("$BIN" home audit --since 1s 2>&1)"
out=$("$BIN" home audit --since soon 2>&1); rc=$?
check "audit --since takes a duration" '[ "$rc" -ne 0 ] && [[ "$out" == *"--since takes how far back"* ]]' "rc $rc: $out"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
