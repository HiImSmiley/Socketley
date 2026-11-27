#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: who an address of a mesh is, as a node keeps it for this daemon's runtimes (its whois file) and as
# a script asks (socketley.mesh), with an admin's verbs from Lua and the two an admin types: tag and address.
#
# What each check would catch:
#   * the whois file stale: a node that joins, is renamed, tagged or removed not in it within seconds, or left in it
#   * a file other users read: not 0600
#   * socketley.mesh answering text a script must parse: nodes and peers not rows by column, whois not a table
#   * a node's edited name or tags not said to its coordination, or said again at every link over an admin's rename
#   * what happens in the network not told to --notify-targets: a device that waits, rules refused
#   * any runtime's script changing a network it names: approve or member_add taken from a server's script
#   * the coordination's hooks not asked or not told: on_mesh_register's true, false and pending, on_mesh_node,
#     on_mesh_policy, a node's on_mesh_peer; its own script's tag not reaching the registry
#   * a line break in a script's word making a second verb word: taken instead of refused
#   * tag not ending a key's time or not checked; address taking one outside the range or another's
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: who a mesh address is, and socketley.mesh ==="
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

echo "=== Integration: who a mesh address is, and socketley.mesh ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshwhois
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1975)); PL=$((SL_PORT_BASE + 1976)); PW=$((SL_PORT_BASE + 1977))
unset SOCKETLEY_CONFIG
# A webhook that writes down each event it is sent.
python3 - "$PW" "$T/events.log" <<'PY' &
import sys, http.server
port, log = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0)); b = self.rfile.read(n)
        open(log, 'ab').write(b + b"\n"); self.send_response(204); self.end_headers()
http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()
PY
SINK=$!
printf 'hook http://127.0.0.1:%s/\n' "$PW" > "$T/targets"
trap 'kill $SINK 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"

cat > "$T/hooks.lua" <<'LUA'
function on_mesh_register(n)
    if n.hostname == "denied" then return false end
    if n.hostname == "vip" then return true end
    if n.hostname == "waits" then return "pending" end
end
function on_mesh_node(name, event)
    socketley.log("HOOK node " .. name .. " " .. event)
    if name == "autotag" and event == "online" then
        socketley.mesh.tag("home", "autotag", "tag:auto", function(ok, err) socketley.log("HOOK tag " .. tostring(ok) .. " " .. tostring(err)) end)
    end
end
function on_mesh_policy(ok, err) socketley.log("HOOK policy " .. tostring(ok) .. " " .. tostring(err)) end
LUA
printf 'function on_mesh_peer(name, event) socketley.log("HOOK peer " .. name .. " " .. event) end\n' > "$T/peer.lua"
"$BIN" create mesh home --mode control -p "$PC" --stun 0 --device-approval --prefixes 100.72.0.0/16,fd7a:115c:a1e0:77::/64 --lua "$T/hooks.lua" --notify-targets "$T/targets" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" home key create --reusable --preapproved 2>&1)
KP=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh a --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname a -p 41691 --hub 127.0.0.1:41691 --no-dns --lua "$T/peer.lua" -s >/dev/null 2>&1
"$BIN" create mesh b --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname b -p 41692 --no-dns -s >/dev/null 2>&1
running() { for _ in $(seq 1 100); do "$BIN" "$1" peers 2>/dev/null | head -1 | grep -q " $2 " && return 0; sleep 0.1; done; return 1; }
running a running; running b running
AA=$("$BIN" a peers | head -1 | awk '{print $6}'); AB=$("$BIN" b peers | head -1 | awk '{print $6}')
W=$(find "$T" -path '*mesh/a/whois' | head -1)
in_file() { for _ in $(seq 1 50); do grep -q "$1" "$W" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
not_in_file() { for _ in $(seq 1 50); do grep -q "$1" "$W" 2>/dev/null || return 0; sleep 0.1; done; return 1; }

# ─── the file ───
in_file "^$AB b "; r=$?
check "a's whois file holds b's address and name, and its own" '[ $r -eq 0 ] && grep -q "^$AA a " "$W" && grep -q "^range 100.72.0.0/16" "$W"' "$(cat "$W" 2>&1)"
check "the file is this user's alone" '[ "$(stat -c %a "$W")" = 600 ]' "$(stat -c %a "$W" 2>&1)"
"$BIN" home rename b bee >/dev/null 2>&1
in_file "^$AB bee "; r=$?
check "a rename is in the file within seconds" '[ $r -eq 0 ]' "$(cat "$W")"
out=$("$BIN" home tag bee tag:db,tag:prod 2>&1); rc=$?
in_file "^$AB bee - tag:db,tag:prod"; r=$?
check "tag gives a node its tags, and they are in the file" '[ "$rc" -eq 0 ] && [ $r -eq 0 ]' "rc $rc: $out; $(cat "$W")"
check "a tagged node's key does not run out" '"$BIN" home nodes | grep -P "\tbee\t.*\tnever\ttag:db,tag:prod" >/dev/null' "$("$BIN" home nodes 2>&1)"
out=$("$BIN" home tag bee db 2>&1); rc=$?
check "tags that are none are refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"tag takes tag:<name>"* ]]' "rc $rc: $out"
"$BIN" home tag bee - >/dev/null 2>&1
check "tag - takes them away, and the key's time runs again" '"$BIN" home nodes | grep -P "\tbee\t.*\t1(79|80)d\t-" >/dev/null' "$("$BIN" home nodes 2>&1)"

# ─── an address an admin chose ───
out=$("$BIN" home address bee 100.72.9.9 2>&1); rc=$?
moved=""
for _ in $(seq 1 100); do [ "$("$BIN" b peers 2>/dev/null | head -1 | awk '{print $6}')" = 100.72.9.9 ] && moved=1 && break; sleep 0.1; done
check "address gives the node the address, which it comes back with" '[ "$rc" -eq 0 ] && [ -n "$moved" ] && ip -4 addr show dev sl-b | grep -q "inet 100.72.9.9/32"' \
    "rc $rc: $out; $("$BIN" b peers 2>&1 | head -1); $(ip -4 addr show dev sl-b 2>&1)"
in_file "^100.72.9.9 bee "; r=$?
check "and the file follows" '[ $r -eq 0 ] && ! grep -q "^$AB " "$W"' "$(cat "$W")"
out=$("$BIN" home address bee "$AA" 2>&1); rc=$?
check "another node's address is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"is outside the network"* ]]' "rc $rc: $out"
out=$("$BIN" home address bee 10.1.2.3 2>&1); rc=$?
check "and one outside the range" '[ "$rc" -ne 0 ] && [[ "$out" == *"is outside the network"* ]]' "rc $rc: $out"

# ─── socketley.mesh from a script ───
cat > "$T/ask.lua" <<'LUA'
local function row(t, key, value) for _, r in ipairs(t or {}) do if r[key] == value then return r end end end
function on_client_message(id, msg)
    local out
    if msg == "nodes" then
        local n, err = socketley.mesh.nodes("home")
        local r = row(n, "name", "bee")
        out = n and (#n .. " " .. tostring(r and r.address) .. " " .. tostring(r and r.state)) or ("err " .. tostring(err))
    elseif msg == "peers" then
        local p, err = socketley.mesh.peers("a")
        local r = row(p, "name", "bee")
        out = p and (#p .. " " .. tostring(r and r.address)) or ("err " .. tostring(err))
    elseif msg == "whois" then
        local w, err = socketley.mesh.whois("a", "100.72.9.9")
        out = w and (w.name .. " " .. w.address .. " " .. w.what) or ("err " .. tostring(err))
    elseif msg == "nobody" then
        local w, err = socketley.mesh.whois("a", "100.72.200.200")
        out = w and "found" or ("nil: " .. tostring(err))
    elseif msg == "show" then
        local s, err = socketley.mesh.show("home", "bee")
        out = s and (s.name .. " " .. s.address .. " " .. s.state .. " " .. #s.endpoints) or ("err " .. tostring(err))
    elseif msg == "approve" then
        local okay, err = socketley.mesh.approve("home", "bee")
        out = okay and "approved" or ("nil: " .. tostring(err))
    elseif msg == "member" then
        local conf, err = socketley.mesh.member_add("home", "phone", {hub = "a"})
        out = conf and "added" or ("nil: " .. tostring(err))
    elseif msg == "break" then
        local w, err = socketley.mesh.whois("a", "x\nexpire\na")
        out = w and "taken" or ("nil: " .. tostring(err))
    elseif msg == "nowhere" then
        local n, err = socketley.mesh.nodes("nosuchmesh")
        out = n and "found" or ("nil: " .. tostring(err))
    end
    self.send(id, out or "?")
end
LUA
"$BIN" create server ask -p "$PL" --lua "$T/ask.lua" -s >/dev/null 2>&1
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$PL) 2>/dev/null && break; sleep 0.1; done
ask() { python3 -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5); s.settimeout(5)
s.sendall(sys.argv[2].encode() + b"\n")
print(s.recv(4096).decode().strip())' "$PL" "$1" 2>&1; }
check "nodes is rows by column: both nodes, bee with its address and state" '[ "$(ask nodes)" = "2 100.72.9.9 online" ]' "$(ask nodes)"
check "peers of a node the same" '[ "$(ask peers)" = "1 100.72.9.9" ]' "$(ask peers)"
check "whois is a table" '[ "$(ask whois)" = "bee 100.72.9.9 node" ]' "$(ask whois)"
check "an address nobody has is nil and the node's sentence" '[[ "$(ask nobody)" == "nil: "* ]]' "$(ask nobody)"
check "show is a table with the endpoints as a list" '[[ "$(ask show)" =~ ^bee\ 100\.72\.9\.9\ online\ [0-9] ]]' "$(ask show)"
check "a runtime that is not there is nil and why" '[[ "$(ask nowhere)" == "nil: no runtime of that name"* ]]' "$(ask nowhere)"
check "a line break in a word is refused before anything is sent" '[[ "$(ask break)" == "nil: usage: socketley.mesh.whois"* ]]' "$(ask break)"
check "another runtime's script may not change the network: approve is refused, naming whose it is" \
    '[[ "$(ask approve)" == "nil: socketley.mesh: only the script of the coordination itself"* ]]' "$(ask approve)"
check "nor add a member" '[[ "$(ask member)" == "nil: socketley.mesh: only the script"* ]] && ! "$BIN" home member list | grep -q phone' "$(ask member)"

# ─── the coordination's own script: who joins, and what it is told ───
join() { "$BIN" create mesh "$1" --mode node --to "http://127.0.0.1:$PC" --join "$2" --hostname "$1" -p "$3" --no-dns -s >/dev/null 2>&1; }
said() { for _ in $(seq 1 50); do grep -q "$1" "$SOCKETLEY_DLOG" && return 0; sleep 0.1; done; return 1; }
join vip "$KP" 41693
running vip running; r=$?
check "on_mesh_register returning true lets a machine in that would have waited for an admin" '[ $r -eq 0 ]' "$("$BIN" vip peers 2>&1 | head -1)"
join denied "$K" 41694
running denied refused; r=$?
check "returning false refuses it, saying whose word it was" '[ $r -eq 0 ] && "$BIN" denied peers | head -1 | grep -q "on_mesh_register"' "$("$BIN" denied peers 2>&1 | head -1)"
check "and it is no node of the network" '! "$BIN" home nodes | grep -q denied' "$("$BIN" home nodes 2>&1)"
join waits "$K" 41695
running waits pending; r=$?
check "returning pending holds a machine its key would have let in" '[ $r -eq 0 ]' "$("$BIN" waits peers 2>&1 | head -1)"
"$BIN" home approve waits >/dev/null 2>&1
said "HOOK node waits approved"; r=$?
check "on_mesh_node is told of the approval" '[ $r -eq 0 ]' "$(grep HOOK "$SOCKETLEY_DLOG" | tail -5)"
join autotag "$K" 41696
running autotag running
said "HOOK node autotag online"; r=$?
check "and of a node that comes online" '[ $r -eq 0 ]' "$(grep HOOK "$SOCKETLEY_DLOG" | tail -5)"
tagged=""
for _ in $(seq 1 50); do "$BIN" home nodes | grep -P "\tautotag\t.*\ttag:auto" >/dev/null && tagged=1 && break; sleep 0.1; done
check "the coordination's own script tags the node from its hook" '[ -n "$tagged" ]' "$("$BIN" home nodes 2>&1); $(grep 'HOOK tag' "$SOCKETLEY_DLOG")"
"$BIN" stop autotag >/dev/null 2>&1
said "HOOK node autotag offline"; r=$?
check "and is told when the node goes" '[ $r -eq 0 ]' "$(grep HOOK "$SOCKETLEY_DLOG" | tail -5)"
printf '{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}\n' > "$T/ok.hujson"
printf '{"acls": [{"action": "accept" "src": ["*"]}]}\n' > "$T/broken.hujson"
"$BIN" home policy set "$T/ok.hujson" >/dev/null 2>&1
"$BIN" home policy set "$T/broken.hujson" >/dev/null 2>&1
said "HOOK policy true"; r1=$?
said "HOOK policy false line 1"; r2=$?
check "on_mesh_policy is told of rules taken and of rules refused, with why" '[ $r1 -eq 0 ] && [ $r2 -eq 0 ]' "$(grep 'HOOK policy' "$SOCKETLEY_DLOG")"
told() { for _ in $(seq 1 100); do grep -q "$1" "$T/events.log" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
told '"event":"node.pending","network":"home".*"node":"waits"'; r1=$?
told '"event":"policy.refused","network":"home".*"why":"line 1'; r2=$?
check "--notify-targets is told of a device that waits for approval and of rules refused" '[ $r1 -eq 0 ] && [ $r2 -eq 0 ]' "$(cat "$T/events.log" 2>&1)"
"$BIN" home policy clear >/dev/null 2>&1
said "HOOK peer bee up\|HOOK peer b up"; r=$?
check "a node's on_mesh_peer is told of a peer that came" '[ $r -eq 0 ]' "$(grep 'HOOK peer' "$SOCKETLEY_DLOG" | tail -5)"
"$BIN" create mesh c --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname cee -p 41697 --no-dns -s >/dev/null 2>&1
running c running
in_file " cee "

# ─── a node's own edit of its name and tags, with no policy in force ───
"$BIN" edit c --hostname sea --tags tag:edited >/dev/null 2>&1
in_file " sea - tag:edited"; r=$?
check "a node's edit of --hostname and --tags reaches the coordination and the other nodes' files" '[ $r -eq 0 ] && "$BIN" home nodes | grep -qP "\tsea\t.*\ttag:edited"' \
    "$("$BIN" home nodes 2>&1); $(cat "$W")"
"$BIN" home rename sea cee >/dev/null 2>&1
"$BIN" stop c >/dev/null 2>&1; "$BIN" start c >/dev/null 2>&1
running c running
check "a name an admin gave afterwards stays over the node's restart" '"$BIN" home nodes | grep -qP "\tcee\t" && ! "$BIN" home nodes | grep -qP "\tsea\t"' "$("$BIN" home nodes 2>&1)"

# ─── a node that goes ───
"$BIN" home forget cee >/dev/null 2>&1
not_in_file " cee "; r=$?
check "a node removed is out of the file" '[ $r -eq 0 ]' "$(cat "$W")"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
