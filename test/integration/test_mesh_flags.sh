#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: a mesh runtime's flags -- each refused with its sentence where its value is none, a coordination's
# refused at a node and a node's at a coordination, all of them kept over a daemon restart, --test making nothing, and
# what an edit changes in a running runtime without starting it again.
#
# What each check would catch:
#   * a tag the node's key carries refused when the node asks for it too
#   * a value that is none taken: a port, duration, range, MTU, tag, interface name, hub or path
#   * a flag of the other mode taken silently, where it would do nothing
#   * a flag lost when the daemon starts again
#   * --test making the runtime it only checks
#   * an ephemeral key's node kept for ever, forgotten while it runs, or its address held back from the next run
#   * an edit of --key-expiry, --device-approval, --acl, --mtu, --no-dns, --hostname, --tags or --exit-node needing a restart, or one of another flag
#     taken by a running runtime that would not act on it
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh runtime's flags ==="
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

echo "=== Integration: a mesh runtime's flags ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshflags
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1985)); PX=$((SL_PORT_BASE + 1986)); PS=$((SL_PORT_BASE + 1987))
unset SOCKETLEY_CONFIG
cat > "$T/resolvectl" <<EOF
#!/bin/sh
echo "\$*" >> "$T/resolvectl.log"
EOF
chmod +x "$T/resolvectl"
trap 'daemon_stop' EXIT
export SOCKETLEY_RESOLVECTL="$T/resolvectl"
# An ephemeral node is forgotten three seconds after it was last linked here, not thirty minutes.
export SOCKETLEY_MESH_EPHEMERAL_S=3
daemon_start "$BIN"

# ─── values that are none, each with its sentence ───
refused() {   # refused <what> <words of the answer> <create arguments...>
    local what=$1 want=$2 out rc; shift 2
    out=$("$BIN" create mesh bad "$@" 2>&1); rc=$?
    "$BIN" remove bad >/dev/null 2>&1
    check "$what is refused, saying why" '[ "$rc" -ne 0 ] && [[ "$out" == *"$want"* ]]' "rc $rc: $out"
}
C=(--mode control -p "$PX")
N=(--mode node --to "http://127.0.0.1:$PC" --join k.s.k)
refused "--mode that is none of the three" "--mode requires control, node or relay" --mode relaying
refused "a coordination without -p" "a coordination needs -p" --mode control
refused "--stun that is no port" "--stun requires the UDP port" "${C[@]}" --stun 70000
refused "--key-expiry that is no duration" "--key-expiry requires how long" "${C[@]}" --key-expiry soon
refused "--prefixes outside 100.64.0.0/10" "--prefixes takes one range of 100.64.0.0/10" "${C[@]}" --prefixes 10.0.0.0/8,fd00::/64
refused "a node's --hub at a coordination" "are a node's; this is a coordination" "${C[@]}" --hub vps.example.com:41641
refused "a node's --no-dns at a coordination" "are a node's; this is a coordination" "${C[@]}" --no-dns
refused "a node's --mtu at a coordination" "are a node's; this is a coordination" "${C[@]}" --mtu 1400
refused "a node without --to" "a node needs --to" --mode node --join k.s.k
refused "a node without --join" "needs --join" --mode node --to "http://127.0.0.1:$PC"
refused "--mtu below 1280" "--mtu requires a size from 1280 to 65535" "${N[@]}" --mtu 576
refused "--tags that are no tags" "--tags takes tag:<name>" "${N[@]}" --tags web
refused "--interface past 15 bytes" "--interface is a name of at most 15 bytes" "${N[@]}" --interface a-very-long-interface
refused "--hub that is no host:port" "--hub takes the host:port" "${N[@]}" --hub nowhere
refused "a coordination's --stun at a node" "are a coordination's; this is a node" "${N[@]}" --stun 3478
refused "a coordination's --device-approval at a node" "are a coordination's; this is a node" "${N[@]}" --device-approval
refused "a coordination's --acl at a node" "are a coordination's; this is a node" "${N[@]}" --acl /etc/rules.hujson
refused "--bind at a node" "a node takes no --bind" "${N[@]}" --bind 127.0.0.1

# ─── --test makes nothing ───
out=$("$BIN" create mesh dry --mode control -p "$PX" --key-expiry 30d --test 2>&1); rc=$?
check "--test of flags that read is no error" '[ "$rc" -eq 0 ]' "rc $rc: $out"
check "and makes no runtime" '! "$BIN" ls 2>/dev/null | grep -q " dry "' "$("$BIN" ls 2>&1)"
out=$("$BIN" create mesh dry --mode control -p "$PX" --key-expiry soon --test 2>&1); rc=$?
check "--test of a flag that does not read says so" '[ "$rc" -ne 0 ] && [[ "$out" == *"--key-expiry requires"* ]]' "rc $rc: $out"

# ─── kept over the daemon's restart ───
refused "a node's --exit-node at a coordination" "are a node's; this is a coordination" "${C[@]}" --exit-node home
refused "--advertise-exit-node with --exit-node" "do not go together" "${N[@]}" --advertise-exit-node --exit-node home
refused "--advertise-exit-node with --no-snat" "do not go together" "${N[@]}" --advertise-routes 10.9.0.0/24 --no-snat --advertise-exit-node
refused "--exit-node that is no name" "takes a node's name" "${N[@]}" --exit-node Not_A_Name
printf '{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}\n' > "$T/rules.hujson"
"$BIN" create mesh home --mode control -p "$PC" --stun "$PS" --key-expiry 30d --device-approval \
    --prefixes 100.71.0.0/16,fd7a:115c:a1e0:ab12::/64 --acl "$T/rules.hujson" --domain mesh.example.com -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" home key create --reusable --preapproved --tags tag:lab 2>&1)
"$BIN" create mesh n --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname flagged --interface sl-flags \
    --mtu 1380 --tags tag:lab --hub 127.0.0.1:41681 -p 41681 --no-dns -s >/dev/null 2>&1
shown() { "$BIN" show "$1" 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(" ".join("%s=%s" % (k, d.get(k)) for k in sys.argv[1:]))' "${@:2}"; }
want_home="mode=control port=$PC stun=$PS key_expiry=2592000 device_approval=True prefixes=100.71.0.0/16,fd7a:115c:a1e0:ab12::/64 acl=$T/rules.hujson"
want_n="mode=node to=http://127.0.0.1:$PC hostname=flagged interface=sl-flags mtu=1380 tags=tag:lab hub=127.0.0.1:41681 no_dns=True port=41681"
check "show gives a coordination's flags" '[ "$(shown home mode port stun key_expiry device_approval prefixes acl)" = "$want_home" ]' \
    "$(shown home mode port stun key_expiry device_approval prefixes acl)"
check "and a node's" '[ "$(shown n mode to hostname interface mtu tags hub no_dns port)" = "$want_n" ]' \
    "$(shown n mode to hostname interface mtu tags hub no_dns port)"
running() { for _ in $(seq 1 100); do "$BIN" "$1" peers 2>/dev/null | head -1 | grep -q " running " && return 0; sleep 0.1; done; return 1; }
running n; r=$?
check "the node runs with them: its interface, its MTU, its name and its tag" \
    '[ $r -eq 0 ] && ip link show sl-flags | grep -q "mtu 1380" && "$BIN" home nodes | grep -P "\tflagged\t.*\ttag:lab\thub 127.0.0.1:41681" >/dev/null' \
    "$("$BIN" n peers 2>&1 | head -1); $(ip link show sl-flags 2>&1 | head -1); $("$BIN" home nodes 2>&1)"
check "the coordination runs with its: the range, the STUN port, the rules" \
    '"$BIN" stats home | grep -q "^prefix4:100.71.0.0/16" && "$BIN" stats home | grep -q "^stun:$PS" && "$BIN" stats home | grep -q "^policy:in-force"' \
    "$("$BIN" stats home 2>&1 | grep -E 'prefix|stun:|policy')"
kill "$SOCKETLEY_DPID" 2>/dev/null
for _ in $(seq 1 50); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done
daemon_start "$BIN"
check "a coordination's flags are kept over the daemon's restart" '[ "$(shown home mode port stun key_expiry device_approval prefixes acl)" = "$want_home" ]' \
    "$(shown home mode port stun key_expiry device_approval prefixes acl)"
check "and a node's" '[ "$(shown n mode to hostname interface mtu tags hub no_dns port)" = "$want_n" ]' \
    "$(shown n mode to hostname interface mtu tags hub no_dns port)"
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
running n; r=$?
check "and both run again" '[ $r -eq 0 ]' "$("$BIN" n peers 2>&1 | head -1); $("$BIN" ls 2>&1)"

# ─── what an edit changes in a running runtime ───
pid_of() { "$BIN" stats "$1" 2>/dev/null | sed -n 's/^pid://p' | head -1; }
HP=$(pid_of home); NP=$(pid_of n)
out=$("$BIN" edit home --key-expiry 10d 2>&1); rc=$?
check "--key-expiry is taken by a running coordination" '[ "$rc" -eq 0 ]' "rc $rc: $out"
K2=$("$BIN" home key create --preapproved 2>&1)
"$BIN" create mesh m2 --mode node --to "http://127.0.0.1:$PC" --join "$K2" --hostname second -p 41682 --no-dns -s >/dev/null 2>&1
running m2
check "and the next node's key holds that long" '"$BIN" home nodes | grep -P "\tsecond\t.*\t(10|9)d\t" >/dev/null' "$("$BIN" home nodes 2>&1)"
printf '{"acls": [], "hosts": {"edited": "100.71.0.9"}}\n' > "$T/rules2.hujson"
out=$("$BIN" edit home --acl "$T/rules2.hujson" 2>&1); rc=$?
shows=""
for _ in $(seq 1 50); do "$BIN" home policy show 2>/dev/null | grep -q edited && shows=1 && break; sleep 0.1; done
check "--acl is taken by a running coordination: the other file's rules are in force" '[ "$rc" -eq 0 ] && [ -n "$shows" ]' \
    "rc $rc: $out; $("$BIN" home policy show 2>&1)"
check "with the worker it had" '[ "$(pid_of home)" = "$HP" ]' "$HP -> $(pid_of home)"
out=$("$BIN" edit home --stun 0 2>&1); rc=$?
check "--stun is not: the edit says a restart takes it" '[ "$rc" -ne 0 ] && [[ "$out" == *"changes a mesh runtime when it starts"*"--restart"* ]]' "rc $rc: $out"
out=$("$BIN" edit n --mtu 1400 2>&1); rc=$?
mtu=""
for _ in $(seq 1 50); do ip link show sl-flags | grep -q "mtu 1400" && mtu=1 && break; sleep 0.1; done
check "--mtu is taken by a running node: its interface has it" '[ "$rc" -eq 0 ] && [ -n "$mtu" ]' "rc $rc: $out; $(ip link show sl-flags 2>&1 | head -1)"
check "with the worker it had" '[ "$(pid_of n)" = "$NP" ]' "$NP -> $(pid_of n)"
out=$("$BIN" edit n --hostname renamed 2>&1); rc=$?
named=""
for _ in $(seq 1 100); do "$BIN" home nodes | grep -qP "\trenamed\t" && named=1 && break; sleep 0.1; done
check "--hostname is taken by a running node: the coordination knows it by the new name" '[ "$rc" -eq 0 ] && [ -n "$named" ] && ! "$BIN" home nodes | grep -qP "\tflagged\t"' \
    "rc $rc: $out; $("$BIN" home nodes 2>&1)"
check "with the worker it had" '[ "$(pid_of n)" = "$NP" ]' "$NP -> $(pid_of n)"
out=$("$BIN" edit n --tags tag:lab,tag:nobody 2>&1); rc=$?
why=""
for _ in $(seq 1 100); do why=$("$BIN" n peers 2>/dev/null | head -1); [[ "$why" == *"tagOwners do not let"* ]] && break; sleep 0.1; done
check "--tags is taken too: a tag the rules give nobody is refused by the coordination, which says so" '[ "$rc" -eq 0 ] && [[ "$why" == *"tagOwners do not let"*"tag:nobody"* ]]' "rc $rc: $out; $why"
"$BIN" edit n --tags tag:lab >/dev/null 2>&1
running n; r=$?
check "and the tags it had let it back in" '[ $r -eq 0 ]' "$("$BIN" n peers 2>&1 | head -1)"
out=$("$BIN" edit n --exit-node somebody 2>&1); rc=$?
said=""
for _ in $(seq 1 50); do said=$("$BIN" stats n | sed -n 's/^exit_node://p'); [[ "$said" == somebody* ]] && break; sleep 0.1; done
check "--exit-node is taken too: the node says whom it would send everything through, and that nobody approved it" \
    '[ "$rc" -eq 0 ] && [[ "$said" == "somebody (not approved as one"* ]] && [ "$(shown n exit_node)" = "exit_node=somebody" ]' "rc $rc: $out; $said; $(shown n exit_node)"
out=$("$BIN" edit n --exit-node none 2>&1); rc=$?
for _ in $(seq 1 50); do said=$("$BIN" stats n | sed -n 's/^exit_node://p'); [ "$said" = "-" ] && break; sleep 0.1; done
check "and none lets it go" '[ "$rc" -eq 0 ] && [ "$said" = "-" ]' "rc $rc: $out; $said"
out=$("$BIN" edit n --interface sl-other 2>&1); rc=$?
check "--interface is not: the edit says a restart takes it" '[ "$rc" -ne 0 ] && [[ "$out" == *"changes a mesh runtime when it starts"* ]]' "rc $rc: $out"
# A node that told resolved, given --no-dns: what it told is taken back.
K3=$("$BIN" home key create --preapproved 2>&1)
"$BIN" create mesh m3 --mode node --to "http://127.0.0.1:$PC" --join "$K3" --hostname third -p 41683 -s >/dev/null 2>&1
running m3
# It tells resolved once it is up and has its peers, which a parallel suite's load puts past five seconds.
for _ in $(seq 1 300); do grep -q "default-route sl-m3 false" "$T/resolvectl.log" 2>/dev/null && break; sleep 0.1; done
check "a node with DNS tells resolved its routing" 'grep -q "default-route sl-m3 false" "$T/resolvectl.log" 2>/dev/null' \
    "$(cat "$T/resolvectl.log" 2>&1 | tr '\n' '|'); $("$BIN" stats m3 2>&1 | grep -E '^(state|resolved)')"
out=$("$BIN" edit m3 --no-dns 2>&1); rc=$?
back=""
for _ in $(seq 1 50); do grep -qx "revert sl-m3" "$T/resolvectl.log" 2>/dev/null && back=1 && break; sleep 0.1; done
check "--no-dns is taken by a running node: resolved is given back what it was told" '[ "$rc" -eq 0 ] && [ -n "$back" ]' \
    "rc $rc: $out; $(cat "$T/resolvectl.log" 2>&1 | tr '\n' '|')"
for _ in $(seq 1 50); do "$BIN" stats m3 | grep -q "^resolved:left as it is" && break; sleep 0.1; done
check "and the node says resolved is left as it is" '"$BIN" stats m3 | grep -q "^resolved:left as it is"' "$("$BIN" stats m3 | grep resolved)"

# ─── an ephemeral key: a CI run's node, gone after its run ───
KE=$("$BIN" home key create --ephemeral --preapproved --reusable 2>&1)
"$BIN" create mesh e1 --mode node --to "http://127.0.0.1:$PC" --join "$KE" --hostname runner -p 41684 --no-dns -s >/dev/null 2>&1
running e1; r=$?
AE=$("$BIN" e1 peers 2>/dev/null | head -1 | awk '{print $6}')
check "a node joins with an ephemeral key" '[ $r -eq 0 ] && "$BIN" home nodes | grep -qP "\trunner\t"' "$("$BIN" e1 peers 2>&1 | head -1)"
sleep 6
check "and stays while it is linked, however long" '"$BIN" home nodes | grep -qP "\trunner\t.*\tonline\t"' "$("$BIN" home nodes 2>&1)"
"$BIN" stop e1 >/dev/null 2>&1; "$BIN" remove e1 >/dev/null 2>&1
forgot=""
for _ in $(seq 1 40); do "$BIN" home nodes | grep -qP "\trunner\t" || { forgot=1; break; }; sleep 0.5; done
check "once its run is over the coordination forgets it" '[ -n "$forgot" ]' "$("$BIN" home nodes 2>&1)"
"$BIN" create mesh e2 --mode node --to "http://127.0.0.1:$PC" --join "$KE" --hostname runner -p 41684 --no-dns -s >/dev/null 2>&1
running e2
check "and the next run has its name and its address at once" '[ -n "$AE" ] && [ "$("$BIN" e2 peers | head -1 | awk "{print \$6}")" = "$AE" ] && "$BIN" home nodes | grep -qP "\trunner\t"' \
    "$AE / $("$BIN" e2 peers 2>&1 | head -1)"

# ─── a node not linked yet: its line has every field, "-" for what it does not know ───
"$BIN" create mesh lone --mode node --to "http://127.0.0.1:$((SL_PORT_BASE + 1988))" --join "$K" --hostname lone \
    -p 41685 --no-dns -s >/dev/null 2>&1
for _ in $(seq 1 100); do head1=$("$BIN" lone peers 2>/dev/null | head -1); [[ "$head1" == "# lone "* ]] && break; sleep 0.1; done
check "a node that has no address yet says - where the address stands" \
    '[ "$(awk "{print \$3, \$6, \$7}" <<< "$head1")" = "connecting - on" ]' "$head1 / $(grep -i "'lone'" "$SOCKETLEY_DLOG" 2>/dev/null | tail -2)"
"$BIN" stop lone >/dev/null 2>&1; "$BIN" remove lone >/dev/null 2>&1

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
