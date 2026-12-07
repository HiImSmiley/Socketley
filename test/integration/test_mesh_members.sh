#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemons, sockets and a port window
# Integration test: a mesh runtime's static members, devices that run WireGuard without socketley, given a
# configuration once and reaching the network through a hub, with wg-quick standing in for a phone's app.
#
# What each check would catch:
#   * a policy a static member cannot hold itself not held by its hub: a port of the member no rule names reached
#     through the hub, or the member's own packets to another node dropped at the hub
#   * a member's prefixes not carried by its hub, or a default route or the network's own range taken as one
#   * a rotated member's old key still let in at its hub, or its new configuration not working
#   * a configuration wg-quick does not take: `wg-quick up` on what `member add` printed, and `wg setconf` on what
#     `wg-quick strip` makes of it
#   * the hub not given the member as a peer, or the member not given the hub: a ping from the member's address to the
#     hub's, and back, with WireGuard's own handshake in `wg show`
#   * a hub that does not forward: a ping from the member to a node that is no hub, through the hub
#   * the QR code not the configuration: zbarimg reads the terminal's code back to the same text
#   * a member's link handed out twice, or a key kept: the link answers once and then 404, and the coordination's
#     registry holds the member's public key and no private one
#   * a member whose app made its key given a PrivateKey line anyway
# SKIP without wireguard-tools; the QR part without zbarimg.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh runtime's static members ==="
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

echo "=== Integration: a mesh runtime's static members ==="
ip link set lo up
if ! command -v wg >/dev/null 2>&1 || ! command -v wg-quick >/dev/null 2>&1; then
    echo "  SKIP: no wireguard-tools (wg, wg-quick)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
# The script itself, run by bash: Ubuntu's AppArmor profile for wg-quick, which attaches to the program, reads a
# configuration only from /etc/wireguard, and this test's are in its own directory.
WGQ=$(command -v wg-quick)
wgq() { bash "$WGQ" "$@"; }

daemon_isolate meshmembers
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1965))
unset SOCKETLEY_CONFIG

# The member's network: a namespace with a veth to this one, where the hub's endpoint is.
unshare -n sleep 100000 &
NSM=$!
# A node that is no hub, on a network of its own behind this one.
unshare -n sleep 100000 &
NSC=$!
sleep 0.2
inm() { nsenter -t "$NSM" -n -- "$@"; }
inc() { nsenter -t "$NSC" -n -- "$@"; }
ip link add vm0 type veth peer name vm1 netns "/proc/$NSM/ns/net"
ip addr add 10.9.0.1/24 dev vm0; ip link set vm0 up
inm ip link set lo up; inm ip addr add 10.9.0.2/24 dev vm1; inm ip link set vm1 up
ip link add vc0 type veth peer name vc1 netns "/proc/$NSC/ns/net"
ip addr add 10.8.0.1/24 dev vc0; ip link set vc0 up
inc ip link set lo up; inc ip addr add 10.8.0.2/24 dev vc1; inc ip link set vc1 up
inc ip route add default via 10.8.0.1
# No ip_forward set here: the hub sets it, and the member reaching c through it is the proof.

TMPC=$(mktemp -d /tmp/socketley-meshc-XXXXXX)
mkdir -p "$TMPC/home"
ccli() { inc env HOME="$TMPC/home" SOCKETLEY_SOCKET="$TMPC/daemon.sock" "$BIN" "$@"; }
DPIDC=""
cleanup() {
    inm bash "$WGQ" down "$T/phone/wgm.conf" >/dev/null 2>&1
    [ -n "$DPIDC" ] && kill "$DPIDC" 2>/dev/null
    daemon_sweep "$TMPC/daemon.sock" 2>/dev/null
    kill "$NSM" "$NSC" 2>/dev/null
    rm -rf "$TMPC"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
inc env HOME="$TMPC/home" SOCKETLEY_SOCKET="$TMPC/daemon.sock" "$BIN" daemon >>"$TMPC/daemon.log" 2>&1 &
DPIDC=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPC/daemon.log" 2>/dev/null && break; sleep 0.1; done

"$BIN" create mesh home --mode control -p "$PC" --bind 10.8.0.1 -s >/dev/null 2>&1
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh h --mode node --to "http://10.8.0.1:$PC" --join "$K" --hostname hub --hub 10.9.0.1:41641 -s >/dev/null 2>&1
ccli create mesh c --mode node --to "http://10.8.0.1:$PC" --join "$K" --hostname cee -p 41650 -s >/dev/null 2>&1
running() { for _ in $(seq 1 100); do "$@" peers 2>/dev/null | head -1 | grep -q " running " && return 0; sleep 0.1; done; return 1; }
running "$BIN" h; r=$?; check "the hub links" '[ $r -eq 0 ]' "$("$BIN" h peers 2>&1 | head -1)"
running ccli c; r=$?; check "the node that is no hub links" '[ $r -eq 0 ]' "$(ccli c peers 2>&1 | head -1)"
AH=$("$BIN" h peers | head -1 | awk '{print $6}')
AC=$(ccli c peers | head -1 | awk '{print $6}')

# ─── a member with a key the coordination made, as wg-quick reads it ───
mkdir -p "$T/phone"
"$BIN" home member add phone --keepalive 25 > "$T/phone/wgm.conf" 2>&1
check "member add prints a configuration" 'grep -q "^\[Interface\]" "$T/phone/wgm.conf" && grep -q "^PrivateKey = " "$T/phone/wgm.conf"' \
    "$(cat "$T/phone/wgm.conf")"
check "its hub is the peer, at the hub's address" 'grep -qx "Endpoint = 10.9.0.1:41641" "$T/phone/wgm.conf"'
AM=$(sed -n 's/^Address = \([0-9.]*\)\/32.*/\1/p' "$T/phone/wgm.conf")
check "wg setconf takes what wg-quick strip makes of it" \
    'ip link add wgs type wireguard && wg setconf wgs <(wgq strip "$T/phone/wgm.conf") && ip link del wgs' \
    "$(wgq strip "$T/phone/wgm.conf" 2>&1)"
check "its DNS is the hub's stub, searched under the network's suffix" 'grep -qx "DNS = $AH, home.internal" "$T/phone/wgm.conf"' \
    "$(grep DNS "$T/phone/wgm.conf")"
chmod 600 "$T/phone/wgm.conf"
# wg-quick gives a DNS line to resolvconf, here one that writes down what it is given, not the machine's.
mkdir -p "$T/bin"
printf '#!/bin/sh\necho "$*" >> "%s/resolvconf.log"; [ "$1" = -a ] && cat >> "%s/resolvconf.log"; exit 0\n' "$T" "$T" > "$T/bin/resolvconf"
chmod +x "$T/bin/resolvconf"
inm env PATH="$T/bin:$PATH" bash "$WGQ" up "$T/phone/wgm.conf" >"$T/phone/up.out" 2>&1
check "wg-quick brings the member up" 'inm wg show wgm >/dev/null 2>&1' "$(cat "$T/phone/up.out")"
# The member's line by its name and address; its PATH is "member" until it shakes hands, then the way it came.
hubpeer() { for _ in $(seq 1 100); do "$BIN" h peers 2>/dev/null | awk -F'\t' -v a="$AM" '$1 == "phone" && $2 == a {f = 1} END {exit !f}' && return 0; sleep 0.1; done; return 1; }
hubpeer; r=$?; check "the hub's netmap holds the member" '[ $r -eq 0 ]' "$("$BIN" h peers 2>&1)"
check "the member reaches the hub's address" 'inm ping -c 3 -W 2 "$AH" >/dev/null 2>&1' "$(inm ping -c 1 -W 2 "$AH" 2>&1 | tail -2)"
check "and WireGuard says it shook hands" '[ -n "$(inm wg show wgm latest-handshakes | awk "{print \$2}" | grep -v "^0$")" ]'
check "the hub reaches the member back" 'ping -c 3 -W 2 -I "$AH" "$AM" >/dev/null 2>&1'
cpeer() { for _ in $(seq 1 100); do ccli c peers 2>/dev/null | grep -q "$AH" && return 0; sleep 0.1; done; return 1; }
cpeer
check "the member reaches a node that is no hub, through the hub" 'inm ping -c 3 -W 3 "$AC" >/dev/null 2>&1' \
    "$(inm ping -c 1 -W 3 "$AC" 2>&1 | tail -2); $(ccli c peers 2>&1); $("$BIN" h peers 2>&1)"
REG=$(find "$T" -path '*mesh/home/registry' 2>/dev/null | head -1)
PRIV=$(sed -n 's/^PrivateKey = //p' "$T/phone/wgm.conf")
PUB=$(printf '%s' "$PRIV" | wg pubkey)
check "the coordination keeps the member's public key and no private one" \
    '[ -n "$REG" ] && cat "$REG" "$REG.journal" | grep -a -q "member .* phone .* $PUB " && ! cat "$REG" "$REG.journal" | grep -a -qF "$PRIV"' "registry: $REG"

# ─── a policy: the hub holds for the member what the member cannot hold itself ───
serve() {   # serve <address> <port>...: in the namespace of the command before it
    python3 -c '
import socket, sys, threading
def serve(addr, port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((addr, port)); s.listen(64)
    while True:
        c, _ = s.accept(); c.sendall(b"hi"); c.close()
for p in sys.argv[2:]:
    threading.Thread(target=serve, args=(sys.argv[1], int(p)), daemon=True).start()
threading.Event().wait()' "$@"; }
inm bash -c "$(declare -f serve); serve $AM 8080 8081" &
SV="$!"
serve "$AH" 9090 9091 &
SV="$SV $!"
inc bash -c "$(declare -f serve); serve $AC 7070 7071" &
SV="$SV $!"
sleep 0.5
tcp() { local secs=$1 host=$2 port=$3; shift 3
    for _ in $(seq 1 "$secs"); do "$@" timeout 2 python3 -c "import socket,sys; s=socket.create_connection((sys.argv[1], int(sys.argv[2])), 1.5); assert s.recv(2)==b'hi'" "$host" "$port" 2>/dev/null && return 0; sleep 0.5; done
    return 1; }
check "with no policy the node behind the hub reaches both of the member's ports" 'tcp 20 "$AM" 8080 inc && tcp 4 "$AM" 8081 inc' ""
cat > "$T/members.hujson" <<POLICY
{
  "acls": [
    {"action": "accept", "src": ["$AC"], "dst": ["$AM:8080"], "proto": "tcp"},
    {"action": "accept", "src": ["$AM"], "dst": ["$AH:9090", "$AC:7070"], "proto": "tcp"},
  ],
}
POLICY
out=$("$BIN" home policy set "$T/members.hujson" 2>&1)
check "a policy naming the member is set" '[ "$out" = "the policy is in force" ]' "$out"
for _ in $(seq 1 100); do [ "$("$BIN" stats h 2>/dev/null | sed -n 's/^filter://p')" = policy ] && break; sleep 0.1; done
tbl=$(nft list table inet socketley_mesh_h 2>&1)
check "the hub holds a pair of sets for its member" 'grep -q "set m0_4" <<<"$tbl" && grep -q "ip daddr $AM .*@m0_4 accept" <<<"$tbl"' "$tbl"
check "a node reaches the member's port the policy names, through the hub" 'tcp 20 "$AM" 8080 inc' "$(nft list table inet socketley_mesh_h 2>&1 | tail -20)"
check "and not the member's other port, which the member could not have refused" '! tcp 2 "$AM" 8081 inc' ""
check "the member reaches the hub's port the policy names" 'tcp 10 "$AH" 9090 inm' ""
check "and not the hub's other port" '! tcp 2 "$AH" 9091 inm' ""
check "the member reaches the other node's port through the hub" 'tcp 10 "$AC" 7070 inm' "$(ccli stats c 2>&1 | grep filter)"
check "and not that node's other port, which that node refuses" '! tcp 2 "$AC" 7071 inm' ""
"$BIN" home policy clear >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$("$BIN" stats h 2>/dev/null | sed -n 's/^filter://p')" = open ] && break; sleep 0.1; done
check "with the policy cleared the member's other port is reached again" 'tcp 20 "$AM" 8081 inc' ""
kill $SV 2>/dev/null

# ─── a new key for a member, and another hub ───
OLDPUB=$PUB
"$BIN" home member rotate phone > "$T/phone/new.conf" 2>&1; rc=$?
NEWPUB=$(sed -n 's/^PrivateKey = //p' "$T/phone/new.conf" | wg pubkey 2>/dev/null)
check "member rotate gives a configuration with a new key and the address it had" \
    '[ "$rc" -eq 0 ] && [ -n "$NEWPUB" ] && [ "$NEWPUB" != "$OLDPUB" ] && grep -q "^Address = $AM/32" "$T/phone/new.conf"' "$(cat "$T/phone/new.conf")"
gone=""
hubkeys() { wg_dump sl-h "$BIN" h | cut -f1; }
for _ in $(seq 1 50); do hubkeys | grep -qF "$OLDPUB" || { gone=1; break; }; sleep 0.1; done
check "the hub drops the old key at once and holds the new one" '[ -n "$gone" ] && hubkeys | grep -qF "$NEWPUB"' "$(hubkeys 2>&1)"
check "the old configuration reaches the hub no more" '! inm ping -c 2 -W 1 "$AH" >/dev/null 2>&1' ""
inm env PATH="$T/bin:$PATH" bash "$WGQ" down "$T/phone/wgm.conf" >/dev/null 2>&1
cp "$T/phone/new.conf" "$T/phone/wgm.conf"; chmod 600 "$T/phone/wgm.conf"
inm env PATH="$T/bin:$PATH" bash "$WGQ" up "$T/phone/wgm.conf" >/dev/null 2>&1
check "the new one does" 'inm ping -c 3 -W 2 "$AH" >/dev/null 2>&1' "$(inm wg show wgm 2>&1)"
out=$("$BIN" home member set phone --hub hub 2>&1); rc=$?
check "member set --hub names the peer the app is to hold" '[ "$rc" -eq 0 ] && grep -qx "Endpoint = 10.9.0.1:41641" <<<"$out" && grep -q "^PublicKey = " <<<"$out"' "rc $rc: $out"
out=$("$BIN" home member set phone --hub cee 2>&1); rc=$?
check "a node that is no hub is refused as one" '[ "$rc" -ne 0 ] && [[ "$out" == *"no node named cee is a hub"* ]]' "rc $rc: $out"

# ─── a member that is a router: the prefixes behind it ───
out=$("$BIN" home member add fritz --routes 192.168.178.0/24 --public-key "$(wg genkey | wg pubkey)" 2>&1); rc=$?
check "a member is added with the prefix behind it" '[ "$rc" -eq 0 ] && grep -q "^\[Peer\]" <<<"$out"' "rc $rc: $out"
held=""
for _ in $(seq 1 50); do wg_dump sl-h "$BIN" h | cut -f4 | grep -q "192.168.178.0/24" && held=1 && break; sleep 0.1; done
check "its hub holds the prefix for it, as allowed addresses and as a route of its table" \
    '[ -n "$held" ] && ip route show table all | grep -q "192.168.178.0/24 dev sl-h"' "$(wg_dump sl-h "$BIN" h | cut -f1,4 2>&1); $(ip route show table all | grep 178)"
out=$("$BIN" home member add bad --routes 0.0.0.0/0 2>&1); rc=$?
check "a member's routes take no default route" '[ "$rc" -ne 0 ] && [[ "$out" == *"no default route"* ]]' "rc $rc: $out"
out=$("$BIN" home member add bad --routes "${AH%.*.*}.0.0/16" 2>&1); rc=$?
check "nor the network's own range" '[ "$rc" -ne 0 ] && [[ "$out" == *"none of the network"* ]]' "rc $rc: $out"

# ─── a member whose app made its own key ───
OWN=$(wg genkey | wg pubkey)
out=$("$BIN" home member add laptop --public-key "$OWN" 2>&1)
check "a member with its own key gets no PrivateKey line" '! grep -q PrivateKey <<<"$out" && grep -q "^\[Peer\]" <<<"$out"' "$out"

# ─── the QR code ───
if command -v zbarimg >/dev/null 2>&1; then
    "$BIN" home member add tablet --format qr > "$T/qr.txt" 2>&1
    python3 - "$T/qr.txt" "$T/qr.pbm" <<'PY'
import sys
rows = []
for line in open(sys.argv[1], encoding="utf-8").read().splitlines():
    if not line:
        continue
    top, bottom = [], []
    for ch in line:
        # A light module is drawn, a dark one left blank, two rows of modules to a character.
        t = ch in ("█", "▀")
        b = ch in ("█", "▄")
        top.append(0 if t else 1)
        bottom.append(0 if b else 1)
    rows += [top, bottom]
w = max(len(r) for r in rows)
scale = 4
with open(sys.argv[2], "w") as f:
    f.write("P1\n%d %d\n" % (w * scale + 16, len(rows) * scale + 16))
    pad = [0] * (w * scale + 16)
    for _ in range(8): f.write(" ".join(map(str, pad)) + "\n")
    for r in rows:
        line = [0] * 8 + [v for v in r for _ in range(scale)] + [0] * 8
        for _ in range(scale): f.write(" ".join(map(str, line)) + "\n")
    for _ in range(8): f.write(" ".join(map(str, pad)) + "\n")
PY
    decoded=$(zbarimg -q --raw "$T/qr.pbm" 2>&1)
    check "zbarimg reads the QR code back to a configuration" 'grep -q "^\[Interface\]" <<<"$decoded" && grep -q "^Endpoint = 10.9.0.1:41641" <<<"$decoded"' \
        "$decoded"
    check "and the configuration it reads is one wg-quick takes" \
        'printf "%s\n" "$decoded" > "$T/qrm.conf" && wgq strip "$T/qrm.conf" >/dev/null 2>&1'
else
    echo "  (no zbarimg: the QR code is not read back)"
fi

# ─── a link that answers once ───
L=$("$BIN" home member add watch --link 2>&1)
check "--link gives the coordination's address of the configuration" '[[ "$L" == http://127.0.0.1:$PC/.mesh/wg/* ]]' "$L"
# The coordination listens on 10.8.0.1 in this test.
L=${L/127.0.0.1/10.8.0.1}
first=$(curl -s -w '\n%{http_code}' "$L")
second=$(curl -s -o /dev/null -w '%{http_code}' "$L")
check "the link answers the configuration once" '[[ "$(tail -1 <<<"$first")" == 200 ]] && grep -q "^\[Interface\]" <<<"$first"' "$first"
check "and then nothing" '[ "$second" = 404 ]' "second: $second"

check "member list names the members and their hub" '"$BIN" home member list | grep -q "^phone.*hub"' "$("$BIN" home member list 2>&1)"
"$BIN" home member remove phone >/dev/null 2>&1
gone() { for _ in $(seq 1 100); do "$BIN" h peers 2>/dev/null | grep -q "$AM" || return 0; sleep 0.1; done; return 1; }
gone; r=$?; check "a removed member leaves its hub's peers" '[ $r -eq 0 ]' "$("$BIN" h peers 2>&1)"
check "and reaches nothing after" '! inm ping -c 2 -W 1 "$AH" >/dev/null 2>&1'

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
