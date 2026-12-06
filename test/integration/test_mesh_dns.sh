#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: a mesh node's stub DNS on its own mesh address, and systemd-resolved told of it. Three nodes of one
# coordination in this namespace; a fake resolvectl (SOCKETLEY_RESOLVECTL) writes down what it is asked, and refuses
# for the interface sl-b; a fake nameserver stands for the one resolv.conf named before, and cuts every answer short
# over UDP, giving it whole over TCP.
#
# What each check would catch:
#   * no stub, or one on the wrong address: dig @<the node's address> gets no answer
#   * names not from the netmap: a.home.internal, b.home.internal or their AAAA wrong, a PTR without its name
#   * a name under the suffix that no member has passed on rather than NXDOMAIN, which would leak it
#   * other names not passed on, or the client's ID not given back: ext.example unanswered at the stub
#   * an answer the server cut short lost: the stub deaf on TCP 53, or passing nothing on over TCP, so the client that
#     asks again over TCP, as every resolver does on TC, has no answer; an answer of 3000 bytes cut at a read's size
#   * a question over TCP left hanging when the server is gone, rather than answered SERVFAIL
#   * the coordination's --forward not reaching the nodes, or not applied: a zone's names not sent to the zone's
#     server, a server for every name not asked, resolved not told the zone or that the interface answers all names
#   * an edit of --forward needing a restart of the coordination or of a node
#   * a name an admin gave an address not answered, kept after it was taken away, or a member's name overwritten
#   * resolved not told the interface's server, its domain and no default route, or told on --no-dns
#   * a resolvectl that fails taken as done: the node saying it was told
#   * a rename not followed: the new name not answered
#   * every node sent a netmap for a change that is not its own: three netmaps for a rename two nodes see
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh node's stub DNS ==="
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

echo "=== Integration: a mesh node's stub DNS ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is needed to ask the stub"; exit 0; }

daemon_isolate meshdns
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1980)); PF=$((SL_PORT_BASE + 1981)); PF2=$((SL_PORT_BASE + 1982)); PF3=$((SL_PORT_BASE + 1983))
unset SOCKETLEY_CONFIG
python3 "$HERE/lib_fake_dns.py" "$PF" 0 tcponly ext.example=192.0.2.5 "big.example=TXT:$(printf 'x%.0s' $(seq 1 3000))" >/dev/null 2>&1 &
FAKE=$!
# The server of a zone of the company's, and one for every name, which the coordination names with --forward.
python3 "$HERE/lib_fake_dns.py" "$PF2" 0 normal host.corp.example=192.0.2.77 >/dev/null 2>&1 &
FAKE2=$!
python3 "$HERE/lib_fake_dns.py" "$PF3" 0 normal other.example=192.0.2.88 host.corp.example=192.0.2.99 >/dev/null 2>&1 &
FAKE3=$!
printf 'nameserver 127.0.0.1\noptions port:%s\n' "$PF" > "$T/resolv.conf"
cat > "$T/resolvectl" <<EOF
#!/bin/sh
echo "\$*" >> "$T/resolvectl.log"
case "\$*" in *sl-b*) exit 1 ;; esac
exit 0
EOF
chmod +x "$T/resolvectl"
trap 'kill $FAKE $FAKE2 $FAKE3 2>/dev/null; daemon_stop' EXIT
SOCKETLEY_RESOLV_CONF="$T/resolv.conf" SOCKETLEY_RESOLVECTL="$T/resolvectl" daemon_start "$BIN"

out=$("$BIN" create mesh bad --mode control -p "$PC" --forward "corp.example=not-an-address" 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--forward that names no server is refused, saying what it takes" '[ "$rc" -ne 0 ] && [[ "$out" == *"--forward requires [zone=]host[:port]"* ]]' "rc $rc: $out"
"$BIN" create mesh home --mode control -p "$PC" --forward "corp.example=127.0.0.1:$PF2" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
out=$("$BIN" create mesh bad --mode node --to "http://127.0.0.1:$PC" --join k.s.k --forward 9.9.9.9 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--forward at a node is refused: the coordination says where names go" '[ "$rc" -ne 0 ] && [[ "$out" == *"--forward is a coordination"* ]]' "rc $rc: $out"
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh a --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname a -p 41671 -s >/dev/null 2>&1
"$BIN" create mesh b --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname b -p 41672 -s >/dev/null 2>&1
"$BIN" create mesh c --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname c -p 41673 --no-dns -s >/dev/null 2>&1
addr_of() { "$BIN" "$1" peers 2>/dev/null | head -1 | awk '{print $6}'; }
# A minute, not ten seconds: under load a node's first link can wait out a reconnect backoff (1 s, then up to 30 s).
for _ in $(seq 1 600); do
    [ -n "$(addr_of a)" ] && [ "$(addr_of a)" != "-" ] && [ -n "$(addr_of b)" ] && [ "$(addr_of b)" != "-" ] &&
        "$BIN" stats a 2>/dev/null | grep -q "^dns:1" && break
    sleep 0.1
done
AA=$(addr_of a); AB=$(addr_of b)
q() { dig +time=2 +tries=1 +short "@$AA" "$@" 2>&1; }
until_answer() { for _ in $(seq 1 50); do [ "$(q "$1" "${2:-A}")" = "$3" ] && return 0; sleep 0.1; done; return 1; }
until_answer b.home.internal A "$AB"; r=$?
check "the stub on a's address answers b's name with b's address" '[ $r -eq 0 ]' "$(q b.home.internal); $("$BIN" stats a | grep dns)"
check "and its own" '[ "$(q a.home.internal)" = "$AA" ]' "$(q a.home.internal)"
AB6=$("$BIN" home nodes 2>/dev/null | awk -F'\t' '$2=="b"{print $3}' | tr ',' '\n' | grep : | head -1)
check "AAAA: b's IPv6 address" '[ -n "$(q b.home.internal AAAA)" ] && [[ "$(q b.home.internal AAAA)" == fd7a:* ]]' "$(q b.home.internal AAAA)"
check "a PTR names the member" '[ "$(q -x "$AB")" = "b.home.internal." ]' "$(q -x "$AB")"
st=$(dig +time=2 +tries=1 "@$AA" nosuch.home.internal 2>&1 | sed -n 's/.*status: \([A-Z]*\).*/\1/p')
check "a name under the suffix no member has is NXDOMAIN, not passed on" '[ "$st" = NXDOMAIN ]' "$st"
cut=$(dig +time=2 +tries=1 +notcp +ignore "@$AA" ext.example 2>&1)
check "another name is passed on to the server resolv.conf named, and its answer cut short comes back cut" \
    'grep -q "flags:.* tc" <<<"$cut" && grep -q "status: NOERROR" <<<"$cut"' "$cut; $("$BIN" stats a | grep dns)"
check "asked again over TCP, as a client does on a cut answer, it is answered whole" '[ "$(q ext.example)" = 192.0.2.5 ]' \
    "$(q ext.example); $("$BIN" stats a | grep dns)"
check "the network's own names are answered over TCP too" '[ "$(q +tcp b.home.internal)" = "$AB" ]' "$(q +tcp b.home.internal)"
big=$(q +tcp big.example TXT | tr -d '" \n' | wc -c)
check "an answer of 3000 bytes comes whole over TCP" '[ "$big" -eq 3000 ]' "$big bytes"
tcp=""
for _ in $(seq 1 30); do tcp=$("$BIN" stats a | sed -n 's/^dns_tcp://p'); [ "${tcp:-0}" -ge 3 ] && break; sleep 0.1; done
check "and the node counts what it was asked over TCP" '[ "${tcp:-0}" -ge 3 ]' "$("$BIN" stats a | grep dns)"

told=""
for _ in $(seq 1 50); do grep -q "default-route sl-a false" "$T/resolvectl.log" 2>/dev/null && told=1 && break; sleep 0.1; done
check "resolved is given a's server, its domain, and no default route" \
    '[ -n "$told" ] && grep -qx "dns sl-a $AA .*" "$T/resolvectl.log" && grep -qx "domain sl-a home.internal ~corp.example" "$T/resolvectl.log"' \
    "$(cat "$T/resolvectl.log" 2>&1)"
check "and a says so" '"$BIN" stats a | grep -q "^resolved:told: sl-a answers \*.home.internal"' "$("$BIN" stats a | grep resolved)"
for _ in $(seq 1 100); do "$BIN" stats b 2>/dev/null | grep -q "^resolved:not told" && break; sleep 0.1; done
check "b, whose resolvectl fails, says it was not told" '"$BIN" stats b | grep -q "^resolved:not told: resolvectl dns exited 1"' \
    "$("$BIN" stats b | grep -E 'resolved|^dns'); $(grep -E 'mesh b|names' "$SOCKETLEY_DLOG" | tail -3)"
# c is checked once it has its address and has passed resolved by, as a and b were waited for above.
for _ in $(seq 1 600); do
    [ -n "$(addr_of c)" ] && [ "$(addr_of c)" != "-" ] && "$BIN" stats c 2>/dev/null | grep -q "^resolved:left as it is" && break
    sleep 0.1
done
check "c with --no-dns leaves resolved as it is" '! grep -q sl-c "$T/resolvectl.log" && "$BIN" stats c | grep -q "^resolved:left as it is"' \
    "$(cat "$T/resolvectl.log"); $("$BIN" stats c | grep resolved)"
AC=$(addr_of c)
for _ in $(seq 1 50); do [ "$(dig +time=2 +tries=1 +short "@$AC" a.home.internal 2>&1)" = "$AA" ] && break; sleep 0.1; done
check "and its stub answers all the same" '[ "$(dig +time=2 +tries=1 +short "@$AC" a.home.internal)" = "$AA" ]' "$AC"
check "mesh status says where names are answered" '"$BIN" mesh status --node a | grep -q "^# dns \*.home.internal answered on $AA"' \
    "$("$BIN" mesh status --node a 2>&1 | head -4)"

# ─── names the coordination names servers for ───
check "a name of a zone the coordination names a server for goes to that server" '[ "$(q host.corp.example)" = 192.0.2.77 ]' \
    "$(q host.corp.example); $("$BIN" stats a | grep dns_ | tr '\n' ' ')"
check "over TCP too" '[ "$(q +tcp host.corp.example)" = 192.0.2.77 ]' "$(q +tcp host.corp.example)"
check "and the node says the rules it was given" '[ "$("$BIN" stats a | sed -n "s/^dns_forward://p")" = "corp.example=127.0.0.1:$PF2" ]' \
    "$("$BIN" stats a | grep dns_forward)"
check "a name of no such zone still goes to the server resolv.conf named" '[ "$(q other.example)" = "" ] && [ "$(q ext.example)" = 192.0.2.5 ]' \
    "other: $(q other.example); ext: $(q ext.example)"
# A server with no zone before it is the one for every name; one after a zone's would be that zone's second.
out=$("$BIN" edit home --forward "127.0.0.1:$PF3,corp.example=127.0.0.1:$PF2" 2>&1); rc=$?
all=""
for _ in $(seq 1 80); do [ "$(q other.example)" = 192.0.2.88 ] && all=1 && break; sleep 0.1; done
check "an edit that names a server for every other name reaches the nodes: other names go there now" '[ "$rc" -eq 0 ] && [ -n "$all" ]' \
    "rc $rc: $out; $(q other.example); $("$BIN" stats a | grep dns_forward)"
check "while the zone's names keep going to the zone's server" '[ "$(q host.corp.example)" = 192.0.2.77 ]' "$(q host.corp.example)"
told=""
for _ in $(seq 1 50); do grep -qx "default-route sl-a true" "$T/resolvectl.log" 2>/dev/null && told=1 && break; sleep 0.1; done
check "and resolved is told the interface answers every name" \
    '[ -n "$told" ] && grep -qx "domain sl-a home.internal ~corp.example ~\." "$T/resolvectl.log"' "$(tail -4 "$T/resolvectl.log" 2>&1)"
check "c with --no-dns is still left as it is" '! grep -q sl-c "$T/resolvectl.log"' "$(grep sl-c "$T/resolvectl.log")"

# ─── a name an admin gives an address that is no member's ───
out=$("$BIN" home dns-record add printer 192.168.10.20 2>&1); rc=$?
"$BIN" home dns-record add printer fd00::20 >/dev/null 2>&1
until_answer printer.home.internal A 192.168.10.20; r=$?
check "dns-record add: the name is answered by every node's stub" '[ "$rc" -eq 0 ] && [ $r -eq 0 ] && [ "$(q printer.home.internal AAAA)" = fd00::20 ]' \
    "rc $rc: $out; $(q printer.home.internal); $(q printer.home.internal AAAA)"
check "and listed" '[ "$("$BIN" home dns-record list | grep -cP "^printer\t")" = 2 ]' "$("$BIN" home dns-record list 2>&1)"
out=$("$BIN" home dns-record add a 192.168.10.21 2>&1); rc=$?
check "a member's name is not given away" '[ "$rc" -ne 0 ] && [[ "$out" == *"is a node"* ]]' "rc $rc: $out"
"$BIN" home dns-record del printer fd00::20 >/dev/null 2>&1
"$BIN" home dns-record del printer >/dev/null 2>&1
gone=""
for _ in $(seq 1 50); do [ -z "$(q printer.home.internal)" ] && gone=1 && break; sleep 0.1; done
check "dns-record del: the name is gone again" '[ -n "$gone" ] && [ "$("$BIN" home dns-record list | wc -l)" = 1 ]' "$(q printer.home.internal); $("$BIN" home dns-record list 2>&1)"

u0=$("$BIN" stats home | sed -n 's/^map_updates://p')
"$BIN" home rename b bee >/dev/null 2>&1
until_answer bee.home.internal A "$AB"; r=$?
check "a rename is answered under the new name" '[ $r -eq 0 ]' "$(q bee.home.internal)"

sleep 1.5
u1=$("$BIN" stats home | sed -n 's/^map_updates://p')
check "the rename costs a netmap for the two nodes that see another name, none for the renamed one" '[ $((u1 - u0)) -eq 2 ]' \
    "$u0 -> $u1; $("$BIN" stats home | grep map_)"

kill "$FAKE" "$FAKE3" 2>/dev/null; wait "$FAKE" "$FAKE3" 2>/dev/null
st=$(dig +time=5 +tries=1 +tcp "@$AA" gone.example 2>&1 | sed -n 's/.*status: \([A-Z]*\).*/\1/p')
check "with the server gone, a question over TCP is answered SERVFAIL, not left hanging" '[ "$st" = SERVFAIL ]' "$st"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
