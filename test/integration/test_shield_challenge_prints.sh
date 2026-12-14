#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: a proxy's --challenge raises the work for one TLS fingerprint that leaves its tasks unsolved. Many pages
# fetched over TLS by one client library from many networks, none solved, make that fingerprint's tasks harder; a client
# whose hello differs stays at the level every visitor pays.
#
# What each check would catch:
#   * a fingerprint's unsolved pages not counted, or its rise never applied to the tasks it is given
#   * the rise applied to every fingerprint, which lets one library's scanner slow every browser
#   * the rise counted per network only, which a scanner spread over many networks walks past
#
# The client is a second network namespace on a veth, since a client of this machine is never asked; its addresses are
# in eight /24s, each leaving fewer tasks unsolved than a network's own limit (20), so only the fingerprint's (50) is passed.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: --challenge raises one TLS fingerprint's work ==="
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
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
has() { if printf '%s' "$2" | grep -qE -- "$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: '$3' not in: $2"; fi; }

echo "=== Integration: --challenge raises one TLS fingerprint's work ==="
ip link set lo up
daemon_isolate shieldprints
unset SOCKETLEY_CONFIG
T=$SOCKETLEY_TMPD
PW=$((SL_PORT_BASE + 1980)); PB=$((SL_PORT_BASE + 1981))
H=10.84.0.1
unshare -n sleep 100000 &
NSB=$!
cleanup() { kill "$NSB" 2>/dev/null; wait "$NSB" 2>/dev/null; daemon_stop; }
trap cleanup EXIT
sleep 0.2
ip link add sp0 type veth peer name sp1 netns "/proc/$NSB/ns/net"
ip addr add "$H/24" dev sp0
ip link set sp0 up
ip route add 10.85.0.0/16 dev sp0
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up
SRC=(); for n in 1 2 3 4 5 6 7 8 9 10; do SRC+=("10.85.$n.2"); inb ip addr add "10.85.$n.2/32" dev sp1; done
inb ip link set sp1 up
inb ip route add "$H/32" dev sp1

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=$H" \
    -keyout "$T/k.pem" -out "$T/c.pem" >/dev/null 2>&1
daemon_start "$BIN"
mkdir -p "$T/site"; echo hello > "$T/site/index.html"
"$BIN" create web back -p "$PB" --root "$T/site" -s >/dev/null 2>&1
out=$("$BIN" create proxy site -p "$PW" --bind "$H" --backend "127.0.0.1:$PB" --tls --cert "$T/c.pem" --key "$T/k.pem" \
    --challenge -s 2>&1)
check "a proxy with TLS and --challenge is made" "$out" ""
for p in $PB $PW; do for _ in $(seq 1 50); do ss -ltn "sport = :$p" | grep -q LISTEN && break; sleep 0.1; done; done

MOZ='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
# bits SOURCE [curl args]: the bits the page asks of this client, or what it got instead.
bits() { local src=$1; shift
         inb curl -sk -m 5 --interface "$src" -A "$MOZ" -H 'Sec-Fetch-Mode: navigate' "$@" "https://$H:$PW/site/index.html" \
             | grep -o 'data-b="[0-9]*"' | grep -o '[0-9]*' || echo none; }
# The other fingerprint: TLS 1.2 with one cipher suite, where curl's own hello is TLS 1.3 with its full list.
OTHER=(--tls-max 1.2 --ciphers ECDHE-ECDSA-AES128-GCM-SHA256)
stat() { "$BIN" stats site 2>&1 | sed -n "s/^challenge_$1://p"; }

b0=$(bits "${SRC[8]}"); o0=$(bits "${SRC[8]}" "${OTHER[@]}")
check "before: curl's hello is asked the level every visitor pays" "$b0" "$(stat bits)"
check "and so is the other hello" "$o0" "$b0"

# 160 pages, none solved: 20 from each of eight /24s, all with curl's own hello.
for i in $(seq 0 159); do bits "${SRC[$((i % 8))]}" >/dev/null; done
# The rise is decided once a window of ten seconds has passed; the next page asks it.
sleep 11
bits "${SRC[9]}" >/dev/null
check "one fingerprint is counted as raised" "$(stat prints_hard)" 1
has "and the rise as counted" "$(stat prints_raised)" "^[1-9]"
level=$(stat bits)
mine=$(bits "${SRC[9]}"); other=$(bits "${SRC[9]}" "${OTHER[@]}")
check "the other hello, from the same network, is asked the level every visitor pays" "$other" "$level"
has "curl's hello is asked more than that" "$([ "$mine" != none ] && [ "$mine" -gt "$level" ] && echo more || echo "$mine against $level")" more
# Two bits a window its pages stay unsolved, four at most: the 160 can fall into one window or two.
has "by its fingerprint's rise, two bits a window to four" "$((${mine/none/0} - level))" "^(2|4)$"

[ "$FAIL" -gt 0 ] && tail -8 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
echo "=== Results: $PASS passed, $FAIL failed ==="
exit "$FAIL"
