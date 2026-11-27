#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets and a port window
# Integration test: a cache with --tls that replicates over a mesh. A cache's replication link is not TLS, so --tls with
# --replicate is refused -- but where the leader is named by its address in a mesh a node of this machine runs, the
# link goes through WireGuard, and the leader takes a follower that comes from a mesh address without TLS, for the
# stream and nothing else.
#
#   this namespace: the coordination, node a, the leader     the other: node b (10.9.0.2), the follower
#
# What each check would catch:
#   * --tls --replicate <mesh address> still refused, or the follower started and nothing replicated
#   * --tls --replicate <another address> let through: the dataset in the clear on a port that says it is encrypted
#   * the leader's TLS listener answering a mesh address in the clear with more than the stream
#   * the leader streaming in the clear to an address that is no mesh's
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a TLS cache replicating over a mesh ==="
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

echo "=== Integration: a TLS cache replicating over a mesh ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is needed for the certificate and the TLS client"; exit 0; }

daemon_isolate meshcachetls
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1900)); PL=$((SL_PORT_BASE + 1901)); PF=$((SL_PORT_BASE + 1902)); PX=$((SL_PORT_BASE + 1903))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0; ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up; inb ip addr add 10.9.0.2/24 dev vb1; inb ip link set vb1 up
TMPB=$(mktemp -d /tmp/socketley-meshct-XXXXXX)
mkdir -p "$TMPB/home"
chmod 755 "$TMPB"
bcli() { inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DPIDB=""
cleanup() {
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSB" 2>/dev/null
    rm -rf "$TMPB"
    daemon_stop
}
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=cache.example -keyout "$T/k.pem" -out "$T/c.pem" >/dev/null 2>&1
cp "$T/k.pem" "$T/c.pem" "$TMPB/"
daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done

"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh a --mode node --to "http://10.9.0.1:$PC" --join "$K" --hostname a -p 41665 --no-dns -s >/dev/null 2>&1
bcli create mesh b --mode node --to "http://10.9.0.1:$PC" --join "$K" --hostname b -p 41666 --no-dns -s >/dev/null 2>&1
addr_of() { "$@" peers 2>/dev/null | head -1 | awk '{print $6}'; }
for _ in $(seq 1 100); do
    [ -n "$(addr_of "$BIN" a)" ] && [ "$(addr_of "$BIN" a)" != "-" ] && [ -n "$(addr_of bcli b)" ] && [ "$(addr_of bcli b)" != "-" ] && break
    sleep 0.1
done
AA=$(addr_of "$BIN" a); AB=$(addr_of bcli b)
for _ in $(seq 1 100); do bcli b peers 2>/dev/null | grep -q "$AA" && inb ping -c 1 -W 1 "$AA" >/dev/null 2>&1 && break; sleep 0.1; done

# tls <enter> <host> <port> <line>: a command over TLS, its first line of answer.
tls() { local in=$1 host=$2 port=$3; shift 3; ( printf '%s\n' "$*"; sleep 0.6 ) | $in timeout 5 openssl s_client -quiet -no_ign_eof -connect "$host:$port" 2>/dev/null | head -1 | tr -d '\r'; }
here() { "$@"; }

# --public, as a cache needs to serve any other machine at all; its port speaks TLS to all of them.
"$BIN" create cache lead -p "$PL" --tls --cert "$T/c.pem" --key "$T/k.pem" --public -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PL" | grep -q LISTEN && break; sleep 0.1; done
tls here 127.0.0.1 "$PL" "set k1 before" >/dev/null
check "the leader speaks TLS" '[ "$(tls here 127.0.0.1 "$PL" "get k1")" = before ]' "$(tls here 127.0.0.1 "$PL" "get k1")"

# ─── a leader that is no mesh's ───
out=$(bcli create cache bad -p "$PX" --tls --cert "$TMPB/c.pem" --key "$TMPB/k.pem" --replicate "10.9.0.1:$PL" 2>&1); rc=$?
bcli remove bad >/dev/null 2>&1
check "--tls with --replicate to an address that is no mesh's is refused, as before, and told the way out" \
    '[ "$rc" -ne 0 ] && [[ "$out" == *"replication link is not encrypted"* && "$out" == *"address in a mesh"* ]]' "rc $rc: $out"

# ─── over the mesh ───
out=$(bcli create cache follow -p "$PF" --tls --cert "$TMPB/c.pem" --key "$TMPB/k.pem" --replicate "$AA:$PL" -s 2>&1); rc=$?
for _ in $(seq 1 50); do inb ss -ltn "sport = :$PF" | grep -q LISTEN && break; sleep 0.1; done
got=""
for _ in $(seq 1 60); do got=$(tls inb 127.0.0.1 "$PF" "get k1"); [ "$got" = before ] && break; sleep 0.2; done
check "--tls with --replicate to the leader's mesh address starts, and takes what the leader had" '[ "$rc" -eq 0 ] && [ "$got" = before ]' \
    "rc $rc: $out; got '$got'; $(grep -i "follow\|replic" "$TMPB/daemon.log" | tail -3); $(grep -iE "cache|lead|tls" "$SOCKETLEY_DLOG" | tail -6); leader: $("$BIN" stats lead 2>&1 | grep -iE "conn|repl|follow|role" | tr '\n' ' '); follower: $(bcli stats follow 2>&1 | grep -iE "repl|master|role|link" | tr '\n' ' ')"
tls here 127.0.0.1 "$PL" "set k2 after" >/dev/null
got=""
for _ in $(seq 1 60); do got=$(tls inb 127.0.0.1 "$PF" "get k2"); [ "$got" = after ] && break; sleep 0.2; done
check "and what is written to the leader afterwards" '[ "$got" = after ]' "got '$got'"
check "the leader says the follower came over the mesh" 'grep -q "a follower replicates over the mesh" "$SOCKETLEY_DLOG"' \
    "$(grep -i "lead" "$SOCKETLEY_DLOG" | tail -3)"

# ─── what the leader's port gives in the clear ───
r=$( (printf 'get k1\r\n'; sleep 0.5) | inb timeout 3 nc "$AA" "$PL" 2>/dev/null | tr -d '\r')
check "a mesh address that asks anything but the stream in the clear is told so, and gets no value" \
    '[[ "$r" == *"this cache speaks TLS"* ]] && [[ "$r" != *before* ]]' "$r"
r=$( (printf 'replicate\r\n'; sleep 0.8) | inb timeout 3 nc -s 10.9.0.2 10.9.0.1 "$PL" 2>/dev/null | tr -d '\r' | head -c 400)
check "an address that is no mesh's gets no stream in the clear" '[[ "$r" != *before* && "$r" != *k1* ]]' "$r"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
