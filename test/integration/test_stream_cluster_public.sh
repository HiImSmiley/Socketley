#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Two nodes whose Kafka ports are at public addresses (in a network namespace of the test's own, its loopback
# carrying 11.0.0.1 and 11.0.0.2) and whose node link is on private ones (loopback), so it may go in cleartext; their
# Kafka ports without --tls. (A node link to a public address needs TLS, ca=, and so --cert, which a stream takes
# only with --tls: the cleartext case is the one where the two addresses differ.) A replica signs in to the other
# node's Kafka port with its node's password, which reads past --acl, so it must not follow that node in cleartext:
# the log says so once, and no replica connection signs in.
#
# What it would catch:
#   * a node password sent in cleartext to a public address, where an on-path observer takes a credential that
#     reads every partition
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

echo "=== Integration: replicas never sign in in cleartext to a public address ==="
if [ -z "${STREAM_PUBLIC_NS:-}" ]; then
    if unshare --user --map-root-user --net true 2>/dev/null; then
        exec env STREAM_PUBLIC_NS=1 BIN="$BIN" unshare --user --map-root-user --net bash "$0" "$@"
    fi
    echo "  SKIP: no user and network namespace here (unshare -rn)"; exit 0
fi
ip link set lo up && ip addr add 11.0.0.1/32 dev lo && ip addr add 11.0.0.2/32 dev lo \
    || { echo "  SKIP: the namespace's loopback takes no address"; exit 0; }
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
daemon_isolate streampublic
T=$SOCKETLEY_TMPD
PA=$((SL_PORT_BASE + 1500)) PB=$((SL_PORT_BASE + 1510))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
for n in a b; do
    cat > "$T/$n.nodes" <<EOF
self $n
node a 11.0.0.1:$PA 127.0.0.1:$((PA + 5))
node b 11.0.0.2:$PB 127.0.0.1:$((PB + 5))
voters a b
key cluster the-public-cluster-secret-0123456789
EOF
    port=$PA; [ $n = b ] && port=$PB
    "$BIN" create stream $n -p "$port" --anonymous --nodes "$T/$n.nodes" --replicas 2 \
        --dir "$T/$n" -s >/dev/null 2>&1 && ok || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for _ in $(seq 1 150); do grep -q 'controller term [0-9]*: this node leads it' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
grep -q 'controller term [0-9]*: this node leads it' "$SOCKETLEY_DLOG" && ok || bad "the node link (private addresses) forms a controller" "$(grep -i 'controller\|link' "$SOCKETLEY_DLOG" | tail -3)"
"$BIN" a topic create t --partitions 2 --replicas 2 >/dev/null 2>&1
for _ in $(seq 1 100); do grep -q "is at a public address and this stream's Kafka ports have no --tls" "$SOCKETLEY_DLOG" && break; sleep 0.1; done
grep -q "is at a public address and this stream's Kafka ports have no --tls: its partitions are not followed" "$SOCKETLEY_DLOG" && ok \
    || bad "a replica to a public address without --tls is not started, and the log says so" "$(tail -5 "$SOCKETLEY_DLOG")"
[ "$(grep -c "is at a public address and this stream's Kafka ports have no --tls" "$SOCKETLEY_DLOG")" -le 2 ] && ok \
    || bad "once a node" "$(grep -c 'is at a public address' "$SOCKETLEY_DLOG")"
sleep 3
grep -qi 'Node:[ab]' "$SOCKETLEY_DLOG" && bad "no replica connection signs in" "$(grep -i 'Node:' "$SOCKETLEY_DLOG" | tail -2)" || ok

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
