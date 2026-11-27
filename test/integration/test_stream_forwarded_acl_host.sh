#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# In a cluster a request that changes topics is answered at the controller's node: any other node hands it there
# whole.  It went without the address its client came from, so at the controller an --acl rule that names a host
# matched nobody: an allow for one address refused its own client, and a deny for one address denied nothing
# (audit stream-b, the open low finding).
#
# What each part would catch:
#   * allow    a client let create topics from 127.0.0.2 alone refused when the node it asked is not the controller's
#   * deny     a client forbidden to delete topics from 127.0.0.2 deleting one through the node that forwards
#   * other    the address carried making a rule match a client it does not name
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a forwarded request is judged by its client's address ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamfwdacl
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1660))
CA=$B; CB=$((B + 1)); NA=$((B + 2)); NB=$((B + 3))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
nodes_file() {
    { echo "self $1"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\n' "$CA" "$NA" "$CB" "$NB"
      echo "voters a b"; echo "key cluster forwardedaclsecretforwardedacl0123"; } > "$T/$1.nodes"
    chmod 600 "$T/$1.nodes"
}
nodes_file a; nodes_file b
printf 'bob-pencil-long\n' | "$BIN" stream passwd "$T/users" bob >/dev/null 2>&1
printf 'eve-pencil-long\n' | "$BIN" stream passwd "$T/users" eve >/dev/null 2>&1
cat > "$T/acl" <<'ACL'
allow User:bob create topic:made-* 127.0.0.2/32
allow User:bob describe topic:*
allow User:eve create topic:*
allow User:eve delete topic:*
allow User:eve describe topic:*
deny User:eve delete topic:kept-* 127.0.0.2/32
ACL
"$BIN" create stream fa -p "$CA" --nodes "$T/a.nodes" --shards 1 --replicas 2 --users "$T/users" --acl "$T/acl" --dir "$T/a" -s \
    >/dev/null 2>&1 && ok || bad "node a is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream fb -p "$CB" --nodes "$T/b.nodes" --shards 1 --replicas 2 --users "$T/users" --acl "$T/acl" --dir "$T/b" -s \
    >/dev/null 2>&1 && ok || bad "node b is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 120); do "$BIN" fb nodes 2>/dev/null | grep -q controller && "$BIN" fa nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
"$BIN" fa nodes 2>/dev/null | grep -q controller && ok || bad "the two nodes have a controller" "$("$BIN" fa nodes 2>&1 | head -5)"

act() {  # <port> <source address> <user> create|delete <topic>: the error code Kafka answers
    timeout 30 python3 - "$1" "$HERE" "$2" "$3" "$4" "$5" <<'PY' 2>&1
import sys; sys.path.insert(0, sys.argv[2]); import lib_kafka as k
c = k.Conn(int(sys.argv[1]), source=sys.argv[3])
e = k.sign_in_scram(c, sys.argv[4], sys.argv[4] + "-pencil-long", "SCRAM-SHA-512")
if e[0] != 0:
    print("signin %s" % (e,)); sys.exit(0)
if sys.argv[5] == "create":
    print(k.create_topics(c, sys.argv[6])[0][1])
else:
    w = k.W(False); w.i32(1); w.string(sys.argv[6]); w.i32(10000)
    r = c.call(20, 1, w.b); r.i32()
    print(r.array(lambda: (r.string(), r.i16()))[0][1])
PY
}
exists() { "$BIN" fa topics 2>/dev/null | awk '{print $1}' | grep -qx "$1"; }

# Through each node, one of which is not the controller's and hands the request on.
for n in a b; do
    port=$CA; [ $n = b ] && port=$CB
    r=$(act "$port" 127.0.0.2 bob create "made-$n")
    [ "$r" = 0 ] && ok || bad "allow: bob from 127.0.0.2 creates a topic through node $n" "$r"
    r=$(act "$port" 127.0.0.1 bob create "made-other-$n")
    [ "$r" = 29 ] && ok || bad "other: bob from 127.0.0.1, which the rule does not name, is refused through node $n" "$r"
    r=$(act "$port" 127.0.0.1 eve create "kept-$n")
    [ "$r" = 0 ] && ok || bad "eve creates kept-$n" "$r"
    r=$(act "$port" 127.0.0.2 eve delete "kept-$n")
    [ "$r" = 29 ] && ok || bad "deny: eve from 127.0.0.2 may not delete kept-$n through node $n" "$r"
    for _ in $(seq 1 20); do exists "kept-$n" && break; sleep 0.1; done
    exists "kept-$n" && ok || bad "deny: and the topic is still there" "$("$BIN" fa topics 2>&1 | head -8)"
    r=$(act "$port" 127.0.0.1 eve delete "kept-$n")
    [ "$r" = 0 ] && ok || bad "other: eve from 127.0.0.1 deletes it through node $n" "$r"
done

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
