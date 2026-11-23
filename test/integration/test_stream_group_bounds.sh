#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The bounds on what a client could otherwise grow without end (B.100, B.105): a group's members up to
# group.max.size, an admin's broker setting (kafka-configs.sh --entity-default), for KIP-848 consumer groups and share
# groups alike; a share group let go with its last member; a JetStream stream's consumers at most 1000.
#
# What each part would catch:
#   * group.max.size not applied to a group once an admin set it, or a member past it let in (KIP-848, share)
#   * a share group kept after its last member left (one kept for every name a heartbeat named)
#   * a JetStream stream's consumers without end, each persisted
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
KAFKA_HOME="${KAFKA_HOME:-${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}/../kafka}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream's bounds on groups, share groups and JetStream consumers ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
[ -x "$KAFKA_HOME/bin/kafka-configs.sh" ] && command -v java >/dev/null 2>&1 \
    || { echo "  SKIP: Kafka's tools (KAFKA_HOME) and java are required to set group.max.size"; exit 0; }
daemon_isolate streamgroupbounds
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1640))
N=$((SL_PORT_BASE + 1641))
SECRET=boundsadminsecret0123456789
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops %s admin\n' "$SECRET" > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create stream s -p "$P" --nats "$N" --keys "$T/keys" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream with --keys and --nats is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" "$N"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" s topic create t --partitions 1 >/dev/null 2>&1 || bad "a topic is made" ""
cat > "$T/admin.properties" <<EOF
security.protocol=SASL_PLAINTEXT
sasl.mechanism=PLAIN
sasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required username="ops" password="$SECRET";
EOF

# group.max.size as the manual gives it: an admin's broker setting, for every group.
out=$("$KAFKA_HOME/bin/kafka-configs.sh" --bootstrap-server "127.0.0.1:$P" --command-config "$T/admin.properties" \
      --alter --entity-type brokers --entity-default --add-config group.max.size=3 2>&1)
grep -qi "completed\|updated" <<<"$out" && ok || bad "kafka-configs.sh sets group.max.size=3" "$out"
sleep 0.5

tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" "$SECRET" 2>&1 <<'PY'
import sys, time; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
port, secret = int(sys.argv[1]), sys.argv[3]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]), flush=True)
def conn():
    c = k.Conn(port)
    k.sign_in_plain(c, "ops", secret)
    return c
GROUP_MAX_SIZE_REACHED = 81

# KIP-848 consumer group: three members, the fourth refused.
errs = []
for i in range(4):
    c = conn()
    for _ in range(40):
        if k.find_coordinator(c, "g848")[0] == 0:
            break
        time.sleep(0.25)
    errs.append(k.consumer_heartbeat(c, "g848", "member-848-%d" % i, 0, topics=["t"], owned=[])[0])
check("a KIP-848 group takes three members", errs[:3] == [0, 0, 0], errs)
check("and refuses the fourth with GROUP_MAX_SIZE_REACHED", errs[3] == GROUP_MAX_SIZE_REACHED, errs)

# Share group (KIP-932, ShareGroupHeartbeat v1): the same bound; leaving lets the group go.
def share_heartbeat(c, member, epoch, topics):
    w = k.W(True)
    w.string("sg").string(member).i32(epoch).string(None)
    if topics is None:
        w.b += b"\x00"
    else:
        w.count(len(topics))
        for t in topics:
            w.string(t)
    w.tags()
    r = c.call(76, 1, w.b, flexible=True)
    r.i32()
    err = r.i16()
    r.string(); r.string()
    return err, r.i32()
conns, errs, epochs = [], [], []
for i in range(4):
    c = conn()
    for _ in range(40):
        if k.find_coordinator(c, "sg")[0] == 0:
            break
        time.sleep(0.25)
    e, ep = share_heartbeat(c, "member-share-%d" % i, 0, ["t"])
    conns.append(c); errs.append(e); epochs.append(ep)
check("a share group takes three members", errs[:3] == [0, 0, 0], errs)
check("and refuses the fourth with GROUP_MAX_SIZE_REACHED", errs[3] == GROUP_MAX_SIZE_REACHED, errs)
left = [share_heartbeat(conns[i], "member-share-%d" % i, -1, None)[0] for i in range(3)]
check("its three members leave", left == [0, 0, 0], left)
print("end", flush=True)
PY
)

# A share group with no member left is let go: none listed.
out=$("$BIN" s share-groups 2>&1)
! grep -qw sg <<<"$out" && ok || bad "a share group is let go with its last member" "$out"

# JetStream: a stream keeps at most 1000 consumers.
if python3 -c 'import nats' 2>/dev/null; then
    tally_to_end < <(timeout 240 python3 -u - "$N" "$SECRET" 2>&1 <<'PY'
import asyncio, sys
import nats
from nats.js.api import ConsumerConfig, AckPolicy
from nats.js.errors import APIError
N, secret = int(sys.argv[1]), sys.argv[2]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]), flush=True)
async def main():
    nc = await nats.connect("nats://127.0.0.1:%d" % N, user="ops", password=secret, allow_reconnect=False,
                            max_reconnect_attempts=0, connect_timeout=5)
    js = nc.jetstream(timeout=10)
    await js.add_stream(name="ORDERS", subjects=["orders.>"])
    made = 0
    for i in range(1000):
        try:
            await js.add_consumer("ORDERS", ConsumerConfig(durable_name="c%d" % i, ack_policy=AckPolicy.EXPLICIT))
            made += 1
        except Exception as e:
            print("  consumer %d: %r" % (i, e), flush=True)
            break
    check("a JetStream stream takes 1000 consumers", made == 1000, made)
    code = None
    try:
        await js.add_consumer("ORDERS", ConsumerConfig(durable_name="c1000", ack_policy=AckPolicy.EXPLICIT))
    except APIError as e:
        code = e.err_code
    check("and refuses the 1001st (10026, maximum consumers limit reached)", code == 10026, code)
    await nc.close()
asyncio.run(main())
print("end", flush=True)
PY
)
else
    echo "  SKIP: the JetStream rows (python module nats is required)"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
