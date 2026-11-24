#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# group.max.size, an admin's broker setting (B.100): a group holds the plan's 1,000 members and refuses the next with
# GROUP_MAX_SIZE_REACHED (81); kafka-configs.sh raises it to 2,000 for every broker and the member refused before
# joins; --describe shows it; an account that is no admin may not set it, nor a value out of 1-100000; deleted, the
# bound is 1,000 again. Members are KIP-848 ConsumerGroupHeartbeats, raw, kept alive across the steps.
#
# What each part would catch:
#   * no bound on a group's members, or another than the plan's 1,000 by default
#   * a raised bound never applied to the group coordinator, or not shown by DescribeConfigs
#   * the setting taken from a client that is no admin, or a value out of range taken
#   * the setting kept after it is deleted
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_kafka.sh"   # KAFKA_HOME (the compat directory's kafka/ when unset)

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: group.max.size, an admin's broker setting ==="
K=${KAFKA_HOME:-}/bin
{ [ -x "$K/kafka-configs.sh" ] && command -v java >/dev/null 2>&1; } || { echo "  SKIP: Kafka 4.4 (KAFKA_HOME) and java are required"; exit 0; }
daemon_isolate streamgroupmax
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1775))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
# Members anonymous; the setting by an admin account, and a refusal for one that is not.
printf 'admin-pencil-long\n' | "$BIN" stream passwd "$T/users" admin --admin >/dev/null 2>&1
printf 'bob-pencil-longer\n' | "$BIN" stream passwd "$T/users" bob >/dev/null 2>&1
props() { printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=SCRAM-SHA-512\nsasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="%s" password="%s";\n' "$1" "$2"; }
props admin admin-pencil-long > "$T/admin.props"
props bob bob-pencil-longer > "$T/bob.props"
"$BIN" create stream s -p "$P" --anonymous --users "$T/users" --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t --partitions 4 >/dev/null 2>&1

tally_to_end < <(timeout 300 python3 -u - "$P" "$HERE" "$K" "$T" 2>&1 <<'PY'
import subprocess, sys, time, uuid
port, K, T = int(sys.argv[1]), sys.argv[3], sys.argv[4]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]), flush=True)
c = k.Conn(port, timeout=30)
members = {}   # member id -> (epoch, assignment)
def join(m):
    e, _, _, ep, _, a = k.consumer_heartbeat(c, "big", m, 0, topics=["t"], owned=[])
    if e == 0:
        members[m] = (ep, a)
    return e
def keep_alive():
    # Every member heartbeats again, so none expires while kafka-configs (a JVM each time) runs.
    for m, (ep, a) in list(members.items()):
        e, _, _, ep2, _, a2 = k.consumer_heartbeat(c, "big", m, ep, owned=a if a is not None else [])
        if e == 0:
            members[m] = (ep2, a2 if a2 is not None else a)
def configs(*args, who="admin"):
    p = subprocess.run([K + "/kafka-configs.sh", "--bootstrap-server", "127.0.0.1:%d" % port, "--command-config",
                        "%s/%s.props" % (T, who), "--entity-type", "brokers", "--entity-default"] + list(args),
                       capture_output=True, text=True, timeout=90)
    keep_alive()
    return p.returncode, p.stdout + p.stderr

codes = [join(str(uuid.uuid4())) for _ in range(1000)]
check("a group takes the plan's 1,000 members", codes == [0] * 1000, sorted(set(codes)))
extra = str(uuid.uuid4())
check("the 1,001st is refused GROUP_MAX_SIZE_REACHED (81)", join(extra) == 81)

rc, out = configs("--alter", "--add-config", "group.max.size=2000", who="bob")
check("an account that is no admin may not set group.max.size", rc != 0 or "uthoriz" in out, (rc, out[-300:]))
keep_alive()
check("and the bound is still 1,000", join(extra) == 81)
rc, out = configs("--alter", "--add-config", "group.max.size=100001")
check("a value past 100000 is refused", rc != 0 or "nvalid" in out, (rc, out[-300:]))
rc, out = configs("--alter", "--add-config", "group.max.size=2000")
check("an admin raises group.max.size to 2,000", rc == 0, out[-300:])
got = None
for _ in range(20):   # applied to the coordinator with its next tick
    got = join(extra)
    if got == 0:
        break
    time.sleep(0.25)
check("and the member refused before joins", got == 0, got)
rc, out = configs("--describe")
check("--describe shows group.max.size=2000", "group.max.size=2000" in out, out[-400:])
rc, out = configs("--alter", "--delete-config", "group.max.size")
check("deleting it is taken", rc == 0, out[-300:])
got = None
for _ in range(20):
    got = join(str(uuid.uuid4()))
    if got == 81:
        break
    time.sleep(0.25)
check("deleted, the bound is 1,000 again: a new member of the 1,001's group is refused", got == 81, got)
rc, out = configs("--describe")
check("and --describe no longer names it as set", "group.max.size=2000" not in out, out[-400:])
print("end")
PY
)

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
