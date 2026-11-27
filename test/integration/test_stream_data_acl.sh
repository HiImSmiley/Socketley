#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Under --acl, the requests of the data path that name a group or a topic of somebody else's: LeaveGroup,
# DescribeProducers, OffsetFetch, OffsetDelete and OffsetForLeaderEpoch, each sent raw by an account without the
# right Kafka asks for it, and by the one that has it.
#
# What each part would catch:
#   * LeaveGroup taken from an account with no right on the group: a static member put out by its instance id, the
#     group rebalanced at a stranger's word
#   * DescribeProducers and OffsetForLeaderEpoch telling a topic's producers and log end to an account that may not
#     read or describe it
#   * OffsetFetch telling the offsets of topics the asker may not describe; OffsetDelete deleting them
#   * OffsetForLeaderEpoch answering an epoch the partition is not at with anything but Kafka's errors
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: --acl on the data path's group and topic requests ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamdataacl
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1830))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'alice-pencil-long\n' | "$BIN" stream passwd "$T/users" alice >/dev/null 2>&1
printf 'mallory-pencil-long\n' | "$BIN" stream passwd "$T/users" mallory >/dev/null 2>&1
{ echo 'allow User:alice all topic:t'
  echo 'allow User:alice all group:g'
  echo 'allow User:alice all group:offs'
  echo 'allow User:mallory describe group:offs'
  echo 'allow User:mallory delete group:offs'
  echo 'allow User:mallory all topic:own'; } > "$T/acl"
"$BIN" create stream s -p "$P" --users "$T/users" --acl "$T/acl" --group-delay 0s --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t >/dev/null 2>&1
"$BIN" s topic create own >/dev/null 2>&1

tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
def conn(user):
    c = k.Conn(port)
    e = k.sign_in_scram(c, user, user + "-pencil-long", "SCRAM-SHA-512")
    if e[0] != 0:
        raise ValueError("sign-in of %s: %s" % (user, e))
    return c
alice, mallory = conn("alice"), conn("mallory")
_, e, base = k.produce(alice, "t", 0, k.batch([(b"k", b"v%d" % i, []) for i in range(3)], producer_id=77, epoch=0, base_seq=0), v=7)
check("alice writes three records to t", e == 0, e)

# ── LeaveGroup ──
def join_static(c, group, instance):
    w = k.W()
    w.string(group).i32(10000).i32(30000).string("").string(instance).string("consumer").count(1).string("range").bytes_(b"md")
    r = c.call(11, 5, w.b)
    r.i32()
    e, gen = r.i16(), r.i32()
    r.string(); r.string()
    return e, gen, r.string()
def leave(c, group, member, instance):
    w = k.W()
    w.string(group).count(1).string(member).string(instance)
    r = c.call(13, 3, w.b)
    r.i32()
    e = r.i16()
    return e, r.array(lambda: (r.string(), r.string(), r.i16())[2])
e, gen, member = join_static(alice, "g", "worker-1")
check("alice joins g as the static member worker-1", e == 0 and gen >= 1 and member, (e, gen, member))
e, each = leave(mallory, "g", "", "worker-1")
check("mallory, with no right on g, leaving for worker-1 is GROUP_AUTHORIZATION_FAILED (30)", e == 30, (e, each))
check("and worker-1 is still a member", k.heartbeat(alice, "g", gen, member) == 0, k.heartbeat(alice, "g", gen, member))
e, each = leave(alice, "g", member, None)
check("alice leaves her own group", e == 0 and each == [0], (e, each))

# ── DescribeProducers ──
def producers(c, topic):
    w = k.W(True)
    w.count(1).string(topic).count(1).i32(0).tags().tags()
    r = c.call(61, 0, w.b, flexible=True)
    r.i32()
    def part():
        idx, err = r.i32(), r.i16()
        r.string()
        ids = r.array(lambda: (r.i64(), r.i32(), r.i32(), r.i64(), r.i32(), r.i64(), r.tags())[0])
        r.tags()
        return err, ids
    return r.array(lambda: (r.string(), r.array(part), r.tags())[1])[0][0]
check("alice is told t's producers", producers(alice, "t") == (0, [77]), producers(alice, "t"))
check("mallory, who may not read t, is told TOPIC_AUTHORIZATION_FAILED (29) and none", producers(mallory, "t") == (29, []),
      producers(mallory, "t"))

# ── OffsetFetch, OffsetDelete ──
check("alice commits 2 for t/0 in the group offs", k.offset_commit(alice, "offs", -1, "", "t", 0, 2) == 0)
check("alice reads it back", k.offset_fetch(alice, "offs", "t", 0) == (2, 0), k.offset_fetch(alice, "offs", "t", 0))
check("mallory may describe the group, not the topic: no offset, error 29", k.offset_fetch(mallory, "offs", "t", 0) == (-1, 29),
      k.offset_fetch(mallory, "offs", "t", 0))
def fetch_all(c, group):
    w = k.W()
    w.string(group).i32(-1)
    r = c.call(9, 2, w.b)
    topics = r.array(lambda: (r.string(), r.array(lambda: (r.i32(), r.i64(), r.string(), r.i16())[:2])))
    return r.i16(), topics
check("asked for all of the group's offsets, alice gets t's", fetch_all(alice, "offs") == (0, [("t", [(0, 2)])]), fetch_all(alice, "offs"))
check("and mallory none, t left out", fetch_all(mallory, "offs") == (0, []), fetch_all(mallory, "offs"))
def offset_delete(c, group, topic):
    w = k.W()
    w.string(group).count(1).string(topic).count(1).i32(0)
    r = c.call(47, 0, w.b)
    e = r.i16()
    r.i32()
    return e, r.array(lambda: (r.string(), r.array(lambda: (r.i32(), r.i16())[1]))[1])
check("mallory may delete in the group, not read t: OffsetDelete of t/0 is 29", offset_delete(mallory, "offs", "t") == (0, [[29]]),
      offset_delete(mallory, "offs", "t"))
check("the offset is still there", k.offset_fetch(alice, "offs", "t", 0) == (2, 0), k.offset_fetch(alice, "offs", "t", 0))

# ── OffsetForLeaderEpoch ──
def epoch_end(c, topic, current, asked):
    w = k.W()
    w.i32(-1).count(1).string(topic).count(1).i32(0).i32(current).i32(asked)
    r = c.call(23, 3, w.b)
    r.i32()
    return r.array(lambda: (r.string(), r.array(lambda: (r.i16(), r.i32(), r.i32(), r.i64())))[1])[0][0]
check("alice, at the partition's epoch 0, is told epoch 0 ends at 3", epoch_end(alice, "t", 0, 0) == (0, 0, 0, 3), epoch_end(alice, "t", 0, 0))
check("an epoch asked past the log's is answered with its newest, 0, and the end", epoch_end(alice, "t", -1, 5) == (0, 0, 0, 3),
      epoch_end(alice, "t", -1, 5))
check("a current epoch ahead of the partition's is UNKNOWN_LEADER_EPOCH (75)", epoch_end(alice, "t", 4, 0)[0] == 75, epoch_end(alice, "t", 4, 0))
check("mallory, who may not describe t, is told 29 and no end", epoch_end(mallory, "t", -1, 0) == (29, 0, -1, -1), epoch_end(mallory, "t", -1, 0))
check("a topic that is not there is UNKNOWN_TOPIC_OR_PARTITION (3)", epoch_end(mallory, "nowhere", -1, 0)[0] == 3, epoch_end(mallory, "nowhere", -1, 0))
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
