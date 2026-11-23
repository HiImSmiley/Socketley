#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Share groups (KIP-932) driven by Kafka 4.4's own share consumer: records of one partition shared by two consumers of
# one group, each record to exactly one of them; a consumer killed holding records whose locks then expire and are
# delivered again; kafka-share-groups.sh describing the group, refusing to reset it while it has members and resetting
# it to the earliest once it has none; the acknowledged state kept over a restart.
#
# What each part would catch:
#   * a record delivered to both consumers, or to none
#   * a lock held by a dead member never released (its records lost to the group)
#   * an offset reset taken while members hold records, or not taken once empty
#   * the share-partition state lost on restart, so acknowledged records come again
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_kafka.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: share groups (KIP-932) with Kafka's share consumer ==="
SC="$KAFKA_HOME/bin/kafka-console-share-consumer.sh"
SG="$KAFKA_HOME/bin/kafka-share-groups.sh"
[ -x "$SC" ] && command -v java >/dev/null 2>&1 || { echo "  SKIP: no Kafka 4.x share consumer at $KAFKA_HOME"; exit 0; }
daemon_isolate streamshare
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1990))
trap 'for p in ${PIDS:-}; do kill -9 $p 2>/dev/null; done; daemon_stop' EXIT
daemon_start "$BIN"
# Consumers anonymous, the group's administration by an admin account (no address is admin since round 12).
printf 'admin-pencil-long\n' | "$BIN" stream passwd "$T/users" admin --admin >/dev/null 2>&1
printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=SCRAM-SHA-512\nsasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="admin" password="admin-pencil-long";\n' > "$T/admin.props"
"$BIN" create stream s -p "$P" --anonymous --users "$T/users" --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create q --partitions 1 >/dev/null 2>&1
"$KAFKA_HOME/bin/kafka-configs.sh" --bootstrap-server "127.0.0.1:$P" --command-config "$T/admin.props" --alter --entity-type groups --entity-name sg \
    --add-config share.record.lock.duration.ms=5000,share.auto.offset.reset=earliest >/dev/null 2>&1 \
    && ok || bad "the group's settings are set with kafka-configs" ""

share() {  # <out file> [seconds]: one share consumer of group sg, its records a line each
    timeout "${2:-25}" "$SC" --bootstrap-server "127.0.0.1:$P" --topic q --group sg --command-property max.poll.records=10 >"$1" 2>"$1.err" &
    PIDS="${PIDS:-} $!"
}
seq 1 200 | sed 's/^/r/' | "$BIN" s produce q >/dev/null 2>&1
share "$T/a"; share "$T/b"
sleep 3
# One record a batch while both wait, so neither can take them all at once (a fetch takes whole batches).
for i in $(seq 201 400); do "$BIN" s produce q "r$i" >/dev/null 2>&1; done
for _ in $(seq 1 200); do [ "$(cat "$T/a" "$T/b" | sort -u | wc -l)" -ge 400 ] && break; sleep 0.1; done
all=$(cat "$T/a" "$T/b" | sort)
[ "$(sort -u <<<"$all" | wc -l)" = 400 ] && ok || bad "every record reaches one of the two" "$(sort -u <<<"$all" | wc -l) of 400; $(tail -3 "$T/a.err")"
[ "$(wc -l <<<"$all")" = 400 ] && ok || bad "and none reaches both" "$(wc -l <<<"$all") lines, $(sort <<<"$all" | uniq -d | head -3 | tr '\n' ' ')"
[ -s "$T/a" ] && [ -s "$T/b" ] && ok || bad "both consumers were given records" "$(wc -l < "$T/a") / $(wc -l < "$T/b")"

out=$("$SG" --bootstrap-server "127.0.0.1:$P" --command-config "$T/admin.props" --describe --group sg 2>&1)
grep -q 'sg' <<<"$out" && grep -q ' q ' <<<"$out" && ok || bad "kafka-share-groups --describe shows sg on q" "$out"
out=$("$SG" --bootstrap-server "127.0.0.1:$P" --command-config "$T/admin.props" --reset-offsets --group sg --topic q --to-earliest --execute 2>&1); rc=$?
grep -qiE 'not empty|active|member' <<<"$out" && ok || bad "a reset while the group has members is refused" "rc=$rc $out"
for p in $PIDS; do kill "$p" 2>/dev/null; done; for p in $PIDS; do wait "$p" 2>/dev/null; done; PIDS=""

# A consumer that dies holding records: it reads a burst and is killed before acknowledging; the locks expire
# (5 s) and another consumer is given them.
seq 401 450 | sed 's/^/r/' | "$BIN" s produce q >/dev/null 2>&1
timeout -s KILL 6 "$SC" --bootstrap-server "127.0.0.1:$P" --topic q --group sg --consumer-property max.poll.records=50 \
    --max-messages 1 >"$T/dead" 2>/dev/null
share "$T/c" 30
for _ in $(seq 1 250); do [ "$(sort -u "$T/c" | grep -c '^r4[0-5][0-9]$')" -ge 49 ] && break; sleep 0.1; done
got=$( { cat "$T/dead"; cat "$T/c"; } | grep -cE '^r(4[0-4][0-9]|450)$' )
[ "$(sort -u "$T/c" | grep -cE '^r(40[1-9]|4[1-4][0-9]|450)$')" -ge 49 ] && ok || bad "a dead consumer's records come again once their locks expire" "$(sort -u "$T/c" | wc -l) $(tail -2 "$T/c.err")"
for p in $PIDS; do kill "$p" 2>/dev/null; done; for p in $PIDS; do wait "$p" 2>/dev/null; done; PIDS=""
sleep 2

# Empty once the killed member's session (45 s) is over: a reset to the earliest is taken, and every record comes again.
for _ in $(seq 1 40); do "$SG" --bootstrap-server "127.0.0.1:$P" --command-config "$T/admin.props" --describe --group sg --members 2>&1 \
    | grep -q 'no active members' && break; sleep 2; done
out=$("$SG" --bootstrap-server "127.0.0.1:$P" --command-config "$T/admin.props" --reset-offsets --group sg --topic q --to-earliest --execute 2>&1); rc=$?
[ $rc = 0 ] && grep -qE '^sg +q +0 +0' <<<"$out" && ok || bad "a reset of the empty group is taken" "rc=$rc $out"
share "$T/again" 30
for _ in $(seq 1 250); do [ "$(sort -u "$T/again" | wc -l)" -ge 450 ] && break; sleep 0.1; done
[ "$(sort -u "$T/again" | wc -l)" = 450 ] && ok || bad "after the reset every record is delivered again" "$(sort -u "$T/again" | wc -l) of 450"
for p in $PIDS; do kill "$p" 2>/dev/null; done; for p in $PIDS; do wait "$p" 2>/dev/null; done; PIDS=""
sleep 2

# A restart keeps what was acknowledged: nothing comes again, the next record does.
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
share "$T/e" 20
sleep 4
"$BIN" s produce q r-after-restart >/dev/null 2>&1
for _ in $(seq 1 150); do grep -q 'r-after-restart' "$T/e" && break; sleep 0.1; done
[ "$(cat "$T/e")" = r-after-restart ] && ok || bad "after a restart only the new record is delivered" "$(wc -l < "$T/e") lines: $(head -3 "$T/e")"

# ShareFetch v1 (KIP-932's stable version, Kafka 4.1-4.3's clients) spoken raw: its MaxRecords holds.
"$BIN" s topic create q1 --partitions 1 >/dev/null 2>&1
"$KAFKA_HOME/bin/kafka-configs.sh" --bootstrap-server "127.0.0.1:$P" --command-config "$T/admin.props" --alter --entity-type groups --entity-name raw \
    --add-config share.auto.offset.reset=earliest >/dev/null 2>&1
TID=$("$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server "127.0.0.1:$P" --describe --topic q1 2>/dev/null | awk '/TopicId:/ {print $4; exit}')
tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" "$TID" 2>&1 <<'PY'
import base64, sys, time, uuid
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2]); tid = base64.urlsafe_b64decode(sys.argv[3] + "==")
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
member = str(uuid.uuid4())
def heartbeat(epoch):
    w = k.W(True); w.string("raw").string(member).i32(epoch).string(None); w.count(1); w.string("q1"); w.tags()
    r = c.call(76, 1, w.b, flexible=True)
    r.i32(); e = r.i16(); r.string(); r.string(); ep = r.i32(); r.i32()
    parts = []
    if r.i8() >= 0:
        parts = r.array(lambda: (r.uuid(), r.array(r.i32), r.tags())[:2])
        r.tags()
    return e, ep, parts
e, epoch, parts = heartbeat(0)
for _ in range(50):
    if any(t == tid and 0 in ps for t, ps in parts):
        break
    time.sleep(0.2); e, epoch, parts = heartbeat(epoch)
check("a raw ShareGroupHeartbeat v1 member is given q1/0", e == 0 and any(t == tid and 0 in ps for t, ps in parts), (e, epoch, parts))
# Fifty records, one a batch, after the member joined (share.auto.offset.reset is latest).
p = k.Conn(port)
for i in range(50):
    k.produce(p, "q1", 0, k.batch([(None, b"m%d" % i, [])]))
def share_fetch(epoch):
    global r
    w = k.W(True); w.string("raw").string(member).i32(epoch).i32(3000).i32(1).i32(1 << 20).i32(5).i32(5)
    w.count(1); w.b += tid; w.count(1); w.i32(0); w.count(0); w.tags(); w.tags(); w.count(0); w.tags()
    r = c.call(78, 1, w.b, flexible=True)
    r.i32(); top = r.i16(); r.string(); r.i32()
    res = {"got": 0, "perr": None}
    def part():
        r.i32(); res["perr"] = r.i16(); r.string(); r.i16(); r.string(); r.i32(); r.i32(); r.tags(); r.bytes_()
        for first, last, _ in r.array(lambda: (r.i64(), r.i64(), r.i16(), r.tags())[:3]):
            res["got"] += last - first + 1
        r.tags()
    r.array(lambda: (r.uuid(), r.array(part), r.tags()))
    return top, res["perr"], res["got"]
# The session's first fetch (epoch 0) opens it; what it acquires counts with the next.
t0, p0, got0 = share_fetch(0)
top, perr, got = share_fetch(1)
check("a ShareFetch v1 asking for at most 5 records acquires at most 5 (of 50), each fetch", top == 0 and perr == 0 and 1 <= got <= 5 and got0 <= 5,
      (top, perr, got0, got))
print("end")
PY
)

# B.105's bounds a client could pass: group.max.size members a share group (5 here), a group dropped with its last
# member, and 1,000 share sessions a shard (SHARE_SESSION_LIMIT_REACHED, 133).
"$KAFKA_HOME/bin/kafka-configs.sh" --bootstrap-server "127.0.0.1:$P" --command-config "$T/admin.props" --alter --entity-type brokers \
    --entity-default --add-config group.max.size=5 >/dev/null 2>&1
tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys, uuid
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
def hb(group, member, epoch):
    w = k.W(True); w.string(group).string(member).i32(epoch).string(None); w.count(1); w.string("q1"); w.tags()
    r = c.call(76, 1, w.b, flexible=True)
    r.i32()
    return r.i16()
members = [str(uuid.uuid4()) for _ in range(6)]
joined = [hb("bounded", m, 0) for m in members[:5]]
check("five members join a share group under group.max.size=5", joined == [0] * 5, joined)
check("the sixth is refused GROUP_MAX_SIZE_REACHED (81)", hb("bounded", members[5], 0) == 81)
for m in members[:5]:
    hb("bounded", m, -1)
# ShareGroupDescribe v1 (77): the group's error code
w = k.W(True); w.count(1); w.string("bounded"); w.i8(0); w.tags()
r = c.call(77, 1, w.b, flexible=True)
r.i32(); n = r.uv() - 1
e = r.i16() if n > 0 else None
check("the group is gone once its last member left (GROUP_ID_NOT_FOUND, 69)", e == 69, e)
def open_session(member):
    w = k.W(True); w.string("sessions").string(member).i32(0).i32(0).i32(1).i32(1 << 20).i32(5).i32(5)
    w.count(0); w.count(0); w.tags()
    r = c.call(78, 1, w.b, flexible=True)
    r.i32()
    return r.i16()
codes = [open_session(str(uuid.uuid4())) for _ in range(1001)]
taken, refused = codes.count(0), codes.count(133)
check("share sessions are opened up to the shard's 1,000 and the next refused (133)",
      990 <= taken <= 1000 and refused >= 1 and codes[-1] == 133 and set(codes) <= {0, 133}, (taken, refused, sorted(set(codes))))
print("end")
PY
)

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
