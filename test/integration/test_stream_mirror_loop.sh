#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Two sites mirroring each other (active-active): each mirror is a copy of the other site's topic with the same
# offsets, read-only until promoted, and keeps mirror.origin, the cluster id its records were first written at, so a
# site never mirrors its own records back in a loop.
#
# What each part would catch:
#   * a mirror whose records sit at other offsets than the source's, or miss some
#   * a produce to a mirror taken before `mirror promote`, or refused after it
#   * a site that mirrors back a mirror of its own records (the loop), or one refused for another site's
#   * a chain (a site mirroring a mirror) taking the middle site for the origin, so the first takes its records back
#   * a source's mirror.origin of any length taken (a cluster id is 22 characters; one past 64 is no origin)
#   * mirror.origin not kept, or kept after promote (the promoted topic's records are its own from then on)
#   * a Kafka source (which has no mirror.origin) not giving its own cluster id as the origin (with Kafka 4.4 only)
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
. "$HERE/lib_stream.sh"
. "$HERE/lib_kafka.sh"

echo "=== Integration: two sites mirroring each other, without a loop ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streammirrorloop
T=$SOCKETLEY_TMPD
PA=$((SL_PORT_BASE + 1806))
PB=$((SL_PORT_BASE + 1807))
PC=$((SL_PORT_BASE + 1808))
trap 'kafka_stop; daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream hq -p "$PA" --shards 1 --anonymous --dir "$T/a" --replicate "branch=127.0.0.1:$PB,third=127.0.0.1:$PC" -s >/dev/null 2>&1 \
    || bad "the head office's stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream branch -p "$PB" --shards 1 --anonymous --dir "$T/b" --replicate "hq=127.0.0.1:$PA" -s >/dev/null 2>&1 \
    || bad "the branch's stream is made" ""
"$BIN" create stream third -p "$PC" --shards 1 --anonymous --dir "$T/c" --replicate "branch=127.0.0.1:$PB" -s >/dev/null 2>&1 \
    || bad "a third site's stream is made" ""
for q in "$PA" "$PB" "$PC"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" hq topic create orders --partitions 2 >/dev/null 2>&1 || bad "hq makes orders" ""
"$BIN" branch topic create orders --partitions 1 >/dev/null 2>&1 || bad "the branch makes orders of its own" ""

# Records at the head office, then the branch mirrors them.
timeout 60 python3 - "$PA" "$HERE" <<'PY' >/dev/null 2>&1
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
for p in (0, 1):
    for i in range(3):
        k.produce(c, "orders", p, k.batch([(b"k%d" % i, b"hq-%d-%d" % (p, i), [])]))
PY
out=$("$BIN" branch mirror add hq.orders --from hq:orders 2>&1)
grep -q mirroring <<<"$out" && ok || bad "the branch mirrors hq's orders as hq.orders" "$out"
out=$("$BIN" hq mirror add branch.orders --from branch:orders 2>&1)
grep -q mirroring <<<"$out" && ok || bad "and hq the branch's own orders as branch.orders (active-active)" "$out"

tally_to_end < <(timeout 90 python3 -u - "$PA" "$PB" "$HERE" 2>&1 <<'PY'
import sys, time; sys.path.insert(0, sys.argv[3])
import lib_kafka as k
pa, pb = int(sys.argv[1]), int(sys.argv[2])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]))
def records(port, topic, p):
    try:
        _, part = k.fetch(k.Conn(port), topic, p, 0)
        return [(x[0], x[2]) for b in k.read_batches(part[4]) for x in b[2]]
    except Exception as e:
        return []
deadline = time.time() + 40
src = {p: records(pa, "orders", p) for p in (0, 1)}
got = {}
while time.time() < deadline:
    got = {p: records(pb, "hq.orders", p) for p in (0, 1)}
    if all(len(got[p]) >= len(src[p]) for p in (0, 1)):
        break
    time.sleep(0.5)
check("the mirror holds the source's records at the same offsets", got == src, (src, got))
# A mirror is read-only until promoted.
e = k.produce(k.Conn(pb), "hq.orders", 0, k.batch([(b"x", b"branch-write", [])]))[1]
check("a produce to the mirror is refused", e == 44, e)
print("end")
PY
)

# The loop: hq mirroring back the branch's mirror of hq's own records.
out=$("$BIN" hq mirror add loop --from branch:hq.orders 2>&1); rc=$?
[ $rc -ne 0 ] && grep -q 'mirroring it back would copy them in a loop' <<<"$out" && ok \
    || bad "a mirror of this site's own records is refused" "rc $rc: $out"
show=$("$BIN" branch topic show hq.orders 2>&1)
grep -q 'mirror.origin=' <<<"$show" && ok || bad "the mirror keeps where its records began" "$show"

# A chain: a third site mirrors the branch's copy of hq's records. Its copy keeps hq as their origin, not the
# branch it copied them from, so hq still refuses to take them back from the third site.
out=$("$BIN" third mirror add hq.orders --from branch:hq.orders 2>&1)
grep -q mirroring <<<"$out" && ok || bad "a third site mirrors the branch's mirror (a chain)" "$out"
o_branch=$(sed -n 's/.*mirror.origin=\([^ ,]*\).*/\1/p' <<<"$show" | head -1)
o_third=""
for _ in $(seq 1 40); do
    o_third=$("$BIN" third topic show hq.orders 2>&1 | sed -n 's/.*mirror.origin=\([^ ,]*\).*/\1/p' | head -1)
    [ -n "$o_third" ] && break; sleep 0.25
done
[ -n "$o_branch" ] && [ "$o_third" = "$o_branch" ] && ok || bad "down the chain the origin stays hq's" "branch '$o_branch', third '$o_third'"
out=$("$BIN" hq mirror add loop3 --from third:hq.orders 2>&1); rc=$?
[ $rc -ne 0 ] && grep -q 'mirroring it back would copy them in a loop' <<<"$out" && ok \
    || bad "hq refuses its own records from the chain's end too" "rc $rc: $out"

# A source's mirror.origin past a cluster id's length (64) is no origin of ours: the mirror takes the source's own.
long=$(head -c 1000 /dev/zero | tr '\0' x)
"$BIN" hq topic create longorigin --partitions 1 >/dev/null 2>&1
"$BIN" hq topic alter longorigin --config "mirror.origin=$long" >/dev/null 2>&1
out=$("$BIN" branch mirror add hq.longorigin --from hq:longorigin 2>&1)
o_long=""
for _ in $(seq 1 40); do
    o_long=$("$BIN" branch topic show hq.longorigin 2>&1 | sed -n 's/.*mirror.origin=\([^ ,]*\).*/\1/p' | head -1)
    [ -n "$o_long" ] && break; sleep 0.25
done
[ -n "$o_branch" ] && [ "$o_long" = "$o_branch" ] && ok \
    || bad "a source's 1000-character mirror.origin is ignored, the source's own cluster id taken" "${o_long:0:80} vs $o_branch ($out)"

out=$("$BIN" branch mirror promote hq.orders 2>&1)
grep -q 'a topic of its own' <<<"$out" && ok || bad "a mirror is promoted" "$out"
show=$("$BIN" branch topic show hq.orders 2>&1)
! grep -q 'mirror' <<<"$show" && ok || bad "a promoted topic is no mirror and has no origin" "$show"
e=$(timeout 30 python3 - "$PB" "$HERE" 2>&1 <<'PY'
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
print(k.produce(k.Conn(int(sys.argv[1])), "hq.orders", 0, k.batch([(b"x", b"branch-write", [])]))[1])
PY
)
[ "$e" = 0 ] && ok || bad "and takes produces" "$e"

# A real Kafka broker as the source: it has no mirror.origin, so the mirror's is the cluster id Kafka answers in
# Metadata, the one its storage was formatted with.
PD=$((SL_PORT_BASE + 1813))
PK=$((SL_PORT_BASE + 1814))
if kafka_start "$PK"; then
    "$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server "127.0.0.1:$PK" --create --topic orders --partitions 1 \
        --replication-factor 1 >/dev/null 2>&1
    kid=$(sed -n 's/^cluster.id=//p' "$T/kafka/data/meta.properties" 2>/dev/null)
    "$BIN" create stream kfront -p "$PD" --shards 1 --anonymous --dir "$T/k" --replicate "kafka=127.0.0.1:$PK" -s >/dev/null 2>&1 \
        || bad "a site mirroring a Kafka cluster is made" ""
    for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PD " && break; sleep 0.1; done
    out=$("$BIN" kfront mirror add kafka.orders --from kafka:orders 2>&1)
    grep -q mirroring <<<"$out" && ok || bad "a stream mirrors a Kafka broker's topic" "$out"
    o_k=""
    for _ in $(seq 1 40); do
        o_k=$("$BIN" kfront topic show kafka.orders 2>&1 | sed -n 's/.*mirror.origin=\([^ ,]*\).*/\1/p' | head -1)
        [ -n "$o_k" ] && break; sleep 0.25
    done
    [ -n "$kid" ] && [ "$o_k" = "$kid" ] && ok || bad "its origin is the Kafka cluster's id" "origin '$o_k', Kafka's '$kid'"
    kafka_stop
else
    echo "  (no Kafka 4.4 at KAFKA_HOME: the Kafka source's rows not run)"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
