#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Transactions under transaction.version 2 (KIP-890 part 2), spoken raw: Produce v12 adds its partition to the
# transaction at the coordinator itself, EndTxn v5 raises the producer's epoch at every end and says the new one,
# the markers carry it so a write of the ended transaction that comes late is fenced at the partition, a retried
# EndTxn is answered as the end it repeats, and TxnOffsetCommit v5 adds its group without AddOffsetsToTxn.
#
# What each part would catch:
#   * a v12 transactional produce refused (INVALID_TXN_STATE) because nothing added the partition first
#   * an EndTxn v5 that leaves the epoch where it was, or answers another than the raised one
#   * a late produce at the old epoch taken into the next transaction (the hanging transaction KIP-890 closes)
#   * an EndTxn retried after a lost answer fenced instead of answered
#   * an abort of a transaction that wrote nothing refused, or a commit of nothing taken
#   * a batch at the raised epoch taken before its sequence 0 (the marker left the producer no batch there), so the
#     batch 0 refused while the coordinator still marks the last end is refused for ever after (OUT_OF_ORDER, and the
#     transaction's commit waits until EndTxn times out: Kafka's perf test with transactions at 20,000 records)
#   * the same after a restart: a marker of a raised epoch read back from the log, the epoch before's batches kept
#   * offsets of a v5 TxnOffsetCommit left pending at the commit, since no AddOffsetsToTxn named the group
#   * ApiVersions not finalizing transaction.version 2, or not serving Produce 12 / EndTxn 5 / TxnOffsetCommit 5
#   * Kafka's Java client (4.4) failing a commit, an abort, an abort of nothing, offsets with a commit, or fencing,
#     under version 2 or after kafka-features.sh downgrades it to 1 (each with its own way of adding partitions)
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

echo "=== Integration: transactions under transaction.version 2 (KIP-890 part 2) ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
# Kafka's Java client for the rows at the end, found before daemon_isolate gives the test a HOME of its own.
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
KAFKA_HOME="${KAFKA_HOME:-$COMPAT/../kafka}"
daemon_isolate streamtxn2
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1805))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
# The anonymous client may administer the cluster, as Kafka without an authorizer lets it: kafka-features.sh's
# downgrade below is an UpdateFeatures, which a stream without --acl takes from an admin account only.
printf 'allow User:ANONYMOUS all cluster\nallow User:ANONYMOUS all topic:*\nallow User:ANONYMOUS all group:*\nallow User:ANONYMOUS all transactional-id:*\nallow Runtime:admin all topic:*\n' > "$T/acl"
"$BIN" create stream ev -p "$P" --shards 1 --anonymous --acl "$T/acl" --dir "$T/d" -s >/dev/null 2>&1 || bad "a stream of one shard is made" ""
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" ev topic create t --partitions 1 >/dev/null 2>&1 || bad "a topic is made" ""

tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" "$T/after" 2>&1 <<'PY'
import struct, sys, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k

def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]))

INVALID_PRODUCER_EPOCH, INVALID_TXN_STATE, CONCURRENT = 47, 48, 51
c = k.Conn(port)
TID = "tv2"

def init_pid():
    w = k.W(True)
    w.string(TID).i32(60000).i64(-1).i16(-1).tags()
    r = c.call(22, 4, w.b, flexible=True)
    r.i32()
    return r.i16(), r.i64(), r.i16()

def produce12(pid, epoch, seq, value):
    blob = k.batch([(b"k", value, [])], producer_id=pid, epoch=epoch, base_seq=seq, attributes=0x10)
    w = k.W(True)
    w.string(TID).i16(-1).i32(10000).count(1).string("t").count(1).i32(0).bytes_(blob).tags().tags().tags()
    r = c.call(0, 12, w.b, flexible=True)
    def part():
        idx = r.i32(); e = r.i16(); base = r.i64(); r.i64(); r.i64()
        r.array(lambda: (r.i32(), r.string(), r.tags())); r.string(); r.tags()
        return e, base
    res = r.array(lambda: (r.string(), r.array(part), r.tags())[:2])
    return res[0][1][0]

def end_txn(pid, epoch, commit):
    w = k.W(True)
    w.string(TID).i64(pid).i16(epoch).i8(1 if commit else 0).tags()
    r = c.call(26, 5, w.b, flexible=True)
    r.i32()
    return r.i16(), r.i64(), r.i16()

def txn_offset_commit(pid, epoch, group, offset):
    w = k.W(True)
    w.string(TID).string(group).i64(pid).i16(epoch).i32(-1).string("").string(None)
    w.count(1).string("t").count(1).i32(0).i64(offset).i32(-1).string(None).tags().tags().tags()
    r = c.call(28, 5, w.b, flexible=True)
    r.i32()
    res = r.array(lambda: (r.string(), r.array(lambda: (r.i32(), r.i16(), r.tags())[:2]), r.tags())[:2])
    return res[0][1][0][1]

def retried(f, *a):
    # An EndTxn is answered before its markers are all written, and until they are the next produce is told 19 (the
    # coordinator between ends, as Kafka maps it for a produce) and the next TxnOffsetCommit or EndTxn 51
    # (CONCURRENT_TRANSACTIONS), both to be asked again -- which a slower machine (the jetson, arm64) showed every time.
    for _ in range(100):
        r = f(*a)
        if (r[0] if isinstance(r, tuple) else r) not in (19, CONCURRENT):
            return r
        time.sleep(0.1)
    return r

def api_versions():
    w = k.W(True)
    w.string("lib_kafka").string("1").tags()
    r = c.call(18, 3, w.b, flexible=True, response_header_flexible=False)
    e = r.i16()
    keys = {}
    for key, lo, hi in r.array(lambda: (r.i16(), r.i16(), r.i16(), r.tags())[:3]):
        keys[key] = hi
    r.i32()
    # Tagged fields: 0 supported features, 1 finalized epoch, 2 finalized features.
    finalized = {}
    n = r.uv()
    for _ in range(n):
        tag, size = r.uv(), r.uv()
        end = r.p + size
        if tag == 2:
            for name, lo, hi in r.array(lambda: (r.string(), r.i16(), r.i16(), r.tags())[:3]):
                finalized[name] = hi
        r.p = end
    return e, keys, finalized

e, keys, fin = api_versions()
check("Produce 12, EndTxn 5 and TxnOffsetCommit 5 are served", keys.get(0, 0) >= 12 and keys.get(26, 0) >= 5 and keys.get(28, 0) >= 5, keys)
check("transaction.version is finalized at 2", fin.get("transaction.version") == 2, fin)

# The transaction's coordinator, as a client finds it first (FindCoordinator, key type 1): asking makes
# __transaction_state, which may take a moment; one shard, so it is this connection's.
def find_txn_coordinator():
    w = k.W(False)
    w.string(TID).i8(1)
    r = c.call(10, 1, w.b)
    r.i32()
    return r.i16()
deadline = time.time() + 20
while find_txn_coordinator() != 0 and time.time() < deadline:
    time.sleep(0.3)
deadline = time.time() + 20
while True:
    err, pid, epoch = init_pid()
    if err == 0 or time.time() > deadline:
        break
    time.sleep(0.3)
check("InitProducerId gives a producer id", err == 0 and pid >= 0, (err, pid, epoch))

e, base = produce12(pid, epoch, 0, b"one")
check("a v12 transactional produce is taken without AddPartitionsToTxn", e == 0, e)
e2, base2 = produce12(pid, epoch, 1, b"two")
check("and the next batch of the transaction too", e2 == 0, e2)

err, npid, nepoch = end_txn(pid, epoch, True)
check("EndTxn v5 commits and raises the epoch by one", err == 0 and npid == pid and nepoch == epoch + 1, (err, npid, nepoch))

# A batch of the ended transaction that comes late: the marker carried the raised epoch, so the partition fences it.
time.sleep(0.5)
e, _ = produce12(pid, epoch, 2, b"late")
check("a late produce at the old epoch is fenced", e == INVALID_PRODUCER_EPOCH, e)

# The commit's answer lost: asked again with the old epoch, it is answered as the end it repeats -- after
# CONCURRENT_TRANSACTIONS (51) while the commit's markers are still being written, which a client retries, as Kafka's.
deadline = time.time() + 10
while True:
    err, rpid, repoch = end_txn(pid, epoch, True)
    if err != 51 or time.time() > deadline:
        break
    time.sleep(0.1)
check("a retried EndTxn is answered with the raised epoch", err == 0 and rpid == pid and repoch == epoch + 1, (err, rpid, repoch))
err, _, _ = end_txn(pid, epoch, False)
check("a retry that asks the other outcome is refused", err == INVALID_TXN_STATE, err)

# The next transaction at the raised epoch, its sequence from 0; with the consumer's offsets added by the group's
# coordinator itself (v5), then aborted. A batch past 0 is refused first: the marker left the producer no batch at
# the raised epoch, so none but 0 follows on.
epoch = nepoch
e, _ = retried(produce12, pid, epoch, 1, b"gap")
check("at the raised epoch a batch past sequence 0 is refused as out of order", e == 45, e)
e, _ = retried(produce12, pid, epoch, 0, b"three")
check("the next transaction writes at the raised epoch from sequence 0", e == 0, e)
oc = retried(txn_offset_commit, pid, epoch, "g1", 7)
check("TxnOffsetCommit v5 is taken without AddOffsetsToTxn", oc == 0, oc)
err, _, nepoch = retried(end_txn, pid, epoch, False)
check("an abort raises the epoch again", err == 0 and nepoch == epoch + 1, (err, nepoch))
epoch = nepoch

# Offsets of a committed transaction take effect; the aborted one's do not.
e, _ = retried(produce12, pid, epoch, 0, b"four")
oc = retried(txn_offset_commit, pid, epoch, "g2", 11)
err, _, nepoch = retried(end_txn, pid, epoch, True)
check("a commit with offsets", e == 0 and oc == 0 and err == 0, (e, oc, err))
epoch = nepoch
time.sleep(0.5)
# One shard: every group's coordinator is the connection's.
got = {g: k.offset_fetch(c, g, "t", 0) for g in ("g1", "g2")}
check("the committed transaction's offsets are the group's", got["g2"][0] == 11, got)
check("the aborted one's are not", got["g1"][0] == -1, got)

# Nothing written: an abort ends it all the same and raises the epoch; a commit of nothing is no commit.
err, _, nepoch = retried(end_txn, pid, epoch, False)
check("an abort of nothing begun is taken and raises the epoch", err == 0 and nepoch == epoch + 1, (err, nepoch))
epoch = nepoch
err, _, _ = retried(end_txn, pid, epoch, True)
check("a commit of nothing begun is refused", err == INVALID_TXN_STATE, err)
# One more committed, its marker at the raised epoch the partition's last word on the producer before a restart.
e, _ = retried(produce12, pid, epoch, 0, b"five")
err, _, nepoch = retried(end_txn, pid, epoch, True)
check("a last commit before the restart", e == 0 and err == 0, (e, err))
open(sys.argv[3], "w").write("%d %d\n" % (pid, nepoch))
print("end")
PY
)

st=$("$BIN" stats ev 2>&1)
n=$(sed -n 's/^txn_implicit_adds://p' <<<"$st" | head -1)
[ "${n:-0}" -ge 3 ] && ok || bad "stats counts the implicit adds" "txn_implicit_adds '$n'"

# The stream started again: the partition's producers read back from its log, the last marker's raised epoch with
# no batch of its own, so the next transaction begins at sequence 0 there as before the restart. Two records, so the
# batch is not the last one's of the epoch before (sequence 0 to 0) answered as its duplicate and dropped.
"$BIN" stop ev >/dev/null 2>&1; "$BIN" start ev >/dev/null 2>&1 || bad "the stream starts again" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" $(cat "$T/after" 2>/dev/null) 2>&1 <<'PY'
import sys, time
port, pid, epoch = int(sys.argv[1]), int(sys.argv[3]), int(sys.argv[4]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = None
def produce12(seq):
    blob = k.batch([(b"k", b"six", []), (b"k", b"seven", [])], producer_id=pid, epoch=epoch, base_seq=seq, attributes=0x10)
    w = k.W(True)
    w.string("tv2").i16(-1).i32(10000).count(1).string("t").count(1).i32(0).bytes_(blob).tags().tags().tags()
    r = c.call(0, 12, w.b, flexible=True)
    def part():
        r.i32(); e = r.i16(); r.i64(); r.i64(); r.i64()
        r.array(lambda: (r.i32(), r.string(), r.tags())); r.string(); r.tags()
        return e
    return r.array(lambda: (r.string(), r.array(part), r.tags())[:2])[0][1][0]
# Asked again while the stream comes up (not leader yet, the coordinator loading, between ends).
e = None
for _ in range(100):
    try:
        if c is None:
            c = k.Conn(port)
        e = produce12(0)
    except Exception as x:
        c, e = None, repr(x)
    if e not in (6, 14, 15, 16, 19, 51) and not isinstance(e, str):
        break
    time.sleep(0.2)
good = e == 0
print(("ok " if good else "bad ") + "after a restart the raised epoch's next transaction begins at sequence 0"
      + ("" if good else " -- %s" % (e,)))
print("end")
PY
)


# ─── Apache Kafka's Java client (4.4) under transaction.version 2, then 1 ─────
# Kafka's own transactional producer takes version 2 when the broker finalizes it (its partitions added by Produce
# v12 itself, every EndTxn v5 raising the epoch), and version 1 after kafka-features.sh downgrades it: commit, abort,
# abort of nothing, offsets with a commit and an abort, a zombie fenced, read_committed seeing exactly the committed.
if command -v java >/dev/null 2>&1 && ls "$KAFKA_HOME"/libs/kafka-clients-*.jar >/dev/null 2>&1; then
    adds() { "$BIN" stats ev 2>&1 | sed -n 's/^txn_implicit_adds://p' | head -1; }
    java_txn() { timeout 180 java -cp "$KAFKA_HOME/libs/*" "$HERE/kafka_clients/java/Txn.java" "127.0.0.1:$P" "$1" 2>"$T/$1.err"; }
    a0=$(adds)
    tally_to_end < <(java_txn tv2)
    a1=$(adds)
    [ "${a1:-0}" -gt "${a0:-0}" ] && ok || bad "under version 2 the Java client adds its partitions by Produce v12" "adds $a0 -> $a1 $(tail -3 "$T/tv2.err")"
    out=$(timeout 60 "$KAFKA_HOME/bin/kafka-features.sh" --bootstrap-server "127.0.0.1:$P" downgrade --feature transaction.version=0 2>&1)
    lvl=$(timeout 60 "$KAFKA_HOME/bin/kafka-features.sh" --bootstrap-server "127.0.0.1:$P" describe 2>&1 \
        | awk '/Feature: transaction.version/ {for (i = 1; i <= NF; i++) if ($i == "FinalizedVersionLevel:") print $(i+1)}')
    [ "$lvl" = 0 ] && ok || bad "kafka-features.sh downgrades transaction.version to 0" "$out / level '$lvl'"
    tally_to_end < <(java_txn tv1)
    a2=$(adds)
    [ "${a2:-0}" = "${a1:-0}" ] && ok || bad "under version 1 it adds them by AddPartitionsToTxn, none by Produce" "adds $a1 -> $a2"
else
    echo "  SKIP: the Java client rows need java and Kafka 4.4's libs at $KAFKA_HOME"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
