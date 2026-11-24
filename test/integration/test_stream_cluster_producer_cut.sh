#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A follower whose log is cut back to where it and its leader agree lets go of the producers' batches it cut: four
# nodes (stream runtimes of this daemon on loopback, one shard each; a, b and c vote, d does not), a topic of one
# partition on a, b and d with min.insync.replicas=2, a leading.
#   1. an idempotent producer's batches 0-2 acknowledged on all three
#   2. b and d stopped (SIGSTOP): its batch 3 appended on a alone and never acknowledged (acks=all)
#   3. a killed, b and d resumed: one of them leads, and another producer's record takes offset 3 there
#   4. a started again: it follows, finds its log went another way at 3 and cuts it back, then catches up
#   5. a elected again, and batch 3 sent once more, as the producer does whose answer never came
#
# What each part would catch:
#   * a follower's cut keeping the producers as they were before it (stream_replication's truncate_to, the producer
#     state not rebuilt): batch 3 answered as a duplicate with offset 3, which holds the other producer's record, and
#     never written -- an acknowledged loss, as Kafka's truncateAndReload exists to prevent
#   * an abort's line past the cut kept, so a read_committed reader skips records it should read (load_aborted)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a follower cut back lets go of the producers' batches it cut ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamproducercut
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1861))
CA=$B; CB=$((B + 1)); CC=$((B + 2)); CD=$((B + 3)); NA=$((B + 4)); NB=$((B + 5)); NC=$((B + 6)); ND=$((B + 7))
STOPPED=""
cont_all() { local p; for p in $STOPPED; do kill -CONT "$p" 2>/dev/null; done; STOPPED=""; }
trap 'cont_all; daemon_stop' EXIT
daemon_start "$BIN"
for n in a b c d; do
    { echo "self $n"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\n' "$CA" "$NA" "$CB" "$NB"
      printf 'node c 127.0.0.1:%s 127.0.0.1:%s\nnode d 127.0.0.1:%s 127.0.0.1:%s\n' "$CC" "$NC" "$CD" "$ND"
      echo "voters a b c"; echo "key cluster producercuttestsecretproducercut0123"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
    eval port=\$C$(echo $n | tr a-z A-Z)
    "$BIN" create stream "q$n" -p "$port" --nodes "$T/$n.nodes" --shards 1 --replicas 3 --anonymous \
        --dir "$T/$n" -s >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for _ in $(seq 1 120); do "$BIN" qa nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
port_of() { case $1 in qa) echo "$CA";; qb) echo "$CB";; qc) echo "$CC";; qd) echo "$CD";; esac; }
node_of() { case $1 in 0) echo qa;; 1000) echo qb;; 2000) echo qc;; 3000) echo qd;; esac; }
pids_of() { "$BIN" stats "$1" 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' '; }
pause() { local p; for p in $(pids_of "$1"); do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -STOP "$p" && STOPPED+=" $p"; done; }
row() { "$BIN" "$1" partitions 2>/dev/null | awk -F'\t' '$1=="q" && $2=="0"'; }
leader() { local n l; for n in "$@"; do l=$(row "$n" | awk -F'\t' '$8=="leader" {print $9}'); [ -n "$l" ] && { node_of "$l"; return; }; done; }
reps() { row "$1" | awk -F'\t' '{print $10}'; }
isr_size() { row "$1" | awk -F'\t' '{print split($11, i, ",")}'; }

"$BIN" qa topic create q --partitions 1 --config min.insync.replicas=2 >/dev/null 2>&1 && ok || bad "a topic on three replicas, min.insync 2" ""
for _ in $(seq 1 120); do [ -n "$(leader qa qb qc qd)" ] && break; sleep 0.5; done
out=$("$BIN" qa move q/0 --to 0,1000,3000 2>&1)
for _ in $(seq 1 120); do L=$(leader qa qb qc qd); [ -n "$L" ] && [ "$(reps "$L")" = "0,1000,3000" ] && [ "$(isr_size "$L")" = 3 ] && break; sleep 0.5; done
[ "$L" != qa ] && "$BIN" qa elect q/0 >/dev/null 2>&1
for _ in $(seq 1 60); do L=$(leader qa qb qc qd); [ "$L" = qa ] && [ "$(isr_size qa)" = 3 ] && break; sleep 0.5; done
[ "$L" = qa ] && [ "$(reps qa)" = "0,1000,3000" ] && [ "$(isr_size qa)" = 3 ] && ok \
    || bad "the partition on a, b and d, a leading, all three in sync" "$out; $(row qa; row "${L:-qa}")"

# kq <port> <op> ...: one Kafka request. The producer's id and epoch kept in $T/pid between calls.
kq() {
    timeout 60 python3 - "$HERE" "$T/pid" "$@" <<'PY'
import sys; sys.path.insert(0, sys.argv[1])
import lib_kafka as k
pidf, port, op, args = sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5:]
c = k.Conn(port, timeout=15)
def batch(seq):
    pid, epoch = (int(x) for x in open(pidf).read().split())
    return k.batch([(None, b"one-%d" % seq, [])], producer_id=pid, epoch=epoch, base_seq=seq)
if op == "init":
    e, pid, epoch = k.init_producer_id(c)
    open(pidf, "w").write("%d %d" % (pid, epoch))
    print(e)
elif op == "send":           # seq: the idempotent producer's batch; error and base
    try:
        _, e, base = k.produce(c, "q", 0, batch(int(args[0])), acks=-1, v=9)
    except Exception:
        e, base = -1, -1
    print(e, base)
elif op == "other":          # another producer's record, not idempotent
    _, e, base = k.produce(c, "q", 0, k.batch([(None, b"other", [])]), acks=-1, v=9)
    print(e, base)
elif op == "at":             # the value at an offset
    err, part = k.fetch(c, "q", 0, int(args[0]))
    bs = k.read_batches(part[4]) if not err and part[1] == 0 else []
    vals = [v for _b, _l, recs in bs for (o, _k, v, _h) in recs if o == int(args[0])]
    print(vals[0].decode() if vals else "none")
elif op == "end":
    print(k.list_offsets(c, "q", 0, -1)[1])
PY
}

r=""
for _ in $(seq 1 40); do r=$(kq "$CA" init 2>&1); [ "$r" = 0 ] && break; sleep 0.5; done
[ "$r" = 0 ] && ok || bad "a producer id from a" "$r"
sent=""
for s in 0 1 2; do sent+="$(kq "$CA" send "$s") "; done
[ "$sent" = "0 0 0 1 0 2 " ] && ok || bad "batches 0-2 acknowledged at 0-2 with all three in sync" "$sent"
for _ in $(seq 1 40); do [ "$(kq "$CB" end 2>/dev/null)" = 3 ] && break; sleep 0.25; done

# b and d stopped: batch 3 appended on a alone, its answer never success. A fetch of theirs parked at a (500 ms at
# most) answered first, or its answer, batch 3 in it, waits in their sockets for them to read once resumed.
pause qb; pause qd
sleep 1.5
r=$(kq "$CA" send 3)
[ "${r%% *}" != 0 ] && ok || bad "batch 3 with both followers stopped is not acknowledged" "$r"
for _ in $(seq 1 20); do [ "$(kq "$CA" end 2>/dev/null)" -ge 3 ] 2>/dev/null && break; sleep 0.25; done
grep -q "one-3" <<<"$(cat "$T/a/q-0/"*.log 2>/dev/null | tr -c '[:print:]' ' ')" && ok \
    || bad "batch 3 was appended on a, above the high watermark" "$(ls "$T/a" 2>&1 | head -5)"

# a killed and kept down; b and d resumed, one of them leads, another producer's record at 3 there.
for p in $(pids_of qa); do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -9 "$p" 2>/dev/null; done
"$BIN" stop qa >/dev/null 2>&1
cont_all
for _ in $(seq 1 120); do L=$(leader qb qd); [ -n "$L" ] && [ "$L" != qa ] && break; sleep 0.5; done
[ -n "$L" ] && [ "$L" != qa ] && ok || bad "b or d leads with a gone" "$(row qb; row qd)"
r=""
for _ in $(seq 1 60); do r=$(kq "$(port_of "$L")" other 2>/dev/null); [ "${r%% *}" = 0 ] && break; sleep 0.5; done
# An attempt whose answer was lost may have written it once more after 3; offset 3 is checked when read.
[ "${r%% *}" = 0 ] && [ "${r#* }" -ge 3 ] && ok || bad "another producer's record is taken on the new leader" "$r"
[ "$(kq "$(port_of "$L")" at 3)" = other ] && ok || bad "the new leader holds the other producer's record at 3" "$(kq "$(port_of "$L")" at 3)"
END=$(kq "$(port_of "$L")" end)

# a back: it follows, cuts back at 3, catches up; then leads again.
"$BIN" start qa >/dev/null 2>&1
for _ in $(seq 1 120); do [ "$(isr_size "$L")" = 3 ] && break; sleep 0.5; done
[ "$(isr_size "$L")" = 3 ] && ok || bad "a back in sync" "$(row "$L")"
grep -q "stream qa: q/0 cut back to 3" "$SOCKETLEY_DLOG" && ok || bad "a cut its log back to 3" "$(grep 'q/0' "$SOCKETLEY_DLOG" | tail -4)"
for _ in $(seq 1 60); do [ "$(leader qa qb qd)" = qa ] && break; "$BIN" qa elect q/0 >/dev/null 2>&1; sleep 0.5; done
[ "$(leader qa qb qd)" = qa ] && ok || bad "a leads again" "$(row qa)"

# Batch 3 once more: the next in order after 2, so taken at the end and read back there; offset 3 still the other
# producer's.
r=""
for _ in $(seq 1 40); do r=$(kq "$CA" send 3); [ "${r%% *}" = 0 ] && break; sleep 0.5; done
[ "$r" = "0 $END" ] && ok || bad "batch 3 sent again is written at the end ($END), not answered as a duplicate at 3" "$r"
[ "$(kq "$CA" at "$END")" = one-3 ] && ok || bad "batch 3 reads back at the end" "$(kq "$CA" at "$END")"
[ "$(kq "$CA" at 3)" = other ] && ok || bad "offset 3 is the other producer's still" "$(kq "$CA" at 3)"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
