#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A leader restarted while its in-sync set is under min.insync.replicas (two nodes, a topic on both, min.insync 2,
# the follower gone): what it takes with acks=1 after the restart is no more readable than before it, until the
# follower is back and has it.
#
# What it would catch:
#   * a leader that comes back without a high watermark and, the in-sync set too small to move one, reads to its own
#     log's end: records only it holds shown to consumers, which KIP-966's rule keeps from them before the restart
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a leader restarted under min.insync.replicas keeps its watermark ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamisrrestart
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1870))
CA=$B; CB=$((B + 1)); NA=$((B + 2)); NB=$((B + 3))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
for n in a b; do
    { echo "self $n"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\n' "$CA" "$NA" "$CB" "$NB"
      echo "voters a"; echo "key cluster isrrestarttestsecretisrrestart0123"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
done
"$BIN" create stream ra -p "$CA" --nodes "$T/a.nodes" --shards 1 --replicas 2 --anonymous --dir "$T/a" -s \
    >/dev/null 2>&1 && ok || bad "node a is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream rb -p "$CB" --nodes "$T/b.nodes" --shards 1 --replicas 2 --anonymous --dir "$T/b" -s \
    >/dev/null 2>&1 && ok || bad "node b is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 120); do "$BIN" rb nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
"$BIN" ra topic create f --partitions 1 --config min.insync.replicas=2 >/dev/null 2>&1 && ok || bad "a topic on both, min.insync 2" ""
row() { "$BIN" "$1" partitions 2>/dev/null | awk -F'\t' '$1=="f" && $2=="0"'; }
isr_size() { row "$1" | awk -F'\t' '{print split($11, i, ",")}'; }
leads() { row "$1" | awk -F'\t' '$8=="leader" {print $9}'; }
for _ in $(seq 1 120); do [ "$(isr_size ra)" = 2 ] && [ -n "$(leads ra)" ] && break; sleep 0.5; done
[ "$(leads ra)" = 0 ] || "$BIN" ra elect f/0 >/dev/null 2>&1
for _ in $(seq 1 60); do [ "$(leads ra)" = 0 ] && [ "$(isr_size ra)" = 2 ] && break; sleep 0.5; done
[ "$(leads ra)" = 0 ] && [ "$(isr_size ra)" = 2 ] && ok || bad "a leads the partition, both in sync" "$(row ra)"

kreq() {   # op ...: produce <acks> <tag> <count> -> error; latest -> error and offset
    timeout 30 python3 - "$HERE" "$CA" "$@" <<'PY'
import sys; sys.path.insert(0, sys.argv[1])
import lib_kafka as k
port, op, args = int(sys.argv[2]), sys.argv[3], sys.argv[4:]
try:
    c = k.Conn(port, timeout=15)
    if op == "produce":
        acks, tag, n = int(args[0]), args[1].encode(), int(args[2])
        print(k.produce(c, "f", 0, k.batch([(None, b"%s-%d" % (tag, i), []) for i in range(n)]), acks=acks)[1])
    else:
        e, off, _ = k.list_offsets(c, "f", 0, -1)
        print(e, off)
except Exception as x:
    print(-1, -1)
PY
}
produce_ok() { local out; for _ in $(seq 1 60); do out=$(kreq produce "$@"); [ "$out" = 0 ] && return 0; sleep 0.5; done; echo "$out"; return 1; }
latest() { kreq latest | awk '{print $2}'; }

produce_ok -1 base 10 >/dev/null && ok || bad "ten records with acks=all, both in sync" ""
[ "$(latest)" = 10 ] && ok || bad "the high watermark at 10" "$(latest)"

# The follower gone for good, until the leader has taken it out of the in-sync set (replica.lag.time.max.ms, 30 s).
"$BIN" stop rb >/dev/null 2>&1
for _ in $(seq 1 160); do [ "$(isr_size ra)" = 1 ] && break; sleep 0.5; done
[ "$(isr_size ra)" = 1 ] && ok || bad "with b stopped the in-sync set is the leader alone" "$(row ra)"
produce_ok 1 alone 5 >/dev/null && ok || bad "acks=1 is taken by the leader alone" ""
[ "$(latest)" = 10 ] && ok || bad "what the leader alone holds is not readable (KIP-966)" "$(latest)"

# The leader restarted, still alone: its log's end is what it alone can lead on from; nothing it takes after is read.
"$BIN" stop ra >/dev/null 2>&1
"$BIN" start ra >/dev/null 2>&1
for _ in $(seq 1 120); do [ "$(leads ra)" = 0 ] && [ "$(kreq latest | awk '{print $1}')" = 0 ] && break; sleep 0.5; done
[ "$(leads ra)" = 0 ] && [ "$(isr_size ra)" = 1 ] && ok || bad "a leads again after its restart, alone in sync" "$(row ra)"
before=$(latest)
[ "$before" = 15 ] && ok || bad "after the restart it reads to where its log ended then" "$before"
produce_ok 1 after 5 >/dev/null && ok || bad "acks=1 after the restart" ""
sleep 2
[ "$(latest)" = 15 ] && ok || bad "and what it took after the restart, alone, is not readable" "$(latest)"

"$BIN" start rb >/dev/null 2>&1
for _ in $(seq 1 240); do [ "$(isr_size ra)" = 2 ] && [ "$(latest)" = 20 ] && break; sleep 0.5; done
[ "$(isr_size ra)" = 2 ] && [ "$(latest)" = 20 ] && ok || bad "b back and in sync: every record readable" "$(row ra); latest $(latest)"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
