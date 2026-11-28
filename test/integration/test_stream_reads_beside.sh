#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A Kafka connection whose request waits (a produce for its sync, a fetch for its records) goes on reading what the
# client sends behind it, up to 8 MiB, so a producer's next requests (librdkafka keeps five of up to 1 MiB in flight)
# are there when the one before is answered and go into one sync together. Measured on the desktop under
# --fsync always, one partition, 1 MiB requests: one sync a request, each 1 MB, while the stream left the next ones in
# the socket; read beside, 2.5 requests a sync and the producer's rate past the double.
#
# The wait here is a fetch's (max_wait 6 s on an empty topic), which the test holds as long as it likes, where a
# sync on the test's tmpfs is over before anything could be read beside it. Behind the fetch: one produce of 2 MiB.
#
# What it would catch:
#   * a waiting connection that reads no more than 64 KiB (conn_server's in_max) until its answer goes, the rest of
#     the client's requests kept in the socket: every sync carries one request
#   * the produce read beside the fetch answered before it, or lost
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

echo "=== Integration: a waiting Kafka connection reads the requests behind it ==="
command -v python3 >/dev/null 2>&1 && command -v ss >/dev/null 2>&1 || { echo "  SKIP: python3 and ss are required"; exit 0; }
daemon_isolate streamreadsbeside
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 2040))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream rb -p "$P" --shards 1 --anonymous --fsync always --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream of one shard is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" rb topic create quiet --partitions 1 >/dev/null 2>&1
"$BIN" rb topic create big --partitions 1 >/dev/null 2>&1

tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import subprocess, sys, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
c = k.Conn(port, timeout=20)
# Fetch v4 of the empty topic, waiting up to 6 s for a byte.
w = k.W(False)
w.i32(-1).i32(6000).i32(1).i32(1 << 20).i8(0).count(1).string("quiet").count(1).i32(0).i64(0).i32(1 << 20)
fetch_corr = c.send(1, 4, w.b)
time.sleep(0.3)
# Behind it, one produce of 2 MiB (four batches of four records of 128 KiB, each under the 1 MiB a batch may be), sent
# whole.
blob = b"".join(k.batch([(None, bytes([65 + 4 * j + i]) * (128 << 10), []) for i in range(4)]) for j in range(4))
w = k.W(False)
w.string(None).i16(-1).i32(10000).count(1).string("big").count(1).i32(0).bytes_(blob)
sent = time.time()
produce_corr = c.send(0, 3, w.b)
time.sleep(1.0)
# Still inside the fetch's wait: what the stream left unread in its end of the connection.
me = c.s.getsockname()[1]
out = subprocess.run(["ss", "-tnH", "state", "established", "( sport = :%d and dport = :%d )" % (port, me)],
                     capture_output=True, text=True).stdout.split()
left = int(out[0]) if out else -1
waited = time.time() - sent
check("still inside the fetch's wait when looked at", waited < 4.5, waited)
check("the stream reads the 2 MiB produce behind its waiting fetch, leaving under 64 KiB in the socket",
      0 <= left < (64 << 10), "%d bytes unread" % left)
got = []
for _ in range(2):
    corr, r = c.recv()
    got.append(corr)
    if corr == produce_corr:
        r.array(lambda: (r.string(), r.array(lambda: (r.i32(), r.i16(), r.i64(), r.i64())), ))
check("the fetch is answered first, then the produce", got == [fetch_corr, produce_corr], got)
_, part = k.fetch(c, "big", 0, 0, max_bytes=4 << 20)
recs = [r for b in k.read_batches(part[4]) for r in b[2]]
check("the produce's 16 records are in the log", len(recs) == 16, len(recs))
print("end")
PY
)

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
