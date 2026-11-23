#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A topic's life on disk: deleted the way Kafka deletes (each partition directory renamed to <topic>-<p>.<id>-delete
# at once and removed after), made again under the same name at once, leftovers of a crash swept at start; and the
# metadata journal: every answered create, alter and delete there after a kill -9, a state dir from before the
# journal taken in, and every shard of three seeing a topic as soon as it is answered.
#
# What each part would catch:
#   * a delete that blocks the loop on removing files, or leaves the old directory where the new topic goes
#   * a topic made again right after a delete reading the old topic's records
#   * *-delete directories left forever after a crash
#   * an answered CreateTopics, AlterConfigs or DeleteTopics lost to a kill -9 (answered before the journal's sync)
#   * a stream from before the journal starting without its topics
#   * a shard answering Metadata without a topic the controlling shard has answered as made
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

echo "=== Integration: a topic's deletion and the metadata journal ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamtopiclife
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1930))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
wait_up() { for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$1 " && return 0; sleep 0.1; done; return 1; }
kill_worker() {
    local pids p
    pids=$("$BIN" stats "$1" 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' ')
    [ -n "$pids" ] || return 1
    for p in $pids; do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -9 "$p" 2>/dev/null; done
    for _ in $(seq 1 40); do
        local alive=0
        for p in $pids; do kill -0 "$p" 2>/dev/null && alive=1; done
        [ "$alive" = 0 ] && return 0
        sleep 0.25
    done
    return 1
}
"$BIN" create stream s -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_up "$P"

# ─── delete and make again ─────────────────────────────────────────────────
"$BIN" s topic create big --partitions 2 >/dev/null 2>&1
head -c 20000000 /dev/urandom | base64 -w 1000 | "$BIN" s produce big >/dev/null 2>&1
[ -d "$T/d/big-0" ] && ok || bad "the topic's partitions are directories" "$(ls "$T/d")"
start=$(date +%s%N)
"$BIN" s topic delete big >/dev/null 2>&1 && ok || bad "the topic is deleted" ""
ms=$(( ($(date +%s%N) - start) / 1000000 ))
[ ! -d "$T/d/big-0" ] && ok || bad "its directory is gone from its place at once" "$(ls "$T/d")"
"$BIN" s topic create big --partitions 2 >/dev/null 2>&1 && ok || bad "the name is made again at once" "after ${ms} ms"
"$BIN" s produce big fresh >/dev/null 2>&1
out=$("$BIN" s consume big --from earliest 2>&1)
[ "$out" = fresh ] && ok || bad "the new topic holds only its own record" "$(head -c 200 <<<"$out")"
for _ in $(seq 1 100); do [ -z "$(ls -d "$T"/d/*-delete 2>/dev/null)" ] && break; sleep 0.1; done
[ -z "$(ls -d "$T"/d/*-delete 2>/dev/null)" ] && ok || bad "the renamed directories are removed after" "$(ls "$T/d")"

# A crash between the rename and the removal: the next start sweeps what is left.
"$BIN" stop s >/dev/null 2>&1
mkdir -p "$T/d/gone-0.0123456789abcdef0123456789abcdef-delete" && echo x > "$T/d/gone-0.0123456789abcdef0123456789abcdef-delete/00000000000000000000.log"
"$BIN" start s >/dev/null 2>&1; wait_up "$P"
for _ in $(seq 1 50); do [ ! -d "$T/d/gone-0.0123456789abcdef0123456789abcdef-delete" ] && break; sleep 0.1; done
[ ! -d "$T/d/gone-0.0123456789abcdef0123456789abcdef-delete" ] && ok || bad "a leftover -delete directory is swept at start" "$(ls "$T/d")"
grep -q '^gone ' <<<"$("$BIN" s topics)" && bad "and is no topic" "$("$BIN" s topics)" || ok

# ─── the journal ───────────────────────────────────────────────────────────
[ -f "$T/d/../d/meta/journal" ] || [ -n "$(find "$T" -path '*meta/journal' 2>/dev/null)" ] && ok || bad "the stream keeps meta/journal" "$(find "$T" -path '*meta*' | head)"
tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
errs = [e for i in range(200) for _, e, _ in k.create_topics(c, "j%d" % i, 1)]
check("200 CreateTopics are each answered without error", errs == [0] * 200, [e for e in errs if e][:5])
print("end")
PY
)
"$BIN" s topic delete j7 >/dev/null 2>&1
"$BIN" s topic alter j8 --config retention.ms=12345678 >/dev/null 2>&1
kill_worker s && ok || bad "the worker is killed with SIGKILL right after the answers" ""
wait_up "$P" || { "$BIN" start s >/dev/null 2>&1; wait_up "$P"; }
t=$("$BIN" s topics 2>&1)
n=$(grep -c '^j[0-9]* ' <<<"$t")
[ "$n" = 199 ] && ok || bad "every answered create is there after the kill, the delete too" "$n of 199"
grep -q '^j8 .*retention.ms=12345678' <<<"$t" && ok || bad "and the alter" "$(grep '^j8 ' <<<"$t")"

# A state dir from before the journal: its meta/topics is taken in.
"$BIN" stop s >/dev/null 2>&1
j=$(find "$T" -path '*meta/journal' | head -1)
rm -f "$j"
"$BIN" start s >/dev/null 2>&1; wait_up "$P"
n=$("$BIN" s topics 2>&1 | grep -c '^j[0-9]* ')
[ "$n" = 199 ] && [ -f "$j" ] && ok || bad "a stream of meta/topics only starts with all its topics and writes a journal" "$n, $(ls "$(dirname "$j")")"

# Three shards: a topic answered as made is in every shard's Metadata.
P3=$((P + 20))
"$BIN" create stream s3 -p "$P3" --shards 3 --anonymous --dir "$T/d3" -s >/dev/null 2>&1
for q in "$P3" $((P3 + 1)) $((P3 + 2)) $((P3 + 3)); do wait_up "$q"; done
tally_to_end < <(timeout 60 python3 -u - "$P3" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
shards = [k.Conn(port + 1 + i) for i in range(3)]
missing = []
for i in range(20):
    (n, e, _), = k.create_topics(c, "m%d" % i, 3)
    for j, s in enumerate(shards):
        _, t = k.metadata(s, ["m%d" % i], 1)
        if t.get("m%d" % i, (3,))[0] != 0:
            missing.append((i, j, t))
check("a topic answered as made is in the Metadata of each of the three shards at once", not missing, missing[:3])
print("end")
PY
)

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
