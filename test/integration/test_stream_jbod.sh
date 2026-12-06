#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# JBOD and the other P3 storage verbs with Kafka's own tools: a stream on two --dir directories spreads a new topic's
# partitions over both, kafka-log-dirs.sh lists each directory with its partitions, kafka-reassign-partitions.sh moves
# a partition to the other directory while it is written (every record there after, in order, and after a restart);
# --scrub finds a flipped byte in a sealed segment; kafka-features.sh describes, downgrades and upgrades a feature
# and is refused one it may not change.
#
# What each part would catch:
#   * every partition of a new topic on one directory (directories that tie on free bytes)
#   * DescribeLogDirs naming a directory without its partitions, or a partition where it is not
#   * a move between directories that loses, reorders or doubles a record written during it, or that a restart undoes
#   * a produce refused while its partition moves, so the records after it are lost
#   * a corrupt sealed segment the scrub passes over, or a clean one it calls corrupt
#   * UpdateFeatures not kept, a dry run that changes, metadata.version changed
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_kafka.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: JBOD, --scrub and features with Kafka's tools ==="
K=${KAFKA_HOME:-}/bin
{ [ -x "$K/kafka-log-dirs.sh" ] && command -v java >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; } \
    || { echo "  SKIP: Kafka's tools (KAFKA_HOME), java and python3 are required"; exit 0; }
daemon_isolate streamjbod
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1620))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops-pencil-long\n' | "$BIN" stream passwd "$T/users" ops >/dev/null 2>&1
printf 'allow User:ops all topic:*\nallow User:ops all group:*\nallow User:ops all cluster\n' > "$T/acl"
printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=SCRAM-SHA-512\nsasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="ops" password="ops-pencil-long";\n' > "$T/ops.props"
D1=$T/d1 D2=$T/d2
up() { for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && return 0; sleep 0.1; done; return 1; }
"$BIN" create stream s -p "$P" --shards 1 --users "$T/users" --acl "$T/acl" --dir "$D1,$D2" --scrub 1h -s >/dev/null 2>&1 \
    && ok || bad "a stream on two directories is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up
KT() { local tool=$1; shift; timeout 90 "$K/$tool" --bootstrap-server "127.0.0.1:$P" --command-config "$T/ops.props" "$@" 2>&1; }

# ─── a new topic over both directories ─────────────────────────────────────
"$BIN" s topic create t --partitions 6 --config segment.bytes=262144 >/dev/null 2>&1
n1=$(ls -d "$D1"/t-* 2>/dev/null | wc -l); n2=$(ls -d "$D2"/t-* 2>/dev/null | wc -l)
[ "$n1" -ge 2 ] && [ "$n2" -ge 2 ] && [ $((n1 + n2)) = 6 ] && ok || bad "a new topic's six partitions are spread over both directories" "$n1 in d1, $n2 in d2"
out=$(timeout 90 "$K/kafka-log-dirs.sh" --bootstrap-server "127.0.0.1:$P" --command-config "$T/ops.props" --describe --broker-list 0 2>&1)
python3 - "$out" "$D1" "$D2" <<'PY' && ok || bad "kafka-log-dirs.sh lists both directories, each with the partitions it holds" "$(tail -c 600 <<<"$out")"
import json, os, sys
doc = json.loads([l for l in sys.argv[1].splitlines() if l.startswith("{")][-1])
dirs = {d["logDir"]: sorted(p["partition"] for p in d["partitions"] if p["partition"].startswith("t-")) for d in doc["brokers"][0]["logDirs"]}
for d in sys.argv[2:4]:
    assert dirs.get(d) == sorted(x for x in os.listdir(d) if x.startswith("t-")), (d, dirs)
PY

# ─── a move between directories while the partition is written ────────────
X=$(basename "$(ls -d "$D1"/t-* | head -1)"); XP=${X#t-}
python3 -c 'import sys
for i in range(1, 1501): print("r%06d-%s" % (i, "x" * 400))' > "$T/want"
"$BIN" s produce t --partition "$XP" < "$T/want" >/dev/null 2>&1
echo "{\"version\":1,\"partitions\":[{\"topic\":\"t\",\"partition\":$XP,\"replicas\":[0],\"log_dirs\":[\"$D2\"]}]}" > "$T/mv.json"
# Records written back to back from before the move is asked until after it is done, so one comes while it is let go.
rm -f "$T/stop"
( python3 -u -c 'import os, sys, time
end = time.time() + 60
i = 1501
while not os.path.exists(sys.argv[1]) and time.time() < end:
    sys.stdout.write("r%06d-%s\n" % (i, "x" * 40)); i += 1' "$T/stop" |
  tee "$T/sent" | "$BIN" s produce t --partition "$XP" > "$T/prod.out" 2>&1; echo $? > "$T/prod.rc" ) &
prod=$!
out=$(KT kafka-reassign-partitions.sh --execute --reassignment-json-file "$T/mv.json")
grep -qi 'successfully started' <<<"$out" && ok || bad "kafka-reassign-partitions.sh starts the move to the other directory" "$(tail -3 <<<"$out")"
for _ in $(seq 1 300); do [ -d "$D2/$X" ] && [ ! -d "$D1/$X" ] && break; sleep 0.1; done
sleep 0.5; touch "$T/stop"; wait "$prod"
[ "$(cat "$T/prod.rc")" = 0 ] && ok || bad "a produce while its partition moves is held until it is placed, not refused" "$(wc -l < "$T/sent") sent; $(head -c 300 "$T/prod.out")"
cat "$T/sent" >> "$T/want"
[ -d "$D2/$X" ] && [ ! -d "$D1/$X" ] && ok || bad "$X lies in the other directory after the move, and no longer in the first" "$(ls "$D1" | tr '\n' ' ') | $(ls "$D2" | tr '\n' ' ')"
for _ in $(seq 1 20); do
    out=$(KT kafka-reassign-partitions.sh --verify --reassignment-json-file "$T/mv.json")
    grep -qi 'completed successfully' <<<"$out" && break; sleep 1
done
grep -qi 'completed successfully' <<<"$out" && ok || bad "--verify says the move is done" "$(tail -3 <<<"$out")"
"$BIN" s consume t --partition "$XP" --from earliest --count 1000000 > "$T/got" 2>&1
cmp -s "$T/want" "$T/got" && ok || bad "every record written before and during the move is there once, in order" "$(wc -l < "$T/got") lines; $(diff "$T/want" "$T/got" | head -3 | cut -c1-80)"
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; up
"$BIN" s consume t --partition "$XP" --from earliest --count 1000000 > "$T/got" 2>&1
cmp -s "$T/want" "$T/got" && [ -d "$D2/$X" ] && ok || bad "and after a restart, from the directory it moved to" "$(wc -l < "$T/got") lines"

# ─── --scrub ───────────────────────────────────────────────────────────────
# A pass begins at the start: every sealed segment read back, none corrupt.
for _ in $(seq 1 100); do [ "$("$BIN" stats s | awk -F: '/^scrub_segments:/ {print $2}')" -ge 2 ] 2>/dev/null && break; sleep 0.2; done
st=$("$BIN" stats s)
segs=$(awk -F: '/^scrub_segments:/ {print $2}' <<<"$st"); errs=$(awk -F: '/^scrub_errors:/ {print $2}' <<<"$st")
[ "${segs:-0}" -ge 2 ] && [ "$errs" = 0 ] && ok || bad "a scrub pass reads every sealed segment and finds nothing wrong" "$(grep scrub <<<"$st" | tr '\n' ' ')"
"$BIN" stop s >/dev/null 2>&1
seg=$(ls "$D2/$X"/*.log | sort | head -1)
python3 - "$seg" <<'PY'
import sys
with open(sys.argv[1], "r+b") as f:
    f.seek(300); b = f.read(1); f.seek(300); f.write(bytes([b[0] ^ 0x20]))
PY
"$BIN" start s >/dev/null 2>&1; up
for _ in $(seq 1 150); do [ "$("$BIN" stats s | awk -F: '/^scrub_errors:/ {print $2}')" -ge 1 ] 2>/dev/null && break; sleep 0.2; done
errs=$("$BIN" stats s | awk -F: '/^scrub_errors:/ {print $2}')
[ "${errs:-0}" -ge 1 ] && grep -q "the scrub found t/$XP .*fails its CRC" "$SOCKETLEY_DLOG" && ok \
    || bad "a byte flipped in a sealed segment is found by the next pass, the partition named" "errors=$errs; $(grep -i scrub "$SOCKETLEY_DLOG" | tail -2)"

# ─── features ──────────────────────────────────────────────────────────────
level() { KT kafka-features.sh describe | awk -v f="$1" '$2 == f {for (i = 1; i <= NF; i++) if ($i == "FinalizedVersionLevel:") print $(i + 1)}'; }
[ "$(level group.version)" = 1 ] && [ "$(level transaction.version)" = 2 ] && ok || bad "kafka-features.sh describe gives the finalized levels" "$(KT kafka-features.sh describe)"
KT kafka-features.sh downgrade --feature group.version=0 --dry-run >/dev/null
[ "$(level group.version)" = 1 ] && ok || bad "a dry run changes nothing" "$(level group.version)"
out=$(KT kafka-features.sh downgrade --feature group.version=0)
[ "$(level group.version)" = 0 ] && ok || bad "a downgrade is kept" "$out"
KT kafka-features.sh upgrade --feature group.version=1 >/dev/null
[ "$(level group.version)" = 1 ] && ok || bad "and an upgrade back" "$(level group.version)"
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; up
KT kafka-features.sh downgrade --feature group.version=0 >/dev/null; "$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; up
[ "$(level group.version)" = 0 ] && ok || bad "a level set is kept over a restart" "$(level group.version)"
# Kafka 4.4's tool speaks UpdateFeatures v2, whose answer carries only a top-level error.
out=$(KT kafka-features.sh upgrade --feature group.version=7)
grep -qi 'can not upgrade\|could not\|failed' <<<"$out" && ! grep -qi 'was upgraded' <<<"$out" && [ "$(level group.version)" = 0 ] && ok \
    || bad "a level past the served ones is refused, and the tool is told so" "$out"
out=$(KT kafka-features.sh upgrade --metadata 4.0-IV3)
! grep -qi 'was upgraded' <<<"$out" && grep -q '3.9-IV0' <<<"$(KT kafka-features.sh describe)" && ok \
    || bad "metadata.version may not be changed, and the tool is told so" "$out"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
