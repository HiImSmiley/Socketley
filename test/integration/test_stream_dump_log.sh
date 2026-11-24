#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The stream's segment files are Kafka's own layout (§13 P1): Kafka 4.4's kafka-dump-log.sh reads a stream partition's
# .log, .index and .timeindex as it reads a broker's -- every batch with its offsets, codec and valid CRC, every record
# with its key, payload and headers, the offset index's entries pointing at batch starts, the time index rising.
#
# What it would catch:
#   * a batch header, CRC-32C or record layout that only the stream reads back (Kafka's tools and a broker would not)
#   * an offset index entry to a position that is no batch, or one Kafka's sanity check refuses
#   * a time index Kafka cannot read (its entries out of order or past the segment)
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

echo "=== Integration: kafka-dump-log.sh reads the stream's segments ==="
K=$KAFKA_HOME/bin
{ [ -x "$K/kafka-dump-log.sh" ] && command -v java >/dev/null 2>&1; } || { echo "  SKIP: Kafka 4.4 (KAFKA_HOME) and java are required"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamdumplog
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1795))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --fsync always --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
# Small segments and a dense index, so the dump sees several of each.
"$BIN" s topic create dl --partitions 1 --config segment.bytes=65536 --config index.interval.bytes=512 >/dev/null 2>&1 \
    && ok || bad "topic dl is made" ""

tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" "$T" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
errs = []
# 60 batches of 10 records, keys and a header each; every fifth batch compressed, the codecs this machine's Python
# has in turn (gzip always; snappy, lz4, zstd where their modules are), named for the dump's check.
codecs = [cc for cc in (1, 2, 3, 4) if k.compress(cc, b"x") is not None]
open(sys.argv[3] + "/codecs", "w").write(" ".join(sorted(["none"] + [{1: "gzip", 2: "snappy", 3: "lz4", 4: "zstd"}[cc] for cc in codecs])))
for b in range(60):
    recs = [(b"k%d-%d" % (b, i), b"v%d-%d-" % (b, i) + b"x" * 200, [(b"h", b"%d" % b)]) for i in range(10)]
    codec = codecs[(b // 5) % len(codecs)] if b % 5 == 4 else 0
    errs.append(k.produce(c, "dl", 0, k.batch(recs, codec=codec), v=9)[1])
check("600 records in 60 batches are taken", set(errs) == {0}, sorted(set(errs)))
print("end")
PY
)

seg_dir=$(find "$T/d" -type d -name 'dl-0' | head -1)
[ -n "$seg_dir" ] && ok || bad "the partition's directory is there" "$(find "$T/d" -maxdepth 4 | head -20)"
logs=$(ls "$seg_dir"/*.log 2>/dev/null | sort)
[ "$(wc -l <<<"$logs")" -ge 2 ] && ok || bad "the 64 KiB segments rolled" "$logs"

# Every segment: kafka-dump-log's deep iteration, the batches and records it prints counted and their values checked.
all=""
for f in $logs; do
    all+=$(timeout 120 "$K/kafka-dump-log.sh" --files "$f" --deep-iteration --print-data-log 2>&1)$'\n'
done
grep -qiE 'exception|error|corrupt' <<<"$all" && bad "kafka-dump-log reads every segment without an error" "$(grep -iE 'exception|error|corrupt' <<<"$all" | head -3)" || ok
printf '%s' "$all" > "$T/dump.txt"
tally_to_end < <(python3 - "$T/dump.txt" "$T/codecs" <<'PY'
import re, sys
out = open(sys.argv[1]).read()
want_codecs = open(sys.argv[2]).read().split()
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
batches = re.findall(r"baseOffset: (\d+) lastOffset: (\d+) count: (\d+).*?compresscodec: (\w+).*?isvalid: (\w+)", out)
check("60 batches, each with ten records", len(batches) == 60 and all(int(n) == 10 for _, _, n, _, _ in batches), batches[:3])
check("their offsets one after another from 0", [int(b) for b, _, _, _, _ in batches] == list(range(0, 600, 10)), [b for b, *_ in batches][:12])
check("every batch's CRC valid as Kafka checks it", all(v == "true" for *_, v in batches), [b for b in batches if b[4] != "true"][:3])
codecs = sorted({cc.lower() for _, _, _, cc, _ in batches})
check("every codec produced, and none, among them: %s" % " ".join(want_codecs), codecs == want_codecs, codecs)
recs = re.findall(r"\| offset: (\d+) .*?keySize: \d+ valueSize: \d+ .*?headerKeys: \[h\] key: (\S+) payload: (\S+)", out)
check("600 records, each its key and payload", len(recs) == 600, len(recs))
ok_vals = all(key == "k%d-%d" % (int(o) // 10, int(o) % 10) and payload.startswith("v%d-%d-" % (int(o) // 10, int(o) % 10))
              for o, key, payload in recs)
check("each record's key and payload the ones produced at its offset", ok_vals, recs[:2])
print("end")
PY
)

# The indexes: Kafka's sanity check over each, and what the offset index points at.
for f in $(ls "$seg_dir"/*.index | sort); do
    out=$(timeout 60 "$K/kafka-dump-log.sh" --files "$f" --index-sanity-check 2>&1)
    grep -q 'passed sanity check' <<<"$out" && ok || bad "$(basename "$f") passes Kafka's index sanity check" "$(tail -3 <<<"$out")"
done
idx=$(timeout 60 "$K/kafka-dump-log.sh" --files "$(ls "$seg_dir"/*.index | sort | head -1)" 2>&1)
n=$(grep -cE '^offset: [0-9]+ position: [0-9]+' <<<"$idx")
[ "$n" -ge 2 ] && ok || bad "the first segment's offset index has entries (index.interval.bytes=512)" "$(head -5 <<<"$idx")"
grep -qiE 'mismatch|exception' <<<"$idx" && bad "every offset index entry points at a batch (no mismatch)" "$(grep -iE 'mismatch|exception' <<<"$idx" | head -3)" || ok
tidx=$(timeout 60 "$K/kafka-dump-log.sh" --files "$(ls "$seg_dir"/*.timeindex | sort | head -1)" 2>&1)
grep -qiE 'exception|out of order|not increasing' <<<"$tidx" && bad "the time index reads, rising" "$(grep -iE 'exception|order|increasing' <<<"$tidx" | head -3)" || ok
grep -qE '^timestamp: [0-9]+ offset: [0-9]+' <<<"$tidx" && ok || bad "the time index has entries" "$(head -5 <<<"$tidx")"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
