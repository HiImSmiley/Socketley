#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# suite: host -- its daemon runs in a transient systemd scope with a memory bound, which a namespace of its own cannot make
# Integration test: a merge into one segment (POST /indexes/<uid>/compact) under a memory bound the index's own size
# passes, the daemon and its workers in a systemd scope with MemoryMax and no swap: the merge writes its postings out
# as it makes them, so it stays below the bound where holding the merged segment whole is killed by the kernel.
# Documents a deterministic corpus (Zipf-distributed words), the hit totals of a set of words compared before and
# after the merge and with the corpus's own counts.  Skipped without a user systemd that makes scopes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a merge that holds the merged segment's postings whole, killed past the bound (the W1b merge of a 5.5 GB index
#     peaked at 13.8 GB)
#   * a streamed merge that loses or misplaces postings: a word's documents differing from the corpus's or from
#     before the merge
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

# A quarter under a sanitizer, which indexes tens of times slower: 240,000 took past the six minutes a task is waited.
DOCS=${MERGE_DOCS:-$(build_sanitized && echo 60000 || echo 240000)}
LIMIT=${MERGE_LIMIT:-3G}
# MERGE_UNIT names the scope, so its MemoryPeak can be read beside the run.
systemd-run --user --scope --quiet -p MemoryMax=64M true >/dev/null 2>&1 || { echo "  SKIP: no user systemd that makes scopes"; exit 0; }

daemon_isolate search_merge_memory
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1995))
# The index on a disk: on a tmpfs /tmp its files are memory, charged to the scope beside what the merge holds.
S="$T/s"
if [ "$(stat -f -c %T "$T")" = tmpfs ]; then
    [ "$(stat -f -c %T /var/tmp 2>/dev/null)" != tmpfs ] && S=$(mktemp -d /var/tmp/socketley-merge-XXXXXX) ||
        { echo "  SKIP: /tmp and /var/tmp are tmpfs, so the index's files would count against the bound"; exit 0; }
fi
trap 'daemon_stop; [ "$S" = "$T/s" ] || rm -rf "$S"' EXIT

echo "=== Integration: a merge into one segment under a memory bound ($DOCS documents, MemoryMax=$LIMIT) ==="
cat > "$T/limited" <<EOF
#!/usr/bin/env bash
exec systemd-run --user --scope --quiet ${MERGE_UNIT:+--unit=$MERGE_UNIT} -p MemoryMax=$LIMIT -p MemorySwapMax=0 "$BIN" "\$@"
EOF
chmod +x "$T/limited"
daemon_start "$T/limited"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$S" --fsync never -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
H=(-H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json')
api() { curl -s -X "$1" "${H[@]}" "http://127.0.0.1:$P$2" ${3:+--data-binary "$3"}; }
# A task's end, or "killed" as soon as the daemon is gone (the kernel's answer to a merge past the bound).
wait_task() { for _ in $(seq 1 1800); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || { echo killed; return; }; s=$(api GET "/tasks/$1" | jq_py 'print(d.get("status"))'); case $s in succeeded|failed|canceled) echo "$s"; return;; esac; sleep 0.2; done; echo timeout; }

api POST /indexes '{"uid":"m","primaryKey":"id"}' >/dev/null
t=$(api PATCH /indexes/m/settings '{"searchableAttributes":["text"],"typoTolerance":{"enabled":false},"prefixSearch":"disabled","stopWords":[]}' | jq_py 'print(d["taskUid"])')
wait_task "$t" >/dev/null
# The corpus in batches of 10,000, and the documents each probe word is in.
python3 - "$T" "$DOCS" <<'PY'
import json, random, sys
t, n = sys.argv[1], int(sys.argv[2])
rng = random.Random(1129)
letters = 'abcdefghijklmnopqrstuvwxyz'
vocab = [''.join(rng.choice(letters) for _ in range(rng.randint(4, 10))) for _ in range(60000)]
cum, acc = [], 0.0
for i in range(len(vocab)):
    acc += 1.0 / (i + 1)
    cum.append(acc)
probes = [vocab[i] for i in (0, 3, 40, 700, 9000, 30000, 59999)]
count = {w: 0 for w in probes}
for b in range(0, n, 10000):
    with open(f'{t}/batch-{b // 10000:04d}.ndjson', 'w') as f:
        for i in range(b, min(b + 10000, n)):
            words = rng.choices(vocab, cum_weights=cum, k=300)
            for w in set(words) & count.keys():
                count[w] += 1
            f.write(json.dumps({'id': i, 'text': ' '.join(words)}) + '\n')
json.dump({'probes': probes, 'count': count}, open(f'{t}/probes.json', 'w'))
PY
last=
for f in "$T"/batch-*.ndjson; do
    last=$(curl -s -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/x-ndjson' --data-binary @"$f" "http://127.0.0.1:$P/indexes/m/documents" | jq_py 'print(d["taskUid"])')
done
same "every batch indexed" "$(wait_task "$last") $(api GET /indexes/m/stats | jq_py 'print(d["numberOfDocuments"])')" "succeeded $DOCS"
totals() { for w in $(jq_py 'print(" ".join(d["probes"]))' < "$T/probes.json"); do api POST /indexes/m/search "{\"q\":\"$w\",\"hitsPerPage\":1,\"page\":1}" | jq_py 'print(d["totalHits"])'; done | tr '\n' ' '; }
before=$(totals)
same "the probe words' totals are the corpus's" "$before" "$(jq_py 'print(" ".join(str(d["count"][w]) for w in d["probes"]) + " ")' < "$T/probes.json")"
t=$(api POST /indexes/m/compact | jq_py 'print(d["taskUid"])')
same "the merge into one segment under MemoryMax=$LIMIT ends, its daemon alive" "$(wait_task "$t") $(kill -0 "$SOCKETLEY_DPID" 2>/dev/null && echo alive || echo killed)" "succeeded alive"
same "and every probe word finds what it found before" "$(totals)" "$before"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 4 ] || exit 1
