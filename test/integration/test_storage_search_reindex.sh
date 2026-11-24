#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: `socketley search-reindex` of a storage runtime over two shards (B14) -- every library's name
# index made again from the keys, the web search answering the same during the rebuild and after it, a key put while
# it runs found, and the verb refused without --search-builtin.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a reindex that names no library, or leaves one unready for ever
#   * a search answered otherwise while the indexes are made again (a library listed half, a shard's hits lost)
#   * a key put during the rebuild missing from the index made after it
#   * a reindex taken by a runtime that keeps no index
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate storage_search_reindex
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1985)); P2=$((SL_PORT_BASE+1986))
U="http://127.0.0.1:$P"
trap daemon_stop EXIT

echo "=== Integration: storage search-reindex ==="
daemon_start "$BIN"
"$BIN" create storage st --search-builtin -p "$P" --dir "$T/d" --anonymous --shards 2 -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create storage plain -p "$P2" --dir "$T/p" --anonymous -s >/dev/null 2>&1
for p in "$P" "$P2"; do for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p/")" != 000 ] && break; sleep 0.1; done; done
for b in alpha beta; do
    curl -s -X PUT "$U/$b" -o /dev/null
    for i in $(seq 1 300); do printf 'x' | curl -s -X PUT --data-binary @- "$U/$b/dir$((i % 7))/report-$i.txt" -o /dev/null; done
done
# Every shard's count: stat_of reads the first shard's alone.
unready() { "$BIN" stats st 2>/dev/null | awk -F: '$1=="search_unready" {n += $2} END {print n+0}'; }
ui() { curl -s "$U/~ui/search?q=$1" | jq_py 'print(len(d["results"]), d.get("more"), sorted(x["key"] for x in d["results"])[:5])'; }
# Until every library is ready and the writes before have reached the index: search_unready reaches stats a moment
# late and counts no write still on the pool, so on a slow machine 0 came before the last names did.
for _ in $(seq 1 300); do [ "$(unready)" = 0 ] && [ "$(ui report-29 | cut -d' ' -f1)" = 22 ] && break; sleep 0.1; done
before=$(ui report-29); before_wide=$(ui report-2)
same "the indexes hold the libraries before" "$(unready) $(ui report-29 | cut -d' ' -f1)" "0 22"
out=$("$BIN" search-reindex st 2>&1)
same "search-reindex names the library indexes it makes again" "$(echo "$out" | grep -c 'library indexes to make again')" "1"
during=$(ui report-29)
printf 'y' | curl -s -X PUT --data-binary @- "$U/alpha/late/latecomer.txt" -o /dev/null
for _ in $(seq 1 200); do [ "$(unready)" = 0 ] && break; sleep 0.1; done
same "searches answer the same while it runs" "$during" "$before"
same "and every library is ready again" "$(unready)" "0"
same "the same after it, a search past the 200 a page holds too" "$(ui report-29) | $(ui report-2)" "$before | $before_wide"
# A change is gathered up to a second before its batch is written.
late=""; for _ in $(seq 1 50); do late=$(curl -s "$U/~ui/search?q=latecomer" | jq_py 'print([x["key"] for x in d["results"] if not x.get("dir")])'); [ "$late" = "['late/latecomer.txt']" ] && break; sleep 0.1; done
same "a key put while it ran is found" "$late" "['late/latecomer.txt']"
same "a runtime without --search-builtin refuses it" "$("$BIN" search-reindex plain >/dev/null 2>&1; echo $?)" "1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ] || exit 1
