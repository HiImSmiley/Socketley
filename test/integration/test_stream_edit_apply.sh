#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's flags are kept in its state, shown and changed by edit: refused while it runs with the way to have
# them taken, taken while it is stopped, and in force at its next start.
#
# What each part would catch:
#   * a flag of the stream not persisted (lost at the next daemon start)
#   * an edit of a running stream taken silently and never applied
#   * a new value that the next start does not use
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a stream's flags are kept, shown and edited ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamedit
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1840))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream ed -p "$P" --anonymous --dir "$T/data" --keep 1y --partitions 3 --fsync never \
    --max-packet 2M --auto-create -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
show=$("$BIN" show ed 2>&1)
python3 - "$show" "$T/data" <<'PY' && ok || bad "show gives every flag as it was given" "$show"
import json, sys
d = json.loads(sys.argv[1])
assert d["type"] == "stream", d
assert d["anonymous"] is True and d["dir"] == sys.argv[2], d
assert d["keep"] == 365 * 86400 and d["partitions"] == 3 and d["fsync"] == "never", d
assert d["max_packet"] == 2 << 20 and d["auto_create"] is True, d
PY
out=$("$BIN" edit ed --partitions 5 2>&1) && bad "an edit of a running stream is refused" "it was taken: $out" \
    || { grep -q -- '--restart' <<<"$out" && ok || bad "the refusal names --restart" "$out"; }
"$BIN" stop ed >/dev/null 2>&1
"$BIN" edit ed --partitions 5 --keep forever >/dev/null 2>&1 && ok || bad "a stopped stream takes an edit" "$("$BIN" edit ed --partitions 5 2>&1)"
show=$("$BIN" show ed 2>&1)
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["partitions"]==5 and d.get("keep_forever") is True, d' "$show" \
    && ok || bad "show gives the edited values" "$show"
"$BIN" start ed >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" ed topic create fresh >/dev/null 2>&1
out=$("$BIN" ed topic show fresh 2>&1)
grep -q 'partitions 5' <<<"$out" && ok || bad "the next start makes topics with the edited --partitions" "$out"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
