#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream in a backup: `stream <s> checkpoint --hold` writes its indexes and holds retention (segments past it kept
# until the hold runs out, `--hold 0` letting go), `export --full` takes a running stream's data with current indexes,
# and `restore` on a machine whose state and data are gone brings back every acknowledged record.
#
# What each part would catch:
#   * an archive of a stream whose active segments' indexes are stale, so a restored stream reads wrong or rebuilds
#   * retention deleting a segment the archive is being made from
#   * a hold that never lets go, or a --hold 0 that does not release at once
#   * a restore that loses records acknowledged before the export
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a stream's checkpoint, export --full and restore ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streambackup
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1800))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
up() { for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && return 0; sleep 0.1; done; return 1; }
"$BIN" create stream s -p "$P" --anonymous --fsync always --dir "$T/sdata" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up
"$BIN" s topic create orders --partitions 3 >/dev/null 2>&1
python3 - "$P" "$HERE" <<'PY' >/dev/null 2>&1
import sys; sys.path.insert(0, sys.argv[2]); import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
for i in range(2000):
    k.produce(c, "orders", i % 3, k.batch([(b"k%d" % i, b"order %d" % i, [])]))
PY
count() { "$BIN" s consume orders --from earliest --count 100000 2>/dev/null | grep -c '^order '; }
[ "$(count)" = 2000 ] && ok || bad "2000 records acknowledged" "$(count)"

# The hold: a topic of one-second retention keeps its sealed segments while held. Held first, then five segments
# rolled a second apart, each past its retention before the next: retention, looked at every second and at each roll,
# would have let all but the last go.
"$BIN" s topic create short --config retention.ms=1000 --config segment.ms=1000 >/dev/null 2>&1
out=$("$BIN" s checkpoint --hold 120 2>&1)
[ "$out" = ok ] && ok || bad "checkpoint --hold 120 answers ok" "$out"
for i in 1 2 3 4 5; do "$BIN" s produce short "s$i" >/dev/null 2>&1; sleep 1.2; done
n0=$(ls "$T"/sdata/short-0/*.log 2>/dev/null | wc -l)
sleep 5
n1=$(ls "$T"/sdata/short-0/*.log 2>/dev/null | wc -l)
[ "$n1" -ge "$n0" ] && [ "$n0" -ge 4 ] && ok || bad "segments past retention stay while held" "$n0 -> $n1"
"$BIN" s checkpoint --hold 0 >/dev/null 2>&1
for _ in $(seq 1 450); do [ "$(ls "$T"/sdata/short-0/*.log 2>/dev/null | wc -l)" -le 1 ] && break; sleep 0.2; done
[ "$(ls "$T"/sdata/short-0/*.log 2>/dev/null | wc -l)" -le 1 ] && ok || bad "--hold 0 lets them go" "$(ls "$T"/sdata/short-0/)"
out=$("$BIN" s checkpoint --hold 99999 2>&1); rc=$?
[ $rc = 1 ] && ok || bad "a hold past a day is refused" "rc=$rc $out"

# The archive of the running stream.
out=$("$BIN" export --full "$T/a.tar.gz" 2>&1); rc=$?
[ $rc = 0 ] && ok || bad "export --full of a running stream" "rc=$rc $out"
list=$(tar tzf "$T/a.tar.gz" 2>/dev/null)
grep -q 'sdata/orders-0/00000000000000000000.log$' <<<"$list" && grep -q 'sdata/orders-0/00000000000000000000.index$' <<<"$list" && ok \
    || bad "the archive holds the stream's segments and their indexes" "$(grep sdata <<<"$list" | head -5)"
idx_live=$(stat -c %s "$T/sdata/orders-0/00000000000000000000.index")
idx_arch=$(tar xzOf "$T/a.tar.gz" "$(grep 'sdata/orders-0/00000000000000000000.index$' <<<"$list")" 2>/dev/null | wc -c)
[ "$idx_arch" -gt 0 ] && [ "$idx_arch" = "$idx_live" ] && ok || bad "with the active segment's index written, as on disk" "$idx_arch vs $idx_live"

# The machine lost, then restored.
kill "$SOCKETLEY_DPID" 2>/dev/null; for _ in $(seq 1 100); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done
for p in $(pgrep -x socketley); do grep -qz "SOCKETLEY_SOCKET=$SOCKETLEY_SOCKET" "/proc/$p/environ" 2>/dev/null && kill -9 "$p"; done
rm -rf "$T/sdata" "$HOME/.local/share/socketley"
out=$("$BIN" restore "$T/a.tar.gz" 2>&1); rc=$?
[ $rc = 0 ] && ok || bad "restore of the archive" "rc=$rc $out"
daemon_start "$BIN"
up || { "$BIN" start s >/dev/null 2>&1; up; }
for _ in $(seq 1 50); do [ "$(count)" = 2000 ] && break; sleep 0.2; done
[ "$(count)" = 2000 ] && ok || bad "every acknowledged record is back" "$(count) of 2000"
out=$("$BIN" s verify orders 2>&1); rc=$?
[ $rc = 0 ] && ok || bad "and the restored segments verify" "rc=$rc $out"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
