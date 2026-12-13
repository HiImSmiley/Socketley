#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A metrics runtime's file: source follows a log file through a rename, a copytruncate, a restart of the runtime and
# a kill of the daemon, each line kept once.
#
# What each part would catch:
#   * a renamed file left unread past where the source stood, so the lines written before the rename are lost
#   * a file cut back in place read on from the old offset, so its new lines are skipped or read from their middle
#   * a position saved apart from the lines it covers, so a kill loses lines or a start collects them twice
#   * a line still being written taken in halves
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a file: source through rotations, a restart and a kill ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate metricsfile
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1250))
unset SOCKETLEY_CONFIG
WPID=""
cleanup() {
    [ -n "$WPID" ] && { kill "$WPID"; wait "$WPID"; } 2>/dev/null
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"

mkdir -p "$T/f"
printf 'web file:%s/f/app.log site=home\n' "$T" > "$T/scrape"
"$BIN" create metrics m -p "$P" --every 1s --logs --scrape "$T/scrape" -s >/dev/null 2>&1 && ok ||
    bad "the runtime with a file: source is made" "$(tail -3 "$SOCKETLEY_DLOG")"

# Numbered lines in bursts, a part of a line flushed before its end; at each quarter the writer waits for the test.
cat > "$T/writer.py" <<'PY'
import os, sys, time
d, n = sys.argv[1], int(sys.argv[2])
path = os.path.join(d, "app.log")
def wait(name):
    while not os.path.exists(os.path.join(d, name)): time.sleep(0.02)
f = open(path, "a")
for i in range(1, n + 1):
    line = "seq %06d %s\n" % (i, "x" * (i % 97))
    if i % 501 == 0:
        f.write(line[:7]); f.flush(); time.sleep(0.02); f.write(line[7:])
    else:
        f.write(line)
    if i % 50 == 0:
        f.flush(); time.sleep(0.004)
    # Renamed while the runtime reads it.
    if i == n // 8:
        f.close(); os.rename(path, path + ".1"); f = open(path, "a")
    if i in (n // 4, n // 2, 3 * n // 4):
        f.flush(); open(os.path.join(d, "at%d" % i), "w").close(); wait("go%d" % i)
    # Copied and cut in place, as logrotate's copytruncate does, once the runtime has read it all.
    if i == n // 2:
        with open(path) as src, open(path + ".2", "w") as dst: dst.write(src.read())
        f.truncate(0); f.seek(0)
f.close()
open(os.path.join(d, "done"), "w").close()
PY
N=24000
python3 "$T/writer.py" "$T/f" "$N" &
WPID=$!
got() { "$BIN" metrics m logs '{job="web"}' --since 1h --limit 50000 2>/dev/null; }
# Until the runtime has collected line $1, at most 20 s.
upto() {
    local want; want=$(printf 'seq %06d ' "$1")
    for _ in $(seq 1 200); do got | grep -q "^$want" && return 0; sleep 0.1; done
    return 1
}
at() { for _ in $(seq 1 600); do [ -e "$T/f/at$1" ] && return 0; sleep 0.05; done; return 1; }
stat_of() { "$BIN" stats m 2>/dev/null | sed -n "s/^$1:\([0-9]*\)\$/\1/p"; }

at $((N / 4)) && upto $((N / 4)) && ok || bad "the lines up to the first quarter are collected" "$(got | tail -1 | cut -c1-12)"
[ "$(stat_of log_collect_rotations)" -ge 1 ] 2>/dev/null && ok || bad "the rename is counted as a rotation" "$(stat_of log_collect_rotations)"
# The next quarter is written while the runtime is stopped.
"$BIN" stop m >/dev/null 2>&1
touch "$T/f/go$((N / 4))"
at $((N / 2))
"$BIN" start m >/dev/null 2>&1
upto $((N / 2)) && ok || bad "a restart goes on from where the runtime stood" "$(got | tail -1 | cut -c1-12)"
touch "$T/f/go$((N / 2))"
at $((3 * N / 4))
[ "$(stat_of log_collect_truncations)" -ge 1 ] 2>/dev/null && ok || bad "the copytruncate is counted" "$(stat_of log_collect_truncations)"
# The last quarter is written across a kill of the whole daemon.
touch "$T/f/go$((3 * N / 4))"
sleep 0.3
kill -9 "$SOCKETLEY_DPID" 2>/dev/null
wait "$SOCKETLEY_DPID" 2>/dev/null
daemon_start "$BIN"
"$BIN" start m >/dev/null 2>&1
for _ in $(seq 1 300); do [ -e "$T/f/done" ] && break; sleep 0.1; done
wait "$WPID" 2>/dev/null; WPID=""
[ -e "$T/f/done" ] && ok || bad "the writer wrote every line" ""
upto "$N" || true
sleep 1.5
got > "$T/got"
python3 - "$T/got" "$N" > "$T/verdict" <<'PY'
import collections, re, sys
n = int(sys.argv[2])
seen = collections.Counter()
torn = 0
for l in open(sys.argv[1]):
    m = re.fullmatch(r"seq (\d{6}) (x*)\n", l)
    if not m or len(m.group(2)) != int(m.group(1)) % 97:
        torn += 1
        continue
    seen[int(m.group(1))] += 1
missing = [i for i in range(1, n + 1) if seen[i] == 0]
twice = [i for i, c in seen.items() if c > 1]
print("missing=%d twice=%d torn=%d first_missing=%s first_twice=%s" % (len(missing), len(twice), torn, missing[:5], sorted(twice)[:5]))
PY
v=$(cat "$T/verdict")
case "$v" in "missing=0 "*) ok ;; *) bad "every line is collected" "$v" ;; esac
case "$v" in *" twice=0 "*) ok ;; *) bad "no line is collected twice" "$v" ;; esac
case "$v" in *" torn=0 "*) ok ;; *) bad "no line is taken in halves" "$v" ;; esac
"$BIN" metrics m logs '{job="web", site="home", filename=~".*/app.log"}' --since 1h --limit 1 2>/dev/null | grep -q '^seq ' && ok ||
    bad "a line carries its job, its own label and its filename" ""

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
