#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window
# Integration test: `stats` and `ps --json` say what a client changed a moment ago.
#
# A worker publishes its figures to the daemon at most every 250 ms. `stats` read the daemon's copy: after a client's
# change (a Kafka CreateTopics, an NFS COMMIT) the user saw the figures of before for up to a quarter of a second, and
# every test that reads `stats` after a client waited for it. Now the daemon asks the workers for their figures when
# a `stats` or a `ps --json` reads them, and waits a tenth of a second at most; a worker that does not say in time is
# read from the copy, and the answer says how old that is (figures_age_ms).
#
#   at once    five topics made by a Kafka client one after the other, `stats` and `ps --json` right after each: the
#              count is the one just made, every time
#   a stuck    worker (SIGSTOP) does not hold `stats` back: answered within the second, with figures_age_ms
#   after it   the worker goes on, and `stats` has no age
#   a verb     of a broker that ran into its four seconds once (its worker stopped) is taken again when the worker
#              goes on: the slot of the one that timed out stayed taken, and every later one was told "busy"
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: stats right after a client's change ==="
daemon_isolate stats_fresh
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1970))
WPID=""
trap '[ -n "$WPID" ] && kill -CONT "$WPID" 2>/dev/null; "$BIN" stop ev >/dev/null 2>&1; daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream ev -p "$P" --anonymous --dir "$T/data" -s >/dev/null 2>&1 || { echo "  FATAL: no stream: $(tail -2 "$SOCKETLEY_DLOG")"; exit 2; }
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

# The stream's audit topic is made a second after the first administration it records (its records go out once a
# second): made first, so the count below is of the client's topics alone, not of the audit's too where the five
# creates take longer than that second (in a suite namespace, every run).
"$BIN" ev topic create warm >/dev/null 2>&1
for _ in $(seq 1 100); do "$BIN" ev topics 2>/dev/null | grep -q '^socketley.audit ' && break; sleep 0.1; done
base=$("$BIN" stats ev 2>/dev/null | sed -n 's/^topics://p' | head -1)
want=$(for i in 1 2 3 4 5; do printf '%s ' $((${base:-0} + i)); done); want=${want% }

# One topic made over the Kafka protocol, then the daemon asked at once, five times with no pause between.
got=$(python3 - "$P" "$HERE" "$BIN" <<'PY' 2>&1
import json, subprocess, sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2]); binary = sys.argv[3]
import lib_kafka as k
c = k.Conn(port)
stats, ps = [], []
for i in range(1, 6):
    res = k.create_topics(c, "t%d" % i, 1)
    assert res and res[0][1] == 0, res
    out = subprocess.run([binary, "stats", "ev"], capture_output=True, text=True).stdout
    stats.append(next((l.split(":", 1)[1] for l in out.splitlines() if l.startswith("topics:")), "?"))
    rows = json.loads(subprocess.run([binary, "ps", "--json"], capture_output=True, text=True).stdout)
    ps.append(str(next(r for r in rows if r["name"] == "ev").get("stream", {}).get("topics", "?")))
print(" ".join(stats) + " | " + " ".join(ps))
PY
)
expect "stats after each CreateTopics counts the topic just made" "${got%% |*}" "$want"
expect "and so does ps --json" "${got##*| }" "$want"

# A worker that does not answer: the copy, with its age, within the second.
WPID=$("$BIN" stats ev 2>/dev/null | awk -F: '/^pid:/ {print $2}' | head -1)
kill -STOP "$WPID"
t0=$(date +%s%N); out=$("$BIN" stats ev 2>&1); t1=$(date +%s%N)
ms=$(( (t1 - t0) / 1000000 ))
if [ "$ms" -lt 1000 ]; then ok "a stuck worker does not hold stats back ($ms ms)"; else bad "a stuck worker does not hold stats back" "$ms ms"; fi
expect "the copy's count is given" "$(echo "$out" | sed -n 's/^topics://p' | head -1)" "${want##* }"
if echo "$out" | grep -q '^figures_age_ms:[0-9]'; then ok "with how old it is"; else bad "with how old it is" "no figures_age_ms in: $(echo "$out" | tr '\n' ' ' | cut -c1-200)"; fi
kill -CONT "$WPID"; WPID=""
sleep 0.3
out=$("$BIN" stats ev 2>&1)
if echo "$out" | grep -q '^figures_age_ms:'; then bad "once the worker goes on, stats has no age" "$(echo "$out" | grep figures_age)"; else ok "once the worker goes on, stats has no age"; fi

# A command of the daemon's own to a worker that does not answer in its four seconds, and the next one after.
PM=$((SL_PORT_BASE + 1971))
"$BIN" create mqtt mq -p "$PM" --anonymous -s >/dev/null 2>&1 || bad "a broker" "$(tail -2 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PM " && break; sleep 0.1; done
out=$("$BIN" mqtt-sessions mq 2>&1); rc=$?
expect "a broker's sessions are listed" "$rc" "0"
WPID=$("$BIN" stats mq 2>/dev/null | awk -F: '/^pid:/ {print $2}' | head -1)
kill -STOP "$WPID"
out=$("$BIN" mqtt-sessions mq 2>&1)
case "$out" in *"no answer"*) ok "a stopped worker's command gives up after its bound" ;; *) bad "a stopped worker's command gives up after its bound" "$out" ;; esac
kill -CONT "$WPID"; WPID=""
sleep 0.5
out=$("$BIN" mqtt-sessions mq 2>&1); rc=$?
if [ "$rc" -eq 0 ]; then ok "the next command is taken once the worker goes on"; else bad "the next command is taken once the worker goes on" "rc $rc: $out"; fi
"$BIN" stop mq >/dev/null 2>&1

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
