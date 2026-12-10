#!/usr/bin/env bash
# suite: quiet -- reads the CPU time a runtime takes while nothing asks it anything, which a busy machine inflates.
# Integration test: a loop spins only while traffic comes, and stops within milliseconds of the last request
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a spin that runs without traffic (a spin per wake that no score ends, a stream spin a runtime switched on once):
#     a runtime nobody talks to takes CPU
#   * a spin that outlives its traffic (a credit of quiet turns a burst refilled, a spin timed by a fixed budget per
#     wake): the CPU the daemon and its worker take in the second after the last answer
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

echo "=== Integration: a loop spins only while traffic comes ==="

daemon_isolate spinbound
trap 'daemon_stop' EXIT
PASS=0; FAIL=0; TOTAL=0
check() {
    TOTAL=$((TOTAL+1))
    if [ "$1" = ok ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$2]: $3"; fi
}

daemon_start "$BIN"
P=$((SL_PORT_BASE + 1970))
if ! "$BIN" create server spin -p "$P" --bind 127.0.0.1 --send-to sender -s >/dev/null 2>&1; then
    echo "  FAIL [the measured runtime is created]: create server spin was refused"
    exit 1
fi

# One Python process drives the burst and reads the daemon's CPU time: every task of the daemon and the processes
# below it, in nanoseconds from schedstat, so a millisecond is not lost in a clock tick.
OUT=$(python3 - "$SOCKETLEY_DPID" "$P" <<'PY'
import os, selectors, socket, sys, time
root, port = int(sys.argv[1]), int(sys.argv[2])

def tree():
    kids = {}
    for p in os.listdir('/proc'):
        if not p.isdigit():
            continue
        try:
            f = open(f'/proc/{p}/stat').read().rsplit(')', 1)[1].split()
        except OSError:
            continue
        kids.setdefault(int(f[1]), []).append(int(p))
    out, todo = [], [root]
    while todo:
        q = todo.pop()
        out.append(q)
        todo += kids.get(q, [])
    return out

def cpu_ms():
    n = 0
    for p in tree():
        try:
            for t in os.listdir(f'/proc/{p}/task'):
                n += int(open(f'/proc/{p}/task/{t}/schedstat').read().split()[0])
        except OSError:
            pass
    return n / 1e6

for _ in range(50):
    try:
        socket.create_connection(('127.0.0.1', port), timeout=1).close()
        break
    except OSError:
        time.sleep(0.1)

# Idle: a second to settle after the start, then two seconds in which nothing is asked.
time.sleep(1)
a = cpu_ms(); time.sleep(2); idle = cpu_ms() - a

# A burst: 64 connections, one line in flight on each, for a second, which keeps several answers in each turn.
sel = selectors.DefaultSelector()
conns = []
for _ in range(64):
    s = socket.create_connection(('127.0.0.1', port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.setblocking(False)
    conns.append(s)
    sel.register(s, selectors.EVENT_READ)
line = b'x' * 63 + b'\n'
for s in conns:
    s.send(line)
answers, until = 0, time.monotonic() + 1.0
pending = len(conns)
while pending:
    for key, _ in sel.select(1):
        s = key.fileobj
        got = s.recv(65536)
        if not got:
            sys.exit('a connection closed during the burst')
        answers += got.count(b'\n')
        if time.monotonic() < until:
            s.send(line * got.count(b'\n'))
        else:
            pending -= got.count(b'\n')
# The connections stay open, so what follows is the loop after its traffic and not the closes.
a = cpu_ms(); time.sleep(1); after = cpu_ms() - a
a = cpu_ms(); time.sleep(2); idle_after = cpu_ms() - a
# A light load: the same connections, each with a line every 3.2 ms, 20,000 a second together for two seconds, which a
# loop serves in a few percent of a core and a spin between them would turn into most of one.
period, n, sent, got_paced = 0.0032, len(conns), 0, 0
start = time.monotonic()
a = cpu_ms()
while time.monotonic() - start < 2.0:
    due = int((time.monotonic() - start) / period) + 1
    while sent < due * n:
        conns[sent % n].send(line)
        sent += 1
    for key, _ in sel.select(0.0005):
        got_paced += key.fileobj.recv(65536).count(b'\n')
paced = cpu_ms() - a
print(f'{idle:.3f} {answers} {after:.3f} {idle_after:.3f} {got_paced} {paced:.3f}')
PY
)
read -r IDLE ANSWERS AFTER IDLE_AFTER PACED_N PACED <<<"$OUT"
echo "  idle ${IDLE} ms in 2 s, burst of ${ANSWERS:-0} answers, ${AFTER} ms in the second after it, ${IDLE_AFTER} ms in 2 s after that"
echo "  light load: ${PACED_N:-0} answers in 2 s for ${PACED} ms of CPU"

ok_if() { awk -v x="$1" -v lim="$2" 'BEGIN { exit !(x != "" && x + 0 < lim) }' && echo ok || echo bad; }
check "$( [ "${ANSWERS:-0}" -gt 1000 ] && echo ok || echo bad)" "the burst was answered" \
    "${ANSWERS:-0} answers, so nothing after it was measured; python said: $OUT"
# Two seconds of an idle daemon and its worker: timers and nothing else, well under a millisecond a second.
check "$(ok_if "$IDLE" 4)" "an idle runtime takes no CPU" "${IDLE} ms of CPU in 2 s of no traffic"
# The second after a burst: the spins a score allows (at most 8 of 5 us) and the timers, not a core.
check "$(ok_if "$AFTER" 5)" "the spin ends within milliseconds of the last answer" "${AFTER} ms of CPU in the second after the burst"
check "$(ok_if "$IDLE_AFTER" 4)" "a runtime idle after a burst takes no CPU" "${IDLE_AFTER} ms of CPU in 2 s after the burst"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || { echo "  FAILED"; exit 1; }
