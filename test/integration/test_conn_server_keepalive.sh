#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A connection a conn_server runtime accepts carries the keepalive its listener was given (60 s idle, three probes ten
# seconds apart): a client gone without a FIN, a machine switched off or a cable pulled, is closed by the probes
# instead of held until --idle-timeout. Nodelay comes from the same listener; no tool outside the process reads it.
#
# What each part would catch:
#   * a stream's Kafka port, over IPv4 and IPv6, accepting sockets without keepalive (a vanished Kafka client kept
#     with its fetch sessions and group membership until the idle timeout)
#   * a db's HTTP port the same, since every conn_server runtime takes its listener from the same place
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

echo "=== Integration: a conn_server runtime's accepted connections carry keepalive ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v ss >/dev/null 2>&1 || { echo "  SKIP: ss is required"; exit 0; }
daemon_isolate connkeepalive
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1920))
D=$((SL_PORT_BASE + 1925))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream ev -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
printf 'backend keepalivesecret0123456789\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create db kv -p "$D" --keys "$T/keys" -s >/dev/null 2>&1 || bad "the db is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" "$D"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done

tally < <(timeout 60 python3 - "$P" "$D" 2>&1 <<'PY'
import socket, subprocess, sys, time
P, D = int(sys.argv[1]), int(sys.argv[2])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
def accepted(port, family, host):
    """The server's end of a connection held open from here: its ss line, timers included."""
    c = socket.socket(family, socket.SOCK_STREAM)
    c.connect((host, port))
    local = c.getsockname()[1]
    time.sleep(0.3)
    line = ""
    for _ in range(20):
        out = subprocess.run(["ss", "-tnoH", "state", "established", "( sport = :%d and dport = :%d )" % (port, local)],
                             capture_output=True, text=True).stdout
        if out.strip():
            line = " ".join(out.split())
            break
        time.sleep(0.1)
    return c, line
for name, port, fam, host in (("the stream's Kafka port over IPv4", P, socket.AF_INET, "127.0.0.1"),
                              ("the stream's Kafka port over IPv6", P, socket.AF_INET6, "::1"),
                              ("the db's HTTP port", D, socket.AF_INET, "127.0.0.1")):
    try:
        c, line = accepted(port, fam, host)
    except OSError as e:
        check(name + " takes a connection", False, e)
        continue
    check(name + ": the accepted socket has a keepalive timer", "timer:(keepalive," in line, line)
    c.close()
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
