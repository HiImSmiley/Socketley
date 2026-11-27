#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Whose wrong passwords a broker counts when its WebSocket port is reached through a proxy on its own machine.
#
# What each part would catch:
#   * every client behind such a proxy coming from 127.0.0.1, the one address no guess is counted against, so a
#     stranger tries passwords at the broker without end (the eleventh guess, the right one, let in)
#   * a client that reaches the broker itself and writes its own X-Forwarded-For counted as the address it made up
#   * a local client, with no proxy in between, refused after another address's guesses
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: an mqtt broker counts the guesses of a client behind a local proxy ==="
daemon_isolate mqttwsforwarded
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1900)); PW=$((SL_PORT_BASE + 1901)); PX=$((SL_PORT_BASE + 1902))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'bobpass22\n' | "$BIN" mqtt-passwd "$T/users" bob >/dev/null 2>&1 || bad "a user is made" ""
"$BIN" create mqtt mq -p "$P" --users "$T/users" --ws "$PW" -s >/dev/null 2>&1 \
    || bad "a broker with users and a WebSocket port is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create proxy wp -p "$PX" --backend "127.0.0.1:$PW" --protocol http -s >/dev/null 2>&1 \
    || bad "a proxy in front of its WebSocket port is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for p in "$P" "$PW" "$PX"; do ready_tcp 127.0.0.1 "$p" || bad "port $p listens" "$(tail -5 "$SOCKETLEY_DLOG")"; done

out=$(PYTHONPATH="$HERE" python3 - "$P" "$PW" "$PX" 2>&1 <<'PY'
import socket, sys
from lib_mqtt import *
port, wsport, pxport = (int(a) for a in sys.argv[1:4])

def code(to, path, source, password, forged=None, n=[0]):
    """The CONNACK's code for bob with `password`, over a WebSocket at `to`, from `source`."""
    n[0] += 1
    raw = socket.create_connection(("127.0.0.1", to), timeout=5, source_address=(source, 0) if source else None)
    host = "127.0.0.1" + ("\r\nX-Forwarded-For: " + forged if forged else "")
    c = Client.__new__(Client)
    c.version, c.timeout = 4, 5.0
    c.sock = WS(raw, host, path)
    c.buf, c.next_pid, c.inbox, c.acks, c.aliases_in = b"", 1, [], [], {}
    c.connack, c.disconnect_packet, c.auto_ack = None, None, True
    try:
        return c.connect("w%d" % n[0], username="bob", password=password)[1]
    finally:
        c.close()

fails = 0
def check(name, got, want):
    global fails
    if got == want:
        print("ok " + name)
    else:
        fails += 1
        print("bad %s :: got %r, wanted %r" % (name, got, want))

check("through the proxy, the right password signs in", code(pxport, "/wp/mqtt", "127.0.0.2", "bobpass22"), 0)
wrong = [code(pxport, "/wp/mqtt", "127.0.0.2", "guess%d" % i) for i in range(10)]
check("ten wrong passwords through the proxy are each answered as wrong", wrong, [4] * 10)
check("after them the address behind the proxy is refused the right one too",
      code(pxport, "/wp/mqtt", "127.0.0.2", "bobpass22"), 4)
check("another address behind the proxy signs in all the while", code(pxport, "/wp/mqtt", "127.0.0.3", "bobpass22"), 0)
check("and a client on this machine, with no proxy between", code(wsport, "/mqtt", None, "bobpass22"), 0)
# One that reaches the broker itself is its own address, whatever it writes above its request.
forged = [code(wsport, "/mqtt", "127.0.0.4", "guess%d" % i, forged="198.51.100.%d" % i) for i in range(10)]
check("ten wrong passwords at the broker itself, each under another made-up address", forged, [4] * 10)
check("are counted against the address they came from", code(wsport, "/mqtt", "127.0.0.4", "bobpass22", forged="198.51.100.99"), 4)
sys.exit(1 if fails else 0)
PY
)
while IFS= read -r line; do
    case "$line" in
        "ok "*) ok ;;
        "bad "*) bad "${line#bad }" "" ;;
        *) [ -n "$line" ] && bad "the client ran" "$line" ;;
    esac
done <<<"$out"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
